//! Pure-Rust SquashFS v4.0 (`hsqs`, little-endian) cataloger and direct
//! in-process random-access reader (`DirectSquashfsVolume`).
//!
//! Supports uncompressed, gzip/zlib (in-process `flate2`), and xz/lzma/lz4/zstd
//! (via bounded read-only stream decompressor subprocesses when installed) so
//! Linux LiveCD, router firmware, and IoT SquashFS images catalog cleanly.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::process::Stdio;
use std::sync::Mutex;

use flate2::read::ZlibDecoder;

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FLAG_ALLOC, FS_TYPE_SQUASHFS, META_TYPE_DIR, META_TYPE_LNK, META_TYPE_REG,
    NativeCatalogBuilder, extract_extension,
};

const SQUASHFS_MAGIC: &[u8; 4] = b"hsqs";
const SQUASHFS_META_BLOCK: usize = 8192;
const SQUASHFS_INVALID_FRAG: u32 = 0xFFFF_FFFF;

const INODE_BASIC_DIR: u16 = 1;
const INODE_BASIC_FILE: u16 = 2;
const INODE_BASIC_SYMLINK: u16 = 3;
const INODE_EXT_DIR: u16 = 8;
const INODE_EXT_FILE: u16 = 9;
const INODE_EXT_SYMLINK: u16 = 10;

const MAX_DIR_DEPTH: usize = 128;
const MAX_CATALOG_ENTRIES: usize = 1_000_000;

#[inline]
fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[derive(Debug, Clone, Copy)]
struct FragmentEntry {
    start_block: u64,
    size_field: u32,
}

pub(crate) struct DirectSquashfsVolume {
    fs_offset: u64,
    inode_count: u32,
    block_size: u32,
    compression_id: u16,
    root_inode_ref: u64,
    inode_table_start: u64,
    dir_table_start: u64,
    fragments: Vec<FragmentEntry>,
    /// Cache of decompressed metadata blocks keyed by absolute image byte offset -> `(data, next_disk_off)`.
    meta_cache: Mutex<HashMap<u64, (Vec<u8>, u64)>>,
}

#[derive(Debug, Clone)]
enum ParsedSqInode {
    Dir {
        mode: u16,
        mtime: i64,
        dir_block_start: u32,
        dir_offset: u16,
        file_size: u32,
    },
    File {
        mode: u16,
        mtime: i64,
        blocks_start: u64,
        file_size: u64,
        frag_index: u32,
        frag_offset: u32,
        block_sizes: Vec<u32>,
    },
    Symlink {
        mode: u16,
        mtime: i64,
        target: Vec<u8>,
    },
    Other {
        mode: u16,
        mtime: i64,
    },
}

impl DirectSquashfsVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut sb = [0u8; 96];
        image.read_exact(fs_offset, &mut sb).ok()?;
        if &sb[0..4] != SQUASHFS_MAGIC {
            return None;
        }
        let inode_count = le32(&sb, 4);
        let block_size = le32(&sb, 12);
        let fragment_count = le32(&sb, 16);
        let compression_id = le16(&sb, 20);
        let ver_major = le16(&sb, 28);
        let ver_minor = le16(&sb, 30);
        if ver_major != 4 || ver_minor != 0 {
            return None;
        }
        if inode_count == 0
            || !(4096..=1_048_576).contains(&block_size)
            || !block_size.is_power_of_two()
        {
            return None;
        }
        let root_inode_ref = le64(&sb, 32);
        let bytes_used = le64(&sb, 40);
        let inode_table_start = le64(&sb, 64);
        let dir_table_start = le64(&sb, 72);
        let frag_table_start = le64(&sb, 80);
        if bytes_used < 96 || fs_offset.saturating_add(bytes_used) > image.len() {
            return None;
        }

        let mut vol = Self {
            fs_offset,
            inode_count,
            block_size,
            compression_id,
            root_inode_ref,
            inode_table_start,
            dir_table_start,
            fragments: Vec::new(),
            meta_cache: Mutex::new(HashMap::new()),
        };

        // Load fragment lookup table if fragments are present.
        if fragment_count > 0 && frag_table_start != u64::MAX {
            let entries_per_meta = SQUASHFS_META_BLOCK / 16; // 512 entries per 8 KiB metadata block
            let num_ptrs = (fragment_count as usize).div_ceil(entries_per_meta);
            let mut ptr_bytes = vec![0u8; num_ptrs * 8];
            if image
                .read_exact(fs_offset.saturating_add(frag_table_start), &mut ptr_bytes)
                .is_ok()
            {
                let mut frags = Vec::with_capacity(fragment_count as usize);
                for p in 0..num_ptrs {
                    let meta_rel = le64(&ptr_bytes, p * 8);
                    let Ok((blk, _)) = vol.read_meta_block(image, fs_offset.saturating_add(meta_rel))
                    else {
                        break;
                    };
                    for chunk in blk.chunks_exact(16) {
                        if frags.len() >= fragment_count as usize {
                            break;
                        }
                        frags.push(FragmentEntry {
                            start_block: le64(chunk, 0),
                            size_field: le32(chunk, 8),
                        });
                    }
                }
                vol.fragments = frags;
            }
        }

        // Verify root inode decodes cleanly (validates compressor availability too).
        match vol.read_inode(image, root_inode_ref) {
            Ok(ParsedSqInode::Dir { .. }) => Some(vol),
            _ => None,
        }
    }

    fn decompress(&self, compressed: &[u8], max_out: usize) -> io::Result<Vec<u8>> {
        match self.compression_id {
            1 => {
                // gzip / zlib
                let dec = ZlibDecoder::new(compressed);
                let mut out = Vec::with_capacity(max_out.min(65536));
                dec.take(max_out as u64 + 1).read_to_end(&mut out)?;
                Ok(out)
            }
            2 => run_stream_decompressor(&["xz", "unxz"], &["-dc", "--format=lzma"], compressed, max_out),
            4 => run_stream_decompressor(&["xz", "unxz"], &["-dc"], compressed, max_out),
            5 => run_stream_decompressor(&["lz4", "unlz4"], &["-dc"], compressed, max_out),
            6 => run_stream_decompressor(&["zstd", "unzstd"], &["-dc"], compressed, max_out),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported SquashFS compression id {other}"),
            )),
        }
    }

    fn read_meta_block(&self, image: &DiskImageBackend, abs_off: u64) -> io::Result<(Vec<u8>, u64)> {
        {
            let guard = self.meta_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = guard.get(&abs_off) {
                return Ok(hit.clone());
            }
        }
        let mut hdr = [0u8; 2];
        image.read_exact(abs_off, &mut hdr)?;
        let raw_hdr = le16(&hdr, 0);
        let uncompressed = (raw_hdr & 0x8000) != 0;
        let disk_len = (raw_hdr & 0x7FFF) as usize;
        if disk_len == 0 || disk_len > SQUASHFS_META_BLOCK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SquashFS metadata block size",
            ));
        }
        let mut raw = vec![0u8; disk_len];
        image.read_exact(abs_off + 2, &mut raw)?;
        let data = if uncompressed {
            raw
        } else {
            self.decompress(&raw, SQUASHFS_META_BLOCK)?
        };
        let next_off = abs_off + 2 + disk_len as u64;
        let mut guard = self.meta_cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 1024 {
            guard.clear();
        }
        guard.insert(abs_off, (data.clone(), next_off));
        Ok((data, next_off))
    }

    fn read_meta_stream(
        &self,
        image: &DiskImageBackend,
        table_start: u64,
        block_offset: u64,
        in_block_offset: usize,
        len: usize,
    ) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut cur_abs = self
            .fs_offset
            .saturating_add(table_start)
            .saturating_add(block_offset);
        let mut skip = in_block_offset;
        while out.len() < len {
            let (blk, next_abs) = self.read_meta_block(image, cur_abs)?;
            if skip >= blk.len() {
                skip -= blk.len();
                cur_abs = next_abs;
                continue;
            }
            let avail = (blk.len() - skip).min(len - out.len());
            out.extend_from_slice(&blk[skip..skip + avail]);
            skip = 0;
            cur_abs = next_abs;
        }
        Ok(out)
    }

    fn read_inode(&self, image: &DiskImageBackend, inode_ref: u64) -> io::Result<ParsedSqInode> {
        let blk_off = inode_ref >> 16;
        let in_off = (inode_ref & 0xFFFF) as usize;
        let hdr = self.read_meta_stream(image, self.inode_table_start, blk_off, in_off, 16)?;
        let inode_type = le16(&hdr, 0);
        let mode = le16(&hdr, 2);
        let mtime = le32(&hdr, 8) as i64;
        match inode_type {
            INODE_BASIC_DIR => {
                let b = self.read_meta_stream(image, self.inode_table_start, blk_off, in_off, 32)?;
                Ok(ParsedSqInode::Dir {
                    mode,
                    mtime,
                    dir_block_start: le32(&b, 16),
                    file_size: u32::from(le16(&b, 24)),
                    dir_offset: le16(&b, 26),
                })
            }
            INODE_EXT_DIR => {
                let b = self.read_meta_stream(image, self.inode_table_start, blk_off, in_off, 40)?;
                Ok(ParsedSqInode::Dir {
                    mode,
                    mtime,
                    file_size: le32(&b, 20),
                    dir_block_start: le32(&b, 24),
                    // SquashFS 4.0 extended directory inode layout:
                    // +20 file_size (u32), +24 dir_block_start (u32),
                    // +28 parent_inode (u32), +32 i_count (u16),
                    // +34 dir_offset (u16), +36 xattr_idx (u32).
                    dir_offset: le16(&b, 34),
                })
            }
            INODE_BASIC_FILE => {
                let b = self.read_meta_stream(image, self.inode_table_start, blk_off, in_off, 32)?;
                let blocks_start = u64::from(le32(&b, 16));
                let frag_index = le32(&b, 20);
                let frag_offset = le32(&b, 24);
                let file_size = u64::from(le32(&b, 28));
                let num_blocks = if frag_index == SQUASHFS_INVALID_FRAG {
                    file_size.div_ceil(u64::from(self.block_size)) as usize
                } else {
                    (file_size / u64::from(self.block_size)) as usize
                };
                let full = self.read_meta_stream(
                    image,
                    self.inode_table_start,
                    blk_off,
                    in_off,
                    32 + num_blocks * 4,
                )?;
                let block_sizes = full[32..]
                    .chunks_exact(4)
                    .map(|c| le32(c, 0))
                    .collect();
                Ok(ParsedSqInode::File {
                    mode,
                    mtime,
                    blocks_start,
                    file_size,
                    frag_index,
                    frag_offset,
                    block_sizes,
                })
            }
            INODE_EXT_FILE => {
                let b = self.read_meta_stream(image, self.inode_table_start, blk_off, in_off, 56)?;
                let blocks_start = le64(&b, 16);
                let file_size = le64(&b, 24);
                let frag_index = le32(&b, 44);
                let frag_offset = le32(&b, 48);
                let num_blocks = if frag_index == SQUASHFS_INVALID_FRAG {
                    file_size.div_ceil(u64::from(self.block_size)) as usize
                } else {
                    (file_size / u64::from(self.block_size)) as usize
                };
                let full = self.read_meta_stream(
                    image,
                    self.inode_table_start,
                    blk_off,
                    in_off,
                    56 + num_blocks * 4,
                )?;
                let block_sizes = full[56..]
                    .chunks_exact(4)
                    .map(|c| le32(c, 0))
                    .collect();
                Ok(ParsedSqInode::File {
                    mode,
                    mtime,
                    blocks_start,
                    file_size,
                    frag_index,
                    frag_offset,
                    block_sizes,
                })
            }
            INODE_BASIC_SYMLINK | INODE_EXT_SYMLINK => {
                let b = self.read_meta_stream(image, self.inode_table_start, blk_off, in_off, 24)?;
                let target_size = (le32(&b, 20) as usize).min(4096);
                let full = self.read_meta_stream(
                    image,
                    self.inode_table_start,
                    blk_off,
                    in_off,
                    24 + target_size,
                )?;
                Ok(ParsedSqInode::Symlink {
                    mode,
                    mtime,
                    target: full[24..].to_vec(),
                })
            }
            _ => Ok(ParsedSqInode::Other { mode, mtime }),
        }
    }

    fn read_dir_children(
        &self,
        image: &DiskImageBackend,
        dir_block_start: u32,
        dir_offset: u16,
        file_size: u32,
    ) -> io::Result<Vec<(String, u64)>> {
        // SquashFS directory file_size includes 3 bytes for "." / ".." virtual accounting.
        let bytes_len = (file_size as usize).saturating_sub(3);
        if bytes_len == 0 {
            return Ok(Vec::new());
        }
        let raw = self.read_meta_stream(
            image,
            self.dir_table_start,
            u64::from(dir_block_start),
            usize::from(dir_offset),
            bytes_len,
        )?;
        let mut children = Vec::new();
        let mut pos = 0usize;
        while pos + 12 <= raw.len() {
            let count = (le32(&raw, pos) as usize).saturating_add(1);
            let start_block = u64::from(le32(&raw, pos + 4));
            pos += 12;
            for _ in 0..count {
                if pos + 8 > raw.len() {
                    return Ok(children);
                }
                let ino_off = u64::from(le16(&raw, pos));
                let name_len = usize::from(le16(&raw, pos + 6)).saturating_add(1);
                pos += 8;
                if pos + name_len > raw.len() {
                    return Ok(children);
                }
                let name = String::from_utf8_lossy(&raw[pos..pos + name_len]).into_owned();
                pos += name_len;
                let inode_ref = (start_block << 16) | (ino_off & 0xFFFF);
                if !name.is_empty() && name != "." && name != ".." {
                    children.push((name, inode_ref));
                }
            }
        }
        Ok(children)
    }

    fn read_data_block(
        &self,
        image: &DiskImageBackend,
        disk_off: u64,
        size_field: u32,
        expected_len: usize,
    ) -> io::Result<Vec<u8>> {
        let disk_len = (size_field & 0x00FF_FFFF) as usize;
        if disk_len == 0 {
            return Ok(vec![0u8; expected_len]);
        }
        let uncompressed = (size_field & 0x0100_0000) != 0;
        let mut raw = vec![0u8; disk_len];
        image.read_exact(self.fs_offset.saturating_add(disk_off), &mut raw)?;
        if uncompressed {
            Ok(raw)
        } else {
            self.decompress(&raw, self.block_size as usize)
        }
    }

    pub(crate) fn catalog_into(
        &self,
        image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let fs_obj_id = builder.alloc_obj_id();
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_SQUASHFS,
            block_size: u64::from(self.block_size),
            block_count: u64::from(self.inode_count),
            root_inum: self.root_inode_ref as i64,
            first_inum: 1,
            last_inum: i64::MAX,
            label: "SquashFS 4.0".into(),
        });

        let root_obj_id = builder.alloc_obj_id();
        let mut emitted = 0usize;
        let mut visited_dirs: HashSet<u64> = HashSet::new();
        visited_dirs.insert(self.root_inode_ref);
        let mut queue: Vec<(u64, i64, String, usize)> =
            vec![(self.root_inode_ref, root_obj_id, String::new(), 0)];

        while let Some((dir_ref, dir_obj_id, dir_path, depth)) = queue.pop() {
            if depth >= MAX_DIR_DEPTH || emitted >= MAX_CATALOG_ENTRIES {
                continue;
            }
            let Ok(ParsedSqInode::Dir {
                dir_block_start,
                dir_offset,
                file_size,
                ..
            }) = self.read_inode(image, dir_ref)
            else {
                continue;
            };
            let Ok(children) =
                self.read_dir_children(image, dir_block_start, dir_offset, file_size)
            else {
                continue;
            };
            for (name, child_ref) in children {
                if emitted >= MAX_CATALOG_ENTRIES {
                    break;
                }
                let Ok(inode) = self.read_inode(image, child_ref) else {
                    continue;
                };
                let (is_dir, is_lnk, mode, mtime, size) = match &inode {
                    ParsedSqInode::Dir { mode, mtime, .. } => (true, false, *mode, *mtime, 0u64),
                    ParsedSqInode::File {
                        mode,
                        mtime,
                        file_size,
                        ..
                    } => (false, false, *mode, *mtime, *file_size),
                    ParsedSqInode::Symlink {
                        mode,
                        mtime,
                        target,
                    } => (false, true, *mode, *mtime, target.len() as u64),
                    ParsedSqInode::Other { mode, mtime } => (false, false, *mode, *mtime, 0u64),
                };
                let obj_id = builder.alloc_obj_id();
                let parent_path = if dir_path.is_empty() {
                    "/".to_owned()
                } else {
                    format!("{dir_path}/")
                };
                let extension = if is_dir {
                    String::new()
                } else {
                    extract_extension(name.as_bytes())
                };
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: dir_obj_id,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: name.as_bytes().to_vec(),
                    meta_addr: child_ref as i64,
                    meta_seq: 0,
                    dir_type: if is_dir {
                        DIR_TYPE_DIR
                    } else if is_lnk {
                        DIR_TYPE_LNK
                    } else {
                        DIR_TYPE_REG
                    },
                    meta_type: if is_dir {
                        META_TYPE_DIR
                    } else if is_lnk {
                        META_TYPE_LNK
                    } else {
                        META_TYPE_REG
                    },
                    dir_flags: FLAG_ALLOC,
                    meta_flags: FLAG_ALLOC,
                    size: size as i64,
                    ctime: (mtime > 0).then_some(mtime),
                    crtime: None,
                    atime: None,
                    mtime: (mtime > 0).then_some(mtime),
                    mode: i64::from(mode),
                    uid: Some(0),
                    gid: Some(0),
                    parent_path: parent_path.into_bytes(),
                    extension,
                    has_layout: false,
                });
                emitted += 1;

                if is_dir && visited_dirs.insert(child_ref) {
                    let next_path = if dir_path.is_empty() {
                        format!("/{name}")
                    } else {
                        format!("{dir_path}/{name}")
                    };
                    queue.push((child_ref, obj_id, next_path, depth + 1));
                }
            }
        }
        emitted
    }

    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        let Ok(inode) = self.read_inode(image, meta_addr) else {
            return Ok(false);
        };
        match inode {
            ParsedSqInode::Symlink { target, .. } => {
                let s = (offset as usize).min(target.len());
                let e = (offset.saturating_add(length) as usize).min(target.len());
                writer.write_all(&target[s..e])?;
                Ok(true)
            }
            ParsedSqInode::File {
                blocks_start,
                file_size,
                frag_index,
                frag_offset,
                block_sizes,
                ..
            } => {
                let total = file_size.max(expected_size);
                let end = offset.saturating_add(length).min(total);
                if offset >= end {
                    return Ok(true);
                }
                let blk_sz = u64::from(self.block_size);
                let mut cur_disk = blocks_start;
                for (blk_idx, &sz_field) in block_sizes.iter().enumerate() {
                    let blk_start = (blk_idx as u64) * blk_sz;
                    let blk_end = (blk_start + blk_sz).min(total);
                    let disk_len = u64::from(sz_field & 0x00FF_FFFF);
                    if blk_end > offset && blk_start < end {
                        let expected_blk_len = (blk_end - blk_start) as usize;
                        let data = self.read_data_block(image, cur_disk, sz_field, expected_blk_len)?;
                        let s = offset.saturating_sub(blk_start) as usize;
                        let e = (end.min(blk_end) - blk_start) as usize;
                        let e = e.min(data.len());
                        if s < e {
                            writer.write_all(&data[s..e])?;
                        }
                    }
                    cur_disk = cur_disk.saturating_add(disk_len);
                }
                let full_blocks_bytes = (block_sizes.len() as u64) * blk_sz;
                if end > full_blocks_bytes && frag_index != SQUASHFS_INVALID_FRAG {
                    if let Some(frag) = self.fragments.get(frag_index as usize) {
                        let frag_data = self.read_data_block(
                            image,
                            frag.start_block,
                            frag.size_field,
                            self.block_size as usize,
                        )?;
                        let tail_start = offset.max(full_blocks_bytes) - full_blocks_bytes;
                        let tail_end = end - full_blocks_bytes;
                        let f_s = (frag_offset as usize).saturating_add(tail_start as usize);
                        let f_e = (frag_offset as usize)
                            .saturating_add(tail_end as usize)
                            .min(frag_data.len());
                        if f_s < f_e {
                            writer.write_all(&frag_data[f_s..f_e])?;
                        }
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

fn run_stream_decompressor(
    programs: &[&str],
    args: &[&str],
    input: &[u8],
    max_out: usize,
) -> io::Result<Vec<u8>> {
    let mut last_err = None;
    for prog in programs {
        let mut cmd = crate::background_command(prog);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        match cmd.spawn() {
            Ok(mut child) => {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(input);
                }
                let mut out = Vec::with_capacity(max_out.min(65536));
                if let Some(stdout) = child.stdout.take() {
                    let _ = stdout.take(max_out as u64 + 1).read_to_end(&mut out);
                }
                let status = child.wait()?;
                if status.success() && !out.is_empty() {
                    return Ok(out);
                }
                last_err = Some(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{prog} decompression failed"),
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "SquashFS decompressor unavailable")
    }))
}
