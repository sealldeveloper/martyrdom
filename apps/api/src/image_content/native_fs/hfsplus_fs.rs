//! Pure-Rust read-only HFS+ (`H+` / `0x482B`) and HFSX (`HX` / `0x4858`)
//! filesystem cataloger and file reader.
//!
//! Supports:
//! - Direct HFS+/HFSX volumes (Volume Header at `fs_offset + 1024`)
//! - HFS Wrapper (`BD` / `0x4244`) pointing to an embedded HFS+ volume
//! - Catalog B-Tree traversal (all leaf nodes, folders + files, UTF-16BE names,
//!   macOS 1904-epoch timestamps, BSD mode/uid/gid, symlinks)
//! - Extents Overflow B-Tree lookup for fragmented files with > 8 extents

use std::collections::HashMap;
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FLAG_ALLOC, FS_TYPE_HFSPLUS, META_TYPE_DIR, META_TYPE_LNK, META_TYPE_REG, NativeCatalogBuilder,
};

const HFS_EPOCH_DELTA: i64 = 2_082_844_800; // 1904-01-01 -> 1970-01-01
const HFS_ROOT_CNID: u32 = 2;
const MAX_BTREE_NODES: usize = 131_072;

#[inline]
fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
#[inline]
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

#[derive(Clone, Copy, Debug)]
struct HfsExtent {
    start_block: u32,
    block_count: u32,
}

#[derive(Clone, Debug)]
struct HfsFork {
    logical_size: u64,
    extents: Vec<HfsExtent>,
}

impl HfsFork {
    fn parse(b: &[u8]) -> Self {
        let logical_size = be64(b, 0);
        let mut extents = Vec::new();
        for i in 0..8 {
            let start_block = be32(b, 16 + i * 8);
            let block_count = be32(b, 16 + i * 8 + 4);
            if block_count > 0 {
                extents.push(HfsExtent {
                    start_block,
                    block_count,
                });
            }
        }
        Self {
            logical_size,
            extents,
        }
    }
}

#[derive(Clone)]
struct HfsCatalogEntry {
    cnid: u32,
    parent_cnid: u32,
    name: String,
    is_dir: bool,
    is_symlink: bool,
    size: u64,
    mode: i64,
    uid: Option<i64>,
    gid: Option<i64>,
    crtime: Option<i64>,
    mtime: Option<i64>,
    atime: Option<i64>,
    extents: Vec<HfsExtent>,
}

pub(crate) struct DirectHfsPlusVolume {
    pub fs_offset: u64,
    pub vol_base: u64,
    pub block_size: u64,
    pub total_blocks: u64,
    pub is_hfsx: bool,
    catalog_fork: HfsFork,
    extents_fork: HfsFork,
    entries_by_cnid: HashMap<u32, HfsCatalogEntry>,
}

impl DirectHfsPlusVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let total = image.len();
        if fs_offset.saturating_add(1536) > total {
            return None;
        }
        let mut hdr = [0u8; 512];
        image.read_exact(fs_offset + 1024, &mut hdr).ok()?;
        let mut vol_base = fs_offset;
        let sig = be16(&hdr, 0);
        if sig == 0x4244 {
            // HFS Wrapper (`BD`): check embedded HFS+ volume signature at +124.
            let emb_sig = be16(&hdr, 124);
            if emb_sig != 0x482B && emb_sig != 0x4858 {
                return None;
            }
            let al_blk_size = u64::from(be32(&hdr, 20));
            let al_blk_start = u64::from(be16(&hdr, 28)) * 512;
            let emb_start_blk = u64::from(be16(&hdr, 126));
            vol_base = fs_offset
                .saturating_add(al_blk_start)
                .saturating_add(emb_start_blk.saturating_mul(al_blk_size));
            if vol_base.saturating_add(1536) > total {
                return None;
            }
            image.read_exact(vol_base + 1024, &mut hdr).ok()?;
        }

        let sig = be16(&hdr, 0);
        if sig != 0x482B && sig != 0x4858 {
            return None;
        }
        let is_hfsx = sig == 0x4858;
        let version = be16(&hdr, 2);
        if version != 4 && version != 5 {
            return None;
        }
        let block_size = u64::from(be32(&hdr, 40));
        let total_blocks = u64::from(be32(&hdr, 44));
        if block_size < 512 || !block_size.is_power_of_two() || total_blocks == 0 {
            return None;
        }
        let extents_fork = HfsFork::parse(&hdr[192..272]);
        let catalog_fork = HfsFork::parse(&hdr[272..352]);
        if catalog_fork.logical_size < 512 || catalog_fork.extents.is_empty() {
            return None;
        }

        let mut vol = Self {
            fs_offset,
            vol_base,
            block_size,
            total_blocks,
            is_hfsx,
            catalog_fork,
            extents_fork,
            entries_by_cnid: HashMap::new(),
        };

        let overflow = vol.load_extents_overflow(image);
        vol.load_catalog(image, &overflow)?;
        Some(vol)
    }

    fn read_fork_bytes(
        &self,
        image: &DiskImageBackend,
        extents: &[HfsExtent],
        fork_size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> io::Result<()> {
        if offset >= fork_size {
            buf.fill(0);
            return Ok(());
        }
        let mut remaining = buf.len();
        let mut dst_pos = 0usize;
        let mut logical_cur = 0u64;
        for ext in extents {
            let ext_bytes = u64::from(ext.block_count).saturating_mul(self.block_size);
            let ext_end = logical_cur.saturating_add(ext_bytes);
            if offset + (dst_pos as u64) < ext_end {
                let in_ext = (offset + dst_pos as u64).saturating_sub(logical_cur);
                let avail = (ext_bytes - in_ext)
                    .min(fork_size.saturating_sub(offset + dst_pos as u64))
                    .min(remaining as u64) as usize;
                if avail > 0 {
                    let disk_off = self
                        .vol_base
                        .saturating_add(u64::from(ext.start_block).saturating_mul(self.block_size))
                        .saturating_add(in_ext);
                    image.read_exact(disk_off, &mut buf[dst_pos..dst_pos + avail])?;
                    dst_pos += avail;
                    remaining -= avail;
                    if remaining == 0 {
                        return Ok(());
                    }
                }
            }
            logical_cur = ext_end;
        }
        if remaining > 0 {
            buf[dst_pos..].fill(0);
        }
        Ok(())
    }

    fn load_extents_overflow(&self, image: &DiskImageBackend) -> HashMap<u32, Vec<(u32, HfsExtent)>> {
        let mut map: HashMap<u32, Vec<(u32, HfsExtent)>> = HashMap::new();
        if self.extents_fork.logical_size < 512 || self.extents_fork.extents.is_empty() {
            return map;
        }
        let mut hdr_node = [0u8; 512];
        if self
            .read_fork_bytes(
                image,
                &self.extents_fork.extents,
                self.extents_fork.logical_size,
                0,
                &mut hdr_node,
            )
            .is_err()
        {
            return map;
        }
        if hdr_node[8] != 1 {
            return map;
        }
        let node_size = usize::from(be16(&hdr_node, 32));
        if node_size < 512 || !node_size.is_power_of_two() || node_size > 65536 {
            return map;
        }
        let mut cur_node = be32(&hdr_node, 24);
        let mut seen = std::collections::HashSet::new();
        let mut node_buf = vec![0u8; node_size];
        while cur_node != 0 && seen.len() < MAX_BTREE_NODES && seen.insert(cur_node) {
            let node_off = u64::from(cur_node).saturating_mul(node_size as u64);
            if node_off + node_size as u64 > self.extents_fork.logical_size {
                break;
            }
            if self
                .read_fork_bytes(
                    image,
                    &self.extents_fork.extents,
                    self.extents_fork.logical_size,
                    node_off,
                    &mut node_buf,
                )
                .is_err()
            {
                break;
            }
            let next_node = be32(&node_buf, 0);
            let kind = node_buf[8];
            let num_recs = usize::from(be16(&node_buf, 10));
            if kind == 0xFF {
                for r in 0..num_recs {
                    let ptr_off = node_size.saturating_sub((r + 1) * 2);
                    if ptr_off + 2 > node_size {
                        break;
                    }
                    let rec_off = usize::from(be16(&node_buf, ptr_off));
                    if rec_off + 12 + 64 > node_size {
                        continue;
                    }
                    let key_len = usize::from(be16(&node_buf, rec_off));
                    if key_len != 10 {
                        continue;
                    }
                    let fork_type = node_buf[rec_off + 2];
                    if fork_type != 0 {
                        // Data fork only
                        continue;
                    }
                    let cnid = be32(&node_buf, rec_off + 4);
                    let start_blk_idx = be32(&node_buf, rec_off + 8);
                    let data_off = rec_off + 2 + key_len;
                    for e in 0..8 {
                        let sb = be32(&node_buf, data_off + e * 8);
                        let bc = be32(&node_buf, data_off + e * 8 + 4);
                        if bc > 0 {
                            map.entry(cnid).or_default().push((
                                start_blk_idx,
                                HfsExtent {
                                    start_block: sb,
                                    block_count: bc,
                                },
                            ));
                        }
                    }
                }
            }
            cur_node = next_node;
        }
        for v in map.values_mut() {
            v.sort_by_key(|(start_idx, _)| *start_idx);
        }
        map
    }

    fn load_catalog(
        &mut self,
        image: &DiskImageBackend,
        overflow: &HashMap<u32, Vec<(u32, HfsExtent)>>,
    ) -> Option<()> {
        let mut hdr_node = [0u8; 512];
        self.read_fork_bytes(
            image,
            &self.catalog_fork.extents,
            self.catalog_fork.logical_size,
            0,
            &mut hdr_node,
        )
        .ok()?;
        if hdr_node[8] != 1 {
            return None;
        }
        let node_size = usize::from(be16(&hdr_node, 32));
        if node_size < 512 || !node_size.is_power_of_two() || node_size > 65536 {
            return None;
        }
        let mut cur_node = be32(&hdr_node, 24);
        let mut seen = std::collections::HashSet::new();
        let mut node_buf = vec![0u8; node_size];

        while cur_node != 0 && seen.len() < MAX_BTREE_NODES && seen.insert(cur_node) {
            let node_off = u64::from(cur_node).saturating_mul(node_size as u64);
            if node_off + node_size as u64 > self.catalog_fork.logical_size {
                break;
            }
            if self
                .read_fork_bytes(
                    image,
                    &self.catalog_fork.extents,
                    self.catalog_fork.logical_size,
                    node_off,
                    &mut node_buf,
                )
                .is_err()
            {
                break;
            }
            let next_node = be32(&node_buf, 0);
            let kind = node_buf[8];
            let num_recs = usize::from(be16(&node_buf, 10));
            if kind == 0xFF {
                for r in 0..num_recs {
                    let ptr_off = node_size.saturating_sub((r + 1) * 2);
                    if ptr_off + 2 > node_size {
                        break;
                    }
                    let rec_off = usize::from(be16(&node_buf, ptr_off));
                    if rec_off + 10 > node_size {
                        continue;
                    }
                    let key_len = usize::from(be16(&node_buf, rec_off));
                    if key_len < 6 || rec_off + 2 + key_len + 88 > node_size {
                        continue;
                    }
                    let parent_cnid = be32(&node_buf, rec_off + 2);
                    let name_chars = usize::from(be16(&node_buf, rec_off + 6));
                    if 6 + name_chars * 2 > key_len {
                        continue;
                    }
                    let u16s: Vec<u16> = (0..name_chars)
                        .map(|i| be16(&node_buf, rec_off + 8 + i * 2))
                        .collect();
                    let name = String::from_utf16_lossy(&u16s).replace('/', ":");
                    let val_off = rec_off + 2 + key_len;
                    let rec_type = be16(&node_buf, val_off);

                    match rec_type {
                        // kHFSPlusFolderRecord
                        0x0001 if val_off + 88 <= node_size => {
                            let cnid = be32(&node_buf, val_off + 8);
                            let crtime = hfs_time(be32(&node_buf, val_off + 12));
                            let mtime = hfs_time(be32(&node_buf, val_off + 16));
                            let atime = hfs_time(be32(&node_buf, val_off + 24));
                            let uid = i64::from(be32(&node_buf, val_off + 32));
                            let gid = i64::from(be32(&node_buf, val_off + 36));
                            let mode = i64::from(be16(&node_buf, val_off + 42));
                            self.entries_by_cnid.insert(
                                cnid,
                                HfsCatalogEntry {
                                    cnid,
                                    parent_cnid,
                                    name,
                                    is_dir: true,
                                    is_symlink: false,
                                    size: 0,
                                    mode: if mode == 0 { 0o040755 } else { mode },
                                    uid: Some(uid),
                                    gid: Some(gid),
                                    crtime,
                                    mtime,
                                    atime,
                                    extents: Vec::new(),
                                },
                            );
                        }
                        // kHFSPlusFileRecord
                        0x0002 if val_off + 248 <= node_size => {
                            let cnid = be32(&node_buf, val_off + 8);
                            let crtime = hfs_time(be32(&node_buf, val_off + 12));
                            let mtime = hfs_time(be32(&node_buf, val_off + 16));
                            let atime = hfs_time(be32(&node_buf, val_off + 24));
                            let uid = i64::from(be32(&node_buf, val_off + 32));
                            let gid = i64::from(be32(&node_buf, val_off + 36));
                            let mode = i64::from(be16(&node_buf, val_off + 42));
                            let is_symlink = (mode & 0o170000) == 0o120000;
                            let mut fork = HfsFork::parse(&node_buf[val_off + 88..val_off + 168]);
                            if let Some(extra) = overflow.get(&cnid) {
                                for (_, ext) in extra {
                                    fork.extents.push(*ext);
                                }
                            }
                            self.entries_by_cnid.insert(
                                cnid,
                                HfsCatalogEntry {
                                    cnid,
                                    parent_cnid,
                                    name,
                                    is_dir: false,
                                    is_symlink,
                                    size: fork.logical_size,
                                    mode: if mode == 0 { 0o100644 } else { mode },
                                    uid: Some(uid),
                                    gid: Some(gid),
                                    crtime,
                                    mtime,
                                    atime,
                                    extents: fork.extents,
                                },
                            );
                        }
                        _ => {}
                    }
                }
            }
            cur_node = next_node;
        }
        (!self.entries_by_cnid.is_empty()).then_some(())
    }

    pub(crate) fn catalog_into(
        &self,
        _image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let fs_obj_id = builder.alloc_obj_id();
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_HFSPLUS,
            block_size: self.block_size,
            block_count: self.total_blocks,
            root_inum: i64::from(HFS_ROOT_CNID),
            first_inum: 1,
            last_inum: self
                .entries_by_cnid
                .keys()
                .copied()
                .max()
                .map(i64::from)
                .unwrap_or(2),
            label: if self.is_hfsx {
                "HFSX".to_owned()
            } else {
                "HFS+".to_owned()
            },
        });

        let root_obj_id = builder.alloc_obj_id();
        builder.files.push(CatalogFileRow {
            obj_id: root_obj_id,
            parent_obj_id: fs_obj_id,
            fs_obj_id,
            data_source_obj_id: builder.image_obj_id,
            db_type: FILE_DB_TYPE_FS,
            attr_type: None,
            attr_id: None,
            name: b"/".to_vec(),
            meta_addr: i64::from(HFS_ROOT_CNID),
            meta_seq: 0,
            dir_type: DIR_TYPE_DIR,
            meta_type: META_TYPE_DIR,
            dir_flags: FLAG_ALLOC,
            meta_flags: FLAG_ALLOC,
            size: 0,
            ctime: None,
            crtime: None,
            atime: None,
            mtime: None,
            mode: 0o040755,
            uid: Some(0),
            gid: Some(0),
            parent_path: b"/".to_vec(),
            extension: String::new(),
            has_layout: false,
        });

        // Group children by parent_cnid and BFS from root CNID 2.
        let mut by_parent: HashMap<u32, Vec<&HfsCatalogEntry>> = HashMap::new();
        for e in self.entries_by_cnid.values() {
            if e.cnid == HFS_ROOT_CNID {
                continue;
            }
            by_parent.entry(e.parent_cnid).or_default().push(e);
        }

        let mut cnid_to_obj = HashMap::<u32, i64>::new();
        cnid_to_obj.insert(HFS_ROOT_CNID, root_obj_id);
        let mut queue = std::collections::VecDeque::new();
        queue.push_back((HFS_ROOT_CNID, "/".to_owned()));
        let mut visited = std::collections::HashSet::new();
        visited.insert(HFS_ROOT_CNID);
        let mut added = 1usize;

        while let Some((dir_cnid, parent_path)) = queue.pop_front() {
            let parent_obj = cnid_to_obj
                .get(&dir_cnid)
                .copied()
                .unwrap_or(root_obj_id);
            let Some(kids) = by_parent.get(&dir_cnid) else {
                continue;
            };
            let mut sorted = kids.clone();
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            for e in sorted {
                if e.name.is_empty() {
                    continue;
                }
                let obj_id = builder.alloc_obj_id();
                cnid_to_obj.insert(e.cnid, obj_id);
                let (dir_type, meta_type) = if e.is_dir {
                    (DIR_TYPE_DIR, META_TYPE_DIR)
                } else if e.is_symlink {
                    (DIR_TYPE_LNK, META_TYPE_LNK)
                } else {
                    (DIR_TYPE_REG, META_TYPE_REG)
                };
                let ext = if e.is_dir {
                    String::new()
                } else {
                    e.name
                        .rsplit_once('.')
                        .map(|(_, s)| s.to_ascii_lowercase())
                        .unwrap_or_default()
                };
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: parent_obj,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: e.name.as_bytes().to_vec(),
                    meta_addr: i64::from(e.cnid),
                    meta_seq: 0,
                    dir_type,
                    meta_type,
                    dir_flags: FLAG_ALLOC,
                    meta_flags: FLAG_ALLOC,
                    size: e.size as i64,
                    ctime: e.mtime,
                    crtime: e.crtime,
                    atime: e.atime,
                    mtime: e.mtime,
                    mode: e.mode,
                    uid: e.uid,
                    gid: e.gid,
                    parent_path: parent_path.as_bytes().to_vec(),
                    extension: ext,
                    has_layout: false,
                });
                added += 1;
                if e.is_dir && visited.insert(e.cnid) {
                    queue.push_back((e.cnid, format!("{parent_path}{}/", e.name)));
                }
            }
        }
        added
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
        let Ok(cnid) = u32::try_from(meta_addr) else {
            return Ok(false);
        };
        let Some(entry) = self.entries_by_cnid.get(&cnid) else {
            return Ok(false);
        };
        let size = expected_size.min(entry.size);
        if offset >= size {
            return Ok(true);
        }
        let mut to_read = length.min(size - offset);
        let mut cur = offset;
        let mut chunk = vec![0u8; 65536];
        while to_read > 0 {
            let n = to_read.min(chunk.len() as u64) as usize;
            self.read_fork_bytes(image, &entry.extents, size, cur, &mut chunk[..n])?;
            writer.write_all(&chunk[..n])?;
            cur += n as u64;
            to_read -= n as u64;
        }
        Ok(true)
    }
}

fn hfs_time(raw: u32) -> Option<i64> {
    if raw == 0 {
        return None;
    }
    Some(i64::from(raw) - HFS_EPOCH_DELTA)
}
