//! Pure-Rust read-only XFS (v4 & v5) filesystem cataloger and direct in-process
//! random-access reader (`DirectXfsVolume`).

use std::collections::HashSet;
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FILE_DB_TYPE_VIRTUAL_DIR, FLAG_ALLOC, FLAG_UNALLOC, FS_TYPE_XFS, META_TYPE_DIR, META_TYPE_LNK,
    META_TYPE_REG, META_TYPE_VIRT, NativeCatalogBuilder, extract_extension,
};

const XFS_SB_MAGIC: &[u8; 4] = b"XFSB";
const XFS_DINODE_MAGIC: &[u8; 2] = b"IN";

const XFS_DINODE_FMT_LOCAL: u8 = 1;
const XFS_DINODE_FMT_EXTENTS: u8 = 2;
const XFS_DINODE_FMT_BTREE: u8 = 3;

const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
const S_IFLNK: u16 = 0xA000;

const MAX_DIR_DEPTH: usize = 128;
const MAX_CATALOG_ENTRIES: usize = 2_000_000;
const MAX_BTREE_DEPTH: usize = 8;

#[inline]
fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
#[inline]
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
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

#[derive(Debug, Clone)]
pub(crate) struct DirectXfsVolume {
    fs_offset: u64,
    block_size: u64,
    dblocks: u64,
    agblocks: u64,
    agcount: u32,
    sector_size: u64,
    rootino: u64,
    inode_size: usize,
    inopblog: u8,
    agblklog: u8,
    dir_block_size: u64,
    has_ftype: bool,
    is_v5: bool,
    label: String,
}

#[derive(Debug, Clone)]
struct XfsExtent {
    logical_block: u64,
    phys_block: Option<u64>, // None = unwritten/sparse zeros
    block_count: u64,
}

#[derive(Debug, Clone)]
struct XfsInode {
    mode: u16,
    format: u8,
    uid: u32,
    gid: u32,
    size: u64,
    atime: i64,
    mtime: i64,
    ctime: i64,
    crtime: Option<i64>,
    nextents: u32,
    data_fork: Vec<u8>,
}

impl XfsInode {
    fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }
    fn is_lnk(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }
}

impl DirectXfsVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut sb = [0u8; 512];
        image.read_exact(fs_offset, &mut sb).ok()?;
        if &sb[0..4] != XFS_SB_MAGIC {
            return None;
        }
        let block_size = be32(&sb, 4) as u64;
        if !(512..=65536).contains(&block_size) || !block_size.is_power_of_two() {
            return None;
        }
        let dblocks = be64(&sb, 8);
        let rootino = be64(&sb, 56);
        let agblocks = be32(&sb, 84) as u64;
        let agcount = be32(&sb, 88);
        let versionnum = be16(&sb, 100);
        let sector_size = u64::from(be16(&sb, 102)).max(512);
        let inode_size = be16(&sb, 104) as usize;
        let inopblog = sb[123];
        let agblklog = sb[124];
        let dirblklog = sb[192];
        if dblocks == 0
            || agblocks == 0
            || agcount == 0
            || agcount > 1_000_000
            || !(256..=2048).contains(&inode_size)
            || !inode_size.is_power_of_two()
            || agblklog > 48
            || inopblog > 16
            || dirblklog > 8
        {
            return None;
        }
        let is_v5 = (versionnum & 0x000F) == 5;
        let features2 = be32(&sb, 200);
        // XFS v5 always includes ftype in directory entries; v4 uses SB_FEATURES2_FTYPE (0x200).
        let has_ftype = is_v5 || (features2 & 0x0200) != 0;
        let dir_block_size = block_size.checked_shl(u32::from(dirblklog))?;
        let label = String::from_utf8_lossy(
            sb[108..120].split(|&b| b == 0).next().unwrap_or(&[]),
        )
        .trim()
        .to_owned();

        let vol = Self {
            fs_offset,
            block_size,
            dblocks,
            agblocks,
            agcount,
            sector_size,
            rootino,
            inode_size,
            inopblog,
            agblklog,
            dir_block_size,
            has_ftype,
            is_v5,
            label,
        };
        // Sanity check: root inode must parse as a directory.
        let root = vol.read_inode(image, rootino)?;
        if !root.is_dir() {
            return None;
        }
        Some(vol)
    }

    #[inline]
    fn fsbno_to_phys_block(&self, fsbno: u64) -> Option<u64> {
        let ag = fsbno >> self.agblklog;
        let agbno = fsbno & ((1u64 << self.agblklog) - 1);
        if ag >= u64::from(self.agcount) || agbno >= self.agblocks {
            return None;
        }
        ag.checked_mul(self.agblocks)?.checked_add(agbno)
    }

    #[inline]
    fn ino_to_byte_offset(&self, ino: u64) -> Option<u64> {
        let shift = u32::from(self.agblklog) + u32::from(self.inopblog);
        if shift >= 64 {
            return None;
        }
        let ag = ino >> shift;
        let agbno = (ino >> self.inopblog) & ((1u64 << self.agblklog) - 1);
        let ino_in_blk = ino & ((1u64 << self.inopblog) - 1);
        if ag >= u64::from(self.agcount) || agbno >= self.agblocks {
            return None;
        }
        let phys_blk = ag.checked_mul(self.agblocks)?.checked_add(agbno)?;
        self.fs_offset
            .checked_add(phys_blk.checked_mul(self.block_size)?)?
            .checked_add(ino_in_blk.checked_mul(self.inode_size as u64)?)
    }

    fn read_inode(&self, image: &DiskImageBackend, ino: u64) -> Option<XfsInode> {
        let off = self.ino_to_byte_offset(ino)?;
        let mut raw = vec![0u8; self.inode_size];
        image.read_exact(off, &mut raw).ok()?;
        if &raw[0..2] != XFS_DINODE_MAGIC {
            return None;
        }
        let mode = be16(&raw, 2);
        let version = raw[4];
        let format = raw[5];
        let uid = be32(&raw, 8);
        let gid = be32(&raw, 12);
        let atime = be32(&raw, 32) as i32 as i64;
        let mtime = be32(&raw, 40) as i32 as i64;
        let ctime = be32(&raw, 48) as i32 as i64;
        let size = be64(&raw, 56);
        let nextents = be32(&raw, 76);
        let forkoff = raw[82] as usize;
        let core_len = if version >= 3 { 176 } else { 100 };
        if core_len > raw.len() {
            return None;
        }
        let crtime = if version >= 3 && raw.len() >= 152 {
            let secs = be32(&raw, 144) as i32 as i64;
            (secs > 0).then_some(secs)
        } else {
            None
        };
        let fork_end = if forkoff > 0 {
            (core_len + forkoff * 8).min(raw.len())
        } else {
            raw.len()
        };
        let data_fork = raw[core_len..fork_end].to_vec();
        Some(XfsInode {
            mode,
            format,
            uid,
            gid,
            size,
            atime,
            mtime,
            ctime,
            crtime,
            nextents,
            data_fork,
        })
    }

    fn decode_extent_rec(&self, rec: &[u8]) -> Option<XfsExtent> {
        if rec.len() < 16 {
            return None;
        }
        let hi = be64(rec, 0);
        let lo = be64(rec, 8);
        let unwritten = (hi >> 63) != 0;
        let logical_block = (hi >> 9) & ((1u64 << 54) - 1);
        let fsbno = ((hi & 0x1ff) << 43) | (lo >> 21);
        let block_count = lo & ((1u64 << 21) - 1);
        if block_count == 0 {
            return None;
        }
        let phys_block = if unwritten {
            None
        } else {
            self.fsbno_to_phys_block(fsbno)
        };
        Some(XfsExtent {
            logical_block,
            phys_block,
            block_count,
        })
    }

    fn collect_extents(&self, image: &DiskImageBackend, inode: &XfsInode) -> Vec<XfsExtent> {
        match inode.format {
            XFS_DINODE_FMT_EXTENTS => {
                let count = (inode.nextents as usize).min(inode.data_fork.len() / 16);
                let mut out = Vec::with_capacity(count);
                for i in 0..count {
                    if let Some(ext) = self.decode_extent_rec(&inode.data_fork[i * 16..i * 16 + 16])
                    {
                        out.push(ext);
                    }
                }
                out
            }
            XFS_DINODE_FMT_BTREE => {
                let mut out = Vec::new();
                if inode.data_fork.len() < 4 {
                    return out;
                }
                let level = be16(&inode.data_fork, 0);
                let numrecs = be16(&inode.data_fork, 2) as usize;
                let max_pairs = inode.data_fork.len().saturating_sub(4) / 16;
                let ptrs_off = 4 + max_pairs * 8;
                let count = numrecs.min(max_pairs);
                if level == 0 {
                    for i in 0..count {
                        let off = 4 + i * 16;
                        if off + 16 <= inode.data_fork.len()
                            && let Some(ext) = self.decode_extent_rec(&inode.data_fork[off..off + 16])
                        {
                            out.push(ext);
                        }
                    }
                } else {
                    let mut visited = HashSet::new();
                    for i in 0..count {
                        let poff = ptrs_off + i * 8;
                        if poff + 8 <= inode.data_fork.len() {
                            let child_fsbno = be64(&inode.data_fork, poff);
                            self.walk_bmbt_node(
                                image,
                                child_fsbno,
                                0,
                                &mut visited,
                                &mut out,
                            );
                        }
                    }
                }
                out.sort_by_key(|e| e.logical_block);
                out
            }
            _ => Vec::new(),
        }
    }

    fn walk_bmbt_node(
        &self,
        image: &DiskImageBackend,
        fsbno: u64,
        depth: usize,
        visited: &mut HashSet<u64>,
        out: &mut Vec<XfsExtent>,
    ) {
        if depth >= MAX_BTREE_DEPTH || out.len() >= 250_000 || !visited.insert(fsbno) {
            return;
        }
        let Some(phys) = self.fsbno_to_phys_block(fsbno) else {
            return;
        };
        let Some(byte_off) = self.fs_offset.checked_add(phys * self.block_size) else {
            return;
        };
        let mut blk = vec![0u8; self.block_size as usize];
        if image.read_exact(byte_off, &mut blk).is_err() || blk.len() < 72 {
            return;
        }
        let magic = &blk[0..4];
        let hdr_len = if magic == b"BMA3" {
            72
        } else if magic == b"BMAP" {
            24
        } else {
            return;
        };
        let level = be16(&blk, 4);
        let numrecs = be16(&blk, 6) as usize;
        if level == 0 {
            let max_recs = (blk.len() - hdr_len) / 16;
            for i in 0..numrecs.min(max_recs) {
                let off = hdr_len + i * 16;
                if let Some(ext) = self.decode_extent_rec(&blk[off..off + 16]) {
                    out.push(ext);
                }
            }
        } else {
            let max_pairs = (blk.len() - hdr_len) / 16;
            let ptrs_off = hdr_len + max_pairs * 8;
            for i in 0..numrecs.min(max_pairs) {
                let poff = ptrs_off + i * 8;
                if poff + 8 <= blk.len() {
                    let child = be64(&blk, poff);
                    self.walk_bmbt_node(image, child, depth + 1, visited, out);
                }
            }
        }
    }

    fn read_dir_entries(
        &self,
        image: &DiskImageBackend,
        inode: &XfsInode,
    ) -> Vec<(String, u64)> {
        let mut entries = Vec::new();
        if inode.format == XFS_DINODE_FMT_LOCAL {
            let df = &inode.data_fork;
            if df.len() < 6 {
                return entries;
            }
            let count = df[0] as usize;
            let i8count = df[1] as usize;
            let use_i8 = i8count > 0;
            let ino_bytes = if use_i8 { 8 } else { 4 };
            let mut pos = 2 + ino_bytes; // skip count, i8count, parent ino
            let total = if use_i8 { i8count } else { count };
            for _ in 0..total {
                if pos + 3 > df.len() {
                    break;
                }
                let namelen = df[pos] as usize;
                // 1 byte namelen + 2 bytes offset + namelen bytes name + optional 1 byte ftype + ino_bytes
                let name_start = pos + 3;
                let name_end = name_start + namelen;
                let ftype_pad = usize::from(self.has_ftype);
                let ino_start = name_end + ftype_pad;
                let ino_end = ino_start + ino_bytes;
                if ino_end > df.len() {
                    break;
                }
                let name = String::from_utf8_lossy(&df[name_start..name_end]).into_owned();
                let child_ino = if use_i8 {
                    be64(df, ino_start)
                } else {
                    u64::from(be32(df, ino_start))
                };
                if !name.is_empty() && name != "." && name != ".." {
                    entries.push((name, child_ino));
                }
                pos = ino_end;
            }
            return entries;
        }

        // Block, Leaf, or Node directory: scan all data extents (logical offset < 32 GiB leaf partition).
        let leaf_start_blk = (32u64 * 1024 * 1024 * 1024) / self.block_size;
        let extents = self.collect_extents(image, inode);
        let dir_blk_in_fsblks = (self.dir_block_size / self.block_size).max(1);
        let mut blk_buf = vec![0u8; self.dir_block_size as usize];

        for ext in extents {
            if ext.logical_block >= leaf_start_blk {
                continue;
            }
            let Some(phys_start) = ext.phys_block else {
                continue;
            };
            let num_dir_blks = ext.block_count / dir_blk_in_fsblks;
            for db in 0..num_dir_blks.min(4096) {
                let phys_blk = phys_start + db * dir_blk_in_fsblks;
                let Some(byte_off) = self.fs_offset.checked_add(phys_blk * self.block_size) else {
                    continue;
                };
                if image.read_exact(byte_off, &mut blk_buf).is_err() {
                    continue;
                }
                self.parse_dir_data_block(&blk_buf, &mut entries);
            }
        }
        entries
    }

    fn parse_dir_data_block(&self, blk: &[u8], entries: &mut Vec<(String, u64)>) {
        if blk.len() < 64 {
            return;
        }
        let magic = &blk[0..4];
        let (hdr_len, is_single_block) = match magic {
            b"X2D2" | b"XD2B" => (16usize, true),
            b"XD2D" => (16usize, false),
            b"XDB3" | b"X3D2" | b"X3DB" => (64usize, true),
            b"XDD3" | b"X3DD" => (64usize, false),
            _ => return,
        };
        let end = if is_single_block && blk.len() >= 16 {
            let tail_count = be32(blk, blk.len() - 8) as usize;
            let leaf_bytes = tail_count.saturating_mul(8).saturating_add(8);
            blk.len().saturating_sub(leaf_bytes).max(hdr_len)
        } else {
            blk.len()
        };

        let mut pos = hdr_len;
        while pos + 8 <= end {
            let freetag = be16(blk, pos);
            if freetag == 0xFFFF {
                let len = be16(blk, pos + 2) as usize;
                if len < 4 {
                    break;
                }
                pos += len;
                continue;
            }
            if pos + 10 > end {
                break;
            }
            let child_ino = be64(blk, pos);
            let namelen = blk[pos + 8] as usize;
            let name_start = pos + 9;
            let name_end = name_start + namelen;
            if name_end > end {
                break;
            }
            let name = String::from_utf8_lossy(&blk[name_start..name_end]).into_owned();
            if child_ino != 0 && !name.is_empty() && name != "." && name != ".." {
                entries.push((name, child_ino));
            }
            // Entry size: 8 (ino) + 1 (namelen) + namelen + optional 1 (ftype) + 2 (tag), rounded up to 8.
            let raw_len = 9 + namelen + usize::from(self.has_ftype) + 2;
            let step = (raw_len + 7) & !7;
            if step == 0 {
                break;
            }
            pos += step;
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
            fs_type: FS_TYPE_XFS,
            block_size: self.block_size,
            block_count: self.dblocks,
            root_inum: self.rootino as i64,
            first_inum: 1,
            last_inum: i64::MAX,
            label: if self.label.is_empty() {
                if self.is_v5 { "XFS v5" } else { "XFS" }.into()
            } else {
                self.label.clone()
            },
        });

        let root_obj_id = builder.alloc_obj_id();
        let mut emitted = 0usize;
        let mut visited_dirs: HashSet<u64> = HashSet::new();
        let mut seen_inodes: HashSet<u64> = HashSet::new();
        visited_dirs.insert(self.rootino);
        seen_inodes.insert(self.rootino);
        let mut queue: Vec<(u64, i64, String, usize)> =
            vec![(self.rootino, root_obj_id, String::new(), 0)];

        while let Some((dir_ino, dir_obj_id, dir_path, depth)) = queue.pop() {
            if depth >= MAX_DIR_DEPTH || emitted >= MAX_CATALOG_ENTRIES {
                continue;
            }
            let Some(dir_inode) = self.read_inode(image, dir_ino) else {
                continue;
            };
            let children = self.read_dir_entries(image, &dir_inode);
            for (name, child_ino) in children {
                if emitted >= MAX_CATALOG_ENTRIES {
                    break;
                }
                seen_inodes.insert(child_ino);
                let Some(child) = self.read_inode(image, child_ino) else {
                    continue;
                };
                let is_dir = child.is_dir();
                let is_lnk = child.is_lnk();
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
                    meta_addr: child_ino as i64,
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
                    size: if is_dir { 0 } else { child.size as i64 },
                    ctime: (child.ctime > 0).then_some(child.ctime),
                    crtime: child.crtime,
                    atime: (child.atime > 0).then_some(child.atime),
                    mtime: (child.mtime > 0).then_some(child.mtime),
                    mode: i64::from(child.mode),
                    uid: Some(i64::from(child.uid)),
                    gid: Some(i64::from(child.gid)),
                    parent_path: parent_path.into_bytes(),
                    extension,
                    has_layout: false,
                });
                emitted += 1;

                if is_dir && visited_dirs.insert(child_ino) {
                    let next_path = if dir_path.is_empty() {
                        format!("/{name}")
                    } else {
                        format!("{dir_path}/{name}")
                    };
                    queue.push((child_ino, obj_id, next_path, depth + 1));
                }
            }
        }
        // Enumerate unlinked/deleted orphan regular inodes via each AG's AGI inode B-tree.
        emitted += self.catalog_orphan_inodes(image, fs_obj_id, root_obj_id, &seen_inodes, builder);
        emitted
    }

    fn catalog_orphan_inodes(
        &self,
        image: &DiskImageBackend,
        fs_obj_id: i64,
        root_obj_id: i64,
        seen_inodes: &HashSet<u64>,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        const MAX_ORPHANS: usize = 32_768;
        let mut orphan_dir_obj_id: Option<i64> = None;
        let mut emitted = 0usize;
        let mut agi = [0u8; 512];
        let ino_shift = u32::from(self.agblklog) + u32::from(self.inopblog);

        for agno in 0..self.agcount.min(4096) {
            if emitted >= MAX_ORPHANS {
                break;
            }
            let ag_base = self
                .fs_offset
                .saturating_add(u64::from(agno) * self.agblocks * self.block_size);
            // XFS AGI header sits at sector 2 of each Allocation Group.
            let agi_off = ag_base.saturating_add(2 * self.sector_size);
            if image.read_exact(agi_off, &mut agi).is_err() || &agi[0..4] != b"XAGI" {
                continue;
            }
            let root_blk = be32(&agi, 20) as u64;
            let mut chunks = Vec::new();
            let mut visited = HashSet::new();
            self.walk_inobt_node(image, agno, root_blk, 0, &mut visited, &mut chunks);

            for (start_ag_ino, free_mask) in chunks {
                for bit in 0..64u64 {
                    if emitted >= MAX_ORPHANS {
                        break;
                    }
                    // Check freed inodes (free_mask bit == 1) and any unseen allocated inodes.
                    let ag_ino = u64::from(start_ag_ino) + bit;
                    let full_ino = (u64::from(agno) << ino_shift) | ag_ino;
                    if seen_inodes.contains(&full_ino) {
                        continue;
                    }
                    let is_free_bit = (free_mask >> bit) & 1 != 0;
                    let Some(inode) = self.read_inode(image, full_ino) else {
                        continue;
                    };
                    let has_data = inode.size > 0
                        && (inode.nextents > 0
                            || (inode.format == XFS_DINODE_FMT_LOCAL
                                && !inode.data_fork.is_empty()));
                    if !has_data || inode.is_dir() {
                        continue;
                    }
                    // Only surface genuinely unlinked/deleted or freed regular files.
                    if !is_free_bit && inode.mode != 0 && (inode.mode & S_IFMT) != 0x8000 {
                        continue;
                    }
                    let dir_id = *orphan_dir_obj_id.get_or_insert_with(|| {
                        let id = builder.alloc_obj_id();
                        builder.files.push(CatalogFileRow {
                            obj_id: id,
                            parent_obj_id: root_obj_id,
                            fs_obj_id,
                            data_source_obj_id: builder.image_obj_id,
                            db_type: FILE_DB_TYPE_VIRTUAL_DIR,
                            attr_type: None,
                            attr_id: None,
                            name: b"$OrphanFiles".to_vec(),
                            meta_addr: 0,
                            meta_seq: 0,
                            dir_type: DIR_TYPE_DIR,
                            meta_type: META_TYPE_VIRT,
                            dir_flags: FLAG_ALLOC,
                            meta_flags: FLAG_ALLOC,
                            size: 0,
                            ctime: None,
                            crtime: None,
                            atime: None,
                            mtime: None,
                            mode: 0o040555,
                            uid: Some(0),
                            gid: Some(0),
                            parent_path: b"/".to_vec(),
                            extension: String::new(),
                            has_layout: false,
                        });
                        id
                    });
                    let obj_id = builder.alloc_obj_id();
                    let name = format!("OrphanFile-{full_ino}");
                    builder.files.push(CatalogFileRow {
                        obj_id,
                        parent_obj_id: dir_id,
                        fs_obj_id,
                        data_source_obj_id: builder.image_obj_id,
                        db_type: FILE_DB_TYPE_FS,
                        attr_type: None,
                        attr_id: None,
                        name: name.into_bytes(),
                        meta_addr: full_ino as i64,
                        meta_seq: 0,
                        dir_type: DIR_TYPE_REG,
                        meta_type: META_TYPE_REG,
                        dir_flags: FLAG_UNALLOC,
                        meta_flags: FLAG_UNALLOC,
                        size: inode.size as i64,
                        ctime: (inode.ctime > 0).then_some(inode.ctime),
                        crtime: inode.crtime,
                        atime: (inode.atime > 0).then_some(inode.atime),
                        mtime: (inode.mtime > 0).then_some(inode.mtime),
                        mode: if inode.mode == 0 {
                            0o100644
                        } else {
                            i64::from(inode.mode)
                        },
                        uid: Some(i64::from(inode.uid)),
                        gid: Some(i64::from(inode.gid)),
                        parent_path: b"/$OrphanFiles/".to_vec(),
                        extension: String::new(),
                        has_layout: false,
                    });
                    emitted += 1;
                }
            }
        }
        emitted
    }

    fn walk_inobt_node(
        &self,
        image: &DiskImageBackend,
        agno: u32,
        agbno: u64,
        depth: usize,
        visited: &mut HashSet<u64>,
        out: &mut Vec<(u32, u64)>,
    ) {
        if depth >= MAX_BTREE_DEPTH || out.len() >= 16_384 || !visited.insert(agbno) {
            return;
        }
        let phys = u64::from(agno) * self.agblocks + agbno;
        let Some(byte_off) = self.fs_offset.checked_add(phys * self.block_size) else {
            return;
        };
        let mut blk = vec![0u8; self.block_size as usize];
        if image.read_exact(byte_off, &mut blk).is_err() || blk.len() < 56 {
            return;
        }
        let hdr_len = match &blk[0..4] {
            b"IAB3" => 56,
            b"IABT" => 16,
            _ => return,
        };
        let level = be16(&blk, 4);
        let numrecs = be16(&blk, 6) as usize;
        if level == 0 {
            let max_recs = (blk.len() - hdr_len) / 16;
            for i in 0..numrecs.min(max_recs) {
                let off = hdr_len + i * 16;
                let startino = be32(&blk, off);
                let free_mask = be64(&blk, off + 8);
                out.push((startino, free_mask));
            }
        } else {
            // Internal node: keys (4 bytes each) followed by pointers (4 bytes each).
            let max_ptrs = (blk.len() - hdr_len) / 8;
            let ptrs_off = hdr_len + max_ptrs * 4;
            for i in 0..numrecs.min(max_ptrs) {
                let poff = ptrs_off + i * 4;
                if poff + 4 <= blk.len() {
                    let child = u64::from(be32(&blk, poff));
                    self.walk_inobt_node(image, agno, child, depth + 1, visited, out);
                }
            }
        }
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
        let Some(inode) = self.read_inode(image, meta_addr) else {
            return Ok(false);
        };
        let file_size = inode.size.max(expected_size);
        let end = offset.saturating_add(length).min(file_size);
        if offset >= end {
            return Ok(true);
        }
        if inode.format == XFS_DINODE_FMT_LOCAL {
            let s = (offset as usize).min(inode.data_fork.len());
            let e = (end as usize).min(inode.data_fork.len());
            writer.write_all(&inode.data_fork[s..e])?;
            return Ok(true);
        }
        let extents = self.collect_extents(image, &inode);
        let zeros = [0u8; 65536];
        let mut buf = vec![0u8; 65536];
        let mut pos = offset;
        while pos < end {
            let lblock = pos / self.block_size;
            let in_block = pos % self.block_size;
            if let Some(ext) = extents
                .iter()
                .find(|e| lblock >= e.logical_block && lblock < e.logical_block + e.block_count)
            {
                let ext_end_byte = (ext.logical_block + ext.block_count) * self.block_size;
                let avail = (ext_end_byte - pos).min(end - pos);
                match ext.phys_block {
                    Some(phys_start) => {
                        let block_delta = lblock - ext.logical_block;
                        let mut phys_byte = self
                            .fs_offset
                            .saturating_add((phys_start + block_delta) * self.block_size)
                            .saturating_add(in_block);
                        let mut rem = avail;
                        while rem > 0 {
                            let n = (rem as usize).min(buf.len());
                            if phys_byte + n as u64 <= image.len() {
                                image.read_exact(phys_byte, &mut buf[..n])?;
                                writer.write_all(&buf[..n])?;
                            } else {
                                writer.write_all(&zeros[..n.min(zeros.len())])?;
                            }
                            phys_byte += n as u64;
                            rem -= n as u64;
                        }
                    }
                    None => {
                        let mut rem = avail;
                        while rem > 0 {
                            let n = (rem as usize).min(zeros.len());
                            writer.write_all(&zeros[..n])?;
                            rem -= n as u64;
                        }
                    }
                }
                pos += avail;
            } else {
                // Sparse hole until next extent or end
                let next_byte = extents
                    .iter()
                    .filter(|e| e.logical_block > lblock)
                    .map(|e| e.logical_block * self.block_size)
                    .min()
                    .unwrap_or(end)
                    .min(end);
                let mut rem = next_byte - pos;
                while rem > 0 {
                    let n = (rem as usize).min(zeros.len());
                    writer.write_all(&zeros[..n])?;
                    rem -= n as u64;
                }
                pos = next_byte;
            }
        }
        Ok(true)
    }
}
