//! Pure-Rust read-only BTRFS filesystem cataloger and in-process random-access
//! reader (`DirectBtrfsVolume`).
//!
//! Supports single-device BTRFS volumes (SINGLE / DUP / RAID0 / RAID1 stripe 0),
//! default `FS_TREE` plus subvolumes / snapshots, inline + regular + prealloc +
//! sparse (`NO_HOLES`) extents, and uncompressed + zlib-compressed extents.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read, Write};

use flate2::read::ZlibDecoder;

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FLAG_ALLOC, FS_TYPE_BTRFS, META_TYPE_DIR, META_TYPE_LNK, META_TYPE_REG, NativeCatalogBuilder,
    extract_extension,
};

const BTRFS_SUPERBLOCK_OFFSET: u64 = 0x10000;
const BTRFS_MAGIC: &[u8; 8] = b"_BHRfS_M";
const BTRFS_HEADER_LEN: usize = 101;
const BTRFS_KEY_LEN: usize = 17;
const BTRFS_KEY_PTR_LEN: usize = 33;
const BTRFS_ITEM_LEN: usize = 25;

const BTRFS_FS_TREE_OBJECTID: u64 = 5;
const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;
const BTRFS_LAST_FREE_OBJECTID: u64 = u64::MAX - 256;

const BTRFS_INODE_ITEM_KEY: u8 = 1;
const BTRFS_DIR_ITEM_KEY: u8 = 84;
const BTRFS_DIR_INDEX_KEY: u8 = 96;
const BTRFS_EXTENT_DATA_KEY: u8 = 108;
const BTRFS_ROOT_ITEM_KEY: u8 = 132;
const BTRFS_ROOT_REF_KEY: u8 = 156;
const BTRFS_CHUNK_ITEM_KEY: u8 = 228;

const BTRFS_FT_REG_FILE: u8 = 1;
const BTRFS_FT_DIR: u8 = 2;
const BTRFS_FT_SYMLINK: u8 = 7;

const BTRFS_EXTENT_INLINE: u8 = 0;
const BTRFS_EXTENT_REG: u8 = 1;
const BTRFS_EXTENT_PREALLOC: u8 = 2;

const BTRFS_COMPRESS_NONE: u8 = 0;
const BTRFS_COMPRESS_ZLIB: u8 = 1;

const MAX_BTREE_NODES: usize = 250_000;
const MAX_CATALOG_ENTRIES: usize = 2_000_000;
const MAX_DIR_DEPTH: usize = 128;
const MAX_SUBVOLS: usize = 256;
const MAX_DECOMPRESS_EXTENT: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct DiskKey {
    objectid: u64,
    ty: u8,
    offset: u64,
}

impl DiskKey {
    fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < BTRFS_KEY_LEN {
            return None;
        }
        Some(Self {
            objectid: u64::from_le_bytes(buf[0..8].try_into().ok()?),
            ty: buf[8],
            offset: u64::from_le_bytes(buf[9..17].try_into().ok()?),
        })
    }
}

#[derive(Debug, Clone)]
struct ChunkMapping {
    logical: u64,
    length: u64,
    physical: u64,
}

#[derive(Debug, Clone)]
struct SubvolRoot {
    bytenr: u64,
    root_dirid: u64,
    name: Option<String>,
}

#[derive(Debug, Clone)]
struct BtrfsInode {
    size: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    atime: Option<i64>,
    ctime: Option<i64>,
    mtime: Option<i64>,
    otime: Option<i64>,
}

#[derive(Debug, Clone)]
struct BtrfsDirEntry {
    child_objectid: u64,
    child_ty: u8,
    ft: u8,
    name: Vec<u8>,
}

#[derive(Debug, Clone)]
enum BtrfsExtentKind {
    Inline {
        compression: u8,
        ram_bytes: u64,
        data: Vec<u8>,
    },
    Regular {
        compression: u8,
        disk_bytenr: u64,
        disk_num_bytes: u64,
        extent_offset: u64,
        num_bytes: u64,
        ram_bytes: u64,
    },
    Prealloc {
        num_bytes: u64,
    },
}

#[derive(Debug, Clone)]
struct BtrfsExtent {
    file_offset: u64,
    kind: BtrfsExtentKind,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectBtrfsVolume {
    fs_offset: u64,
    sector_size: u64,
    node_size: usize,
    total_bytes: u64,
    label: String,
    chunks: Vec<ChunkMapping>,
    subvols: Vec<SubvolRoot>,
}

impl DirectBtrfsVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let sb_off = fs_offset.checked_add(BTRFS_SUPERBLOCK_OFFSET)?;
        let mut sb = [0u8; 4096];
        image.read_exact(sb_off, &mut sb).ok()?;
        if &sb[0x40..0x48] != BTRFS_MAGIC {
            return None;
        }
        let root_bytenr = u64::from_le_bytes(sb[0x50..0x58].try_into().ok()?);
        let chunk_root_bytenr = u64::from_le_bytes(sb[0x58..0x60].try_into().ok()?);
        let total_bytes = u64::from_le_bytes(sb[0x70..0x78].try_into().ok()?);
        let sector_size = u32::from_le_bytes(sb[0x90..0x94].try_into().ok()?) as u64;
        let node_size = u32::from_le_bytes(sb[0x94..0x98].try_into().ok()?) as usize;
        let sys_chunk_array_size = u32::from_le_bytes(sb[0xA0..0xA4].try_into().ok()?) as usize;
        if !sector_size.is_power_of_two()
            || !(4096..=65536).contains(&sector_size)
            || !node_size.is_power_of_two()
            || !(4096..=65536).contains(&node_size)
            || sys_chunk_array_size > 2048
            || 0x32B + sys_chunk_array_size > sb.len()
        {
            return None;
        }
        let label = String::from_utf8_lossy(
            sb[0x12B..0x22B].split(|&b| b == 0).next().unwrap_or(&[]),
        )
        .trim()
        .to_owned();

        // 1. Parse bootstrap system chunk array from superblock.
        let mut chunks = parse_sys_chunk_array(&sb[0x32B..0x32B + sys_chunk_array_size]);
        if chunks.is_empty() {
            return None;
        }
        chunks.sort_by_key(|c| c.logical);

        let mut vol = Self {
            fs_offset,
            sector_size,
            node_size,
            total_bytes,
            label,
            chunks,
            subvols: Vec::new(),
        };

        // 2. Walk Chunk Tree to load all DATA / METADATA / SYSTEM chunks.
        let mut full_chunks = vol.chunks.clone();
        vol.walk_tree(image, chunk_root_bytenr, &mut |key, data| {
            if key.ty == BTRFS_CHUNK_ITEM_KEY
                && let Some(mapping) = parse_chunk_item(key.offset, data)
            {
                full_chunks.push(mapping);
            }
        });
        full_chunks.sort_by_key(|c| c.logical);
        full_chunks.dedup_by_key(|c| c.logical);
        vol.chunks = full_chunks;

        // 3. Walk Root Tree to locate FS_TREE (5) and any subvolumes / snapshots.
        let mut root_items: BTreeMap<u64, (u64, u64)> = BTreeMap::new(); // tree_id -> (bytenr, root_dirid)
        let mut subvol_names: HashMap<u64, String> = HashMap::new();
        vol.walk_tree(image, root_bytenr, &mut |key, data| {
            if key.ty == BTRFS_ROOT_ITEM_KEY && data.len() >= 239 {
                let bytenr = u64::from_le_bytes(data[176..184].try_into().unwrap());
                let root_dirid = u64::from_le_bytes(data[184..192].try_into().unwrap());
                if key.objectid == BTRFS_FS_TREE_OBJECTID
                    || (key.objectid >= BTRFS_FIRST_FREE_OBJECTID
                        && key.objectid <= BTRFS_LAST_FREE_OBJECTID)
                {
                    if bytenr != 0 {
                        root_items.insert(key.objectid, (bytenr, root_dirid.max(256)));
                    }
                }
            } else if key.ty == BTRFS_ROOT_REF_KEY && data.len() >= 18 {
                let name_len = u16::from_le_bytes(data[16..18].try_into().unwrap()) as usize;
                if 18 + name_len <= data.len() {
                    let name = String::from_utf8_lossy(&data[18..18 + name_len]).into_owned();
                    if !name.is_empty() {
                        subvol_names.insert(key.offset, name);
                    }
                }
            }
        });

        let mut subvols = Vec::new();
        if let Some(&(bytenr, root_dirid)) = root_items.get(&BTRFS_FS_TREE_OBJECTID) {
            subvols.push(SubvolRoot {
                bytenr,
                root_dirid,
                name: None,
            });
        }
        for (&tree_id, &(bytenr, root_dirid)) in &root_items {
            if tree_id == BTRFS_FS_TREE_OBJECTID || subvols.len() >= MAX_SUBVOLS {
                continue;
            }
            subvols.push(SubvolRoot {
                bytenr,
                root_dirid,
                name: Some(
                    subvol_names
                        .get(&tree_id)
                        .cloned()
                        .unwrap_or_else(|| format!("subvol_{tree_id}")),
                ),
            });
        }
        if subvols.is_empty() {
            return None;
        }
        vol.subvols = subvols;
        Some(vol)
    }

    fn logical_to_physical(&self, logical: u64, len: u64) -> Option<u64> {
        let idx = self.chunks.partition_point(|c| c.logical <= logical);
        if idx == 0 {
            return None;
        }
        let c = &self.chunks[idx - 1];
        let off_in_chunk = logical.checked_sub(c.logical)?;
        if off_in_chunk.checked_add(len)? > c.length {
            return None;
        }
        self.fs_offset
            .checked_add(c.physical)?
            .checked_add(off_in_chunk)
    }

    fn read_logical(&self, image: &DiskImageBackend, logical: u64, buf: &mut [u8]) -> bool {
        let Some(phys) = self.logical_to_physical(logical, buf.len() as u64) else {
            return false;
        };
        image.read_exact(phys, buf).is_ok()
    }

    fn walk_tree(
        &self,
        image: &DiskImageBackend,
        root_bytenr: u64,
        on_item: &mut impl FnMut(DiskKey, &[u8]),
    ) {
        let mut stack = vec![root_bytenr];
        let mut visited = HashSet::new();
        let mut node = vec![0u8; self.node_size];

        while let Some(bytenr) = stack.pop() {
            if visited.len() >= MAX_BTREE_NODES || !visited.insert(bytenr) {
                continue;
            }
            if !self.read_logical(image, bytenr, &mut node) {
                continue;
            }
            let nritems = u32::from_le_bytes(node[96..100].try_into().unwrap()) as usize;
            let level = node[100];
            if level > 0 {
                let max_ptrs = (self.node_size - BTRFS_HEADER_LEN) / BTRFS_KEY_PTR_LEN;
                let count = nritems.min(max_ptrs);
                // Push in reverse so stack pops left-to-right in key order.
                for i in (0..count).rev() {
                    let off = BTRFS_HEADER_LEN + i * BTRFS_KEY_PTR_LEN;
                    let child = u64::from_le_bytes(node[off + 17..off + 25].try_into().unwrap());
                    if child != 0 {
                        stack.push(child);
                    }
                }
            } else {
                let max_items = (self.node_size - BTRFS_HEADER_LEN) / BTRFS_ITEM_LEN;
                let count = nritems.min(max_items);
                for i in 0..count {
                    let off = BTRFS_HEADER_LEN + i * BTRFS_ITEM_LEN;
                    let Some(key) = DiskKey::parse(&node[off..off + BTRFS_KEY_LEN]) else {
                        continue;
                    };
                    let data_off = u32::from_le_bytes(node[off + 17..off + 21].try_into().unwrap()) as usize;
                    let data_size = u32::from_le_bytes(node[off + 21..off + 25].try_into().unwrap()) as usize;
                    let start = BTRFS_HEADER_LEN.saturating_add(data_off);
                    let end = start.saturating_add(data_size);
                    if end <= self.node_size {
                        on_item(key, &node[start..end]);
                    }
                }
            }
        }
    }

    /// Targeted B-tree search collecting all `EXTENT_DATA` items for a single inode.
    fn load_inode_extents(
        &self,
        image: &DiskImageBackend,
        root_bytenr: u64,
        target_ino: u64,
    ) -> Vec<BtrfsExtent> {
        let mut out = Vec::new();
        let mut stack = vec![root_bytenr];
        let mut visited = HashSet::new();
        let mut node = vec![0u8; self.node_size];

        while let Some(bytenr) = stack.pop() {
            if visited.len() >= MAX_BTREE_NODES || !visited.insert(bytenr) {
                continue;
            }
            if !self.read_logical(image, bytenr, &mut node) {
                continue;
            }
            let nritems = u32::from_le_bytes(node[96..100].try_into().unwrap()) as usize;
            let level = node[100];
            if level > 0 {
                let max_ptrs = (self.node_size - BTRFS_HEADER_LEN) / BTRFS_KEY_PTR_LEN;
                let count = nritems.min(max_ptrs);
                // Collect keys so we only descend into child subtrees that can
                // overlap `(target_ino, BTRFS_EXTENT_DATA_KEY, ..)`.
                let mut ptrs: Vec<(u64, u8, u64)> = Vec::with_capacity(count);
                for i in 0..count {
                    let off = BTRFS_HEADER_LEN + i * BTRFS_KEY_PTR_LEN;
                    let Some(k) = DiskKey::parse(&node[off..off + BTRFS_KEY_LEN]) else {
                        continue;
                    };
                    let child = u64::from_le_bytes(node[off + 17..off + 25].try_into().unwrap());
                    ptrs.push((k.objectid, k.ty, child));
                }
                for i in (0..ptrs.len()).rev() {
                    let (oid, ty, child) = ptrs[i];
                    if child == 0 {
                        continue;
                    }
                    // Skip children whose minimum key is strictly past our target.
                    if oid > target_ino || (oid == target_ino && ty > BTRFS_EXTENT_DATA_KEY) {
                        continue;
                    }
                    // Skip children whose upper bound (next child's min key) is strictly before target.
                    if let Some(&(next_oid, next_ty, _)) = ptrs.get(i + 1)
                        && (next_oid < target_ino
                            || (next_oid == target_ino && next_ty < BTRFS_EXTENT_DATA_KEY))
                    {
                        continue;
                    }
                    stack.push(child);
                }
            } else {
                let max_items = (self.node_size - BTRFS_HEADER_LEN) / BTRFS_ITEM_LEN;
                let count = nritems.min(max_items);
                for i in 0..count {
                    let off = BTRFS_HEADER_LEN + i * BTRFS_ITEM_LEN;
                    let Some(key) = DiskKey::parse(&node[off..off + BTRFS_KEY_LEN]) else {
                        continue;
                    };
                    if key.objectid != target_ino || key.ty != BTRFS_EXTENT_DATA_KEY {
                        continue;
                    }
                    let data_off = u32::from_le_bytes(node[off + 17..off + 21].try_into().unwrap()) as usize;
                    let data_size = u32::from_le_bytes(node[off + 21..off + 25].try_into().unwrap()) as usize;
                    let start = BTRFS_HEADER_LEN.saturating_add(data_off);
                    let end = start.saturating_add(data_size);
                    if end <= self.node_size
                        && let Some(ext) = parse_extent_data(key.offset, &node[start..end])
                    {
                        out.push(ext);
                    }
                }
            }
        }
        out.sort_by_key(|e| e.file_offset);
        out
    }

    pub(crate) fn catalog_into(
        &self,
        image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let fs_obj_id = builder.alloc_obj_id();
        let block_count = self.total_bytes / self.sector_size.max(1);
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_BTRFS,
            block_size: self.sector_size,
            block_count,
            root_inum: self.subvols[0].root_dirid as i64,
            first_inum: BTRFS_FIRST_FREE_OBJECTID as i64,
            last_inum: i64::MAX / 2,
            label: if self.label.is_empty() {
                "BTRFS".into()
            } else {
                self.label.clone()
            },
        });

        let start_count = builder.files.len();
        for (subvol_idx, subvol) in self.subvols.iter().enumerate() {
            if builder.files.len() - start_count >= MAX_CATALOG_ENTRIES {
                break;
            }
            let (root_parent_obj_id, root_path_prefix) = if let Some(ref sv_name) = subvol.name {
                // Catalog non-default subvolumes / snapshots under `/<name>/`.
                let sv_obj_id = builder.alloc_obj_id();
                builder.files.push(CatalogFileRow {
                    obj_id: sv_obj_id,
                    parent_obj_id: fs_obj_id,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: sv_name.as_bytes().to_vec(),
                    meta_addr: encode_btrfs_meta_addr(subvol_idx, subvol.root_dirid),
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
                (sv_obj_id, format!("/{sv_name}/"))
            } else {
                (fs_obj_id, "/".to_owned())
            };

            let mut inodes: HashMap<u64, BtrfsInode> = HashMap::new();
            let mut dir_index_entries: HashMap<u64, Vec<BtrfsDirEntry>> = HashMap::new();
            let mut dir_item_entries: HashMap<u64, Vec<BtrfsDirEntry>> = HashMap::new();

            self.walk_tree(image, subvol.bytenr, &mut |key, data| match key.ty {
                BTRFS_INODE_ITEM_KEY => {
                    if let Some(inode) = parse_inode_item(data) {
                        inodes.insert(key.objectid, inode);
                    }
                }
                BTRFS_DIR_INDEX_KEY => {
                    parse_dir_items(data, dir_index_entries.entry(key.objectid).or_default());
                }
                BTRFS_DIR_ITEM_KEY => {
                    parse_dir_items(data, dir_item_entries.entry(key.objectid).or_default());
                }
                _ => {}
            });

            let mut stack: Vec<(u64, i64, String, usize)> = vec![(
                subvol.root_dirid,
                root_parent_obj_id,
                root_path_prefix,
                0,
            )];
            let mut visited_dirs: HashSet<u64> = HashSet::new();

            while let Some((dir_ino, dir_obj_id, dir_path, depth)) = stack.pop() {
                if depth >= MAX_DIR_DEPTH
                    || !visited_dirs.insert(dir_ino)
                    || builder.files.len() - start_count >= MAX_CATALOG_ENTRIES
                {
                    continue;
                }
                let entries = dir_index_entries
                    .get(&dir_ino)
                    .filter(|v| !v.is_empty())
                    .or_else(|| dir_item_entries.get(&dir_ino));
                let Some(entries) = entries else {
                    continue;
                };
                let mut seen_names: HashSet<&[u8]> = HashSet::new();
                for entry in entries {
                    if builder.files.len() - start_count >= MAX_CATALOG_ENTRIES {
                        break;
                    }
                    if entry.name.is_empty()
                        || entry.name == b"."
                        || entry.name == b".."
                        || !seen_names.insert(entry.name.as_slice())
                    {
                        continue;
                    }
                    // Skip nested subvolume mountpoint stubs (they are cataloged via Root Tree).
                    if entry.child_ty == BTRFS_ROOT_ITEM_KEY {
                        continue;
                    }
                    let child_ino = entry.child_objectid;
                    let inode = inodes.get(&child_ino);
                    let is_dir = entry.ft == BTRFS_FT_DIR
                        || inode.is_some_and(|i| (i.mode & 0xF000) == 0x4000);
                    let is_symlink = entry.ft == BTRFS_FT_SYMLINK
                        || inode.is_some_and(|i| (i.mode & 0xF000) == 0xA000);
                    let (dir_type, meta_type) = if is_dir {
                        (DIR_TYPE_DIR, META_TYPE_DIR)
                    } else if is_symlink {
                        (DIR_TYPE_LNK, META_TYPE_LNK)
                    } else {
                        (DIR_TYPE_REG, META_TYPE_REG)
                    };
                    let obj_id = builder.alloc_obj_id();
                    let size = if is_dir {
                        0
                    } else {
                        inode.map_or(0, |i| i.size as i64)
                    };
                    let ext = if is_dir {
                        String::new()
                    } else {
                        extract_extension(&entry.name)
                    };
                    builder.files.push(CatalogFileRow {
                        obj_id,
                        parent_obj_id: dir_obj_id,
                        fs_obj_id,
                        data_source_obj_id: builder.image_obj_id,
                        db_type: FILE_DB_TYPE_FS,
                        attr_type: None,
                        attr_id: None,
                        name: entry.name.clone(),
                        meta_addr: encode_btrfs_meta_addr(subvol_idx, child_ino),
                        meta_seq: 0,
                        dir_type,
                        meta_type,
                        dir_flags: FLAG_ALLOC,
                        meta_flags: FLAG_ALLOC,
                        size,
                        ctime: inode.and_then(|i| i.ctime),
                        crtime: inode.and_then(|i| i.otime),
                        atime: inode.and_then(|i| i.atime),
                        mtime: inode.and_then(|i| i.mtime),
                        mode: inode.map_or(0, |i| i.mode as i64),
                        uid: inode.map(|i| i.uid as i64),
                        gid: inode.map(|i| i.gid as i64),
                        parent_path: dir_path.as_bytes().to_vec(),
                        extension: ext,
                        has_layout: false,
                    });
                    if is_dir && entry.ft != BTRFS_FT_REG_FILE {
                        let name_lossy = String::from_utf8_lossy(&entry.name);
                        stack.push((
                            child_ino,
                            obj_id,
                            format!("{dir_path}{name_lossy}/"),
                            depth + 1,
                        ));
                    }
                }
            }
        }
        builder.files.len() - start_count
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
        if length == 0 {
            return Ok(true);
        }
        let Some(end_off) = offset.checked_add(length) else {
            return Ok(false);
        };
        if end_off > expected_size {
            return Ok(false);
        }
        let (subvol_idx, ino) = decode_btrfs_meta_addr(meta_addr);
        let Some(subvol) = self.subvols.get(subvol_idx) else {
            return Ok(false);
        };
        let extents = self.load_inode_extents(image, subvol.bytenr, ino);
        let mut cursor = offset;
        let zeros = [0u8; 8192];

        for ext in &extents {
            if cursor >= end_off {
                break;
            }
            let ext_len = match &ext.kind {
                BtrfsExtentKind::Inline { ram_bytes, data, compression } => {
                    if *compression == BTRFS_COMPRESS_NONE {
                        data.len() as u64
                    } else {
                        *ram_bytes
                    }
                }
                BtrfsExtentKind::Regular { num_bytes, .. }
                | BtrfsExtentKind::Prealloc { num_bytes } => *num_bytes,
            };
            let ext_start = ext.file_offset;
            let ext_end = ext_start.saturating_add(ext_len);
            if ext_end <= cursor {
                continue;
            }
            // Emit implicit sparse hole before this extent (`NO_HOLES`).
            if cursor < ext_start {
                let hole = (ext_start - cursor).min(end_off - cursor);
                write_zeros(writer, hole, &zeros)?;
                cursor += hole;
                if cursor >= end_off {
                    break;
                }
            }

            let in_ext = cursor - ext_start;
            let take = (ext_end - cursor).min(end_off - cursor);
            match &ext.kind {
                BtrfsExtentKind::Prealloc { .. } => {
                    write_zeros(writer, take, &zeros)?;
                }
                BtrfsExtentKind::Inline {
                    compression,
                    ram_bytes,
                    data,
                } => {
                    if *compression == BTRFS_COMPRESS_NONE {
                        let s = in_ext as usize;
                        let e = (in_ext + take) as usize;
                        if e > data.len() {
                            return Ok(false);
                        }
                        writer.write_all(&data[s..e])?;
                    } else if *compression == BTRFS_COMPRESS_ZLIB {
                        let Some(plain) = decompress_zlib(data, *ram_bytes) else {
                            return Ok(false);
                        };
                        let s = in_ext as usize;
                        let e = (in_ext + take) as usize;
                        if e > plain.len() {
                            return Ok(false);
                        }
                        writer.write_all(&plain[s..e])?;
                    } else {
                        return Ok(false);
                    }
                }
                BtrfsExtentKind::Regular {
                    compression,
                    disk_bytenr,
                    disk_num_bytes,
                    extent_offset,
                    ram_bytes,
                    ..
                } => {
                    if *disk_bytenr == 0 {
                        write_zeros(writer, take, &zeros)?;
                    } else if *compression == BTRFS_COMPRESS_NONE {
                        let Some(logical) = disk_bytenr
                            .checked_add(*extent_offset)
                            .and_then(|v| v.checked_add(in_ext))
                        else {
                            return Ok(false);
                        };
                        let mut rem = take;
                        let mut cur_l = logical;
                        let mut buf = vec![0u8; (rem as usize).min(256 * 1024)];
                        while rem > 0 {
                            let step = (rem as usize).min(buf.len());
                            if !self.read_logical(image, cur_l, &mut buf[..step]) {
                                return Ok(false);
                            }
                            writer.write_all(&buf[..step])?;
                            cur_l += step as u64;
                            rem -= step as u64;
                        }
                    } else if *compression == BTRFS_COMPRESS_ZLIB {
                        if *disk_num_bytes == 0 || *disk_num_bytes as usize > MAX_DECOMPRESS_EXTENT {
                            return Ok(false);
                        }
                        let mut comp = vec![0u8; *disk_num_bytes as usize];
                        if !self.read_logical(image, *disk_bytenr, &mut comp) {
                            return Ok(false);
                        }
                        let Some(plain) = decompress_zlib(&comp, *ram_bytes) else {
                            return Ok(false);
                        };
                        let s = extent_offset.saturating_add(in_ext) as usize;
                        let e = s.saturating_add(take as usize);
                        if e > plain.len() {
                            return Ok(false);
                        }
                        writer.write_all(&plain[s..e])?;
                    } else {
                        return Ok(false);
                    }
                }
            }
            cursor += take;
        }

        // Trailing implicit hole (`NO_HOLES` or sparse tail up to expected_size).
        if cursor < end_off {
            write_zeros(writer, end_off - cursor, &zeros)?;
        }
        Ok(true)
    }
}

fn encode_btrfs_meta_addr(subvol_idx: usize, ino: u64) -> i64 {
    if subvol_idx == 0 {
        ino as i64
    } else {
        (((subvol_idx as u64) << 40) | (ino & 0x00FF_FFFF_FFFF)) as i64
    }
}

fn decode_btrfs_meta_addr(meta_addr: u64) -> (usize, u64) {
    let subvol_idx = (meta_addr >> 40) as usize;
    let ino = meta_addr & 0x00FF_FFFF_FFFF;
    (subvol_idx, ino)
}

fn parse_sys_chunk_array(bytes: &[u8]) -> Vec<ChunkMapping> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + BTRFS_KEY_LEN + 48 <= bytes.len() {
        let Some(key) = DiskKey::parse(&bytes[pos..pos + BTRFS_KEY_LEN]) else {
            break;
        };
        pos += BTRFS_KEY_LEN;
        let chunk_slice = &bytes[pos..];
        if chunk_slice.len() < 48 {
            break;
        }
        let num_stripes = u16::from_le_bytes(chunk_slice[44..46].try_into().unwrap()) as usize;
        let chunk_size = 48usize.saturating_add(num_stripes.saturating_mul(32));
        if num_stripes == 0 || pos + chunk_size > bytes.len() {
            break;
        }
        if key.ty == BTRFS_CHUNK_ITEM_KEY
            && let Some(mapping) = parse_chunk_item(key.offset, &chunk_slice[..chunk_size])
        {
            out.push(mapping);
        }
        pos += chunk_size;
    }
    out
}

fn parse_chunk_item(logical: u64, data: &[u8]) -> Option<ChunkMapping> {
    if data.len() < 48 + 32 {
        return None;
    }
    let length = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let num_stripes = u16::from_le_bytes(data[44..46].try_into().ok()?) as usize;
    if length == 0 || num_stripes == 0 || data.len() < 48 + num_stripes * 32 {
        return None;
    }
    // Stripe 0: [devid: u64][offset: u64][dev_uuid: 16B]
    let physical = u64::from_le_bytes(data[48 + 8..48 + 16].try_into().ok()?);
    Some(ChunkMapping {
        logical,
        length,
        physical,
    })
}

fn parse_inode_item(data: &[u8]) -> Option<BtrfsInode> {
    if data.len() < 160 {
        return None;
    }
    let size = u64::from_le_bytes(data[16..24].try_into().ok()?);
    let uid = u32::from_le_bytes(data[40..44].try_into().ok()?);
    let gid = u32::from_le_bytes(data[44..48].try_into().ok()?);
    let mode = u32::from_le_bytes(data[48..52].try_into().ok()?);
    let ts = |off: usize| -> Option<i64> {
        let secs = i64::from_le_bytes(data[off..off + 8].try_into().ok()?);
        (secs > 0).then_some(secs)
    };
    Some(BtrfsInode {
        size,
        uid,
        gid,
        mode,
        atime: ts(112),
        ctime: ts(124),
        mtime: ts(136),
        otime: ts(148),
    })
}

fn parse_dir_items(data: &[u8], out: &mut Vec<BtrfsDirEntry>) {
    let mut pos = 0usize;
    while pos + 30 <= data.len() {
        let Some(loc) = DiskKey::parse(&data[pos..pos + BTRFS_KEY_LEN]) else {
            break;
        };
        let data_len = u16::from_le_bytes(data[pos + 25..pos + 27].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(data[pos + 27..pos + 29].try_into().unwrap()) as usize;
        let ft = data[pos + 29];
        let name_start = pos + 30;
        let name_end = name_start.saturating_add(name_len);
        let next = name_end.saturating_add(data_len);
        if next > data.len() {
            break;
        }
        out.push(BtrfsDirEntry {
            child_objectid: loc.objectid,
            child_ty: loc.ty,
            ft,
            name: data[name_start..name_end].to_vec(),
        });
        pos = next;
    }
}

fn parse_extent_data(file_offset: u64, data: &[u8]) -> Option<BtrfsExtent> {
    if data.len() < 21 {
        return None;
    }
    let ram_bytes = u64::from_le_bytes(data[8..16].try_into().ok()?);
    let compression = data[16];
    let encryption = data[17];
    if encryption != 0 {
        return None;
    }
    let extent_type = data[20];
    match extent_type {
        BTRFS_EXTENT_INLINE => Some(BtrfsExtent {
            file_offset,
            kind: BtrfsExtentKind::Inline {
                compression,
                ram_bytes,
                data: data[21..].to_vec(),
            },
        }),
        BTRFS_EXTENT_REG if data.len() >= 53 => {
            let disk_bytenr = u64::from_le_bytes(data[21..29].try_into().ok()?);
            let disk_num_bytes = u64::from_le_bytes(data[29..37].try_into().ok()?);
            let extent_offset = u64::from_le_bytes(data[37..45].try_into().ok()?);
            let num_bytes = u64::from_le_bytes(data[45..53].try_into().ok()?);
            Some(BtrfsExtent {
                file_offset,
                kind: BtrfsExtentKind::Regular {
                    compression,
                    disk_bytenr,
                    disk_num_bytes,
                    extent_offset,
                    num_bytes,
                    ram_bytes,
                },
            })
        }
        BTRFS_EXTENT_PREALLOC if data.len() >= 53 => {
            let num_bytes = u64::from_le_bytes(data[45..53].try_into().ok()?);
            Some(BtrfsExtent {
                file_offset,
                kind: BtrfsExtentKind::Prealloc { num_bytes },
            })
        }
        _ => None,
    }
}

fn decompress_zlib(comp: &[u8], expected_len: u64) -> Option<Vec<u8>> {
    let cap = (expected_len as usize).min(MAX_DECOMPRESS_EXTENT);
    let mut out = Vec::with_capacity(cap);
    let mut dec = ZlibDecoder::new(comp);
    let mut limited = (&mut dec).take((MAX_DECOMPRESS_EXTENT as u64) + 1);
    limited.read_to_end(&mut out).ok()?;
    if out.len() > MAX_DECOMPRESS_EXTENT {
        return None;
    }
    Some(out)
}

fn write_zeros<W: Write>(writer: &mut W, mut count: u64, zeros: &[u8]) -> io::Result<()> {
    while count > 0 {
        let step = (count as usize).min(zeros.len());
        writer.write_all(&zeros[..step])?;
        count -= step as u64;
    }
    Ok(())
}
