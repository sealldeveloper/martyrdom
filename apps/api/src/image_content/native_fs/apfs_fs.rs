//! Pure-Rust read-only Apple File System (APFS) reader and cataloger.
//!
//! Parses `NXSB` container superblock (selecting the highest-XID checkpoint),
//! container OMAP B-tree, `APSB` volume superblock(s), volume OMAP B-tree,
//! and the APFS filesystem object B-tree (`INODE`, `DIR_REC`, `FILE_EXTENT`,
//! and `com.apple.decmpfs` inline zlib-compressed files).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FLAG_ALLOC, FS_TYPE_APFS, META_TYPE_DIR, META_TYPE_LNK, META_TYPE_REG, NativeCatalogBuilder,
};

const APFS_MAGIC_NXSB: &[u8; 4] = b"NXSB";
const APFS_MAGIC_APSB: &[u8; 4] = b"APSB";

const BTNODE_ROOT: u16 = 0x0001;
const BTNODE_LEAF: u16 = 0x0002;
const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;

const APFS_TYPE_INODE: u8 = 3;
const APFS_TYPE_XATTR: u8 = 4;
const APFS_TYPE_FILE_EXTENT: u8 = 8;
const APFS_TYPE_DIR_REC: u8 = 9;

const MAX_BTREE_NODES: usize = 65_536;
const MAX_CATALOG_ENTRIES: usize = 500_000;

#[derive(Clone, Debug)]
struct ApfsExtent {
    logical_addr: u64,
    length: u64,
    phys_block: u64,
}

#[derive(Clone, Debug)]
struct ApfsInode {
    #[allow(dead_code)]
    obj_id: u64,
    private_id: u64,
    mode: u16,
    size: u64,
    crtime_s: i64,
    mtime_s: i64,
    atime_s: i64,
    ctime_s: i64,
}

#[derive(Clone, Debug)]
struct ApfsDirRec {
    parent_id: u64,
    file_id: u64,
    name: String,
    dtype: u8,
}

pub(crate) struct DirectApfsVolume {
    fs_offset: u64,
    block_size: u64,
    block_count: u64,
    volume_name: String,
    /// Maps `meta_addr` (inode `obj_id`) -> `(size, extents, optional inline decmpfs data)`
    files: HashMap<u64, (u64, Vec<ApfsExtent>, Option<Vec<u8>>)>,
    inodes: HashMap<u64, ApfsInode>,
    dir_recs: Vec<ApfsDirRec>,
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn read_block(
    backend: &DiskImageBackend,
    fs_offset: u64,
    block_size: u64,
    block_count: u64,
    paddr: u64,
) -> Option<Vec<u8>> {
    if paddr >= block_count {
        return None;
    }
    let byte_off = fs_offset.checked_add(paddr.checked_mul(block_size)?)?;
    if byte_off.checked_add(block_size)? > backend.len() {
        return None;
    }
    let mut buf = vec![0u8; block_size as usize];
    backend.read_exact(byte_off, &mut buf).ok()?;
    Some(buf)
}

fn btree_entries(node: &[u8]) -> Option<(u16, u16, Vec<(&[u8], &[u8])>)> {
    if node.len() < 96 {
        return None;
    }
    let flags = le16(node, 32);
    let level = le16(node, 34);
    let nkeys = le32(node, 36) as usize;
    let toc_off = le16(node, 40) as usize;
    let toc_len = le16(node, 42) as usize;
    let is_root = (flags & BTNODE_ROOT) != 0;
    let is_fixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;
    let toc_start = 56usize.checked_add(toc_off)?;
    let key_base = toc_start.checked_add(toc_len)?;
    let val_base = if is_root {
        node.len().checked_sub(40)?
    } else {
        node.len()
    };
    if key_base > val_base || nkeys > 4096 {
        return None;
    }
    let mut pairs = Vec::with_capacity(nkeys);
    if is_fixed {
        // Fixed KV: kvoff_t = { k: u16, v: u16 } (4 bytes each).
        // For OMAP: key=16 bytes (oid u64, xid u64); leaf val=16 bytes (flags u32, size u32, paddr u64); internal val=8 bytes (paddr u64).
        let (k_len, v_len) = if (flags & BTNODE_LEAF) != 0 {
            (16usize, 16usize)
        } else {
            (16usize, 8usize)
        };
        if toc_start + nkeys * 4 > node.len() {
            return None;
        }
        for i in 0..nkeys {
            let e = toc_start + i * 4;
            let k_off = le16(node, e) as usize;
            let v_off = le16(node, e + 2) as usize;
            if k_off == 0xffff || v_off == 0xffff {
                continue;
            }
            let ks = key_base.checked_add(k_off)?;
            let vs = val_base.checked_sub(v_off)?;
            if ks + k_len <= val_base && vs + v_len <= val_base {
                pairs.push((&node[ks..ks + k_len], &node[vs..vs + v_len]));
            }
        }
    } else {
        // Variable KV: kvloc_t = { k: nloc(off u16, len u16), v: nloc(off u16, len u16) } (8 bytes each).
        if toc_start + nkeys * 8 > node.len() {
            return None;
        }
        for i in 0..nkeys {
            let e = toc_start + i * 8;
            let k_off = le16(node, e) as usize;
            let k_len = le16(node, e + 2) as usize;
            let v_off = le16(node, e + 4) as usize;
            let v_len = le16(node, e + 6) as usize;
            if k_off == 0xffff || v_off == 0xffff {
                continue;
            }
            let ks = key_base.checked_add(k_off)?;
            let vs = val_base.checked_sub(v_off)?;
            if ks.checked_add(k_len)? <= val_base && vs.checked_add(v_len)? <= val_base {
                pairs.push((&node[ks..ks + k_len], &node[vs..vs + v_len]));
            }
        }
    }
    Some((flags, level, pairs))
}

/// Builds a map of `virtual_oid -> physical_block` (selecting highest XID per OID)
/// by walking an APFS Object Map (OMAP) B-tree.
fn load_omap(
    backend: &DiskImageBackend,
    fs_offset: u64,
    block_size: u64,
    block_count: u64,
    omap_paddr: u64,
) -> HashMap<u64, u64> {
    let mut best: HashMap<u64, (u64, u64)> = HashMap::new();
    let Some(omap_hdr) = read_block(backend, fs_offset, block_size, block_count, omap_paddr) else {
        return HashMap::new();
    };
    if omap_hdr.len() < 56 {
        return HashMap::new();
    }
    let tree_root = le64(&omap_hdr, 48);
    let mut stack = vec![tree_root];
    let mut visited = HashSet::new();
    while let Some(paddr) = stack.pop() {
        if visited.len() >= MAX_BTREE_NODES || !visited.insert(paddr) {
            continue;
        }
        let Some(node) = read_block(backend, fs_offset, block_size, block_count, paddr) else {
            continue;
        };
        let Some((flags, _level, entries)) = btree_entries(&node) else {
            continue;
        };
        let is_leaf = (flags & BTNODE_LEAF) != 0;
        for (k, v) in entries {
            if k.len() < 16 {
                continue;
            }
            let oid = le64(k, 0);
            let xid = le64(k, 8);
            if is_leaf {
                if v.len() >= 16 {
                    let target = le64(v, 8);
                    match best.get(&oid) {
                        Some(&(prev_xid, _)) if prev_xid > xid => {}
                        _ => {
                            best.insert(oid, (xid, target));
                        }
                    }
                }
            } else if v.len() >= 8 {
                let child = le64(v, 0);
                stack.push(child);
            }
        }
    }
    best.into_iter().map(|(oid, (_, paddr))| (oid, paddr)).collect()
}

fn parse_inode_xfields(val: &[u8]) -> u64 {
    // apfs_inode_val_t fixed header is 92 bytes; followed by xf_blob_t if present:
    // xf_num_exts (u16), xf_used_data (u16), then xf_num_exts * x_field_t (x_type u8, x_flags u8, x_size u16),
    // then 8-byte-aligned field payloads!
    if val.len() < 96 {
        return 0;
    }
    let num_exts = le16(val, 92) as usize;
    let table_start = 96usize;
    let data_start = table_start + num_exts * 4;
    if data_start > val.len() || num_exts > 64 {
        return 0;
    }
    let mut cur = data_start;
    for i in 0..num_exts {
        let e = table_start + i * 4;
        let xtype = val[e];
        let xsize = le16(val, e + 2) as usize;
        if cur + xsize > val.len() {
            break;
        }
        // INO_EXT_TYPE_DSTREAM == 8: j_dstream_t { size: u64, alloced_size: u64, ... }
        if xtype == 8 && xsize >= 8 {
            return le64(val, cur);
        }
        cur += (xsize + 7) & !7;
    }
    0
}

fn decode_decmpfs(raw: &[u8]) -> Option<Vec<u8>> {
    // com.apple.decmpfs header: magic "fpmc" (0x636d7066 LE), compression_type u32, uncompressed_size u64
    if raw.len() < 16 || &raw[0..4] != b"fpmc" {
        return None;
    }
    let comp_type = le32(raw, 4);
    let uncomp_size = le64(raw, 8);
    if uncomp_size > 64 * 1024 * 1024 {
        return None;
    }
    let payload = &raw[16..];
    if comp_type == 3 {
        // Inline zlib (or raw if first byte is 0xff)
        if payload.first() == Some(&0xff) {
            return Some(payload[1..].to_vec());
        }
        let mut decoder = flate2::read::ZlibDecoder::new(payload);
        let mut out = Vec::with_capacity(uncomp_size as usize);
        decoder.read_to_end(&mut out).ok()?;
        return Some(out);
    }
    None
}

impl DirectApfsVolume {
    pub(crate) fn open(backend: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        if fs_offset + 4096 > backend.len() {
            return None;
        }
        let mut sb0 = [0u8; 4096];
        backend.read_exact(fs_offset, &mut sb0).ok()?;
        if &sb0[32..36] != APFS_MAGIC_NXSB {
            return None;
        }
        let block_size = le32(&sb0, 36) as u64;
        let block_count = le64(&sb0, 40);
        if !block_size.is_power_of_two() || !(4096..=65536).contains(&block_size) || block_count < 4
        {
            return None;
        }
        let xp_desc_blocks = (le32(&sb0, 104) as u64).min(256);
        let xp_desc_base = le64(&sb0, 112);

        // Locate highest-XID NXSB in the checkpoint descriptor area.
        let mut best_xid = le64(&sb0, 16);
        let mut best_nx = sb0.to_vec();
        for b in xp_desc_base..xp_desc_base.saturating_add(xp_desc_blocks) {
            if let Some(cand) = read_block(backend, fs_offset, block_size, block_count, b)
                && cand.len() >= 256
                && &cand[32..36] == APFS_MAGIC_NXSB
            {
                let xid = le64(&cand, 16);
                if xid >= best_xid {
                    best_xid = xid;
                    best_nx = cand;
                }
            }
        }

        let nx_omap_oid = le64(&best_nx, 160);
        let nx_omap = load_omap(backend, fs_offset, block_size, block_count, nx_omap_oid);

        // Find the first valid APSB volume superblock from nx_fs_oid[0..16].
        let mut vol_sb: Option<Vec<u8>> = None;
        for slot in 0..16usize {
            let off = 184 + slot * 8;
            if off + 8 > best_nx.len() {
                break;
            }
            let fs_oid = le64(&best_nx, off);
            if fs_oid == 0 {
                continue;
            }
            if let Some(&apsb_paddr) = nx_omap.get(&fs_oid)
                && let Some(cand) =
                    read_block(backend, fs_offset, block_size, block_count, apsb_paddr)
                && cand.len() >= 768
                && &cand[32..36] == APFS_MAGIC_APSB
            {
                vol_sb = Some(cand);
                break;
            }
        }
        let apsb = vol_sb?;
        let vol_omap_oid = le64(&apsb, 128);
        let root_tree_oid = le64(&apsb, 136);
        let vol_name = apsb[704..768]
            .split(|&b| b == 0)
            .next()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .unwrap_or_default();

        let vol_omap = load_omap(backend, fs_offset, block_size, block_count, vol_omap_oid);
        let root_paddr = *vol_omap.get(&root_tree_oid)?;

        let mut inodes: HashMap<u64, ApfsInode> = HashMap::new();
        let mut dir_recs: Vec<ApfsDirRec> = Vec::new();
        let mut extents_by_priv: HashMap<u64, Vec<ApfsExtent>> = HashMap::new();
        let mut decmpfs_by_oid: HashMap<u64, Vec<u8>> = HashMap::new();

        let mut stack = vec![root_paddr];
        let mut visited = HashSet::new();
        while let Some(paddr) = stack.pop() {
            if visited.len() >= MAX_BTREE_NODES || !visited.insert(paddr) {
                continue;
            }
            let Some(node) = read_block(backend, fs_offset, block_size, block_count, paddr) else {
                continue;
            };
            let Some((flags, _level, entries)) = btree_entries(&node) else {
                continue;
            };
            let is_leaf = (flags & BTNODE_LEAF) != 0;
            for (k, v) in entries {
                if !is_leaf {
                    if v.len() >= 8 {
                        let child_oid = le64(v, 0);
                        if let Some(&child_paddr) = vol_omap.get(&child_oid) {
                            stack.push(child_paddr);
                        } else if child_oid < block_count {
                            stack.push(child_oid);
                        }
                    }
                    continue;
                }
                if k.len() < 8 {
                    continue;
                }
                let id_and_type = le64(k, 0);
                let obj_id = id_and_type & 0x0fff_ffff_ffff_ffff;
                let obj_type = (id_and_type >> 60) as u8;
                match obj_type {
                    APFS_TYPE_INODE if v.len() >= 92 => {
                        let private_id = le64(v, 8);
                        let crtime = (le64(v, 16) / 1_000_000_000) as i64;
                        let mtime = (le64(v, 24) / 1_000_000_000) as i64;
                        let ctime = (le64(v, 32) / 1_000_000_000) as i64;
                        let atime = (le64(v, 40) / 1_000_000_000) as i64;
                        let mode = le16(v, 84);
                        let size = parse_inode_xfields(v);
                        inodes.insert(
                            obj_id,
                            ApfsInode {
                                obj_id,
                                private_id,
                                mode,
                                size,
                                crtime_s: crtime,
                                mtime_s: mtime,
                                atime_s: atime,
                                ctime_s: ctime,
                            },
                        );
                    }
                    APFS_TYPE_DIR_REC if k.len() >= 13 && v.len() >= 18 => {
                        // j_drec_hashed_key_t: hdr(8) + name_len_and_hash(4) + name bytes (NUL-terminated)
                        let name_len = (le32(k, 8) & 0x3ff) as usize;
                        let raw_name = if 12 + name_len <= k.len() {
                            &k[12..12 + name_len]
                        } else {
                            &k[12..]
                        };
                        let trimmed = raw_name.split(|&b| b == 0).next().unwrap_or(&[]);
                        if !trimmed.is_empty() && dir_recs.len() < MAX_CATALOG_ENTRIES {
                            let name = String::from_utf8_lossy(trimmed).into_owned();
                            let file_id = le64(v, 0);
                            let dflags = le16(v, 16);
                            let dtype = (dflags & 0x0f) as u8;
                            dir_recs.push(ApfsDirRec {
                                parent_id: obj_id,
                                file_id,
                                name,
                                dtype,
                            });
                        }
                    }
                    APFS_TYPE_FILE_EXTENT if k.len() >= 16 && v.len() >= 16 => {
                        let logical_addr = le64(k, 8);
                        let len_and_flags = le64(v, 0);
                        let length = len_and_flags & 0x00ff_ffff_ffff_ffff;
                        let phys_block = le64(v, 8);
                        if length > 0 {
                            extents_by_priv.entry(obj_id).or_default().push(ApfsExtent {
                                logical_addr,
                                length,
                                phys_block,
                            });
                        }
                    }
                    APFS_TYPE_XATTR if k.len() >= 11 && v.len() >= 4 => {
                        let name_len = le16(k, 8) as usize;
                        if 10 + name_len <= k.len() {
                            let xname = k[10..10 + name_len].split(|&b| b == 0).next().unwrap_or(&[]);
                            if xname == b"com.apple.decmpfs" {
                                let xflags = le16(v, 0);
                                let xlen = le16(v, 2) as usize;
                                // XATTR_DATA_EMBEDDED == 2
                                if (xflags & 2) != 0 && 4 + xlen <= v.len() {
                                    if let Some(decoded) = decode_decmpfs(&v[4..4 + xlen]) {
                                        decmpfs_by_oid.insert(obj_id, decoded);
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut files: HashMap<u64, (u64, Vec<ApfsExtent>, Option<Vec<u8>>)> = HashMap::new();
        for (&oid, inode) in &inodes {
            let mut exts = extents_by_priv
                .remove(&inode.private_id)
                .or_else(|| extents_by_priv.remove(&oid))
                .unwrap_or_default();
            exts.sort_by_key(|e| e.logical_addr);
            let inline = decmpfs_by_oid.remove(&oid);
            let eff_size = if let Some(ref data) = inline {
                data.len() as u64
            } else if inode.size > 0 {
                inode.size
            } else {
                exts.iter()
                    .map(|e| e.logical_addr.saturating_add(e.length))
                    .max()
                    .unwrap_or(0)
            };
            files.insert(oid, (eff_size, exts, inline));
        }

        Some(Self {
            fs_offset,
            block_size,
            block_count,
            volume_name: vol_name,
            files,
            inodes,
            dir_recs,
        })
    }

    pub(crate) fn catalog_into(
        &self,
        _backend: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let fs_obj_id = builder.alloc_obj_id();
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_APFS,
            block_size: self.block_size,
            block_count: self.block_count,
            root_inum: 2,
            first_inum: 2,
            last_inum: i64::MAX / 2,
            label: if self.volume_name.is_empty() {
                "APFS".into()
            } else {
                self.volume_name.clone()
            },
        });

        let start_count = builder.files.len();
        let mut by_parent: BTreeMap<u64, Vec<&ApfsDirRec>> = BTreeMap::new();
        for rec in &self.dir_recs {
            by_parent.entry(rec.parent_id).or_default().push(rec);
        }
        let mut dir_obj_ids: HashMap<u64, i64> = HashMap::new();
        dir_obj_ids.insert(2, fs_obj_id);
        let mut queue: Vec<(u64, String)> = vec![(2, String::new())];
        let mut visited_dirs: HashSet<u64> = HashSet::from([2]);
        let mut emitted = 0usize;

        while let Some((dir_id, dir_path)) = queue.pop() {
            let parent_obj = *dir_obj_ids.get(&dir_id).unwrap_or(&fs_obj_id);
            let Some(children) = by_parent.get(&dir_id) else {
                continue;
            };
            for rec in children {
                if emitted >= MAX_CATALOG_ENTRIES {
                    break;
                }
                let inode = self.inodes.get(&rec.file_id);
                let is_dir = rec.dtype == 4
                    || inode.is_some_and(|i| (i.mode & 0xf000) == 0x4000);
                let is_link = rec.dtype == 10
                    || inode.is_some_and(|i| (i.mode & 0xf000) == 0xa000);
                let parent_path = if dir_path.is_empty() {
                    "/".to_owned()
                } else {
                    format!("{dir_path}/")
                };
                let size = self
                    .files
                    .get(&rec.file_id)
                    .map(|(s, _, _)| *s)
                    .unwrap_or(0);
                let (crtime, mtime, atime, ctime) = inode
                    .map(|i| (i.crtime_s, i.mtime_s, i.atime_s, i.ctime_s))
                    .unwrap_or((0, 0, 0, 0));
                let extension = if is_dir {
                    String::new()
                } else {
                    rec.name
                        .rsplit_once('.')
                        .map(|(_, ext)| ext.to_ascii_lowercase())
                        .unwrap_or_default()
                };
                let obj_id = builder.alloc_obj_id();
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: parent_obj,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: rec.name.as_bytes().to_vec(),
                    meta_addr: rec.file_id as i64,
                    meta_seq: 0,
                    dir_type: if is_dir {
                        DIR_TYPE_DIR
                    } else if is_link {
                        DIR_TYPE_LNK
                    } else {
                        DIR_TYPE_REG
                    },
                    meta_type: if is_dir {
                        META_TYPE_DIR
                    } else if is_link {
                        META_TYPE_LNK
                    } else {
                        META_TYPE_REG
                    },
                    dir_flags: FLAG_ALLOC,
                    meta_flags: FLAG_ALLOC,
                    size: if is_dir { 0 } else { size as i64 },
                    ctime: (ctime > 0).then_some(ctime),
                    crtime: (crtime > 0).then_some(crtime),
                    atime: (atime > 0).then_some(atime),
                    mtime: (mtime > 0).then_some(mtime),
                    mode: inode.map(|i| i.mode as i64).unwrap_or(0),
                    uid: Some(0),
                    gid: Some(0),
                    parent_path: parent_path.into_bytes(),
                    extension,
                    has_layout: false,
                });
                emitted += 1;

                if is_dir && visited_dirs.insert(rec.file_id) {
                    dir_obj_ids.insert(rec.file_id, obj_id);
                    let next_path = if dir_path.is_empty() {
                        format!("/{}", rec.name)
                    } else {
                        format!("{dir_path}/{}", rec.name)
                    };
                    queue.push((rec.file_id, next_path));
                }
            }
        }
        builder.files.len() - start_count
    }

    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        backend: &DiskImageBackend,
        meta_addr: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        let Some((file_size, extents, inline)) = self.files.get(&meta_addr) else {
            return Ok(false);
        };
        let eff_size = if expected_size > 0 {
            expected_size.min(*file_size)
        } else {
            *file_size
        };
        if offset >= eff_size || length == 0 {
            return Ok(true);
        }
        let to_copy = length.min(eff_size - offset);
        if let Some(data) = inline {
            let start = (offset as usize).min(data.len());
            let end = (start + to_copy as usize).min(data.len());
            writer.write_all(&data[start..end])?;
            return Ok(true);
        }

        let mut pos = offset;
        let end = offset + to_copy;
        let zeros = [0u8; 8192];
        let mut buf = vec![0u8; 65536];
        while pos < end {
            let mut found = None;
            for ext in extents {
                let ext_end = ext.logical_addr.saturating_add(ext.length);
                if pos >= ext.logical_addr && pos < ext_end {
                    found = Some((ext, ext_end));
                    break;
                }
            }
            if let Some((ext, ext_end)) = found {
                let avail = (ext_end - pos).min(end - pos);
                let rel = pos - ext.logical_addr;
                let phys_start = ext
                    .phys_block
                    .saturating_mul(self.block_size)
                    .saturating_add(rel);
                if ext.phys_block == 0 {
                    let mut rem = avail;
                    while rem > 0 {
                        let n = (rem as usize).min(zeros.len());
                        writer.write_all(&zeros[..n])?;
                        rem -= n as u64;
                    }
                } else {
                    let mut rem = avail;
                    let mut cur_phys = phys_start;
                    while rem > 0 {
                        let n = (rem as usize).min(buf.len());
                        let disk_off = self.fs_offset.saturating_add(cur_phys);
                        if disk_off + n as u64 <= backend.len() {
                            backend.read_exact(disk_off, &mut buf[..n])?;
                            writer.write_all(&buf[..n])?;
                        } else {
                            writer.write_all(&zeros[..n.min(zeros.len())])?;
                        }
                        cur_phys += n as u64;
                        rem -= n as u64;
                    }
                }
                pos += avail;
            } else {
                // Sparse gap until next extent or end
                let next_start = extents
                    .iter()
                    .filter(|e| e.logical_addr > pos)
                    .map(|e| e.logical_addr)
                    .min()
                    .unwrap_or(end)
                    .min(end);
                let mut rem = next_start - pos;
                while rem > 0 {
                    let n = (rem as usize).min(zeros.len());
                    writer.write_all(&zeros[..n])?;
                    rem -= n as u64;
                }
                pos = next_start;
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_real_dmg_apfs_when_provided() {
        let Ok(dmg_path) = std::env::var("MARTYRDOM_TEST_DMG") else {
            return;
        };
        let path = std::path::Path::new(&dmg_path);
        let spec = crate::image::validate_disk_image(path).expect("validate dmg");
        let tmp = tempfile::tempdir().expect("tempdir");
        let catalog_db = tmp.path().join("tsk.sqlite");
        crate::image_content::native_fs::catalog_disk_image(&catalog_db, &spec, |_, _| {})
            .expect("catalog dmg apfs");
        let conn = rusqlite::Connection::open(&catalog_db).expect("open catalog");
        let mut stmt = conn
            .prepare("SELECT parent_path, name, size, meta_addr, dir_type FROM tsk_files WHERE type = 0")
            .unwrap();
        let rows: Vec<(String, String, i64, i64, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        eprintln!("DMG APFS catalog entries ({}):", rows.len());
        for (p, n, sz, ma, dt) in &rows {
            eprintln!("  {p}{n} (size={sz}, ino={ma}, dir_type={dt})");
        }
        assert!(
            rows.iter().any(|(_, n, sz, _, dt)| *dt != 3 && *sz > 0 && !n.starts_with('.')),
            "expected at least one regular non-empty file inside APFS DMG"
        );
        // Also verify inline_container can list & read files inside the DMG!
        let cache = crate::inline_container::InlineContainerCache::new(tmp.path().join("inline"));
        let entries = cache
            .list_dir(
                "test-dmg",
                "layer1.dmg",
                |dest| {
                    std::fs::copy(path, dest)?;
                    Ok(())
                },
                &[],
                "",
            )
            .expect("inline list_dir dmg");
        eprintln!("Inline root entries: {entries:?}");
        assert!(!entries.is_empty());
        if let Some(first_file) = entries.iter().find(|e| !e.is_dir && e.size > 0) {
            let (bytes, total) = cache
                .read_entry(
                    "test-dmg",
                    "layer1.dmg",
                    |_| Ok(()),
                    &[],
                    &first_file.full_path,
                    65536,
                )
                .expect("inline read_entry");
            eprintln!(
                "Read {} ({} / {} bytes): {:?}",
                first_file.full_path,
                bytes.len(),
                total,
                String::from_utf8_lossy(&bytes[..bytes.len().min(200)])
            );
            assert!(!bytes.is_empty());
        }
    }
}
