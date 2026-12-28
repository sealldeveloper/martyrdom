//! Pure-Rust Windows ReFS v3.x (`ReFS` / `FSRS` / `SUPB` / `CHKP` / `MSB+`)
//! read-only filesystem cataloger and direct extent stream reader.
//!
//! Traverses:
//! 1. VBR (`ReFS` + `FSRS`) -> cluster size, ReFS version (`3.x`), total sectors
//! 2. Superblock (`SUPB` at cluster 30) -> primary & backup Checkpoint (`CHKP`) LCNs
//! 3. Latest `CHKP` -> Container Table (`root[7]`) & Object ID Table (`root[0]`)
//! 4. Container Table (`MSB+`) -> maps virtual container IDs (`lcn >> shift`) to
//!    physical cluster base addresses
//! 5. Object ID Table (`MSB+`) -> maps `ObjectId` (Root Directory = `(0, 0x600)`
//!    plus subdirectories) to their `MSB+` B+ tree root cluster arrays
//! 6. Directory `MSB+` B+ trees (`0x30 00 01 00` files, `0x30 00 02 00` subdirs)
//!    -> timestamps, file sizes, and `$DATA` (`0x80`) extent runs or inline bytes

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_REG, FILE_DB_TYPE_FS, FLAG_ALLOC,
    FS_TYPE_REFS, META_TYPE_DIR, META_TYPE_REG, NativeCatalogBuilder, extract_extension,
};

const MAX_REFS_ENTRIES: usize = 250_000;
const MAX_REFS_DEPTH: usize = 64;
const MAX_BTREE_NODES: usize = 4096;

#[derive(Debug, Clone)]
struct RefsExtent {
    vcn: u64,
    lcn: u64,
    len_clusters: u64,
}

#[derive(Debug, Clone)]
enum RefsDataLoc {
    Extents(Vec<RefsExtent>),
    Resident(Vec<u8>),
}

#[derive(Debug, Clone)]
struct RefsFileInfo {
    meta_addr: u64,
    parent_meta: u64,
    parent_path: String,
    name: String,
    is_dir: bool,
    size: u64,
    crtime: Option<i64>,
    mtime: Option<i64>,
    ctime: Option<i64>,
    atime: Option<i64>,
    data: RefsDataLoc,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectRefsVolume {
    fs_offset: u64,
    cluster_size: u64,
    metadata_clusters: usize,
    total_clusters: u64,
    container_shift: u32,
    container_mask: u64,
    containers: HashMap<u64, u64>,
    objects: HashMap<(u64, u64), Vec<u64>>,
    file_map: HashMap<u64, (u64, RefsDataLoc)>,
    version: (u8, u8),
}

impl DirectRefsVolume {
    pub(crate) fn open(backend: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut vbr = [0u8; 512];
        backend.read_exact(fs_offset, &mut vbr).ok()?;
        if &vbr[3..7] != b"ReFS" || &vbr[16..20] != b"FSRS" {
            return None;
        }
        let total_sectors = le64(&vbr, 24);
        let bytes_per_sector = le32(&vbr, 32) as u64;
        let sectors_per_cluster = le32(&vbr, 36) as u64;
        let major = vbr[40];
        let minor = vbr[41];
        if major < 3
            || !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
            || sectors_per_cluster == 0
            || sectors_per_cluster > 256
        {
            return None;
        }
        let cluster_size = bytes_per_sector.checked_mul(sectors_per_cluster)?;
        let total_clusters = total_sectors / sectors_per_cluster;
        // ReFS v3 metadata blocks are 16 KiB (4 clusters of 4 KiB) or 1 cluster of 64 KiB.
        let metadata_clusters = if cluster_size < 16384 {
            (16384 / cluster_size as usize).max(1)
        } else {
            1
        };

        // Read SUPB at cluster 30 (0x1e)
        let mut supb = vec![0u8; cluster_size as usize];
        backend
            .read_exact(fs_offset.checked_add(30 * cluster_size)?, &mut supb)
            .ok()?;
        if &supb[0..4] != b"SUPB" {
            return None;
        }
        let chk_off = le32(&supb, 0x70) as usize;
        let chk_cnt = (le32(&supb, 0x74) as usize).min(4);
        if chk_cnt == 0 || chk_off + chk_cnt * 8 > supb.len() {
            return None;
        }
        let mut best_chkp: Option<(u64, Vec<u8>)> = None;
        for i in 0..chk_cnt {
            let cl = le64(&supb, chk_off + i * 8);
            if cl == 0 || cl >= total_clusters {
                continue;
            }
            let mut buf = vec![0u8; cluster_size as usize * metadata_clusters];
            if backend
                .read_exact(fs_offset.saturating_add(cl * cluster_size), &mut buf)
                .is_err()
            {
                continue;
            }
            if &buf[0..4] != b"CHKP" {
                continue;
            }
            let seq = le64(&buf, 0x60);
            if best_chkp.as_ref().is_none_or(|(s, _)| seq >= *s) {
                best_chkp = Some((seq, buf));
            }
        }
        let (_, chkp) = best_chkp?;

        // Parse CHKP global root table descriptors (+0x90 = count, +0x94.. = u32 offsets)
        let root_cnt = (le32(&chkp, 0x90) as usize).min(32);
        if root_cnt < 8 || 0x94 + root_cnt * 4 > chkp.len() {
            return None;
        }
        let read_root_lcns = |idx: usize| -> Vec<u64> {
            let off = le32(&chkp, 0x94 + idx * 4) as usize;
            if off + metadata_clusters * 8 > chkp.len() {
                return Vec::new();
            }
            (0..metadata_clusters)
                .map(|k| le64(&chkp, off + k * 8))
                .collect()
        };
        let obj_table_lcns = read_root_lcns(0);
        let container_table_lcns = read_root_lcns(7);
        if obj_table_lcns.is_empty() || container_table_lcns.is_empty() {
            return None;
        }

        // First read Container Table using direct physical LCNs (Container Table itself
        // is addressed by physical cluster numbers in CHKP root[7]).
        let mut vol = Self {
            fs_offset,
            cluster_size,
            metadata_clusters,
            total_clusters,
            container_shift: 15,
            container_mask: 0x7fff,
            containers: HashMap::new(),
            objects: HashMap::new(),
            file_map: HashMap::new(),
            version: (major, minor),
        };

        let mut ct_rows = Vec::new();
        vol.collect_btree_rows_raw(backend, &container_table_lcns, true, &mut ct_rows);
        // Fallback: check cluster 40 (backup container table) if root[7] was empty
        if ct_rows.is_empty() {
            let backup_ct: Vec<u64> = (0..metadata_clusters as u64).map(|k| 40 + k).collect();
            vol.collect_btree_rows_raw(backend, &backup_ct, true, &mut ct_rows);
        }
        let mut container_size = 0x4000u64;
        for (k, v) in ct_rows {
            if k.len() >= 8 && v.len() >= 160 {
                let cid = le64(&k, 0);
                let pbase = le64(&v, 144);
                let csz = le64(&v, 152);
                if csz >= 64 && csz.is_power_of_two() {
                    container_size = csz;
                }
                vol.containers.insert(cid, pbase);
            }
        }

        // Auto-calibrate container shift against Object Table root[0] MSB+ signature!
        let mut calibrated = false;
        let guess_shift = container_size.trailing_zeros() + 1;
        for shift in [guess_shift, 15, 14, 16, 13, 12] {
            let mask = (1u64 << shift) - 1;
            vol.container_shift = shift;
            vol.container_mask = mask;
            if let Some(node) = vol.read_msb_node(backend, &obj_table_lcns, false)
                && &node[0..4] == b"MSB+"
            {
                calibrated = true;
                break;
            }
        }
        if !calibrated {
            // Try direct physical addressing (older/uncontainerized v3 layout)
            if let Some(node) = vol.read_msb_node(backend, &obj_table_lcns, true)
                && &node[0..4] == b"MSB+"
            {
                vol.containers.clear();
            } else {
                return None;
            }
        }

        // Read Object ID Table -> maps (oid_lo, oid_hi) -> [lcn0..lcn3]
        let mut obj_rows = Vec::new();
        let use_phys = vol.containers.is_empty();
        vol.collect_btree_rows_raw(backend, &obj_table_lcns, use_phys, &mut obj_rows);
        for (k, v) in obj_rows {
            if k.len() >= 16 && v.len() >= 0x20 + metadata_clusters * 8 {
                let oid_lo = le64(&k, 0);
                let oid_hi = le64(&k, 8);
                let lcns: Vec<u64> = (0..metadata_clusters)
                    .map(|i| le64(&v, 0x20 + i * 8))
                    .collect();
                if lcns.first().copied().unwrap_or(0) > 0 {
                    vol.objects.insert((oid_lo, oid_hi), lcns);
                }
            }
        }
        if !vol.objects.contains_key(&(0, 0x600)) {
            return None;
        }

        // Build file map for streaming reads
        let files = vol.collect_all_files(backend);
        if files.is_empty() {
            return None;
        }
        for f in &files {
            if !f.is_dir {
                vol.file_map.insert(f.meta_addr, (f.size, f.data.clone()));
            }
        }
        Some(vol)
    }

    fn translate_lcn(&self, lcn: u64, direct_phys: bool) -> Option<u64> {
        if direct_phys || self.containers.is_empty() {
            return (lcn < self.total_clusters).then_some(lcn);
        }
        let cid = lcn >> self.container_shift;
        let off = lcn & self.container_mask;
        let pbase = self.containers.get(&cid).copied()?;
        let phys = pbase.checked_add(off)?;
        (phys < self.total_clusters).then_some(phys)
    }

    fn read_msb_node(
        &self,
        backend: &DiskImageBackend,
        lcns: &[u64],
        direct_phys: bool,
    ) -> Option<Vec<u8>> {
        if lcns.is_empty() {
            return None;
        }
        let csz = self.cluster_size as usize;
        let mut out = vec![0u8; csz * lcns.len()];
        for (i, &lcn) in lcns.iter().enumerate() {
            let phys = self.translate_lcn(lcn, direct_phys)?;
            let byte_off = self.fs_offset.checked_add(phys.checked_mul(self.cluster_size)?)?;
            backend
                .read_exact(byte_off, &mut out[i * csz..(i + 1) * csz])
                .ok()?;
        }
        if &out[0..4] != b"MSB+" {
            return None;
        }
        Some(out)
    }

    fn collect_btree_rows_raw(
        &self,
        backend: &DiskImageBackend,
        root_lcns: &[u64],
        direct_phys: bool,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) {
        let mut stack = vec![root_lcns.to_vec()];
        let mut visited: HashSet<u64> = HashSet::new();
        while let Some(lcns) = stack.pop() {
            if visited.len() >= MAX_BTREE_NODES {
                break;
            }
            let Some(&first) = lcns.first() else {
                continue;
            };
            if first == 0 || !visited.insert(first) {
                continue;
            }
            let Some(node) = self.read_msb_node(backend, &lcns, direct_phys) else {
                continue;
            };
            let t_len = le32(&node, 0x50) as usize;
            let nh_off = 0x50usize.saturating_add(t_len);
            if nh_off + 28 > node.len() {
                continue;
            }
            let level = node[nh_off + 12];
            let rows = parse_cms_node_rows(&node, nh_off);
            if level == 0 {
                for (flags, k, v) in rows {
                    if (flags & 0x04) != 0 {
                        // Deleted / tombstone entry in B+ leaf
                        continue;
                    }
                    out.push((k, v));
                }
            } else {
                // Internal index node: each value contains child LCNs at offset 0 (4 * u64)
                for (_flags, _k, v) in rows.into_iter().rev() {
                    if v.len() >= self.metadata_clusters * 8 {
                        let child: Vec<u64> = (0..self.metadata_clusters)
                            .map(|i| le64(&v, i * 8))
                            .collect();
                        if child.first().copied().unwrap_or(0) > 0 {
                            stack.push(child);
                        }
                    }
                }
            }
        }
    }

    fn collect_all_files(&self, backend: &DiskImageBackend) -> Vec<RefsFileInfo> {
        let mut out = Vec::new();
        let mut seen_oids: HashSet<(u64, u64)> = HashSet::new();
        let mut next_meta = 2u64;
        self.walk_directory(
            backend,
            (0, 0x600),
            "/",
            1,
            0,
            &mut seen_oids,
            &mut next_meta,
            &mut out,
        );
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_directory(
        &self,
        backend: &DiskImageBackend,
        oid: (u64, u64),
        parent_path: &str,
        parent_meta: u64,
        depth: usize,
        seen_oids: &mut HashSet<(u64, u64)>,
        next_meta: &mut u64,
        out: &mut Vec<RefsFileInfo>,
    ) {
        if depth >= MAX_REFS_DEPTH || out.len() >= MAX_REFS_ENTRIES || !seen_oids.insert(oid) {
            return;
        }
        let Some(root_lcns) = self.objects.get(&oid).cloned() else {
            return;
        };
        let mut rows = Vec::new();
        let use_phys = self.containers.is_empty();
        self.collect_btree_rows_raw(backend, &root_lcns, use_phys, &mut rows);

        for (k, v) in rows {
            if out.len() >= MAX_REFS_ENTRIES {
                break;
            }
            if k.len() < 6 || k[0] != 0x30 || k[1] != 0x00 {
                continue;
            }
            let entry_kind = u16::from_le_bytes([k[2], k[3]]);
            let name = decode_utf16le(&k[4..]);
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            if entry_kind == 2 {
                // Subdirectory link -> target ObjectId at v[0..16]
                if v.len() < 16 {
                    continue;
                }
                let child_oid = (le64(&v, 0), le64(&v, 8));
                let meta_addr = *next_meta;
                *next_meta += 1;
                let (cr, mt, ct, at) = if v.len() >= 0x40 {
                    (
                        filetime_to_unix(le64(&v, 0x18)),
                        filetime_to_unix(le64(&v, 0x20)),
                        filetime_to_unix(le64(&v, 0x28)),
                        filetime_to_unix(le64(&v, 0x30)),
                    )
                } else {
                    (None, None, None, None)
                };
                out.push(RefsFileInfo {
                    meta_addr,
                    parent_meta,
                    parent_path: parent_path.to_owned(),
                    name: name.clone(),
                    is_dir: true,
                    size: 0,
                    crtime: cr,
                    mtime: mt,
                    ctime: ct,
                    atime: at,
                    data: RefsDataLoc::Resident(Vec::new()),
                });
                let child_parent = if parent_path == "/" {
                    format!("/{name}/")
                } else {
                    format!("{parent_path}{name}/")
                };
                self.walk_directory(
                    backend,
                    child_oid,
                    &child_parent,
                    meta_addr,
                    depth + 1,
                    seen_oids,
                    next_meta,
                    out,
                );
            } else if entry_kind == 1 {
                // Regular file entry with embedded attribute CMSNode
                let (cr, mt, ct, at) = if v.len() >= 0x48 {
                    (
                        filetime_to_unix(le64(&v, 0x28)),
                        filetime_to_unix(le64(&v, 0x30)),
                        filetime_to_unix(le64(&v, 0x38)),
                        filetime_to_unix(le64(&v, 0x40)),
                    )
                } else {
                    (None, None, None, None)
                };
                let (size, data) = parse_refs_file_data(&v, backend, self);
                let meta_addr = *next_meta;
                *next_meta += 1;
                out.push(RefsFileInfo {
                    meta_addr,
                    parent_meta,
                    parent_path: parent_path.to_owned(),
                    name,
                    is_dir: false,
                    size,
                    crtime: cr,
                    mtime: mt,
                    ctime: ct,
                    atime: at,
                    data,
                });
            }
        }
    }

    pub(crate) fn catalog_into(
        &self,
        backend: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let files = self.collect_all_files(backend);
        if files.is_empty() {
            return 0;
        }
        let fs_obj_id = builder.alloc_obj_id();
        let data_source_obj_id = builder.image_obj_id;
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_REFS,
            block_size: self.cluster_size,
            block_count: self.total_clusters,
            root_inum: 1,
            first_inum: 1,
            last_inum: files.len() as i64 + 1,
            label: format!("ReFS {}.{}", self.version.0, self.version.1),
        });

        let mut dir_obj_ids: HashMap<u64, i64> = HashMap::new();
        dir_obj_ids.insert(1, fs_obj_id);

        let mut added = 0usize;
        for f in files {
            let obj_id = builder.alloc_obj_id();
            let p_obj = dir_obj_ids.get(&f.parent_meta).copied().unwrap_or(fs_obj_id);
            if f.is_dir {
                dir_obj_ids.insert(f.meta_addr, obj_id);
            }
            let ext = if f.is_dir {
                String::new()
            } else {
                extract_extension(f.name.as_bytes())
            };
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id: p_obj,
                fs_obj_id,
                data_source_obj_id,
                db_type: FILE_DB_TYPE_FS,
                attr_type: None,
                attr_id: None,
                name: f.name.into_bytes(),
                meta_addr: f.meta_addr as i64,
                meta_seq: 0,
                dir_type: if f.is_dir { DIR_TYPE_DIR } else { DIR_TYPE_REG },
                meta_type: if f.is_dir { META_TYPE_DIR } else { META_TYPE_REG },
                dir_flags: FLAG_ALLOC,
                meta_flags: FLAG_ALLOC,
                size: f.size as i64,
                ctime: f.ctime,
                crtime: f.crtime,
                atime: f.atime,
                mtime: f.mtime,
                mode: if f.is_dir { 0o755 } else { 0o644 },
                uid: Some(0),
                gid: Some(0),
                parent_path: f.parent_path.into_bytes(),
                extension: ext,
                has_layout: false,
            });
            added += 1;
        }
        added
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
        let Some((file_size, loc)) = self.file_map.get(&meta_addr) else {
            return Ok(false);
        };
        let actual_size = (*file_size).min(expected_size);
        if offset >= actual_size || length == 0 {
            return Ok(true);
        }
        let mut remaining = length.min(actual_size - offset);
        match loc {
            RefsDataLoc::Resident(bytes) => {
                let start = (offset as usize).min(bytes.len());
                let end = start.saturating_add(remaining as usize).min(bytes.len());
                if end > start {
                    writer.write_all(&bytes[start..end])?;
                }
                let wrote = (end - start) as u64;
                if wrote < remaining {
                    write_zeros(writer, remaining - wrote)?;
                }
                Ok(true)
            }
            RefsDataLoc::Extents(extents) => {
                let csz = self.cluster_size;
                let mut cur_off = offset;
                let mut buf = vec![0u8; 65536];
                while remaining > 0 {
                    let vcn = cur_off / csz;
                    let in_cluster = cur_off % csz;
                    let ext = extents
                        .iter()
                        .find(|e| vcn >= e.vcn && vcn < e.vcn.saturating_add(e.len_clusters));
                    let Some(ext) = ext else {
                        let step = remaining.min(csz - in_cluster);
                        write_zeros(writer, step)?;
                        cur_off += step;
                        remaining -= step;
                        continue;
                    };
                    let clusters_left = ext.vcn + ext.len_clusters - vcn;
                    let run_bytes_left = clusters_left.saturating_mul(csz).saturating_sub(in_cluster);
                    let to_read = remaining.min(run_bytes_left);
                    let use_phys = self.containers.is_empty();
                    let lcn_at_vcn = ext.lcn.saturating_add(vcn - ext.vcn);
                    let Some(phys) = self.translate_lcn(lcn_at_vcn, use_phys) else {
                        write_zeros(writer, to_read)?;
                        cur_off += to_read;
                        remaining -= to_read;
                        continue;
                    };
                    let mut disk_off = self
                        .fs_offset
                        .saturating_add(phys.saturating_mul(csz))
                        .saturating_add(in_cluster);
                    let mut left_in_run = to_read;
                    while left_in_run > 0 {
                        let chunk = (left_in_run as usize).min(buf.len());
                        backend.read_exact(disk_off, &mut buf[..chunk])?;
                        writer.write_all(&buf[..chunk])?;
                        disk_off += chunk as u64;
                        left_in_run -= chunk as u64;
                    }
                    cur_off += to_read;
                    remaining -= to_read;
                }
                Ok(true)
            }
        }
    }
}

fn parse_refs_file_data(
    v: &[u8],
    backend: &DiskImageBackend,
    vol: &DirectRefsVolume,
) -> (u64, RefsDataLoc) {
    if v.len() < 0x80 {
        return (0, RefsDataLoc::Resident(Vec::new()));
    }
    let nh1 = le32(v, 0) as usize;
    if nh1 < 0x40 || nh1 + 28 > v.len() {
        return (0, RefsDataLoc::Resident(Vec::new()));
    }
    let attr_rows = parse_cms_node_rows(v, nh1);
    for (_fl, ek, ev) in attr_rows {
        // Default $DATA attribute key ends with 0x00000080 (or has 0x80 at offset 8)
        let is_data = (ek.len() >= 12 && le32(&ek, 8) == 0x80)
            || (ek.len() >= 4 && le32(&ek, 0) == 0x80);
        if !is_data || ev.len() < 0x50 {
            continue;
        }
        // Data size sits at ev[0x44..0x4c] (in v3.4) or ev[0x48..0x50]
        let sz_44 = le64(&ev, 0x44);
        let alloc_sz = le64(&v, 0x60);
        let data_size = if sz_44 > 0 && (alloc_sz == 0 || sz_44 <= alloc_sz.saturating_add(vol.cluster_size)) {
            sz_44
        } else if ev.len() >= 0x50 {
            let sz_48 = le64(&ev, 0x48);
            if sz_48 > 0 && sz_48 < (1u64 << 48) {
                sz_48
            } else {
                alloc_sz
            }
        } else {
            alloc_sz
        };

        let nh2 = le32(&ev, 0) as usize;
        if nh2 < 0x40 || nh2 + 28 > ev.len() {
            return (data_size, RefsDataLoc::Resident(Vec::new()));
        }
        let mut extents = Vec::new();
        collect_extent_node(&ev, nh2, backend, vol, &mut extents, 0);
        if !extents.is_empty() {
            extents.sort_by_key(|e| e.vcn);
            return (data_size, RefsDataLoc::Extents(extents));
        }
        return (data_size, RefsDataLoc::Resident(Vec::new()));
    }
    (0, RefsDataLoc::Resident(Vec::new()))
}

fn collect_extent_node(
    buf: &[u8],
    nh_off: usize,
    backend: &DiskImageBackend,
    vol: &DirectRefsVolume,
    out: &mut Vec<RefsExtent>,
    depth: usize,
) {
    if depth >= 8 || nh_off + 28 > buf.len() {
        return;
    }
    let level = buf[nh_off + 12];
    let flags = buf[nh_off + 13];
    let k_start = le32(buf, nh_off + 16) as usize;
    let k_cnt = (le32(buf, nh_off + 20) as usize).min(2048);

    // Compact extent leaf (flags & 0x04 != 0, level == 0): fixed-layout records
    // directly at nh_off + rel: [vcn: u64, lcn: u64, meta: u32, pad: u32, len: u64]
    if level == 0 && (flags & 0x04) != 0 {
        for i in 0..k_cnt {
            let idx_off = nh_off + k_start + i * 4;
            if idx_off + 4 > buf.len() {
                break;
            }
            let rel = (le32(buf, idx_off) & 0xFFFF) as usize;
            let eo = nh_off + rel;
            if eo + 32 <= buf.len() {
                let vcn = le64(buf, eo);
                let lcn = le64(buf, eo + 8);
                let len = le64(buf, eo + 24);
                if lcn > 0 && len > 0 && len < (1u64 << 32) {
                    out.push(RefsExtent {
                        vcn,
                        lcn,
                        len_clusters: len,
                    });
                }
            }
        }
        return;
    }

    let rows = parse_cms_node_rows(buf, nh_off);
    if level == 0 {
        for (_fl, k, v) in rows {
            if k.len() >= 8 && v.len() >= 16 {
                let vcn = le64(&k, 0);
                let len = le64(&v, 0);
                let lcn = le64(&v, 8);
                if lcn > 0 && len > 0 && len < (1u64 << 32) {
                    out.push(RefsExtent {
                        vcn,
                        lcn,
                        len_clusters: len,
                    });
                }
            }
        }
    } else {
        // Internal extent index pointing to external MSB+ child blocks
        let use_phys = vol.containers.is_empty();
        for (_fl, _k, v) in rows {
            if v.len() >= vol.metadata_clusters * 8 {
                let lcns: Vec<u64> = (0..vol.metadata_clusters)
                    .map(|i| le64(&v, i * 8))
                    .collect();
                if let Some(child_node) = vol.read_msb_node(backend, &lcns, use_phys) {
                    let t_len = le32(&child_node, 0x50) as usize;
                    let c_nh = 0x50usize.saturating_add(t_len);
                    collect_extent_node(&child_node, c_nh, backend, vol, out, depth + 1);
                }
            }
        }
    }
}

fn parse_cms_node_rows(buf: &[u8], nh_off: usize) -> Vec<(u16, Vec<u8>, Vec<u8>)> {
    if nh_off + 28 > buf.len() {
        return Vec::new();
    }
    let k_start = le32(buf, nh_off + 16) as usize;
    let k_cnt = (le32(buf, nh_off + 20) as usize).min(4096);
    let mut rows = Vec::with_capacity(k_cnt.min(64));
    for i in 0..k_cnt {
        let idx_off = nh_off.saturating_add(k_start).saturating_add(i * 4);
        if idx_off + 4 > buf.len() {
            break;
        }
        let rel = (le32(buf, idx_off) & 0xFFFF) as usize;
        let eo = nh_off.saturating_add(rel);
        if eo + 14 > buf.len() {
            continue;
        }
        let _tot_sz = le32(buf, eo);
        let k_off = u16::from_le_bytes([buf[eo + 4], buf[eo + 5]]) as usize;
        let k_len = u16::from_le_bytes([buf[eo + 6], buf[eo + 7]]) as usize;
        let e_flags = u16::from_le_bytes([buf[eo + 8], buf[eo + 9]]);
        let v_off = u16::from_le_bytes([buf[eo + 10], buf[eo + 11]]) as usize;
        let v_len = u16::from_le_bytes([buf[eo + 12], buf[eo + 13]]) as usize;
        let ks = eo.saturating_add(k_off);
        let ke = ks.saturating_add(k_len);
        let vs = eo.saturating_add(v_off);
        let ve = vs.saturating_add(v_len);
        if ke > buf.len() || ve > buf.len() {
            continue;
        }
        rows.push((e_flags, buf[ks..ke].to_vec(), buf[vs..ve].to_vec()));
    }
    rows
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn filetime_to_unix(ft: u64) -> Option<i64> {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if ft <= EPOCH_DIFF {
        return None;
    }
    Some(((ft - EPOCH_DIFF) / 10_000_000) as i64)
}

fn write_zeros<W: Write>(writer: &mut W, mut count: u64) -> io::Result<()> {
    const ZEROS: [u8; 4096] = [0u8; 4096];
    while count > 0 {
        let n = (count as usize).min(ZEROS.len());
        writer.write_all(&ZEROS[..n])?;
        count -= n as u64;
    }
    Ok(())
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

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
