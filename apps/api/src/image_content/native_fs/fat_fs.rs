//! Pure-Rust read-only FAT12 / FAT16 / FAT32 and exFAT catalogers and direct
//! in-process random-access readers (`DirectFatVolume`, `DirectExfatVolume`).
//!
//! Eliminates `tsk_loaddb` and per-file `icat` spawns on SD cards, USB drives,
//! EFI System Partitions, and DOS/FAT/exFAT disk images.
//!
//! Encoding note:
//! To allow stateless direct reading using the standard TSK `(meta_addr, attr_id)`
//! catalog columns without changing any downstream APIs:
//! - `meta_addr` stores a unique synthetic entry ID (matching TSK semantics), and
//! - `attr_type = 1` (for FAT) / `2` (for exFAT contiguous) / `3` (for exFAT FAT-chained)
//!   with `attr_id = first_cluster`! (Wait: FAT32/exFAT clusters are 32-bit, so we store
//!   `meta_addr = first_cluster` for regular files when `attr_type` encodes cluster mode, OR
//!   even cleaner: `meta_addr = ((first_cluster as u64) << 1) | contiguous_bit`, which fits
//!   cleanly inside positive `i64` and gives O(1) cluster lookup directly from `meta_addr`!)

use std::collections::HashSet;
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, CatalogLayoutRow, DIR_TYPE_DIR, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FILE_DB_TYPE_UNALLOC_BLOCKS, FILE_DB_TYPE_VIRTUAL_DIR, FLAG_ALLOC, FLAG_UNALLOC, FS_TYPE_EXFAT,
    FS_TYPE_FAT12, FS_TYPE_FAT16, FS_TYPE_FAT32, META_TYPE_DIR, META_TYPE_REG, META_TYPE_VIRT,
    NativeCatalogBuilder, extract_extension,
};

const MAX_DIR_DEPTH: usize = 64;
const MAX_DIR_CLUSTERS: usize = 8_192;
const MAX_FILE_CLUSTERS: usize = 4_000_000;
const MAX_CATALOG_ENTRIES: usize = 2_000_000;

/// Bit encoding in `meta_addr` for FAT/exFAT files:
/// `(first_cluster << 1) | (no_fat_chain ? 1 : 0)` — always non-negative `i64`.
#[inline]
fn encode_cluster_addr(first_cluster: u32, contiguous: bool) -> i64 {
    ((u64::from(first_cluster) << 1) | u64::from(contiguous)) as i64
}

#[inline]
fn decode_cluster_addr(meta_addr: u64) -> (u32, bool) {
    let contiguous = (meta_addr & 1) != 0;
    let cluster = (meta_addr >> 1) as u32;
    (cluster, contiguous)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FatKind {
    Fat12,
    Fat16,
    Fat32,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectFatVolume {
    fs_offset: u64,
    kind: FatKind,
    #[allow(dead_code)]
    bytes_per_sector: u64,
    #[allow(dead_code)]
    sectors_per_cluster: u64,
    cluster_size: u64,
    fat_offset: u64,
    fat_size_bytes: u64,
    root_dir_offset: u64,
    root_dir_bytes: u64,
    root_cluster: u32,
    data_offset: u64,
    cluster_count: u32,
    #[allow(dead_code)]
    total_sectors: u64,
    label: String,
}

impl DirectFatVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut bpb = [0u8; 512];
        image.read_exact(fs_offset, &mut bpb).ok()?;
        if let Some(vol) = Self::open_from_bpb(fs_offset, &bpb) {
            return Some(vol);
        }
        // FAT32 keeps an identical backup boot sector at sector 6 (offset + 3072).
        // Checking sector 6 automatically recovers FAT32 images whose primary VBR
        // was wiped or corrupted (matching Sleuth Kit's `fatfs_open` fallback).
        if let Some(backup_off) = fs_offset.checked_add(6 * 512)
            && image.read_exact(backup_off, &mut bpb).is_ok()
            && let Some(vol) = Self::open_from_bpb(fs_offset, &bpb)
            && vol.kind == FatKind::Fat32
        {
            return Some(vol);
        }
        None
    }

    fn open_from_bpb(fs_offset: u64, bpb: &[u8; 512]) -> Option<Self> {
        if bpb[510] != 0x55 || bpb[511] != 0xAA {
            return None;
        }
        if &bpb[3..11] == b"NTFS    " || &bpb[3..11] == b"EXFAT   " {
            return None;
        }
        let bytes_per_sector = u16::from_le_bytes([bpb[11], bpb[12]]) as u64;
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
            return None;
        }
        let sectors_per_cluster = bpb[13] as u64;
        if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
            return None;
        }
        let reserved_sectors = u16::from_le_bytes([bpb[14], bpb[15]]) as u64;
        let num_fats = bpb[16] as u64;
        if reserved_sectors == 0 || !(1..=4).contains(&num_fats) {
            return None;
        }
        let root_entry_count = u16::from_le_bytes([bpb[17], bpb[18]]) as u64;
        let total_sectors_16 = u16::from_le_bytes([bpb[19], bpb[20]]) as u64;
        let media = bpb[21];
        if media != 0xF0 && media < 0xF8 {
            return None;
        }
        let fat_size_16 = u16::from_le_bytes([bpb[22], bpb[23]]) as u64;
        let total_sectors_32 = u32::from_le_bytes(bpb[32..36].try_into().ok()?) as u64;
        let total_sectors = if total_sectors_16 != 0 {
            total_sectors_16
        } else {
            total_sectors_32
        };
        if total_sectors < 16 {
            return None;
        }
        let fat_size_32 = u32::from_le_bytes(bpb[36..40].try_into().ok()?) as u64;
        let fat_size_sectors = if fat_size_16 != 0 {
            fat_size_16
        } else {
            fat_size_32
        };
        if fat_size_sectors == 0 {
            return None;
        }

        let root_dir_sectors =
            (root_entry_count * 32).div_ceil(bytes_per_sector);
        let first_data_sector = reserved_sectors
            .checked_add(num_fats.checked_mul(fat_size_sectors)?)?
            .checked_add(root_dir_sectors)?;
        if first_data_sector >= total_sectors {
            return None;
        }
        let data_sectors = total_sectors - first_data_sector;
        let cluster_count = data_sectors / sectors_per_cluster;
        if cluster_count < 2 || cluster_count > 0x0FFF_FFF0 {
            return None;
        }

        // Standard Microsoft FAT specification classification by cluster count,
        // with explicit FAT32 BPB override (`root_entry_count == 0 && fat_size_16 == 0 && fat_size_32 > 0`)
        // for small USB/CTF volumes created with `mkfs.fat -F 32` (< 65525 clusters).
        let kind = if root_entry_count == 0 && fat_size_16 == 0 && fat_size_32 > 0 {
            FatKind::Fat32
        } else if cluster_count < 4085 {
            FatKind::Fat12
        } else if cluster_count < 65525 {
            FatKind::Fat16
        } else {
            FatKind::Fat32
        };
        let root_cluster = if kind == FatKind::Fat32 {
            let rc = u32::from_le_bytes(bpb[44..48].try_into().ok()?);
            if rc < 2 {
                return None;
            }
            rc
        } else {
            if root_entry_count == 0 {
                return None;
            }
            0
        };

        let label_bytes = if kind == FatKind::Fat32 {
            &bpb[71..82]
        } else {
            &bpb[43..54]
        };
        let label = String::from_utf8_lossy(label_bytes).trim().to_owned();
        let fat_offset = fs_offset.checked_add(reserved_sectors * bytes_per_sector)?;
        let root_dir_offset = fs_offset
            .checked_add((reserved_sectors + num_fats * fat_size_sectors) * bytes_per_sector)?;
        let data_offset = fs_offset.checked_add(first_data_sector * bytes_per_sector)?;

        Some(Self {
            fs_offset,
            kind,
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size: sectors_per_cluster * bytes_per_sector,
            fat_offset,
            fat_size_bytes: fat_size_sectors * bytes_per_sector,
            root_dir_offset,
            root_dir_bytes: root_dir_sectors * bytes_per_sector,
            root_cluster,
            data_offset,
            cluster_count: cluster_count as u32,
            total_sectors,
            label,
        })
    }

    fn is_eoc(&self, val: u32) -> bool {
        match self.kind {
            FatKind::Fat12 => val >= 0x0FF8 || val < 2,
            FatKind::Fat16 => val >= 0xFFF8 || val < 2,
            FatKind::Fat32 => val >= 0x0FFF_FFF8 || val < 2,
        }
    }

    fn is_valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && (cluster - 2) < self.cluster_count
    }

    fn cluster_disk_offset(&self, cluster: u32) -> Option<u64> {
        if !self.is_valid_cluster(cluster) {
            return None;
        }
        self.data_offset
            .checked_add(u64::from(cluster - 2).checked_mul(self.cluster_size)?)
    }

    fn read_fat_entry(&self, image: &DiskImageBackend, cluster: u32) -> io::Result<u32> {
        match self.kind {
            FatKind::Fat12 => {
                let off = u64::from(cluster) + u64::from(cluster / 2);
                if off + 2 > self.fat_size_bytes {
                    return Ok(0x0FFF);
                }
                let mut b = [0u8; 2];
                image.read_exact(self.fat_offset + off, &mut b)?;
                let raw = u16::from_le_bytes(b);
                Ok(if cluster & 1 == 1 {
                    (raw >> 4) as u32
                } else {
                    (raw & 0x0FFF) as u32
                })
            }
            FatKind::Fat16 => {
                let off = u64::from(cluster) * 2;
                if off + 2 > self.fat_size_bytes {
                    return Ok(0xFFFF);
                }
                let mut b = [0u8; 2];
                image.read_exact(self.fat_offset + off, &mut b)?;
                Ok(u16::from_le_bytes(b) as u32)
            }
            FatKind::Fat32 => {
                let off = u64::from(cluster) * 4;
                if off + 4 > self.fat_size_bytes {
                    return Ok(0x0FFF_FFFF);
                }
                let mut b = [0u8; 4];
                image.read_exact(self.fat_offset + off, &mut b)?;
                Ok(u32::from_le_bytes(b) & 0x0FFF_FFFF)
            }
        }
    }

    fn cluster_chain(
        &self,
        image: &DiskImageBackend,
        start_cluster: u32,
        needed_clusters: usize,
        recover_deleted: bool,
    ) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let cap = needed_clusters.min(MAX_FILE_CLUSTERS);
        let mut cur = start_cluster;
        while chain.len() < cap && self.is_valid_cluster(cur) && seen.insert(cur) {
            chain.push(cur);
            match self.read_fat_entry(image, cur) {
                Ok(next) if !self.is_eoc(next) && self.is_valid_cluster(next) => cur = next,
                _ => break,
            }
        }
        // For deleted files whose FAT chain was zeroed, recover contiguous clusters starting at start_cluster.
        if recover_deleted && chain.len() < cap && self.is_valid_cluster(start_cluster) {
            let mut next = chain.last().copied().unwrap_or(start_cluster).saturating_add(1);
            while chain.len() < cap && self.is_valid_cluster(next) {
                chain.push(next);
                next = next.saturating_add(1);
            }
        }
        chain
    }

    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        recover_deleted: bool,
        expected_size: u64,
        mut offset: u64,
        mut remaining: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        if remaining == 0 {
            return Ok(true);
        }
        if offset.saturating_add(remaining) > expected_size {
            return Ok(false);
        }
        let (start_cluster, _) = decode_cluster_addr(meta_addr);
        if !self.is_valid_cluster(start_cluster) {
            return Ok(false);
        }
        let needed_clusters =
            (offset + remaining).div_ceil(self.cluster_size) as usize;
        let chain = self.cluster_chain(image, start_cluster, needed_clusters, recover_deleted);
        if (chain.len() as u64) * self.cluster_size < offset + remaining {
            return Ok(false);
        }
        let cs = self.cluster_size;
        let mut stack_buf = [0u8; 8192];
        let mut heap_buf = if remaining > stack_buf.len() as u64 {
            vec![0u8; (remaining as usize).min(256 * 1024).max(cs as usize)]
        } else {
            Vec::new()
        };
        let buf: &mut [u8] = if heap_buf.is_empty() {
            &mut stack_buf
        } else {
            &mut heap_buf
        };
        while remaining > 0 {
            let cidx = (offset / cs) as usize;
            let in_c = (offset % cs) as usize;
            let first_cluster = chain[cidx];
            // Coalesce contiguous clusters into one read_exact syscall up to buf.len().
            let mut run_clusters = 1usize;
            while cidx + run_clusters < chain.len()
                && chain[cidx + run_clusters] == first_cluster + run_clusters as u32
                && (run_clusters as u64 * cs) < (buf.len() as u64 + in_c as u64)
            {
                run_clusters += 1;
            }
            let run_avail = (run_clusters as u64 * cs).saturating_sub(in_c as u64);
            let take = remaining.min(run_avail).min(buf.len() as u64) as usize;
            let Some(disk_off) = self.cluster_disk_offset(first_cluster) else {
                return Ok(false);
            };
            image.read_exact(disk_off + in_c as u64, &mut buf[..take])?;
            writer.write_all(&buf[..take])?;
            offset += take as u64;
            remaining -= take as u64;
        }
        Ok(true)
    }

    pub(crate) fn catalog_into(
        &self,
        image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let fs_obj_id = builder.alloc_obj_id();
        let fs_type = match self.kind {
            FatKind::Fat12 => FS_TYPE_FAT12,
            FatKind::Fat16 => FS_TYPE_FAT16,
            FatKind::Fat32 => FS_TYPE_FAT32,
        };
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type,
            block_size: self.bytes_per_sector,
            block_count: self.total_sectors,
            root_inum: 2,
            first_inum: 2,
            last_inum: u64::from(self.cluster_count) as i64 + 2,
            label: if self.label.is_empty() {
                format!("{:?}", self.kind)
            } else {
                self.label.clone()
            },
        });

        let start_count = builder.files.len();
        let mut visited_dirs: HashSet<u32> = HashSet::new();

        // Read root directory bytes
        let root_bytes = if self.kind == FatKind::Fat32 {
            visited_dirs.insert(self.root_cluster);
            self.read_dir_cluster_chain(image, self.root_cluster)
        } else {
            let mut buf = vec![0u8; self.root_dir_bytes.min(4 * 1024 * 1024) as usize];
            if image.read_exact(self.root_dir_offset, &mut buf).is_ok() {
                buf
            } else {
                Vec::new()
            }
        };

        let mut stack: Vec<(Vec<u8>, i64, Vec<u8>, usize)> =
            vec![(root_bytes, fs_obj_id, b"/".to_vec(), 0)];

        while let Some((dir_bytes, dir_obj_id, parent_path, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH || builder.files.len() >= MAX_CATALOG_ENTRIES {
                continue;
            }
            for entry in parse_fat_directory(&dir_bytes) {
                if builder.files.len() >= MAX_CATALOG_ENTRIES {
                    break;
                }
                let obj_id = builder.alloc_obj_id();
                let (dir_type, meta_type) = if entry.is_dir {
                    (DIR_TYPE_DIR, META_TYPE_DIR)
                } else {
                    (DIR_TYPE_REG, META_TYPE_REG)
                };
                let flags = if entry.deleted { FLAG_UNALLOC } else { FLAG_ALLOC };
                let ext = if entry.is_dir {
                    String::new()
                } else {
                    extract_extension(entry.name.as_bytes())
                };
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: dir_obj_id,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: entry.name.as_bytes().to_vec(),
                    meta_addr: encode_cluster_addr(entry.first_cluster, false),
                    meta_seq: 0,
                    dir_type,
                    meta_type,
                    dir_flags: flags,
                    meta_flags: flags,
                    size: if entry.is_dir { 0 } else { entry.size as i64 },
                    ctime: None,
                    crtime: entry.crtime,
                    atime: entry.atime,
                    mtime: entry.mtime,
                    mode: 0,
                    uid: None,
                    gid: None,
                    parent_path: parent_path.clone(),
                    extension: ext,
                    has_layout: false,
                });

                if entry.is_dir
                    && !entry.deleted
                    && self.is_valid_cluster(entry.first_cluster)
                    && visited_dirs.insert(entry.first_cluster)
                {
                    let sub_bytes = self.read_dir_cluster_chain(image, entry.first_cluster);
                    let mut child_path =
                        Vec::with_capacity(parent_path.len() + entry.name.len() + 1);
                    child_path.extend_from_slice(&parent_path);
                    child_path.extend_from_slice(entry.name.as_bytes());
                    child_path.push(b'/');
                    stack.push((sub_bytes, obj_id, child_path, depth + 1));
                }
            }
        }

        self.catalog_unallocated_clusters(image, fs_obj_id, builder);

        builder.files.len() - start_count
    }

    fn catalog_unallocated_clusters(
        &self,
        image: &DiskImageBackend,
        fs_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) {
        const MAX_UNALLOC_RUNS: usize = 32_768;
        if self.fat_size_bytes == 0 || self.fat_size_bytes > 64 * 1024 * 1024 {
            return;
        }
        let mut fat = vec![0u8; self.fat_size_bytes as usize];
        if image.read_exact(self.fat_offset, &mut fat).is_err() {
            return;
        }
        let mut runs: Vec<(u32, u32)> = Vec::new();
        let mut cur_start: Option<u32> = None;
        let max_cluster = self.cluster_count.saturating_add(2);
        for c in 2..max_cluster {
            let val = match self.kind {
                FatKind::Fat12 => {
                    let off = (c as usize) + (c as usize) / 2;
                    if off + 2 > fat.len() {
                        break;
                    }
                    let raw = u16::from_le_bytes([fat[off], fat[off + 1]]);
                    if c & 1 == 1 { (raw >> 4) as u32 } else { (raw & 0x0FFF) as u32 }
                }
                FatKind::Fat16 => {
                    let off = (c as usize) * 2;
                    if off + 2 > fat.len() {
                        break;
                    }
                    u16::from_le_bytes([fat[off], fat[off + 1]]) as u32
                }
                FatKind::Fat32 => {
                    let off = (c as usize) * 4;
                    if off + 4 > fat.len() {
                        break;
                    }
                    u32::from_le_bytes([fat[off], fat[off + 1], fat[off + 2], fat[off + 3]])
                        & 0x0FFF_FFFF
                }
            };
            if val == 0 {
                if cur_start.is_none() {
                    cur_start = Some(c);
                }
            } else if let Some(s) = cur_start.take() {
                runs.push((s, c - s));
                if runs.len() >= MAX_UNALLOC_RUNS {
                    break;
                }
            }
        }
        if let Some(s) = cur_start.take()
            && max_cluster > s
            && runs.len() < MAX_UNALLOC_RUNS
        {
            runs.push((s, max_cluster - s));
        }
        if runs.is_empty() {
            return;
        }
        let max_fs_end = self
            .fs_offset
            .saturating_add(self.total_sectors.saturating_mul(self.bytes_per_sector))
            .min(builder.image_size);
        let unalloc_dir_id = builder.alloc_obj_id();
        builder.files.push(CatalogFileRow {
            obj_id: unalloc_dir_id,
            parent_obj_id: fs_obj_id,
            fs_obj_id,
            data_source_obj_id: builder.image_obj_id,
            db_type: FILE_DB_TYPE_VIRTUAL_DIR,
            attr_type: None,
            attr_id: None,
            name: b"$Unalloc".to_vec(),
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
            mode: 0,
            uid: None,
            gid: None,
            parent_path: b"/".to_vec(),
            extension: String::new(),
            has_layout: false,
        });
        for (idx, (start_c, len_c)) in runs.into_iter().enumerate() {
            let Some(byte_start) = self.cluster_disk_offset(start_c) else {
                continue;
            };
            let Some(byte_len) = u64::from(len_c).checked_mul(self.cluster_size) else {
                continue;
            };
            let Some(byte_end) = byte_start.checked_add(byte_len) else {
                continue;
            };
            if byte_end > max_fs_end {
                continue;
            }
            let rel_start = byte_start - self.fs_offset;
            let obj_id = builder.alloc_obj_id();
            let name = format!("Unalloc_{fs_obj_id}_{rel_start}_{}", rel_start + byte_len);
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id: unalloc_dir_id,
                fs_obj_id,
                data_source_obj_id: builder.image_obj_id,
                db_type: FILE_DB_TYPE_UNALLOC_BLOCKS,
                attr_type: None,
                attr_id: None,
                name: name.into_bytes(),
                meta_addr: 0,
                meta_seq: 0,
                dir_type: DIR_TYPE_REG,
                meta_type: META_TYPE_REG,
                dir_flags: FLAG_UNALLOC,
                meta_flags: FLAG_UNALLOC,
                size: byte_len as i64,
                ctime: None,
                crtime: None,
                atime: None,
                mtime: None,
                mode: 0,
                uid: None,
                gid: None,
                parent_path: b"/$Unalloc/".to_vec(),
                extension: String::new(),
                has_layout: true,
            });
            builder.layouts.push(CatalogLayoutRow {
                obj_id,
                byte_start: byte_start as i64,
                byte_len: byte_len as i64,
                sequence: idx as i64,
            });
        }
    }

    fn read_dir_cluster_chain(&self, image: &DiskImageBackend, start_cluster: u32) -> Vec<u8> {
        let chain = self.cluster_chain(image, start_cluster, MAX_DIR_CLUSTERS, false);
        let max_bytes = (chain.len() as u64 * self.cluster_size).min(32 * 1024 * 1024) as usize;
        let mut out = vec![0u8; max_bytes];
        let mut pos = 0usize;
        for c in chain {
            if pos >= out.len() {
                break;
            }
            let take = (self.cluster_size as usize).min(out.len() - pos);
            if let Some(off) = self.cluster_disk_offset(c)
                && image.read_exact(off, &mut out[pos..pos + take]).is_ok()
            {
                pos += take;
            } else {
                break;
            }
        }
        out.truncate(pos);
        out
    }
}

struct FatDirEntry {
    name: String,
    is_dir: bool,
    deleted: bool,
    first_cluster: u32,
    size: u32,
    crtime: Option<i64>,
    mtime: Option<i64>,
    atime: Option<i64>,
}

fn parse_fat_directory(data: &[u8]) -> Vec<FatDirEntry> {
    let mut out = Vec::new();
    let mut lfn_parts: Vec<(u8, u8, Vec<u16>)> = Vec::new();
    for raw in data.chunks_exact(32) {
        let first = raw[0];
        if first == 0x00 {
            break;
        }
        let attr = raw[11];
        if attr == 0x0F {
            // Long File Name (LFN) entry
            let ord = first & 0x1F;
            let cksum = raw[13];
            let mut chars = Vec::with_capacity(13);
            for &off in &[1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30] {
                let code = u16::from_le_bytes([raw[off], raw[off + 1]]);
                if code == 0x0000 || code == 0xFFFF {
                    break;
                }
                chars.push(code);
            }
            lfn_parts.push((ord, cksum, chars));
            continue;
        }
        // Skip volume labels
        if (attr & 0x08) != 0 {
            lfn_parts.clear();
            continue;
        }
        let deleted = first == 0xE5;
        let is_dir = (attr & 0x10) != 0;
        let sfn_cksum = fat_sfn_checksum(&raw[0..11]);
        let lfn_name = if !lfn_parts.is_empty()
            && (deleted || lfn_parts.iter().all(|(_, ck, _)| *ck == sfn_cksum))
        {
            lfn_parts.sort_by_key(|(ord, _, _)| *ord);
            let mut full: Vec<u16> = Vec::new();
            for (_, _, part) in &lfn_parts {
                full.extend_from_slice(part);
            }
            let s = String::from_utf16_lossy(&full).trim().to_owned();
            if s.is_empty() { None } else { Some(s) }
        } else {
            None
        };
        lfn_parts.clear();

        let name = lfn_name.unwrap_or_else(|| decode_sfn(&raw[0..11], raw[12], deleted));
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let cl_hi = u16::from_le_bytes([raw[20], raw[21]]) as u32;
        let cl_lo = u16::from_le_bytes([raw[26], raw[27]]) as u32;
        let first_cluster = (cl_hi << 16) | cl_lo;
        let size = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        let crtime = dos_datetime_to_unix(
            u16::from_le_bytes([raw[16], raw[17]]),
            u16::from_le_bytes([raw[14], raw[15]]),
        );
        let atime = dos_datetime_to_unix(u16::from_le_bytes([raw[18], raw[19]]), 0);
        let mtime = dos_datetime_to_unix(
            u16::from_le_bytes([raw[24], raw[25]]),
            u16::from_le_bytes([raw[22], raw[23]]),
        );
        out.push(FatDirEntry {
            name,
            is_dir,
            deleted,
            first_cluster,
            size,
            crtime,
            mtime,
            atime,
        });
    }
    out
}

fn fat_sfn_checksum(sfn: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for &b in sfn {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn decode_sfn(sfn: &[u8], nt_res: u8, deleted: bool) -> String {
    let mut base_bytes = sfn[0..8].to_vec();
    if deleted {
        base_bytes[0] = b'_';
    } else if base_bytes[0] == 0x05 {
        base_bytes[0] = 0xE5;
    }
    let mut base = String::from_utf8_lossy(&base_bytes).trim_end().to_owned();
    let mut ext = String::from_utf8_lossy(&sfn[8..11]).trim_end().to_owned();
    if (nt_res & 0x08) != 0 {
        base.make_ascii_lowercase();
    }
    if (nt_res & 0x10) != 0 {
        ext.make_ascii_lowercase();
    }
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

fn dos_datetime_to_unix(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let year = ((date >> 9) & 0x7F) as i32 + 1980;
    let month = ((date >> 5) & 0x0F) as u32;
    let day = (date & 0x1F) as u32;
    let hour = ((time >> 11) & 0x1F) as u32;
    let min = ((time >> 5) & 0x3F) as u32;
    let sec = ((time & 0x1F) * 2) as u32;
    chrono::NaiveDate::from_ymd_opt(year, month, day)?
        .and_hms_opt(hour.min(23), min.min(59), sec.min(59))
        .map(|dt| dt.and_utc().timestamp())
}

// =========================================================================
// Pure-Rust exFAT Volume & Cataloger
// =========================================================================

#[derive(Debug, Clone)]
pub(crate) struct DirectExfatVolume {
    fs_offset: u64,
    #[allow(dead_code)]
    bytes_per_sector: u64,
    cluster_size: u64,
    fat_offset: u64,
    fat_length_bytes: u64,
    cluster_heap_offset: u64,
    cluster_count: u32,
    root_dir_cluster: u32,
}

impl DirectExfatVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut boot = [0u8; 512];
        image.read_exact(fs_offset, &mut boot).ok()?;
        if &boot[3..11] != b"EXFAT   " || boot[510] != 0x55 || boot[511] != 0xAA {
            return None;
        }
        let sector_shift = boot[108];
        let cluster_shift = boot[109];
        if !(9..=12).contains(&sector_shift) || cluster_shift > 25 - sector_shift {
            return None;
        }
        let bytes_per_sector = 1u64 << sector_shift;
        let cluster_size = bytes_per_sector << cluster_shift;
        let fat_off_sec = u32::from_le_bytes(boot[80..84].try_into().ok()?) as u64;
        let fat_len_sec = u32::from_le_bytes(boot[84..88].try_into().ok()?) as u64;
        let heap_off_sec = u32::from_le_bytes(boot[88..92].try_into().ok()?) as u64;
        let cluster_count = u32::from_le_bytes(boot[92..96].try_into().ok()?);
        let root_dir_cluster = u32::from_le_bytes(boot[96..100].try_into().ok()?);
        if cluster_count < 2 || root_dir_cluster < 2 {
            return None;
        }
        Some(Self {
            fs_offset,
            bytes_per_sector,
            cluster_size,
            fat_offset: fs_offset.checked_add(fat_off_sec * bytes_per_sector)?,
            fat_length_bytes: fat_len_sec * bytes_per_sector,
            cluster_heap_offset: fs_offset.checked_add(heap_off_sec * bytes_per_sector)?,
            cluster_count,
            root_dir_cluster,
        })
    }

    fn is_valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && (cluster - 2) < self.cluster_count
    }

    fn cluster_disk_offset(&self, cluster: u32) -> Option<u64> {
        if !self.is_valid_cluster(cluster) {
            return None;
        }
        self.cluster_heap_offset
            .checked_add(u64::from(cluster - 2).checked_mul(self.cluster_size)?)
    }

    fn read_fat_entry(&self, image: &DiskImageBackend, cluster: u32) -> io::Result<u32> {
        let off = u64::from(cluster) * 4;
        if off + 4 > self.fat_length_bytes {
            return Ok(0xFFFF_FFFF);
        }
        let mut b = [0u8; 4];
        image.read_exact(self.fat_offset + off, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn cluster_chain(
        &self,
        image: &DiskImageBackend,
        start_cluster: u32,
        needed_clusters: usize,
        contiguous: bool,
    ) -> Vec<u32> {
        let cap = needed_clusters.min(MAX_FILE_CLUSTERS);
        let mut chain = Vec::with_capacity(cap.min(4096));
        if contiguous {
            for i in 0..cap {
                let c = start_cluster.saturating_add(i as u32);
                if !self.is_valid_cluster(c) {
                    break;
                }
                chain.push(c);
            }
            return chain;
        }
        let mut seen = HashSet::new();
        let mut cur = start_cluster;
        while chain.len() < cap && self.is_valid_cluster(cur) && seen.insert(cur) {
            chain.push(cur);
            match self.read_fat_entry(image, cur) {
                Ok(next) if next >= 2 && next < 0xFFFF_FFF8 && self.is_valid_cluster(next) => {
                    cur = next;
                }
                _ => break,
            }
        }
        chain
    }

    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        recover_deleted: bool,
        expected_size: u64,
        mut offset: u64,
        mut remaining: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        if remaining == 0 {
            return Ok(true);
        }
        if offset.saturating_add(remaining) > expected_size {
            return Ok(false);
        }
        let (start_cluster, contiguous) = decode_cluster_addr(meta_addr);
        if !self.is_valid_cluster(start_cluster) {
            return Ok(false);
        }
        let needed = (offset + remaining).div_ceil(self.cluster_size) as usize;
        let chain =
            self.cluster_chain(image, start_cluster, needed, contiguous || recover_deleted);
        if (chain.len() as u64) * self.cluster_size < offset + remaining {
            return Ok(false);
        }
        let cs = self.cluster_size;
        let mut stack_buf = [0u8; 8192];
        let mut heap_buf = if remaining > stack_buf.len() as u64 {
            vec![0u8; (remaining as usize).min(256 * 1024)]
        } else {
            Vec::new()
        };
        let buf: &mut [u8] = if heap_buf.is_empty() {
            &mut stack_buf
        } else {
            &mut heap_buf
        };
        while remaining > 0 {
            let cidx = (offset / cs) as usize;
            let in_c = (offset % cs) as usize;
            let first_cluster = chain[cidx];
            let mut run_clusters = 1usize;
            while cidx + run_clusters < chain.len()
                && chain[cidx + run_clusters] == first_cluster + run_clusters as u32
                && (run_clusters as u64 * cs) < (buf.len() as u64 + in_c as u64)
            {
                run_clusters += 1;
            }
            let run_avail = (run_clusters as u64 * cs).saturating_sub(in_c as u64);
            let take = remaining.min(run_avail).min(buf.len() as u64) as usize;
            let Some(disk_off) = self.cluster_disk_offset(first_cluster) else {
                return Ok(false);
            };
            image.read_exact(disk_off + in_c as u64, &mut buf[..take])?;
            writer.write_all(&buf[..take])?;
            offset += take as u64;
            remaining -= take as u64;
        }
        Ok(true)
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
            fs_type: FS_TYPE_EXFAT,
            block_size: self.cluster_size,
            block_count: u64::from(self.cluster_count),
            root_inum: self.root_dir_cluster as i64,
            first_inum: 2,
            last_inum: u64::from(self.cluster_count) as i64 + 2,
            label: "exFAT".into(),
        });

        let start_count = builder.files.len();
        let mut visited: HashSet<u32> = HashSet::new();
        visited.insert(self.root_dir_cluster);
        let mut stack = vec![(self.root_dir_cluster, false, fs_obj_id, b"/".to_vec(), 0usize)];

        while let Some((dir_cluster, contiguous, dir_obj_id, parent_path, depth)) = stack.pop() {
            if depth > MAX_DIR_DEPTH || builder.files.len() >= MAX_CATALOG_ENTRIES {
                continue;
            }
            let chain = self.cluster_chain(image, dir_cluster, MAX_DIR_CLUSTERS, contiguous);
            let max_bytes = (chain.len() as u64 * self.cluster_size).min(32 * 1024 * 1024) as usize;
            let mut dir_bytes = vec![0u8; max_bytes];
            let mut pos = 0usize;
            for c in chain {
                if pos >= dir_bytes.len() {
                    break;
                }
                let take = (self.cluster_size as usize).min(dir_bytes.len() - pos);
                if let Some(off) = self.cluster_disk_offset(c)
                    && image.read_exact(off, &mut dir_bytes[pos..pos + take]).is_ok()
                {
                    pos += take;
                } else {
                    break;
                }
            }
            dir_bytes.truncate(pos);

            for entry in parse_exfat_directory(&dir_bytes) {
                if builder.files.len() >= MAX_CATALOG_ENTRIES {
                    break;
                }
                let obj_id = builder.alloc_obj_id();
                let (dir_type, meta_type) = if entry.is_dir {
                    (DIR_TYPE_DIR, META_TYPE_DIR)
                } else {
                    (DIR_TYPE_REG, META_TYPE_REG)
                };
                let flags = if entry.deleted { FLAG_UNALLOC } else { FLAG_ALLOC };
                let ext = if entry.is_dir {
                    String::new()
                } else {
                    extract_extension(entry.name.as_bytes())
                };
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: dir_obj_id,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: entry.name.as_bytes().to_vec(),
                    meta_addr: encode_cluster_addr(entry.first_cluster, entry.contiguous),
                    meta_seq: 0,
                    dir_type,
                    meta_type,
                    dir_flags: flags,
                    meta_flags: flags,
                    size: if entry.is_dir { 0 } else { entry.size as i64 },
                    ctime: None,
                    crtime: entry.crtime,
                    atime: entry.atime,
                    mtime: entry.mtime,
                    mode: 0,
                    uid: None,
                    gid: None,
                    parent_path: parent_path.clone(),
                    extension: ext,
                    has_layout: false,
                });

                if entry.is_dir
                    && !entry.deleted
                    && self.is_valid_cluster(entry.first_cluster)
                    && visited.insert(entry.first_cluster)
                {
                    let mut child_path =
                        Vec::with_capacity(parent_path.len() + entry.name.len() + 1);
                    child_path.extend_from_slice(&parent_path);
                    child_path.extend_from_slice(entry.name.as_bytes());
                    child_path.push(b'/');
                    stack.push((
                        entry.first_cluster,
                        entry.contiguous,
                        obj_id,
                        child_path,
                        depth + 1,
                    ));
                }
            }
        }
        builder.files.len() - start_count
    }
}

struct ExfatDirEntry {
    name: String,
    is_dir: bool,
    deleted: bool,
    contiguous: bool,
    first_cluster: u32,
    size: u64,
    crtime: Option<i64>,
    mtime: Option<i64>,
    atime: Option<i64>,
}

fn parse_exfat_directory(data: &[u8]) -> Vec<ExfatDirEntry> {
    let mut out = Vec::new();
    let entries: Vec<&[u8]> = data.chunks_exact(32).collect();
    let mut i = 0usize;
    while i < entries.len() {
        let e = entries[i];
        let etype = e[0];
        if etype == 0x00 {
            break;
        }
        // File directory entry: 0x85 (in-use) or 0x05 (deleted)
        if etype == 0x85 || etype == 0x05 {
            let deleted = etype == 0x05;
            let sec_count = e[1] as usize;
            let file_attr = u16::from_le_bytes([e[4], e[5]]);
            let is_dir = (file_attr & 0x10) != 0;
            let crtime = dos_datetime_to_unix(
                u16::from_le_bytes([e[10], e[11]]),
                u16::from_le_bytes([e[8], e[9]]),
            );
            let mtime = dos_datetime_to_unix(
                u16::from_le_bytes([e[14], e[15]]),
                u16::from_le_bytes([e[12], e[13]]),
            );
            let atime = dos_datetime_to_unix(
                u16::from_le_bytes([e[18], e[19]]),
                u16::from_le_bytes([e[16], e[17]]),
            );

            let stream_type = if deleted { 0x40 } else { 0xC0 };
            let name_type = if deleted { 0x41 } else { 0xC1 };
            if sec_count >= 2 && i + sec_count < entries.len() && entries[i + 1][0] == stream_type {
                let st = entries[i + 1];
                let contiguous = (st[1] & 0x02) != 0;
                let name_len = st[3] as usize;
                let first_cluster = u32::from_le_bytes(st[20..24].try_into().unwrap());
                let data_len = u64::from_le_bytes(st[24..32].try_into().unwrap());
                let mut name_u16 = Vec::with_capacity(name_len);
                for k in 2..=sec_count {
                    let ne = entries[i + k];
                    if ne[0] != name_type {
                        break;
                    }
                    for chunk in ne[2..32].chunks_exact(2) {
                        if name_u16.len() >= name_len {
                            break;
                        }
                        let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
                        if ch == 0 {
                            break;
                        }
                        name_u16.push(ch);
                    }
                }
                let name = String::from_utf16_lossy(&name_u16);
                if !name.is_empty() && name != "." && name != ".." {
                    out.push(ExfatDirEntry {
                        name,
                        is_dir,
                        deleted,
                        contiguous,
                        first_cluster,
                        size: data_len,
                        crtime,
                        mtime,
                        atime,
                    });
                }
                i += 1 + sec_count;
                continue;
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_content::native_fs::DiskImageBackend;

    #[test]
    fn opens_small_volume_fat32_under_65525_clusters() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("small_fat32.img");
        let mut img = vec![0u8; 1024 * 1024]; // 1 MiB (2048 sectors -> ~2000 clusters)
        img[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        img[3..11].copy_from_slice(b"mkfs.fat");
        img[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes_per_sector
        img[13] = 1; // sectors_per_cluster
        img[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved_sectors
        img[16] = 2; // num_fats
        img[17..19].copy_from_slice(&0u16.to_le_bytes()); // root_entry_count = 0 (FAT32)
        img[21] = 0xF8; // media descriptor (fixed disk)
        img[22..24].copy_from_slice(&0u16.to_le_bytes()); // fat_size_16 = 0 (FAT32)
        img[32..36].copy_from_slice(&2048u32.to_le_bytes()); // total_sectors_32
        img[36..40].copy_from_slice(&16u32.to_le_bytes()); // fat_size_32
        img[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
        img[82..90].copy_from_slice(b"FAT32   ");
        img[510] = 0x55;
        img[511] = 0xAA;
        std::fs::write(&path, &img).unwrap();

        let backend = DiskImageBackend::open(&[path], None).unwrap().unwrap();
        let vol = DirectFatVolume::open(&backend, 0).expect("small FAT32 volume should open");
        assert!(matches!(vol.kind, FatKind::Fat32));
        assert_eq!(vol.root_cluster, 2);
    }
}
