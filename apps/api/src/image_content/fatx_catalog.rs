//! Pure-Rust Xbox 360 (`XTAF`, big-endian) and Original Xbox (`FATX`,
//! little-endian) disk image cataloger and random-access reader.
//!
//! Works seamlessly over both raw images and multi-segment `.E01`-`.Exx` EWF
//! images via `direct_image::DiskImageBackend`, populating the standard
//! `tsk.sqlite` catalog schema so browsing, deleted-file recovery, hex/preview,
//! extraction, and forensic techniques all work identically to TSK-indexed
//! filesystems.

use std::collections::HashSet;
use std::io;

use super::*;
use crate::direct_image::{DirectImageCache, DiskImageBackend, OpenedImage};

const SECTOR_SIZE: u64 = 512;
const HEADER_SIZE: u64 = 0x1000;
const DIR_ENTRY_SIZE: usize = 64;
const MAX_DIR_DEPTH: usize = 64;
const MAX_DIR_CLUSTERS: usize = 4_096;
const MAX_FILE_CLUSTERS: usize = 2_000_000;
const MAX_CATALOG_ENTRIES: usize = 2_000_000;

/// Standard Xbox 360 retail HDD partition layout (byte offsets).
const XBOX360_PARTITIONS: &[(&str, u64, Option<u64>)] = &[
    ("SystemCache", 0x0008_0000, Some(0x8000_0000)),
    ("GameCache", 0x8008_0000, Some(0x8C00_0000)),
    ("SystemExt1", 0x1_0C08_0000, Some(0x0CE3_0000)),
    ("SystemExt2", 0x1_18EB_0000, Some(0x0800_0000)),
    ("Xbox1Compat", 0x1_20EB_0000, Some(0x1000_0000)),
    ("ContentData", 0x1_30EB_0000, None),
];

/// Standard Original Xbox HDD partition layout (byte offsets).
const OG_XBOX_PARTITIONS: &[(&str, u64, Option<u64>)] = &[
    ("CacheX", 0x0008_0000, Some(0x2EE0_0000)),
    ("CacheY", 0x2EE8_0000, Some(0x2EE0_0000)),
    ("CacheZ", 0x5DC8_0000, Some(0x2EE0_0000)),
    ("SystemC", 0x8CA8_0000, Some(0x1F40_0000)),
    ("DataE", 0xABE8_0000, Some(0x1_32A0_0000)),
    ("ExtendedF", 0x1_EE88_0000, None),
];

#[derive(Debug, Clone)]
struct FatxPartition {
    id: i64,
    name: String,
    big_endian: bool,
    offset: u64,
    length: u64,
    cluster_size: u64,
    root_cluster: u32,
    fat_offset: u64,
    fat_entry_bytes: u8, // 2 = FATX16, 4 = FATX32
    data_offset: u64,
    cluster_count: u32,
}

impl FatxPartition {
    fn is_eoc(&self, cluster: u32) -> bool {
        if self.fat_entry_bytes == 2 {
            cluster >= 0xFFF8 || cluster == 0
        } else {
            cluster >= 0xFFFF_FFF8 || cluster == 0
        }
    }

    fn is_valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 1 && cluster <= self.cluster_count
    }

    fn cluster_disk_offset(&self, cluster: u32) -> Option<u64> {
        if !self.is_valid_cluster(cluster) {
            return None;
        }
        self.data_offset
            .checked_add(u64::from(cluster - 1).checked_mul(self.cluster_size)?)
    }

    fn read_fat_entry(&self, read_fn: &impl Fn(u64, &mut [u8]) -> io::Result<()>, cluster: u32) -> io::Result<u32> {
        let entry_off = self
            .fat_offset
            .checked_add(u64::from(cluster) * u64::from(self.fat_entry_bytes))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "FATX FAT offset overflow"))?;
        if self.fat_entry_bytes == 2 {
            let mut b = [0u8; 2];
            read_fn(entry_off, &mut b)?;
            Ok(if self.big_endian {
                u16::from_be_bytes(b) as u32
            } else {
                u16::from_le_bytes(b) as u32
            })
        } else {
            let mut b = [0u8; 4];
            read_fn(entry_off, &mut b)?;
            Ok(if self.big_endian {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            })
        }
    }

    fn read_cluster_chain(
        &self,
        read_fn: &impl Fn(u64, &mut [u8]) -> io::Result<()>,
        start_cluster: u32,
        max_clusters: usize,
    ) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = start_cluster;
        while chain.len() < max_clusters && self.is_valid_cluster(cur) && seen.insert(cur) {
            chain.push(cur);
            match self.read_fat_entry(read_fn, cur) {
                Ok(next) if !self.is_eoc(next) => cur = next,
                _ => break,
            }
        }
        chain
    }
}

fn parse_partition_header(
    id: i64,
    name: &str,
    offset: u64,
    length: u64,
    header: &[u8; 16],
) -> Option<FatxPartition> {
    if length <= HEADER_SIZE + SECTOR_SIZE {
        return None;
    }
    let big_endian = match &header[0..4] {
        b"XTAF" => true,
        b"FATX" => false,
        _ => return None,
    };
    let read_u32 = |slice: &[u8]| -> u32 {
        let arr: [u8; 4] = [slice[0], slice[1], slice[2], slice[3]];
        if big_endian {
            u32::from_be_bytes(arr)
        } else {
            u32::from_le_bytes(arr)
        }
    };
    let sectors_per_cluster = read_u32(&header[8..12]);
    let root_cluster = read_u32(&header[12..16]);
    // Valid FATX cluster sizes are powers of two from 1 sector (512 B) to 256 sectors (128 KiB).
    if sectors_per_cluster == 0
        || sectors_per_cluster > 256
        || !sectors_per_cluster.is_power_of_two()
        || root_cluster == 0
    {
        return None;
    }
    let cluster_size = u64::from(sectors_per_cluster) * SECTOR_SIZE;
    let raw_clusters = (length - HEADER_SIZE) / cluster_size;
    if raw_clusters < 2 || raw_clusters > u64::from(u32::MAX) {
        return None;
    }
    // Xbox 360 / OG Xbox FATX threshold: < 0xFFF0 clusters => 16-bit FAT, else 32-bit FAT.
    let fat_entry_bytes: u8 = if raw_clusters < 0xFFF0 { 2 } else { 4 };
    let fat_raw_bytes = raw_clusters.checked_mul(u64::from(fat_entry_bytes))?;
    let fat_aligned_bytes = (fat_raw_bytes.checked_add(0xFFF)?) & !0xFFF;
    let fat_offset = offset.checked_add(HEADER_SIZE)?;
    let data_offset = fat_offset.checked_add(fat_aligned_bytes)?;
    if data_offset >= offset + length {
        return None;
    }
    let usable_clusters = ((offset + length) - data_offset) / cluster_size;
    if usable_clusters < 1 || u64::from(root_cluster) > usable_clusters {
        return None;
    }
    Some(FatxPartition {
        id,
        name: name.to_owned(),
        big_endian,
        offset,
        length,
        cluster_size,
        root_cluster,
        fat_offset,
        fat_entry_bytes,
        data_offset,
        cluster_count: usable_clusters.min(u64::from(u32::MAX - 1)) as u32,
    })
}

fn probe_partitions(backend: &DiskImageBackend) -> Vec<FatxPartition> {
    let total = backend.len();
    if total < HEADER_SIZE + SECTOR_SIZE {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut header = [0u8; 16];

    // 1. Check standalone single-partition XTAF/FATX at offset 0.
    if backend.read_exact(0, &mut header).is_ok()
        && let Some(part) = parse_partition_header(1, "Partition0", 0, total, &header)
    {
        found.push(part);
        return found;
    }

    // 2. Probe Xbox 360 retail HDD partition table offsets.
    let mut next_id = 1_i64;
    for &(name, offset, fixed_len) in XBOX360_PARTITIONS {
        if offset.saturating_add(16) > total {
            continue;
        }
        let len = match fixed_len {
            Some(l) => l.min(total.saturating_sub(offset)),
            None => total.saturating_sub(offset),
        };
        if backend.read_exact(offset, &mut header).is_ok()
            && &header[0..4] == b"XTAF"
            && let Some(part) = parse_partition_header(next_id, name, offset, len, &header)
        {
            found.push(part);
            next_id += 1;
        }
    }
    if !found.is_empty() {
        return found;
    }

    // 3. Probe Original Xbox HDD partition offsets.
    for &(name, offset, fixed_len) in OG_XBOX_PARTITIONS {
        if offset.saturating_add(16) > total {
            continue;
        }
        let len = match fixed_len {
            Some(l) => l.min(total.saturating_sub(offset)),
            None => total.saturating_sub(offset),
        };
        if backend.read_exact(offset, &mut header).is_ok()
            && &header[0..4] == b"FATX"
            && let Some(part) = parse_partition_header(next_id, name, offset, len, &header)
        {
            found.push(part);
            next_id += 1;
        }
    }
    found
}

/// Fast check (<5 ms) for whether a disk image contains Xbox 360 XTAF or
/// Original Xbox FATX partitions (without MBR/GPT).
pub(crate) fn has_fatx_partitions(spec: &crate::image::DiskImageSpec) -> bool {
    let Ok(Some(backend)) = DiskImageBackend::open(&spec.segments, spec.tsk_image_type) else {
        return false;
    };
    !probe_partitions(&backend).is_empty()
}

pub(crate) fn is_fatx_catalog(catalog: &Path) -> bool {
    let Ok(db) = Connection::open_with_flags(
        catalog,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    ) else {
        return false;
    };
    db.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fatx_source' LIMIT 1",
        [],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn decode_fatx_dos_timestamp(raw_u32: u32) -> Option<i64> {
    if raw_u32 == 0 || raw_u32 == u32::MAX {
        return None;
    }
    let date = ((raw_u32 >> 16) & 0xFFFF) as u16;
    let time = (raw_u32 & 0xFFFF) as u16;
    let year = 2000 + ((date >> 9) & 0x7F) as i32;
    let month = ((date >> 5) & 0x0F) as u32;
    let day = (date & 0x1F) as u32;
    let hour = ((time >> 11) & 0x1F) as u32;
    let minute = ((time >> 5) & 0x3F) as u32;
    let second = ((time & 0x1F) * 2) as u32;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    chrono::NaiveDate::from_ymd_opt(year, month, day)
        .and_then(|d| d.and_hms_opt(hour, minute, second))
        .map(|dt| dt.and_utc().timestamp())
}

fn sanitize_fatx_name(raw: &[u8]) -> Option<String> {
    let end = raw
        .iter()
        .position(|&b| b == 0x00 || b == 0xFF)
        .unwrap_or(raw.len());
    let slice = &raw[..end];
    if slice.is_empty() {
        return None;
    }
    let mut name = String::with_capacity(slice.len());
    for &b in slice {
        if b == b'/' || b == b'\\' || b == 0 || b < 0x20 || b == 0x7F {
            name.push('_');
        } else if b.is_ascii() {
            name.push(b as char);
        } else {
            name.push('_');
        }
    }
    let trimmed = name.trim();
    if trimmed.is_empty() || matches!(trimmed, "." | "..") {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

struct CatalogEntry {
    obj_id: i64,
    parent_id: Option<i64>,
    part_id: i64,
    name: String,
    parent_path: String,
    extension: String,
    size: i64,
    is_dir: bool,
    deleted: bool,
    first_cluster: u32,
    crtime: Option<i64>,
    mtime: Option<i64>,
    atime: Option<i64>,
}

fn walk_fatx_directory(
    backend: &DiskImageBackend,
    part: &FatxPartition,
    dir_cluster: u32,
    parent_obj_id: i64,
    parent_path: &str,
    depth: usize,
    next_obj_id: &mut i64,
    out: &mut Vec<CatalogEntry>,
    visited_dir_clusters: &mut HashSet<u32>,
) {
    if depth >= MAX_DIR_DEPTH || out.len() >= MAX_CATALOG_ENTRIES {
        return;
    }
    if !visited_dir_clusters.insert(dir_cluster) {
        return;
    }
    let read_fn = |off: u64, buf: &mut [u8]| backend.read_exact(off, buf);
    let clusters = part.read_cluster_chain(&read_fn, dir_cluster, MAX_DIR_CLUSTERS);
    let mut cluster_buf = vec![0u8; part.cluster_size as usize];
    let mut child_dirs: Vec<(u32, i64, String)> = Vec::new();
    let read_u32 = |slice: &[u8]| -> u32 {
        let arr: [u8; 4] = [slice[0], slice[1], slice[2], slice[3]];
        if part.big_endian {
            u32::from_be_bytes(arr)
        } else {
            u32::from_le_bytes(arr)
        }
    };

    'clusters: for cluster in clusters {
        let Some(disk_off) = part.cluster_disk_offset(cluster) else {
            break;
        };
        if backend.read_exact(disk_off, &mut cluster_buf).is_err() {
            break;
        }
        for raw_entry in cluster_buf.chunks_exact(DIR_ENTRY_SIZE) {
            let name_len = raw_entry[0];
            if name_len == 0x00 || name_len == 0xFF {
                break 'clusters;
            }
            let deleted = name_len == 0xE5;
            if !deleted && name_len > 42 {
                continue;
            }
            let attrs = raw_entry[1];
            // Volume label bit (0x08) is not a file/dir
            if (attrs & 0x08) != 0 && (attrs & 0x10) == 0 {
                continue;
            }
            let raw_name = if deleted {
                &raw_entry[2..44]
            } else {
                &raw_entry[2..(2 + usize::from(name_len))]
            };
            let Some(name) = sanitize_fatx_name(raw_name) else {
                continue;
            };
            let is_dir = (attrs & 0x10) != 0;
            let first_cluster = read_u32(&raw_entry[44..48]);
            let file_size = if is_dir {
                0
            } else {
                read_u32(&raw_entry[48..52])
            };
            let crtime = decode_fatx_dos_timestamp(read_u32(&raw_entry[52..56]));
            let mtime = decode_fatx_dos_timestamp(read_u32(&raw_entry[56..60]));
            let atime = decode_fatx_dos_timestamp(read_u32(&raw_entry[60..64]));

            let obj_id = *next_obj_id;
            *next_obj_id += 1;
            let extension = if is_dir {
                String::new()
            } else {
                name.rsplit_once('.')
                    .map(|(_, ext)| ext.to_ascii_lowercase())
                    .unwrap_or_default()
            };
            out.push(CatalogEntry {
                obj_id,
                parent_id: Some(parent_obj_id),
                part_id: part.id,
                name: name.clone(),
                parent_path: parent_path.to_owned(),
                extension,
                size: i64::from(file_size),
                is_dir,
                deleted,
                first_cluster,
                crtime,
                mtime,
                atime,
            });
            if out.len() >= MAX_CATALOG_ENTRIES {
                break 'clusters;
            }
            if is_dir && !deleted && part.is_valid_cluster(first_cluster) {
                let child_path = format!("{parent_path}{name}/");
                child_dirs.push((first_cluster, obj_id, child_path));
            }
        }
    }

    for (child_cluster, child_obj_id, child_path) in child_dirs {
        walk_fatx_directory(
            backend,
            part,
            child_cluster,
            child_obj_id,
            &child_path,
            depth + 1,
            next_obj_id,
            out,
            visited_dir_clusters,
        );
    }
}

/// Detects Xbox 360 (`XTAF`) / Original Xbox (`FATX`) partitions and writes a
/// TSK-compatible SQLite catalog (`tsk.sqlite`). Returns `Ok(Some(message))`
/// when at least one FATX/XTAF partition was cataloged, or `Ok(None)` if this
/// image is not a FATX/XTAF disk image.
pub(crate) fn try_create(
    catalog: &Path,
    source: &DataSourceRecord,
    spec: &crate::image::DiskImageSpec,
) -> AppResult<Option<String>> {
    let backend = match DiskImageBackend::open(&spec.segments, spec.tsk_image_type) {
        Ok(Some(b)) => b,
        _ => return Ok(None),
    };
    let partitions = probe_partitions(&backend);
    if partitions.is_empty() {
        return Ok(None);
    }

    let mut entries = Vec::new();
    let mut next_obj_id = 1_i64;
    for part in &partitions {
        let root_obj_id = next_obj_id;
        next_obj_id += 1;
        entries.push(CatalogEntry {
            obj_id: root_obj_id,
            parent_id: None,
            part_id: part.id,
            name: part.name.clone(),
            parent_path: "/".into(),
            extension: String::new(),
            size: 0,
            is_dir: true,
            deleted: false,
            first_cluster: part.root_cluster,
            crtime: None,
            mtime: None,
            atime: None,
        });
        let mut visited = HashSet::new();
        let parent_path = format!("/{}/", part.name);
        walk_fatx_directory(
            &backend,
            part,
            part.root_cluster,
            root_obj_id,
            &parent_path,
            0,
            &mut next_obj_id,
            &mut entries,
            &mut visited,
        );
    }

    if catalog.exists() {
        let _ = fs::remove_file(catalog);
    }
    File::create_new(catalog)?;
    let mut db = Connection::open_with_flags(
        catalog,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE fatx_source(case_id TEXT, source_id TEXT, format TEXT);
         CREATE TABLE fatx_partitions(
             part_id INTEGER PRIMARY KEY,
             name TEXT NOT NULL,
             big_endian INTEGER NOT NULL,
             disk_offset INTEGER NOT NULL,
             length INTEGER NOT NULL,
             cluster_size INTEGER NOT NULL,
             root_cluster INTEGER NOT NULL,
             fat_offset INTEGER NOT NULL,
             fat_entry_bytes INTEGER NOT NULL,
             data_offset INTEGER NOT NULL,
             cluster_count INTEGER NOT NULL
         );
         CREATE TABLE tsk_objects(obj_id INTEGER PRIMARY KEY, par_obj_id INTEGER);
         CREATE TABLE tsk_files(
             obj_id INTEGER PRIMARY KEY,
             name TEXT,
             parent_path TEXT,
             size INTEGER,
             meta_type INTEGER,
             dir_type INTEGER,
             fs_obj_id INTEGER,
             fatx_first_cluster INTEGER,
             type INTEGER DEFAULT 0,
             dir_flags INTEGER DEFAULT 1,
             meta_flags INTEGER DEFAULT 1,
             extension TEXT,
             mime_type TEXT,
             crtime INTEGER,
             mtime INTEGER,
             atime INTEGER,
             mode INTEGER DEFAULT 0,
             uid INTEGER,
             gid INTEGER,
             meta_addr INTEGER,
             attr_type INTEGER,
             attr_id INTEGER
         );",
    )?;
    let kind_label = if partitions[0].big_endian {
        "Xbox 360 XTAF"
    } else {
        "Original Xbox FATX"
    };
    tx.execute(
        "INSERT INTO fatx_source VALUES(?,?,?)",
        params![source.case_id, source.id, kind_label],
    )?;
    {
        let mut insert_part = tx.prepare(
            "INSERT INTO fatx_partitions VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        )?;
        for p in &partitions {
            insert_part.execute(params![
                p.id,
                p.name,
                i64::from(p.big_endian),
                p.offset as i64,
                p.length as i64,
                p.cluster_size as i64,
                i64::from(p.root_cluster),
                p.fat_offset as i64,
                i64::from(p.fat_entry_bytes),
                p.data_offset as i64,
                i64::from(p.cluster_count),
            ])?;
        }
    }
    {
        let mut insert_obj = tx.prepare("INSERT INTO tsk_objects VALUES(?,?)")?;
        let mut insert_file = tx.prepare(
            "INSERT INTO tsk_files(obj_id,name,parent_path,size,meta_type,dir_type,fs_obj_id,fatx_first_cluster,dir_flags,meta_flags,extension,crtime,mtime,atime,meta_addr) \
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?;
        for entry in &entries {
            insert_obj.execute(params![entry.obj_id, entry.parent_id])?;
            let (meta_type, dir_type) = if entry.is_dir { (2, 3) } else { (1, 5) };
            // TSK flags: 1 = alloc, 2 = unalloc (deleted)
            let flags: i64 = if entry.deleted { 2 } else { 1 };
            insert_file.execute(params![
                entry.obj_id,
                entry.name,
                entry.parent_path,
                entry.size,
                meta_type,
                dir_type,
                entry.part_id,
                i64::from(entry.first_cluster),
                flags,
                flags,
                entry.extension,
                entry.crtime,
                entry.mtime,
                entry.atime,
                i64::from(entry.first_cluster),
            ])?;
        }
    }
    tx.commit()?;
    Ok(Some(format!(
        "Importing {kind_label} catalog ({} partitions, {} entries)",
        partitions.len(),
        entries.len()
    )))
}

pub(super) struct Member {
    image: Arc<OpenedImage>,
    partition: FatxPartition,
    first_cluster: u32,
    size: u64,
}

impl Member {
    pub(super) fn load(
        direct_reader: Option<&DirectImageCache>,
        spec: &crate::image::DiskImageSpec,
        catalog: &Path,
        source: &DataSourceRecord,
        locator: &ImageLocator,
        expected_size: u64,
    ) -> AppResult<Self> {
        let ImageLocator::Catalog(id) = locator else {
            return Err(AppError::BadRequest("FATX requires a catalog entry".into()));
        };
        if source.kind != "disk-image" || source.status == "detached" {
            return Err(AppError::NotFound("attached disk image".into()));
        }
        let db = Connection::open_with_flags(
            catalog,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let (part_id, first_cluster, stored_size): (i64, u32, i64) = db
            .query_row(
                "SELECT f.fs_obj_id, f.fatx_first_cluster, f.size \
                 FROM tsk_files f CROSS JOIN fatx_source s \
                 WHERE f.obj_id=? AND f.meta_type=1 AND s.case_id=? AND s.source_id=?",
                params![id, source.case_id, source.id],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u32, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| AppError::Conflict("FATX catalog entry not found".into()))?;
        let stored_size = u64::try_from(stored_size).unwrap_or(0);
        if stored_size != expected_size {
            return Err(AppError::Conflict("FATX file size mismatch".into()));
        }
        let partition: FatxPartition = db
            .query_row(
                "SELECT part_id, name, big_endian, disk_offset, length, cluster_size, root_cluster, \
                 fat_offset, fat_entry_bytes, data_offset, cluster_count \
                 FROM fatx_partitions WHERE part_id=?",
                params![part_id],
                |r| {
                    Ok(FatxPartition {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        big_endian: r.get::<_, i64>(2)? != 0,
                        offset: r.get::<_, i64>(3)? as u64,
                        length: r.get::<_, i64>(4)? as u64,
                        cluster_size: r.get::<_, i64>(5)? as u64,
                        root_cluster: r.get::<_, i64>(6)? as u32,
                        fat_offset: r.get::<_, i64>(7)? as u64,
                        fat_entry_bytes: r.get::<_, i64>(8)? as u8,
                        data_offset: r.get::<_, i64>(9)? as u64,
                        cluster_count: r.get::<_, i64>(10)? as u32,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| AppError::Conflict("FATX partition metadata missing".into()))?;

        let image = if let Some(cache) = direct_reader
            && let Some(opened) = cache.open_image(&spec.segments, spec.tsk_image_type)
        {
            opened
        } else {
            return Err(AppError::Unavailable(
                "could not open FATX disk image backend".into(),
            ));
        };

        Ok(Self {
            image,
            partition,
            first_cluster,
            size: stored_size,
        })
    }

    pub(super) fn read(&self, offset: u64, length: u64) -> AppResult<Vec<u8>> {
        let to_read = length.min(self.size.saturating_sub(offset)) as usize;
        if to_read == 0 {
            return Ok(Vec::new());
        }
        let cluster_size = self.partition.cluster_size as usize;
        let needed_clusters = ((offset + to_read as u64).div_ceil(self.partition.cluster_size)) as usize;
        let read_fn = |off: u64, buf: &mut [u8]| self.image.read_exact(off, buf);
        let chain = self.partition.read_cluster_chain(
            &read_fn,
            self.first_cluster,
            needed_clusters.min(MAX_FILE_CLUSTERS),
        );
        let mut out = vec![0u8; to_read];
        let mut written = 0usize;
        let mut cur_offset = offset;
        while written < to_read {
            let chain_idx = (cur_offset / self.partition.cluster_size) as usize;
            let in_cluster = (cur_offset % self.partition.cluster_size) as usize;
            let take = (to_read - written).min(cluster_size - in_cluster);
            if let Some(&cluster) = chain.get(chain_idx)
                && let Some(disk_off) = self.partition.cluster_disk_offset(cluster)
            {
                let _ = self
                    .image
                    .read_exact(disk_off + in_cluster as u64, &mut out[written..written + take]);
            }
            written += take;
            cur_offset += take as u64;
        }
        Ok(out)
    }

    pub(super) fn stage(&self, target: &Path, length: u64) -> AppResult<()> {
        let to_write = length.min(self.size);
        let mut output = open_staging_target(target)?;
        if to_write == 0 {
            output.flush()?;
            return Ok(());
        }
        let cluster_size = self.partition.cluster_size as usize;
        let needed_clusters = to_write.div_ceil(self.partition.cluster_size) as usize;
        let read_fn = |off: u64, buf: &mut [u8]| self.image.read_exact(off, buf);
        let chain = self.partition.read_cluster_chain(
            &read_fn,
            self.first_cluster,
            needed_clusters.min(MAX_FILE_CLUSTERS),
        );
        let mut buf = vec![0u8; cluster_size];
        let mut remaining = to_write;
        for idx in 0..needed_clusters {
            if remaining == 0 {
                break;
            }
            let take = (remaining as usize).min(cluster_size);
            if let Some(&cluster) = chain.get(idx)
                && let Some(disk_off) = self.partition.cluster_disk_offset(cluster)
                && self.image.read_exact(disk_off, &mut buf[..take]).is_ok()
            {
                output.write_all(&buf[..take])?;
            } else {
                buf[..take].fill(0);
                output.write_all(&buf[..take])?;
            }
            remaining -= take as u64;
        }
        output.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_xtaf_image(path: &Path) {
        // 4 MiB standalone XTAF image with 16 KiB clusters (32 sectors/cluster)
        let part_len: usize = 4 * 1024 * 1024;
        let mut img = vec![0u8; part_len];
        // Header at 0x0
        img[0..4].copy_from_slice(b"XTAF");
        img[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        img[8..12].copy_from_slice(&32u32.to_be_bytes()); // 32 * 512 = 16 KiB clusters
        img[12..16].copy_from_slice(&1u32.to_be_bytes()); // root cluster = 1

        // raw_clusters = (4 MiB - 4 KiB) / 16 KiB = 255 -> FATX16 (2 bytes/entry)
        // fat_aligned_bytes = 4096 => data_offset = 0x2000
        let fat_off = 0x1000usize;
        let data_off = 0x2000usize;
        let csize = 16384usize;
        let set_fat16 = |buf: &mut [u8], cluster: usize, val: u16| {
            let p = fat_off + cluster * 2;
            buf[p..p + 2].copy_from_slice(&val.to_be_bytes());
        };
        set_fat16(&mut img, 0, 0xFFF8);
        set_fat16(&mut img, 1, 0xFFFF); // root dir
        set_fat16(&mut img, 2, 0xFFFF); // Content dir
        set_fat16(&mut img, 3, 4);      // multi-cluster file cluster 3 -> 4
        set_fat16(&mut img, 4, 0xFFFF);

        // Root dir (cluster 1) -> subdir "Content" at cluster 2 + deleted file "old.bin"
        let root_off = data_off;
        img[root_off] = 7;
        img[root_off + 1] = 0x10; // directory
        img[root_off + 2..root_off + 9].copy_from_slice(b"Content");
        img[root_off + 44..root_off + 48].copy_from_slice(&2u32.to_be_bytes());
        // Deleted entry at slot 1
        let del_off = root_off + 64;
        img[del_off] = 0xE5;
        img[del_off + 1] = 0x00;
        img[del_off + 2..del_off + 9].copy_from_slice(b"old.bin");
        img[del_off + 9..del_off + 44].fill(0xFF);
        img[del_off + 44..del_off + 48].copy_from_slice(&5u32.to_be_bytes());
        img[del_off + 48..del_off + 52].copy_from_slice(&12u32.to_be_bytes());
        img[root_off + 128] = 0xFF;

        // Content dir (cluster 2) -> file "profile.bin" spanning clusters 3 and 4 (20000 bytes)
        let dir2_off = data_off + csize;
        img[dir2_off] = 11;
        img[dir2_off + 1] = 0x00;
        img[dir2_off + 2..dir2_off + 13].copy_from_slice(b"profile.bin");
        img[dir2_off + 44..dir2_off + 48].copy_from_slice(&3u32.to_be_bytes());
        img[dir2_off + 48..dir2_off + 52].copy_from_slice(&20000u32.to_be_bytes());
        img[dir2_off + 64] = 0xFF;

        // Write file payload across clusters 3 and 4
        let c3 = data_off + 2 * csize;
        img[c3..c3 + 16].copy_from_slice(b"XBOX360_HEADER!!");
        let c4 = data_off + 3 * csize;
        img[c4..c4 + 16].copy_from_slice(b"CLUSTER4_PAYLOAD");

        fs::write(path, img).unwrap();
    }

    #[test]
    fn catalogs_and_reads_xbox360_xtaf_active_and_deleted_files() {
        let dir = tempfile::tempdir().unwrap();
        let img_path = dir.path().join("xbox360.dd");
        let cat_path = dir.path().join("tsk.sqlite");
        build_synthetic_xtaf_image(&img_path);

        let spec = crate::image::validate_disk_image(&img_path).unwrap();
        assert!(has_fatx_partitions(&spec));

        let source = DataSourceRecord {
            id: "SRC_XBOX".into(),
            case_id: "CASE_XBOX".into(),
            name: "xbox360.dd".into(),
            path: img_path.display().to_string(),
            canonical_path: img_path.display().to_string(),
            kind: "disk-image".into(),
            status: "ingesting".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        };
        let msg = try_create(&cat_path, &source, &spec).unwrap().unwrap();
        assert!(msg.contains("Xbox 360 XTAF"), "msg={msg}");
        assert!(is_fatx_catalog(&cat_path));

        let db = Connection::open(&cat_path).unwrap();
        let profile_id: i64 = db
            .query_row(
                "SELECT obj_id FROM tsk_files WHERE name='profile.bin'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let deleted_flags: i64 = db
            .query_row(
                "SELECT dir_flags FROM tsk_files WHERE name='old.bin'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(deleted_flags, 2, "deleted entry must have unalloc dir_flags=2");

        let cache = DirectImageCache::new();
        let member = Member::load(
            Some(&cache),
            &spec,
            &cat_path,
            &source,
            &ImageLocator::Catalog(profile_id),
            20000,
        )
        .unwrap();
        assert_eq!(&member.read(0, 16).unwrap(), b"XBOX360_HEADER!!");
        assert_eq!(&member.read(16384, 16).unwrap(), b"CLUSTER4_PAYLOAD");

        let staged = dir.path().join("staged_profile.bin");
        member.stage(&staged, 20000).unwrap();
        let staged_bytes = fs::read(&staged).unwrap();
        assert_eq!(staged_bytes.len(), 20000);
        assert_eq!(&staged_bytes[0..16], b"XBOX360_HEADER!!");
        assert_eq!(&staged_bytes[16384..16400], b"CLUSTER4_PAYLOAD");
    }
}
