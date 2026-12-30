//! High-speed single-transaction SQLite catalog writer producing the exact
//! TSK-compatible `tsk.sqlite` schema (`tsk_image_info`, `tsk_vs_info`,
//! `tsk_vs_parts`, `tsk_fs_info`, `tsk_objects`, `tsk_files`, `tsk_file_layout`)
//! so all downstream Martyrdom queries, DuckDB imports, preview/hex views,
//! deleted-file recovery, and streaming techniques work without Sleuth Kit.

use std::fs::{self, File};
use std::path::Path;

use rusqlite::{Connection, OpenFlags, params};

use crate::error::AppResult;

use super::partitions::VolumeTopology;

/// TSK-compatible `tsk_fs_info.fs_type` identifiers.
pub(crate) const FS_TYPE_NTFS: i64 = 0x0001;
pub(crate) const FS_TYPE_FAT12: i64 = 0x0002;
pub(crate) const FS_TYPE_FAT16: i64 = 0x0004;
pub(crate) const FS_TYPE_FAT32: i64 = 0x0008;
pub(crate) const FS_TYPE_EXT2: i64 = 0x0080;
pub(crate) const FS_TYPE_EXT3: i64 = 0x0100;
pub(crate) const FS_TYPE_EXFAT: i64 = 0x0400;
pub(crate) const FS_TYPE_ISO9660: i64 = 0x0800;
pub(crate) const FS_TYPE_EXT4: i64 = 0x2000;
pub(crate) const FS_TYPE_BTRFS: i64 = 0x4000;
pub(crate) const FS_TYPE_APFS: i64 = 0x8000;
pub(crate) const FS_TYPE_XFS: i64 = 0x8100;
pub(crate) const FS_TYPE_SQUASHFS: i64 = 0x8200;
pub(crate) const FS_TYPE_UDF: i64 = 0x8300;
pub(crate) const FS_TYPE_XISO: i64 = 0x8400;
pub(crate) const FS_TYPE_CPIO: i64 = 0x8500;
pub(crate) const FS_TYPE_REFS: i64 = 0x8600;
pub(crate) const FS_TYPE_HFSPLUS: i64 = 0x8700;
pub(crate) const FS_TYPE_UBI: i64 = 0x8800;
pub(crate) const FS_TYPE_UEFI_FV: i64 = 0x8900;
pub(crate) const FS_TYPE_FIT: i64 = 0x8A00;
pub(crate) const FS_TYPE_CRAMFS: i64 = 0x8B00;
pub(crate) const FS_TYPE_ROMFS: i64 = 0x8C00;
pub(crate) const FS_TYPE_JFFS2: i64 = 0x8D00;
pub(crate) const FS_TYPE_ESP32: i64 = 0x8E00;
pub(crate) const FS_TYPE_YAFFS2: i64 = 0x8F00;
pub(crate) const FS_TYPE_UFS: i64 = 0x9000;

/// TSK `tsk_files.type` constants.
pub(crate) const FILE_DB_TYPE_FS: i64 = 0;
pub(crate) const FILE_DB_TYPE_UNALLOC_BLOCKS: i64 = 4;
pub(crate) const FILE_DB_TYPE_VIRTUAL_DIR: i64 = 9;

/// TSK `dir_type` / `meta_type` constants.
pub(crate) const DIR_TYPE_DIR: i64 = 3;
pub(crate) const DIR_TYPE_REG: i64 = 5;
pub(crate) const DIR_TYPE_LNK: i64 = 6;

pub(crate) const META_TYPE_REG: i64 = 1;
pub(crate) const META_TYPE_DIR: i64 = 2;
pub(crate) const META_TYPE_LNK: i64 = 6;
pub(crate) const META_TYPE_VIRT: i64 = 10;

pub(crate) const FLAG_ALLOC: i64 = 1;
pub(crate) const FLAG_UNALLOC: i64 = 2;

#[derive(Debug, Clone)]
pub(crate) struct CatalogFsInfo {
    pub obj_id: i64,
    pub parent_obj_id: i64,
    pub img_offset: u64,
    pub fs_type: i64,
    pub block_size: u64,
    pub block_count: u64,
    pub root_inum: i64,
    pub first_inum: i64,
    pub last_inum: i64,
    pub label: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CatalogFileRow {
    pub obj_id: i64,
    pub parent_obj_id: i64,
    pub fs_obj_id: i64,
    pub data_source_obj_id: i64,
    pub db_type: i64,
    pub attr_type: Option<i64>,
    pub attr_id: Option<i64>,
    pub name: Vec<u8>,
    pub meta_addr: i64,
    pub meta_seq: i64,
    pub dir_type: i64,
    pub meta_type: i64,
    pub dir_flags: i64,
    pub meta_flags: i64,
    pub size: i64,
    pub ctime: Option<i64>,
    pub crtime: Option<i64>,
    pub atime: Option<i64>,
    pub mtime: Option<i64>,
    pub mode: i64,
    pub uid: Option<i64>,
    pub gid: Option<i64>,
    pub parent_path: Vec<u8>,
    pub extension: String,
    pub has_layout: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct CatalogLayoutRow {
    pub obj_id: i64,
    pub byte_start: i64,
    pub byte_len: i64,
    pub sequence: i64,
}

pub(crate) struct NativeCatalogBuilder {
    pub image_obj_id: i64,
    pub sector_size: u64,
    pub image_size: u64,
    pub topology: VolumeTopology,
    pub filesystems: Vec<CatalogFsInfo>,
    pub files: Vec<CatalogFileRow>,
    pub layouts: Vec<CatalogLayoutRow>,
    pub vs_obj_id: Option<i64>,
    pub part_obj_ids: Vec<i64>,
    next_obj_id: i64,
}

impl NativeCatalogBuilder {
    pub(crate) fn new(image_size: u64, topology: VolumeTopology) -> Self {
        let image_obj_id = 1_i64;
        let mut next_obj_id = 2_i64;
        let sector_size = if topology.sector_size == 0 { 512 } else { topology.sector_size };
        let vs_obj_id = if topology.kind != super::partitions::VolumeSystemKind::None {
            let id = next_obj_id;
            next_obj_id += 1;
            Some(id)
        } else {
            None
        };
        let mut part_obj_ids = Vec::with_capacity(topology.partitions.len());
        if vs_obj_id.is_some() {
            for _ in &topology.partitions {
                part_obj_ids.push(next_obj_id);
                next_obj_id += 1;
            }
        }
        Self {
            image_obj_id,
            sector_size,
            image_size,
            topology,
            filesystems: Vec::new(),
            files: Vec::new(),
            layouts: Vec::new(),
            vs_obj_id,
            part_obj_ids,
            next_obj_id,
        }
    }

    pub(crate) fn alloc_obj_id(&mut self) -> i64 {
        let id = self.next_obj_id;
        self.next_obj_id += 1;
        id
    }

    pub(crate) fn write_sqlite(&self, catalog_path: &Path) -> AppResult<()> {
        if catalog_path.exists() {
            let _ = fs::remove_file(catalog_path);
        }
        File::create_new(catalog_path)?;
        let mut db = Connection::open_with_flags(
            catalog_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        // Fast bulk-load settings for disposable initial catalog creation;
        // flushed and flipped back to durable synchronous=NORMAL after commit.
        db.execute_batch(
            "PRAGMA journal_mode = MEMORY;
             PRAGMA synchronous = OFF;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -65536;
             PRAGMA locking_mode = EXCLUSIVE;",
        )?;

        let tx = db.transaction()?;
        tx.execute_batch(
            "CREATE TABLE tsk_db_info(
                 schema_ver INTEGER,
                 tsk_ver INTEGER,
                 schema_minor_ver INTEGER
             );
             CREATE TABLE tsk_objects(
                 obj_id INTEGER PRIMARY KEY,
                 par_obj_id INTEGER,
                 type INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE tsk_image_info(
                 obj_id INTEGER PRIMARY KEY,
                 type INTEGER,
                 ssize INTEGER,
                 tzone TEXT,
                 size INTEGER,
                 md5 TEXT,
                 sha1 TEXT,
                 sha256 TEXT,
                 display_name TEXT
             );
             CREATE TABLE tsk_vs_info(
                 obj_id INTEGER PRIMARY KEY,
                 vs_type INTEGER NOT NULL,
                 img_offset INTEGER NOT NULL,
                 block_size INTEGER NOT NULL
             );
             CREATE TABLE tsk_vs_parts(
                 obj_id INTEGER PRIMARY KEY,
                 addr INTEGER NOT NULL,
                 start INTEGER NOT NULL,
                 length INTEGER NOT NULL,
                 desc TEXT,
                 flags INTEGER NOT NULL
             );
             CREATE TABLE tsk_fs_info(
                 obj_id INTEGER PRIMARY KEY,
                 data_source_obj_id INTEGER NOT NULL,
                 img_offset INTEGER NOT NULL,
                 fs_type INTEGER NOT NULL,
                 block_size INTEGER NOT NULL,
                 block_count INTEGER NOT NULL,
                 root_inum INTEGER NOT NULL,
                 first_inum INTEGER NOT NULL,
                 last_inum INTEGER NOT NULL,
                 display_name TEXT
             );
             CREATE TABLE tsk_files(
                 obj_id INTEGER PRIMARY KEY,
                 fs_obj_id INTEGER,
                 data_source_obj_id INTEGER NOT NULL,
                 attr_type INTEGER,
                 attr_id INTEGER,
                 name TEXT NOT NULL,
                 meta_addr INTEGER,
                 meta_seq INTEGER,
                 type INTEGER,
                 has_layout INTEGER,
                 has_path INTEGER,
                 dir_type INTEGER,
                 meta_type INTEGER,
                 dir_flags INTEGER,
                 meta_flags INTEGER,
                 size INTEGER,
                 ctime INTEGER,
                 crtime INTEGER,
                 atime INTEGER,
                 mtime INTEGER,
                 mode INTEGER,
                 uid INTEGER,
                 gid INTEGER,
                 md5 TEXT,
                 sha256 TEXT,
                 known INTEGER,
                 parent_path TEXT,
                 mime_type TEXT,
                 extension TEXT
             );
             CREATE TABLE tsk_file_layout(
                 obj_id INTEGER NOT NULL,
                 byte_start INTEGER NOT NULL,
                 byte_len INTEGER NOT NULL,
                 sequence INTEGER NOT NULL
             );",
        )?;

        tx.execute("INSERT INTO tsk_db_info VALUES(9, 41201, 0)", [])?;
        tx.execute(
            "INSERT INTO tsk_objects(obj_id, par_obj_id, type) VALUES(?1, NULL, 0)",
            [self.image_obj_id],
        )?;
        tx.execute(
            "INSERT INTO tsk_image_info(obj_id, type, ssize, tzone, size) VALUES(?1, 0, ?2, '', ?3)",
            params![
                self.image_obj_id,
                self.sector_size as i64,
                self.image_size as i64
            ],
        )?;

        if let Some(vs_id) = self.vs_obj_id {
            tx.execute(
                "INSERT INTO tsk_objects(obj_id, par_obj_id, type) VALUES(?1, ?2, 1)",
                params![vs_id, self.image_obj_id],
            )?;
            tx.execute(
                "INSERT INTO tsk_vs_info(obj_id, vs_type, img_offset, block_size) VALUES(?1, ?2, 0, ?3)",
                params![
                    vs_id,
                    self.topology.kind.tsk_vs_type(),
                    self.sector_size as i64
                ],
            )?;
            let mut ins_obj =
                tx.prepare("INSERT INTO tsk_objects(obj_id, par_obj_id, type) VALUES(?1, ?2, 2)")?;
            let mut ins_part = tx.prepare(
                "INSERT INTO tsk_vs_parts(obj_id, addr, start, length, desc, flags) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for (part, &part_obj_id) in self.topology.partitions.iter().zip(&self.part_obj_ids) {
                ins_obj.execute(params![part_obj_id, vs_id])?;
                ins_part.execute(params![
                    part_obj_id,
                    part.slot_index as i64,
                    part.start_sector as i64,
                    part.length_sectors as i64,
                    part.description,
                    if part.allocated { 1_i64 } else { 2_i64 },
                ])?;
            }
        }

        {
            let mut ins_obj =
                tx.prepare("INSERT INTO tsk_objects(obj_id, par_obj_id, type) VALUES(?1, ?2, 3)")?;
            let mut ins_fs = tx.prepare(
                "INSERT INTO tsk_fs_info(obj_id, data_source_obj_id, img_offset, fs_type, block_size, block_count, root_inum, first_inum, last_inum, display_name) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for fs_info in &self.filesystems {
                ins_obj.execute(params![fs_info.obj_id, fs_info.parent_obj_id])?;
                ins_fs.execute(params![
                    fs_info.obj_id,
                    self.image_obj_id,
                    fs_info.img_offset as i64,
                    fs_info.fs_type,
                    fs_info.block_size as i64,
                    fs_info.block_count as i64,
                    fs_info.root_inum,
                    fs_info.first_inum,
                    fs_info.last_inum,
                    fs_info.label,
                ])?;
            }
        }

        {
            let mut ins_obj =
                tx.prepare("INSERT INTO tsk_objects(obj_id, par_obj_id, type) VALUES(?1, ?2, 4)")?;
            let mut ins_file = tx.prepare(
                "INSERT INTO tsk_files(\
                 obj_id, fs_obj_id, data_source_obj_id, attr_type, attr_id, name, \
                 meta_addr, meta_seq, type, has_layout, has_path, dir_type, meta_type, \
                 dir_flags, meta_flags, size, ctime, crtime, atime, mtime, mode, uid, gid, \
                 parent_path, extension) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,1,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)",
            )?;
            for f in &self.files {
                ins_obj.execute(params![f.obj_id, f.parent_obj_id])?;
                let name_val: rusqlite::types::Value = match std::str::from_utf8(&f.name) {
                    Ok(s) => rusqlite::types::Value::Text(s.to_owned()),
                    Err(_) => rusqlite::types::Value::Blob(f.name.clone()),
                };
                let path_val: rusqlite::types::Value = match std::str::from_utf8(&f.parent_path) {
                    Ok(s) => rusqlite::types::Value::Text(s.to_owned()),
                    Err(_) => rusqlite::types::Value::Blob(f.parent_path.clone()),
                };
                ins_file.execute(params![
                    f.obj_id,
                    f.fs_obj_id,
                    f.data_source_obj_id,
                    f.attr_type,
                    f.attr_id,
                    name_val,
                    f.meta_addr,
                    f.meta_seq,
                    f.db_type,
                    i64::from(f.has_layout),
                    f.dir_type,
                    f.meta_type,
                    f.dir_flags,
                    f.meta_flags,
                    f.size,
                    f.ctime,
                    f.crtime,
                    f.atime,
                    f.mtime,
                    f.mode,
                    f.uid,
                    f.gid,
                    path_val,
                    f.extension,
                ])?;
            }
        }

        if !self.layouts.is_empty() {
            let mut ins_layout = tx.prepare(
                "INSERT INTO tsk_file_layout(obj_id, byte_start, byte_len, sequence) VALUES(?1, ?2, ?3, ?4)",
            )?;
            for l in &self.layouts {
                ins_layout.execute(params![l.obj_id, l.byte_start, l.byte_len, l.sequence])?;
            }
        }

        // Create companion + slack-base lookup indexes right away inside the fast build transaction.
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_tsk_files_fs_parent_name ON tsk_files(fs_obj_id, parent_path, name);
             CREATE INDEX IF NOT EXISTS idx_tsk_files_fs_meta ON tsk_files(fs_obj_id, meta_addr);
             CREATE INDEX IF NOT EXISTS idx_tsk_file_layout_obj ON tsk_file_layout(obj_id, sequence);",
        )?;

        tx.commit()?;
        db.execute_batch(
            "PRAGMA locking_mode = NORMAL;
             PRAGMA journal_mode = DELETE;
             PRAGMA synchronous = NORMAL;",
        )?;
        Ok(())
    }
}

pub(crate) fn extract_extension(name: &[u8]) -> String {
    let Ok(text) = std::str::from_utf8(name) else {
        return String::new();
    };
    let base = text.split(':').next().unwrap_or(text);
    let Some(dot) = base.rfind('.') else {
        return String::new();
    };
    if dot == 0 || dot + 1 >= base.len() {
        return String::new();
    }
    let ext = &base[dot + 1..];
    if ext.len() > 24 || ext.contains('/') || ext.contains('\\') {
        return String::new();
    }
    ext.to_ascii_lowercase()
}
