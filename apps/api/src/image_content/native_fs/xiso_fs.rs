//! Pure-Rust Xbox XISO (`XDVDFS`, `"MICROSOFT*XBOX*MEDIA"`) filesystem reader
//! and cataloger.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_REG, FILE_DB_TYPE_FS, FLAG_ALLOC,
    FS_TYPE_XISO, META_TYPE_DIR, META_TYPE_REG, NativeCatalogBuilder, extract_extension,
};

const XISO_SECTOR_SIZE: u64 = 2048;
const XISO_HEADER_SECTOR: u64 = 32;
const XISO_MAGIC: &[u8; 20] = b"MICROSOFT*XBOX*MEDIA";
const MAX_XISO_ENTRIES: usize = 100_000;
const MAX_XISO_DEPTH: usize = 64;

#[derive(Debug, Clone)]
struct XisoEntry {
    meta_addr: u64,
    sector: u32,
    size: u32,
    is_dir: bool,
    name: String,
    parent_path: String,
    parent_meta: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectXisoVolume {
    fs_offset: u64,
    root_sector: u32,
    root_size: u32,
    timestamp_unix: Option<i64>,
    entries: HashMap<u64, (u32, u32)>,
}

impl DirectXisoVolume {
    pub(crate) fn open(backend: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let hdr_off = fs_offset.checked_add(XISO_HEADER_SECTOR * XISO_SECTOR_SIZE)?;
        let mut hdr = [0u8; 2048];
        backend.read_exact(hdr_off, &mut hdr).ok()?;
        if &hdr[0..20] != XISO_MAGIC {
            return None;
        }
        // Standard XISO repeats the 20-byte magic at +0x7EC (2028..2048); allow
        // tools that leave the tail zeroed as long as root_sector/root_size are valid.
        let root_sector = u32::from_le_bytes(hdr[20..24].try_into().ok()?);
        let root_size = u32::from_le_bytes(hdr[24..28].try_into().ok()?);
        if root_sector == 0 || root_size == 0 || root_size > 16 * 1024 * 1024 {
            return None;
        }
        let root_end = fs_offset
            .checked_add(u64::from(root_sector) * XISO_SECTOR_SIZE)?
            .checked_add(u64::from(root_size))?;
        if root_end > backend.len() {
            return None;
        }
        let filetime = u64::from_le_bytes(hdr[28..36].try_into().ok()?);
        let timestamp_unix = filetime_to_unix(filetime);
        let mut vol = Self {
            fs_offset,
            root_sector,
            root_size,
            timestamp_unix,
            entries: HashMap::new(),
        };
        let list = vol.collect_entries(backend);
        if list.is_empty() {
            return None;
        }
        for e in &list {
            if !e.is_dir {
                vol.entries.insert(e.meta_addr, (e.sector, e.size));
            }
        }
        Some(vol)
    }

    fn collect_entries(&self, backend: &DiskImageBackend) -> Vec<XisoEntry> {
        let mut out = Vec::new();
        let mut next_meta = 2u64;
        self.walk_dir(
            backend,
            self.root_sector,
            self.root_size,
            "/",
            1,
            0,
            &mut next_meta,
            &mut out,
        );
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dir(
        &self,
        backend: &DiskImageBackend,
        dir_sector: u32,
        dir_size: u32,
        parent_path: &str,
        parent_meta: u64,
        depth: usize,
        next_meta: &mut u64,
        out: &mut Vec<XisoEntry>,
    ) {
        if depth >= MAX_XISO_DEPTH || out.len() >= MAX_XISO_ENTRIES || dir_size < 14 {
            return;
        }
        let read_len = (dir_size as usize).min(4 * 1024 * 1024);
        let Some(dir_off) = self
            .fs_offset
            .checked_add(u64::from(dir_sector) * XISO_SECTOR_SIZE)
        else {
            return;
        };
        let mut buf = vec![0u8; read_len];
        if backend.read_exact(dir_off, &mut buf).is_err() {
            return;
        }

        let mut stack = vec![0usize];
        let mut seen = HashSet::new();
        while let Some(off) = stack.pop() {
            if out.len() >= MAX_XISO_ENTRIES || !seen.insert(off) || off + 14 > buf.len() {
                continue;
            }
            let left = u16::from_le_bytes([buf[off], buf[off + 1]]);
            let right = u16::from_le_bytes([buf[off + 2], buf[off + 3]]);
            let sector = u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
            let size = u32::from_le_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]);
            let attr = buf[off + 12];
            let name_len = buf[off + 13] as usize;
            if right != 0 && right != 0xFFFF {
                stack.push((right as usize) * 4);
            }
            if left != 0 && left != 0xFFFF {
                stack.push((left as usize) * 4);
            }
            if name_len == 0 || off + 14 + name_len > buf.len() {
                continue;
            }
            let name = String::from_utf8_lossy(&buf[off + 14..off + 14 + name_len]).into_owned();
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let is_dir = (attr & 0x10) != 0;
            let meta_addr = *next_meta;
            *next_meta += 1;
            out.push(XisoEntry {
                meta_addr,
                sector,
                size,
                is_dir,
                name: name.clone(),
                parent_path: parent_path.to_owned(),
                parent_meta,
            });
            if is_dir && sector > 0 && size > 0 {
                let child_parent = if parent_path == "/" {
                    format!("/{name}/")
                } else {
                    format!("{parent_path}{name}/")
                };
                self.walk_dir(
                    backend,
                    sector,
                    size,
                    &child_parent,
                    meta_addr,
                    depth + 1,
                    next_meta,
                    out,
                );
            }
        }
    }

    pub(crate) fn catalog_into(
        &self,
        backend: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let entries = self.collect_entries(backend);
        if entries.is_empty() {
            return 0;
        }
        let fs_obj_id = builder.alloc_obj_id();
        let data_source_obj_id = builder.image_obj_id;
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_XISO,
            block_size: XISO_SECTOR_SIZE,
            block_count: backend.len() / XISO_SECTOR_SIZE,
            root_inum: 1,
            first_inum: 1,
            last_inum: entries.len() as i64 + 1,
            label: "XISO".to_owned(),
        });

        let mut dir_obj_ids: HashMap<u64, i64> = HashMap::new();
        dir_obj_ids.insert(1, fs_obj_id);

        let mut added = 0usize;
        for entry in entries {
            let obj_id = builder.alloc_obj_id();
            let p_obj = dir_obj_ids.get(&entry.parent_meta).copied().unwrap_or(fs_obj_id);
            if entry.is_dir {
                dir_obj_ids.insert(entry.meta_addr, obj_id);
            }
            let ext = if entry.is_dir {
                String::new()
            } else {
                extract_extension(entry.name.as_bytes())
            };
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id: p_obj,
                fs_obj_id,
                data_source_obj_id,
                db_type: FILE_DB_TYPE_FS,
                attr_type: None,
                attr_id: None,
                name: entry.name.into_bytes(),
                meta_addr: entry.meta_addr as i64,
                meta_seq: 0,
                dir_type: if entry.is_dir { DIR_TYPE_DIR } else { DIR_TYPE_REG },
                meta_type: if entry.is_dir { META_TYPE_DIR } else { META_TYPE_REG },
                dir_flags: FLAG_ALLOC,
                meta_flags: FLAG_ALLOC,
                size: i64::from(entry.size),
                ctime: self.timestamp_unix,
                crtime: self.timestamp_unix,
                atime: self.timestamp_unix,
                mtime: self.timestamp_unix,
                mode: if entry.is_dir { 0o555 } else { 0o444 },
                uid: Some(0),
                gid: Some(0),
                parent_path: entry.parent_path.into_bytes(),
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
        let Some(&(sector, file_size)) = self.entries.get(&meta_addr) else {
            return Ok(false);
        };
        let actual_size = u64::from(file_size).min(expected_size);
        if offset >= actual_size || length == 0 {
            return Ok(true);
        }
        let mut remaining = length.min(actual_size - offset);
        let mut cur = self
            .fs_offset
            .saturating_add(u64::from(sector) * XISO_SECTOR_SIZE)
            .saturating_add(offset);
        let mut buf = [0u8; 65536];
        while remaining > 0 {
            let chunk = (remaining as usize).min(buf.len());
            backend.read_exact(cur, &mut buf[..chunk])?;
            writer.write_all(&buf[..chunk])?;
            cur += chunk as u64;
            remaining -= chunk as u64;
        }
        Ok(true)
    }
}

fn filetime_to_unix(ft: u64) -> Option<i64> {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if ft <= EPOCH_DIFF {
        return None;
    }
    Some(((ft - EPOCH_DIFF) / 10_000_000) as i64)
}
