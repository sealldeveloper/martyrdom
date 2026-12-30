//! Pure-Rust CPIO `newc` (`070701`) / `crc` (`070702`) filesystem reader and
//! cataloger for Linux `initramfs` / `initrd` / embedded `rootfs.img` images.

use std::collections::HashMap;
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_LNK, DIR_TYPE_REG, FILE_DB_TYPE_FS,
    FLAG_ALLOC, FS_TYPE_CPIO, META_TYPE_DIR, META_TYPE_LNK, META_TYPE_REG, NativeCatalogBuilder,
    extract_extension,
};

const MAX_CPIO_ENTRIES: usize = 250_000;
const CPIO_HDR_LEN: usize = 110;

#[derive(Debug, Clone)]
struct CpioEntry {
    meta_addr: u64,
    data_offset: u64,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
    is_dir: bool,
    is_symlink: bool,
    path: String,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectCpioVolume {
    fs_offset: u64,
    entries: HashMap<u64, (u64, u64)>,
}

impl DirectCpioVolume {
    pub(crate) fn open(backend: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut magic = [0u8; 6];
        backend.read_exact(fs_offset, &mut magic).ok()?;
        if &magic != b"070701" && &magic != b"070702" && &magic != b"070707" {
            return None;
        }
        let parsed = parse_cpio_entries(backend, fs_offset)?;
        if parsed.is_empty() {
            return None;
        }
        let mut entries = HashMap::with_capacity(parsed.len());
        for e in &parsed {
            if !e.is_dir {
                entries.insert(e.meta_addr, (e.data_offset, e.size));
            }
        }
        Some(Self { fs_offset, entries })
    }

    pub(crate) fn catalog_into(
        &self,
        backend: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let Some(parsed) = parse_cpio_entries(backend, self.fs_offset) else {
            return 0;
        };
        if parsed.is_empty() {
            return 0;
        }
        let fs_obj_id = builder.alloc_obj_id();
        let data_source_obj_id = builder.image_obj_id;
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_CPIO,
            block_size: 512,
            block_count: backend.len().saturating_sub(self.fs_offset) / 512,
            root_inum: 1,
            first_inum: 1,
            last_inum: parsed.len() as i64 + 1,
            label: "CPIO initramfs".to_owned(),
        });

        let mut dir_obj_ids: HashMap<String, i64> = HashMap::new();
        dir_obj_ids.insert("/".to_owned(), fs_obj_id);

        // Ensure implicit parent directories exist before emitting children.
        let mut explicit_dirs: HashMap<String, usize> = HashMap::new();
        for (idx, e) in parsed.iter().enumerate() {
            if e.is_dir {
                explicit_dirs.insert(e.path.clone(), idx);
            }
        }

        let mut added = 0usize;
        let mut next_synth_meta = (parsed.len() as u64) + 10;

        let ensure_parent = |parent_dir: &str,
                             dir_obj_ids: &mut HashMap<String, i64>,
                             builder: &mut NativeCatalogBuilder,
                             next_synth_meta: &mut u64,
                             added: &mut usize|
         -> i64 {
            if let Some(&id) = dir_obj_ids.get(parent_dir) {
                return id;
            }
            let trimmed = parent_dir.trim_matches('/');
            let mut cur_path = "/".to_owned();
            let mut cur_id = fs_obj_id;
            for comp in trimmed.split('/').filter(|s| !s.is_empty()) {
                let next_path = format!("{cur_path}{comp}/");
                if let Some(&existing) = dir_obj_ids.get(&next_path) {
                    cur_id = existing;
                    cur_path = next_path;
                    continue;
                }
                let obj_id = builder.alloc_obj_id();
                let meta = *next_synth_meta;
                *next_synth_meta += 1;
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: cur_id,
                    fs_obj_id,
                    data_source_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: comp.as_bytes().to_vec(),
                    meta_addr: meta as i64,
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
                    mode: 0o755,
                    uid: Some(0),
                    gid: Some(0),
                    parent_path: cur_path.as_bytes().to_vec(),
                    extension: String::new(),
                    has_layout: false,
                });
                dir_obj_ids.insert(next_path.clone(), obj_id);
                cur_id = obj_id;
                cur_path = next_path;
                *added += 1;
            }
            cur_id
        };

        for entry in parsed {
            let trimmed = entry.path.trim_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let (parent_path, name) = match trimmed.rsplit_once('/') {
                Some((p, n)) => (format!("/{p}/"), n.to_owned()),
                None => ("/".to_owned(), trimmed.to_owned()),
            };
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let parent_obj = ensure_parent(
                &parent_path,
                &mut dir_obj_ids,
                builder,
                &mut next_synth_meta,
                &mut added,
            );
            if entry.is_dir {
                let full_dir = format!("{parent_path}{name}/");
                if dir_obj_ids.contains_key(&full_dir) {
                    continue;
                }
                let obj_id = builder.alloc_obj_id();
                dir_obj_ids.insert(full_dir, obj_id);
                builder.files.push(CatalogFileRow {
                    obj_id,
                    parent_obj_id: parent_obj,
                    fs_obj_id,
                    data_source_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: name.into_bytes(),
                    meta_addr: entry.meta_addr as i64,
                    meta_seq: 0,
                    dir_type: DIR_TYPE_DIR,
                    meta_type: META_TYPE_DIR,
                    dir_flags: FLAG_ALLOC,
                    meta_flags: FLAG_ALLOC,
                    size: 0,
                    ctime: Some(entry.mtime as i64),
                    crtime: Some(entry.mtime as i64),
                    atime: Some(entry.mtime as i64),
                    mtime: Some(entry.mtime as i64),
                    mode: i64::from(entry.mode & 0o7777),
                    uid: Some(i64::from(entry.uid)),
                    gid: Some(i64::from(entry.gid)),
                    parent_path: parent_path.into_bytes(),
                    extension: String::new(),
                    has_layout: false,
                });
                added += 1;
                continue;
            }
            let obj_id = builder.alloc_obj_id();
            let ext = if entry.is_symlink {
                String::new()
            } else {
                extract_extension(name.as_bytes())
            };
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id: parent_obj,
                fs_obj_id,
                data_source_obj_id,
                db_type: FILE_DB_TYPE_FS,
                attr_type: None,
                attr_id: None,
                name: name.into_bytes(),
                meta_addr: entry.meta_addr as i64,
                meta_seq: 0,
                dir_type: if entry.is_symlink { DIR_TYPE_LNK } else { DIR_TYPE_REG },
                meta_type: if entry.is_symlink { META_TYPE_LNK } else { META_TYPE_REG },
                dir_flags: FLAG_ALLOC,
                meta_flags: FLAG_ALLOC,
                size: entry.size as i64,
                ctime: Some(entry.mtime as i64),
                crtime: Some(entry.mtime as i64),
                atime: Some(entry.mtime as i64),
                mtime: Some(entry.mtime as i64),
                mode: i64::from(entry.mode & 0o7777),
                uid: Some(i64::from(entry.uid)),
                gid: Some(i64::from(entry.gid)),
                parent_path: parent_path.into_bytes(),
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
        let Some(&(data_off, file_size)) = self.entries.get(&meta_addr) else {
            return Ok(false);
        };
        let actual_size = file_size.min(expected_size);
        if offset >= actual_size || length == 0 {
            return Ok(true);
        }
        let mut remaining = length.min(actual_size - offset);
        let mut cur = data_off.saturating_add(offset);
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

fn parse_hex_u32(slice: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(slice).ok()?;
    u32::from_str_radix(s, 16).ok()
}

fn parse_oct_u64(slice: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(slice).ok()?;
    u64::from_str_radix(s, 8).ok()
}

fn align4(v: u64) -> u64 {
    (v + 3) & !3
}

fn parse_cpio_entries(backend: &DiskImageBackend, fs_offset: u64) -> Option<Vec<CpioEntry>> {
    let mut magic = [0u8; 6];
    backend.read_exact(fs_offset, &mut magic).ok()?;
    if &magic == b"070707" {
        return parse_cpio_odc_entries(backend, fs_offset);
    }
    let total_len = backend.len();
    let mut pos = fs_offset;
    let mut hdr = [0u8; CPIO_HDR_LEN];
    let mut out = Vec::new();
    let mut next_meta = 2u64;

    while pos + CPIO_HDR_LEN as u64 <= total_len && out.len() < MAX_CPIO_ENTRIES {
        if backend.read_exact(pos, &mut hdr).is_err() {
            break;
        }
        if &hdr[0..6] != b"070701" && &hdr[0..6] != b"070702" {
            // Multiple concatenated cpio streams may be NUL-padded to 512 bytes.
            if out.is_empty() {
                return None;
            }
            break;
        }
        let mode = parse_hex_u32(&hdr[14..22])?;
        let uid = parse_hex_u32(&hdr[22..30])?;
        let gid = parse_hex_u32(&hdr[30..38])?;
        let mtime = u64::from(parse_hex_u32(&hdr[46..54])?);
        let filesize = u64::from(parse_hex_u32(&hdr[54..62])?);
        let namesize = parse_hex_u32(&hdr[94..102])? as usize;
        if namesize == 0 || namesize > 4096 {
            break;
        }
        let name_off = pos + CPIO_HDR_LEN as u64;
        if name_off + namesize as u64 > total_len {
            break;
        }
        let mut name_buf = vec![0u8; namesize];
        if backend.read_exact(name_off, &mut name_buf).is_err() {
            break;
        }
        let name_raw = name_buf
            .split(|&b| b == 0)
            .next()
            .unwrap_or(&[]);
        let name = String::from_utf8_lossy(name_raw).into_owned();
        let data_off = fs_offset + align4((name_off - fs_offset) + namesize as u64);
        if data_off.saturating_add(filesize) > total_len {
            break;
        }
        if name == "TRAILER!!!" {
            // Advance past trailer in case another initramfs segment follows after 512B pad.
            let after = fs_offset + align4((data_off - fs_offset) + filesize);
            let next_512 = (after + 511) & !511;
            if next_512 + CPIO_HDR_LEN as u64 <= total_len {
                let mut probe = [0u8; 6];
                if backend.read_exact(next_512, &mut probe).is_ok()
                    && (&probe == b"070701" || &probe == b"070702")
                {
                    pos = next_512;
                    continue;
                }
            }
            break;
        }
        let ftype = mode & 0o170000;
        let is_dir = ftype == 0o040000;
        let is_symlink = ftype == 0o120000;
        let norm = name.trim_start_matches("./").trim_start_matches('/').to_owned();
        if !norm.is_empty() && norm != "." {
            let meta_addr = next_meta;
            next_meta += 1;
            out.push(CpioEntry {
                meta_addr,
                data_offset: data_off,
                size: filesize,
                mode,
                uid,
                gid,
                mtime,
                is_dir,
                is_symlink,
                path: norm,
            });
        }
        pos = fs_offset + align4((data_off - fs_offset) + filesize);
    }
    if out.is_empty() { None } else { Some(out) }
}

fn parse_cpio_odc_entries(backend: &DiskImageBackend, fs_offset: u64) -> Option<Vec<CpioEntry>> {
    const ODC_HDR_LEN: usize = 76;
    let total_len = backend.len();
    let mut pos = fs_offset;
    let mut hdr = [0u8; ODC_HDR_LEN];
    let mut out = Vec::new();
    let mut next_meta = 2u64;

    while pos + ODC_HDR_LEN as u64 <= total_len && out.len() < MAX_CPIO_ENTRIES {
        if backend.read_exact(pos, &mut hdr).is_err() {
            break;
        }
        if &hdr[0..6] != b"070707" {
            if out.is_empty() {
                return None;
            }
            break;
        }
        let mode = parse_oct_u64(&hdr[18..24])? as u32;
        let uid = parse_oct_u64(&hdr[24..30])? as u32;
        let gid = parse_oct_u64(&hdr[30..36])? as u32;
        let mtime = parse_oct_u64(&hdr[48..59])?;
        let namesize = parse_oct_u64(&hdr[59..65])? as usize;
        let filesize = parse_oct_u64(&hdr[65..76])?;
        if namesize == 0 || namesize > 4096 {
            break;
        }
        let name_off = pos + ODC_HDR_LEN as u64;
        if name_off + namesize as u64 > total_len {
            break;
        }
        let mut name_buf = vec![0u8; namesize];
        if backend.read_exact(name_off, &mut name_buf).is_err() {
            break;
        }
        let name_raw = name_buf.split(|&b| b == 0).next().unwrap_or(&[]);
        let name = String::from_utf8_lossy(name_raw).into_owned();
        let data_off = name_off + namesize as u64;
        if data_off.saturating_add(filesize) > total_len {
            break;
        }
        if name == "TRAILER!!!" {
            break;
        }
        let ftype = mode & 0o170000;
        let is_dir = ftype == 0o040000;
        let is_symlink = ftype == 0o120000;
        let norm = name.trim_start_matches("./").trim_start_matches('/').to_owned();
        if !norm.is_empty() && norm != "." {
            let meta_addr = next_meta;
            next_meta += 1;
            out.push(CpioEntry {
                meta_addr,
                data_offset: data_off,
                size: filesize,
                mode,
                uid,
                gid,
                mtime,
                is_dir,
                is_symlink,
                path: norm,
            });
        }
        pos = data_off.saturating_add(filesize);
    }
    if out.is_empty() { None } else { Some(out) }
}
