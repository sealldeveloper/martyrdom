//! Pure-Rust UEFI Firmware Volume (`_FVH`) and FFS file browser.
//!
//! Discovers structurally validated UEFI PI Firmware Volumes (`_FVH` signature
//! + 16-bit zero-sum header checksum) inside `.fd`, `.rom`, `.bin`, and BIOS
//! dumps (e.g. OVMF, SPI flash dumps), enumerates every FFS file (including
//! human-readable UTF-16LE `EFI_SECTION_USER_INTERFACE` driver names, PE32
//! images, raw blobs, and nested uncompressed/LZMA-compressed Firmware Volumes),
//! and serves exact file bytes in-process.

use std::io::{self, Read, Write};
use std::process::Stdio;

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_REG, FILE_DB_TYPE_FS, FLAG_ALLOC,
    FS_TYPE_UEFI_FV, META_TYPE_DIR, META_TYPE_REG, NativeCatalogBuilder,
};

const FVH_SIGNATURE: &[u8; 4] = b"_FVH";
const MAX_UEFI_SCAN_BYTES: u64 = 32 * 1024 * 1024;
const MAX_FV_FILES: usize = 8192;
const MAX_DECOMPRESSED_FV: usize = 32 * 1024 * 1024;

// Standard UEFI LZMA Guided Section GUID: EE4E5898-3914-4259-9D6E-DC7BD79403CF
const LZMA_GUID: [u8; 16] = [
    0x98, 0x58, 0x4e, 0xee, 0x14, 0x39, 0x59, 0x42, 0x9d, 0x6e, 0xdc, 0x7b, 0xd7, 0x94, 0x03, 0xcf,
];

#[inline]
fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn le24(b: &[u8], off: usize) -> usize {
    (b[off] as usize) | ((b[off + 1] as usize) << 8) | ((b[off + 2] as usize) << 16)
}

#[inline]
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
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

#[derive(Clone)]
struct UefiEntry {
    folder: String,
    name: String,
    extension: String,
    data: Vec<u8>,
}

pub(crate) struct DirectUefiVolume {
    pub fs_offset: u64,
    entries: Vec<UefiEntry>,
}

impl DirectUefiVolume {
    /// Opens a UEFI firmware dump containing one or more valid `_FVH` volumes.
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let total = image.len();
        if fs_offset >= total || total.saturating_sub(fs_offset) < 72 {
            return None;
        }
        let scan_len = total.saturating_sub(fs_offset).min(MAX_UEFI_SCAN_BYTES) as usize;
        let mut raw = vec![0u8; scan_len];
        image.read_exact(fs_offset, &mut raw).ok()?;

        let mut entries = Vec::new();
        let mut fv_idx = 0usize;
        let mut pos = 0usize;
        while pos + 72 <= raw.len() {
            if let Some(rel) = raw[pos..].windows(4).position(|w| w == FVH_SIGNATURE) {
                let sig_pos = pos + rel;
                if sig_pos >= 40 {
                    let fv_start = sig_pos - 40;
                    if let Some((fv_len, hdr_len)) = validate_fv_header(&raw, fv_start) {
                        let fv_end = fv_start.saturating_add(fv_len).min(raw.len());
                        let folder = format!("FV_{fv_idx:02}_{fv_start:06x}");
                        fv_idx += 1;
                        parse_fv_slice(&raw[fv_start..fv_end], hdr_len, &folder, 0, &mut entries);
                        pos = fv_end.max(sig_pos + 4);
                        continue;
                    }
                }
                pos = sig_pos + 4;
            } else {
                break;
            }
        }

        if entries.is_empty() {
            return None;
        }
        Some(Self { fs_offset, entries })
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
            fs_type: FS_TYPE_UEFI_FV,
            block_size: 4096,
            block_count: self.entries.len() as u64,
            root_inum: 1,
            first_inum: 1,
            last_inum: (self.entries.len() + 2) as i64,
            label: "UEFI FV".to_owned(),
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
            meta_addr: 1,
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

        let mut dir_ids = std::collections::HashMap::<String, i64>::new();
        let mut next_dir_meta = 100_000i64;
        let mut added = 1usize;

        for (idx, entry) in self.entries.iter().enumerate() {
            let parent_id = if let Some(&id) = dir_ids.get(&entry.folder) {
                id
            } else {
                let id = builder.alloc_obj_id();
                next_dir_meta += 1;
                builder.files.push(CatalogFileRow {
                    obj_id: id,
                    parent_obj_id: root_obj_id,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: entry.folder.as_bytes().to_vec(),
                    meta_addr: next_dir_meta,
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
                dir_ids.insert(entry.folder.clone(), id);
                added += 1;
                id
            };

            let obj_id = builder.alloc_obj_id();
            let parent_path = format!("/{}/", entry.folder);
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id: parent_id,
                fs_obj_id,
                data_source_obj_id: builder.image_obj_id,
                db_type: FILE_DB_TYPE_FS,
                attr_type: None,
                attr_id: None,
                name: entry.name.as_bytes().to_vec(),
                meta_addr: (idx as i64) + 2,
                meta_seq: 0,
                dir_type: DIR_TYPE_REG,
                meta_type: META_TYPE_REG,
                dir_flags: FLAG_ALLOC,
                meta_flags: FLAG_ALLOC,
                size: entry.data.len() as i64,
                ctime: None,
                crtime: None,
                atime: None,
                mtime: None,
                mode: 0o100644,
                uid: Some(0),
                gid: Some(0),
                parent_path: parent_path.into_bytes(),
                extension: entry.extension.clone(),
                has_layout: false,
            });
            added += 1;
        }
        added
    }

    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        _image: &DiskImageBackend,
        meta_addr: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        if meta_addr < 2 {
            return Ok(false);
        }
        let Some(entry) = self.entries.get((meta_addr - 2) as usize) else {
            return Ok(false);
        };
        let size = expected_size.min(entry.data.len() as u64);
        if offset >= size {
            return Ok(true);
        }
        let end = offset.saturating_add(length).min(size) as usize;
        writer.write_all(&entry.data[offset as usize..end])?;
        Ok(true)
    }
}

fn validate_fv_header(raw: &[u8], fv_start: usize) -> Option<(usize, usize)> {
    if fv_start + 72 > raw.len() {
        return None;
    }
    if &raw[fv_start + 40..fv_start + 44] != FVH_SIGNATURE {
        return None;
    }
    let fv_len = le64(raw, fv_start + 32) as usize;
    let hdr_len = le16(raw, fv_start + 48) as usize;
    if hdr_len < 56 || hdr_len > 4096 || hdr_len % 2 != 0 || fv_start + hdr_len > raw.len() {
        return None;
    }
    if fv_len < hdr_len || fv_len > 64 * 1024 * 1024 {
        return None;
    }
    // Verify PI 16-bit header checksum == 0.
    let mut sum = 0u16;
    for chunk in raw[fv_start..fv_start + hdr_len].chunks_exact(2) {
        sum = sum.wrapping_add(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    if sum != 0 {
        return None;
    }
    Some((fv_len, hdr_len))
}

fn parse_fv_slice(
    fv: &[u8],
    hdr_len: usize,
    folder: &str,
    depth: usize,
    out: &mut Vec<UefiEntry>,
) {
    if depth > 4 || hdr_len >= fv.len() || out.len() >= MAX_FV_FILES {
        return;
    }
    let mut off = (hdr_len + 7) & !7;
    let mut nested_idx = 0usize;
    while off + 24 <= fv.len() && out.len() < MAX_FV_FILES {
        let hdr = &fv[off..off + 24];
        // Erased flash area (0xFF or 0x00) marks end of FFS entries.
        if hdr.iter().all(|&b| b == 0xFF) || hdr.iter().all(|&b| b == 0x00) {
            break;
        }
        let file_type = hdr[18];
        let attrs = hdr[19];
        let mut ffs_size = le24(hdr, 20);
        let mut ffs_hdr_len = 24usize;
        if attrs & 0x01 != 0 && off + 32 <= fv.len() {
            // FFS_ATTRIB_LARGE_FILE
            ffs_size = le64(fv, off + 24) as usize;
            ffs_hdr_len = 32;
        }
        if ffs_size < ffs_hdr_len || off + ffs_size > fv.len() {
            break;
        }
        let payload = &fv[off + ffs_hdr_len..off + ffs_size];
        // Skip pad files (0xF0) unless they are non-trivial.
        if file_type != 0xF0 && !payload.is_empty() {
            let guid_str = format_guid(&hdr[0..16]);
            let (ui_name, pe_payload, nested_fvs) = inspect_ffs_sections(payload, file_type);
            let ext = ffs_type_ext(file_type, pe_payload.is_some());
            let base = ui_name.unwrap_or_else(|| guid_str.clone());
            let clean_base = sanitize_uefi_name(&base);
            let filename = if clean_base.contains('.') {
                clean_base
            } else {
                format!("{clean_base}.{ext}")
            };
            let data = pe_payload.unwrap_or_else(|| payload.to_vec());
            out.push(UefiEntry {
                folder: folder.to_owned(),
                name: filename,
                extension: ext.to_owned(),
                data,
            });
            for nfv in nested_fvs {
                if let Some((nfv_len, nhdr_len)) = validate_fv_header(&nfv, 0) {
                    let sub_folder = format!("{folder}_nested_{nested_idx:02}");
                    nested_idx += 1;
                    parse_fv_slice(
                        &nfv[..nfv_len.min(nfv.len())],
                        nhdr_len,
                        &sub_folder,
                        depth + 1,
                        out,
                    );
                }
            }
        }
        off = (off + ffs_size + 7) & !7;
    }
}

fn inspect_ffs_sections(
    payload: &[u8],
    file_type: u8,
) -> (Option<String>, Option<Vec<u8>>, Vec<Vec<u8>>) {
    // Raw files (0x01) don't have PI section headers.
    if file_type == 0x01 {
        return (None, None, Vec::new());
    }
    let mut ui_name = None;
    let mut pe_image = None;
    let mut nested_fvs = Vec::new();
    let mut off = 0usize;
    while off + 4 <= payload.len() {
        let mut sec_size = le24(payload, off);
        let sec_type = payload[off + 3];
        let mut sec_hdr_len = 4usize;
        if sec_size == 0xFF_FFFF && off + 8 <= payload.len() {
            sec_size = le32(payload, off + 4) as usize;
            sec_hdr_len = 8;
        }
        if sec_size < sec_hdr_len || off + sec_size > payload.len() {
            break;
        }
        let body = &payload[off + sec_hdr_len..off + sec_size];
        match sec_type {
            // EFI_SECTION_USER_INTERFACE (UTF-16LE NUL-terminated)
            0x15 if ui_name.is_none() => {
                let u16s: Vec<u16> = body
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&c| c != 0)
                    .collect();
                let s = String::from_utf16_lossy(&u16s).trim().to_owned();
                if !s.is_empty() {
                    ui_name = Some(s);
                }
            }
            // EFI_SECTION_PE32 / EFI_SECTION_TE
            0x10 | 0x12 if pe_image.is_none() && body.len() >= 64 => {
                pe_image = Some(body.to_vec());
            }
            // EFI_SECTION_FIRMWARE_VOLUME_IMAGE
            0x17 => {
                nested_fvs.push(body.to_vec());
            }
            // EFI_SECTION_GUID_DEFINED (check for LZMA compressed nested FV)
            0x02 if body.len() > 24 => {
                let guid = &body[0..16];
                let data_offset = le16(body, 16) as usize;
                let payload_start = data_offset.saturating_sub(sec_hdr_len);
                if guid == LZMA_GUID && payload_start < body.len() {
                    if let Some(decompressed) = decompress_lzma_alone(&body[payload_start..]) {
                        let (sub_ui, sub_pe, mut sub_fvs) = inspect_ffs_sections(&decompressed, 0x0B);
                        if ui_name.is_none() {
                            ui_name = sub_ui;
                        }
                        if pe_image.is_none() {
                            pe_image = sub_pe;
                        }
                        nested_fvs.append(&mut sub_fvs);
                        // Also check if decompressed buffer starts directly with a FV.
                        if validate_fv_header(&decompressed, 0).is_some() {
                            nested_fvs.push(decompressed);
                        }
                    }
                }
            }
            _ => {}
        }
        off = (off + sec_size + 3) & !3;
    }
    (ui_name, pe_image, nested_fvs)
}

fn decompress_lzma_alone(input: &[u8]) -> Option<Vec<u8>> {
    for (prog, args) in [
        ("xz", &["-dc", "--format=lzma"][..]),
        ("lzma", &["-dc"][..]),
    ] {
        let mut cmd = crate::background_command(prog);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            let owned = input.to_vec();
            let writer = child.stdin.take().map(|mut stdin| {
                std::thread::spawn(move || {
                    let _ = stdin.write_all(&owned);
                })
            });
            let mut out = Vec::new();
            if let Some(stdout) = child.stdout.take() {
                let _ = stdout
                    .take(MAX_DECOMPRESSED_FV as u64)
                    .read_to_end(&mut out);
            }
            let _ = child.kill();
            let _ = child.wait();
            if let Some(handle) = writer {
                let _ = handle.join();
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
    }
    None
}

fn ffs_type_ext(file_type: u8, has_pe: bool) -> &'static str {
    if has_pe {
        return "efi";
    }
    match file_type {
        0x01 => "raw",
        0x02 => "freeform",
        0x03 => "sec",
        0x04 => "peicore",
        0x05 => "dxecore",
        0x06 => "peim",
        0x07 => "dxe",
        0x08 => "peim_dxe",
        0x09 => "app",
        0x0A => "smm",
        0x0B => "fv",
        0x0C => "smm_dxe",
        0x0D => "smmcore",
        _ => "bin",
    }
}

fn format_guid(g: &[u8]) -> String {
    let d1 = le32(g, 0);
    let d2 = le16(g, 4);
    let d3 = le16(g, 6);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

fn sanitize_uefi_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "unnamed".to_owned()
    } else {
        cleaned
    }
}
