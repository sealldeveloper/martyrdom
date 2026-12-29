//! Pure-Rust U-Boot FIT (Flattened Image Tree / FDT `.itb`) browser.
//!
//! Parses Flattened Device Tree (`0xd00dfeed`) `/images/*` nodes inside `.itb`
//! and OpenWrt recovery firmware images, exposes every embedded image blob
//! (`kernel`, `ramdisk`, `fdt`, `firmware`, etc.), and automatically unpacks
//! embedded CPIO `newc`/`crc` `initramfs` archives (raw or gzip/xz/lzma
//! compressed) so analysts can browse the live Linux root filesystem inside the
//! FIT container.

use std::io::{self, Read, Write};
use std::process::Stdio;

use flate2::read::GzDecoder;

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_REG, FILE_DB_TYPE_FS, FLAG_ALLOC,
    FS_TYPE_FIT, META_TYPE_DIR, META_TYPE_REG, NativeCatalogBuilder,
};
use super::cpio_fs::DirectCpioVolume;

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;
const MAX_FIT_BYTES: usize = 64 * 1024 * 1024;
const MAX_DECOMP_BYTES: usize = 64 * 1024 * 1024;
const CPIO_META_BASE: u64 = 0x2000_0000;

#[inline]
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

struct FitImageEntry {
    name: String,
    extension: String,
    data: Vec<u8>,
}

pub(crate) struct DirectFitVolume {
    pub fs_offset: u64,
    images: Vec<FitImageEntry>,
    cpio_backend: Option<DiskImageBackend>,
    cpio_vol: Option<DirectCpioVolume>,
}

impl DirectFitVolume {
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let total = image.len();
        if fs_offset.saturating_add(40) > total {
            return None;
        }
        let mut hdr = [0u8; 40];
        image.read_exact(fs_offset, &mut hdr).ok()?;
        if be32(&hdr, 0) != FDT_MAGIC {
            return None;
        }
        let totalsize = be32(&hdr, 4) as usize;
        let off_dt_struct = be32(&hdr, 8) as usize;
        let off_dt_strings = be32(&hdr, 12) as usize;
        let version = be32(&hdr, 20);
        if version < 16
            || totalsize < 64
            || totalsize > MAX_FIT_BYTES
            || off_dt_struct >= totalsize
            || off_dt_strings >= totalsize
            || fs_offset.saturating_add(totalsize as u64) > total
        {
            return None;
        }

        let mut fdt = vec![0u8; totalsize];
        image.read_exact(fs_offset, &mut fdt).ok()?;

        let mut images = Vec::new();
        let mut path_stack: Vec<String> = Vec::new();
        let mut cur_data: Option<Vec<u8>> = None;
        let mut cur_type: Option<String> = None;
        let mut cur_comp: Option<String> = None;
        let mut pos = off_dt_struct;

        while pos + 4 <= totalsize {
            let tok = be32(&fdt, pos);
            pos += 4;
            match tok {
                FDT_BEGIN_NODE => {
                    let nul = fdt[pos..totalsize].iter().position(|&b| b == 0)?;
                    let node_name = String::from_utf8_lossy(&fdt[pos..pos + nul]).into_owned();
                    pos = (pos + nul + 1 + 3) & !3;
                    path_stack.push(node_name);
                    if path_stack.len() == 3 && path_stack[1] == "images" {
                        cur_data = None;
                        cur_type = None;
                        cur_comp = None;
                    }
                }
                FDT_END_NODE => {
                    if path_stack.len() == 3 && path_stack[1] == "images" {
                        if let Some(data) = cur_data.take() {
                            if !data.is_empty() {
                                let node = sanitize_fit_name(&path_stack[2]);
                                let ext = match cur_type.as_deref() {
                                    Some("flat_dt") => "dtb",
                                    Some("ramdisk") => "cpio",
                                    Some("kernel") => "kernel",
                                    _ => "bin",
                                };
                                let filename = if node.contains('.') {
                                    node
                                } else {
                                    format!("{node}.{ext}")
                                };
                                images.push(FitImageEntry {
                                    name: filename,
                                    extension: ext.to_owned(),
                                    data,
                                });
                            }
                        }
                    }
                    path_stack.pop();
                }
                FDT_PROP => {
                    if pos + 8 > totalsize {
                        break;
                    }
                    let len = be32(&fdt, pos) as usize;
                    let nameoff = be32(&fdt, pos + 4) as usize;
                    pos += 8;
                    if pos.saturating_add(len) > totalsize {
                        break;
                    }
                    let val = &fdt[pos..pos + len];
                    pos = (pos + len + 3) & !3;

                    let prop_name = fdt
                        .get(off_dt_strings.saturating_add(nameoff)..)
                        .and_then(|s| {
                            s.iter()
                                .position(|&b| b == 0)
                                .map(|n| String::from_utf8_lossy(&s[..n]).into_owned())
                        })
                        .unwrap_or_default();

                    if path_stack.len() == 3 && path_stack[1] == "images" {
                        match prop_name.as_str() {
                            "data" => cur_data = Some(val.to_vec()),
                            "type" => {
                                cur_type = Some(
                                    String::from_utf8_lossy(val)
                                        .trim_matches('\0')
                                        .to_owned(),
                                );
                            }
                            "compression" => {
                                cur_comp = Some(
                                    String::from_utf8_lossy(val)
                                        .trim_matches('\0')
                                        .to_owned(),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                FDT_NOP => {}
                FDT_END => break,
                _ => break,
            }
        }
        let _ = cur_comp;

        if images.is_empty() {
            return None;
        }

        // Try to locate and mount an embedded CPIO initramfs from any ramdisk or kernel blob.
        let mut cpio_backend = None;
        let mut cpio_vol = None;
        for img in &images {
            if let Some(cpio_bytes) = try_extract_cpio(&img.data) {
                let mem = DiskImageBackend::from_bytes(cpio_bytes);
                if let Some(cvol) = DirectCpioVolume::open(&mem, 0) {
                    cpio_backend = Some(mem);
                    cpio_vol = Some(cvol);
                    break;
                }
            }
        }

        Some(Self {
            fs_offset,
            images,
            cpio_backend,
            cpio_vol,
        })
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
            fs_type: FS_TYPE_FIT,
            block_size: 4096,
            block_count: self.images.len() as u64,
            root_inum: 1,
            first_inum: 1,
            last_inum: (CPIO_META_BASE + 100_000) as i64,
            label: "U-Boot FIT".to_owned(),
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

        let images_dir_id = builder.alloc_obj_id();
        builder.files.push(CatalogFileRow {
            obj_id: images_dir_id,
            parent_obj_id: root_obj_id,
            fs_obj_id,
            data_source_obj_id: builder.image_obj_id,
            db_type: FILE_DB_TYPE_FS,
            attr_type: None,
            attr_id: None,
            name: b"images".to_vec(),
            meta_addr: 2,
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

        let mut added = 2usize;
        for (idx, img) in self.images.iter().enumerate() {
            let obj_id = builder.alloc_obj_id();
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id: images_dir_id,
                fs_obj_id,
                data_source_obj_id: builder.image_obj_id,
                db_type: FILE_DB_TYPE_FS,
                attr_type: None,
                attr_id: None,
                name: img.name.as_bytes().to_vec(),
                meta_addr: (idx as i64) + 10,
                meta_seq: 0,
                dir_type: DIR_TYPE_REG,
                meta_type: META_TYPE_REG,
                dir_flags: FLAG_ALLOC,
                meta_flags: FLAG_ALLOC,
                size: img.data.len() as i64,
                ctime: None,
                crtime: None,
                atime: None,
                mtime: None,
                mode: 0o100644,
                uid: Some(0),
                gid: Some(0),
                parent_path: b"/images/".to_vec(),
                extension: img.extension.clone(),
                has_layout: false,
            });
            added += 1;
        }

        // Also expose unpacked initramfs CPIO files under `/initramfs/` when found.
        if let (Some(cpio_backend), Some(cpio_vol)) = (&self.cpio_backend, &self.cpio_vol) {
            let mut sub_builder = NativeCatalogBuilder::new(
                cpio_backend.len(),
                super::partitions::VolumeTopology {
                    kind: super::partitions::VolumeSystemKind::None,
                    sector_size: 512,
                    partitions: Vec::new(),
                },
            );
            let sub_added = cpio_vol.catalog_into(cpio_backend, sub_builder.image_obj_id, &mut sub_builder);
            if sub_added > 1 {
                let initramfs_dir_id = builder.alloc_obj_id();
                builder.files.push(CatalogFileRow {
                    obj_id: initramfs_dir_id,
                    parent_obj_id: root_obj_id,
                    fs_obj_id,
                    data_source_obj_id: builder.image_obj_id,
                    db_type: FILE_DB_TYPE_FS,
                    attr_type: None,
                    attr_id: None,
                    name: b"initramfs".to_vec(),
                    meta_addr: 3,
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
                added += 1;

                let mut id_map = std::collections::HashMap::<i64, i64>::new();
                for row in sub_builder.files {
                    if row.name == b"/" {
                        id_map.insert(row.obj_id, initramfs_dir_id);
                        continue;
                    }
                    let new_obj_id = builder.alloc_obj_id();
                    id_map.insert(row.obj_id, new_obj_id);
                    let mapped_parent = id_map
                        .get(&row.parent_obj_id)
                        .copied()
                        .unwrap_or(initramfs_dir_id);
                    let mut prefixed_parent = b"/initramfs".to_vec();
                    prefixed_parent.extend_from_slice(&row.parent_path);
                    builder.files.push(CatalogFileRow {
                        obj_id: new_obj_id,
                        parent_obj_id: mapped_parent,
                        fs_obj_id,
                        data_source_obj_id: builder.image_obj_id,
                        meta_addr: (CPIO_META_BASE as i64).saturating_add(row.meta_addr),
                        parent_path: prefixed_parent,
                        ..row
                    });
                    added += 1;
                }
            }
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
        if meta_addr >= CPIO_META_BASE {
            if let (Some(cpio_backend), Some(cpio_vol)) = (&self.cpio_backend, &self.cpio_vol) {
                return cpio_vol.stream_file_slice(
                    cpio_backend,
                    meta_addr - CPIO_META_BASE,
                    expected_size,
                    offset,
                    length,
                    writer,
                );
            }
            return Ok(false);
        }
        if meta_addr < 10 {
            return Ok(false);
        }
        let Some(img) = self.images.get((meta_addr - 10) as usize) else {
            return Ok(false);
        };
        let size = expected_size.min(img.data.len() as u64);
        if offset >= size {
            return Ok(true);
        }
        let end = offset.saturating_add(length).min(size) as usize;
        writer.write_all(&img.data[offset as usize..end])?;
        Ok(true)
    }
}

fn try_extract_cpio(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.starts_with(b"070701") || blob.starts_with(b"070702") {
        return Some(blob.to_vec());
    }
    if blob.starts_with(&[0x1f, 0x8b]) {
        let dec = GzDecoder::new(blob);
        let mut out = Vec::new();
        let _ = dec.take(MAX_DECOMP_BYTES as u64).read_to_end(&mut out);
        if out.starts_with(b"070701") || out.starts_with(b"070702") {
            return Some(out);
        }
    }
    if blob.starts_with(b"\xfd7zXZ\x00") {
        if let Some(out) = stream_decompress("xz", &["-dc"], blob) {
            if out.starts_with(b"070701") || out.starts_with(b"070702") {
                return Some(out);
            }
        }
    }
    if blob.len() >= 13 && blob[0] == 0x5d && blob[1..5] == [0x00, 0x00, 0x80, 0x00] {
        if let Some(out) = stream_decompress("xz", &["-dc", "--format=lzma"], blob) {
            if out.starts_with(b"070701") || out.starts_with(b"070702") {
                return Some(out);
            }
            // OpenWrt initramfs kernels embed an uncompressed CPIO inside the decompressed kernel image.
            if let Some(pos) = out
                .windows(6)
                .position(|w| w == b"070701" || w == b"070702")
            {
                return Some(out[pos..].to_vec());
            }
        }
    }
    None
}

fn stream_decompress(prog: &str, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut cmd = crate::background_command(prog);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let owned = input.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&owned);
        })
    });
    let mut out = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(MAX_DECOMP_BYTES as u64).read_to_end(&mut out);
    }
    let _ = child.kill();
    let _ = child.wait();
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    (!out.is_empty()).then_some(out)
}

fn sanitize_fit_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "image".to_owned()
    } else {
        cleaned
    }
}
