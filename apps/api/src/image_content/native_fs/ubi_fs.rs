//! Pure-Rust UBI (`UBI#` / `UBI!`) PEB-to-LEB volume reassembler.
//!
//! Router firmware images (OpenWrt, Asus, Netgear, Linksys, IPQ40xx, MediaTek
//! Filogic) frequently wrap their SquashFS root filesystem and kernel inside a
//! UBI container where each Physical Erase Block (PEB, typically 128 KiB) has
//! an Erase Counter header (`UBI#`) and a Volume Identifier header (`UBI!`)
//! before the Logical Erase Block (LEB) payload.
//!
//! This module scans all PEBs, deduplicates `(vol_id, lnum)` by highest `sqnum`,
//! reads the UBI layout volume (`0x7fff_effe`) for human-readable volume names,
//! reassembles each volume into a linear byte buffer, and:
//! - If a volume contains a SquashFS v4 image, delegates full directory/file
//!   cataloging and reads directly to `DirectSquashfsVolume`.
//! - Exposes all other volumes (e.g. `kernel`, `rootfs_data`, raw volumes) as
//!   virtual files under `/ubi_volumes/<name>.bin` (or `/<name>.bin` if no
//!   embedded SquashFS rootfs was found).

use std::collections::BTreeMap;
use std::io::{self, Write};

use crate::direct_image::DiskImageBackend;

use super::catalog_writer::{
    CatalogFileRow, CatalogFsInfo, DIR_TYPE_DIR, DIR_TYPE_REG, FILE_DB_TYPE_FS, FLAG_ALLOC,
    FS_TYPE_UBI, META_TYPE_DIR, META_TYPE_REG, NativeCatalogBuilder,
};
use super::squashfs_fs::DirectSquashfsVolume;

const UBI_EC_MAGIC: &[u8; 4] = b"UBI#";
const UBI_VID_MAGIC: &[u8; 4] = b"UBI!";
const UBI_LAYOUT_VOLUME_ID: u32 = 0x7fff_effe;
const UBI_INTERNAL_VOL_START: u32 = 0x7fff_0000;
const MAX_UBI_SCAN_BYTES: u64 = 64 * 1024 * 1024;
const MAX_VOLUME_BYTES: usize = 96 * 1024 * 1024;
const MAX_PEBS: usize = 4096;
const RAW_VOL_META_BASE: u64 = 0x4000_0000;

#[inline]
fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline]
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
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

struct ReassembledVol {
    vol_id: u32,
    name: String,
    data: Vec<u8>,
}

pub(crate) struct DirectUbiVolume {
    pub fs_offset: u64,
    pub peb_size: u64,
    /// Primary SquashFS rootfs mounted from a reassembled UBI volume, if present.
    squashfs_backend: Option<DiskImageBackend>,
    squashfs_vol: Option<DirectSquashfsVolume>,
    /// Non-SquashFS UBI volumes exposed as files (`meta_addr = RAW_VOL_META_BASE + idx`).
    raw_volumes: Vec<ReassembledVol>,
}

impl DirectUbiVolume {
    /// Opens a UBI image whose first `UBI#` PEB starts at `fs_offset`.
    pub(crate) fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let total = image.len();
        if fs_offset.saturating_add(4096) > total {
            return None;
        }
        let mut ec0 = [0u8; 64];
        image.read_exact(fs_offset, &mut ec0).ok()?;
        if &ec0[0..4] != UBI_EC_MAGIC || ec0[4] != 1 {
            return None;
        }
        let vid_hdr_offset = be32(&ec0, 16) as u64;
        let data_offset = be32(&ec0, 20) as u64;
        if vid_hdr_offset < 64
            || data_offset < vid_hdr_offset.saturating_add(64)
            || data_offset > 65536
        {
            return None;
        }

        // Auto-detect PEB size by probing common NAND erase-block sizes (16 KiB .. 1 MiB)
        // for the next valid `UBI#` header.
        let mut peb_size: Option<u64> = None;
        for &cand in &[
            131_072u64,
            262_144,
            65_536,
            524_288,
            32_768,
            16_384,
            1_048_576,
        ] {
            if cand <= data_offset {
                continue;
            }
            let next_off = fs_offset.saturating_add(cand);
            if next_off.saturating_add(64) > total {
                continue;
            }
            let mut ec_next = [0u8; 64];
            if image.read_exact(next_off, &mut ec_next).is_ok()
                && &ec_next[0..4] == UBI_EC_MAGIC
                && ec_next[4] == 1
                && be32(&ec_next, 16) as u64 == vid_hdr_offset
                && be32(&ec_next, 20) as u64 == data_offset
            {
                peb_size = Some(cand);
                break;
            }
        }
        // Single-PEB UBI fallback (synthetic tests or tiny volumes).
        let peb_size = peb_size.unwrap_or_else(|| {
            let rem = total.saturating_sub(fs_offset);
            if rem >= 131_072 {
                131_072
            } else if rem >= 65_536 {
                65_536
            } else if rem > data_offset {
                rem
            } else {
                0
            }
        });
        if peb_size <= data_offset {
            return None;
        }

        // Map (vol_id, lnum) -> (sqnum, peb_off, data_pad, data_size, used_ebs, vol_type)
        #[derive(Clone, Copy)]
        struct LebRef {
            sqnum: u64,
            peb_off: u64,
            data_pad: u32,
            data_size: u32,
            vol_type: u8,
        }
        let mut lebs: BTreeMap<(u32, u32), LebRef> = BTreeMap::new();
        let mut ec = [0u8; 64];
        let mut vid = [0u8; 64];
        let mut peb_idx = 0usize;
        let mut cur = fs_offset;
        while cur.saturating_add(data_offset) <= total && peb_idx < MAX_PEBS {
            peb_idx += 1;
            if image.read_exact(cur, &mut ec).is_err() {
                break;
            }
            if &ec[0..4] == UBI_EC_MAGIC && ec[4] == 1 {
                let v_off = be32(&ec, 16) as u64;
                let d_off = be32(&ec, 20) as u64;
                if v_off == vid_hdr_offset
                    && d_off == data_offset
                    && cur.saturating_add(v_off + 64) <= total
                    && image.read_exact(cur + v_off, &mut vid).is_ok()
                    && &vid[0..4] == UBI_VID_MAGIC
                    && vid[4] == 1
                {
                    let vol_type = vid[5];
                    let vol_id = be32(&vid, 8);
                    let lnum = be32(&vid, 12);
                    let data_size = be32(&vid, 20);
                    let data_pad = be32(&vid, 28);
                    let sqnum = be64(&vid, 40);
                    let entry = LebRef {
                        sqnum,
                        peb_off: cur,
                        data_pad,
                        data_size,
                        vol_type,
                    };
                    match lebs.get(&(vol_id, lnum)) {
                        Some(prev) if prev.sqnum >= sqnum => {}
                        _ => {
                            lebs.insert((vol_id, lnum), entry);
                        }
                    }
                }
            }
            cur = cur.saturating_add(peb_size);
        }

        if lebs.is_empty() {
            return None;
        }

        // Parse UBI volume layout table (vol_id 0x7fff_effe, lnum 0) for names.
        let mut vol_names: BTreeMap<u32, String> = BTreeMap::new();
        if let Some(vtbl_ref) = lebs.get(&(UBI_LAYOUT_VOLUME_ID, 0)) {
            let leb_len = peb_size
                .saturating_sub(data_offset)
                .saturating_sub(u64::from(vtbl_ref.data_pad))
                .min(total.saturating_sub(vtbl_ref.peb_off + data_offset))
                as usize;
            let read_len = leb_len.min(128 * 172);
            if read_len >= 172 {
                let mut vtbl = vec![0u8; read_len];
                if image
                    .read_exact(vtbl_ref.peb_off + data_offset, &mut vtbl)
                    .is_ok()
                {
                    for idx in 0..(read_len / 172) {
                        let rec = &vtbl[idx * 172..(idx + 1) * 172];
                        let reserved_pebs = be32(rec, 0);
                        let name_len = be16(rec, 14) as usize;
                        if reserved_pebs == 0 || name_len == 0 || name_len > 127 {
                            continue;
                        }
                        let raw_name = &rec[16..16 + name_len];
                        let name = String::from_utf8_lossy(raw_name)
                            .trim_matches('\0')
                            .to_owned();
                        if !name.is_empty() {
                            vol_names.insert(idx as u32, name);
                        }
                    }
                }
            }
        }

        // Group user volumes by vol_id.
        let mut per_vol: BTreeMap<u32, BTreeMap<u32, LebRef>> = BTreeMap::new();
        for ((vol_id, lnum), lref) in lebs {
            if vol_id >= UBI_INTERNAL_VOL_START {
                continue;
            }
            per_vol.entry(vol_id).or_default().insert(lnum, lref);
        }
        if per_vol.is_empty() {
            return None;
        }

        let mut squashfs_backend: Option<DiskImageBackend> = None;
        let mut squashfs_vol: Option<DirectSquashfsVolume> = None;
        let mut raw_volumes: Vec<ReassembledVol> = Vec::new();

        for (vol_id, map) in per_vol {
            let max_lnum = *map.keys().max().unwrap_or(&0) as usize;
            let first_pad = map.values().next().map(|r| r.data_pad).unwrap_or(0) as u64;
            let leb_size = peb_size
                .saturating_sub(data_offset)
                .saturating_sub(first_pad) as usize;
            if leb_size == 0 {
                continue;
            }
            let total_vol_len = (max_lnum + 1).saturating_mul(leb_size);
            if total_vol_len == 0 || total_vol_len > MAX_VOLUME_BYTES {
                continue;
            }
            let mut buf = vec![0u8; total_vol_len];
            let mut static_exact_len: Option<usize> = None;
            for (&lnum, lref) in &map {
                let dst_off = (lnum as usize) * leb_size;
                let src_off = lref.peb_off.saturating_add(data_offset);
                let avail = total.saturating_sub(src_off).min(leb_size as u64) as usize;
                if avail > 0 && dst_off + avail <= buf.len() {
                    let _ = image.read_exact(src_off, &mut buf[dst_off..dst_off + avail]);
                }
                // Static UBI volumes (vol_type == 2) record exact byte count in the last LEB.
                if lref.vol_type == 2 && lnum as usize == max_lnum && lref.data_size > 0 {
                    let exact = dst_off.saturating_add((lref.data_size as usize).min(leb_size));
                    static_exact_len = Some(exact);
                }
            }
            if let Some(exact) = static_exact_len {
                buf.truncate(exact);
            }

            let name = vol_names
                .get(&vol_id)
                .cloned()
                .unwrap_or_else(|| format!("ubi_vol_{vol_id}"));

            // Mount the first SquashFS volume directly via `DirectSquashfsVolume`.
            if squashfs_vol.is_none()
                && buf.len() >= 96
                && (&buf[0..4] == b"hsqs" || &buf[0..4] == b"sqsh")
            {
                let mem = DiskImageBackend::from_bytes(buf);
                if let Some(sq) = DirectSquashfsVolume::open(&mem, 0) {
                    squashfs_backend = Some(mem);
                    squashfs_vol = Some(sq);
                    continue;
                }
            } else {
                raw_volumes.push(ReassembledVol { vol_id, name, data: buf });
            }
        }

        if squashfs_vol.is_none() && raw_volumes.is_empty() {
            return None;
        }

        Some(Self {
            fs_offset,
            peb_size,
            squashfs_backend,
            squashfs_vol,
            raw_volumes,
        })
    }

    /// Scans `image` (up to 64 MiB) for an embedded UBI container (e.g. inside
    /// Broadcom `.trx` or Linksys/Netgear/TP-Link factory `.bin` at 4 KiB+ aligned offsets).
    pub(crate) fn discover_embedded(image: &DiskImageBackend) -> Option<(u64, Self)> {
        let total = image.len();
        if total < 8192 {
            return None;
        }
        let scan_limit = total.min(MAX_UBI_SCAN_BYTES);
        let chunk_size = 1024 * 1024usize;
        let mut buf = vec![0u8; chunk_size + 64];
        let mut pos = 0u64;
        while pos < scan_limit {
            let to_read = (scan_limit - pos).min(chunk_size as u64) as usize;
            if image.read_exact(pos, &mut buf[..to_read]).is_err() {
                break;
            }
            let slice = &buf[..to_read];
            // Byte-exact scan so unaligned vendor wrappers (e.g. 58-byte Netgear CHK headers)
            // followed by UBI PEBs are discovered reliably.
            for (i, w) in slice.windows(4).enumerate() {
                if w == UBI_EC_MAGIC && i + 64 <= slice.len() && slice[i + 4] == 1 {
                    let off = pos + i as u64;
                    if let Some(vol) = Self::open(image, off) {
                        return Some((off, vol));
                    }
                }
            }
            pos = pos.saturating_add(to_read as u64);
        }
        None
    }

    pub(crate) fn catalog_into(
        &self,
        _image: &DiskImageBackend,
        parent_obj_id: i64,
        builder: &mut NativeCatalogBuilder,
    ) -> usize {
        let mut total_added = 0usize;

        // If we have an embedded SquashFS rootfs inside UBI, catalog all its
        // files using `fs_offset = self.fs_offset` so `tsk_fs_info.img_offset`
        // points back to this UBI volume when reading files later!
        if let (Some(sq_backend), Some(sq_vol)) = (&self.squashfs_backend, &self.squashfs_vol) {
            let fs_count_before = builder.filesystems.len();
            total_added += sq_vol.catalog_into(sq_backend, parent_obj_id, builder);
            // Remap the SquashFS `img_offset` from `0` (in-memory) to `self.fs_offset`
            // (real offset in the parent firmware image) so `DirectVolume::open`
            // re-opens `DirectUbiVolume` at `self.fs_offset` on file reads!
            if let Some(fs_info) = builder.filesystems.get_mut(fs_count_before) {
                fs_info.img_offset = self.fs_offset;
                fs_info.label = "UBI+SquashFS".to_owned();
            }
            if !self.raw_volumes.is_empty() {
                if let Some(fs_info) = builder.filesystems.get(fs_count_before).cloned() {
                    let fs_obj_id = fs_info.obj_id;
                    let dir_obj_id = builder.alloc_obj_id();
                    builder.files.push(CatalogFileRow {
                        obj_id: dir_obj_id,
                        parent_obj_id: fs_obj_id,
                        fs_obj_id,
                        data_source_obj_id: builder.image_obj_id,
                        db_type: FILE_DB_TYPE_FS,
                        attr_type: None,
                        attr_id: None,
                        name: b"ubi_volumes".to_vec(),
                        meta_addr: (RAW_VOL_META_BASE - 1) as i64,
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
                    total_added += 1;
                    for (idx, rv) in self.raw_volumes.iter().enumerate() {
                        let fname = format!("{}.bin", sanitize_name(&rv.name, rv.vol_id));
                        let obj_id = builder.alloc_obj_id();
                        builder.files.push(CatalogFileRow {
                            obj_id,
                            parent_obj_id: dir_obj_id,
                            fs_obj_id,
                            data_source_obj_id: builder.image_obj_id,
                            db_type: FILE_DB_TYPE_FS,
                            attr_type: None,
                            attr_id: None,
                            name: fname.into_bytes(),
                            meta_addr: (RAW_VOL_META_BASE + idx as u64) as i64,
                            meta_seq: 0,
                            dir_type: DIR_TYPE_REG,
                            meta_type: META_TYPE_REG,
                            dir_flags: FLAG_ALLOC,
                            meta_flags: FLAG_ALLOC,
                            size: rv.data.len() as i64,
                            ctime: None,
                            crtime: None,
                            atime: None,
                            mtime: None,
                            mode: 0o100644,
                            uid: Some(0),
                            gid: Some(0),
                            parent_path: b"/ubi_volumes/".to_vec(),
                            extension: "bin".to_owned(),
                            has_layout: false,
                        });
                        total_added += 1;
                    }
                }
            }
            return total_added;
        }

        // No SquashFS volume found: expose every UBI volume directly at `/`.
        let fs_obj_id = builder.alloc_obj_id();
        builder.filesystems.push(CatalogFsInfo {
            obj_id: fs_obj_id,
            parent_obj_id,
            img_offset: self.fs_offset,
            fs_type: FS_TYPE_UBI,
            block_size: self.peb_size,
            block_count: self.raw_volumes.len() as u64,
            root_inum: 1,
            first_inum: 1,
            last_inum: (RAW_VOL_META_BASE + self.raw_volumes.len() as u64) as i64,
            label: "UBI".to_owned(),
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
        total_added += 1;

        for (idx, rv) in self.raw_volumes.iter().enumerate() {
            let fname = format!("{}.bin", sanitize_name(&rv.name, rv.vol_id));
            let obj_id = builder.alloc_obj_id();
            builder.files.push(CatalogFileRow {
                obj_id,
                parent_obj_id: root_obj_id,
                fs_obj_id,
                data_source_obj_id: builder.image_obj_id,
                db_type: FILE_DB_TYPE_FS,
                attr_type: None,
                attr_id: None,
                name: fname.into_bytes(),
                meta_addr: (RAW_VOL_META_BASE + idx as u64) as i64,
                meta_seq: 0,
                dir_type: DIR_TYPE_REG,
                meta_type: META_TYPE_REG,
                dir_flags: FLAG_ALLOC,
                meta_flags: FLAG_ALLOC,
                size: rv.data.len() as i64,
                ctime: None,
                crtime: None,
                atime: None,
                mtime: None,
                mode: 0o100644,
                uid: Some(0),
                gid: Some(0),
                parent_path: b"/".to_vec(),
                extension: "bin".to_owned(),
                has_layout: false,
            });
            total_added += 1;
        }
        total_added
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
        if meta_addr >= RAW_VOL_META_BASE {
            let idx = (meta_addr - RAW_VOL_META_BASE) as usize;
            let Some(rv) = self.raw_volumes.get(idx) else {
                return Ok(false);
            };
            let actual = rv.data.len() as u64;
            let size = expected_size.min(actual);
            if offset >= size {
                return Ok(true);
            }
            let end = offset.saturating_add(length).min(size) as usize;
            writer.write_all(&rv.data[offset as usize..end])?;
            return Ok(true);
        }
        if let (Some(sq_backend), Some(sq_vol)) = (&self.squashfs_backend, &self.squashfs_vol) {
            return sq_vol.stream_file_slice(
                sq_backend,
                meta_addr,
                expected_size,
                offset,
                length,
                writer,
            );
        }
        Ok(false)
    }
}

fn sanitize_name(raw: &str, vol_id: u32) -> String {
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
        format!("ubi_vol_{vol_id}")
    } else {
        cleaned
    }
}
