//! Pure-Rust read-only virtual disk image containers:
//! - Microsoft Hyper-V VHDX v1 (`.vhdx`, Fixed & Dynamic)
//! - Oracle VirtualBox VDI 1.1 (`.vdi`, Fixed & Dynamic)
//! - QEMU Copy-On-Write QCOW2 v2/v3 (`.qcow2`, `.qcow`, and `QFI\xfb` `.img`),
//!   including raw-deflate compressed clusters, v3 zero clusters, and safe
//!   read-only backing-file chain resolution.

use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use flate2::read::DeflateDecoder;

use crate::direct_image::{ConcurrentFile, DiskImageBackend, read_exact_at};

const MAX_BACKING_DEPTH: usize = 8;
const QCOW2_L2_CACHE_ENTRIES: usize = 64;
const QCOW2_COMP_CACHE_ENTRIES: usize = 64;

// ============================================================================
// Microsoft VHDX v1 (Fixed & Dynamic)
// ============================================================================

const VHDX_REGION_BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a,
    0x08,
];
const VHDX_REGION_META_GUID: [u8; 16] = [
    0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88,
    0x6e,
];

const VHDX_META_FILE_PARAMS_GUID: [u8; 16] = [
    0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7,
    0x6b,
];
const VHDX_META_VDISK_SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4,
    0xb8,
];
const VHDX_META_LOGICAL_SECTOR_GUID: [u8; 16] = [
    0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab,
    0x5f,
];

pub(crate) struct VhdxImage {
    file: ConcurrentFile,
    file_len: u64,
    virtual_len: u64,
    block_size: u64,
    chunk_ratio: u64,
    bat: Vec<u64>,
}

impl VhdxImage {
    pub(crate) fn open(path: &Path, file: File, file_len: u64) -> io::Result<Option<Self>> {
        if file_len < 0x50000 {
            return Ok(None);
        }
        let mut sig = [0u8; 8];
        read_exact_at(&file, 0, &mut sig)?;
        if &sig != b"vhdxfile" {
            return Ok(None);
        }

        // Verify at least one valid header (`head` at 64 KiB or 128 KiB).
        let mut h1 = [0u8; 64];
        let mut h2 = [0u8; 64];
        let h1_ok = read_exact_at(&file, 0x10000, &mut h1).is_ok() && &h1[0..4] == b"head";
        let h2_ok = read_exact_at(&file, 0x20000, &mut h2).is_ok() && &h2[0..4] == b"head";
        if !h1_ok && !h2_ok {
            return Ok(None);
        }

        // Read Region Table (`regi` at 192 KiB, fallback 256 KiB).
        let mut reg_buf = vec![0u8; 64 * 1024];
        let reg_ok = (read_exact_at(&file, 0x30000, &mut reg_buf).is_ok()
            && &reg_buf[0..4] == b"regi")
            || (read_exact_at(&file, 0x40000, &mut reg_buf).is_ok()
                && &reg_buf[0..4] == b"regi");
        if !reg_ok {
            return Ok(None);
        }

        let entry_count = u32::from_le_bytes(reg_buf[8..12].try_into().unwrap()) as usize;
        if entry_count == 0 || entry_count > 2047 {
            return Ok(None);
        }
        let mut bat_region: Option<(u64, u64)> = None;
        let mut meta_region: Option<(u64, u64)> = None;
        for i in 0..entry_count {
            let off = 16 + i * 32;
            if off + 32 > reg_buf.len() {
                break;
            }
            let guid = &reg_buf[off..off + 16];
            let file_offset = u64::from_le_bytes(reg_buf[off + 16..off + 24].try_into().unwrap());
            let length = u32::from_le_bytes(reg_buf[off + 24..off + 28].try_into().unwrap()) as u64;
            if guid == VHDX_REGION_BAT_GUID {
                bat_region = Some((file_offset, length));
            } else if guid == VHDX_REGION_META_GUID {
                meta_region = Some((file_offset, length));
            }
        }
        let (bat_off, bat_len) = match bat_region {
            Some(r) => r,
            None => return Ok(None),
        };
        let (meta_off, meta_len) = match meta_region {
            Some(r) => r,
            None => return Ok(None),
        };
        if meta_len < 64
            || meta_len > 16 * 1024 * 1024
            || meta_off.checked_add(meta_len).is_none_or(|e| e > file_len)
        {
            return Ok(None);
        }
        let mut meta_buf = vec![0u8; meta_len as usize];
        read_exact_at(&file, meta_off, &mut meta_buf)?;
        if &meta_buf[0..8] != b"metadata" {
            return Ok(None);
        }
        let meta_entries = u16::from_le_bytes(meta_buf[10..12].try_into().unwrap()) as usize;
        let mut block_size: u64 = 0;
        let mut has_parent = false;
        let mut virtual_len: u64 = 0;
        let mut logical_sector_size: u64 = 512;

        for i in 0..meta_entries.min(2047) {
            let off = 32 + i * 32;
            if off + 32 > meta_buf.len() {
                break;
            }
            let item_guid = &meta_buf[off..off + 16];
            let item_off = u32::from_le_bytes(meta_buf[off + 16..off + 20].try_into().unwrap()) as usize;
            let item_len = u32::from_le_bytes(meta_buf[off + 20..off + 24].try_into().unwrap()) as usize;
            if item_off.checked_add(item_len).is_none_or(|e| e > meta_buf.len()) {
                continue;
            }
            let val = &meta_buf[item_off..item_off + item_len];
            if item_guid == VHDX_META_FILE_PARAMS_GUID && val.len() >= 8 {
                block_size = u32::from_le_bytes(val[0..4].try_into().unwrap()) as u64;
                let flags = u32::from_le_bytes(val[4..8].try_into().unwrap());
                has_parent = (flags & 0x02) != 0;
            } else if item_guid == VHDX_META_VDISK_SIZE_GUID && val.len() >= 8 {
                virtual_len = u64::from_le_bytes(val[0..8].try_into().unwrap());
            } else if item_guid == VHDX_META_LOGICAL_SECTOR_GUID && val.len() >= 4 {
                logical_sector_size = u32::from_le_bytes(val[0..4].try_into().unwrap()) as u64;
            }
        }
        if has_parent {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "differencing VHDX parent chains are not supported",
            ));
        }
        if virtual_len == 0
            || block_size < 1024 * 1024
            || !block_size.is_power_of_two()
            || block_size > 256 * 1024 * 1024
            || !matches!(logical_sector_size, 512 | 4096)
        {
            return Ok(None);
        }
        let chunk_ratio = ((1u64 << 23).saturating_mul(logical_sector_size)) / block_size;
        if chunk_ratio == 0 {
            return Ok(None);
        }
        if bat_len == 0
            || bat_len > 128 * 1024 * 1024
            || bat_off.checked_add(bat_len).is_none_or(|e| e > file_len)
        {
            return Ok(None);
        }
        let mut bat_raw = vec![0u8; bat_len as usize];
        read_exact_at(&file, bat_off, &mut bat_raw)?;
        let bat: Vec<u64> = bat_raw
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();

        Ok(Some(Self {
            file: ConcurrentFile::from_open(path, file),
            file_len,
            virtual_len,
            block_size,
            chunk_ratio,
            bat,
        }))
    }

    pub(crate) fn len(&self) -> u64 {
        self.virtual_len
    }

    pub(crate) fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let payload_idx = offset / self.block_size;
            let in_block = offset % self.block_size;
            let take = buf.len().min((self.block_size - in_block) as usize);
            // Interleaved BAT layout: every `chunk_ratio` payload blocks are followed by 1 sector bitmap entry.
            let bat_idx = (payload_idx + (payload_idx / self.chunk_ratio)) as usize;
            let entry = self.bat.get(bat_idx).copied().unwrap_or(0);
            let state = entry & 0x7;
            if state == 6 {
                // PAYLOAD_BLOCK_FULLY_PRESENT
                let block_file_off = (entry >> 20) << 20;
                let phys = block_file_off.saturating_add(in_block);
                if phys.saturating_add(take as u64) <= self.file_len {
                    self.file.read_exact_at(phys, &mut buf[..take])?;
                } else {
                    buf[..take].fill(0);
                }
            } else {
                // NOT_PRESENT (0), UNDEFINED (1), ZERO (2), UNMAPPED (3)
                buf[..take].fill(0);
            }
            offset += take as u64;
            let (_, rest) = buf.split_at_mut(take);
            buf = rest;
        }
        Ok(())
    }
}

// ============================================================================
// Oracle VirtualBox VDI 1.1 (Fixed & Dynamic)
// ============================================================================

const VDI_SIGNATURE: u32 = 0xBEDA_107F;

pub(crate) struct VdiImage {
    file: ConcurrentFile,
    file_len: u64,
    virtual_len: u64,
    offset_data: u64,
    block_size: u64,
    block_extra: u64,
    bat: Vec<u32>,
}

impl VdiImage {
    pub(crate) fn open(path: &Path, file: File, file_len: u64) -> io::Result<Option<Self>> {
        if file_len < 512 {
            return Ok(None);
        }
        let mut hdr = [0u8; 512];
        read_exact_at(&file, 0, &mut hdr)?;
        let sig = u32::from_le_bytes(hdr[0x40..0x44].try_into().unwrap());
        if sig != VDI_SIGNATURE {
            return Ok(None);
        }
        let ver_minor = u16::from_le_bytes(hdr[0x44..0x46].try_into().unwrap());
        let ver_major = u16::from_le_bytes(hdr[0x46..0x48].try_into().unwrap());
        if ver_major != 1 || ver_minor != 1 {
            return Ok(None);
        }
        let image_type = u32::from_le_bytes(hdr[0x4c..0x50].try_into().unwrap());
        // 1 = Dynamic, 2 = Fixed (3 = Undo, 4 = Differencing unsupported without parent).
        if image_type != 1 && image_type != 2 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported VDI image type ({image_type}); only dynamic/fixed VDI are supported"),
            ));
        }
        let offset_blocks = u32::from_le_bytes(hdr[0x154..0x158].try_into().unwrap()) as u64;
        let offset_data = u32::from_le_bytes(hdr[0x158..0x15c].try_into().unwrap()) as u64;
        let disk_size = u64::from_le_bytes(hdr[0x170..0x178].try_into().unwrap());
        let block_size = u32::from_le_bytes(hdr[0x178..0x17c].try_into().unwrap()) as u64;
        let block_extra = u32::from_le_bytes(hdr[0x17c..0x180].try_into().unwrap()) as u64;
        let blocks_in_hdd = u32::from_le_bytes(hdr[0x180..0x184].try_into().unwrap()) as usize;
        if disk_size == 0
            || block_size == 0
            || !block_size.is_power_of_two()
            || block_size > 64 * 1024 * 1024
            || blocks_in_hdd == 0
            || blocks_in_hdd > 16_000_000
        {
            return Ok(None);
        }
        let bat_bytes = blocks_in_hdd.checked_mul(4).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "VDI BAT size overflow")
        })?;
        if offset_blocks
            .checked_add(bat_bytes as u64)
            .is_none_or(|e| e > file_len)
        {
            return Ok(None);
        }
        let mut bat_raw = vec![0u8; bat_bytes];
        read_exact_at(&file, offset_blocks, &mut bat_raw)?;
        let bat: Vec<u32> = bat_raw
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();

        Ok(Some(Self {
            file: ConcurrentFile::from_open(path, file),
            file_len,
            virtual_len: disk_size,
            offset_data,
            block_size,
            block_extra,
            bat,
        }))
    }

    pub(crate) fn len(&self) -> u64 {
        self.virtual_len
    }

    pub(crate) fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        let stride = self.block_size.saturating_add(self.block_extra);
        while !buf.is_empty() {
            let block_idx = (offset / self.block_size) as usize;
            let in_block = offset % self.block_size;
            let take = buf.len().min((self.block_size - in_block) as usize);
            let entry = self.bat.get(block_idx).copied().unwrap_or(u32::MAX);
            if entry >= 0xFFFF_FFFE {
                // VDI_IMAGE_BLOCK_FREE (0xffffffff) or VDI_IMAGE_BLOCK_ZERO (0xfffffffe)
                buf[..take].fill(0);
            } else {
                let phys = self
                    .offset_data
                    .saturating_add((entry as u64).saturating_mul(stride))
                    .saturating_add(self.block_extra)
                    .saturating_add(in_block);
                if phys.saturating_add(take as u64) <= self.file_len {
                    self.file.read_exact_at(phys, &mut buf[..take])?;
                } else {
                    buf[..take].fill(0);
                }
            }
            offset += take as u64;
            let (_, rest) = buf.split_at_mut(take);
            buf = rest;
        }
        Ok(())
    }
}

// ============================================================================
// QEMU QCOW2 v2 / v3 (Standard, Compressed, Zero, & Read-Only Backing Chain)
// ============================================================================

struct SimpleLru<K: Eq + std::hash::Hash + Copy, V: Clone> {
    cap: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Eq + std::hash::Hash + Copy, V: Clone> SimpleLru<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            map: HashMap::with_capacity(cap),
            order: VecDeque::with_capacity(cap),
        }
    }

    fn get(&self, key: K) -> Option<V> {
        self.map.get(&key).cloned()
    }

    fn insert(&mut self, key: K, value: V) {
        if self.map.contains_key(&key) {
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.map.remove(&evict);
            }
        }
        self.order.push_back(key);
        self.map.insert(key, value);
    }
}

pub(crate) struct Qcow2Image {
    file: ConcurrentFile,
    file_len: u64,
    virtual_len: u64,
    version: u32,
    cluster_bits: u32,
    cluster_size: u64,
    l2_entries: u64,
    l1_table: Vec<u64>,
    l2_cache: Mutex<SimpleLru<u64, Arc<[u64]>>>,
    comp_cache: Mutex<SimpleLru<u64, Arc<[u8]>>>,
    backing: Option<Box<DiskImageBackend>>,
}

impl Qcow2Image {
    pub(crate) fn open(path: &Path, file: File, file_len: u64) -> io::Result<Option<Self>> {
        Self::open_depth(path, file, file_len, 0)
    }

    fn open_depth(
        path: &Path,
        file: File,
        file_len: u64,
        depth: usize,
    ) -> io::Result<Option<Self>> {
        if depth > MAX_BACKING_DEPTH || file_len < 72 {
            return Ok(None);
        }
        let mut hdr = [0u8; 112];
        let hdr_len = (file_len as usize).min(hdr.len());
        read_exact_at(&file, 0, &mut hdr[..hdr_len])?;
        if &hdr[0..4] != b"QFI\xfb" {
            return Ok(None);
        }
        let version = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
        if version != 2 && version != 3 {
            return Ok(None);
        }
        let backing_off = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
        let backing_sz = u32::from_be_bytes(hdr[16..20].try_into().unwrap()) as u64;
        let cluster_bits = u32::from_be_bytes(hdr[20..24].try_into().unwrap());
        let virtual_len = u64::from_be_bytes(hdr[24..32].try_into().unwrap());
        let crypt_method = u32::from_be_bytes(hdr[32..36].try_into().unwrap());
        let l1_size = u32::from_be_bytes(hdr[36..40].try_into().unwrap()) as usize;
        let l1_off = u64::from_be_bytes(hdr[40..48].try_into().unwrap());

        if crypt_method != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "encrypted QCOW2 images are not supported",
            ));
        }
        if !(9..=21).contains(&cluster_bits) || virtual_len == 0 || l1_size == 0 || l1_size > 4_000_000
        {
            return Ok(None);
        }
        // Per the QCOW2 v3 spec, `header_length` (bytes 100..104) is 104 for standard v3
        // images (which always use deflate and place the first header extension at byte 104).
        // `compression_type` only exists at byte 104 when `header_length >= 105`.
        if version == 3 && hdr_len >= 104 {
            let qcow_header_len = u32::from_be_bytes(hdr[100..104].try_into().unwrap());
            if qcow_header_len >= 105 && hdr_len >= 105 && hdr[104] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported QCOW2 compression type ({})", hdr[104]),
                ));
            }
        }
        let cluster_size = 1u64 << cluster_bits;
        let l2_entries = cluster_size / 8;
        let l1_bytes = l1_size.checked_mul(8).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "QCOW2 L1 size overflow")
        })?;
        if l1_off.checked_add(l1_bytes as u64).is_none_or(|e| e > file_len) {
            return Ok(None);
        }
        let mut l1_raw = vec![0u8; l1_bytes];
        read_exact_at(&file, l1_off, &mut l1_raw)?;
        let l1_table: Vec<u64> = l1_raw
            .chunks_exact(8)
            .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
            .collect();

        // Resolve optional read-only backing file if present and accessible.
        let backing = if backing_off > 0
            && backing_sz > 0
            && backing_sz <= 4096
            && backing_off
                .checked_add(backing_sz)
                .is_some_and(|e| e <= file_len)
        {
            let mut bname = vec![0u8; backing_sz as usize];
            read_exact_at(&file, backing_off, &mut bname)?;
            let bstr = String::from_utf8_lossy(&bname).trim().to_owned();
            resolve_qcow2_backing(path, &bstr, depth + 1)?
        } else {
            None
        };

        Ok(Some(Self {
            file: ConcurrentFile::from_open(path, file),
            file_len,
            virtual_len,
            version,
            cluster_bits,
            cluster_size,
            l2_entries,
            l1_table,
            l2_cache: Mutex::new(SimpleLru::new(QCOW2_L2_CACHE_ENTRIES)),
            comp_cache: Mutex::new(SimpleLru::new(QCOW2_COMP_CACHE_ENTRIES)),
            backing,
        }))
    }

    pub(crate) fn len(&self) -> u64 {
        self.virtual_len
    }

    fn load_l2_table(&self, l2_offset: u64) -> io::Result<Arc<[u64]>> {
        {
            let guard = self.l2_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(l2_offset) {
                return Ok(cached);
            }
        }
        if l2_offset
            .checked_add(self.cluster_size)
            .is_none_or(|e| e > self.file_len)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "QCOW2 L2 table offset outside file bounds",
            ));
        }
        let mut raw = vec![0u8; self.cluster_size as usize];
        self.file.read_exact_at(l2_offset, &mut raw)?;
        let entries: Vec<u64> = raw
            .chunks_exact(8)
            .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
            .collect();
        let arc: Arc<[u64]> = Arc::from(entries);
        let mut guard = self.l2_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(l2_offset, Arc::clone(&arc));
        Ok(arc)
    }

    fn load_compressed_cluster(&self, l2_entry: u64) -> io::Result<Arc<[u8]>> {
        {
            let guard = self.comp_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(l2_entry) {
                return Ok(cached);
            }
        }
        let x = 62u32.saturating_sub(self.cluster_bits.saturating_sub(8));
        let host_offset = l2_entry & ((1u64 << x) - 1);
        let nb_sectors = ((l2_entry >> x) & ((1u64 << (62 - x)) - 1)) + 1;
        // Per QCOW2 spec: first sector extends from host_offset to the next 512-byte boundary,
        // plus (nb_sectors - 1) full 512-byte sectors.
        let first_part = 512 - (host_offset & 511);
        let max_read = first_part
            .saturating_add(nb_sectors.saturating_sub(1).saturating_mul(512))
            .min(self.file_len.saturating_sub(host_offset))
            .min(self.cluster_size.saturating_mul(2) + 512);
        let mut comp = vec![0u8; max_read as usize];
        if !comp.is_empty() {
            self.file.read_exact_at(host_offset, &mut comp)?;
        }
        let mut out = vec![0u8; self.cluster_size as usize];
        let mut dec = DeflateDecoder::new(comp.as_slice());
        let mut filled = 0usize;
        while filled < out.len() {
            match dec.read(&mut out[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if filled > 0 {
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("QCOW2 compressed cluster inflate failed: {e}"),
                    ));
                }
            }
        }
        let arc: Arc<[u8]> = Arc::from(out);
        let mut guard = self.comp_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(l2_entry, Arc::clone(&arc));
        Ok(arc)
    }

    fn read_backing_or_zero(&self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        if let Some(ref backing) = self.backing {
            let blen = backing.len();
            if offset < blen {
                let avail = (blen - offset).min(dst.len() as u64) as usize;
                backing.read_exact(offset, &mut dst[..avail])?;
                if avail < dst.len() {
                    dst[avail..].fill(0);
                }
                return Ok(());
            }
        }
        dst.fill(0);
        Ok(())
    }

    pub(crate) fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let cluster_idx = offset >> self.cluster_bits;
            let in_cluster = (offset & (self.cluster_size - 1)) as usize;
            let take = buf.len().min((self.cluster_size as usize) - in_cluster);

            let l1_idx = (cluster_idx / self.l2_entries) as usize;
            let l2_idx = (cluster_idx % self.l2_entries) as usize;
            let l1_entry = self.l1_table.get(l1_idx).copied().unwrap_or(0);
            let l2_off = l1_entry & 0x00ff_ffff_ffff_fe00;
            if l2_off == 0 {
                self.read_backing_or_zero(offset, &mut buf[..take])?;
            } else {
                let l2 = self.load_l2_table(l2_off)?;
                let l2_entry = l2.get(l2_idx).copied().unwrap_or(0);
                if l2_entry == 0 {
                    self.read_backing_or_zero(offset, &mut buf[..take])?;
                } else if (l2_entry & (1u64 << 62)) != 0 {
                    let dec = self.load_compressed_cluster(l2_entry)?;
                    buf[..take].copy_from_slice(&dec[in_cluster..in_cluster + take]);
                } else if self.version >= 3 && (l2_entry & 1) != 0 {
                    // Explicit QCOW2 v3 zero cluster: always reads as zeros (shadows backing file).
                    buf[..take].fill(0);
                } else {
                    let host_off = l2_entry & 0x00ff_ffff_ffff_fe00;
                    if host_off == 0 {
                        self.read_backing_or_zero(offset, &mut buf[..take])?;
                    } else {
                        let phys = host_off.saturating_add(in_cluster as u64);
                        if phys.saturating_add(take as u64) <= self.file_len {
                            self.file.read_exact_at(phys, &mut buf[..take])?;
                        } else {
                            buf[..take].fill(0);
                        }
                    }
                }
            }
            offset += take as u64;
            let (_, rest) = buf.split_at_mut(take);
            buf = rest;
        }
        Ok(())
    }
}

fn resolve_qcow2_backing(
    overlay_path: &Path,
    backing_str: &str,
    depth: usize,
) -> io::Result<Option<Box<DiskImageBackend>>> {
    if backing_str.is_empty() || depth > MAX_BACKING_DEPTH {
        return Ok(None);
    }
    let candidate = Path::new(backing_str);
    let mut resolved_candidates: Vec<PathBuf> = Vec::new();
    if candidate.is_absolute() {
        resolved_candidates.push(candidate.to_path_buf());
        // Also check sibling file with same basename beside overlay (common when CTF bundles are moved).
        if let (Some(parent), Some(fname)) = (overlay_path.parent(), candidate.file_name()) {
            resolved_candidates.push(parent.join(fname));
        }
    } else if let Some(parent) = overlay_path.parent() {
        resolved_candidates.push(parent.join(candidate));
    }

    for path in resolved_candidates {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let file = File::open(&path)?;
        let len = meta.len();
        let mut magic = [0u8; 4];
        if len >= 4 && read_exact_at(&file, 0, &mut magic).is_ok() && &magic == b"QFI\xfb" {
            if let Some(q) = Qcow2Image::open_depth(&path, file, len, depth)? {
                return Ok(Some(Box::new(DiskImageBackend::Qcow2(q))));
            }
        } else if let Some(backend) = DiskImageBackend::open(&[path], None)? {
            return Ok(Some(Box::new(backend)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_synthetic_vdi_and_qcow2_containers() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Minimal 1-block Dynamic VDI (1 MiB block) with known payload at offset 512.
        let vdi_path = dir.path().join("test.vdi");
        let block_size: usize = 64 * 1024;
        let mut vdi = vec![0u8; 4096 + 4096 + block_size];
        vdi[0x40..0x44].copy_from_slice(&0xBEDA_107Fu32.to_le_bytes());
        vdi[0x44..0x48].copy_from_slice(&0x0001_0001u32.to_le_bytes()); // v1.1
        vdi[0x48..0x4c].copy_from_slice(&400u32.to_le_bytes()); // header size
        vdi[0x4c..0x50].copy_from_slice(&1u32.to_le_bytes()); // dynamic
        vdi[0x154..0x158].copy_from_slice(&4096u32.to_le_bytes()); // offset_blocks
        vdi[0x158..0x15c].copy_from_slice(&8192u32.to_le_bytes()); // offset_data
        vdi[0x170..0x178].copy_from_slice(&(block_size as u64).to_le_bytes()); // disk_size
        vdi[0x178..0x17c].copy_from_slice(&(block_size as u32).to_le_bytes()); // block_size
        vdi[0x180..0x184].copy_from_slice(&1u32.to_le_bytes()); // blocks_in_hdd
        vdi[0x184..0x188].copy_from_slice(&1u32.to_le_bytes()); // blocks_allocated
        vdi[4096..4100].copy_from_slice(&0u32.to_le_bytes()); // BAT[0] -> block 0
        vdi[8192 + 512..8192 + 520].copy_from_slice(b"VDI_OK!!");
        std::fs::write(&vdi_path, &vdi).unwrap();
        let vf = File::open(&vdi_path).unwrap();
        let img = VdiImage::open(&vdi_path, vf, vdi.len() as u64)
            .unwrap()
            .expect("open VDI");
        assert_eq!(img.len(), block_size as u64);
        let mut got = [0u8; 8];
        img.read_exact(512, &mut got).unwrap();
        assert_eq!(&got, b"VDI_OK!!");

        // 2. Minimal QCOW2 v3 (64 KiB cluster) with L1 -> L2 -> data cluster.
        let qcow_path = dir.path().join("test.qcow2");
        let csz: usize = 64 * 1024;
        let mut qc = vec![0u8; csz * 4];
        qc[0..4].copy_from_slice(b"QFI\xfb");
        qc[4..8].copy_from_slice(&3u32.to_be_bytes()); // version 3
        qc[20..24].copy_from_slice(&16u32.to_be_bytes()); // cluster_bits = 16 (64 KiB)
        qc[24..32].copy_from_slice(&(csz as u64).to_be_bytes()); // virtual size = 64 KiB
        qc[36..40].copy_from_slice(&1u32.to_be_bytes()); // l1_size = 1
        qc[40..48].copy_from_slice(&(csz as u64).to_be_bytes()); // l1_table_offset = cluster 1
        // L1[0] -> L2 at cluster 2 (with COPIED bit 63)
        qc[csz..csz + 8].copy_from_slice(&((1u64 << 63) | (csz as u64 * 2)).to_be_bytes());
        // L2[0] -> data at cluster 3
        qc[csz * 2..csz * 2 + 8].copy_from_slice(&((1u64 << 63) | (csz as u64 * 3)).to_be_bytes());
        qc[csz * 3 + 1024..csz * 3 + 1032].copy_from_slice(b"QCOW2OK!");
        std::fs::write(&qcow_path, &qc).unwrap();
        let qf = File::open(&qcow_path).unwrap();
        let qimg = Qcow2Image::open(&qcow_path, qf, qc.len() as u64)
            .unwrap()
            .expect("open QCOW2");
        assert_eq!(qimg.len(), csz as u64);
        qimg.read_exact(1024, &mut got).unwrap();
        assert_eq!(&got, b"QCOW2OK!");

        // 3. Wrapped compressed XFS & QCOW2 header detection via zip_image::looks_like_wrapped_disk_header
        let mut xfs_hdr = vec![0u8; 512];
        xfs_hdr[0..4].copy_from_slice(b"XFSB");
        assert!(crate::zip_image::looks_like_wrapped_disk_header("xfs", &xfs_hdr, 2048));
        assert!(crate::zip_image::looks_like_wrapped_disk_header("img", &qc[..512], 2048));
    }

    #[test]
    fn catalogs_real_virtual_disks_when_provided() {
        let Ok(paths_env) = std::env::var("MARTYRDOM_TEST_VDISKS") else {
            return;
        };
        for raw in paths_env.split('|').filter(|s| !s.is_empty()) {
            let path = std::path::Path::new(raw);
            let spec = crate::image::validate_disk_image(path)
                .unwrap_or_else(|e| panic!("validate {raw}: {e}"));
            let tmp = tempfile::tempdir().unwrap();
            let catalog_db = tmp.path().join("tsk.sqlite");
            crate::image_content::native_fs::catalog_disk_image(&catalog_db, &spec, |_, _| {})
                .unwrap_or_else(|e| panic!("catalog {raw}: {e}"));
            let conn = rusqlite::Connection::open(&catalog_db).unwrap();
            let fs_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM tsk_fs_info", [], |r| r.get(0))
                .unwrap();
            let file_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM tsk_files WHERE type = 0", [], |r| {
                    r.get(0)
                })
                .unwrap();
            // Verify reading the first regular non-empty file actually returns non-empty bytes!
            let sample_file: Option<(i64, String, String, i64, i64)> = conn
                .query_row(
                    "SELECT fs_obj_id, parent_path, name, meta_addr, size FROM tsk_files WHERE type = 0 AND dir_type = 5 AND size > 16 AND name NOT LIKE '$%' LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .ok();
            let mut read_note = String::new();
            if let Some((fs_oid, ppath, fname, meta_addr, sz)) = sample_file {
                let fs_off: i64 = conn
                    .query_row(
                        "SELECT img_offset FROM tsk_fs_info WHERE obj_id = ?1",
                        [fs_oid],
                        |r| r.get(0),
                    )
                    .unwrap();
                let backend = crate::direct_image::DiskImageBackend::open(
                    &spec.segments,
                    spec.tsk_image_type,
                )
                .unwrap()
                .unwrap();
                let vol = crate::image_content::native_fs::DirectVolume::open(
                    &backend,
                    fs_off as u64,
                )
                .unwrap();
                let want = (sz as u64).min(64);
                let mut out = Vec::new();
                match vol {
                    crate::image_content::native_fs::DirectVolume::Ntfs(ref ntfs) => {
                        ntfs.stream_file_slice(
                            &backend,
                            meta_addr as u64,
                            0x80,
                            None,
                            None,
                            false,
                            false,
                            want,
                            sz as u64,
                            0,
                            want,
                            &mut out,
                        )
                        .unwrap();
                    }
                    _ => {
                        let ok = vol
                            .stream_non_ntfs_slice(
                                &backend,
                                meta_addr as u64,
                                false,
                                sz as u64,
                                0,
                                want,
                                &mut out,
                            )
                            .unwrap();
                        assert!(ok, "{raw}: stream_non_ntfs_slice returned false for {ppath}{fname}");
                    }
                }
                assert_eq!(out.len(), want as usize, "{raw}: short read on {ppath}{fname}");
                read_note = format!(
                    " | sample {ppath}{fname} ({sz}B) head={:02x?}",
                    &out[..out.len().min(8)]
                );
            }
            eprintln!(
                "OK {raw} ({}): fs={fs_cnt} files={file_cnt}{read_note}",
                spec.format
            );
            assert!(fs_cnt > 0, "{raw}: expected at least 1 filesystem");
            assert!(file_cnt > 0, "{raw}: expected at least 1 file");
        }
    }

    #[test]
    fn qcow2_v3_header_length_104_ignores_trailing_extension_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v3_104.qcow2");
        let cluster_size = 65536usize;
        let mut buf = vec![0u8; cluster_size * 3];
        buf[0..4].copy_from_slice(b"QFI\xfb");
        buf[4..8].copy_from_slice(&3u32.to_be_bytes()); // version 3
        buf[20..24].copy_from_slice(&16u32.to_be_bytes()); // cluster_bits = 16 (64 KiB)
        buf[24..32].copy_from_slice(&(cluster_size as u64).to_be_bytes()); // virtual size
        buf[36..40].copy_from_slice(&1u32.to_be_bytes()); // l1_size = 1
        buf[40..48].copy_from_slice(&(cluster_size as u64).to_be_bytes()); // l1_table_offset
        buf[100..104].copy_from_slice(&104u32.to_be_bytes()); // header_length == 104 (no compression_type field)
        // Immediately after byte 104: QCOW2 Feature Name Table extension magic 0x6803f857
        // Byte 104 is 0x68 (104), which must NOT be misread as compression_type!
        buf[104..108].copy_from_slice(&0x6803_f857u32.to_be_bytes());
        std::fs::write(&path, &buf).unwrap();

        let f = File::open(&path).unwrap();
        let disk = Qcow2Image::open(&path, f, buf.len() as u64)
            .unwrap()
            .expect("QCOW2 v3 header_length=104 should open");
        assert_eq!(disk.virtual_len, cluster_size as u64);
        let mut sector = [0xffu8; 512];
        disk.read_exact(0, &mut sector).unwrap();
        assert!(sector.iter().all(|&b| b == 0));
    }
}
