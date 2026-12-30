//! In-process read-only direct reader for Raw and EWF v1 (`.E01`–`.Exx`) disk
//! images + NTFS filesystems.
//!
//! Eliminates per-file `icat` subprocess overhead (typically 50–350 ms per file
//! on multi-segment E01 images) by keeping segment handles, chunk offset tables,
//! a sharded LRU decompressed-chunk cache, and parsed NTFS `$MFT` cluster runs
//! resident in memory per open image.
//!
//! Safety / forensic accuracy contract:
//! - Strictly read-only: never modifies any evidence segment.
//! - Validates every magic header, USA fixup sequence number, attribute length,
//!   and exact `expected_size` / `output_prefix_bytes` invariant before serving
//!   bytes.
//! - Returns `Ok(None)` (transparent fallback to `icat`) for any unsupported or
//!   unusual construct: NTFS LZNT1 compression, EFS encryption, non-NTFS
//!   filesystems (FAT, ext4, APFS, HFS+), VMDK/VHD/QCOW2 containers, EWF2
//!   (`EVF2`) images, or corrupt/mismatched records.

use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Instant, SystemTime},
};

use flate2::read::ZlibDecoder;

use crate::error::{AppError, AppResult};

const EVF_SIGNATURE: [u8; 8] = [0x45, 0x56, 0x46, 0x09, 0x0d, 0x0a, 0xff, 0x00];
const EWF_HEADER_LEN: u64 = 13;
const EWF_SECTION_HEADER_LEN: u64 = 76;
const MAX_CACHED_IMAGES: usize = 2;
const CHUNK_CACHE_SHARDS: usize = 16;
const CHUNK_CACHE_ENTRIES_PER_SHARD: usize = 512; // 16 * 512 * 32 KiB = 256 MiB max per E01 image
const STREAM_BUF_BYTES: usize = 256 * 1024;

const NTFS_ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const NTFS_ATTR_DATA: u32 = 0x80;
const NTFS_ATTR_END: u32 = 0xFFFF_FFFF;
const NTFS_FLAG_COMPRESSED: u16 = 0x0001;
const NTFS_FLAG_ENCRYPTED: u16 = 0x4000;
const MAX_LZNT1_COMPRESSION_UNIT_LOG2: u16 = 8; // <= 256 clusters per compression unit
const MAX_LZNT1_UNIT_BYTES: usize = 2 * 1024 * 1024; // guard against pathological unit sizes
const LZNT1_CHUNK_MAX_BYTES: usize = 4096;

/// Platform-agnostic concurrent `pread` on an immutable open `File`.
pub(crate) fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = read_at_once(file, offset, buf)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading disk image",
            ));
        }
        offset = offset.saturating_add(n as u64);
        let (_, rest) = buf.split_at_mut(n);
        buf = rest;
    }
    Ok(())
}

#[cfg(unix)]
fn read_at_once(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn read_at_once(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

/// Concurrent random-access handle for an immutable evidence file/segment.
///
/// On Unix, `pread` (`FileExt::read_at`) is lock-free across threads on a single
/// descriptor. On Windows, `FileExt::seek_read` on a synchronous `HANDLE` acquires
/// the NT kernel `FILE_OBJECT` lock and serializes all concurrent readers on that
/// segment; pooling independent read-only `File` handles removes that serialization.
pub(crate) struct ConcurrentFile {
    #[cfg(unix)]
    file: File,
    #[cfg(windows)]
    path: PathBuf,
    #[cfg(windows)]
    pool: Mutex<Vec<File>>,
}

impl ConcurrentFile {
    pub(crate) fn from_open(path: &Path, file: File) -> Self {
        #[cfg(unix)]
        {
            let _ = path;
            Self { file }
        }
        #[cfg(windows)]
        {
            Self {
                path: path.to_path_buf(),
                pool: Mutex::new(vec![file]),
            }
        }
    }

    pub(crate) fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            read_exact_at(&self.file, offset, buf)
        }
        #[cfg(windows)]
        {
            const MAX_POOLED_HANDLES: usize = 16;
            let file = self
                .pool
                .lock()
                .ok()
                .and_then(|mut pool| pool.pop())
                .map(Ok)
                .unwrap_or_else(|| File::open(&self.path))?;
            let res = read_exact_at(&file, offset, buf);
            if let Ok(mut pool) = self.pool.lock() {
                if pool.len() < MAX_POOLED_HANDLES {
                    pool.push(file);
                }
            }
            res
        }
    }
}

/// Low-level random-access disk image reader supporting pure-Rust containers:
/// Raw (including fixed VHD), Split-Raw (`.001`..), EWF v1 (`.E01`..),
/// Dynamic VHD (`cxsparse`), and Monolithic/Stream-Optimized VMDK (`KDMV`).
pub(crate) enum DiskImageBackend {
    Raw {
        file: ConcurrentFile,
        len: u64,
    },
    SplitRaw(SplitRawImage),
    Ewf(EwfImage),
    VhdDynamic(VhdDynamicImage),
    VmdkSparse(VmdkSparseImage),
    Dmg(DmgImage),
    SparseImage(AppleSparseImage),
    Vhdx(crate::virtual_disk::VhdxImage),
    Vdi(crate::virtual_disk::VdiImage),
    Qcow2(crate::virtual_disk::Qcow2Image),
    Memory(Arc<[u8]>),
}

impl DiskImageBackend {
    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        Self::Memory(Arc::from(bytes))
    }
}

/// Pure-Rust Apple `.sparseimage` (`sprs`) band-mapped container reader.
pub(crate) struct AppleSparseImage {
    file: ConcurrentFile,
    file_len: u64,
    virtual_len: u64,
    band_bytes: u64,
    band_map: Vec<u32>,
}

impl AppleSparseImage {
    fn open(path: &Path, file: File, file_len: u64) -> io::Result<Option<Self>> {
        if file_len < 4096 {
            return Ok(None);
        }
        let mut hdr = [0u8; 64];
        read_exact_at(&file, 0, &mut hdr)?;
        if &hdr[0..4] != b"sprs" {
            return Ok(None);
        }
        let sec_per_band = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as u64;
        let tot_sec = u32::from_be_bytes(hdr[16..20].try_into().unwrap()) as u64;
        if sec_per_band == 0 || tot_sec == 0 {
            return Ok(None);
        }
        let band_bytes = sec_per_band.saturating_mul(512);
        let virtual_len = tot_sec.saturating_mul(512);
        let num_bands = tot_sec.div_ceil(sec_per_band) as usize;
        if num_bands == 0 || num_bands > 1008 {
            return Ok(None);
        }
        let mut map_raw = vec![0u8; num_bands * 4];
        read_exact_at(&file, 64, &mut map_raw)?;
        let band_map: Vec<u32> = map_raw
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        Ok(Some(Self {
            file: ConcurrentFile::from_open(path, file),
            file_len,
            virtual_len,
            band_bytes,
            band_map,
        }))
    }

    fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let band_idx = (offset / self.band_bytes) as usize;
            let in_band = offset % self.band_bytes;
            let take = ((self.band_bytes - in_band) as usize).min(buf.len());
            let phys_band = self.band_map.get(band_idx).copied().unwrap_or(0);
            if phys_band == 0 {
                buf[..take].fill(0);
            } else {
                let phys_off = 4096u64
                    .saturating_add(u64::from(phys_band - 1).saturating_mul(self.band_bytes))
                    .saturating_add(in_band);
                if phys_off.saturating_add(take as u64) <= self.file_len {
                    self.file.read_exact_at(phys_off, &mut buf[..take])?;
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

#[derive(Clone, Debug)]
struct DmgRun {
    virt_start: u64,
    virt_end: u64,
    kind: u32, // 0=zero, 1=raw, 2=sparse/zero, 0x80000005=zlib
    comp_offset: u64,
    comp_length: u64,
}

pub(crate) struct DmgImage {
    file: ConcurrentFile,
    virtual_len: u64,
    runs: Vec<DmgRun>,
    cache: Mutex<Vec<(usize, Arc<[u8]>)>>,
}

impl DmgImage {
    fn open(path: &Path, file: File, file_len: u64) -> io::Result<Option<Self>> {
        if file_len < 512 {
            return Ok(None);
        }
        let mut footer = [0u8; 512];
        read_exact_at(&file, file_len - 512, &mut footer)?;
        if &footer[0..4] != b"koly" {
            return Ok(None);
        }
        let data_fork_offset = u64::from_be_bytes(footer[24..32].try_into().unwrap());
        let xml_offset = u64::from_be_bytes(footer[216..224].try_into().unwrap());
        let xml_length = u64::from_be_bytes(footer[224..232].try_into().unwrap());
        if xml_length == 0
            || xml_length > 64 * 1024 * 1024
            || xml_offset.saturating_add(xml_length) > file_len
        {
            return Ok(None);
        }
        let mut xml_bytes = vec![0u8; xml_length as usize];
        read_exact_at(&file, xml_offset, &mut xml_bytes)?;
        let xml = String::from_utf8_lossy(&xml_bytes);

        // Extract <key>blkx</key> ... <array> ... </array> <data> base64 mish blobs.
        let mut runs = Vec::new();
        let mut max_end = 0u64;
        if let Some(blkx_pos) = xml.find("<key>blkx</key>") {
            let tail = &xml[blkx_pos..];
            let array_end = tail.find("</array>").unwrap_or(tail.len());
            let mut slice = &tail[..array_end];
            while let Some(ds) = slice.find("<data>") {
                let after = &slice[ds + 6..];
                let Some(de) = after.find("</data>") else {
                    break;
                };
                let b64: String = after[..de]
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                slice = &after[de + 7..];
                let Ok(mish) = base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    &b64,
                ) else {
                    continue;
                };
                if mish.len() < 204 || &mish[0..4] != b"mish" {
                    continue;
                }
                let part_sector = u64::from_be_bytes(mish[8..16].try_into().unwrap());
                let part_data_off = u64::from_be_bytes(mish[24..32].try_into().unwrap());
                let chunk_count = u32::from_be_bytes(mish[200..204].try_into().unwrap()) as usize;
                for c in 0..chunk_count {
                    let off = 204 + c * 40;
                    if off + 40 > mish.len() {
                        break;
                    }
                    let kind = u32::from_be_bytes(mish[off..off + 4].try_into().unwrap());
                    if kind == 0xffff_ffff || kind == 0x7fff_ffff {
                        continue;
                    }
                    let sec_start = u64::from_be_bytes(mish[off + 8..off + 16].try_into().unwrap());
                    let sec_cnt = u64::from_be_bytes(mish[off + 16..off + 24].try_into().unwrap());
                    let comp_off = u64::from_be_bytes(mish[off + 24..off + 32].try_into().unwrap());
                    let comp_len = u64::from_be_bytes(mish[off + 32..off + 40].try_into().unwrap());
                    if sec_cnt == 0 {
                        continue;
                    }
                    let virt_start = part_sector
                        .saturating_add(sec_start)
                        .saturating_mul(512);
                    let virt_end = virt_start.saturating_add(sec_cnt.saturating_mul(512));
                    max_end = max_end.max(virt_end);
                    runs.push(DmgRun {
                        virt_start,
                        virt_end,
                        kind,
                        comp_offset: data_fork_offset
                            .saturating_add(part_data_off)
                            .saturating_add(comp_off),
                        comp_length: comp_len,
                    });
                }
            }
        }
        if runs.is_empty() || max_end == 0 {
            return Ok(None);
        }
        runs.sort_by_key(|r| r.virt_start);
        Ok(Some(Self {
            file: ConcurrentFile::from_open(path, file),
            virtual_len: max_end,
            runs,
            cache: Mutex::new(Vec::new()),
        }))
    }

    fn decode_zlib_run(&self, run_idx: usize, run: &DmgRun) -> io::Result<Arc<[u8]>> {
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, data)) = cache.iter().find(|(idx, _)| *idx == run_idx) {
                return Ok(Arc::clone(data));
            }
        }
        if run.comp_length > 64 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DMG compressed chunk exceeds 64 MiB limit",
            ));
        }
        let mut comp = vec![0u8; run.comp_length as usize];
        self.file.read_exact_at(run.comp_offset, &mut comp)?;
        let expected_len = (run.virt_end - run.virt_start) as usize;
        let mut out = Vec::with_capacity(expected_len.min(32 * 1024 * 1024));
        let mut dec = flate2::read::ZlibDecoder::new(comp.as_slice());
        dec.read_to_end(&mut out)?;
        if out.len() < expected_len {
            out.resize(expected_len, 0);
        }
        let arc: Arc<[u8]> = Arc::from(out);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= 16 {
            cache.remove(0);
        }
        cache.push((run_idx, Arc::clone(&arc)));
        Ok(arc)
    }

    fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let idx = self.runs.partition_point(|r| r.virt_end <= offset);
            if idx >= self.runs.len() || offset < self.runs[idx].virt_start {
                let next_start = self
                    .runs
                    .get(idx)
                    .map(|r| r.virt_start)
                    .unwrap_or(self.virtual_len);
                let gap = (next_start.saturating_sub(offset) as usize).min(buf.len());
                buf[..gap].fill(0);
                offset += gap as u64;
                buf = &mut buf[gap..];
                continue;
            }
            let run = &self.runs[idx];
            let in_run = (offset - run.virt_start) as usize;
            let take = ((run.virt_end - offset) as usize).min(buf.len());
            match run.kind {
                0x0000_0000 | 0x0000_0002 => {
                    buf[..take].fill(0);
                }
                0x0000_0001 => {
                    self.file
                        .read_exact_at(run.comp_offset + in_run as u64, &mut buf[..take])?;
                }
                0x8000_0005 => {
                    let dec = self.decode_zlib_run(idx, run)?;
                    buf[..take].copy_from_slice(&dec[in_run..in_run + take]);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("unsupported DMG compression chunk type {:#x}", run.kind),
                    ));
                }
            }
            offset += take as u64;
            buf = &mut buf[take..];
        }
        Ok(())
    }
}

pub(crate) struct SplitRawImage {
    segments: Vec<(u64, u64, ConcurrentFile)>, // (start_offset, len, file)
    total_len: u64,
}

impl SplitRawImage {
    fn open(segments: &[PathBuf]) -> io::Result<Option<Self>> {
        if segments.len() < 2 {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(segments.len());
        let mut cursor = 0u64;
        for seg in segments {
            let file = File::open(seg)?;
            let len = file.metadata()?.len();
            if len == 0 {
                continue;
            }
            out.push((cursor, len, ConcurrentFile::from_open(seg, file)));
            cursor = cursor.checked_add(len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "split-raw total length overflow")
            })?;
        }
        if out.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            segments: out,
            total_len: cursor,
        }))
    }

    fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let idx = self
                .segments
                .partition_point(|(start, len, _)| start + len <= offset);
            let Some((seg_start, seg_len, file)) = self.segments.get(idx) else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "split-raw read past EOF",
                ));
            };
            let in_seg = offset - *seg_start;
            let take = buf.len().min((*seg_len - in_seg) as usize);
            file.read_exact_at(in_seg, &mut buf[..take])?;
            offset += take as u64;
            let (_, rest) = buf.split_at_mut(take);
            buf = rest;
        }
        Ok(())
    }
}

pub(crate) struct VhdDynamicImage {
    file: ConcurrentFile,
    virtual_len: u64,
    block_size: u64,
    bitmap_bytes: u64,
    bat: Vec<u32>,
}

impl VhdDynamicImage {
    fn open(path: &Path, file: File, file_len: u64) -> io::Result<Option<Self>> {
        if file_len < 1536 {
            return Ok(None);
        }
        let mut footer = [0u8; 512];
        read_exact_at(&file, file_len - 512, &mut footer)?;
        if &footer[..8] != b"conectix" {
            return Ok(None);
        }
        let data_offset = u64::from_be_bytes(footer[16..24].try_into().unwrap());
        let current_size = u64::from_be_bytes(footer[48..56].try_into().unwrap());
        let disk_type = u32::from_be_bytes(footer[60..64].try_into().unwrap());
        // Only Dynamic VHD (disk_type == 3); Differencing (4) requires parent chain.
        if disk_type != 3 || data_offset == u64::MAX || data_offset + 1024 > file_len {
            return Ok(None);
        }
        let mut dyn_hdr = [0u8; 1024];
        read_exact_at(&file, data_offset, &mut dyn_hdr)?;
        if &dyn_hdr[..8] != b"cxsparse" {
            return Ok(None);
        }
        let table_offset = u64::from_be_bytes(dyn_hdr[16..24].try_into().unwrap());
        let max_table_entries = u32::from_be_bytes(dyn_hdr[28..32].try_into().unwrap()) as usize;
        let block_size = u32::from_be_bytes(dyn_hdr[32..36].try_into().unwrap()) as u64;
        if block_size == 0
            || !block_size.is_power_of_two()
            || block_size > 64 * 1024 * 1024
            || max_table_entries == 0
            || max_table_entries > 4_000_000
        {
            return Ok(None);
        }
        let bat_bytes = max_table_entries.checked_mul(4).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "VHD BAT size overflow")
        })?;
        if table_offset.checked_add(bat_bytes as u64).is_none_or(|e| e > file_len) {
            return Ok(None);
        }
        let mut bat_raw = vec![0u8; bat_bytes];
        read_exact_at(&file, table_offset, &mut bat_raw)?;
        let bat: Vec<u32> = bat_raw
            .chunks_exact(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
            .collect();
        let sectors_per_block = block_size / 512;
        let bitmap_raw_bytes = sectors_per_block.div_ceil(8);
        let bitmap_bytes = bitmap_raw_bytes.div_ceil(512) * 512;
        Ok(Some(Self {
            file: ConcurrentFile::from_open(path, file),
            virtual_len: current_size,
            block_size,
            bitmap_bytes,
            bat,
        }))
    }

    fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        let mut bitmap = vec![0u8; self.bitmap_bytes as usize];
        let mut last_bitmap_block: Option<usize> = None;
        while !buf.is_empty() {
            let block_idx = (offset / self.block_size) as usize;
            let in_block = offset % self.block_size;
            let take = buf.len().min((self.block_size - in_block) as usize);
            let bat_sector = self.bat.get(block_idx).copied().unwrap_or(u32::MAX);
            if bat_sector == u32::MAX {
                buf[..take].fill(0);
            } else {
                let block_file_off = u64::from(bat_sector) * 512;
                if last_bitmap_block != Some(block_idx) {
                    self.file.read_exact_at(block_file_off, &mut bitmap)?;
                    last_bitmap_block = Some(block_idx);
                }
                let data_base = block_file_off + self.bitmap_bytes;
                let mut pos = 0usize;
                while pos < take {
                    let cur_in_block = in_block + pos as u64;
                    let sector_idx = (cur_in_block / 512) as usize;
                    let in_sec = (cur_in_block % 512) as usize;
                    let step = (take - pos).min(512 - in_sec);
                    let present = bitmap
                        .get(sector_idx / 8)
                        .is_some_and(|&b| (b & (0x80 >> (sector_idx % 8))) != 0);
                    if present {
                        self.file
                            .read_exact_at(data_base + cur_in_block, &mut buf[pos..pos + step])?;
                    } else {
                        buf[pos..pos + step].fill(0);
                    }
                    pos += step;
                }
            }
            offset += take as u64;
            let (_, rest) = buf.split_at_mut(take);
            buf = rest;
        }
        Ok(())
    }
}

const VMDK_GT_CACHE_CAP: usize = 128;
const VMDK_GRAIN_CACHE_CAP: usize = 256;

struct VmdkCache<K: Eq + std::hash::Hash + Copy, V: Clone> {
    cap: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Eq + std::hash::Hash + Copy, V: Clone> VmdkCache<K, V> {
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

    fn insert(&mut self, key: K, val: V) {
        if self.map.contains_key(&key) {
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(evict) = self.order.pop_front() {
                self.map.remove(&evict);
            }
        }
        self.order.push_back(key);
        self.map.insert(key, val);
    }
}

pub(crate) struct VmdkSparseImage {
    file: ConcurrentFile,
    virtual_len: u64,
    grain_bytes: u64,
    num_gtes_per_gt: u64,
    compressed: bool,
    gd: Vec<u32>,
    gt_cache: Mutex<VmdkCache<u32, Arc<[u32]>>>,
    grain_cache: Mutex<VmdkCache<u32, Arc<[u8]>>>,
}

impl VmdkSparseImage {
    fn open(path: &Path, file: File, file_len: u64) -> io::Result<Option<Self>> {
        if file_len < 512 {
            return Ok(None);
        }
        let mut hdr = [0u8; 512];
        read_exact_at(&file, 0, &mut hdr)?;
        if &hdr[..4] != b"KDMV" {
            return Ok(None);
        }
        let flags = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let capacity_sectors = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
        let grain_size_sectors = u64::from_le_bytes(hdr[20..28].try_into().unwrap());
        let num_gtes_per_gt = u32::from_le_bytes(hdr[44..48].try_into().unwrap()) as u64;
        let rgd_offset = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
        let gd_offset = u64::from_le_bytes(hdr[56..64].try_into().unwrap());
        let compress_alg = u16::from_le_bytes(hdr[77..79].try_into().unwrap());
        if grain_size_sectors == 0 || num_gtes_per_gt == 0 || capacity_sectors == 0 {
            return Ok(None);
        }
        let compressed = (flags & (1 << 16)) != 0 || compress_alg == 1;
        if compress_alg > 1 {
            return Ok(None);
        }
        // Stream-optimized VMDKs store the footer header at EOF (gd_offset == u64::MAX).
        let (eff_gd_offset, eff_rgd_offset) = if gd_offset == u64::MAX && file_len >= 1024 {
            let mut footer = [0u8; 512];
            read_exact_at(&file, file_len - 1024, &mut footer)?;
            if &footer[..4] == b"KDMV" {
                (
                    u64::from_le_bytes(footer[56..64].try_into().unwrap()),
                    u64::from_le_bytes(footer[48..56].try_into().unwrap()),
                )
            } else {
                (gd_offset, rgd_offset)
            }
        } else {
            (gd_offset, rgd_offset)
        };
        let gd_sec = if eff_gd_offset != 0 && eff_gd_offset != u64::MAX {
            eff_gd_offset
        } else {
            eff_rgd_offset
        };
        if gd_sec == 0 || gd_sec == u64::MAX {
            return Ok(None);
        }
        let grain_bytes = grain_size_sectors.checked_mul(512).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "VMDK grain size overflow")
        })?;
        let virtual_len = capacity_sectors.checked_mul(512).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "VMDK capacity overflow")
        })?;
        let gt_coverage_sectors = grain_size_sectors.checked_mul(num_gtes_per_gt).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "VMDK GT coverage overflow")
        })?;
        let num_gdes = capacity_sectors.div_ceil(gt_coverage_sectors) as usize;
        if num_gdes == 0 || num_gdes > 4_000_000 {
            return Ok(None);
        }
        let gd_byte_off = gd_sec * 512;
        let gd_bytes = num_gdes * 4;
        if gd_byte_off + gd_bytes as u64 > file_len {
            return Ok(None);
        }
        let mut gd_raw = vec![0u8; gd_bytes];
        read_exact_at(&file, gd_byte_off, &mut gd_raw)?;
        let gd: Vec<u32> = gd_raw
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        Ok(Some(Self {
            file: ConcurrentFile::from_open(path, file),
            virtual_len,
            grain_bytes,
            num_gtes_per_gt,
            compressed,
            gd,
            gt_cache: Mutex::new(VmdkCache::new(VMDK_GT_CACHE_CAP)),
            grain_cache: Mutex::new(VmdkCache::new(VMDK_GRAIN_CACHE_CAP)),
        }))
    }

    fn load_gt(&self, gt_sector: u32) -> io::Result<Arc<[u32]>> {
        {
            let guard = self.gt_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(gt_sector) {
                return Ok(cached);
            }
        }
        let gt_bytes = (self.num_gtes_per_gt as usize).saturating_mul(4);
        let mut raw = vec![0u8; gt_bytes];
        self.file
            .read_exact_at(u64::from(gt_sector) * 512, &mut raw)?;
        let entries: Vec<u32> = raw
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let arc: Arc<[u32]> = Arc::from(entries);
        let mut guard = self.gt_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(gt_sector, Arc::clone(&arc));
        Ok(arc)
    }

    fn load_compressed_grain(&self, grain_sector: u32) -> io::Result<Arc<[u8]>> {
        {
            let guard = self.grain_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(grain_sector) {
                return Ok(cached);
            }
        }
        let marker_off = u64::from(grain_sector) * 512;
        let mut mhdr = [0u8; 12];
        self.file.read_exact_at(marker_off, &mut mhdr)?;
        let comp_size = u32::from_le_bytes(mhdr[8..12].try_into().unwrap()) as usize;
        if comp_size == 0 || comp_size > 16 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VMDK compressed grain size",
            ));
        }
        let mut comp = vec![0u8; comp_size];
        self.file.read_exact_at(marker_off + 12, &mut comp)?;
        let mut grain_buf = vec![0u8; self.grain_bytes as usize];
        let mut dec = ZlibDecoder::new(&comp[..]);
        let mut filled = 0usize;
        while filled < grain_buf.len() {
            match dec.read(&mut grain_buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let arc: Arc<[u8]> = Arc::from(grain_buf);
        let mut guard = self.grain_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(grain_sector, Arc::clone(&arc));
        Ok(arc)
    }

    fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let grain_idx = offset / self.grain_bytes;
            let in_grain = (offset % self.grain_bytes) as usize;
            let take = buf.len().min(self.grain_bytes as usize - in_grain);
            let gd_idx = (grain_idx / self.num_gtes_per_gt) as usize;
            let gt_idx = (grain_idx % self.num_gtes_per_gt) as usize;
            let gt_sector = self.gd.get(gd_idx).copied().unwrap_or(0);
            if gt_sector == 0 {
                buf[..take].fill(0);
            } else {
                let gt = self.load_gt(gt_sector)?;
                let grain_sector = gt.get(gt_idx).copied().unwrap_or(0);
                if grain_sector == 0 || grain_sector == 1 {
                    buf[..take].fill(0);
                } else if !self.compressed {
                    self.file.read_exact_at(
                        u64::from(grain_sector) * 512 + in_grain as u64,
                        &mut buf[..take],
                    )?;
                } else {
                    let dec = self.load_compressed_grain(grain_sector)?;
                    buf[..take].copy_from_slice(&dec[in_grain..in_grain + take]);
                }
            }
            offset += take as u64;
            let (_, rest) = buf.split_at_mut(take);
            buf = rest;
        }
        Ok(())
    }
}

impl DiskImageBackend {
    pub(crate) fn open(segments: &[PathBuf], image_type: Option<&str>) -> io::Result<Option<Self>> {
        if segments.is_empty() {
            return Ok(None);
        }
        if let Some(kind) = image_type {
            let lower = kind.to_ascii_lowercase();
            if lower != "raw"
                && lower != "ewf"
                && lower != "vhd"
                && lower != "vhdx"
                && lower != "vdi"
                && lower != "qcow2"
                && lower != "vmdk"
                && lower != "dmg"
                && lower != "sparseimage"
            {
                return Ok(None);
            }
        }
        let first = File::open(&segments[0])?;
        let first_len = first.metadata()?.len();
        let mut magic = [0u8; 8];
        if first_len >= EWF_HEADER_LEN && read_exact_at(&first, 0, &mut magic).is_ok() {
            if magic == EVF_SIGNATURE {
                return EwfImage::open(segments).map(|opt| opt.map(DiskImageBackend::Ewf));
            }
            if &magic[..4] == b"KDMV" && segments.len() == 1 {
                return VmdkSparseImage::open(&segments[0], first, first_len)
                    .map(|opt| opt.map(DiskImageBackend::VmdkSparse));
            }
            if &magic[..8] == b"conectix" && segments.len() == 1 {
                return VhdDynamicImage::open(&segments[0], first, first_len)
                    .map(|opt| opt.map(DiskImageBackend::VhdDynamic));
            }
            if &magic[..8] == b"vhdxfile" && segments.len() == 1 {
                return crate::virtual_disk::VhdxImage::open(&segments[0], first, first_len)
                    .map(|opt| opt.map(DiskImageBackend::Vhdx));
            }
            if &magic[..4] == b"QFI\xfb" && segments.len() == 1 {
                return crate::virtual_disk::Qcow2Image::open(&segments[0], first, first_len)
                    .map(|opt| opt.map(DiskImageBackend::Qcow2));
            }
            if &magic[..4] == b"sprs" && segments.len() == 1 {
                return AppleSparseImage::open(&segments[0], first, first_len)
                    .map(|opt| opt.map(DiskImageBackend::SparseImage));
            }
            if &magic[..4] == b"EVF2" || &magic[..8] == b"ADSEGMEN" {
                return Ok(None);
            }
        }
        // Check Oracle VirtualBox VDI signature (0xBEDA107F at offset 0x40).
        if segments.len() == 1 && first_len >= 512 {
            let mut vdi_sig = [0u8; 4];
            if read_exact_at(&first, 0x40, &mut vdi_sig).is_ok()
                && u32::from_le_bytes(vdi_sig) == 0xBEDA_107F
            {
                return crate::virtual_disk::VdiImage::open(&segments[0], first, first_len)
                    .map(|opt| opt.map(DiskImageBackend::Vdi));
            }
        }
        if segments.len() == 1 {
            // Check for VHD footer at EOF (Fixed VHD disk_type == 2 or Dynamic VHD disk_type == 3).
            let mut effective_len = first_len;
            if first_len >= 512 {
                let mut footer = [0u8; 512];
                if read_exact_at(&first, first_len - 512, &mut footer).is_ok() {
                    if &footer[0..4] == b"koly" {
                        return DmgImage::open(&segments[0], first, first_len)
                            .map(|opt| opt.map(DiskImageBackend::Dmg));
                    }
                    if &footer[..8] == b"conectix" {
                        let disk_type = u32::from_be_bytes(footer[60..64].try_into().unwrap());
                        if disk_type == 3 {
                            return VhdDynamicImage::open(&segments[0], first, first_len)
                                .map(|opt| opt.map(DiskImageBackend::VhdDynamic));
                        }
                        if disk_type == 2 {
                            let current_size =
                                u64::from_be_bytes(footer[48..56].try_into().unwrap());
                            if current_size > 0 && current_size <= first_len - 512 {
                                effective_len = current_size;
                            } else {
                                effective_len = first_len - 512;
                            }
                        }
                    }
                }
            }
            return Ok(Some(DiskImageBackend::Raw {
                file: ConcurrentFile::from_open(&segments[0], first),
                len: effective_len,
            }));
        }
        SplitRawImage::open(segments).map(|opt| opt.map(DiskImageBackend::SplitRaw))
    }

    pub(crate) fn len(&self) -> u64 {
        match self {
            DiskImageBackend::Raw { len, .. } => *len,
            DiskImageBackend::SplitRaw(sr) => sr.total_len,
            DiskImageBackend::Ewf(ewf) => ewf.total_bytes,
            DiskImageBackend::VhdDynamic(vhd) => vhd.virtual_len,
            DiskImageBackend::VmdkSparse(vmdk) => vmdk.virtual_len,
            DiskImageBackend::Dmg(dmg) => dmg.virtual_len,
            DiskImageBackend::SparseImage(s) => s.virtual_len,
            DiskImageBackend::Vhdx(vhdx) => vhdx.len(),
            DiskImageBackend::Vdi(vdi) => vdi.len(),
            DiskImageBackend::Qcow2(qcow2) => qcow2.len(),
            DiskImageBackend::Memory(mem) => mem.len() as u64,
        }
    }

    pub(crate) fn read_exact(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "disk image read offset overflow")
        })?;
        if end > self.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "disk image read beyond media length",
            ));
        }
        match self {
            DiskImageBackend::Raw { file, .. } => file.read_exact_at(offset, buf),
            DiskImageBackend::SplitRaw(sr) => sr.read_exact(offset, buf),
            DiskImageBackend::Ewf(ewf) => ewf.read_exact(offset, buf),
            DiskImageBackend::VhdDynamic(vhd) => vhd.read_exact(offset, buf),
            DiskImageBackend::VmdkSparse(vmdk) => vmdk.read_exact(offset, buf),
            DiskImageBackend::Dmg(dmg) => dmg.read_exact(offset, buf),
            DiskImageBackend::SparseImage(s) => s.read_exact(offset, buf),
            DiskImageBackend::Vhdx(vhdx) => vhdx.read_exact(offset, buf),
            DiskImageBackend::Vdi(vdi) => vdi.read_exact(offset, buf),
            DiskImageBackend::Qcow2(qcow2) => qcow2.read_exact(offset, buf),
            DiskImageBackend::Memory(mem) => {
                let start = usize::try_from(offset).map_err(|_| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "memory backend offset overflow")
                })?;
                let end = start.checked_add(buf.len()).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "memory backend length overflow")
                })?;
                let slice = mem.get(start..end).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "memory backend EOF")
                })?;
                buf.copy_from_slice(slice);
                Ok(())
            }
        }
    }
}

const EWF_OFFSET_MASK: u64 = (1u64 << 47) - 1;

#[inline]
fn pack_chunk_meta(segment_idx: u16, compressed: bool, offset: u64) -> Option<u64> {
    if offset > EWF_OFFSET_MASK {
        return None;
    }
    let comp_bit = if compressed { 1u64 << 63 } else { 0 };
    Some(comp_bit | ((segment_idx as u64) << 47) | offset)
}

#[inline]
fn unpack_chunk_meta(meta: u64) -> (usize, bool, u64) {
    let compressed = (meta >> 63) != 0;
    let segment_idx = ((meta >> 47) & 0xFFFF) as usize;
    let offset = meta & EWF_OFFSET_MASK;
    (segment_idx, compressed, offset)
}

struct InflightChunk {
    state: Mutex<Option<Result<Arc<[u8]>, (io::ErrorKind, String)>>>,
    cvar: Condvar,
}

struct ChunkCacheShard {
    map: HashMap<usize, Arc<[u8]>>,
    order: VecDeque<usize>,
    inflight: HashMap<usize, Arc<InflightChunk>>,
}

impl ChunkCacheShard {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(CHUNK_CACHE_ENTRIES_PER_SHARD),
            order: VecDeque::with_capacity(CHUNK_CACHE_ENTRIES_PER_SHARD),
            inflight: HashMap::new(),
        }
    }

    fn get(&self, chunk_idx: usize) -> Option<Arc<[u8]>> {
        self.map.get(&chunk_idx).cloned()
    }

    fn insert(&mut self, chunk_idx: usize, data: Arc<[u8]>) {
        if self.map.contains_key(&chunk_idx) {
            return;
        }
        while self.order.len() >= CHUNK_CACHE_ENTRIES_PER_SHARD {
            if let Some(evict) = self.order.pop_front() {
                self.map.remove(&evict);
            }
        }
        self.order.push_back(chunk_idx);
        self.map.insert(chunk_idx, data);
    }
}

pub(crate) struct EwfImage {
    segments: Vec<ConcurrentFile>,
    chunk_size: usize,
    total_bytes: u64,
    /// Packed `(compressed: 1b, segment_idx: 16b, offset: 47b)` per chunk (8 bytes).
    chunk_meta: Vec<u64>,
    /// Compressed/raw byte length per chunk (4 bytes) -> 12 bytes/chunk total.
    chunk_len: Vec<u32>,
    cache: Vec<Mutex<ChunkCacheShard>>,
}

impl EwfImage {
    fn open(segment_paths: &[PathBuf]) -> io::Result<Option<Self>> {
        if segment_paths.is_empty() || segment_paths.len() > u16::MAX as usize {
            return Ok(None);
        }
        let mut segments = Vec::with_capacity(segment_paths.len());
        let mut chunk_size: Option<usize> = None;
        let mut expected_chunk_count: Option<usize> = None;
        let mut total_bytes: Option<u64> = None;
        let mut chunk_meta: Vec<u64> = Vec::new();
        let mut chunk_len: Vec<u32> = Vec::new();

        for (seg_idx, path) in segment_paths.iter().enumerate() {
            let file = File::open(path)?;
            let file_len = file.metadata()?.len();
            if file_len < EWF_HEADER_LEN + EWF_SECTION_HEADER_LEN {
                return Ok(None);
            }
            let mut hdr = [0u8; 13];
            read_exact_at(&file, 0, &mut hdr)?;
            if hdr[..8] != EVF_SIGNATURE {
                return Ok(None);
            }

            let mut sec_offset = EWF_HEADER_LEN;
            let mut last_sectors_end: Option<u64> = None;
            let mut visited_sections = 0usize;

            while sec_offset + EWF_SECTION_HEADER_LEN <= file_len {
                visited_sections += 1;
                if visited_sections > 1_000_000 {
                    return Ok(None);
                }
                let mut desc = [0u8; 76];
                read_exact_at(&file, sec_offset, &mut desc)?;
                let type_end = desc[..16].iter().position(|&b| b == 0).unwrap_or(16);
                let sec_type = &desc[..type_end];
                let next_offset = u64::from_le_bytes(desc[16..24].try_into().unwrap());
                let sec_size = u64::from_le_bytes(desc[24..32].try_into().unwrap());
                let body_offset = sec_offset + EWF_SECTION_HEADER_LEN;
                let effective_end = if next_offset > sec_offset && next_offset <= file_len {
                    next_offset
                } else if sec_size >= EWF_SECTION_HEADER_LEN
                    && sec_offset.saturating_add(sec_size) <= file_len
                {
                    sec_offset + sec_size
                } else {
                    file_len
                };

                match sec_type {
                    b"volume" | b"disk" | b"data" => {
                        if chunk_size.is_none() && effective_end >= body_offset + 24 {
                            let mut vol = [0u8; 24];
                            read_exact_at(&file, body_offset, &mut vol)?;
                            let c_count = u32::from_le_bytes(vol[4..8].try_into().unwrap());
                            let spc = u32::from_le_bytes(vol[8..12].try_into().unwrap());
                            let bps = u32::from_le_bytes(vol[12..16].try_into().unwrap());
                            let s_count = u64::from_le_bytes(vol[16..24].try_into().unwrap());
                            if spc > 0 && bps > 0 {
                                let Some(cs) = (spc as usize).checked_mul(bps as usize) else {
                                    return Ok(None);
                                };
                                // Guard against pathological chunk sizes (> 16 MiB).
                                if cs == 0 || cs > 16 * 1024 * 1024 {
                                    return Ok(None);
                                }
                                chunk_size = Some(cs);
                                if c_count > 0 {
                                    expected_chunk_count = Some(c_count as usize);
                                    chunk_meta.reserve(c_count as usize);
                                    chunk_len.reserve(c_count as usize);
                                }
                                if s_count > 0 {
                                    total_bytes = s_count.checked_mul(bps as u64);
                                }
                            }
                        }
                    }
                    b"sectors" => {
                        last_sectors_end = Some(effective_end);
                    }
                    b"table" => {
                        if effective_end < body_offset + 24 {
                            return Ok(None);
                        }
                        let mut thdr = [0u8; 24];
                        read_exact_at(&file, body_offset, &mut thdr)?;
                        let entry_count =
                            u32::from_le_bytes(thdr[0..4].try_into().unwrap()) as usize;
                        let base_offset = u64::from_le_bytes(thdr[8..16].try_into().unwrap());
                        let entries_bytes = match entry_count.checked_mul(4) {
                            Some(n) if body_offset + 24 + (n as u64) <= effective_end => n,
                            _ => return Ok(None),
                        };
                        let mut raw_entries = vec![0u8; entries_bytes];
                        read_exact_at(&file, body_offset + 24, &mut raw_entries)?;
                        let data_end = last_sectors_end.unwrap_or(sec_offset);
                        let cs = chunk_size.unwrap_or(32 * 1024) as u64;

                        let decode_entry = |idx: usize| -> (bool, u64) {
                            let v = u32::from_le_bytes(
                                raw_entries[idx * 4..idx * 4 + 4].try_into().unwrap(),
                            );
                            let compressed = (v & 0x8000_0000) != 0;
                            let off = base_offset.saturating_add((v & 0x7fff_ffff) as u64);
                            (compressed, off)
                        };

                        for i in 0..entry_count {
                            let (compressed, off) = decode_entry(i);
                            if off >= file_len {
                                return Ok(None);
                            }
                            let next_off = if i + 1 < entry_count {
                                decode_entry(i + 1).1
                            } else {
                                data_end
                            };
                            let raw_len = if next_off > off && next_off <= file_len {
                                next_off - off
                            } else {
                                file_len.saturating_sub(off).min(cs.saturating_add(65_536))
                            };
                            let raw_len = raw_len.min(cs.saturating_add(65_536)) as u32;
                            let Some(packed) = pack_chunk_meta(seg_idx as u16, compressed, off)
                            else {
                                return Ok(None);
                            };
                            chunk_meta.push(packed);
                            chunk_len.push(raw_len);
                        }
                    }
                    b"next" | b"done" => break,
                    _ => {}
                }

                if next_offset <= sec_offset || next_offset >= file_len {
                    break;
                }
                sec_offset = next_offset;
            }
            segments.push(ConcurrentFile::from_open(path, file));
        }

        let Some(chunk_size) = chunk_size else {
            return Ok(None);
        };
        if chunk_meta.is_empty() {
            return Ok(None);
        }
        if let Some(expected) = expected_chunk_count
            && chunk_meta.len() < expected
        {
            return Ok(None);
        }
        let media_bytes = total_bytes
            .unwrap_or_else(|| (chunk_meta.len() as u64).saturating_mul(chunk_size as u64));

        let cache = (0..CHUNK_CACHE_SHARDS)
            .map(|_| Mutex::new(ChunkCacheShard::new()))
            .collect();

        Ok(Some(Self {
            segments,
            chunk_size,
            total_bytes: media_bytes,
            chunk_meta,
            chunk_len,
            cache,
        }))
    }

    fn load_chunk(&self, chunk_idx: usize) -> io::Result<Arc<[u8]>> {
        let shard = &self.cache[chunk_idx % CHUNK_CACHE_SHARDS];
        let leader = {
            let mut guard = shard
                .lock()
                .map_err(|_| io::Error::other("EWF chunk cache lock poisoned"))?;
            if let Some(hit) = guard.get(chunk_idx) {
                return Ok(hit);
            }
            if let Some(waiter) = guard.inflight.get(&chunk_idx).cloned() {
                drop(guard);
                let mut state = waiter
                    .state
                    .lock()
                    .map_err(|_| io::Error::other("EWF inflight lock poisoned"))?;
                while state.is_none() {
                    state = waiter
                        .cvar
                        .wait(state)
                        .map_err(|_| io::Error::other("EWF inflight wait poisoned"))?;
                }
                return match state.as_ref().unwrap() {
                    Ok(arc) => Ok(Arc::clone(arc)),
                    Err((kind, msg)) => Err(io::Error::new(*kind, msg.clone())),
                };
            }
            let inflight = Arc::new(InflightChunk {
                state: Mutex::new(None),
                cvar: Condvar::new(),
            });
            guard.inflight.insert(chunk_idx, Arc::clone(&inflight));
            inflight
        };

        let result: io::Result<Arc<[u8]>> = (|| {
            let meta = *self.chunk_meta.get(chunk_idx).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "EWF chunk index out of range")
            })?;
            let raw_len = self.chunk_len[chunk_idx] as usize;
            let (seg_idx, compressed, offset) = unpack_chunk_meta(meta);
            let seg = &self.segments[seg_idx];
            let out: Vec<u8> = if compressed {
                let mut compressed_buf = vec![0u8; raw_len];
                seg.read_exact_at(offset, &mut compressed_buf)?;
                let mut decoder = ZlibDecoder::new(&compressed_buf[..]);
                let mut decompressed = Vec::with_capacity(self.chunk_size);
                decoder.read_to_end(&mut decompressed)?;
                if decompressed.len() < self.chunk_size {
                    // Only the final chunk of an image may be shorter than chunk_size.
                    if chunk_idx + 1 != self.chunk_meta.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated EWF decompressed chunk",
                        ));
                    }
                    decompressed.resize(self.chunk_size, 0);
                } else if decompressed.len() > self.chunk_size {
                    decompressed.truncate(self.chunk_size);
                }
                decompressed
            } else {
                let mut raw = vec![0u8; self.chunk_size];
                seg.read_exact_at(offset, &mut raw)?;
                raw
            };
            Ok(Arc::from(out))
        })();

        if let Ok(mut guard) = shard.lock() {
            guard.inflight.remove(&chunk_idx);
            if let Ok(ref arc) = result {
                guard.insert(chunk_idx, Arc::clone(arc));
            }
        }
        if let Ok(mut state) = leader.state.lock() {
            *state = Some(match &result {
                Ok(arc) => Ok(Arc::clone(arc)),
                Err(err) => Err((err.kind(), err.to_string())),
            });
            leader.cvar.notify_all();
        }
        result
    }

    fn read_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        let cs = self.chunk_size as u64;
        while !buf.is_empty() {
            let chunk_idx = (offset / cs) as usize;
            let in_chunk = (offset % cs) as usize;
            let chunk = self.load_chunk(chunk_idx)?;
            let take = buf.len().min(self.chunk_size - in_chunk);
            buf[..take].copy_from_slice(&chunk[in_chunk..in_chunk + take]);
            offset += take as u64;
            let (_, rest) = buf.split_at_mut(take);
            buf = rest;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct DataRun {
    lcn: Option<u64>,
    clusters: u64,
}

enum NtfsDataSource {
    Resident(Vec<u8>),
    NonResident {
        runs: Vec<DataRun>,
        real_size: u64,
        allocated_size: u64,
        initialized_size: u64,
    },
    Compressed {
        runs: Vec<DataRun>,
        compression_unit: u16,
        real_size: u64,
        initialized_size: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolveFailure {
    Encrypted,
    CompressedUnsupported,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SliceOutcome {
    Hit { via_attrlist: bool, via_lznt1: bool },
    FallbackDeleted,
    FallbackMftRead,
    FallbackEncrypted,
    FallbackCompressed,
    FallbackAttrMissing,
    FallbackSizeOrSparse,
}

#[derive(Debug, Default)]
pub(crate) struct DirectImageStats {
    direct_hits: AtomicU64,
    attrlist_hits: AtomicU64,
    lznt1_hits: AtomicU64,
    fallback_deleted: AtomicU64,
    fallback_bad_addr: AtomicU64,
    fallback_open_image: AtomicU64,
    fallback_open_ntfs: AtomicU64,
    fallback_mft_read: AtomicU64,
    fallback_attr_missing: AtomicU64,
    fallback_encrypted: AtomicU64,
    fallback_compressed: AtomicU64,
    fallback_size_or_sparse: AtomicU64,
    fallback_io: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DirectImageStatsSnapshot {
    pub direct_hits: u64,
    pub attrlist_hits: u64,
    pub lznt1_hits: u64,
    pub fallback_deleted: u64,
    pub fallback_bad_addr: u64,
    pub fallback_open_image: u64,
    pub fallback_open_ntfs: u64,
    pub fallback_mft_read: u64,
    pub fallback_attr_missing: u64,
    pub fallback_encrypted: u64,
    pub fallback_compressed: u64,
    pub fallback_size_or_sparse: u64,
    pub fallback_io: u64,
}

impl DirectImageStats {
    fn snapshot(&self) -> DirectImageStatsSnapshot {
        DirectImageStatsSnapshot {
            direct_hits: self.direct_hits.load(Ordering::Relaxed),
            attrlist_hits: self.attrlist_hits.load(Ordering::Relaxed),
            lznt1_hits: self.lznt1_hits.load(Ordering::Relaxed),
            fallback_deleted: self.fallback_deleted.load(Ordering::Relaxed),
            fallback_bad_addr: self.fallback_bad_addr.load(Ordering::Relaxed),
            fallback_open_image: self.fallback_open_image.load(Ordering::Relaxed),
            fallback_open_ntfs: self.fallback_open_ntfs.load(Ordering::Relaxed),
            fallback_mft_read: self.fallback_mft_read.load(Ordering::Relaxed),
            fallback_attr_missing: self.fallback_attr_missing.load(Ordering::Relaxed),
            fallback_encrypted: self.fallback_encrypted.load(Ordering::Relaxed),
            fallback_compressed: self.fallback_compressed.load(Ordering::Relaxed),
            fallback_size_or_sparse: self.fallback_size_or_sparse.load(Ordering::Relaxed),
            fallback_io: self.fallback_io.load(Ordering::Relaxed),
        }
    }

    fn record_slice(&self, outcome: SliceOutcome) {
        let total = match outcome {
            SliceOutcome::Hit {
                via_attrlist,
                via_lznt1,
            } => {
                if via_attrlist {
                    self.attrlist_hits.fetch_add(1, Ordering::Relaxed);
                }
                if via_lznt1 {
                    self.lznt1_hits.fetch_add(1, Ordering::Relaxed);
                }
                self.direct_hits.fetch_add(1, Ordering::Relaxed) + 1
            }
            SliceOutcome::FallbackDeleted => {
                self.fallback_deleted.fetch_add(1, Ordering::Relaxed) + 1
            }
            SliceOutcome::FallbackMftRead => {
                self.fallback_mft_read.fetch_add(1, Ordering::Relaxed) + 1
            }
            SliceOutcome::FallbackEncrypted => {
                self.fallback_encrypted.fetch_add(1, Ordering::Relaxed) + 1
            }
            SliceOutcome::FallbackCompressed => {
                self.fallback_compressed.fetch_add(1, Ordering::Relaxed) + 1
            }
            SliceOutcome::FallbackAttrMissing => {
                self.fallback_attr_missing.fetch_add(1, Ordering::Relaxed) + 1
            }
            SliceOutcome::FallbackSizeOrSparse => {
                self.fallback_size_or_sparse.fetch_add(1, Ordering::Relaxed) + 1
            }
        };
        if total > 0 && total % 10_000 == 0 {
            let s = self.snapshot();
            let fallbacks = s.fallback_deleted
                + s.fallback_bad_addr
                + s.fallback_open_image
                + s.fallback_open_ntfs
                + s.fallback_mft_read
                + s.fallback_attr_missing
                + s.fallback_encrypted
                + s.fallback_compressed
                + s.fallback_size_or_sparse
                + s.fallback_io;
            tracing::info!(
                direct_hits = s.direct_hits,
                attrlist_hits = s.attrlist_hits,
                lznt1_hits = s.lznt1_hits,
                fallbacks,
                fb_attr_missing = s.fallback_attr_missing,
                fb_compressed = s.fallback_compressed,
                fb_encrypted = s.fallback_encrypted,
                fb_size_sparse = s.fallback_size_or_sparse,
                fb_mft = s.fallback_mft_read,
                "direct_image extraction stats"
            );
        }
    }
}

/// Zero-allocation stack buffer for standard 1024-byte NTFS MFT records,
/// falling back to heap only for non-standard record sizes (e.g. 4096 B).
enum MftRecordBuf {
    Inline([u8; 1024]),
    Heap(Vec<u8>),
}

impl std::ops::Deref for MftRecordBuf {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        match self {
            Self::Inline(arr) => arr,
            Self::Heap(v) => v,
        }
    }
}

impl AsRef<[u8]> for MftRecordBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self
    }
}

pub(crate) struct DirectNtfsVolume {
    fs_offset: u64,
    bytes_per_sector: usize,
    cluster_size: u64,
    total_clusters: u64,
    mft_record_size: usize,
    mft_runs: Vec<DataRun>,
    mft_run_starts: Vec<u64>,
    mft_total_bytes: u64,
}

pub(crate) fn apply_usa_fixup_pub(record: &mut [u8], bytes_per_sector: usize) -> Option<()> {
    apply_usa_fixup(record, bytes_per_sector)
}

impl DirectNtfsVolume {
    pub(crate) fn open_pub(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        Self::open(image, fs_offset)
    }

    pub(crate) fn fs_offset(&self) -> u64 {
        self.fs_offset
    }

    pub(crate) fn bytes_per_sector(&self) -> usize {
        self.bytes_per_sector
    }

    pub(crate) fn cluster_size(&self) -> u64 {
        self.cluster_size
    }

    pub(crate) fn total_clusters(&self) -> u64 {
        self.total_clusters
    }

    pub(crate) fn mft_record_size(&self) -> usize {
        self.mft_record_size
    }

    pub(crate) fn mft_total_bytes(&self) -> u64 {
        self.mft_total_bytes
    }

    /// Reads an arbitrary byte slice directly from the `$MFT` data runs using
    /// `O(log R)` binary search over precomputed run start offsets.
    pub(crate) fn read_mft_bytes(
        &self,
        image: &DiskImageBackend,
        mut logical_off: u64,
        mut out: &mut [u8],
    ) -> Option<()> {
        if out.is_empty() {
            return Some(());
        }
        let mut idx = self
            .mft_run_starts
            .partition_point(|&start| start <= logical_off)
            .saturating_sub(1);
        while !out.is_empty() {
            let run = self.mft_runs.get(idx)?;
            let run_start = self.mft_run_starts[idx];
            let run_bytes = run.clusters.checked_mul(self.cluster_size)?;
            let run_end = run_start.checked_add(run_bytes)?;
            if logical_off < run_end {
                let offset_in_run = logical_off - run_start;
                let avail = (run_end - logical_off).min(out.len() as u64) as usize;
                match run.lcn {
                    Some(lcn) => {
                        let disk_off = self
                            .fs_offset
                            .checked_add(lcn.checked_mul(self.cluster_size)?)?
                            .checked_add(offset_in_run)?;
                        image.read_exact(disk_off, &mut out[..avail]).ok()?;
                    }
                    None => {
                        out[..avail].fill(0);
                    }
                }
                logical_off += avail as u64;
                let (_, rest) = out.split_at_mut(avail);
                out = rest;
            }
            idx += 1;
        }
        Some(())
    }

    /// Streams a raw NTFS attribute slice (used internally for `$Bitmap` and `$EFS`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stream_file_slice_raw<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        attr_type: u32,
        attr_id: Option<u16>,
        expected_stream_name: Option<&str>,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        let Some(rec) = self.read_mft_record(image, meta_addr) else {
            return Ok(false);
        };
        let Ok((src, _)) = self.resolve_attribute(
            image,
            &rec,
            meta_addr,
            attr_type,
            attr_id,
            expected_stream_name,
        ) else {
            return Ok(false);
        };
        match src {
            NtfsDataSource::Resident(data) => {
                let start = (offset as usize).min(data.len());
                let end = offset.saturating_add(length).min(data.len() as u64) as usize;
                writer.write_all(&data[start..end])?;
                Ok(true)
            }
            NtfsDataSource::NonResident {
                runs,
                real_size,
                initialized_size,
                ..
            } => {
                let clamped = length.min(real_size.saturating_sub(offset));
                let total_run_bytes: u64 = runs
                    .iter()
                    .try_fold(0u64, |acc, r| {
                        acc.checked_add(r.clusters.checked_mul(self.cluster_size)?)
                    })
                    .unwrap_or(0);
                let zero_floor = initialized_size.min(total_run_bytes);
                let mut remaining = clamped;
                let mut cursor = offset;
                let mut buf = vec![0u8; STREAM_BUF_BYTES.min(clamped.max(1) as usize)];
                while remaining > 0 {
                    let take = (remaining as usize).min(buf.len());
                    if cursor >= zero_floor {
                        buf[..take].fill(0);
                    } else if cursor.saturating_add(take as u64) > zero_floor {
                        let init_part = (zero_floor - cursor) as usize;
                        if self
                            .read_from_runs(image, &runs, cursor, &mut buf[..init_part])
                            .is_none()
                        {
                            return Ok(false);
                        }
                        buf[init_part..take].fill(0);
                    } else if self
                        .read_from_runs(image, &runs, cursor, &mut buf[..take])
                        .is_none()
                    {
                        return Ok(false);
                    }
                    writer.write_all(&buf[..take])?;
                    cursor += take as u64;
                    remaining -= take as u64;
                }
                Ok(true)
            }
            NtfsDataSource::Compressed { .. } => Ok(false),
        }
    }

    /// Streams raw encrypted `$DATA` ciphertext (including sector-rounded padding
    /// within allocated clusters, matching `icat -s` on EFS files) purely in Rust.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stream_encrypted_raw_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        attr_type: u32,
        attr_id: Option<u16>,
        expected_stream_name: Option<&str>,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        let Some(rec) = self.read_mft_record(image, meta_addr) else {
            return Ok(false);
        };
        let Ok(src) = self.resolve_attribute_allow_encrypted(
            image,
            &rec,
            meta_addr,
            attr_type,
            attr_id,
            expected_stream_name,
        ) else {
            return Ok(false);
        };
        match src {
            NtfsDataSource::Resident(data) => {
                let Some(end) = offset.checked_add(length) else {
                    return Ok(false);
                };
                if end > data.len() as u64 {
                    return Ok(false);
                }
                writer.write_all(&data[offset as usize..end as usize])?;
                Ok(true)
            }
            NtfsDataSource::NonResident {
                runs,
                allocated_size,
                ..
            } => {
                let total_run_bytes: u64 = runs
                    .iter()
                    .try_fold(0u64, |acc, r| {
                        acc.checked_add(r.clusters.checked_mul(self.cluster_size)?)
                    })
                    .unwrap_or(0);
                let Some(end) = offset.checked_add(length) else {
                    return Ok(false);
                };
                if end > total_run_bytes.max(allocated_size) {
                    return Ok(false);
                }
                let mut remaining = length;
                let mut cursor = offset;
                let mut buf = vec![0u8; STREAM_BUF_BYTES.min(length.max(1) as usize)];
                while remaining > 0 {
                    let take = (remaining as usize).min(buf.len());
                    if cursor >= total_run_bytes {
                        buf[..take].fill(0);
                    } else if cursor.saturating_add(take as u64) > total_run_bytes {
                        let avail = (total_run_bytes - cursor) as usize;
                        if self
                            .read_from_runs(image, &runs, cursor, &mut buf[..avail])
                            .is_none()
                        {
                            return Ok(false);
                        }
                        buf[avail..take].fill(0);
                    } else if self
                        .read_from_runs(image, &runs, cursor, &mut buf[..take])
                        .is_none()
                    {
                        return Ok(false);
                    }
                    writer.write_all(&buf[..take])?;
                    cursor += take as u64;
                    remaining -= take as u64;
                }
                Ok(true)
            }
            NtfsDataSource::Compressed { .. } => Ok(false),
        }
    }

    /// Resolves an attribute even when `NTFS_FLAG_ENCRYPTED` is set (for raw EFS
    /// ciphertext staging).
    fn resolve_attribute_allow_encrypted(
        &self,
        image: &DiskImageBackend,
        base_record: &[u8],
        base_meta_addr: u64,
        target_type: u32,
        target_id: Option<u16>,
        expected_stream_name: Option<&str>,
    ) -> Result<NtfsDataSource, ResolveFailure> {
        let mut attr_list_bytes: Option<Vec<u8>> = None;
        for attr in iter_attributes(base_record) {
            if attr.attr_type == NTFS_ATTR_ATTRIBUTE_LIST {
                attr_list_bytes = self.read_attribute_bytes(image, &attr);
            }
            if attr.attr_type == target_type
                && match target_id {
                    Some(id) => attr.attr_id == id,
                    None => attr.name.is_empty(),
                }
            {
                if !attr.non_resident {
                    let data = attr.resident_data.ok_or(ResolveFailure::NotFound)?.to_vec();
                    return Ok(NtfsDataSource::Resident(data));
                }
                if attr.flags & NTFS_FLAG_COMPRESSED != 0 {
                    return Err(ResolveFailure::CompressedUnsupported);
                }
                let total_clusters = attr.allocated_size.div_ceil(self.cluster_size);
                let covers_all = attr.lowest_vcn == 0
                    && (total_clusters == 0
                        || attr.highest_vcn.saturating_add(1) >= total_clusters);
                if covers_all {
                    let runs = decode_runlist(attr.runlist.ok_or(ResolveFailure::NotFound)?)
                        .ok_or(ResolveFailure::NotFound)?;
                    return Ok(NtfsDataSource::NonResident {
                        runs,
                        real_size: attr.real_size,
                        allocated_size: attr.allocated_size,
                        initialized_size: attr.initialized_size,
                    });
                }
            }
        }
        let list_bytes = attr_list_bytes.ok_or(ResolveFailure::NotFound)?;
        let entries = parse_attribute_list(&list_bytes).ok_or(ResolveFailure::NotFound)?;
        let base_entry = entries
            .iter()
            .find(|e| {
                e.attr_type == target_type
                    && e.starting_vcn == 0
                    && match target_id {
                        Some(id) => e.attr_id == id,
                        None => e.name.is_empty(),
                    }
            })
            .or_else(|| {
                entries.iter().find(|e| {
                    e.attr_type == target_type
                        && e.starting_vcn == 0
                        && match expected_stream_name {
                            Some("") | None => e.name.is_empty(),
                            Some(name) => utf16le_eq_ignore_ascii_case(&e.name, name),
                        }
                })
            })
            .ok_or(ResolveFailure::NotFound)?;
        let stream_name = base_entry.name.clone();
        let mut matching: Vec<&AttrListEntry> = entries
            .iter()
            .filter(|e| e.attr_type == target_type && e.name == stream_name)
            .collect();
        matching.sort_by_key(|e| e.starting_vcn);

        let mut all_runs = Vec::new();
        let mut expected_vcn = 0u64;
        let mut real_size = 0u64;
        let mut allocated_size = 0u64;
        let mut initialized_size = 0u64;
        let mut base_meta_seen = false;
        let mut ext_cache: HashMap<u64, MftRecordBuf> = HashMap::new();

        for entry in matching {
            let rec_buf: &[u8] = if entry.ext_mft_addr == 0 || entry.ext_mft_addr == base_meta_addr
            {
                base_record
            } else {
                if !ext_cache.contains_key(&entry.ext_mft_addr) {
                    let loaded = self
                        .read_mft_record(image, entry.ext_mft_addr)
                        .ok_or(ResolveFailure::NotFound)?;
                    ext_cache.insert(entry.ext_mft_addr, loaded);
                }
                ext_cache
                    .get(&entry.ext_mft_addr)
                    .ok_or(ResolveFailure::NotFound)?
                    .as_ref()
            };
            let attr = iter_attributes(rec_buf)
                .into_iter()
                .find(|a| {
                    a.attr_type == target_type
                        && a.attr_id == entry.attr_id
                        && a.name == stream_name
                        && (!a.non_resident || a.lowest_vcn == entry.starting_vcn)
                })
                .ok_or(ResolveFailure::NotFound)?;
            if !attr.non_resident {
                let data = attr.resident_data.ok_or(ResolveFailure::NotFound)?.to_vec();
                return Ok(NtfsDataSource::Resident(data));
            }
            if attr.flags & NTFS_FLAG_COMPRESSED != 0 {
                return Err(ResolveFailure::CompressedUnsupported);
            }
            if attr.lowest_vcn != expected_vcn {
                return Err(ResolveFailure::NotFound);
            }
            if attr.lowest_vcn == 0 {
                real_size = attr.real_size;
                allocated_size = attr.allocated_size;
                initialized_size = attr.initialized_size;
                base_meta_seen = true;
            }
            let runs = decode_runlist(attr.runlist.ok_or(ResolveFailure::NotFound)?)
                .ok_or(ResolveFailure::NotFound)?;
            let extent_clusters: u64 = runs.iter().map(|r| r.clusters).sum();
            expected_vcn = expected_vcn
                .checked_add(extent_clusters)
                .ok_or(ResolveFailure::NotFound)?;
            all_runs.extend(runs);
        }
        if !base_meta_seen {
            return Err(ResolveFailure::NotFound);
        }
        Ok(NtfsDataSource::NonResident {
            runs: all_runs,
            real_size,
            allocated_size,
            initialized_size,
        })
    }

    /// Scans the `$MFT` sequentially in memory to identify MFT record addresses
    /// that contain an `$EFS` (`0x100`) attribute or `$ATTRIBUTE_LIST` (`0x20`)
    /// (matching the `icat`-based MFT EFS prefilter with zero subprocesses).
    pub(crate) fn scan_mft_efs_candidates(
        &self,
        image: &DiskImageBackend,
    ) -> Option<(std::collections::HashSet<i64>, i64)> {
        let rec_size = self.mft_record_size;
        let total_records = self.mft_total_bytes / rec_size as u64;
        if total_records == 0 {
            return None;
        }
        let mut suspect = std::collections::HashSet::new();
        let chunk_records = ((4 * 1024 * 1024) / rec_size).max(1) as u64;
        let mut buf = vec![0u8; chunk_records as usize * rec_size];
        let mut rec_num = 0u64;
        while rec_num < total_records {
            let count = (total_records - rec_num).min(chunk_records);
            let byte_off = rec_num * rec_size as u64;
            let byte_len = count as usize * rec_size;
            self.read_mft_bytes(image, byte_off, &mut buf[..byte_len])?;
            for i in 0..count as usize {
                let rec = &mut buf[i * rec_size..(i + 1) * rec_size];
                if &rec[0..4] != b"FILE" {
                    continue;
                }
                if apply_usa_fixup(rec, self.bytes_per_sector).is_none() {
                    continue;
                }
                let mut flagged = false;
                for attr in iter_attributes(rec) {
                    if attr.attr_type == NTFS_ATTR_ATTRIBUTE_LIST
                        || attr.attr_type == 0x100
                        || (attr.attr_type == NTFS_ATTR_DATA
                            && (attr.flags & NTFS_FLAG_ENCRYPTED) != 0)
                    {
                        flagged = true;
                        break;
                    }
                }
                if flagged {
                    suspect.insert((rec_num + i as u64) as i64);
                }
            }
            rec_num += count;
        }
        Some((suspect, total_records as i64))
    }

    /// Inspects a single MFT record for unnamed `$DATA` and `$EFS` (`0x100`)
    /// attributes purely in Rust (replacing per-record `istat` calls).
    /// Returns `(data_attr_id, data_size, Option<(efs_attr_id, efs_size)>)`.
    pub(crate) fn inspect_efs_record(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
    ) -> Option<(i64, u64, Option<(i64, u64)>)> {
        let rec = self.read_mft_record(image, meta_addr)?;
        let mut data_info: Option<(i64, u64)> = None;
        let mut efs_info: Option<(i64, u64)> = None;
        let mut attr_list_bytes: Option<Vec<u8>> = None;

        for attr in iter_attributes(&rec) {
            if attr.attr_type == NTFS_ATTR_ATTRIBUTE_LIST {
                attr_list_bytes = self.read_attribute_bytes(image, &attr);
            } else if attr.attr_type == NTFS_ATTR_DATA && attr.name.is_empty() && attr.lowest_vcn == 0
            {
                if data_info.is_none() {
                    data_info = Some((attr.attr_id as i64, attr.real_size));
                }
            } else if attr.attr_type == 0x100
                && utf16le_eq_ignore_ascii_case(attr.name, "$EFS")
                && attr.lowest_vcn == 0
            {
                if efs_info.is_none() {
                    efs_info = Some((attr.attr_id as i64, attr.real_size));
                }
            }
        }
        if let Some(list_bytes) = attr_list_bytes
            && let Some(entries) = parse_attribute_list(&list_bytes)
        {
            for entry in entries {
                if entry.starting_vcn != 0 || entry.ext_mft_addr == 0 || entry.ext_mft_addr == meta_addr {
                    continue;
                }
                if entry.attr_type != NTFS_ATTR_DATA && entry.attr_type != 0x100 {
                    continue;
                }
                let Some(ext_rec) = self.read_mft_record(image, entry.ext_mft_addr) else {
                    continue;
                };
                for attr in iter_attributes(&ext_rec) {
                    if attr.attr_type == NTFS_ATTR_DATA
                        && attr.name.is_empty()
                        && attr.lowest_vcn == 0
                        && data_info.is_none()
                    {
                        data_info = Some((attr.attr_id as i64, attr.real_size));
                    } else if attr.attr_type == 0x100
                        && utf16le_eq_ignore_ascii_case(attr.name, "$EFS")
                        && attr.lowest_vcn == 0
                        && efs_info.is_none()
                    {
                        efs_info = Some((attr.attr_id as i64, attr.real_size));
                    }
                }
            }
        }
        let (data_attr_id, data_size) = data_info?;
        Some((data_attr_id, data_size, efs_info))
    }

    fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut boot = [0u8; 512];
        image.read_exact(fs_offset, &mut boot).ok()?;
        if let Some(vol) = Self::open_from_boot(image, fs_offset, &boot, false) {
            return Some(vol);
        }
        // Forensic fallback for damaged/corrupted NTFS OEM signature (e.g., wiped
        // byte in `NTFS    `) where BPB geometry and `$MFT` record 0 (`FILE` +
        // valid USA fixup + `$DATA` runs) are intact.
        if let Some(vol) = Self::open_from_boot(image, fs_offset, &boot, true) {
            return Some(vol);
        }
        // If this is a partitionless image (fs_offset == 0) with a wiped primary
        // VBR, check the NTFS backup boot sector at EOF - 512.
        if fs_offset == 0 && image.len() >= 1024 {
            let mut backup = [0u8; 512];
            if image.read_exact(image.len() - 512, &mut backup).is_ok()
                && let Some(vol) = Self::open_from_boot(image, fs_offset, &backup, false)
            {
                return Some(vol);
            }
        }
        None
    }

    pub(crate) fn open_with_partition_len(
        image: &DiskImageBackend,
        fs_offset: u64,
        part_len_bytes: u64,
    ) -> Option<Self> {
        if let Some(vol) = Self::open(image, fs_offset) {
            return Some(vol);
        }
        if part_len_bytes >= 1024 {
            let mut backup = [0u8; 512];
            let backup_off = fs_offset.checked_add(part_len_bytes - 512)?;
            if image.read_exact(backup_off, &mut backup).is_ok() {
                return Self::open_from_boot(image, fs_offset, &backup, false);
            }
        }
        None
    }

    fn open_from_boot(
        image: &DiskImageBackend,
        fs_offset: u64,
        boot: &[u8; 512],
        allow_damaged_oem: bool,
    ) -> Option<Self> {
        if !allow_damaged_oem {
            if &boot[3..11] != b"NTFS    " {
                return None;
            }
        } else {
            // Require valid boot sector signature and NTFS-like BPB zeros
            // (root_entries == 0, fat_size_16 == 0, total_sectors_16 == 0, reserved == 0).
            if boot[510] != 0x55
                || boot[511] != 0xAA
                || boot[14..21] != [0, 0, 0, 0, 0, 0, 0]
                || boot[22..24] != [0, 0]
            {
                return None;
            }
        }
        let bytes_per_sector = u16::from_le_bytes(boot[11..13].try_into().ok()?) as usize;
        if !bytes_per_sector.is_power_of_two() || !(512..=4096).contains(&bytes_per_sector) {
            return None;
        }
        let raw_spc = boot[13];
        if raw_spc == 0 {
            return None;
        }
        let sectors_per_cluster: u64 = if raw_spc <= 128 {
            raw_spc as u64
        } else {
            1u64.checked_shl((256u16 - raw_spc as u16) as u32)?
        };
        let cluster_size = (bytes_per_sector as u64).checked_mul(sectors_per_cluster)?;
        if cluster_size == 0 || cluster_size > 2 * 1024 * 1024 {
            return None;
        }
        let total_sectors = u64::from_le_bytes(boot[40..48].try_into().ok()?);
        let total_clusters = total_sectors / sectors_per_cluster;
        let mft_lcn = u64::from_le_bytes(boot[48..56].try_into().ok()?);
        if mft_lcn == 0 || (total_clusters > 0 && mft_lcn >= total_clusters) {
            return None;
        }
        let raw_mft_rec = boot[64] as i8;
        let mft_record_size: usize = if raw_mft_rec < 0 {
            1usize.checked_shl((-raw_mft_rec) as u32)?
        } else {
            (raw_mft_rec as usize).checked_mul(cluster_size as usize)?
        };
        if !(512..=65536).contains(&mft_record_size) || mft_record_size % bytes_per_sector != 0 {
            return None;
        }

        // Read MFT record #0 ($MFT) directly at mft_lcn.
        let mft0_off = fs_offset.checked_add(mft_lcn.checked_mul(cluster_size)?)?;
        let mut rec0 = vec![0u8; mft_record_size];
        image.read_exact(mft0_off, &mut rec0).ok()?;
        apply_usa_fixup(&mut rec0, bytes_per_sector)?;

        // Bootstrap volume with a single-cluster run for record 0 so we can read $MFT's own data runs.
        let bootstrap = Self {
            fs_offset,
            bytes_per_sector,
            cluster_size,
            total_clusters,
            mft_record_size,
            mft_runs: vec![DataRun {
                lcn: Some(mft_lcn),
                clusters: 1,
            }],
            mft_run_starts: vec![0],
            mft_total_bytes: cluster_size,
        };

        // Locate $MFT unnamed $DATA attribute (0x80).
        let (mft_runs, mft_real_size) = match bootstrap
            .resolve_attribute(image, &rec0, 0, NTFS_ATTR_DATA, None, Some(""))
            .ok()?
            .0
        {
            NtfsDataSource::NonResident {
                runs, real_size, ..
            } if !runs.is_empty() => (runs, real_size),
            _ => return None,
        };

        let mut mft_run_starts = Vec::with_capacity(mft_runs.len());
        let mut acc = 0u64;
        for run in &mft_runs {
            mft_run_starts.push(acc);
            acc = acc.saturating_add(run.clusters.saturating_mul(cluster_size));
        }
        let mft_total_bytes = if mft_real_size > 0 {
            mft_real_size.min(acc)
        } else {
            acc
        };

        Some(Self {
            fs_offset,
            bytes_per_sector,
            cluster_size,
            total_clusters,
            mft_record_size,
            mft_runs,
            mft_run_starts,
            mft_total_bytes,
        })
    }

    fn read_mft_record(&self, image: &DiskImageBackend, meta_addr: u64) -> Option<MftRecordBuf> {
        let byte_off = meta_addr.checked_mul(self.mft_record_size as u64)?;
        if self.mft_record_size == 1024 {
            let mut buf = [0u8; 1024];
            self.read_mft_bytes(image, byte_off, &mut buf)?;
            apply_usa_fixup(&mut buf, self.bytes_per_sector)?;
            Some(MftRecordBuf::Inline(buf))
        } else {
            let mut buf = vec![0u8; self.mft_record_size];
            self.read_mft_bytes(image, byte_off, &mut buf)?;
            apply_usa_fixup(&mut buf, self.bytes_per_sector)?;
            Some(MftRecordBuf::Heap(buf))
        }
    }

    fn read_from_runs(
        &self,
        image: &DiskImageBackend,
        runs: &[DataRun],
        mut logical_off: u64,
        mut out: &mut [u8],
    ) -> Option<()> {
        let mut run_logical_start = 0u64;
        for run in runs {
            if out.is_empty() {
                return Some(());
            }
            let run_bytes = run.clusters.checked_mul(self.cluster_size)?;
            let run_logical_end = run_logical_start.checked_add(run_bytes)?;
            if logical_off < run_logical_end {
                let offset_in_run = logical_off - run_logical_start;
                let avail = (run_logical_end - logical_off).min(out.len() as u64) as usize;
                match run.lcn {
                    Some(lcn) => {
                        let disk_off = self
                            .fs_offset
                            .checked_add(lcn.checked_mul(self.cluster_size)?)?
                            .checked_add(offset_in_run)?;
                        image.read_exact(disk_off, &mut out[..avail]).ok()?;
                    }
                    None => {
                        out[..avail].fill(0);
                    }
                }
                logical_off += avail as u64;
                let (_, rest) = out.split_at_mut(avail);
                out = rest;
            }
            run_logical_start = run_logical_end;
        }
        if out.is_empty() { Some(()) } else { None }
    }

    fn resolve_attribute(
        &self,
        image: &DiskImageBackend,
        base_record: &[u8],
        base_meta_addr: u64,
        target_type: u32,
        target_id: Option<u16>,
        expected_stream_name: Option<&str>,
    ) -> Result<(NtfsDataSource, bool), ResolveFailure> {
        // First check inline attributes in the base MFT record.
        let mut attr_list_bytes: Option<Vec<u8>> = None;
        for attr in iter_attributes(base_record) {
            if attr.attr_type == NTFS_ATTR_ATTRIBUTE_LIST {
                attr_list_bytes = self.read_attribute_bytes(image, &attr);
            }
            if attr.attr_type == target_type
                && match target_id {
                    Some(id) => attr.attr_id == id,
                    None => attr.name.is_empty(),
                }
            {
                if attr.flags & NTFS_FLAG_ENCRYPTED != 0 {
                    return Err(ResolveFailure::Encrypted);
                }
                if !attr.non_resident {
                    // Resident NTFS attributes are never LZNT1-compressed even
                    // when the stream inherits `NTFS_FLAG_COMPRESSED`.
                    let data = attr.resident_data.ok_or(ResolveFailure::NotFound)?.to_vec();
                    return Ok((NtfsDataSource::Resident(data), false));
                }
                let is_compressed = attr.flags & NTFS_FLAG_COMPRESSED != 0;
                // If highest_vcn covers the full allocated size and lowest_vcn == 0,
                // this single inline attribute has all runs (99.9% of files).
                let total_clusters = attr.allocated_size.div_ceil(self.cluster_size);
                let covers_all = attr.lowest_vcn == 0
                    && (total_clusters == 0
                        || attr.highest_vcn.saturating_add(1) >= total_clusters);
                if covers_all {
                    let runs = decode_runlist(attr.runlist.ok_or(ResolveFailure::NotFound)?)
                        .ok_or(ResolveFailure::NotFound)?;
                    if is_compressed {
                        if attr.compression_unit == 0
                            || attr.compression_unit > MAX_LZNT1_COMPRESSION_UNIT_LOG2
                        {
                            return Err(ResolveFailure::CompressedUnsupported);
                        }
                        return Ok((
                            NtfsDataSource::Compressed {
                                runs,
                                compression_unit: attr.compression_unit,
                                real_size: attr.real_size,
                                initialized_size: attr.initialized_size,
                            },
                            false,
                        ));
                    }
                    return Ok((
                        NtfsDataSource::NonResident {
                            runs,
                            real_size: attr.real_size,
                            allocated_size: attr.allocated_size,
                            initialized_size: attr.initialized_size,
                        },
                        false,
                    ));
                }
            }
        }

        // Fragmented / multi-extent / hard-linked attribute: resolve via $ATTRIBUTE_LIST (0x20).
        let list_bytes = attr_list_bytes.ok_or(ResolveFailure::NotFound)?;
        let entries = parse_attribute_list(&list_bytes).ok_or(ResolveFailure::NotFound)?;

        // Identify the stream's name from the base extent (starting_vcn == 0).
        //
        // Sleuth Kit (`ntfs_proc_attrlist`) synthesizes sequential `attr_id` values
        // across extension MFT records when an extension record's on-disk `attr_id`
        // collides with attributes in the base record (e.g. `WindowsApps` / `WinSxS`
        // files with many hard links: NTFS has `128-4` in an extension record while
        // `tsk_files.attr_id` stores `21`). When an exact `attr_id` match is absent,
        // fall back to an unambiguous stream-name match (default unnamed `$DATA` or
        // exact named ADS) so we still verify `expected_size` before serving bytes.
        let base_entry = entries
            .iter()
            .find(|e| {
                e.attr_type == target_type
                    && e.starting_vcn == 0
                    && match target_id {
                        Some(id) => e.attr_id == id,
                        None => e.name.is_empty(),
                    }
            })
            .or_else(|| {
                let mut candidates = entries.iter().filter(|e| {
                    if e.attr_type != target_type || e.starting_vcn != 0 {
                        return false;
                    }
                    match expected_stream_name {
                        Some("") => e.name.is_empty(),
                        Some(name) => utf16le_eq_ignore_ascii_case(&e.name, name),
                        None => e.name.is_empty(),
                    }
                });
                let first = candidates.next()?;
                if candidates.next().is_some() {
                    return None;
                }
                // When the caller did not supply a stream name, only accept the
                // unnamed stream if there is no competing named stream of the same
                // attribute type (prevents misidentifying an ADS).
                if expected_stream_name.is_none()
                    && entries
                        .iter()
                        .filter(|e| e.attr_type == target_type && e.starting_vcn == 0)
                        .count()
                        != 1
                {
                    return None;
                }
                Some(first)
            })
            .ok_or(ResolveFailure::NotFound)?;
        let stream_name = base_entry.name.clone();

        let mut matching: Vec<&AttrListEntry> = entries
            .iter()
            .filter(|e| e.attr_type == target_type && e.name == stream_name)
            .collect();
        matching.sort_by_key(|e| e.starting_vcn);

        let mut all_runs: Vec<DataRun> = Vec::new();
        let mut expected_vcn = 0u64;
        let mut real_size = 0u64;
        let mut allocated_size = 0u64;
        let mut initialized_size = 0u64;
        let mut is_compressed = false;
        let mut compression_unit = 0u16;
        let mut base_meta_seen = false;
        let mut ext_cache: HashMap<u64, MftRecordBuf> = HashMap::new();

        for entry in matching {
            let rec_buf: &[u8] = if entry.ext_mft_addr == 0 || entry.ext_mft_addr == base_meta_addr
            {
                base_record
            } else {
                if !ext_cache.contains_key(&entry.ext_mft_addr) {
                    let loaded = self
                        .read_mft_record(image, entry.ext_mft_addr)
                        .ok_or(ResolveFailure::NotFound)?;
                    ext_cache.insert(entry.ext_mft_addr, loaded);
                }
                ext_cache
                    .get(&entry.ext_mft_addr)
                    .ok_or(ResolveFailure::NotFound)?
                    .as_ref()
            };
            let attr = iter_attributes(rec_buf)
                .into_iter()
                .find(|a| {
                    a.attr_type == target_type
                        && a.attr_id == entry.attr_id
                        && a.name == stream_name
                        && (!a.non_resident || a.lowest_vcn == entry.starting_vcn)
                })
                .ok_or(ResolveFailure::NotFound)?;
            if attr.flags & NTFS_FLAG_ENCRYPTED != 0 {
                return Err(ResolveFailure::Encrypted);
            }
            if !attr.non_resident {
                let data = attr.resident_data.ok_or(ResolveFailure::NotFound)?.to_vec();
                return Ok((NtfsDataSource::Resident(data), true));
            }
            let extent_compressed = attr.flags & NTFS_FLAG_COMPRESSED != 0;
            if attr.lowest_vcn != expected_vcn {
                return Err(ResolveFailure::NotFound);
            }
            if attr.lowest_vcn == 0 {
                real_size = attr.real_size;
                allocated_size = attr.allocated_size;
                initialized_size = attr.initialized_size;
                is_compressed = extent_compressed;
                compression_unit = attr.compression_unit;
                base_meta_seen = true;
            }
            let runs = decode_runlist(attr.runlist.ok_or(ResolveFailure::NotFound)?)
                .ok_or(ResolveFailure::NotFound)?;
            let extent_clusters: u64 = runs.iter().map(|r| r.clusters).sum();
            expected_vcn = expected_vcn
                .checked_add(extent_clusters)
                .ok_or(ResolveFailure::NotFound)?;
            all_runs.extend(runs);
        }

        if !base_meta_seen {
            return Err(ResolveFailure::NotFound);
        }
        if is_compressed {
            if compression_unit == 0 || compression_unit > MAX_LZNT1_COMPRESSION_UNIT_LOG2 {
                return Err(ResolveFailure::CompressedUnsupported);
            }
            return Ok((
                NtfsDataSource::Compressed {
                    runs: all_runs,
                    compression_unit,
                    real_size,
                    initialized_size,
                },
                true,
            ));
        }
        Ok((
            NtfsDataSource::NonResident {
                runs: all_runs,
                real_size,
                allocated_size,
                initialized_size,
            },
            true,
        ))
    }

    fn read_attribute_bytes(&self, image: &DiskImageBackend, attr: &NtfsAttr<'_>) -> Option<Vec<u8>> {
        if attr.flags & NTFS_FLAG_ENCRYPTED != 0 {
            return None;
        }
        if !attr.non_resident {
            return Some(attr.resident_data?.to_vec());
        }
        if attr.flags & NTFS_FLAG_COMPRESSED != 0 {
            return None;
        }
        // Guard against absurdly huge attribute lists (> 4 MiB).
        if attr.real_size > 4 * 1024 * 1024 {
            return None;
        }
        let runs = decode_runlist(attr.runlist?)?;
        let mut buf = vec![0u8; attr.real_size as usize];
        self.read_from_runs(image, &runs, 0, &mut buf)?;
        Some(buf)
    }

    /// Streams `[start_offset .. start_offset + read_len]` of an NTFS file or
    /// slack space into `writer`, validating exact size invariants against
    /// the catalog's `expected_size` and `output_prefix_bytes`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stream_file_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        attr_type: u32,
        attr_id: Option<u16>,
        expected_stream_name: Option<&str>,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        slice_offset: u64,
        slice_len: u64,
        writer: &mut W,
    ) -> io::Result<SliceOutcome> {
        let Some(record) = self.read_mft_record(image, meta_addr) else {
            return Ok(SliceOutcome::FallbackMftRead);
        };
        if record.len() < 24 {
            return Ok(SliceOutcome::FallbackMftRead);
        }
        let record_flags = u16::from_le_bytes([record[22], record[23]]);
        if recover_deleted && (record_flags & 0x0001) != 0 {
            // Fail closed to `icat -r` if the MFT slot is allocated/reused.
            return Ok(SliceOutcome::FallbackDeleted);
        }
        let (source, via_attrlist) = match self.resolve_attribute(
            image,
            &record,
            meta_addr,
            attr_type,
            attr_id,
            expected_stream_name,
        ) {
            Ok(resolved) => resolved,
            Err(ResolveFailure::Encrypted) => return Ok(SliceOutcome::FallbackEncrypted),
            Err(ResolveFailure::CompressedUnsupported) => {
                return Ok(SliceOutcome::FallbackCompressed);
            }
            Err(ResolveFailure::NotFound) => return Ok(SliceOutcome::FallbackAttrMissing),
        };
        let stream_start = match output_prefix_bytes.checked_add(slice_offset) {
            Some(v) => v,
            None => return Ok(SliceOutcome::FallbackSizeOrSparse),
        };
        match source {
            NtfsDataSource::Resident(data) => {
                if slack {
                    // Resident NTFS attributes have no cluster slack; fall back to TSK.
                    return Ok(SliceOutcome::FallbackSizeOrSparse);
                }
                if data.len() as u64 != expected_size {
                    return Ok(SliceOutcome::FallbackSizeOrSparse);
                }
                let start = usize::try_from(stream_start).ok();
                let end = stream_start
                    .checked_add(slice_len)
                    .and_then(|v| usize::try_from(v).ok());
                let (Some(start), Some(end)) = (start, end) else {
                    return Ok(SliceOutcome::FallbackSizeOrSparse);
                };
                if end > data.len() {
                    return Ok(SliceOutcome::FallbackSizeOrSparse);
                }
                writer.write_all(&data[start..end])?;
                Ok(SliceOutcome::Hit {
                    via_attrlist,
                    via_lznt1: false,
                })
            }
            NtfsDataSource::NonResident {
                runs,
                real_size,
                allocated_size,
                initialized_size,
            } => {
                if slack {
                    // Verify slack geometry matches catalog's base_file_size and slack size.
                    // TSK defines slack as either `allocated_size - real_size` or
                    // `round_up(real_size, cluster_size) - real_size` for preallocated/sparse files.
                    let cluster_rounded = real_size
                        .div_ceil(self.cluster_size)
                        .saturating_mul(self.cluster_size);
                    let valid_slack = (allocated_size >= real_size
                        && allocated_size - real_size == expected_size)
                        || (cluster_rounded >= real_size
                            && cluster_rounded - real_size == expected_size);
                    if output_prefix_bytes != real_size || !valid_slack {
                        return Ok(SliceOutcome::FallbackSizeOrSparse);
                    }
                } else if real_size != expected_size {
                    return Ok(SliceOutcome::FallbackSizeOrSparse);
                }
                let total_run_bytes: u64 = runs
                    .iter()
                    .try_fold(0u64, |acc, r| {
                        acc.checked_add(r.clusters.checked_mul(self.cluster_size)?)
                    })
                    .unwrap_or(0);
                let Some(stream_end) = stream_start.checked_add(slice_len) else {
                    return Ok(SliceOutcome::FallbackSizeOrSparse);
                };
                let max_readable_end = total_run_bytes.max(allocated_size).max(real_size);
                if stream_end > max_readable_end {
                    return Ok(SliceOutcome::FallbackSizeOrSparse);
                }
                let mut remaining = slice_len;
                let mut cursor = stream_start;
                let mut stack_buf = [0u8; 8192];
                let mut heap_buf = if slice_len > stack_buf.len() as u64 {
                    vec![0u8; STREAM_BUF_BYTES.min(slice_len as usize)]
                } else {
                    Vec::new()
                };
                let buf: &mut [u8] = if heap_buf.is_empty() {
                    &mut stack_buf
                } else {
                    &mut heap_buf
                };
                while remaining > 0 {
                    let take = (remaining as usize).min(buf.len());
                    let zero_floor = if slack {
                        total_run_bytes
                    } else {
                        initialized_size.min(total_run_bytes)
                    };
                    if cursor >= zero_floor {
                        buf[..take].fill(0);
                    } else if cursor.saturating_add(take as u64) > zero_floor {
                        let init_part = (zero_floor - cursor) as usize;
                        if self
                            .read_from_runs(image, &runs, cursor, &mut buf[..init_part])
                            .is_none()
                        {
                            return Ok(SliceOutcome::FallbackSizeOrSparse);
                        }
                        buf[init_part..take].fill(0);
                    } else if self
                        .read_from_runs(image, &runs, cursor, &mut buf[..take])
                        .is_none()
                    {
                        return Ok(SliceOutcome::FallbackSizeOrSparse);
                    }
                    writer.write_all(&buf[..take])?;
                    cursor += take as u64;
                    remaining -= take as u64;
                }
                Ok(SliceOutcome::Hit {
                    via_attrlist,
                    via_lznt1: false,
                })
            }
            NtfsDataSource::Compressed {
                runs,
                compression_unit,
                real_size,
                initialized_size,
            } => {
                if slack || real_size != expected_size {
                    return Ok(SliceOutcome::FallbackCompressed);
                }
                let Some(stream_end) = stream_start.checked_add(slice_len) else {
                    return Ok(SliceOutcome::FallbackCompressed);
                };
                if stream_end > real_size {
                    return Ok(SliceOutcome::FallbackCompressed);
                }
                match self.stream_compressed_slice(
                    image,
                    &runs,
                    compression_unit,
                    initialized_size,
                    stream_start,
                    slice_len,
                    writer,
                )? {
                    Some(()) => Ok(SliceOutcome::Hit {
                        via_attrlist,
                        via_lznt1: true,
                    }),
                    None => Ok(SliceOutcome::FallbackCompressed),
                }
            }
        }
    }

    /// Streams a byte slice of an NTFS LZNT1-compressed non-resident attribute.
    /// Returns `Ok(None)` (fail-closed fallback to `icat`) on any non-standard
    /// compression-unit run layout or malformed LZNT1 stream.
    #[allow(clippy::too_many_arguments)]
    fn stream_compressed_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        runs: &[DataRun],
        compression_unit: u16,
        initialized_size: u64,
        slice_start: u64,
        slice_len: u64,
        writer: &mut W,
    ) -> io::Result<Option<()>> {
        if slice_len == 0 {
            return Ok(Some(()));
        }
        let cu_clusters = 1u64.checked_shl(compression_unit as u32).unwrap_or(0);
        if cu_clusters == 0 {
            return Ok(None);
        }
        let Some(cu_bytes_u64) = cu_clusters.checked_mul(self.cluster_size) else {
            return Ok(None);
        };
        let Ok(cu_bytes) = usize::try_from(cu_bytes_u64) else {
            return Ok(None);
        };
        if cu_bytes == 0 || cu_bytes > MAX_LZNT1_UNIT_BYTES {
            return Ok(None);
        }
        let slice_end = match slice_start.checked_add(slice_len) {
            Some(v) => v,
            None => return Ok(None),
        };

        // Walk runs aligned to compression-unit boundaries.
        let mut run_idx = 0usize;
        let mut run_cluster_off = 0u64;
        let mut cu_logical_start = 0u64;
        let mut cu_buf = vec![0u8; cu_bytes];
        let mut raw_buf = Vec::<u8>::new();

        while cu_logical_start < slice_end {
            let cu_logical_end = match cu_logical_start.checked_add(cu_bytes_u64) {
                Some(v) => v,
                None => return Ok(None),
            };
            let need_output = cu_logical_end > slice_start;

            // Collect cluster segments belonging to this compression unit.
            let mut allocated_runs: Vec<(u64, u64)> = Vec::new();
            let mut cu_pos = 0u64;
            let mut seen_sparse = false;
            let mut allocated_clusters = 0u64;

            while cu_pos < cu_clusters {
                if run_idx >= runs.len() {
                    // Implicit sparse tail at end of runlist.
                    break;
                }
                let run = &runs[run_idx];
                let run_rem = run.clusters.saturating_sub(run_cluster_off);
                let take = (cu_clusters - cu_pos).min(run_rem);
                match run.lcn {
                    Some(lcn) => {
                        if seen_sparse {
                            // Standard NTFS LZNT1 never places allocated clusters after
                            // sparse padding within the same compression unit.
                            return Ok(None);
                        }
                        if need_output {
                            let start_lcn = match lcn.checked_add(run_cluster_off) {
                                Some(v) => v,
                                None => return Ok(None),
                            };
                            allocated_runs.push((start_lcn, take));
                        }
                        allocated_clusters += take;
                    }
                    None => {
                        seen_sparse = true;
                    }
                }
                cu_pos += take;
                run_cluster_off += take;
                if run_cluster_off >= run.clusters {
                    run_idx += 1;
                    run_cluster_off = 0;
                }
            }

            if need_output {
                if cu_logical_start >= initialized_size || allocated_clusters == 0 {
                    cu_buf.fill(0);
                } else if allocated_clusters == cu_clusters {
                    // Uncompressed full compression unit: read raw clusters directly.
                    let mut dst_off = 0usize;
                    for &(start_lcn, count) in &allocated_runs {
                        let byte_len = match count.checked_mul(self.cluster_size) {
                            Some(v) => v as usize,
                            None => return Ok(None),
                        };
                        let Some(disk_off) = start_lcn
                            .checked_mul(self.cluster_size)
                            .and_then(|o| self.fs_offset.checked_add(o))
                        else {
                            return Ok(None);
                        };
                        if image
                            .read_exact(disk_off, &mut cu_buf[dst_off..dst_off + byte_len])
                            .is_err()
                        {
                            return Ok(None);
                        }
                        dst_off += byte_len;
                    }
                } else {
                    // Compressed unit: read `allocated_clusters` raw compressed bytes and
                    // decompress LZNT1 chunks into `cu_buf`.
                    let raw_len = match allocated_clusters.checked_mul(self.cluster_size) {
                        Some(v) => v as usize,
                        None => return Ok(None),
                    };
                    raw_buf.resize(raw_len, 0);
                    let mut dst_off = 0usize;
                    for &(start_lcn, count) in &allocated_runs {
                        let byte_len = match count.checked_mul(self.cluster_size) {
                            Some(v) => v as usize,
                            None => return Ok(None),
                        };
                        let Some(disk_off) = start_lcn
                            .checked_mul(self.cluster_size)
                            .and_then(|o| self.fs_offset.checked_add(o))
                        else {
                            return Ok(None);
                        };
                        if image
                            .read_exact(disk_off, &mut raw_buf[dst_off..dst_off + byte_len])
                            .is_err()
                        {
                            return Ok(None);
                        }
                        dst_off += byte_len;
                    }
                    if decompress_lznt1_unit(&raw_buf, &mut cu_buf).is_none() {
                        return Ok(None);
                    }
                }

                // Zero any bytes past `initialized_size` inside this CU.
                if cu_logical_end > initialized_size && cu_logical_start < initialized_size {
                    let valid = (initialized_size - cu_logical_start) as usize;
                    cu_buf[valid..].fill(0);
                }

                let out_start = slice_start.saturating_sub(cu_logical_start) as usize;
                let out_end = slice_end.min(cu_logical_end).saturating_sub(cu_logical_start) as usize;
                writer.write_all(&cu_buf[out_start..out_end])?;
            }

            cu_logical_start = cu_logical_end;
        }
        Ok(Some(()))
    }
}

/// Decompress one NTFS LZNT1 compression unit (`compressed`) into `out`,
/// zero-filling any trailing bytes after the `0x0000` end-of-unit marker.
/// Returns `None` on any malformed header or out-of-bounds back-reference.
fn decompress_lznt1_unit(compressed: &[u8], out: &mut [u8]) -> Option<()> {
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    while out_pos < out.len() {
        if in_pos + 2 > compressed.len() {
            out[out_pos..].fill(0);
            return Some(());
        }
        let header = u16::from_le_bytes([compressed[in_pos], compressed[in_pos + 1]]);
        in_pos += 2;
        if header == 0 {
            out[out_pos..].fill(0);
            return Some(());
        }
        // Standard NTFS LZNT1 4 KiB chunks carry signature 0x3000 in bits 12..14.
        if (header & 0x7000) != 0x3000 {
            return None;
        }
        let chunk_in_len = ((header & 0x0FFF) as usize) + 1;
        let is_compressed = (header & 0x8000) != 0;
        if in_pos + chunk_in_len > compressed.len() {
            return None;
        }
        let chunk_end = in_pos + chunk_in_len;
        let chunk_out_start = out_pos;
        let chunk_out_limit = (chunk_out_start + LZNT1_CHUNK_MAX_BYTES).min(out.len());

        if !is_compressed {
            if chunk_in_len > chunk_out_limit - chunk_out_start {
                return None;
            }
            out[out_pos..out_pos + chunk_in_len]
                .copy_from_slice(&compressed[in_pos..chunk_end]);
            out_pos += chunk_in_len;
            in_pos = chunk_end;
            continue;
        }

        while in_pos < chunk_end {
            let flags = compressed[in_pos];
            in_pos += 1;
            for bit in 0..8u8 {
                if in_pos >= chunk_end {
                    break;
                }
                if (flags & (1u8 << bit)) == 0 {
                    if out_pos >= chunk_out_limit {
                        return None;
                    }
                    out[out_pos] = compressed[in_pos];
                    in_pos += 1;
                    out_pos += 1;
                } else {
                    if in_pos + 2 > chunk_end {
                        return None;
                    }
                    let token = u16::from_le_bytes([compressed[in_pos], compressed[in_pos + 1]]);
                    in_pos += 2;
                    let rel_pos = out_pos - chunk_out_start;
                    if rel_pos == 0 {
                        return None;
                    }
                    // Dynamic LZNT1 split: displacement bits = max(4, ceil(log2(rel_pos))).
                    let mut disp_bits = 4u32;
                    let mut threshold = 16usize;
                    while rel_pos > threshold && disp_bits < 12 {
                        disp_bits += 1;
                        threshold <<= 1;
                    }
                    let len_bits = 16 - disp_bits;
                    let len_mask = (1u16 << len_bits) - 1;
                    let match_len = ((token & len_mask) as usize) + 3;
                    let match_disp = ((token >> len_bits) as usize) + 1;
                    if match_disp > rel_pos || out_pos + match_len > chunk_out_limit {
                        return None;
                    }
                    for _ in 0..match_len {
                        let b = out[out_pos - match_disp];
                        out[out_pos] = b;
                        out_pos += 1;
                    }
                }
            }
        }
        in_pos = chunk_end;
        // If another chunk follows inside the same CU, pad any short chunk to 4 KiB
        // (matching NTFS's 4 KiB compression chunk stride).
        if in_pos + 2 <= compressed.len()
            && u16::from_le_bytes([compressed[in_pos], compressed[in_pos + 1]]) != 0
            && out_pos < chunk_out_limit
        {
            out[out_pos..chunk_out_limit].fill(0);
            out_pos = chunk_out_limit;
        }
    }
    Some(())
}

fn utf16le_eq_ignore_ascii_case(utf16le: &[u8], ascii_or_utf8: &str) -> bool {
    if utf16le.len() % 2 != 0 {
        return false;
    }
    let mut utf16_iter = utf16le
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
    let mut expected_iter = ascii_or_utf8.encode_utf16();
    loop {
        match (utf16_iter.next(), expected_iter.next()) {
            (None, None) => return true,
            (Some(a), Some(b)) => {
                let ca = if a <= 0x7F {
                    (a as u8).to_ascii_lowercase() as u16
                } else {
                    a
                };
                let cb = if b <= 0x7F {
                    (b as u8).to_ascii_lowercase() as u16
                } else {
                    b
                };
                if ca != cb {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

struct NtfsAttr<'a> {
    attr_type: u32,
    non_resident: bool,
    flags: u16,
    attr_id: u16,
    name: &'a [u8],
    resident_data: Option<&'a [u8]>,
    lowest_vcn: u64,
    highest_vcn: u64,
    compression_unit: u16,
    runlist: Option<&'a [u8]>,
    allocated_size: u64,
    real_size: u64,
    initialized_size: u64,
}

fn iter_attributes(record: &[u8]) -> Vec<NtfsAttr<'_>> {
    let mut out = Vec::new();
    if record.len() < 48 || &record[..4] != b"FILE" {
        return out;
    }
    let first_attr = u16::from_le_bytes(record[20..22].try_into().unwrap()) as usize;
    let used_size = (u32::from_le_bytes(record[24..28].try_into().unwrap()) as usize)
        .min(record.len());
    let mut pos = first_attr;
    while pos + 16 <= used_size {
        let attr_type = u32::from_le_bytes(record[pos..pos + 4].try_into().unwrap());
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(record[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if attr_len < 16 || pos + attr_len > used_size {
            break;
        }
        let non_resident = record[pos + 8] != 0;
        let name_len = record[pos + 9] as usize;
        let name_off = u16::from_le_bytes(record[pos + 10..pos + 12].try_into().unwrap()) as usize;
        let flags = u16::from_le_bytes(record[pos + 12..pos + 14].try_into().unwrap());
        let attr_id = u16::from_le_bytes(record[pos + 14..pos + 16].try_into().unwrap());
        let name_bytes = name_len.saturating_mul(2);
        let name = if name_bytes > 0 && name_off + name_bytes <= attr_len {
            &record[pos + name_off..pos + name_off + name_bytes]
        } else {
            &[]
        };

        if !non_resident {
            if attr_len >= 24 {
                let val_len =
                    u32::from_le_bytes(record[pos + 16..pos + 20].try_into().unwrap()) as usize;
                let val_off =
                    u16::from_le_bytes(record[pos + 20..pos + 22].try_into().unwrap()) as usize;
                let resident_data = (val_off + val_len <= attr_len)
                    .then(|| &record[pos + val_off..pos + val_off + val_len]);
                out.push(NtfsAttr {
                    attr_type,
                    non_resident: false,
                    flags,
                    attr_id,
                    name,
                    resident_data,
                    lowest_vcn: 0,
                    highest_vcn: 0,
                    compression_unit: 0,
                    runlist: None,
                    allocated_size: 0,
                    real_size: val_len as u64,
                    initialized_size: val_len as u64,
                });
            }
        } else if attr_len >= 64 {
            let lowest_vcn = u64::from_le_bytes(record[pos + 16..pos + 24].try_into().unwrap());
            let highest_vcn = u64::from_le_bytes(record[pos + 24..pos + 32].try_into().unwrap());
            let runlist_off =
                u16::from_le_bytes(record[pos + 32..pos + 34].try_into().unwrap()) as usize;
            let compression_unit =
                u16::from_le_bytes(record[pos + 34..pos + 36].try_into().unwrap());
            let allocated_size =
                u64::from_le_bytes(record[pos + 40..pos + 48].try_into().unwrap());
            let real_size = u64::from_le_bytes(record[pos + 48..pos + 56].try_into().unwrap());
            let initialized_size =
                u64::from_le_bytes(record[pos + 56..pos + 64].try_into().unwrap());
            let runlist = (runlist_off <= attr_len).then(|| &record[pos + runlist_off..pos + attr_len]);
            out.push(NtfsAttr {
                attr_type,
                non_resident: true,
                flags,
                attr_id,
                name,
                resident_data: None,
                lowest_vcn,
                highest_vcn,
                compression_unit,
                runlist,
                allocated_size,
                real_size,
                initialized_size,
            });
        }
        pos += attr_len;
    }
    out
}

struct AttrListEntry {
    attr_type: u32,
    starting_vcn: u64,
    ext_mft_addr: u64,
    attr_id: u16,
    name: Vec<u8>,
}

fn parse_attribute_list(bytes: &[u8]) -> Option<Vec<AttrListEntry>> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= bytes.len() {
        let attr_type = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?);
        let rec_len = u16::from_le_bytes(bytes[pos + 4..pos + 6].try_into().ok()?) as usize;
        if rec_len < 26 || pos + rec_len > bytes.len() {
            return None;
        }
        let name_len = bytes[pos + 6] as usize;
        let name_off = bytes[pos + 7] as usize;
        let starting_vcn = u64::from_le_bytes(bytes[pos + 8..pos + 16].try_into().ok()?);
        let file_ref = u64::from_le_bytes(bytes[pos + 16..pos + 24].try_into().ok()?);
        let ext_mft_addr = file_ref & 0x0000_FFFF_FFFF_FFFF;
        let attr_id = u16::from_le_bytes(bytes[pos + 24..pos + 26].try_into().ok()?);
        let name_bytes = name_len.saturating_mul(2);
        let name = if name_bytes > 0 && name_off + name_bytes <= rec_len {
            bytes[pos + name_off..pos + name_off + name_bytes].to_vec()
        } else {
            Vec::new()
        };
        entries.push(AttrListEntry {
            attr_type,
            starting_vcn,
            ext_mft_addr,
            attr_id,
            name,
        });
        pos += rec_len;
    }
    Some(entries)
}

fn apply_usa_fixup(record: &mut [u8], bytes_per_sector: usize) -> Option<()> {
    if record.len() < 48 || &record[..4] != b"FILE" {
        return None;
    }
    let usa_offset = u16::from_le_bytes(record[4..6].try_into().ok()?) as usize;
    let usa_count = u16::from_le_bytes(record[6..8].try_into().ok()?) as usize;
    if usa_count < 2 || usa_offset + usa_count * 2 > record.len() {
        return None;
    }
    let usn = [record[usa_offset], record[usa_offset + 1]];
    for sector in 1..usa_count {
        let sector_end = sector.checked_mul(bytes_per_sector)?;
        if sector_end > record.len() || sector_end < 2 {
            return None;
        }
        let fix_pos = sector_end - 2;
        if record[fix_pos] != usn[0] || record[fix_pos + 1] != usn[1] {
            return None;
        }
        let repl_off = usa_offset + sector * 2;
        record[fix_pos] = record[repl_off];
        record[fix_pos + 1] = record[repl_off + 1];
    }
    Some(())
}

fn decode_runlist(slice: &[u8]) -> Option<Vec<DataRun>> {
    let mut runs = Vec::new();
    let mut idx = 0usize;
    let mut prev_lcn: i64 = 0;
    while idx < slice.len() {
        let header = slice[idx];
        idx += 1;
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0f) as usize;
        let off_size = (header >> 4) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 || idx + len_size + off_size > slice.len()
        {
            return None;
        }
        let mut clusters = 0u64;
        for b in 0..len_size {
            clusters |= (slice[idx + b] as u64) << (b * 8);
        }
        idx += len_size;
        if clusters == 0 {
            return None;
        }
        let lcn = if off_size == 0 {
            None
        } else {
            let mut delta_bytes = [0u8; 8];
            let negative = (slice[idx + off_size - 1] & 0x80) != 0;
            if negative {
                delta_bytes.fill(0xff);
            }
            delta_bytes[..off_size].copy_from_slice(&slice[idx..idx + off_size]);
            idx += off_size;
            let delta = i64::from_le_bytes(delta_bytes);
            prev_lcn = prev_lcn.checked_add(delta)?;
            if prev_lcn < 0 {
                return None;
            }
            Some(prev_lcn as u64)
        };
        runs.push(DataRun { lcn, clusters });
    }
    Some(runs)
}

fn parse_tsk_address(address: &str) -> Option<(u64, u32, Option<u16>)> {
    let mut parts = address.split('-');
    let meta_addr = parts.next()?.parse::<u64>().ok()?;
    let Some(attr_type_str) = parts.next() else {
        return Some((meta_addr, NTFS_ATTR_DATA, None));
    };
    let attr_type = attr_type_str.parse::<u32>().ok()?;
    let attr_id = match parts.next() {
        Some(id_str) => Some(id_str.parse::<u16>().ok()?),
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((meta_addr, attr_type, attr_id))
}

pub(crate) struct OpenedImage {
    backend: DiskImageBackend,
    /// Parsed pure-Rust volumes (NTFS, ext2/3/4, FAT, exFAT, ISO 9660) keyed by `fs_offset`.
    volumes: RwLock<HashMap<u64, Option<Arc<crate::image_content::native_fs::DirectVolume>>>>,
}

impl OpenedImage {
    pub(crate) fn read_exact(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.backend.read_exact(offset, buf)
    }

    pub(crate) fn volume(
        &self,
        fs_offset: u64,
    ) -> Option<Arc<crate::image_content::native_fs::DirectVolume>> {
        if let Ok(guard) = self.volumes.read()
            && let Some(entry) = guard.get(&fs_offset)
        {
            return entry.clone();
        }
        let parsed =
            crate::image_content::native_fs::DirectVolume::open(&self.backend, fs_offset)
                .map(Arc::new);
        if let Ok(mut guard) = self.volumes.write() {
            guard.insert(fs_offset, parsed.clone());
        }
        parsed
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ImageCacheKey {
    segments: Vec<PathBuf>,
    first_len: u64,
    first_mtime: Option<SystemTime>,
}

struct CachedSpec {
    spec: crate::image::DiskImageSpec,
    expires_at: Instant,
}

/// Process-wide bounded cache of open direct disk image readers + resolved image specs.
pub(crate) struct DirectImageCache {
    images: Mutex<VecDeque<(ImageCacheKey, Option<Arc<OpenedImage>>)>>,
    specs: Mutex<HashMap<(String, String), CachedSpec>>,
    stats: DirectImageStats,
}

impl DirectImageCache {
    pub(crate) fn new() -> Self {
        Self {
            images: Mutex::new(VecDeque::with_capacity(MAX_CACHED_IMAGES)),
            specs: Mutex::new(HashMap::new()),
            stats: DirectImageStats::default(),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn stats_snapshot(&self) -> DirectImageStatsSnapshot {
        self.stats.snapshot()
    }

    pub(crate) fn resolve_cached(
        &self,
        data_dir: &Path,
        source: &crate::models::DataSourceRecord,
    ) -> AppResult<crate::image::DiskImageSpec> {
        let key = (source.id.clone(), source.canonical_path.clone());
        let now = Instant::now();
        if let Ok(guard) = self.specs.lock()
            && let Some(entry) = guard.get(&key)
            && entry.expires_at > now
        {
            return Ok(entry.spec.clone());
        }
        let spec = crate::image_representation::resolve(data_dir, source)?;
        if let Ok(mut guard) = self.specs.lock() {
            if guard.len() > 32 {
                guard.retain(|_, v| v.expires_at > now);
            }
            guard.insert(
                key,
                CachedSpec {
                    spec: spec.clone(),
                    expires_at: now + std::time::Duration::from_secs(30),
                },
            );
        }
        Ok(spec)
    }

    pub(crate) fn open_image(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
    ) -> Option<Arc<OpenedImage>> {
        self.get_or_open(segments, image_type)
    }

    fn get_or_open(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
    ) -> Option<Arc<OpenedImage>> {
        let meta = std::fs::metadata(segments.first()?).ok()?;
        let key = ImageCacheKey {
            segments: segments.to_vec(),
            first_len: meta.len(),
            first_mtime: meta.modified().ok(),
        };
        if let Ok(guard) = self.images.lock()
            && let Some((_, entry)) = guard.iter().find(|(k, _)| *k == key)
        {
            return entry.clone();
        }
        let opened = match DiskImageBackend::open(segments, image_type) {
            Ok(Some(backend)) => Some(Arc::new(OpenedImage {
                backend,
                volumes: RwLock::new(HashMap::new()),
            })),
            _ => None,
        };
        if let Ok(mut guard) = self.images.lock() {
            if !guard.iter().any(|(k, _)| *k == key) {
                while guard.len() >= MAX_CACHED_IMAGES {
                    guard.pop_front();
                }
                guard.push_back((key, opened.clone()));
            }
        }
        opened
    }

    /// Streams `[offset .. offset + length]` from an already-opened image and any
    /// supported pure-Rust filesystem volume (NTFS, ext2/3/4, FAT, exFAT, ISO 9660).
    #[allow(clippy::too_many_arguments)]
    fn stream_volume_slice<W: Write>(
        &self,
        opened: &OpenedImage,
        fs_offset: u64,
        address: &str,
        expected_stream_name: Option<&str>,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> AppResult<bool> {
        let Some((meta_addr, attr_type, attr_id)) = parse_tsk_address(address) else {
            self.stats.fallback_bad_addr.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        };
        let Some(vol) = opened.volume(fs_offset) else {
            self.stats
                .fallback_open_ntfs
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        };
        match vol.as_ref() {
            crate::image_content::native_fs::DirectVolume::Ntfs(ntfs) => {
                match ntfs.stream_file_slice(
                    &opened.backend,
                    meta_addr,
                    attr_type,
                    attr_id,
                    expected_stream_name,
                    slack,
                    recover_deleted,
                    output_prefix_bytes,
                    expected_size,
                    offset,
                    length,
                    writer,
                ) {
                    Ok(outcome @ SliceOutcome::Hit { .. }) => {
                        self.stats.record_slice(outcome);
                        Ok(true)
                    }
                    Ok(outcome) => {
                        self.stats.record_slice(outcome);
                        Ok(false)
                    }
                    Err(_) => {
                        self.stats.fallback_io.fetch_add(1, Ordering::Relaxed);
                        Ok(false)
                    }
                }
            }
            non_ntfs => {
                if slack {
                    self.stats
                        .fallback_size_or_sparse
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(false);
                }
                let Some(stream_start) = output_prefix_bytes.checked_add(offset) else {
                    self.stats
                        .fallback_size_or_sparse
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(false);
                };
                match non_ntfs.stream_non_ntfs_slice(
                    &opened.backend,
                    meta_addr,
                    recover_deleted,
                    expected_size,
                    stream_start,
                    length,
                    writer,
                ) {
                    Ok(true) => {
                        self.stats.record_slice(SliceOutcome::Hit {
                            via_attrlist: false,
                            via_lznt1: false,
                        });
                        Ok(true)
                    }
                    Ok(false) => {
                        self.stats
                            .fallback_size_or_sparse
                            .fetch_add(1, Ordering::Relaxed);
                        Ok(false)
                    }
                    Err(_) => {
                        self.stats.fallback_io.fetch_add(1, Ordering::Relaxed);
                        Ok(false)
                    }
                }
            }
        }
    }

    /// Attempts to read `[offset .. offset + length]` directly in-process.
    /// Returns `Ok(Some(bytes))` on hit, `Ok(None)` if unsupported.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_read_range(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        fs_offset: u64,
        address: &str,
        expected_stream_name: Option<&str>,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        offset: u64,
        length: usize,
    ) -> AppResult<Option<Vec<u8>>> {
        let Some(opened) = self.get_or_open(segments, image_type) else {
            self.stats
                .fallback_open_image
                .fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };
        self.try_read_range_opened(
            &opened,
            fs_offset,
            address,
            expected_stream_name,
            slack,
            recover_deleted,
            output_prefix_bytes,
            expected_size,
            offset,
            length,
        )
    }

    /// Attempts to extract `expected_size` bytes directly into `target` in-process.
    /// Returns `Ok(true)` if extracted cleanly, `Ok(false)` if unsupported.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_extract_to(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        fs_offset: u64,
        address: &str,
        expected_stream_name: Option<&str>,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        target: &Path,
    ) -> AppResult<bool> {
        let Some(opened) = self.get_or_open(segments, image_type) else {
            self.stats
                .fallback_open_image
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        };
        self.try_extract_to_opened(
            &opened,
            fs_offset,
            address,
            expected_stream_name,
            slack,
            recover_deleted,
            output_prefix_bytes,
            expected_size,
            target,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_read_range_opened(
        &self,
        opened: &OpenedImage,
        fs_offset: u64,
        address: &str,
        expected_stream_name: Option<&str>,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        offset: u64,
        length: usize,
    ) -> AppResult<Option<Vec<u8>>> {
        let mut out = Vec::with_capacity(length.min(4 * 1024 * 1024));
        let ok = self.stream_volume_slice(
            opened,
            fs_offset,
            address,
            expected_stream_name,
            slack,
            recover_deleted,
            output_prefix_bytes,
            expected_size,
            offset,
            length as u64,
            &mut out,
        )?;
        if ok && out.len() == length {
            Ok(Some(out))
        } else {
            Ok(None)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_extract_to_opened(
        &self,
        opened: &OpenedImage,
        fs_offset: u64,
        address: &str,
        expected_stream_name: Option<&str>,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        target: &Path,
    ) -> AppResult<bool> {
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(AppError::Io)?;
        }
        let mut file = File::create(target).map_err(AppError::Io)?;
        let ok = self.stream_volume_slice(
            opened,
            fs_offset,
            address,
            expected_stream_name,
            slack,
            recover_deleted,
            output_prefix_bytes,
            expected_size,
            0,
            expected_size,
            &mut file,
        )?;
        if ok {
            file.flush().map_err(AppError::Io)?;
            Ok(true)
        } else {
            drop(file);
            let _ = std::fs::remove_file(target);
            Ok(false)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_stream_to_opened<W: Write>(
        &self,
        opened: &OpenedImage,
        fs_offset: u64,
        address: &str,
        expected_stream_name: Option<&str>,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> AppResult<bool> {
        self.stream_volume_slice(
            opened,
            fs_offset,
            address,
            expected_stream_name,
            slack,
            recover_deleted,
            output_prefix_bytes,
            expected_size,
            offset,
            length,
            writer,
        )
    }

    /// Reads raw encrypted NTFS `$DATA` ciphertext (including sector-rounded
    /// padding within allocated clusters) purely in Rust for EFS decryption.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_read_encrypted_raw_slice(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        fs_offset: u64,
        address: &str,
        expected_stream_name: Option<&str>,
        offset: u64,
        length: usize,
    ) -> AppResult<Option<Vec<u8>>> {
        let Some((meta_addr, attr_type, attr_id)) = parse_tsk_address(address) else {
            return Ok(None);
        };
        let Some(opened) = self.get_or_open(segments, image_type) else {
            return Ok(None);
        };
        let Some(vol) = opened.volume(fs_offset) else {
            return Ok(None);
        };
        let crate::image_content::native_fs::DirectVolume::Ntfs(ntfs) = vol.as_ref() else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(length.min(4 * 1024 * 1024));
        match ntfs.stream_encrypted_raw_slice(
            &opened.backend,
            meta_addr,
            attr_type,
            attr_id,
            expected_stream_name,
            offset,
            length as u64,
            &mut out,
        ) {
            Ok(true) if out.len() == length => Ok(Some(out)),
            _ => Ok(None),
        }
    }

    /// Scans an NTFS `$MFT` purely in Rust for EFS candidate records.
    pub(crate) fn scan_mft_efs_candidates(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        fs_offset: u64,
    ) -> Option<(std::collections::HashSet<i64>, i64)> {
        let opened = self.get_or_open(segments, image_type)?;
        let vol = opened.volume(fs_offset)?;
        let crate::image_content::native_fs::DirectVolume::Ntfs(ntfs) = vol.as_ref() else {
            return None;
        };
        ntfs.scan_mft_efs_candidates(&opened.backend)
    }

    /// Inspects one NTFS MFT record purely in Rust for `$DATA` and `$EFS` attributes.
    pub(crate) fn inspect_ntfs_efs_record(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        fs_offset: u64,
        meta_addr: u64,
    ) -> Option<(i64, u64, Option<(i64, u64)>)> {
        let opened = self.get_or_open(segments, image_type)?;
        let vol = opened.volume(fs_offset)?;
        let crate::image_content::native_fs::DirectVolume::Ntfs(ntfs) = vol.as_ref() else {
            return None;
        };
        ntfs.inspect_efs_record(&opened.backend, meta_addr)
    }

    /// Streams `length` bytes starting at `offset` directly into an in-memory
    /// `Write` sink without creating any temporary file on disk.
    /// Returns `Ok(true)` if streamed cleanly, `Ok(false)` if caller should fall back.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_stream_to<W: Write>(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        fs_offset: u64,
        address: &str,
        expected_stream_name: Option<&str>,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> AppResult<bool> {
        let Some(opened) = self.get_or_open(segments, image_type) else {
            self.stats
                .fallback_open_image
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        };
        self.try_stream_to_opened(
            &opened,
            fs_offset,
            address,
            expected_stream_name,
            slack,
            recover_deleted,
            output_prefix_bytes,
            expected_size,
            offset,
            length,
            writer,
        )
    }

    /// Streams a raw byte range `[start_byte .. start_byte + length]` directly
    /// from the open Raw/EWF disk image into `target`, eliminating sequential
    /// `blkcat` process spawns during unallocated space carving.
    pub(crate) fn try_extract_raw_range_to(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        start_byte: u64,
        length: u64,
        target: &Path,
    ) -> AppResult<bool> {
        let Some(opened) = self.get_or_open(segments, image_type) else {
            self.stats
                .fallback_open_image
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        };
        let Some(end_byte) = start_byte.checked_add(length) else {
            return Ok(false);
        };
        if end_byte > opened.backend.len() {
            return Ok(false);
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(AppError::Io)?;
        }
        let mut file = File::create(target).map_err(AppError::Io)?;
        let mut buf = vec![0u8; STREAM_BUF_BYTES.min(length.max(1) as usize)];
        let mut cursor = start_byte;
        let mut remaining = length;
        while remaining > 0 {
            let take = (remaining as usize).min(buf.len());
            if opened.backend.read_exact(cursor, &mut buf[..take]).is_err()
                || file.write_all(&buf[..take]).is_err()
            {
                drop(file);
                let _ = std::fs::remove_file(target);
                self.stats.fallback_io.fetch_add(1, Ordering::Relaxed);
                return Ok(false);
            }
            cursor += take as u64;
            remaining -= take as u64;
        }
        if file.flush().is_err() {
            drop(file);
            let _ = std::fs::remove_file(target);
            self.stats.fallback_io.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        self.stats.direct_hits.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};

    fn write_section(
        out: &mut Vec<u8>,
        sec_type: &[u8],
        body: &[u8],
        has_next: bool,
    ) -> u64 {
        let start = out.len() as u64;
        let size = EWF_SECTION_HEADER_LEN + body.len() as u64;
        let next = if has_next { start + size } else { start };
        let mut desc = [0u8; 76];
        desc[..sec_type.len()].copy_from_slice(sec_type);
        desc[16..24].copy_from_slice(&next.to_le_bytes());
        desc[24..32].copy_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&desc);
        out.extend_from_slice(body);
        start
    }

    fn build_synthetic_ntfs_raw() -> Vec<u8> {
        let cluster_size = 4096usize;
        let total_clusters = 16usize;
        let mut img = vec![0u8; cluster_size * total_clusters];

        // NTFS boot sector at offset 0
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 8; // 8 * 512 = 4096 bytes/cluster
        img[48..56].copy_from_slice(&4u64.to_le_bytes()); // $MFT starts at cluster 4
        img[64] = (-10i8) as u8; // 1024-byte MFT records

        let finalize_mft = |rec: &mut [u8], usn: [u8; 2]| {
            rec[0..4].copy_from_slice(b"FILE");
            rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_offset
            rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // usn + 2 sectors (512, 1024)
            rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first_attr
            let rec_len = rec.len() as u32;
            rec[24..28].copy_from_slice(&rec_len.to_le_bytes());
            // Save original last 2 bytes of each 512-byte sector into USA and write USN.
            rec[48..50].copy_from_slice(&usn);
            let s1 = [rec[510], rec[511]];
            let s2 = [rec[1022], rec[1023]];
            rec[50..52].copy_from_slice(&s1);
            rec[52..54].copy_from_slice(&s2);
            rec[510..512].copy_from_slice(&usn);
            rec[1022..1024].copy_from_slice(&usn);
        };

        // MFT record #0 ($MFT): non-resident $DATA covering clusters 4..6 (2 clusters = 8 records)
        let mft0_off = 4 * cluster_size;
        {
            let rec = &mut img[mft0_off..mft0_off + 1024];
            let mut p = 56usize;
            // Non-resident $DATA (0x80)
            let attr_len = 72usize;
            rec[p..p + 4].copy_from_slice(&NTFS_ATTR_DATA.to_le_bytes());
            rec[p + 4..p + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
            rec[p + 8] = 1; // non-resident
            rec[p + 14..p + 16].copy_from_slice(&0u16.to_le_bytes()); // attr_id 0
            rec[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes()); // lowest_vcn
            rec[p + 24..p + 32].copy_from_slice(&1u64.to_le_bytes()); // highest_vcn
            rec[p + 32..p + 34].copy_from_slice(&64u16.to_le_bytes()); // runlist_off
            rec[p + 40..p + 48].copy_from_slice(&(2 * cluster_size as u64).to_le_bytes());
            rec[p + 48..p + 56].copy_from_slice(&(2 * cluster_size as u64).to_le_bytes());
            rec[p + 56..p + 64].copy_from_slice(&(2 * cluster_size as u64).to_le_bytes());
            // Runlist: 1 byte len=2, 1 byte off=4 -> header 0x11, 0x02, 0x04, 0x00
            rec[p + 64..p + 68].copy_from_slice(&[0x11, 0x02, 0x04, 0x00]);
            p += attr_len;
            rec[p..p + 4].copy_from_slice(&NTFS_ATTR_END.to_le_bytes());
            finalize_mft(rec, [0xAA, 0x55]);
        }

        // MFT record #1: resident file "hello resident ntfs!" (spanning across byte 510 to test USA fixup!)
        let mft1_off = mft0_off + 1024;
        let resident_payload: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        {
            let rec = &mut img[mft1_off..mft1_off + 1024];
            let mut p = 56usize;
            let val_off = 24usize;
            let attr_len = (val_off + resident_payload.len() + 7) & !7;
            rec[p..p + 4].copy_from_slice(&NTFS_ATTR_DATA.to_le_bytes());
            rec[p + 4..p + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
            rec[p + 8] = 0; // resident
            rec[p + 14..p + 16].copy_from_slice(&3u16.to_le_bytes()); // attr_id 3
            rec[p + 16..p + 20].copy_from_slice(&(resident_payload.len() as u32).to_le_bytes());
            rec[p + 20..p + 22].copy_from_slice(&(val_off as u16).to_le_bytes());
            rec[p + val_off..p + val_off + resident_payload.len()]
                .copy_from_slice(&resident_payload);
            p += attr_len;
            rec[p..p + 4].copy_from_slice(&NTFS_ATTR_END.to_le_bytes());
            finalize_mft(rec, [0x12, 0x34]);
        }

        // MFT record #2: non-resident file with 1 data cluster (cluster 8), 1 sparse cluster,
        // 1 data cluster (cluster 10), real_size = 9000, allocated_size = 12288, slack = 3288 bytes!
        let mft2_off = mft0_off + 2048;
        for i in 0..cluster_size {
            img[8 * cluster_size + i] = ((i * 7) % 256) as u8;
            img[10 * cluster_size + i] = ((i * 13 + 5) % 256) as u8;
        }
        {
            let rec = &mut img[mft2_off..mft2_off + 1024];
            let mut p = 56usize;
            let attr_len = 80usize;
            rec[p..p + 4].copy_from_slice(&NTFS_ATTR_DATA.to_le_bytes());
            rec[p + 4..p + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
            rec[p + 8] = 1; // non-resident
            rec[p + 14..p + 16].copy_from_slice(&4u16.to_le_bytes()); // attr_id 4
            rec[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
            rec[p + 24..p + 32].copy_from_slice(&2u64.to_le_bytes());
            rec[p + 32..p + 34].copy_from_slice(&64u16.to_le_bytes());
            rec[p + 40..p + 48].copy_from_slice(&12288u64.to_le_bytes()); // allocated
            rec[p + 48..p + 56].copy_from_slice(&9000u64.to_le_bytes()); // real_size
            rec[p + 56..p + 64].copy_from_slice(&9000u64.to_le_bytes()); // initialized
            // Run 1: len=1, off=+8 (0x11, 0x01, 0x08)
            // Run 2: len=1, sparse (0x01, 0x01)
            // Run 3: len=1, off=+2 (lcn 10) (0x11, 0x01, 0x02)
            rec[p + 64..p + 73].copy_from_slice(&[0x11, 0x01, 0x08, 0x01, 0x01, 0x11, 0x01, 0x02, 0x00]);
            p += attr_len;
            rec[p..p + 4].copy_from_slice(&NTFS_ATTR_END.to_le_bytes());
            finalize_mft(rec, [0x77, 0x88]);
        }

        img
    }

    fn write_two_segment_ewf(dir: &Path, raw: &[u8]) -> Vec<PathBuf> {
        let chunk_size = 32 * 1024;
        assert_eq!(raw.len(), chunk_size * 2);

        // Segment 1 (.E01): volume + 1 compressed chunk + table + next
        let p1 = dir.join("disk.E01");
        let mut s1 = Vec::new();
        s1.extend_from_slice(&EVF_SIGNATURE);
        s1.extend_from_slice(&[1, 1, 0, 0, 0]);
        let mut vol = vec![0u8; 1052];
        vol[4..8].copy_from_slice(&2u32.to_le_bytes()); // chunk_count
        vol[8..12].copy_from_slice(&64u32.to_le_bytes()); // sectors_per_chunk
        vol[12..16].copy_from_slice(&512u32.to_le_bytes()); // bytes_per_sector
        vol[16..24].copy_from_slice(&((raw.len() / 512) as u64).to_le_bytes());
        write_section(&mut s1, b"volume", &vol, true);

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw[..chunk_size]).unwrap();
        let comp0 = enc.finish().unwrap();
        let sectors1_start = write_section(&mut s1, b"sectors", &comp0, true);
        let chunk0_off = (sectors1_start + EWF_SECTION_HEADER_LEN) as u32;
        let mut tbl1 = vec![0u8; 24 + 4];
        tbl1[0..4].copy_from_slice(&1u32.to_le_bytes());
        tbl1[24..28].copy_from_slice(&(chunk0_off | 0x8000_0000).to_le_bytes());
        write_section(&mut s1, b"table", &tbl1, true);
        write_section(&mut s1, b"next", &[], false);
        std::fs::write(&p1, &s1).unwrap();

        // Segment 2 (.E02): 1 uncompressed chunk + table + done
        let p2 = dir.join("disk.E02");
        let mut s2 = Vec::new();
        s2.extend_from_slice(&EVF_SIGNATURE);
        s2.extend_from_slice(&[1, 2, 0, 0, 0]);
        let mut raw_chunk1 = raw[chunk_size..].to_vec();
        raw_chunk1.extend_from_slice(&[0u8; 4]); // trailing adler placeholder
        let sectors2_start = write_section(&mut s2, b"sectors", &raw_chunk1, true);
        let chunk1_off = (sectors2_start + EWF_SECTION_HEADER_LEN) as u32;
        let mut tbl2 = vec![0u8; 24 + 4];
        tbl2[0..4].copy_from_slice(&1u32.to_le_bytes());
        tbl2[24..28].copy_from_slice(&chunk1_off.to_le_bytes()); // uncompressed (bit 31 = 0)
        write_section(&mut s2, b"table", &tbl2, true);
        write_section(&mut s2, b"done", &[], false);
        std::fs::write(&p2, &s2).unwrap();

        vec![p1, p2]
    }

    #[test]
    fn reads_resident_nonresident_sparse_and_slack_from_raw_and_multi_segment_ewf() {
        let temp = tempfile::tempdir().unwrap();
        let raw = build_synthetic_ntfs_raw();
        let raw_path = temp.path().join("disk.raw");
        std::fs::write(&raw_path, &raw).unwrap();
        let ewf_segments = write_two_segment_ewf(temp.path(), &raw);

        let expected_resident: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let mut expected_nonres = Vec::with_capacity(9000);
        expected_nonres.extend_from_slice(&raw[8 * 4096..9 * 4096]);
        expected_nonres.extend(std::iter::repeat_n(0u8, 4096));
        expected_nonres.extend_from_slice(&raw[10 * 4096..10 * 4096 + (9000 - 8192)]);
        let expected_slack = raw[10 * 4096 + (9000 - 8192)..11 * 4096].to_vec();

        let cache = DirectImageCache::new();
        for (segs, kind) in [
            (vec![raw_path.clone()], None),
            (ewf_segments.clone(), Some("ewf")),
        ] {
            // 1. Resident file spanning sector boundary (verifies USA fixup!)
            let res = cache
                .try_read_range(
                    &segs,
                    kind,
                    0,
                    "1-128-3",
                    Some(""),
                    false,
                    false,
                    0,
                    600,
                    0,
                    600,
                )
                .unwrap()
                .expect("resident direct read");
            assert_eq!(res, expected_resident);

            // 2. Non-resident file with sparse hole in the middle
            let out_file = temp.path().join("extracted.bin");
            let ok = cache
                .try_extract_to(
                    &segs,
                    kind,
                    0,
                    "2-128-4",
                    Some(""),
                    false,
                    false,
                    0,
                    9000,
                    &out_file,
                )
                .unwrap();
            assert!(ok);
            assert_eq!(std::fs::read(&out_file).unwrap(), expected_nonres);
            let _ = std::fs::remove_file(&out_file);

            // 3. Slack space (jumps straight to final cluster without reading logical file!)
            let slack = cache
                .try_read_range(
                    &segs,
                    kind,
                    0,
                    "2-128-4",
                    Some(""),
                    true,
                    false,
                    9000,
                    3288,
                    0,
                    3288,
                )
                .unwrap()
                .expect("slack direct read");
            assert_eq!(slack, expected_slack);

            // 4. Direct zero-temp-file in-memory streaming (full file and bounded prefix)
            let mut full_mem = Vec::new();
            let streamed_full = cache
                .try_stream_to(
                    &segs,
                    kind,
                    0,
                    "2-128-4",
                    Some(""),
                    false,
                    false,
                    0,
                    9000,
                    0,
                    9000,
                    &mut full_mem,
                )
                .unwrap();
            assert!(streamed_full);
            assert_eq!(full_mem, expected_nonres);

            let mut prefix_mem = Vec::new();
            let streamed_prefix = cache
                .try_stream_to(
                    &segs,
                    kind,
                    0,
                    "2-128-4",
                    Some(""),
                    false,
                    false,
                    0,
                    9000,
                    0,
                    128,
                    &mut prefix_mem,
                )
                .unwrap();
            assert!(streamed_prefix);
            assert_eq!(prefix_mem, &expected_nonres[..128]);
        }
        let stats = cache.stats_snapshot();
        assert_eq!(stats.direct_hits, 10);
        assert_eq!(stats.fallback_attr_missing, 0);
    }

    fn append_mft_resident_attr(
        rec: &mut [u8],
        pos: &mut usize,
        attr_type: u32,
        attr_id: u16,
        name_utf16: &[u16],
        payload: &[u8],
    ) {
        let name_bytes = name_utf16.len() * 2;
        let val_off = (24 + name_bytes + 7) & !7;
        let attr_len = (val_off + payload.len() + 7) & !7;
        rec[*pos..*pos + 4].copy_from_slice(&attr_type.to_le_bytes());
        rec[*pos + 4..*pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[*pos + 8] = 0; // resident
        rec[*pos + 9] = name_utf16.len() as u8;
        rec[*pos + 10..*pos + 12].copy_from_slice(&24u16.to_le_bytes());
        rec[*pos + 12..*pos + 14].copy_from_slice(&0u16.to_le_bytes());
        rec[*pos + 14..*pos + 16].copy_from_slice(&attr_id.to_le_bytes());
        rec[*pos + 16..*pos + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rec[*pos + 20..*pos + 22].copy_from_slice(&(val_off as u16).to_le_bytes());
        for (i, ch) in name_utf16.iter().enumerate() {
            rec[*pos + 24 + i * 2..*pos + 26 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        rec[*pos + val_off..*pos + val_off + payload.len()].copy_from_slice(payload);
        *pos += attr_len;
    }

    fn append_attr_list_entry(
        list: &mut Vec<u8>,
        attr_type: u32,
        starting_vcn: u64,
        ext_mft_addr: u64,
        attr_id: u16,
        name_utf16: &[u16],
    ) {
        let name_bytes = name_utf16.len() * 2;
        let entry_len = (26 + name_bytes + 7) & !7;
        let start = list.len();
        list.resize(start + entry_len, 0);
        list[start..start + 4].copy_from_slice(&attr_type.to_le_bytes());
        list[start + 4..start + 6].copy_from_slice(&(entry_len as u16).to_le_bytes());
        list[start + 6] = name_utf16.len() as u8;
        list[start + 7] = 26;
        list[start + 8..start + 16].copy_from_slice(&starting_vcn.to_le_bytes());
        let file_ref = (1u64 << 48) | (ext_mft_addr & 0x0000_FFFF_FFFF_FFFF);
        list[start + 16..start + 24].copy_from_slice(&file_ref.to_le_bytes());
        list[start + 24..start + 26].copy_from_slice(&attr_id.to_le_bytes());
        for (i, ch) in name_utf16.iter().enumerate() {
            list[start + 26 + i * 2..start + 28 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
    }

    fn finalize_mft_record(rec: &mut [u8], end_pos: usize) {
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
        rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // USA count (seq + 2 sectors)
        rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first attr
        rec[end_pos..end_pos + 4].copy_from_slice(&NTFS_ATTR_END.to_le_bytes());
        let used = (end_pos + 8) as u32;
        rec[24..28].copy_from_slice(&used.to_le_bytes());
        rec[28..32].copy_from_slice(&1024u32.to_le_bytes());
        // Apply USA fixup words (seq = 0x1234)
        let seq = 0x1234u16.to_le_bytes();
        rec[48..50].copy_from_slice(&seq);
        let s0 = [rec[510], rec[511]];
        let s1 = [rec[1022], rec[1023]];
        rec[50..52].copy_from_slice(&s0);
        rec[52..54].copy_from_slice(&s1);
        rec[510..512].copy_from_slice(&seq);
        rec[1022..1024].copy_from_slice(&seq);
    }

    #[test]
    fn attribute_list_resolves_tsk_synthetic_attr_id_and_named_ads() {
        let mut raw = build_synthetic_ntfs_raw();
        let mft_base = 4 * 4096;

        // Extend $MFT record 0's runlist to cover 2 clusters (8 MFT records: 0..7)
        // Record 0 is already 1 cluster = 4 records (0..3); we have records 0..3 available.
        // Put base record at MFT entry #1 and extension record at MFT entry #3!
        let default_payload = b"PNG-default-unnamed-stream-390-bytes-equivalent-content!";
        let ads_payload = b"[ZoneTransfer]\r\nZoneId=3\r\n";
        let ads_name: Vec<u16> = "Zone.Identifier".encode_utf16().collect();

        // Build extension MFT record #3 containing BOTH unnamed $DATA (attr_id=4) and ADS (attr_id=5).
        let mut ext_rec = [0u8; 1024];
        let mut ext_pos = 56;
        append_mft_resident_attr(&mut ext_rec, &mut ext_pos, NTFS_ATTR_DATA, 4, &[], default_payload);
        append_mft_resident_attr(&mut ext_rec, &mut ext_pos, NTFS_ATTR_DATA, 5, &ads_name, ads_payload);
        finalize_mft_record(&mut ext_rec, ext_pos);
        raw[mft_base + 3 * 1024..mft_base + 4 * 1024].copy_from_slice(&ext_rec);

        // Build base MFT record #1 with ONLY $ATTRIBUTE_LIST pointing to entry #3.
        let mut attr_list = Vec::new();
        append_attr_list_entry(&mut attr_list, NTFS_ATTR_DATA, 0, 3, 4, &[]);
        append_attr_list_entry(&mut attr_list, NTFS_ATTR_DATA, 0, 3, 5, &ads_name);

        let mut base_rec = [0u8; 1024];
        let mut base_pos = 56;
        append_mft_resident_attr(
            &mut base_rec,
            &mut base_pos,
            NTFS_ATTR_ATTRIBUTE_LIST,
            15,
            &[],
            &attr_list,
        );
        finalize_mft_record(&mut base_rec, base_pos);
        raw[mft_base + 1024..mft_base + 2048].copy_from_slice(&base_rec);

        let temp = tempfile::tempdir().unwrap();
        let raw_path = temp.path().join("attrlist.raw");
        std::fs::write(&raw_path, &raw).unwrap();
        let segs = vec![raw_path];
        let cache = DirectImageCache::new();

        // Simulate Sleuth Kit's synthetic attr_id (21 instead of on-disk 4, just like 300411-128-21!).
        let got_default = cache
            .try_read_range(
                &segs,
                None,
                0,
                "1-128-21",
                Some(""),
                false,
                false,
                0,
                default_payload.len() as u64,
                0,
                default_payload.len(),
            )
            .unwrap()
            .expect("should resolve unnamed $DATA via $ATTRIBUTE_LIST despite TSK synthetic attr_id");
        assert_eq!(got_default, default_payload);

        // Simulate TSK synthetic attr_id (22 instead of on-disk 5) for Zone.Identifier ADS.
        let got_ads = cache
            .try_read_range(
                &segs,
                None,
                0,
                "1-128-22",
                Some("zone.identifier"),
                false,
                false,
                0,
                ads_payload.len() as u64,
                0,
                ads_payload.len(),
            )
            .unwrap()
            .expect("should resolve named ADS via $ATTRIBUTE_LIST despite TSK synthetic attr_id");
        assert_eq!(got_ads, ads_payload);

        // When expected_stream_name is None and multiple $DATA streams exist with non-matching attr_id,
        // it must fail closed (None) rather than guessing which stream to return.
        let ambiguous = cache
            .try_read_range(
                &segs,
                None,
                0,
                "1-128-99",
                None,
                false,
                false,
                0,
                default_payload.len() as u64,
                0,
                default_payload.len(),
            )
            .unwrap();
        assert!(ambiguous.is_none());

        let stats = cache.stats_snapshot();
        assert_eq!(stats.direct_hits, 2);
        assert_eq!(stats.attrlist_hits, 2);
        assert_eq!(stats.fallback_attr_missing, 1);
    }

    #[test]
    fn lznt1_decompresses_compressed_uncompressed_and_sparse_units_and_fails_closed() {
        // Build a synthetic LZNT1 compressed unit (4096 bytes) containing:
        // Chunk 1: compressed token encoding "ABCD" + back-reference(disp=4, len=12) => "ABCD" * 4 (16 bytes)
        let mut chunk_body = Vec::new();
        // Flag byte: bits 0..3 = 0 (literals 'A','B','C','D'), bit 4 = 1 (back-reference)
        chunk_body.push(0b0001_0000u8);
        chunk_body.extend_from_slice(b"ABCD");
        // At rel_pos == 4 (<= 16), disp_bits = 4, len_bits = 12.
        // disp = 4 -> (4 - 1) << 12 = 0x3000; len = 12 -> (12 - 3) = 9.
        let token: u16 = (3u16 << 12) | 9u16;
        chunk_body.extend_from_slice(&token.to_le_bytes());

        let mut unit_raw = Vec::new();
        let hdr: u16 = 0x8000 | 0x3000 | ((chunk_body.len() - 1) as u16);
        unit_raw.extend_from_slice(&hdr.to_le_bytes());
        unit_raw.extend_from_slice(&chunk_body);
        unit_raw.extend_from_slice(&0u16.to_le_bytes()); // end-of-unit terminator

        let mut out = vec![0xAAu8; 8192];
        decompress_lznt1_unit(&unit_raw, &mut out).expect("valid LZNT1 unit");
        assert_eq!(&out[..16], b"ABCDABCDABCDABCD");
        assert!(out[16..].iter().all(|&b| b == 0));

        // Corrupt signature bits (0x4000 instead of 0x3000) must fail closed.
        let mut bad = unit_raw.clone();
        bad[1] = (bad[1] & 0x8F) | 0x40;
        assert!(decompress_lznt1_unit(&bad, &mut out).is_none());

        // End-to-end synthetic NTFS image with a non-resident compressed file
        // (compression_unit = 1 -> 2 clusters = 8192 bytes per CU:
        //  CU0 = 1 allocated cluster (compressed) + 1 sparse cluster
        //  CU1 = 2 sparse clusters (all zeros)
        //  CU2 = 2 allocated clusters (raw uncompressed))
        let cluster_size = 4096usize;
        let mut img = vec![0u8; 32 * cluster_size];
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 8; // 4096 bytes/cluster
        img[48..56].copy_from_slice(&4u64.to_le_bytes()); // $MFT at cluster 4
        img[64] = (-10i8) as u8; // 1024-byte MFT records

        // MFT record #0 ($MFT): 1 cluster at LCN 4
        let mut mft0 = [0u8; 1024];
        let mut pos = 56;
        let mft_run = [0x11u8, 0x01, 0x04, 0x00];
        let attr_len = 72usize;
        mft0[pos..pos + 4].copy_from_slice(&NTFS_ATTR_DATA.to_le_bytes());
        mft0[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        mft0[pos + 8] = 1;
        mft0[pos + 14..pos + 16].copy_from_slice(&0u16.to_le_bytes());
        mft0[pos + 32..pos + 34].copy_from_slice(&64u16.to_le_bytes());
        mft0[pos + 40..pos + 48].copy_from_slice(&4096u64.to_le_bytes());
        mft0[pos + 48..pos + 56].copy_from_slice(&4096u64.to_le_bytes());
        mft0[pos + 56..pos + 64].copy_from_slice(&4096u64.to_le_bytes());
        mft0[pos + 64..pos + 64 + mft_run.len()].copy_from_slice(&mft_run);
        pos += attr_len;
        finalize_mft_record(&mut mft0, pos);
        img[4 * cluster_size..4 * cluster_size + 1024].copy_from_slice(&mft0);

        // Place CU0 compressed data in cluster 8, CU2 uncompressed data in clusters 10..12
        img[8 * cluster_size..8 * cluster_size + unit_raw.len()].copy_from_slice(&unit_raw);
        let cu2_bytes: Vec<u8> = (0..8192).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        img[10 * cluster_size..12 * cluster_size].copy_from_slice(&cu2_bytes);

        // Runlist: 1 cluster @ LCN 8, 3 sparse clusters (1 tail of CU0 + 2 of CU1), 2 clusters @ LCN 10 (+2 from 8)
        let runs_raw = [0x11u8, 0x01, 0x08, 0x01, 0x03, 0x11, 0x02, 0x02, 0x00];
        let real_size = 20_000u64; // covers CU0 (0..8192), CU1 (8192..16384), and 3616 bytes of CU2
        let alloc_size = 6 * 4096u64;

        let mut rec1 = [0u8; 1024];
        let mut rpos = 56;
        let runlist_off = 72u16; // includes 8-byte compressed_size at +64..+72
        let attr1_len = 88usize;
        rec1[rpos..rpos + 4].copy_from_slice(&NTFS_ATTR_DATA.to_le_bytes());
        rec1[rpos + 4..rpos + 8].copy_from_slice(&(attr1_len as u32).to_le_bytes());
        rec1[rpos + 8] = 1; // non-resident
        rec1[rpos + 12..rpos + 14].copy_from_slice(&NTFS_FLAG_COMPRESSED.to_le_bytes());
        rec1[rpos + 14..rpos + 16].copy_from_slice(&4u16.to_le_bytes());
        rec1[rpos + 16..rpos + 24].copy_from_slice(&0u64.to_le_bytes()); // lowest_vcn
        rec1[rpos + 24..rpos + 32].copy_from_slice(&5u64.to_le_bytes()); // highest_vcn
        rec1[rpos + 32..rpos + 34].copy_from_slice(&runlist_off.to_le_bytes());
        rec1[rpos + 34..rpos + 36].copy_from_slice(&1u16.to_le_bytes()); // compression_unit = 1 (2 clusters)
        rec1[rpos + 40..rpos + 48].copy_from_slice(&alloc_size.to_le_bytes());
        rec1[rpos + 48..rpos + 56].copy_from_slice(&real_size.to_le_bytes());
        rec1[rpos + 56..rpos + 64].copy_from_slice(&real_size.to_le_bytes());
        rec1[rpos + 64..rpos + 72].copy_from_slice(&(3 * 4096u64).to_le_bytes()); // compressed_size
        rec1[rpos + 72..rpos + 72 + runs_raw.len()].copy_from_slice(&runs_raw);
        rpos += attr1_len;
        finalize_mft_record(&mut rec1, rpos);
        img[4 * cluster_size + 1024..4 * cluster_size + 2048].copy_from_slice(&rec1);

        let temp = tempfile::tempdir().unwrap();
        let img_path = temp.path().join("compressed.raw");
        std::fs::write(&img_path, &img).unwrap();
        let segs = vec![img_path];
        let cache = DirectImageCache::new();

        let mut expected = Vec::with_capacity(real_size as usize);
        expected.extend_from_slice(b"ABCDABCDABCDABCD");
        expected.resize(16_384, 0);
        expected.extend_from_slice(&cu2_bytes[..3616]);

        let mut full = Vec::new();
        assert!(
            cache
                .try_stream_to(
                    &segs,
                    None,
                    0,
                    "1-128-4",
                    Some(""),
                    false,
                    false,
                    0,
                    real_size,
                    0,
                    real_size,
                    &mut full,
                )
                .unwrap()
        );
        assert_eq!(full, expected);

        // Partial slice straddling CU1 -> CU2 boundary
        let slice = cache
            .try_read_range(
                &segs,
                None,
                0,
                "1-128-4",
                Some(""),
                false,
                false,
                0,
                real_size,
                16_300,
                200,
            )
            .unwrap()
            .expect("compressed partial slice");
        assert_eq!(slice, &expected[16_300..16_500]);

        let stats = cache.stats_snapshot();
        assert_eq!(stats.lznt1_hits, 2);
    }
}
