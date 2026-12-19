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
    sync::{Arc, Mutex},
    time::{Instant, SystemTime},
};

use flate2::read::ZlibDecoder;

use crate::error::{AppError, AppResult};

const EVF_SIGNATURE: [u8; 8] = [0x45, 0x56, 0x46, 0x09, 0x0d, 0x0a, 0xff, 0x00];
const EWF_HEADER_LEN: u64 = 13;
const EWF_SECTION_HEADER_LEN: u64 = 76;
const MAX_CACHED_IMAGES: usize = 4;
const CHUNK_CACHE_SHARDS: usize = 16;
const CHUNK_CACHE_ENTRIES_PER_SHARD: usize = 128; // 16 * 128 * 32 KiB = 64 MiB max per E01 image
const STREAM_BUF_BYTES: usize = 256 * 1024;

const NTFS_ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const NTFS_ATTR_DATA: u32 = 0x80;
const NTFS_ATTR_END: u32 = 0xFFFF_FFFF;
const NTFS_FLAG_COMPRESSED: u16 = 0x0001;
const NTFS_FLAG_ENCRYPTED: u16 = 0x4000;

/// Platform-agnostic concurrent `pread` on an immutable open `File`.
fn read_exact_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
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

/// Low-level random-access disk image reader (Raw or EWF v1).
enum DiskImageBackend {
    Raw {
        file: File,
        len: u64,
    },
    Ewf(EwfImage),
}

impl DiskImageBackend {
    fn open(segments: &[PathBuf], image_type: Option<&str>) -> io::Result<Option<Self>> {
        if segments.is_empty() {
            return Ok(None);
        }
        // Only handle raw or EWF v1 images; VMDK/VHD/QCOW2/etc. fall back to TSK.
        if let Some(kind) = image_type {
            let lower = kind.to_ascii_lowercase();
            if lower != "raw" && lower != "ewf" {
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
            // Reject known container formats that must go through TSK/libvmdk/libvhdi.
            if &magic[..4] == b"KDMV"
                || &magic[..4] == b"QFI\xfb"
                || &magic[..8] == b"conectix"
                || &magic[..8] == b"vhdxfile"
                || &magic[..4] == b"EVF2"
                || &magic[..8] == b"ADSEGMEN"
            {
                return Ok(None);
            }
        }
        if segments.len() == 1 {
            return Ok(Some(DiskImageBackend::Raw {
                file: first,
                len: first_len,
            }));
        }
        Ok(None)
    }

    fn len(&self) -> u64 {
        match self {
            DiskImageBackend::Raw { len, .. } => *len,
            DiskImageBackend::Ewf(ewf) => ewf.total_bytes,
        }
    }

    fn read_exact(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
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
            DiskImageBackend::Raw { file, .. } => read_exact_at(file, offset, buf),
            DiskImageBackend::Ewf(ewf) => ewf.read_exact(offset, buf),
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

struct ChunkCacheShard {
    map: HashMap<usize, Arc<[u8]>>,
    order: VecDeque<usize>,
}

impl ChunkCacheShard {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(CHUNK_CACHE_ENTRIES_PER_SHARD),
            order: VecDeque::with_capacity(CHUNK_CACHE_ENTRIES_PER_SHARD),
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

struct EwfImage {
    segments: Vec<File>,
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
            segments.push(file);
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
        if let Ok(guard) = shard.lock()
            && let Some(hit) = guard.get(chunk_idx)
        {
            return Ok(hit);
        }
        let meta = *self.chunk_meta.get(chunk_idx).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "EWF chunk index out of range")
        })?;
        let raw_len = self.chunk_len[chunk_idx] as usize;
        let (seg_idx, compressed, offset) = unpack_chunk_meta(meta);
        let seg = &self.segments[seg_idx];
        let out: Vec<u8> = if compressed {
            let mut compressed_buf = vec![0u8; raw_len];
            read_exact_at(seg, offset, &mut compressed_buf)?;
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
            read_exact_at(seg, offset, &mut raw)?;
            raw
        };
        let arc: Arc<[u8]> = Arc::from(out);
        if let Ok(mut guard) = shard.lock() {
            guard.insert(chunk_idx, arc.clone());
        }
        Ok(arc)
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
}

struct DirectNtfsVolume {
    fs_offset: u64,
    bytes_per_sector: usize,
    cluster_size: u64,
    mft_record_size: usize,
    mft_runs: Vec<DataRun>,
}

impl DirectNtfsVolume {
    fn open(image: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        let mut boot = [0u8; 512];
        image.read_exact(fs_offset, &mut boot).ok()?;
        if &boot[3..11] != b"NTFS    " {
            return None;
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
        let mft_lcn = u64::from_le_bytes(boot[48..56].try_into().ok()?);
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
            mft_record_size,
            mft_runs: vec![DataRun {
                lcn: Some(mft_lcn),
                clusters: 1,
            }],
        };

        // Locate $MFT unnamed $DATA attribute (0x80).
        let mft_runs = match bootstrap.resolve_attribute(image, &rec0, NTFS_ATTR_DATA, None)? {
            NtfsDataSource::NonResident { runs, .. } if !runs.is_empty() => runs,
            _ => return None,
        };

        Some(Self {
            fs_offset,
            bytes_per_sector,
            cluster_size,
            mft_record_size,
            mft_runs,
        })
    }

    fn read_mft_record(&self, image: &DiskImageBackend, meta_addr: u64) -> Option<Vec<u8>> {
        let byte_off = meta_addr.checked_mul(self.mft_record_size as u64)?;
        let mut buf = vec![0u8; self.mft_record_size];
        self.read_from_runs(image, &self.mft_runs, byte_off, &mut buf)?;
        apply_usa_fixup(&mut buf, self.bytes_per_sector)?;
        Some(buf)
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
        target_type: u32,
        target_id: Option<u16>,
    ) -> Option<NtfsDataSource> {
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
                if attr.flags & (NTFS_FLAG_COMPRESSED | NTFS_FLAG_ENCRYPTED) != 0 {
                    return None;
                }
                if !attr.non_resident {
                    return Some(NtfsDataSource::Resident(attr.resident_data?.to_vec()));
                }
                // If highest_vcn covers the full allocated size and lowest_vcn == 0,
                // this single inline attribute has all runs (99.9% of files).
                let total_clusters = attr.allocated_size.div_ceil(self.cluster_size);
                let covers_all = attr.lowest_vcn == 0
                    && (total_clusters == 0
                        || attr.highest_vcn.saturating_add(1) >= total_clusters);
                if covers_all {
                    let runs = decode_runlist(attr.runlist?)?;
                    return Some(NtfsDataSource::NonResident {
                        runs,
                        real_size: attr.real_size,
                        allocated_size: attr.allocated_size,
                        initialized_size: attr.initialized_size,
                    });
                }
            }
        }

        // Fragmented / multi-extent attribute: resolve via $ATTRIBUTE_LIST (0x20).
        let list_bytes = attr_list_bytes?;
        let entries = parse_attribute_list(&list_bytes)?;

        // Identify the stream's name from the base extent (starting_vcn == 0).
        let base_entry = entries.iter().find(|e| {
            e.attr_type == target_type
                && e.starting_vcn == 0
                && match target_id {
                    Some(id) => e.attr_id == id,
                    None => e.name.is_empty(),
                }
        })?;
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
        let mut base_meta_seen = false;
        let mut ext_cache: HashMap<u64, Vec<u8>> = HashMap::new();

        for entry in matching {
            let rec_buf: &[u8] = if entry.ext_mft_addr == 0 {
                base_record
            } else {
                if !ext_cache.contains_key(&entry.ext_mft_addr) {
                    let loaded = self.read_mft_record(image, entry.ext_mft_addr)?;
                    ext_cache.insert(entry.ext_mft_addr, loaded);
                }
                ext_cache.get(&entry.ext_mft_addr)?.as_slice()
            };
            let attr = iter_attributes(rec_buf).into_iter().find(|a| {
                a.attr_type == target_type
                    && a.attr_id == entry.attr_id
                    && a.name == stream_name
                    && (!a.non_resident || a.lowest_vcn == entry.starting_vcn)
            })?;
            if attr.flags & (NTFS_FLAG_COMPRESSED | NTFS_FLAG_ENCRYPTED) != 0 {
                return None;
            }
            if !attr.non_resident {
                return Some(NtfsDataSource::Resident(attr.resident_data?.to_vec()));
            }
            if attr.lowest_vcn != expected_vcn {
                return None;
            }
            if attr.lowest_vcn == 0 {
                real_size = attr.real_size;
                allocated_size = attr.allocated_size;
                initialized_size = attr.initialized_size;
                base_meta_seen = true;
            }
            let runs = decode_runlist(attr.runlist?)?;
            let extent_clusters: u64 = runs.iter().map(|r| r.clusters).sum();
            expected_vcn = expected_vcn.checked_add(extent_clusters)?;
            all_runs.extend(runs);
        }

        if !base_meta_seen {
            return None;
        }
        Some(NtfsDataSource::NonResident {
            runs: all_runs,
            real_size,
            allocated_size,
            initialized_size,
        })
    }

    fn read_attribute_bytes(&self, image: &DiskImageBackend, attr: &NtfsAttr<'_>) -> Option<Vec<u8>> {
        if attr.flags & (NTFS_FLAG_COMPRESSED | NTFS_FLAG_ENCRYPTED) != 0 {
            return None;
        }
        if !attr.non_resident {
            return Some(attr.resident_data?.to_vec());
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
    fn stream_file_slice<W: Write>(
        &self,
        image: &DiskImageBackend,
        meta_addr: u64,
        attr_type: u32,
        attr_id: Option<u16>,
        slack: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        slice_offset: u64,
        slice_len: u64,
        writer: &mut W,
    ) -> io::Result<Option<()>> {
        let Some(record) = self.read_mft_record(image, meta_addr) else {
            return Ok(None);
        };
        let Some(source) = self.resolve_attribute(image, &record, attr_type, attr_id) else {
            return Ok(None);
        };
        let stream_start = match output_prefix_bytes.checked_add(slice_offset) {
            Some(v) => v,
            None => return Ok(None),
        };
        match source {
            NtfsDataSource::Resident(data) => {
                if slack {
                    // Resident NTFS attributes have no cluster slack; fall back to TSK.
                    return Ok(None);
                }
                if data.len() as u64 != expected_size {
                    return Ok(None);
                }
                let start = usize::try_from(stream_start).ok();
                let end = stream_start
                    .checked_add(slice_len)
                    .and_then(|v| usize::try_from(v).ok());
                let (Some(start), Some(end)) = (start, end) else {
                    return Ok(None);
                };
                if end > data.len() {
                    return Ok(None);
                }
                writer.write_all(&data[start..end])?;
                Ok(Some(()))
            }
            NtfsDataSource::NonResident {
                runs,
                real_size,
                allocated_size,
                initialized_size,
            } => {
                if slack {
                    // Verify slack geometry matches catalog's base_file_size and slack size.
                    if output_prefix_bytes != real_size
                        || allocated_size < real_size
                        || allocated_size - real_size != expected_size
                    {
                        return Ok(None);
                    }
                } else {
                    if real_size != expected_size {
                        return Ok(None);
                    }
                    // If initialized_size < real_size, fall back to icat to preserve
                    // exact TSK sparse/uninitialized tail semantics.
                    if initialized_size < real_size {
                        return Ok(None);
                    }
                }
                let total_run_bytes: u64 = runs
                    .iter()
                    .try_fold(0u64, |acc, r| {
                        acc.checked_add(r.clusters.checked_mul(self.cluster_size)?)
                    })
                    .unwrap_or(0);
                let Some(stream_end) = stream_start.checked_add(slice_len) else {
                    return Ok(None);
                };
                if stream_end > total_run_bytes {
                    return Ok(None);
                }
                let mut remaining = slice_len;
                let mut cursor = stream_start;
                let mut buf = vec![0u8; STREAM_BUF_BYTES.min(slice_len.max(1) as usize)];
                while remaining > 0 {
                    let take = (remaining as usize).min(buf.len());
                    if self
                        .read_from_runs(image, &runs, cursor, &mut buf[..take])
                        .is_none()
                    {
                        return Ok(None);
                    }
                    writer.write_all(&buf[..take])?;
                    cursor += take as u64;
                    remaining -= take as u64;
                }
                Ok(Some(()))
            }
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

struct OpenedImage {
    backend: DiskImageBackend,
    /// Parsed NTFS volumes keyed by `fs_offset` (None = probed and not NTFS).
    ntfs_volumes: Mutex<HashMap<u64, Option<Arc<DirectNtfsVolume>>>>,
}

impl OpenedImage {
    fn ntfs_volume(&self, fs_offset: u64) -> Option<Arc<DirectNtfsVolume>> {
        if let Ok(guard) = self.ntfs_volumes.lock()
            && let Some(entry) = guard.get(&fs_offset)
        {
            return entry.clone();
        }
        let parsed = DirectNtfsVolume::open(&self.backend, fs_offset).map(Arc::new);
        if let Ok(mut guard) = self.ntfs_volumes.lock() {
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
}

impl DirectImageCache {
    pub(crate) fn new() -> Self {
        Self {
            images: Mutex::new(VecDeque::with_capacity(MAX_CACHED_IMAGES)),
            specs: Mutex::new(HashMap::new()),
        }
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
                ntfs_volumes: Mutex::new(HashMap::new()),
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

    /// Attempts to read `[offset .. offset + length]` directly in-process.
    /// Returns `Ok(Some(bytes))` on hit, `Ok(None)` if caller should fall back to `icat`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_read_range(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        fs_offset: u64,
        address: &str,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        offset: u64,
        length: usize,
    ) -> AppResult<Option<Vec<u8>>> {
        if recover_deleted {
            return Ok(None);
        }
        let Some((meta_addr, attr_type, attr_id)) = parse_tsk_address(address) else {
            return Ok(None);
        };
        let Some(opened) = self.get_or_open(segments, image_type) else {
            return Ok(None);
        };
        let Some(ntfs) = opened.ntfs_volume(fs_offset) else {
            return Ok(None);
        };
        let mut out = Vec::with_capacity(length.min(4 * 1024 * 1024));
        match ntfs.stream_file_slice(
            &opened.backend,
            meta_addr,
            attr_type,
            attr_id,
            slack,
            output_prefix_bytes,
            expected_size,
            offset,
            length as u64,
            &mut out,
        ) {
            Ok(Some(())) if out.len() == length => Ok(Some(out)),
            _ => Ok(None),
        }
    }

    /// Attempts to extract `expected_size` bytes directly into `target` in-process.
    /// Returns `Ok(true)` if extracted cleanly, `Ok(false)` if caller should fall back to `icat`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_extract_to(
        &self,
        segments: &[PathBuf],
        image_type: Option<&str>,
        fs_offset: u64,
        address: &str,
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        target: &Path,
    ) -> AppResult<bool> {
        if recover_deleted {
            return Ok(false);
        }
        let Some((meta_addr, attr_type, attr_id)) = parse_tsk_address(address) else {
            return Ok(false);
        };
        let Some(opened) = self.get_or_open(segments, image_type) else {
            return Ok(false);
        };
        let Some(ntfs) = opened.ntfs_volume(fs_offset) else {
            return Ok(false);
        };
        let mut file = File::create(target).map_err(AppError::Io)?;
        match ntfs.stream_file_slice(
            &opened.backend,
            meta_addr,
            attr_type,
            attr_id,
            slack,
            output_prefix_bytes,
            expected_size,
            0,
            expected_size,
            &mut file,
        ) {
            Ok(Some(())) => {
                file.flush().map_err(AppError::Io)?;
                Ok(true)
            }
            _ => {
                drop(file);
                let _ = std::fs::remove_file(target);
                Ok(false)
            }
        }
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
        slack: bool,
        recover_deleted: bool,
        output_prefix_bytes: u64,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> AppResult<bool> {
        if recover_deleted {
            return Ok(false);
        }
        let Some((meta_addr, attr_type, attr_id)) = parse_tsk_address(address) else {
            return Ok(false);
        };
        let Some(opened) = self.get_or_open(segments, image_type) else {
            return Ok(false);
        };
        let Some(ntfs) = opened.ntfs_volume(fs_offset) else {
            return Ok(false);
        };
        match ntfs.stream_file_slice(
            &opened.backend,
            meta_addr,
            attr_type,
            attr_id,
            slack,
            output_prefix_bytes,
            expected_size,
            offset,
            length,
            writer,
        ) {
            Ok(Some(())) => Ok(true),
            _ => Ok(false),
        }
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
                .try_read_range(&segs, kind, 0, "1-128-3", false, false, 0, 600, 0, 600)
                .unwrap()
                .expect("resident direct read");
            assert_eq!(res, expected_resident);

            // 2. Non-resident file with sparse hole in the middle
            let out_file = temp.path().join("extracted.bin");
            let ok = cache
                .try_extract_to(&segs, kind, 0, "2-128-4", false, false, 0, 9000, &out_file)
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
    }
}
