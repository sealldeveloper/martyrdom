//! Bounded parser for legacy Windows Vista/7/8 BITS queue files (`qmgr0.dat` / `qmgr1.dat`).
//!
//! Validates documented queue file headers (`E3 56 D6 2D ...` BITS queue GUID header or
//! `0x50670000` header magic), scans for documented job delimiters (`35 76 C0 77 ...`,
//! `63 59 5E 79 ...`, and `75 73 75 75`), and extracts each job's metadata, notify persistence
//! command line, FILETIME timestamps, and embedded transfer file records.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::{
    bits::{ParsedFile, ParsedJob, parse_files_blob, parse_job_blob},
    model::{ParseConfig, PluginError},
};

/// Documented Windows Vista/7/8 `qmgr*.dat` queue header GUID:
/// `{2dd656e3-8f5e-480c-873e-d3d2518b70e1}`.
pub const LEGACY_QUEUE_HEADER_PREFIX: [u8; 4] = [0xE3, 0x56, 0xD6, 0x2D];
pub const LEGACY_QUEUE_HEADER_GUID: [u8; 16] = [
    0xE3, 0x56, 0xD6, 0x2D, 0x5E, 0x8F, 0x0C, 0x48, 0x87, 0x3E, 0xD3, 0xD2, 0x51, 0x8B, 0x70, 0xE1,
];

/// Alternate documented legacy `qmgr*.dat` 32-bit header magic (`0x50670000`, BE or LE).
pub const LEGACY_HEADER_MAGIC_BE: [u8; 4] = [0x50, 0x67, 0x00, 0x00];
pub const LEGACY_HEADER_MAGIC_LE: [u8; 4] = [0x00, 0x00, 0x67, 0x50];

/// Documented Windows 7/8 BITS job delimiter GUID (`35 76 C0 77 ...`).
pub const JOB_DELIMITER_WIN7: [u8; 16] = [
    0x35, 0x76, 0xC0, 0x77, 0x32, 0xD9, 0x0B, 0x48, 0x9B, 0x81, 0x4F, 0x6C, 0xD9, 0x58, 0x6E, 0x6D,
];

/// Documented BITS transfer / job delimiter GUID (`63 59 5E 79 ...`).
pub const JOB_DELIMITER_XFER: [u8; 16] = [
    0x63, 0x59, 0x5E, 0x79, 0x86, 0x24, 0x0F, 0x48, 0x91, 0xF0, 0x1A, 0x2D, 0x11, 0x49, 0x62, 0x2B,
];

/// Documented 4-byte legacy BITS job delimiter (`75 73 75 75`).
pub const JOB_DELIMITER_SHORT: [u8; 4] = [0x75, 0x73, 0x75, 0x75];

/// Documented embedded file list delimiter GUID (`E4 CF B0 71 ...`).
pub const FILE_DELIMITER_GUID: [u8; 16] = [
    0xE4, 0xCF, 0xB0, 0x71, 0xD9, 0x32, 0x0B, 0x48, 0x9B, 0x81, 0x4F, 0x6C, 0xD9, 0x58, 0x6E, 0x6D,
];

#[derive(Debug, Clone)]
pub struct LegacyBitsRecord {
    pub job: ParsedJob,
    pub files: Vec<ParsedFile>,
    pub byte_offset: u64,
    pub byte_length: u64,
    pub delimiter: &'static str,
}

/// Returns true if `bytes` begins with a documented legacy `qmgr0.dat` / `qmgr1.dat` header.
pub fn is_legacy_qmgr(bytes: &[u8]) -> bool {
    if bytes.len() < 16 {
        return false;
    }
    bytes.starts_with(&LEGACY_QUEUE_HEADER_PREFIX)
        || bytes.starts_with(&LEGACY_HEADER_MAGIC_BE)
        || bytes.starts_with(&LEGACY_HEADER_MAGIC_LE)
}

/// Parses a legacy Windows 7/8 `qmgr0.dat` / `qmgr1.dat` queue file boundedly.
pub fn parse_legacy_qmgr(
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Vec<LegacyBitsRecord>, PluginError> {
    if !is_legacy_qmgr(bytes) {
        return Err(PluginError::Malformed(
            "missing documented legacy qmgr*.dat header signature".into(),
        ));
    }

    let markers = find_job_markers(bytes, config.max_records, cancelled)?;
    let mut records = Vec::new();

    for (idx, &(marker_pos, marker_len, delimiter_name)) in markers.iter().enumerate() {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let body_start = marker_pos + marker_len;
        let next_marker = markers
            .get(idx + 1)
            .map(|(pos, _, _)| *pos)
            .unwrap_or(bytes.len());
        if body_start >= next_marker {
            continue;
        }
        let bounded_end = next_marker.min(body_start.saturating_add(config.max_blob_bytes));
        let slice = &bytes[body_start..bounded_end];

        let Some(job) = parse_job_blob(slice, None, config.max_text_bytes) else {
            continue;
        };

        let files = extract_legacy_files(slice, job.tail_offset, config.max_text_bytes);

        records.push(LegacyBitsRecord {
            job,
            files,
            byte_offset: marker_pos as u64,
            byte_length: (bounded_end - marker_pos) as u64,
            delimiter: delimiter_name,
        });
    }

    Ok(records)
}

fn find_job_markers(
    bytes: &[u8],
    max_records: u64,
    cancelled: &AtomicBool,
) -> Result<Vec<(usize, usize, &'static str)>, PluginError> {
    let mut found = Vec::new();
    let mut pos = 16usize;
    while pos + 4 <= bytes.len() {
        if pos % 65_536 == 0 && cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        if bytes[pos..].starts_with(&JOB_DELIMITER_WIN7) {
            if found.len() as u64 >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            found.push((pos, 16, "guid_3576c077"));
            pos += 16;
            continue;
        }
        if bytes[pos..].starts_with(&JOB_DELIMITER_XFER) {
            if found.len() as u64 >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            found.push((pos, 16, "guid_63595e79"));
            pos += 16;
            continue;
        }
        if bytes[pos..].starts_with(&JOB_DELIMITER_SHORT) {
            if found.len() as u64 >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            found.push((pos, 4, "marker_75737575"));
            pos += 4;
            continue;
        }
        pos += 1;
    }
    Ok(found)
}

fn extract_legacy_files(slice: &[u8], tail_offset: usize, max_text_bytes: usize) -> Vec<ParsedFile> {
    if tail_offset >= slice.len() {
        return Vec::new();
    }
    let tail = &slice[tail_offset..];

    // If an explicit FILE_DELIMITER_GUID appears inside this job slice, start directly after it.
    if let Some(pos) = tail
        .windows(FILE_DELIMITER_GUID.len())
        .position(|w| w == FILE_DELIMITER_GUID)
    {
        let after = pos + FILE_DELIMITER_GUID.len();
        if after < tail.len() {
            let parsed = parse_files_blob(&tail[after..], max_text_bytes);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }

    // Otherwise try parsing directly at tail_offset, and also check small padding deltas
    // (for optional expiration/target FILETIMEs or flags between completion_time and file_count).
    for delta in (0..=64).step_by(4) {
        if delta >= tail.len() {
            break;
        }
        let parsed = parse_files_blob(&tail[delta..], max_text_bytes);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    Vec::new()
}
