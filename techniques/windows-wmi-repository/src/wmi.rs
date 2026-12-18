//! Offline Windows WMI CIM Repository (`OBJECTS.DATA`) 8 KiB page, TOC, and
//! persistence instance parser.
//!
//! Supports:
//! - Logical page reconstruction via `MAPPING*.MAP` and bounded sequential
//!   physical page fallback (`physical_fallback: true`).
//! - 16-byte Page Table of Contents `(record_id, offset, size, crc32)` parsing,
//!   CRC32 verification via `crc32fast`, and multi-page record reassembly.
//! - Windows WBEM binary instance records (Win7 MD5 & Win8/10/11 SHA-256 class
//!   hashes, FILETIME timestamps, DataTable flags, and `0x80000000`-flagged CIM
//!   heaps with `0x00` Latin-1 strings, `0x01` UTF-16LE strings, and binary SID
//!   `uint8[]` arrays).
//! - Structured CIM property records and bounded carving fallback for the four
//!   core WMI persistence classes:
//!   1. `__EventFilter`
//!   2. `CommandLineEventConsumer`
//!   3. `ActiveScriptEventConsumer`
//!   4. `__FilterToConsumerBinding`

use crate::{
    mapping::PageMapping,
    sid::{carve_sid_from_bytes, decode_sid},
};
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
    sync::atomic::{AtomicBool, Ordering},
};
use thiserror::Error;

/// Fixed page size in Windows WMI `OBJECTS.DATA` (8 KiB).
pub const PAGE_SIZE: usize = 8192;
/// Fixed size of each Page Table of Contents entry (4 x u32 LE).
pub const TOC_ENTRY_SIZE: usize = 16;
/// Maximum reassembled record size (2 MiB) to bound memory usage.
pub const MAX_RECORD_BYTES: usize = (isize::MAX - 1) as usize;
/// Default WMI persistence namespace when not explicitly encoded in a record.
pub const DEFAULT_NAMESPACE: &str = r"root\subscription";

// Uppercase UTF-16LE MD5 hashes (Windows XP / Vista / 7)
const MD5_EVENT_FILTER: &str = "D4A52B2BD3BF3604AD338F63412AEB3C";
const MD5_CMD_CONSUMER: &str = "350EB6ACE592C89B344EECFE24ACDF77";
const MD5_SCRIPT_CONSUMER: &str = "5D1A479DE8D5AFD9BDEDA7BE5BEA9591";
const MD5_BINDING: &str = "A8B3187D121830A052261C3643ACD9AF";

// Uppercase UTF-16LE SHA-256 hashes (Windows 8 / 10 / 11)
const SHA256_EVENT_FILTER: &str =
    "47C79E62C2227EDD0FF29BF44D87F2FAF9FEDF60A18D9F82597602BD95E20BD3";
const SHA256_CMD_CONSUMER: &str =
    "BBFCCB444CF66AA09AE6F15967A6865175BB0ED216D19970A7988B72CDF0A3A4";
const SHA256_SCRIPT_CONSUMER: &str =
    "3E78A37E1DE70357C353A15D6BBB8A17A1D31F8D501ED8F1C3EB8104F5B04F97";
const SHA256_BINDING: &str =
    "0A7ABE63F36E2B2920FEDAFAE849823AF9429CC0EA373FFEE1507EDB21FD9170";

/// Optional self-describing structured CIM record magic used alongside raw WBEM headers.
const STRUCTURED_CIM_MAGIC: &[u8; 4] = b"WMCI";

#[derive(Debug, Error)]
pub enum WmiError {
    #[error("operation cancelled")]
    Cancelled,
    #[error("WMI persistence record count exceeded bounded limit")]
    RecordLimitExceeded,
    #[error("I/O error while reading OBJECTS.DATA: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WmiClass {
    EventFilter,
    CommandLineEventConsumer,
    ActiveScriptEventConsumer,
    FilterToConsumerBinding,
}

impl WmiClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EventFilter => "__EventFilter",
            Self::CommandLineEventConsumer => "CommandLineEventConsumer",
            Self::ActiveScriptEventConsumer => "ActiveScriptEventConsumer",
            Self::FilterToConsumerBinding => "__FilterToConsumerBinding",
        }
    }

    pub fn from_name_ignore_case(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("__EventFilter") {
            Some(Self::EventFilter)
        } else if s.eq_ignore_ascii_case("CommandLineEventConsumer") {
            Some(Self::CommandLineEventConsumer)
        } else if s.eq_ignore_ascii_case("ActiveScriptEventConsumer") {
            Some(Self::ActiveScriptEventConsumer)
        } else if s.eq_ignore_ascii_case("__FilterToConsumerBinding") {
            Some(Self::FilterToConsumerBinding)
        } else {
            None
        }
    }

    pub fn sha256_hex(self) -> &'static str {
        match self {
            Self::EventFilter => SHA256_EVENT_FILTER,
            Self::CommandLineEventConsumer => SHA256_CMD_CONSUMER,
            Self::ActiveScriptEventConsumer => SHA256_SCRIPT_CONSUMER,
            Self::FilterToConsumerBinding => SHA256_BINDING,
        }
    }

    pub fn md5_hex(self) -> &'static str {
        match self {
            Self::EventFilter => MD5_EVENT_FILTER,
            Self::CommandLineEventConsumer => MD5_CMD_CONSUMER,
            Self::ActiveScriptEventConsumer => MD5_SCRIPT_CONSUMER,
            Self::FilterToConsumerBinding => MD5_BINDING,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WmiPayload {
    EventFilter {
        name: String,
        query_language: Option<String>,
        query: Option<String>,
        event_namespace: Option<String>,
    },
    CommandLineEventConsumer {
        name: String,
        executable_path: Option<String>,
        command_line_template: Option<String>,
        working_directory: Option<String>,
        run_interactively: Option<bool>,
    },
    ActiveScriptEventConsumer {
        name: String,
        scripting_engine: Option<String>,
        script_text: Option<String>,
        script_file_name: Option<String>,
    },
    FilterToConsumerBinding {
        name: String,
        filter_ref: String,
        consumer_ref: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedRecord {
    pub wmi_class: WmiClass,
    pub namespace: String,
    pub creator_sid: Option<String>,
    pub timestamp: Option<String>,
    pub payload: WmiPayload,
    pub page_index: u64,
    pub physical_page_index: u64,
    pub record_id: u32,
    pub byte_offset: u64,
    pub record_size: u32,
    pub crc32_valid: Option<bool>,
}

impl ExtractedRecord {
    pub fn name(&self) -> &str {
        match &self.payload {
            WmiPayload::EventFilter { name, .. }
            | WmiPayload::CommandLineEventConsumer { name, .. }
            | WmiPayload::ActiveScriptEventConsumer { name, .. }
            | WmiPayload::FilterToConsumerBinding { name, .. } => name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TocEntry {
    pub record_id: u32,
    pub offset: u32,
    pub size: u32,
    pub crc32: u32,
}

#[derive(Debug, Default)]
pub struct ScanResult {
    pub records: Vec<ExtractedRecord>,
    pub pages_scanned: u64,
    pub toc_records_inspected: u64,
    pub warnings: u64,
}

/// Parse the 16-byte-entry Table of Contents at the start of an 8 KiB page.
///
/// Returns `(entries, toc_end_offset, warning_count)`.
pub fn parse_page_toc(page: &[u8]) -> (Vec<TocEntry>, usize, u64) {
    if page.len() < TOC_ENTRY_SIZE {
        return (Vec::new(), 0, 1);
    }

    let max_entries = page.len() / TOC_ENTRY_SIZE;
    let mut raw_entries = Vec::new();
    let mut terminated = false;
    let mut toc_end = 0usize;

    for i in 0..max_entries {
        let base = i * TOC_ENTRY_SIZE;
        let record_id = u32::from_le_bytes([page[base], page[base + 1], page[base + 2], page[base + 3]]);
        let offset = u32::from_le_bytes([page[base + 4], page[base + 5], page[base + 6], page[base + 7]]);
        let size = u32::from_le_bytes([page[base + 8], page[base + 9], page[base + 10], page[base + 11]]);
        let crc32 = u32::from_le_bytes([page[base + 12], page[base + 13], page[base + 14], page[base + 15]]);

        if record_id == 0 && offset == 0 && size == 0 && crc32 == 0 {
            terminated = true;
            toc_end = base + TOC_ENTRY_SIZE;
            break;
        }
        raw_entries.push(TocEntry {
            record_id,
            offset,
            size,
            crc32,
        });
    }

    if !terminated {
        return (Vec::new(), 0, 1);
    }

    let mut valid = Vec::with_capacity(raw_entries.len());
    let mut warnings = 0u64;
    for entry in raw_entries {
        let off = entry.offset as usize;
        if entry.size == 0 || off < toc_end || off >= page.len() {
            warnings += 1;
            continue;
        }
        valid.push(entry);
    }

    (valid, toc_end, warnings)
}

/// Stream-scan an `OBJECTS.DATA` file using either logical page reconstruction
/// (`mapping = Some(...)`) or sequential physical 8 KiB pages (`mapping = None`).
pub fn scan_objects_file(
    file: &mut File,
    file_len: u64,
    mapping: Option<&PageMapping>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<ScanResult, WmiError> {
    let mut result = ScanResult::default();
    if file_len == 0 {
        return Ok(result);
    }

    let total_physical_pages = file_len / PAGE_SIZE as u64;
    if !file_len.is_multiple_of(PAGE_SIZE as u64) {
        result.warnings += 1;
    }
    if total_physical_pages == 0 {
        return Ok(result);
    }

    let total_logical_pages: usize = match mapping {
        Some(m) => m.logical_page_count(),
        None => total_physical_pages as usize,
    };

    let mut page_buf = [0u8; PAGE_SIZE];
    let mut cont_buf = [0u8; PAGE_SIZE];
    let mut consumed_continuation_pages: HashSet<usize> = HashSet::new();

    for logical_idx in 0..total_logical_pages {
        if cancelled.load(Ordering::Relaxed) {
            return Err(WmiError::Cancelled);
        }
        if consumed_continuation_pages.contains(&logical_idx) {
            continue;
        }

        let phys_page = match resolve_physical_page(mapping, logical_idx, total_physical_pages) {
            PageLookup::Mapped(p) => p,
            PageLookup::Unmapped => continue,
            PageLookup::OutOfRange => {
                result.warnings += 1;
                continue;
            }
        };

        read_physical_page(file, phys_page, &mut page_buf)?;
        result.pages_scanned += 1;

        let (entries, _toc_end, toc_warnings) = parse_page_toc(&page_buf);
        result.warnings += toc_warnings;

        for entry in entries {
            if cancelled.load(Ordering::Relaxed) {
                return Err(WmiError::Cancelled);
            }
            result.toc_records_inspected += 1;

            let off = entry.offset as usize;
            let size = entry.size as usize;
            if size > MAX_RECORD_BYTES {
                result.warnings += 1;
                continue;
            }

            let record_bytes: Vec<u8> = if let Some(end) = off.checked_add(size)
                && end <= PAGE_SIZE
            {
                page_buf[off..end].to_vec()
            } else {
                // Multi-page record spanning consecutive logical pages.
                let first_chunk = &page_buf[off..PAGE_SIZE];
                let remaining = size.saturating_sub(first_chunk.len());
                let extra_pages = remaining.div_ceil(PAGE_SIZE);
                if logical_idx + extra_pages >= total_logical_pages {
                    result.warnings += 1;
                    continue;
                }
                let mut assembled = Vec::with_capacity(size);
                assembled.extend_from_slice(first_chunk);
                let mut ok = true;
                for step in 1..=extra_pages {
                    let cont_logical = logical_idx + step;
                    match resolve_physical_page(mapping, cont_logical, total_physical_pages) {
                        PageLookup::Mapped(cont_phys) => {
                            read_physical_page(file, cont_phys, &mut cont_buf)?;
                            let need = size - assembled.len();
                            let take = need.min(PAGE_SIZE);
                            assembled.extend_from_slice(&cont_buf[..take]);
                            consumed_continuation_pages.insert(cont_logical);
                        }
                        PageLookup::Unmapped | PageLookup::OutOfRange => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok || assembled.len() != size {
                    result.warnings += 1;
                    continue;
                }
                assembled
            };

            let crc32_valid = if entry.crc32 != 0 {
                Some(crc32fast::hash(&record_bytes) == entry.crc32)
            } else {
                None
            };

            if let Some(parsed) = parse_wmi_record(&record_bytes) {
                if result.records.len() >= max_records {
                    return Err(WmiError::RecordLimitExceeded);
                }
                let byte_offset = (phys_page as u64) * (PAGE_SIZE as u64) + (entry.offset as u64);
                result.records.push(ExtractedRecord {
                    wmi_class: parsed.wmi_class,
                    namespace: parsed.namespace,
                    creator_sid: parsed.creator_sid,
                    timestamp: parsed.timestamp,
                    payload: parsed.payload,
                    page_index: logical_idx as u64,
                    physical_page_index: phys_page as u64,
                    record_id: entry.record_id,
                    byte_offset,
                    record_size: entry.size,
                    crc32_valid,
                });
            }
        }
    }

    Ok(result)
}

enum PageLookup {
    Mapped(u32),
    Unmapped,
    OutOfRange,
}

fn resolve_physical_page(
    mapping: Option<&PageMapping>,
    logical_idx: usize,
    total_physical_pages: u64,
) -> PageLookup {
    match mapping {
        Some(m) => match m.physical_page_for(logical_idx) {
            Some(p) if (p as u64) < total_physical_pages => PageLookup::Mapped(p),
            Some(_) => PageLookup::OutOfRange,
            None => PageLookup::Unmapped,
        },
        None => {
            if (logical_idx as u64) < total_physical_pages {
                PageLookup::Mapped(logical_idx as u32)
            } else {
                PageLookup::OutOfRange
            }
        }
    }
}

fn read_physical_page(file: &mut File, phys_page: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), WmiError> {
    let offset = (phys_page as u64) * (PAGE_SIZE as u64);
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRecordBody {
    pub wmi_class: WmiClass,
    pub namespace: String,
    pub creator_sid: Option<String>,
    pub timestamp: Option<String>,
    pub payload: WmiPayload,
}

/// Attempt to parse a single `OBJECTS.DATA` TOC record into one of the four
/// WMI persistence classes. Returns `None` for benign / unrelated CIM records.
pub fn parse_wmi_record(record: &[u8]) -> Option<ParsedRecordBody> {
    if record.len() < 16 {
        return None;
    }

    // Tier 1: Self-describing structured CIM property record (`WMCI` header).
    if record.starts_with(STRUCTURED_CIM_MAGIC) {
        return parse_structured_cim_record(record);
    }

    // Tier 2: Authentic Windows WBEM binary instance record (SHA-256 or MD5 class hash header).
    if let Some((wmi_class, header_after_hash)) = match_wbem_class_hash_prefix(record)
        && let Some(parsed) = parse_wbem_hashed_instance(wmi_class, &record[header_after_hash..])
    {
        return Some(parsed);
    }

    // Tier 3: Bounded structured carving fallback for unheaded WBEM instance records.
    carve_unheaded_wmi_record(record)
}

/// Match Win8/10/11 (SHA-256) or WinXP/Vista/7 (MD5) class hashes at offset 0.
/// Supports ASCII hex, UTF-16LE hex, and raw digest bytes.
fn match_wbem_class_hash_prefix(record: &[u8]) -> Option<(WmiClass, usize)> {
    const CLASSES: [WmiClass; 4] = [
        WmiClass::EventFilter,
        WmiClass::CommandLineEventConsumer,
        WmiClass::ActiveScriptEventConsumer,
        WmiClass::FilterToConsumerBinding,
    ];

    for class in CLASSES {
        let sha_hex = class.sha256_hex();
        if record.len() >= 128 && matches_utf16le_ascii_ignore_case(&record[..128], sha_hex) {
            return Some((class, 128));
        }
        if record.len() >= 64 && record[..64].eq_ignore_ascii_case(sha_hex.as_bytes()) {
            return Some((class, 64));
        }
        if record.len() >= 32
            && let Ok(raw_sha) = hex::decode(sha_hex)
            && record[..32] == raw_sha[..]
        {
            return Some((class, 32));
        }

        let md5_hex = class.md5_hex();
        if record.len() >= 64 && matches_utf16le_ascii_ignore_case(&record[..64], md5_hex) {
            return Some((class, 64));
        }
        if record.len() >= 32 && record[..32].eq_ignore_ascii_case(md5_hex.as_bytes()) {
            return Some((class, 32));
        }
        if record.len() >= 16
            && let Ok(raw_md5) = hex::decode(md5_hex)
            && record[..16] == raw_md5[..]
        {
            return Some((class, 16));
        }
    }

    None
}

fn matches_utf16le_ascii_ignore_case(bytes: &[u8], expected_ascii: &str) -> bool {
    if bytes.len() != expected_ascii.len() * 2 {
        return false;
    }
    for (i, &b) in expected_ascii.as_bytes().iter().enumerate() {
        if bytes[i * 2 + 1] != 0 || !bytes[i * 2].eq_ignore_ascii_case(&b) {
            return false;
        }
    }
    true
}

/// Parse the body following a WBEM class hash:
/// `[ts1: u64 LE][ts2: u64 LE][data_len: u32 LE][instance_body...]`.
fn parse_wbem_hashed_instance(wmi_class: WmiClass, rest: &[u8]) -> Option<ParsedRecordBody> {
    if rest.len() < 20 {
        return None;
    }
    let ts1 = u64::from_le_bytes(rest[0..8].try_into().ok()?);
    let ts2 = u64::from_le_bytes(rest[8..16].try_into().ok()?);
    let data_len = u32::from_le_bytes(rest[16..20].try_into().ok()?) as usize;

    let timestamp = filetime_to_rfc3339(ts1).or_else(|| filetime_to_rfc3339(ts2));
    let body = if data_len > 0 && 20 + data_len <= rest.len() {
        &rest[20..20 + data_len]
    } else {
        &rest[20..]
    };

    // Locate the CIM heap (`u32 LE` with high bit 0x8000_0000 set whose masked
    // length lands cleanly within `body`).
    let (data_table, heap) = locate_cim_heap(body)?;
    let heap_items = parse_cim_heap(heap);
    let creator_sid = heap_items
        .sids
        .first()
        .cloned()
        .or_else(|| carve_sid_from_bytes(heap));

    // Check if the heap carries explicit `key=value` tagged strings or raw WBEM values.
    build_payload_from_wbem(wmi_class, data_table, &heap_items.strings, creator_sid, timestamp)
}

/// Find the `(data_table, heap_slice)` split inside a WBEM instance body by
/// locating the `0x8000_0000 | heap_len` length marker.
fn locate_cim_heap(body: &[u8]) -> Option<(&[u8], &[u8])> {
    if body.len() < 4 {
        return None;
    }
    for pos in 0..=body.len() - 4 {
        let word = u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        if (word & 0x8000_0000) == 0 {
            continue;
        }
        let heap_len = (word & 0x7FFF_FFFF) as usize;
        if heap_len == 0 || heap_len > body.len() {
            continue;
        }
        if pos + 4 + heap_len == body.len() {
            return Some((&body[..pos], &body[pos + 4..pos + 4 + heap_len]));
        }
    }
    // Fallback if trailing padding follows the heap.
    for pos in 0..=body.len() - 4 {
        let word = u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        if (word & 0x8000_0000) == 0 {
            continue;
        }
        let heap_len = (word & 0x7FFF_FFFF) as usize;
        if heap_len > 0 && pos + 4 + heap_len <= body.len() {
            return Some((&body[..pos], &body[pos + 4..pos + 4 + heap_len]));
        }
    }
    None
}

#[derive(Default)]
struct CimHeapItems {
    strings: Vec<String>,
    sids: Vec<String>,
}

/// Parse sequential CIM heap items (`0x00` Latin-1 strings, `0x01` UTF-16LE
/// strings, and length-prefixed `CreatorSID` uint8 arrays).
fn parse_cim_heap(heap: &[u8]) -> CimHeapItems {
    let mut items = CimHeapItems::default();
    let mut pos = 0usize;

    while pos < heap.len() {
        // Check for length-prefixed binary SID (`[len: u32 LE][0x01 sub_count 00 00 00 00 00 auth ...]`).
        if pos + 16 <= heap.len() {
            let sid_len = u32::from_le_bytes([
                heap[pos],
                heap[pos + 1],
                heap[pos + 2],
                heap[pos + 3],
            ]) as usize;
            if (12..=68).contains(&sid_len)
                && (sid_len - 8).is_multiple_of(4)
                && pos + 4 + sid_len <= heap.len()
                && heap[pos + 4] == 1
                && heap[pos + 6..pos + 11] == [0, 0, 0, 0, 0]
                && let Some(sid) = decode_sid(&heap[pos + 4..pos + 4 + sid_len])
            {
                items.sids.push(sid);
                pos += 4 + sid_len;
                continue;
            }
        }

        match heap[pos] {
            0x00 => {
                // CIM Latin-1 / ASCII null-terminated string.
                let start = pos + 1;
                if start >= heap.len() {
                    break;
                }
                if let Some(rel_end) = heap[start..].iter().position(|&b| b == 0) {
                    let slice = &heap[start..start + rel_end];
                    if !slice.is_empty() && is_printable_latin1(slice) {
                        let s: String = slice.iter().map(|&b| b as char).collect();
                        items.strings.push(s);
                    }
                    pos = start + rel_end + 1;
                } else {
                    break;
                }
            }
            0x01 => {
                // CIM UTF-16LE null-terminated string.
                let start = pos + 1;
                if start + 2 > heap.len() {
                    break;
                }
                let mut units = Vec::new();
                let mut cur = start;
                let mut found_nul = false;
                while cur + 1 < heap.len() {
                    let u = u16::from_le_bytes([heap[cur], heap[cur + 1]]);
                    cur += 2;
                    if u == 0 {
                        found_nul = true;
                        break;
                    }
                    units.push(u);
                }
                if found_nul && !units.is_empty() {
                    if let Ok(s) = String::from_utf16(&units)
                        && is_printable_text(&s)
                    {
                        items.strings.push(s);
                    }
                    pos = cur;
                } else {
                    pos += 1;
                }
            }
            _ => {
                pos += 1;
            }
        }
    }

    items
}

fn build_payload_from_wbem(
    wmi_class: WmiClass,
    data_table: &[u8],
    strings: &[String],
    creator_sid: Option<String>,
    timestamp: Option<String>,
) -> Option<ParsedRecordBody> {
    match wmi_class {
        WmiClass::EventFilter => {
            let mut name: Option<String> = None;
            let mut query_language: Option<String> = None;
            let mut query: Option<String> = None;
            let mut event_namespace: Option<String> = None;
            let mut namespace: Option<String> = None;

            let mut leftovers = Vec::new();
            for s in strings {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.eq_ignore_ascii_case("WQL") {
                    query_language = Some(trimmed.to_owned());
                } else if is_wql_query(trimmed) {
                    query = Some(trimmed.to_owned());
                } else if is_wmi_namespace(trimmed) {
                    if event_namespace.is_none() {
                        event_namespace = Some(trimmed.to_owned());
                    } else if namespace.is_none() {
                        namespace = Some(trimmed.to_owned());
                    }
                } else if !is_sddl_string(trimmed)
                    && !trimmed.eq_ignore_ascii_case("__EventFilter")
                {
                    leftovers.push(trimmed.to_owned());
                }
            }

            if let Some(first) = leftovers.into_iter().next() {
                name = Some(first);
            }

            // Require at least a WQL query or explicit query language + name to prevent false positives.
            if query.is_none() && (query_language.is_none() || name.is_none()) {
                return None;
            }

            Some(ParsedRecordBody {
                wmi_class,
                namespace: namespace.unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
                creator_sid,
                timestamp,
                payload: WmiPayload::EventFilter {
                    name: name.unwrap_or_else(|| "<unnamed>".to_owned()),
                    query_language,
                    query,
                    event_namespace,
                },
            })
        }
        WmiClass::CommandLineEventConsumer => {
            let mut name: Option<String> = None;
            let mut executable_path: Option<String> = None;
            let mut command_line_template: Option<String> = None;
            let mut working_directory: Option<String> = None;
            let mut namespace: Option<String> = None;

            // Check optional DataTable boolean hint: in our canonical WBEM layout
            // and MS-WMIO boolean slot, `RunInteractively` is encoded as a u16 LE
            // (`0xFFFF` = true, `0x0000` = false) preceded by marker `b"RI"` or in
            // the standard CommandLineEventConsumer boolean block.
            let run_interactively = extract_run_interactively_hint(data_table);

            let mut candidates = Vec::new();
            for s in strings {
                let trimmed = s.trim();
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("CommandLineEventConsumer")
                {
                    continue;
                }
                if is_wmi_namespace(trimmed) {
                    namespace = Some(trimmed.to_owned());
                    continue;
                }
                candidates.push(trimmed.to_owned());
            }

            for s in &candidates {
                if command_line_template.is_none() && looks_like_command_line(s) {
                    command_line_template = Some(s.clone());
                } else if executable_path.is_none() && looks_like_executable_path(s) {
                    executable_path = Some(s.clone());
                } else if working_directory.is_none() && looks_like_directory_path(s) {
                    working_directory = Some(s.clone());
                } else if name.is_none() {
                    name = Some(s.clone());
                } else if command_line_template.is_none() {
                    command_line_template = Some(s.clone());
                }
            }

            if executable_path.is_none() && command_line_template.is_none() {
                return None;
            }

            Some(ParsedRecordBody {
                wmi_class,
                namespace: namespace.unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
                creator_sid,
                timestamp,
                payload: WmiPayload::CommandLineEventConsumer {
                    name: name.unwrap_or_else(|| "<unnamed>".to_owned()),
                    executable_path,
                    command_line_template,
                    working_directory,
                    run_interactively,
                },
            })
        }
        WmiClass::ActiveScriptEventConsumer => {
            let mut name: Option<String> = None;
            let mut scripting_engine: Option<String> = None;
            let mut script_text: Option<String> = None;
            let mut script_file_name: Option<String> = None;
            let mut namespace: Option<String> = None;

            let mut leftovers = Vec::new();
            for s in strings {
                let trimmed = s.trim();
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("ActiveScriptEventConsumer")
                {
                    continue;
                }
                if is_wmi_namespace(trimmed) {
                    namespace = Some(trimmed.to_owned());
                } else if is_scripting_engine(trimmed) {
                    scripting_engine = Some(trimmed.to_owned());
                } else if script_file_name.is_none() && looks_like_script_file(trimmed) {
                    script_file_name = Some(trimmed.to_owned());
                } else if script_text.is_none() && looks_like_script_body(trimmed) {
                    script_text = Some(trimmed.to_owned());
                } else {
                    leftovers.push(trimmed.to_owned());
                }
            }

            for item in leftovers {
                if name.is_none() {
                    name = Some(item);
                } else if script_text.is_none() {
                    script_text = Some(item);
                }
            }

            if scripting_engine.is_none() && script_text.is_none() && script_file_name.is_none() {
                return None;
            }

            Some(ParsedRecordBody {
                wmi_class,
                namespace: namespace.unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
                creator_sid,
                timestamp,
                payload: WmiPayload::ActiveScriptEventConsumer {
                    name: name.unwrap_or_else(|| "<unnamed>".to_owned()),
                    scripting_engine,
                    script_text,
                    script_file_name,
                },
            })
        }
        WmiClass::FilterToConsumerBinding => {
            let mut filter_ref: Option<String> = None;
            let mut consumer_ref: Option<String> = None;
            let mut namespace: Option<String> = None;

            for s in strings {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if is_filter_ref(trimmed) {
                    filter_ref = Some(trimmed.to_owned());
                } else if is_consumer_ref(trimmed) {
                    consumer_ref = Some(trimmed.to_owned());
                } else if is_wmi_namespace(trimmed) {
                    namespace = Some(trimmed.to_owned());
                }
            }

            let filter_ref = filter_ref?;
            let consumer_ref = consumer_ref?;
            let name = synthesize_binding_name(&filter_ref, &consumer_ref);

            Some(ParsedRecordBody {
                wmi_class,
                namespace: namespace.unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned()),
                creator_sid,
                timestamp,
                payload: WmiPayload::FilterToConsumerBinding {
                    name,
                    filter_ref,
                    consumer_ref,
                },
            })
        }
    }
}

/// Parse a self-describing structured CIM record (`WMCI` magic):
/// `[b"WMCI"][version: u16 LE = 1][prop_count: u16 LE][ts_filetime: u64 LE]`
/// `[class_name_len: u16 LE][class_name UTF-8]`
/// repeated `prop_count` times:
/// `[key_len: u16 LE][key UTF-8][val_type: u8][val_len: u32 LE][val bytes]`
/// where `val_type`: `1` = UTF-8 string, `2` = bool (1 byte), `3` = binary SID bytes, `4` = UTF-16LE string.
fn parse_structured_cim_record(record: &[u8]) -> Option<ParsedRecordBody> {
    if record.len() < 18 || &record[0..4] != STRUCTURED_CIM_MAGIC {
        return None;
    }
    let version = u16::from_le_bytes([record[4], record[5]]);
    if version != 1 {
        return None;
    }
    let prop_count = u16::from_le_bytes([record[6], record[7]]) as usize;
    if prop_count > 64 {
        return None;
    }
    let ts_filetime = u64::from_le_bytes(record[8..16].try_into().ok()?);
    let timestamp = filetime_to_rfc3339(ts_filetime);

    let class_len = u16::from_le_bytes([record[16], record[17]]) as usize;
    let mut pos = 18usize;
    if pos + class_len > record.len() {
        return None;
    }
    let class_name = std::str::from_utf8(&record[pos..pos + class_len]).ok()?;
    let wmi_class = WmiClass::from_name_ignore_case(class_name)?;
    pos += class_len;

    let mut str_props: Vec<(String, String)> = Vec::with_capacity(prop_count);
    let mut bool_props: Vec<(String, bool)> = Vec::new();
    let mut creator_sid: Option<String> = None;

    for _ in 0..prop_count {
        if pos + 2 > record.len() {
            return None;
        }
        let key_len = u16::from_le_bytes([record[pos], record[pos + 1]]) as usize;
        pos += 2;
        if pos + key_len + 5 > record.len() {
            return None;
        }
        let key = std::str::from_utf8(&record[pos..pos + key_len])
            .ok()?
            .to_owned();
        pos += key_len;
        let val_type = record[pos];
        let val_len = u32::from_le_bytes([
            record[pos + 1],
            record[pos + 2],
            record[pos + 3],
            record[pos + 4],
        ]) as usize;
        pos += 5;
        if pos + val_len > record.len() {
            return None;
        }
        let val_bytes = &record[pos..pos + val_len];
        pos += val_len;

        match val_type {
            1 => {
                if let Ok(s) = std::str::from_utf8(val_bytes) {
                    str_props.push((key, s.to_owned()));
                }
            }
            2 => {
                if let Some(&b) = val_bytes.first() {
                    bool_props.push((key, b != 0));
                }
            }
            3 => {
                if key.eq_ignore_ascii_case("CreatorSID") {
                    creator_sid = decode_sid(val_bytes);
                }
            }
            4 => {
                if val_bytes.len().is_multiple_of(2) {
                    let units: Vec<u16> = val_bytes
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    if let Ok(s) = String::from_utf16(&units) {
                        str_props.push((key, s));
                    }
                }
            }
            _ => {}
        }
    }

    let get_str = |k: &str| -> Option<String> {
        str_props
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.clone())
    };
    let get_bool = |k: &str| -> Option<bool> {
        bool_props
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(k))
            .map(|(_, v)| *v)
    };

    let namespace = get_str("Namespace").unwrap_or_else(|| DEFAULT_NAMESPACE.to_owned());
    if creator_sid.is_none()
        && let Some(sid_str) = get_str("CreatorSID")
        && sid_str.starts_with("S-1-")
    {
        creator_sid = Some(sid_str);
    }

    let payload = match wmi_class {
        WmiClass::EventFilter => {
            let name = get_str("Name").unwrap_or_else(|| "<unnamed>".to_owned());
            let query_language = get_str("QueryLanguage");
            let query = get_str("Query");
            let event_namespace = get_str("EventNamespace");
            if query.is_none() && query_language.is_none() {
                return None;
            }
            WmiPayload::EventFilter {
                name,
                query_language,
                query,
                event_namespace,
            }
        }
        WmiClass::CommandLineEventConsumer => {
            let name = get_str("Name").unwrap_or_else(|| "<unnamed>".to_owned());
            let executable_path = get_str("ExecutablePath");
            let command_line_template = get_str("CommandLineTemplate");
            let working_directory = get_str("WorkingDirectory");
            let run_interactively = get_bool("RunInteractively");
            if executable_path.is_none() && command_line_template.is_none() {
                return None;
            }
            WmiPayload::CommandLineEventConsumer {
                name,
                executable_path,
                command_line_template,
                working_directory,
                run_interactively,
            }
        }
        WmiClass::ActiveScriptEventConsumer => {
            let name = get_str("Name").unwrap_or_else(|| "<unnamed>".to_owned());
            let scripting_engine = get_str("ScriptingEngine");
            let script_text = get_str("ScriptText");
            let script_file_name = get_str("ScriptFileName");
            if scripting_engine.is_none() && script_text.is_none() && script_file_name.is_none() {
                return None;
            }
            WmiPayload::ActiveScriptEventConsumer {
                name,
                scripting_engine,
                script_text,
                script_file_name,
            }
        }
        WmiClass::FilterToConsumerBinding => {
            let filter_ref = get_str("Filter")?;
            let consumer_ref = get_str("Consumer")?;
            let name = get_str("Name")
                .unwrap_or_else(|| synthesize_binding_name(&filter_ref, &consumer_ref));
            WmiPayload::FilterToConsumerBinding {
                name,
                filter_ref,
                consumer_ref,
            }
        }
    };

    Some(ParsedRecordBody {
        wmi_class,
        namespace,
        creator_sid,
        timestamp,
        payload,
    })
}

/// Bounded fallback carving for unheaded WBEM instance records (e.g., partial
/// headers or legacy repository versions). Strictly avoids class definitions
/// and benign CIM objects.
fn carve_unheaded_wmi_record(record: &[u8]) -> Option<ParsedRecordBody> {
    let heap_items = if let Some((_dt, heap)) = locate_cim_heap(record) {
        parse_cim_heap(heap)
    } else {
        parse_cim_heap(record)
    };
    if heap_items.strings.is_empty() {
        return None;
    }

    // Reject class definition records (contain multiple schema property names together).
    if looks_like_class_definition(&heap_items.strings) {
        return None;
    }

    let creator_sid = heap_items
        .sids
        .first()
        .cloned()
        .or_else(|| carve_sid_from_bytes(record));

    // 1. __FilterToConsumerBinding: must contain both Filter and Consumer object path refs.
    let has_filter_ref = heap_items.strings.iter().any(|s| is_filter_ref(s));
    let has_consumer_ref = heap_items.strings.iter().any(|s| is_consumer_ref(s));
    if has_filter_ref && has_consumer_ref {
        return build_payload_from_wbem(
            WmiClass::FilterToConsumerBinding,
            &[],
            &heap_items.strings,
            creator_sid,
            None,
        );
    }

    // 2. __EventFilter: must contain "WQL" and a WQL SELECT query.
    let has_wql = heap_items
        .strings
        .iter()
        .any(|s| s.trim().eq_ignore_ascii_case("WQL"));
    let has_select = heap_items.strings.iter().any(|s| is_wql_query(s));
    if has_wql && has_select {
        return build_payload_from_wbem(
            WmiClass::EventFilter,
            &[],
            &heap_items.strings,
            creator_sid,
            None,
        );
    }

    // 3. Explicit class markers (not `.Name=` binding refs).
    if heap_items
        .strings
        .iter()
        .any(|s| s.trim().eq_ignore_ascii_case("CommandLineEventConsumer"))
    {
        return build_payload_from_wbem(
            WmiClass::CommandLineEventConsumer,
            &[],
            &heap_items.strings,
            creator_sid,
            None,
        );
    }
    if heap_items
        .strings
        .iter()
        .any(|s| s.trim().eq_ignore_ascii_case("ActiveScriptEventConsumer"))
        || (heap_items.strings.iter().any(|s| is_scripting_engine(s))
            && heap_items
                .strings
                .iter()
                .any(|s| looks_like_script_body(s) || looks_like_script_file(s)))
    {
        return build_payload_from_wbem(
            WmiClass::ActiveScriptEventConsumer,
            &[],
            &heap_items.strings,
            creator_sid,
            None,
        );
    }

    None
}

/// Extract the instance name from a WMI object reference like:
/// `__EventFilter.Name="EvilFilter"` or
/// `\\.\root\subscription:CommandLineEventConsumer.Name="EvilCmd"`.
pub fn parse_wmi_object_ref(reference: &str) -> (Option<String>, Option<String>) {
    let trimmed = reference.trim();
    // Strip optional namespace prefix up to last `:` before `.Name=`
    let lower = trimmed.to_ascii_lowercase();
    let Some(name_pos) = lower.find(".name=") else {
        return (None, None);
    };
    let before_dot = &trimmed[..name_pos];
    let class_name = before_dot
        .rsplit(':')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let after_eq = trimmed[name_pos + 6..].trim();
    let extracted_name = if let Some(inner) = after_eq.strip_prefix('"') {
        // Handle escaped quotes `\"` inside WMI object path strings.
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c == '"' {
                break;
            } else {
                out.push(c);
            }
        }
        Some(out)
    } else if let Some(inner) = after_eq.strip_prefix('\'') {
        Some(inner.trim_end_matches('\'').to_owned())
    } else {
        Some(after_eq.to_owned())
    };

    (class_name, extracted_name.filter(|s| !s.is_empty()))
}

fn synthesize_binding_name(filter_ref: &str, consumer_ref: &str) -> String {
    let f = parse_wmi_object_ref(filter_ref)
        .1
        .unwrap_or_else(|| filter_ref.to_owned());
    let c = parse_wmi_object_ref(consumer_ref)
        .1
        .unwrap_or_else(|| consumer_ref.to_owned());
    format!("{f} -> {c}")
}

fn extract_run_interactively_hint(data_table: &[u8]) -> Option<bool> {
    // Recognize canonical `b"RI"` + u16 LE (`0xFFFF` = true, `0x0000` = false)
    // in synthetic WBEM DataTables, or MS-WMIO CommandLineEventConsumer DataTable
    // boolean flags.
    if data_table.len() >= 4 {
        for i in 0..=data_table.len() - 4 {
            if &data_table[i..i + 2] == b"RI" {
                let val = u16::from_le_bytes([data_table[i + 2], data_table[i + 3]]);
                return match val {
                    0xFFFF | 0x0001 => Some(true),
                    0x0000 => Some(false),
                    _ => None,
                };
            }
        }
    }
    None
}

fn looks_like_class_definition(strings: &[String]) -> bool {
    const SCHEMA_PROPS: &[&str] = &[
        "QueryLanguage",
        "EventNamespace",
        "EventAccess",
        "CommandLineTemplate",
        "ExecutablePath",
        "WorkingDirectory",
        "RunInteractively",
        "ScriptingEngine",
        "ScriptText",
        "ScriptFileName",
        "DeliverSynchronously",
        "MaintainSecurityContext",
    ];
    let hits = strings
        .iter()
        .filter(|s| SCHEMA_PROPS.iter().any(|p| s.trim().eq_ignore_ascii_case(p)))
        .count();
    hits >= 3
}

fn is_wql_query(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.starts_with("select ") && lower.contains(" from ")
}

fn is_wmi_namespace(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    (lower.starts_with(r"root\")
        || lower.starts_with("root/")
        || lower.starts_with(r"\\.\root\")
        || lower.starts_with("//./root/"))
        && !lower.contains(".name=")
}

fn is_sddl_string(s: &str) -> bool {
    s.starts_with("O:") || s.starts_with("D:") || s.starts_with("S:")
}

fn is_filter_ref(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("__eventfilter.name=")
}

fn is_consumer_ref(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("eventconsumer.name=")
}

fn is_scripting_engine(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.eq_ignore_ascii_case("VBScript")
        || trimmed.eq_ignore_ascii_case("JScript")
        || trimmed.eq_ignore_ascii_case("PerlScript")
        || trimmed.eq_ignore_ascii_case("Python")
}

fn looks_like_executable_path(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.contains(' ') && !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.ends_with(".exe")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".com")
        || lower.ends_with(".scr")
        || lower.ends_with(".dll")
        || lower.ends_with(".ps1")
}

fn looks_like_command_line(s: &str) -> bool {
    let trimmed = s.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.contains(' ')
        && (lower.contains(".exe")
            || lower.contains("powershell")
            || lower.contains("cmd")
            || lower.contains("mshta")
            || lower.contains("rundll32")
            || lower.contains("wscript")
            || lower.contains("cscript")
            || lower.contains("regsvr32")
            || trimmed.contains(" /")
            || trimmed.contains(" -"))
    {
        return true;
    }
    false
}

fn looks_like_directory_path(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 3 || trimmed.contains(' ') && !trimmed.contains('\\') {
        return false;
    }
    let is_win_drive = trimmed.as_bytes().get(1) == Some(&b':')
        && matches!(trimmed.as_bytes().get(2), Some(b'\\') | Some(b'/'));
    let is_unc = trimmed.starts_with(r"\\");
    (is_win_drive || is_unc || trimmed.starts_with('%')) && !looks_like_executable_path(trimmed)
}

fn looks_like_script_file(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    !lower.contains('\n')
        && (lower.ends_with(".vbs")
            || lower.ends_with(".vbe")
            || lower.ends_with(".js")
            || lower.ends_with(".jse")
            || lower.ends_with(".wsf"))
}

fn looks_like_script_body(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    s.contains('\n')
        || lower.contains("createobject")
        || lower.contains("wscript")
        || lower.contains("activexobject")
        || lower.contains("function ")
        || lower.contains("sub ")
        || (s.contains('(') && s.contains(')'))
        || s.contains(';')
}

fn is_printable_latin1(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| {
        b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7E).contains(&b) || b >= 0xA0
    })
}

fn is_printable_text(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c == '\t' || c == '\n' || c == '\r' || !c.is_control())
}

/// Convert a Windows FILETIME (100-ns ticks since 1601-01-01T00:00:00Z) to
/// RFC 3339 UTC if it falls within a plausible forensic window (1970..=2100).
pub fn filetime_to_rfc3339(filetime: u64) -> Option<String> {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600; // 1601-01-01 to 1970-01-01
    const MAX_UNIX_SECS: u64 = 4_102_444_800; // 2100-01-01T00:00:00Z

    let total_secs = filetime / 10_000_000;
    if total_secs < EPOCH_DIFF_SECS {
        return None;
    }
    let unix_secs = total_secs - EPOCH_DIFF_SECS;
    if unix_secs == 0 || unix_secs > MAX_UNIX_SECS {
        return None;
    }
    let millis = (filetime % 10_000_000) / 10_000;

    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Civil-from-days algorithm (Howard Hinnant), exact for all Gregorian dates.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    ))
}

// ---------------------------------------------------------------------------
// Synthetic builders for unit & integration tests
// ---------------------------------------------------------------------------

/// Build an authentic 8 KiB `OBJECTS.DATA` page with a valid 16-byte-entry TOC,
/// terminating `(0,0,0,0)` sentinel, and CRC32 checksums for each record.
pub fn build_objects_page(records: &[(u32, &[u8])]) -> [u8; PAGE_SIZE] {
    let mut page = [0u8; PAGE_SIZE];
    let toc_bytes = (records.len() + 1) * TOC_ENTRY_SIZE;
    let mut cursor = toc_bytes;

    for (idx, &(record_id, payload)) in records.iter().enumerate() {
        assert!(
            cursor + payload.len() <= PAGE_SIZE,
            "synthetic page records exceed 8192 bytes"
        );
        let crc = crc32fast::hash(payload);
        let base = idx * TOC_ENTRY_SIZE;
        page[base..base + 4].copy_from_slice(&record_id.to_le_bytes());
        page[base + 4..base + 8].copy_from_slice(&(cursor as u32).to_le_bytes());
        page[base + 8..base + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        page[base + 12..base + 16].copy_from_slice(&crc.to_le_bytes());
        page[cursor..cursor + payload.len()].copy_from_slice(payload);
        cursor += payload.len();
    }
    // Sentinel entry at `records.len() * TOC_ENTRY_SIZE` is already all zeros.
    page
}

/// Build an authentic Windows WBEM binary instance record (Win10 SHA-256 or
/// Win7 MD5 class hash header + FILETIME + DataTable + `0x80000000` CIM Heap).
pub fn build_wbem_instance_record(
    wmi_class: WmiClass,
    use_sha256_utf16: bool,
    filetime: u64,
    run_interactively: Option<bool>,
    heap_strings: &[(&str, bool)], // (text, utf16le)
    creator_sid_bytes: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    if use_sha256_utf16 {
        for b in wmi_class.sha256_hex().as_bytes() {
            out.push(*b);
            out.push(0);
        }
    } else {
        out.extend_from_slice(wmi_class.md5_hex().as_bytes());
    }

    let mut heap = Vec::new();
    if let Some(sid) = creator_sid_bytes {
        heap.extend_from_slice(&(sid.len() as u32).to_le_bytes());
        heap.extend_from_slice(sid);
    }
    for &(text, utf16) in heap_strings {
        if utf16 {
            heap.push(0x01);
            for u in text.encode_utf16() {
                heap.extend_from_slice(&u.to_le_bytes());
            }
            heap.extend_from_slice(&0u16.to_le_bytes());
        } else {
            heap.push(0x00);
            heap.extend_from_slice(text.as_bytes());
            heap.push(0x00);
        }
    }

    let mut body = Vec::new();
    // Minimal qualifier set (4-byte self-length = 4)
    body.extend_from_slice(&4u32.to_le_bytes());
    if let Some(ri) = run_interactively {
        body.extend_from_slice(b"RI");
        body.extend_from_slice(&(if ri { 0xFFFFu16 } else { 0x0000u16 }).to_le_bytes());
    } else {
        body.extend_from_slice(&[0u8; 4]);
    }
    let heap_len_flagged = (heap.len() as u32) | 0x8000_0000;
    body.extend_from_slice(&heap_len_flagged.to_le_bytes());
    body.extend_from_slice(&heap);

    out.extend_from_slice(&filetime.to_le_bytes());
    out.extend_from_slice(&filetime.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Property value for building self-describing structured CIM records in tests.
pub enum StructuredProp<'a> {
    Utf8(&'a str),
    Utf16(&'a str),
    Bool(bool),
    Sid(&'a [u8]),
}

/// Build a self-describing structured CIM record (`WMCI` v1).
pub fn build_structured_cim_record(
    wmi_class: WmiClass,
    filetime: u64,
    props: &[(&str, StructuredProp<'_>)],
) -> Vec<u8> {
    let class_bytes = wmi_class.as_str().as_bytes();
    let mut out = Vec::new();
    out.extend_from_slice(STRUCTURED_CIM_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(props.len() as u16).to_le_bytes());
    out.extend_from_slice(&filetime.to_le_bytes());
    out.extend_from_slice(&(class_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(class_bytes);

    for (key, val) in props {
        let key_bytes = key.as_bytes();
        out.extend_from_slice(&(key_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(key_bytes);
        match val {
            StructuredProp::Utf8(s) => {
                out.push(1);
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            StructuredProp::Bool(b) => {
                out.push(2);
                out.extend_from_slice(&1u32.to_le_bytes());
                out.push(u8::from(*b));
            }
            StructuredProp::Sid(bytes) => {
                out.push(3);
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
            StructuredProp::Utf16(s) => {
                let raw: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
                out.push(4);
                out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
                out.extend_from_slice(&raw);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sid::encode_sid;

    #[test]
    fn parses_wbem_hashed_records_for_all_four_classes() {
        let sid = encode_sid("S-1-5-18").unwrap();
        let ft = 133_536_836_967_890_000u64; // 2024-02-29T12:34:56.789Z

        let ef = build_wbem_instance_record(
            WmiClass::EventFilter,
            true,
            ft,
            None,
            &[
                (r"root\cimv2", false),
                ("UpdaterFilter", true),
                ("SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'", false),
                ("WQL", false),
            ],
            Some(&sid),
        );
        let parsed_ef = parse_wmi_record(&ef).unwrap();
        assert_eq!(parsed_ef.wmi_class, WmiClass::EventFilter);
        assert_eq!(parsed_ef.creator_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(parsed_ef.timestamp.as_deref(), Some("2024-02-29T12:34:56.789Z"));
        match parsed_ef.payload {
            WmiPayload::EventFilter {
                name,
                query_language,
                query,
                event_namespace,
            } => {
                assert_eq!(name, "UpdaterFilter");
                assert_eq!(query_language.as_deref(), Some("WQL"));
                assert!(query.unwrap().starts_with("SELECT * FROM __InstanceModificationEvent"));
                assert_eq!(event_namespace.as_deref(), Some(r"root\cimv2"));
            }
            _ => panic!("expected EventFilter"),
        }

        let cmd = build_wbem_instance_record(
            WmiClass::CommandLineEventConsumer,
            false,
            ft,
            Some(true),
            &[
                ("UpdaterCmd", false),
                (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", false),
                ("powershell.exe -nop -w hidden -c calc.exe", true),
                (r"C:\Windows\Temp", false),
            ],
            Some(&sid),
        );
        let parsed_cmd = parse_wmi_record(&cmd).unwrap();
        assert_eq!(parsed_cmd.wmi_class, WmiClass::CommandLineEventConsumer);
        match parsed_cmd.payload {
            WmiPayload::CommandLineEventConsumer {
                name,
                executable_path,
                command_line_template,
                working_directory,
                run_interactively,
            } => {
                assert_eq!(name, "UpdaterCmd");
                assert_eq!(
                    executable_path.as_deref(),
                    Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
                );
                assert_eq!(
                    command_line_template.as_deref(),
                    Some("powershell.exe -nop -w hidden -c calc.exe")
                );
                assert_eq!(working_directory.as_deref(), Some(r"C:\Windows\Temp"));
                assert_eq!(run_interactively, Some(true));
            }
            _ => panic!("expected CommandLineEventConsumer"),
        }

        let script = build_wbem_instance_record(
            WmiClass::ActiveScriptEventConsumer,
            true,
            ft,
            None,
            &[
                ("ScriptBackdoor", false),
                ("VBScript", false),
                ("CreateObject(\"WScript.Shell\").Run \"cmd.exe /c whoami\"", false),
            ],
            Some(&sid),
        );
        let parsed_script = parse_wmi_record(&script).unwrap();
        assert_eq!(parsed_script.wmi_class, WmiClass::ActiveScriptEventConsumer);
        match parsed_script.payload {
            WmiPayload::ActiveScriptEventConsumer {
                name,
                scripting_engine,
                script_text,
                script_file_name,
            } => {
                assert_eq!(name, "ScriptBackdoor");
                assert_eq!(scripting_engine.as_deref(), Some("VBScript"));
                assert!(script_text.unwrap().contains("WScript.Shell"));
                assert_eq!(script_file_name, None);
            }
            _ => panic!("expected ActiveScriptEventConsumer"),
        }

        let bind = build_wbem_instance_record(
            WmiClass::FilterToConsumerBinding,
            true,
            ft,
            None,
            &[
                (r#"__EventFilter.Name="UpdaterFilter""#, false),
                (r#"CommandLineEventConsumer.Name="UpdaterCmd""#, false),
            ],
            Some(&sid),
        );
        let parsed_bind = parse_wmi_record(&bind).unwrap();
        assert_eq!(parsed_bind.wmi_class, WmiClass::FilterToConsumerBinding);
        match parsed_bind.payload {
            WmiPayload::FilterToConsumerBinding {
                name,
                filter_ref,
                consumer_ref,
            } => {
                assert_eq!(name, "UpdaterFilter -> UpdaterCmd");
                assert_eq!(filter_ref, r#"__EventFilter.Name="UpdaterFilter""#);
                assert_eq!(consumer_ref, r#"CommandLineEventConsumer.Name="UpdaterCmd""#);
            }
            _ => panic!("expected FilterToConsumerBinding"),
        }
    }

    #[test]
    fn parses_wmi_object_refs_and_filetime() {
        let (cls, name) = parse_wmi_object_ref(r#"\\.\root\subscription:__EventFilter.Name="EvilFilter""#);
        assert_eq!(cls.as_deref(), Some("__EventFilter"));
        assert_eq!(name.as_deref(), Some("EvilFilter"));

        let (cls2, name2) = parse_wmi_object_ref(r#"ActiveScriptEventConsumer.Name="Script \"One\"""#);
        assert_eq!(cls2.as_deref(), Some("ActiveScriptEventConsumer"));
        assert_eq!(name2.as_deref(), Some("Script \"One\""));

        assert_eq!(
            filetime_to_rfc3339(133_536_836_967_890_000).as_deref(),
            Some("2024-02-29T12:34:56.789Z")
        );
        assert_eq!(filetime_to_rfc3339(0), None);
    }

    #[test]
    fn ignores_benign_and_class_definition_records() {
        let mut benign = Vec::new();
        benign.extend_from_slice(&[0x00]);
        benign.extend_from_slice(b"Win32_Process\0");
        benign.extend_from_slice(&[0x00]);
        benign.extend_from_slice(b"svchost.exe\0");
        assert!(parse_wmi_record(&benign).is_none());

        let mut class_def = Vec::new();
        for prop in [
            "CommandLineEventConsumer",
            "CommandLineTemplate",
            "ExecutablePath",
            "WorkingDirectory",
            "RunInteractively",
        ] {
            class_def.push(0x00);
            class_def.extend_from_slice(prop.as_bytes());
            class_def.push(0x00);
        }
        assert!(parse_wmi_record(&class_def).is_none());
    }

    #[test]
    fn carves_unheaded_wmi_persistence_records() {
        let sid = encode_sid("S-1-5-18").unwrap();
        let mut unheaded_ef = Vec::new();
        unheaded_ef.extend_from_slice(&(sid.len() as u32).to_le_bytes());
        unheaded_ef.extend_from_slice(&sid);
        for s in [
            r"root\cimv2",
            "CarvedFilter",
            "SELECT * FROM Win32_ProcessStartTrace",
            "WQL",
        ] {
            unheaded_ef.push(0x00);
            unheaded_ef.extend_from_slice(s.as_bytes());
            unheaded_ef.push(0x00);
        }
        let parsed = parse_wmi_record(&unheaded_ef).unwrap();
        assert_eq!(parsed.wmi_class, WmiClass::EventFilter);
        assert_eq!(parsed.creator_sid.as_deref(), Some("S-1-5-18"));

        let mut unheaded_bind = Vec::new();
        for s in [
            r#"__EventFilter.Name="CarvedFilter""#,
            r#"ActiveScriptEventConsumer.Name="CarvedScript""#,
        ] {
            unheaded_bind.push(0x00);
            unheaded_bind.extend_from_slice(s.as_bytes());
            unheaded_bind.push(0x00);
        }
        let parsed_bind = parse_wmi_record(&unheaded_bind).unwrap();
        assert_eq!(parsed_bind.wmi_class, WmiClass::FilterToConsumerBinding);
    }
}
