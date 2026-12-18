use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use flate2::read::ZlibDecoder;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    lz4::{BV41_MAGIC, Lz4Error, decompress_apple_bv41, decompress_lz4_block},
    model::{
        Artifact, BLOCK_HEADER_SIZE, HEADER_SIZE, InputMessage, MAX_ARRAY_ITEMS, MAX_PATH_DEPTH,
        MAX_STRING_BYTES, PLUGIN_ID, PLUGIN_VERSION, ParseStats, PluginError, Provenance,
        SpotlightConfig, Warning, source_name, truncate_utf8,
    },
    time::{mac_absolute_f64_to_rfc3339, spotlight_varint_time_to_rfc3339},
    varint::read_spotlight_varint,
};

pub const SPOTLIGHT_MAGIC: &[u8; 4] = b"8tsd";

pub const BLOCK_TYPE_METADATA: u8 = 0x09;
pub const BLOCK_TYPE_PROPERTY_TABLE: u8 = 0x11;
pub const BLOCK_TYPE_CATEGORY_TABLE: u8 = 0x21;
pub const BLOCK_TYPE_STRING_TABLE: u8 = 0x41;
pub const BLOCK_TYPE_INDEX_TABLE: u8 = 0x81;

pub const COMPRESSION_NONE: u32 = 0;
pub const COMPRESSION_ZLIB: u32 = 1;
pub const COMPRESSION_LZ4: u32 = 2;
pub const COMPRESSION_LZFSE: u32 = 3;
pub const COMPRESSION_LZVN: u32 = 4;

pub const PROP_TYPE_BOOL_OR_NULL: u8 = 0x00;
pub const PROP_TYPE_BOOL: u8 = 0x01;
pub const PROP_TYPE_INT_02: u8 = 0x02;
pub const PROP_TYPE_INT_06: u8 = 0x06;
pub const PROP_TYPE_INT_07: u8 = 0x07;
pub const PROP_TYPE_F32: u8 = 0x08;
pub const PROP_TYPE_F64: u8 = 0x09;
pub const PROP_TYPE_DATE: u8 = 0x0A;
pub const PROP_TYPE_STRING: u8 = 0x0B;
pub const PROP_TYPE_BINARY: u8 = 0x0C;
pub const PROP_TYPE_CATEGORY_REF: u8 = 0x0E;
pub const PROP_TYPE_STRING_REF: u8 = 0x0F;

pub const PROP_FLAG_MULTIVALUE: u8 = 0x02;
pub const RECORD_FLAG_DELETED: u8 = 0x80;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_BLOCKS: usize = 65_536;
const MAX_TABLE_BLOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROPERTIES_DEFINED: usize = 16_384;
const MAX_TABLE_ENTRIES: usize = 262_144;
const MAX_BINARY_PREVIEW_BYTES: usize = 128;

pub trait SpotlightSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}

impl SpotlightSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct StoreHeader {
    #[allow(dead_code)]
    flags: u32,
    #[allow(dead_code)]
    checksum: u32,
    block0_size: u32,
    index_offsets: [u32; 5],
}

#[derive(Debug, Clone)]
struct BlockHeader {
    block_type: u32,
    logical_size: u32,
    block_size: u32,
    #[allow(dead_code)]
    flags: u32,
    compression_type: u32,
    uncompressed_size: u32,
}

#[derive(Debug, Clone)]
struct MetadataBlockRef {
    offset: u64,
    block_type: u32,
    compression_type: u32,
    uncompressed_size: u32,
    payload_offset: u64,
    payload_len: usize,
}

#[derive(Debug, Clone)]
struct PropertyDef {
    value_type: u8,
    flags: u8,
    name: String,
}

#[derive(Default)]
struct StoreTables {
    properties: HashMap<u32, PropertyDef>,
    categories: HashMap<u32, String>,
    strings: HashMap<u32, String>,
    indexes: HashMap<u32, IndexEntry>,
}

#[derive(Debug, Clone)]
enum IndexEntry {
    Ids(Vec<u32>),
    Strings(Vec<String>),
}

#[derive(Debug, Clone)]
enum PropValue {
    Bool(bool),
    Int(u64),
    IntArray(Vec<u64>),
    Float(f64),
    FloatArray(Vec<f64>),
    Date(String),
    DateArray(Vec<String>),
    String(String),
    StringArray(Vec<String>),
    BinaryHex(String),
}

impl PropValue {
    fn as_first_string(&self) -> Option<String> {
        match self {
            Self::String(s) if !s.is_empty() => Some(s.clone()),
            Self::StringArray(arr) => arr.iter().find(|s| !s.is_empty()).cloned(),
            _ => None,
        }
    }

    fn as_string_vec(&self) -> Vec<String> {
        match self {
            Self::String(s) if !s.is_empty() => vec![s.clone()],
            Self::StringArray(arr) => arr.iter().filter(|s| !s.is_empty()).cloned().collect(),
            _ => Vec::new(),
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(v) => Some(*v),
            Self::IntArray(arr) => arr.first().copied(),
            _ => None,
        }
    }

    fn as_date(&self) -> Option<String> {
        match self {
            Self::Date(d) => Some(d.clone()),
            Self::DateArray(arr) => arr.first().cloned(),
            Self::String(s) if !s.is_empty() => Some(s.clone()),
            _ => None,
        }
    }

    fn to_json_value(&self) -> Value {
        match self {
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(v) => json!(v),
            Self::IntArray(arr) => json!(arr),
            Self::Float(f) => json!(f),
            Self::FloatArray(arr) => json!(arr),
            Self::Date(d) => Value::String(d.clone()),
            Self::DateArray(arr) => json!(arr),
            Self::String(s) => Value::String(s.clone()),
            Self::StringArray(arr) => json!(arr),
            Self::BinaryHex(h) => Value::String(h.clone()),
        }
    }
}

#[derive(Debug)]
struct DecodedRecord {
    block_offset: u64,
    inode: u64,
    flags: u8,
    parent_inode: u64,
    record_updated_at: Option<String>,
    file_name: Option<String>,
    display_name: Option<String>,
    content_type: Option<String>,
    kind: Option<String>,
    file_size: Option<u64>,
    created_at: Option<String>,
    modified_at: Option<String>,
    last_used_at: Option<String>,
    downloaded_at: Option<String>,
    where_froms: Vec<String>,
    authors: Vec<String>,
    title: Option<String>,
    email_addresses: Vec<String>,
    extra_properties: Map<String, Value>,
}

pub fn parse_input(
    input: &InputMessage,
    config: &SpotlightConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn SpotlightSink,
) -> Result<ParseStats, PluginError> {
    config.validate()?;
    check_cancelled(&cancelled)?;

    let metadata = fs::symlink_metadata(&input.staged_path).map_err(|error| {
        PluginError::UnsupportedInput(format!("unable to stat staged input: {error}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input must be a regular non-symlink file".into(),
        ));
    }

    let initial_size = metadata.len();
    if initial_size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: initial_size,
            limit: config.max_input_bytes,
        });
    }
    if initial_size < HEADER_SIZE as u64 {
        return Err(PluginError::Malformed(format!(
            "file is smaller than the {HEADER_SIZE}-byte Spotlight header ({initial_size} bytes)"
        )));
    }

    let mut file = File::open(&input.staged_path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input must be a regular file".into(),
        ));
    }

    // Stream SHA-256 while capturing the 4096-byte header and enforcing max_input_bytes.
    let (sha256_hex, file_size, header_bytes) =
        hash_and_read_header(&mut file, config.max_input_bytes, &cancelled)?;

    let header = parse_store_header(&header_bytes)?;
    let source = source_name(input);

    let mut stats = ParseStats {
        bytes_read: file_size,
        ..ParseStats::default()
    };

    let mut tables = StoreTables::default();
    let mut metadata_blocks: Vec<MetadataBlockRef> = Vec::new();
    let mut visited_offsets: HashSet<u64> = HashSet::new();

    // Determine starting offset for sequential block scan.
    let scan_start = determine_scan_start(&mut file, &header, file_size, &mut stats, sink)?;

    // Pass 1: Scan all Spotlight blocks, populate property/category/string/index tables,
    // and collect metadata block descriptors.
    let mut offset = scan_start;
    let mut blocks_seen = 0usize;
    while offset < file_size {
        check_cancelled(&cancelled)?;
        if blocks_seen >= MAX_BLOCKS {
            emit_warning(
                sink,
                &mut stats,
                "BLOCK_LIMIT_REACHED",
                format!("stopped scanning after reaching maximum block limit ({MAX_BLOCKS})"),
            )?;
            break;
        }
        if !visited_offsets.insert(offset) {
            break;
        }

        let remaining = file_size - offset;
        if remaining < BLOCK_HEADER_SIZE as u64 {
            let mut tail = vec![0u8; remaining as usize];
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut tail)?;
            if tail.iter().any(|&b| b != 0) {
                emit_warning(
                    sink,
                    &mut stats,
                    "TRAILING_BYTES",
                    format!(
                        "ignoring {remaining} trailing non-zero bytes at offset 0x{offset:x}"
                    ),
                )?;
            }
            break;
        }

        let mut hdr_buf = [0u8; BLOCK_HEADER_SIZE];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut hdr_buf)?;
        let blk_hdr = parse_block_header(&hdr_buf);

        if blk_hdr.block_type == 0 && blk_hdr.logical_size == 0 && blk_hdr.block_size == 0 {
            break;
        }
        if blk_hdr.block_size < BLOCK_HEADER_SIZE as u32 {
            emit_warning(
                sink,
                &mut stats,
                "MALFORMED_BLOCK_HEADER",
                format!(
                    "block at offset 0x{offset:x} has invalid block_size {} (< {BLOCK_HEADER_SIZE}); stopping scan",
                    blk_hdr.block_size
                ),
            )?;
            break;
        }

        let truncated = (blk_hdr.block_size as u64) > remaining;
        let effective_block_len = if truncated {
            emit_warning(
                sink,
                &mut stats,
                "TRUNCATED_BLOCK",
                format!(
                    "block at offset 0x{offset:x} declares size {} exceeding remaining {remaining} bytes",
                    blk_hdr.block_size
                ),
            )?;
            remaining
        } else {
            blk_hdr.block_size as u64
        };

        let payload_len = compute_payload_len(
            &blk_hdr,
            effective_block_len,
            offset,
            &mut stats,
            sink,
        )?;
        let payload_offset = offset + BLOCK_HEADER_SIZE as u64;

        process_scanned_block(
            &mut file,
            offset,
            &blk_hdr,
            payload_offset,
            payload_len,
            &mut tables,
            &mut metadata_blocks,
            &mut stats,
            sink,
        )?;

        blocks_seen += 1;
        if truncated {
            break;
        }
        offset = match offset.checked_add(blk_hdr.block_size as u64) {
            Some(next) if next > offset => next,
            _ => break,
        };
    }

    // Check any header-referenced table offsets that were not visited in the sequential walk.
    for &idx_off in &header.index_offsets {
        let off = idx_off as u64;
        if off >= HEADER_SIZE as u64
            && off + BLOCK_HEADER_SIZE as u64 <= file_size
            && visited_offsets.insert(off)
        {
            let mut hdr_buf = [0u8; BLOCK_HEADER_SIZE];
            file.seek(SeekFrom::Start(off))?;
            file.read_exact(&mut hdr_buf)?;
            let blk_hdr = parse_block_header(&hdr_buf);
            let low = (blk_hdr.block_type & 0xFF) as u8;
            if matches!(
                low,
                BLOCK_TYPE_PROPERTY_TABLE
                    | BLOCK_TYPE_CATEGORY_TABLE
                    | BLOCK_TYPE_STRING_TABLE
                    | BLOCK_TYPE_INDEX_TABLE
            ) && blk_hdr.block_size >= BLOCK_HEADER_SIZE as u32
            {
                let effective_len = (blk_hdr.block_size as u64).min(file_size - off);
                let payload_len =
                    compute_payload_len(&blk_hdr, effective_len, off, &mut stats, sink)?;
                process_scanned_block(
                    &mut file,
                    off,
                    &blk_hdr,
                    off + BLOCK_HEADER_SIZE as u64,
                    payload_len,
                    &mut tables,
                    &mut metadata_blocks,
                    &mut stats,
                    sink,
                )?;
            }
        }
    }

    stats.properties_defined = tables.properties.len() as u64;

    // Pass 2: Read, decompress, and decode records from every collected 0x09 metadata block.
    let mut records: Vec<DecodedRecord> = Vec::new();
    let mut record_limit_warned = false;
    let total_meta_blocks = metadata_blocks.len() as u64;

    for (block_idx, blk) in metadata_blocks.iter().enumerate() {
        check_cancelled(&cancelled)?;
        if records.len() >= config.max_records {
            if !record_limit_warned {
                emit_warning(
                    sink,
                    &mut stats,
                    "RECORD_LIMIT_REACHED",
                    format!(
                        "reached configured maxRecords limit ({}); remaining metadata blocks skipped",
                        config.max_records
                    ),
                )?;
            }
            break;
        }

        if blk.payload_len == 0 {
            continue;
        }
        if blk.payload_len > config.max_input_bytes as usize {
            stats.skipped_blocks += 1;
            emit_warning(
                sink,
                &mut stats,
                "BLOCK_TOO_LARGE",
                format!(
                    "skipping oversized metadata block at offset 0x{:x} ({} bytes)",
                    blk.offset, blk.payload_len
                ),
            )?;
            continue;
        }

        let mut raw_payload = vec![0u8; blk.payload_len];
        file.seek(SeekFrom::Start(blk.payload_offset))?;
        file.read_exact(&mut raw_payload)?;

        let decompressed = match decompress_metadata_payload(
            blk,
            &raw_payload,
            config.max_decompressed_block_bytes,
            &mut stats,
            sink,
        )? {
            Some(buf) => buf,
            None => {
                stats.skipped_blocks += 1;
                continue;
            }
        };

        decode_metadata_block_records(
            &decompressed,
            blk.offset,
            &tables,
            config,
            &cancelled,
            &mut records,
            &mut record_limit_warned,
            &mut stats,
            sink,
        )?;

        if (block_idx + 1) % 16 == 0 || (block_idx + 1) as u64 == total_meta_blocks {
            sink.progress(
                (block_idx + 1) as u64,
                Some(total_meta_blocks),
                "decoded Spotlight metadata blocks",
            )?;
        }
    }

    stats.records_decoded = records.len() as u64;

    // Pass 3: Build (inode -> (parent_inode, file_name)) map, reconstruct paths with
    // cycle detection and depth cap <= 128, and emit normalized macos.spotlight_entry artifacts.
    let mut inode_map: HashMap<u64, (u64, String)> = HashMap::with_capacity(records.len());
    for rec in &records {
        if let Some(ref name) = rec.file_name {
            if !name.is_empty() && (rec.flags & RECORD_FLAG_DELETED == 0) {
                inode_map.insert(rec.inode, (rec.parent_inode, name.clone()));
            }
        }
    }

    for (idx, rec) in records.into_iter().enumerate() {
        if idx % 256 == 0 {
            check_cancelled(&cancelled)?;
        }

        let path_info = reconstruct_path(
            rec.inode,
            rec.parent_inode,
            rec.file_name.as_deref(),
            &inode_map,
        );

        let is_deleted_or_orphan = (rec.flags & RECORD_FLAG_DELETED != 0)
            || (rec.file_name.is_none() && rec.inode != 2)
            || (rec.parent_inode == 0 && rec.inode > 2)
            || path_info.is_orphan
            || path_info.cycle_detected;

        let effective_modified = rec.modified_at.or(rec.record_updated_at.clone());
        let primary_timestamp = effective_modified
            .clone()
            .or_else(|| rec.last_used_at.clone())
            .or_else(|| rec.downloaded_at.clone())
            .or_else(|| rec.created_at.clone())
            .or_else(|| rec.record_updated_at.clone());

        let mut attrs = Map::new();
        attrs.insert("inode".into(), json!(rec.inode));
        attrs.insert("parent_inode".into(), json!(rec.parent_inode));
        attrs.insert("file_name".into(), opt_str(rec.file_name.as_deref()));
        attrs.insert(
            "reconstructed_path".into(),
            opt_str(path_info.path.as_deref()),
        );
        attrs.insert("display_name".into(), opt_str(rec.display_name.as_deref()));
        attrs.insert("content_type".into(), opt_str(rec.content_type.as_deref()));
        attrs.insert("kind".into(), opt_str(rec.kind.as_deref()));
        attrs.insert(
            "file_size".into(),
            rec.file_size.map_or(Value::Null, |v| json!(v)),
        );
        attrs.insert("created_at".into(), opt_str(rec.created_at.as_deref()));
        attrs.insert(
            "modified_at".into(),
            opt_str(effective_modified.as_deref()),
        );
        attrs.insert("last_used_at".into(), opt_str(rec.last_used_at.as_deref()));
        attrs.insert(
            "downloaded_at".into(),
            opt_str(rec.downloaded_at.as_deref()),
        );
        attrs.insert("timestamp".into(), opt_str(primary_timestamp.as_deref()));
        attrs.insert("where_froms".into(), json!(rec.where_froms));
        attrs.insert("authors".into(), json!(rec.authors));
        attrs.insert("title".into(), opt_str(rec.title.as_deref()));
        attrs.insert("email_addresses".into(), json!(rec.email_addresses));
        attrs.insert(
            "extra_properties".into(),
            Value::Object(rec.extra_properties),
        );
        attrs.insert("is_deleted_or_orphan".into(), json!(is_deleted_or_orphan));

        let artifact = Artifact {
            artifact_type: "macos.spotlight_entry".into(),
            category: "filesystem".into(),
            timestamp: primary_timestamp,
            attributes: attrs,
            provenance: Provenance {
                source: source.clone(),
                input_id: input.input_id.clone(),
                operation: "parse_spotlight_store_db".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256_hex.clone(),
                block_offset: rec.block_offset,
            },
            sensitivity: "private".into(),
        };

        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    Ok(stats)
}

fn check_cancelled(cancelled: &Arc<AtomicBool>) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn emit_warning(
    sink: &mut dyn SpotlightSink,
    stats: &mut ParseStats,
    code: &str,
    message: String,
) -> Result<(), PluginError> {
    stats.warnings += 1;
    sink.warning(Warning {
        code: code.into(),
        message,
    })
}

fn hash_and_read_header(
    file: &mut File,
    max_input_bytes: u64,
    cancelled: &Arc<AtomicBool>,
) -> Result<(String, u64, [u8; HEADER_SIZE]), PluginError> {
    let mut hasher = Sha256::new();
    let mut header = [0u8; HEADER_SIZE];
    let mut header_filled = 0usize;
    let mut total: u64 = 0;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];

    file.seek(SeekFrom::Start(0))?;
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputTooLarge {
            actual: u64::MAX,
            limit: max_input_bytes,
        })?;
        if total > max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: total,
                limit: max_input_bytes,
            });
        }
        hasher.update(&buf[..n]);
        if header_filled < HEADER_SIZE {
            let take = (HEADER_SIZE - header_filled).min(n);
            header[header_filled..header_filled + take].copy_from_slice(&buf[..take]);
            header_filled += take;
        }
    }

    if header_filled < HEADER_SIZE {
        return Err(PluginError::Malformed(format!(
            "truncated Spotlight header ({header_filled} < {HEADER_SIZE} bytes)"
        )));
    }

    Ok((hex::encode(hasher.finalize()), total, header))
}

fn parse_store_header(header: &[u8; HEADER_SIZE]) -> Result<StoreHeader, PluginError> {
    if &header[0..4] != SPOTLIGHT_MAGIC {
        return Err(PluginError::Malformed(format!(
            "invalid Spotlight magic {:02x?}; expected '8tsd' (0x38747364)",
            &header[0..4]
        )));
    }
    let flags = read_u32_le(header, 0x04);
    let checksum = read_u32_le(header, 0x08);
    let block0_size = read_u32_le(header, 0x14);
    let index_offsets = [
        read_u32_le(header, 0x1C),
        read_u32_le(header, 0x20),
        read_u32_le(header, 0x24),
        read_u32_le(header, 0x28),
        read_u32_le(header, 0x2C),
    ];
    Ok(StoreHeader {
        flags,
        checksum,
        block0_size,
        index_offsets,
    })
}

fn determine_scan_start(
    file: &mut File,
    header: &StoreHeader,
    file_size: u64,
    stats: &mut ParseStats,
    sink: &mut dyn SpotlightSink,
) -> Result<u64, PluginError> {
    let base = HEADER_SIZE as u64;
    if header.block0_size == 0 || file_size <= base {
        return Ok(base);
    }
    let after_block0 = match base.checked_add(header.block0_size as u64) {
        Some(end) if end <= file_size => end,
        _ => {
            emit_warning(
                sink,
                stats,
                "HEADER_BOUNDS_WARNING",
                format!(
                    "header block0_size ({}) exceeds file size ({file_size}); scanning from 0x{base:x}",
                    header.block0_size
                ),
            )?;
            return Ok(base);
        }
    };

    // Peek at 0x1000: if it already begins with a known data/table block type, start at 0x1000.
    if file_size >= base + 4 {
        let mut peek = [0u8; 4];
        file.seek(SeekFrom::Start(base))?;
        file.read_exact(&mut peek)?;
        let low = (u32::from_le_bytes(peek) & 0xFF) as u8;
        if matches!(
            low,
            BLOCK_TYPE_METADATA
                | BLOCK_TYPE_PROPERTY_TABLE
                | BLOCK_TYPE_CATEGORY_TABLE
                | BLOCK_TYPE_STRING_TABLE
                | BLOCK_TYPE_INDEX_TABLE
        ) {
            return Ok(base);
        }
    }

    Ok(after_block0)
}

fn parse_block_header(buf: &[u8; BLOCK_HEADER_SIZE]) -> BlockHeader {
    BlockHeader {
        block_type: read_u32_le(buf, 0),
        logical_size: read_u32_le(buf, 4),
        block_size: read_u32_le(buf, 8),
        flags: read_u32_le(buf, 12),
        compression_type: read_u32_le(buf, 16),
        uncompressed_size: read_u32_le(buf, 20),
    }
}

fn compute_payload_len(
    hdr: &BlockHeader,
    effective_block_len: u64,
    offset: u64,
    stats: &mut ParseStats,
    sink: &mut dyn SpotlightSink,
) -> Result<usize, PluginError> {
    let max_payload = effective_block_len.saturating_sub(BLOCK_HEADER_SIZE as u64);
    if hdr.logical_size == 0 {
        return Ok(0);
    }
    let logical = hdr.logical_size as u64;
    if logical >= BLOCK_HEADER_SIZE as u64 && logical <= effective_block_len {
        return Ok((logical - BLOCK_HEADER_SIZE as u64) as usize);
    }
    if logical < BLOCK_HEADER_SIZE as u64 && logical <= max_payload {
        return Ok(logical as usize);
    }
    emit_warning(
        sink,
        stats,
        "CLAMPED_LOGICAL_SIZE",
        format!(
            "block at offset 0x{offset:x} logical_size ({logical}) exceeds effective block length ({effective_block_len}); clamping"
        ),
    )?;
    Ok(max_payload as usize)
}

#[allow(clippy::too_many_arguments)]
fn process_scanned_block(
    file: &mut File,
    offset: u64,
    blk_hdr: &BlockHeader,
    payload_offset: u64,
    payload_len: usize,
    tables: &mut StoreTables,
    metadata_blocks: &mut Vec<MetadataBlockRef>,
    stats: &mut ParseStats,
    sink: &mut dyn SpotlightSink,
) -> Result<(), PluginError> {
    let low = (blk_hdr.block_type & 0xFF) as u8;
    match low {
        BLOCK_TYPE_PROPERTY_TABLE => {
            stats.blocks_parsed += 1;
            let payload = read_bounded_table_payload(
                file,
                payload_offset,
                payload_len,
                offset,
                stats,
                sink,
            )?;
            if let Some(data) = payload {
                parse_property_table(&data, &mut tables.properties);
            }
        }
        BLOCK_TYPE_CATEGORY_TABLE => {
            stats.blocks_parsed += 1;
            let payload = read_bounded_table_payload(
                file,
                payload_offset,
                payload_len,
                offset,
                stats,
                sink,
            )?;
            if let Some(data) = payload {
                parse_string_table(&data, &mut tables.categories);
            }
        }
        BLOCK_TYPE_STRING_TABLE => {
            stats.blocks_parsed += 1;
            let payload = read_bounded_table_payload(
                file,
                payload_offset,
                payload_len,
                offset,
                stats,
                sink,
            )?;
            if let Some(data) = payload {
                parse_string_table(&data, &mut tables.strings);
            }
        }
        BLOCK_TYPE_INDEX_TABLE => {
            stats.blocks_parsed += 1;
            let payload = read_bounded_table_payload(
                file,
                payload_offset,
                payload_len,
                offset,
                stats,
                sink,
            )?;
            if let Some(data) = payload {
                parse_index_table(&data, &mut tables.indexes);
            }
        }
        BLOCK_TYPE_METADATA => {
            stats.blocks_parsed += 1;
            stats.metadata_blocks += 1;
            metadata_blocks.push(MetadataBlockRef {
                offset,
                block_type: blk_hdr.block_type,
                compression_type: blk_hdr.compression_type,
                uncompressed_size: blk_hdr.uncompressed_size,
                payload_offset,
                payload_len,
            });
        }
        _ => {
            // Non-metadata / internal allocation block; skip gracefully.
        }
    }
    Ok(())
}

fn read_bounded_table_payload(
    file: &mut File,
    payload_offset: u64,
    payload_len: usize,
    block_offset: u64,
    stats: &mut ParseStats,
    sink: &mut dyn SpotlightSink,
) -> Result<Option<Vec<u8>>, PluginError> {
    if payload_len == 0 {
        return Ok(None);
    }
    if payload_len > MAX_TABLE_BLOCK_BYTES {
        emit_warning(
            sink,
            stats,
            "TABLE_BLOCK_TOO_LARGE",
            format!(
                "skipping oversized table block at offset 0x{block_offset:x} ({payload_len} > {MAX_TABLE_BLOCK_BYTES} bytes)"
            ),
        )?;
        stats.skipped_blocks += 1;
        return Ok(None);
    }
    let mut buf = vec![0u8; payload_len];
    file.seek(SeekFrom::Start(payload_offset))?;
    file.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn parse_property_table(data: &[u8], out: &mut HashMap<u32, PropertyDef>) {
    let mut pos = 0usize;
    while pos + 7 <= data.len() && out.len() < MAX_PROPERTIES_DEFINED {
        let prop_id = read_u32_le(data, pos);
        let value_type = data[pos + 4];
        let flags = data[pos + 5];
        pos += 6;

        let Some(nul_rel) = data[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let raw_name = &data[pos..pos + nul_rel];
        pos += nul_rel + 1;

        if prop_id == 0 && raw_name.is_empty() {
            break;
        }
        let name = clean_spotlight_string(raw_name);
        if !name.is_empty() {
            out.insert(
                prop_id,
                PropertyDef {
                    value_type,
                    flags,
                    name,
                },
            );
        }
    }
}

fn parse_string_table(data: &[u8], out: &mut HashMap<u32, String>) {
    let mut pos = 0usize;
    while pos + 5 <= data.len() && out.len() < MAX_TABLE_ENTRIES {
        let id = read_u32_le(data, pos);
        pos += 4;

        let Some(nul_rel) = data[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let raw = &data[pos..pos + nul_rel];
        pos += nul_rel + 1;

        if id == 0 && raw.is_empty() {
            break;
        }
        let text = clean_spotlight_string(raw);
        if !text.is_empty() {
            out.insert(id, text);
        }
    }
}

fn parse_index_table(data: &[u8], out: &mut HashMap<u32, IndexEntry>) {
    // Spotlight 0x81 blocks store either:
    //  (a) (id: u32 LE, body_len: u32 LE, body: [u8; body_len]) containing varint IDs or NUL-terminated strings
    //  (b) (id: u32 LE, NUL-terminated UTF-8 string)
    let mut pos = 0usize;
    while pos + 5 <= data.len() && out.len() < MAX_TABLE_ENTRIES {
        let id = read_u32_le(data, pos);
        let rem = data.len() - (pos + 4);

        // Try length-prefixed form first if plausible and non-printable length bytes.
        let mut parsed_len_prefixed = false;
        if rem >= 4 {
            let body_len = read_u32_le(data, pos + 4) as usize;
            let looks_like_text_start = data[pos + 4].is_ascii_graphic();
            if body_len > 0 && body_len <= rem - 4 && !looks_like_text_start {
                let body = &data[pos + 8..pos + 8 + body_len];
                if let Some(entry) = decode_index_body(body) {
                    out.insert(id, entry);
                    pos += 8 + body_len;
                    parsed_len_prefixed = true;
                }
            }
        }
        if parsed_len_prefixed {
            continue;
        }

        // Fallback: id (u32 LE) + NUL-terminated string.
        pos += 4;
        let Some(nul_rel) = data[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let raw = &data[pos..pos + nul_rel];
        pos += nul_rel + 1;
        if id == 0 && raw.is_empty() {
            break;
        }
        let text = clean_spotlight_string(raw);
        if !text.is_empty() {
            out.insert(id, IndexEntry::Strings(vec![text]));
        }
    }
}

fn decode_index_body(body: &[u8]) -> Option<IndexEntry> {
    if body.is_empty() {
        return None;
    }
    // Check if body is NUL-terminated printable UTF-8 text.
    if body.ends_with(&[0]) && body.len() > 1 {
        let inner = &body[..body.len() - 1];
        if inner
            .iter()
            .all(|&b| b == 0 || b == b'\t' || (0x20..0x7F).contains(&b) || b >= 0x80)
            && std::str::from_utf8(inner).is_ok()
        {
            let parts = split_spotlight_strings(body);
            if !parts.is_empty() {
                return Some(IndexEntry::Strings(parts));
            }
        }
    }
    // Decode as a sequence of Spotlight varint category/string IDs.
    let mut ids = Vec::new();
    let mut p = 0usize;
    while p < body.len() && ids.len() < MAX_ARRAY_ITEMS {
        let val = read_spotlight_varint(body, &mut p).ok()?;
        if let Ok(id) = u32::try_from(val) {
            ids.push(id);
        }
    }
    if p == body.len() && !ids.is_empty() {
        Some(IndexEntry::Ids(ids))
    } else {
        None
    }
}

fn decompress_metadata_payload(
    blk: &MetadataBlockRef,
    payload: &[u8],
    max_decompressed: usize,
    stats: &mut ParseStats,
    sink: &mut dyn SpotlightSink,
) -> Result<Option<Vec<u8>>, PluginError> {
    if blk.uncompressed_size > 0 && (blk.uncompressed_size as usize) > max_decompressed {
        emit_warning(
            sink,
            stats,
            "DECOMPRESSION_LIMIT_EXCEEDED",
            format!(
                "metadata block at offset 0x{:x} declares uncompressed size {} exceeding limit {max_decompressed}; skipping",
                blk.offset, blk.uncompressed_size
            ),
        )?;
        return Ok(None);
    }

    // 1. Unsupported LZFSE / LZVN detection (graceful warning, do not abort).
    if let Some(label) = detect_unsupported_apple_compression(blk.compression_type, payload) {
        emit_warning(
            sink,
            stats,
            "UNSUPPORTED_COMPRESSION",
            format!(
                "skipping unsupported {label} compressed metadata block at offset 0x{:x} ({} bytes)",
                blk.offset,
                payload.len()
            ),
        )?;
        return Ok(None);
    }

    // 2. Apple bv41 framed LZ4 (either at offset 0 or after a 4-byte uncompressed size prefix).
    let bv41_slice = if payload.starts_with(BV41_MAGIC) {
        Some(payload)
    } else if payload.len() >= 16 && &payload[4..8] == BV41_MAGIC {
        Some(&payload[4..])
    } else {
        None
    };
    if let Some(slice) = bv41_slice {
        return match decompress_apple_bv41(slice, max_decompressed) {
            Ok(out) => Ok(Some(out)),
            Err(Lz4Error::OutputLimitExceeded { limit }) => {
                emit_warning(
                    sink,
                    stats,
                    "DECOMPRESSION_LIMIT_EXCEEDED",
                    format!(
                        "bv41 LZ4 metadata block at offset 0x{:x} exceeded {limit}-byte decompression bound; skipping",
                        blk.offset
                    ),
                )?;
                Ok(None)
            }
            Err(error) => {
                emit_warning(
                    sink,
                    stats,
                    "DECOMPRESSION_FAILED",
                    format!(
                        "failed to decompress bv41 LZ4 metadata block at offset 0x{:x}: {error}",
                        blk.offset
                    ),
                )?;
                Ok(None)
            }
        };
    }

    // 3. Raw LZ4 block compression.
    let block_flags_hi = blk.block_type & 0x0000_FF00;
    if blk.compression_type == COMPRESSION_LZ4 || block_flags_hi == 0x2000 {
        return match decompress_lz4_block(payload, max_decompressed) {
            Ok(out) => Ok(Some(out)),
            Err(Lz4Error::OutputLimitExceeded { limit }) => {
                emit_warning(
                    sink,
                    stats,
                    "DECOMPRESSION_LIMIT_EXCEEDED",
                    format!(
                        "LZ4 metadata block at offset 0x{:x} exceeded {limit}-byte decompression bound; skipping",
                        blk.offset
                    ),
                )?;
                Ok(None)
            }
            Err(error) => {
                emit_warning(
                    sink,
                    stats,
                    "DECOMPRESSION_FAILED",
                    format!(
                        "failed to decompress LZ4 metadata block at offset 0x{:x}: {error}",
                        blk.offset
                    ),
                )?;
                Ok(None)
            }
        };
    }

    // 4. Zlib compression via flate2 (with strict bounded take to block decompression bombs).
    let is_zlib = blk.compression_type == COMPRESSION_ZLIB || block_flags_hi == 0x1000;
    if is_zlib {
        let zlib_slice = if is_zlib_header(payload) {
            payload
        } else if payload.len() >= 6 && is_zlib_header(&payload[4..]) {
            &payload[4..]
        } else {
            payload
        };
        return decompress_zlib_bounded(zlib_slice, blk.offset, max_decompressed, stats, sink);
    }

    // 5. Any other unknown non-zero compression_type -> graceful warning.
    if blk.compression_type != COMPRESSION_NONE {
        emit_warning(
            sink,
            stats,
            "UNSUPPORTED_COMPRESSION",
            format!(
                "skipping metadata block at offset 0x{:x} with unknown compression_type {}",
                blk.offset, blk.compression_type
            ),
        )?;
        return Ok(None);
    }

    // 6. Uncompressed metadata block.
    if payload.len() > max_decompressed {
        emit_warning(
            sink,
            stats,
            "DECOMPRESSION_LIMIT_EXCEEDED",
            format!(
                "uncompressed metadata block at offset 0x{:x} ({} bytes) exceeds limit {max_decompressed}; skipping",
                blk.offset,
                payload.len()
            ),
        )?;
        return Ok(None);
    }
    Ok(Some(payload.to_vec()))
}

fn detect_unsupported_apple_compression(
    compression_type: u32,
    payload: &[u8],
) -> Option<&'static str> {
    let check_magic = |s: &[u8]| -> Option<&'static str> {
        if s.len() < 4 {
            return None;
        }
        match &s[..4] {
            b"bvx2" => Some("LZFSE (bvx2)"),
            b"bvxn" => Some("LZVN (bvxn)"),
            b"bvx1" => Some("LZFSE (bvx1)"),
            b"bvx-" => Some("LZFSE (bvx-)"),
            _ => None,
        }
    };
    if let Some(label) = check_magic(payload) {
        return Some(label);
    }
    if payload.len() >= 8
        && let Some(label) = check_magic(&payload[4..])
    {
        return Some(label);
    }
    match compression_type {
        COMPRESSION_LZFSE => Some("LZFSE"),
        COMPRESSION_LZVN => Some("LZVN"),
        _ => None,
    }
}

fn is_zlib_header(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let cmf = data[0];
    let flg = data[1];
    (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 && (((cmf as u16) << 8) | (flg as u16)) % 31 == 0
}

fn decompress_zlib_bounded(
    compressed: &[u8],
    block_offset: u64,
    max_decompressed: usize,
    stats: &mut ParseStats,
    sink: &mut dyn SpotlightSink,
) -> Result<Option<Vec<u8>>, PluginError> {
    let decoder = ZlibDecoder::new(compressed);
    let mut limited = decoder.take((max_decompressed as u64) + 1);
    let mut out = Vec::new();
    match limited.read_to_end(&mut out) {
        Ok(_) => {
            if out.len() > max_decompressed {
                emit_warning(
                    sink,
                    stats,
                    "DECOMPRESSION_LIMIT_EXCEEDED",
                    format!(
                        "zlib metadata block at offset 0x{block_offset:x} exceeded {max_decompressed}-byte decompression bound; skipping"
                    ),
                )?;
                Ok(None)
            } else {
                Ok(Some(out))
            }
        }
        Err(error) => {
            emit_warning(
                sink,
                stats,
                "DECOMPRESSION_FAILED",
                format!(
                    "failed to decompress zlib metadata block at offset 0x{block_offset:x}: {error}"
                ),
            )?;
            Ok(None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_metadata_block_records(
    data: &[u8],
    block_offset: u64,
    tables: &StoreTables,
    config: &SpotlightConfig,
    cancelled: &Arc<AtomicBool>,
    records: &mut Vec<DecodedRecord>,
    record_limit_warned: &mut bool,
    stats: &mut ParseStats,
    sink: &mut dyn SpotlightSink,
) -> Result<(), PluginError> {
    let mut pos = 0usize;
    let mut local_count = 0usize;

    while pos + 4 <= data.len() {
        if local_count % 256 == 0 {
            check_cancelled(cancelled)?;
        }
        if records.len() >= config.max_records {
            if !*record_limit_warned {
                emit_warning(
                    sink,
                    stats,
                    "RECORD_LIMIT_REACHED",
                    format!(
                        "reached configured maxRecords limit ({}); stopping record decode",
                        config.max_records
                    ),
                )?;
                *record_limit_warned = true;
            }
            break;
        }

        let record_size = read_u32_le(data, pos) as usize;
        pos += 4;
        if record_size == 0 {
            break;
        }
        let Some(record_end) = pos.checked_add(record_size) else {
            emit_warning(
                sink,
                stats,
                "TRUNCATED_RECORD",
                format!("record size overflow in block at offset 0x{block_offset:x}"),
            )?;
            break;
        };
        if record_end > data.len() {
            emit_warning(
                sink,
                stats,
                "TRUNCATED_RECORD",
                format!(
                    "record at offset 0x{block_offset:x}+0x{pos:x} declares length {record_size} exceeding block payload ({} remaining)",
                    data.len() - pos
                ),
            )?;
            break;
        }

        let body = &data[pos..record_end];
        pos = record_end;
        local_count += 1;

        match decode_single_record(body, block_offset, tables, config.max_extra_properties) {
            Some(rec) => records.push(rec),
            None => {
                emit_warning(
                    sink,
                    stats,
                    "MALFORMED_RECORD",
                    format!("skipped malformed metadata record in block at offset 0x{block_offset:x}"),
                )?;
            }
        }
    }

    Ok(())
}

struct ParsedRecordAttempt {
    record: DecodedRecord,
    clean_eof: bool,
    props_parsed: usize,
}

fn decode_single_record(
    body: &[u8],
    block_offset: u64,
    tables: &StoreTables,
    max_extra_properties: usize,
) -> Option<DecodedRecord> {
    // Try standard 4-field header: (inode, flags, parent_inode, date_updated).
    let attempt4 = try_decode_record_layout(body, block_offset, tables, max_extra_properties, false);
    if let Some(ref a4) = attempt4
        && a4.clean_eof
    {
        return Some(attempt4.unwrap().record);
    }

    // Fallback to macOS Store-V2 5-field header: (inode, flags, item_id, parent_inode, date_updated).
    let attempt5 = try_decode_record_layout(body, block_offset, tables, max_extra_properties, true);
    match (attempt4, attempt5) {
        (Some(a4), Some(a5)) => {
            if a5.clean_eof || a5.props_parsed > a4.props_parsed {
                Some(a5.record)
            } else {
                Some(a4.record)
            }
        }
        (Some(a4), None) => Some(a4.record),
        (None, Some(a5)) => Some(a5.record),
        (None, None) => None,
    }
}

fn try_decode_record_layout(
    body: &[u8],
    block_offset: u64,
    tables: &StoreTables,
    max_extra_properties: usize,
    has_item_id: bool,
) -> Option<ParsedRecordAttempt> {
    let mut pos = 0usize;
    let inode = read_spotlight_varint(body, &mut pos).ok()?;
    let flags = *body.get(pos)?;
    pos += 1;
    if has_item_id {
        let _item_id = read_spotlight_varint(body, &mut pos).ok()?;
    }
    let parent_inode = read_spotlight_varint(body, &mut pos).ok()?;
    let date_updated_raw = read_spotlight_varint(body, &mut pos).ok()?;
    let record_updated_at = spotlight_varint_time_to_rfc3339(date_updated_raw);

    let mut rec = DecodedRecord {
        block_offset,
        inode,
        flags,
        parent_inode,
        record_updated_at,
        file_name: None,
        display_name: None,
        content_type: None,
        kind: None,
        file_size: None,
        created_at: None,
        modified_at: None,
        last_used_at: None,
        downloaded_at: None,
        where_froms: Vec::new(),
        authors: Vec::new(),
        title: None,
        email_addresses: Vec::new(),
        extra_properties: Map::new(),
    };

    let mut current_prop_id: u32 = 0;
    let mut props_parsed = 0usize;
    let mut clean_eof = true;

    while pos < body.len() {
        let Ok(delta) = read_spotlight_varint(body, &mut pos) else {
            clean_eof = false;
            break;
        };
        let Ok(delta_u32) = u32::try_from(delta) else {
            clean_eof = false;
            break;
        };
        let Some(next_id) = current_prop_id.checked_add(delta_u32) else {
            clean_eof = false;
            break;
        };
        current_prop_id = next_id;

        let Some(prop_def) = tables.properties.get(&current_prop_id) else {
            clean_eof = false;
            break;
        };

        let Some(value) = decode_property_value(body, &mut pos, prop_def, tables) else {
            clean_eof = false;
            break;
        };

        props_parsed += 1;
        apply_property(&mut rec, &prop_def.name, value, max_extra_properties);
    }

    Some(ParsedRecordAttempt {
        record: rec,
        clean_eof,
        props_parsed,
    })
}

fn decode_property_value(
    body: &[u8],
    pos: &mut usize,
    prop_def: &PropertyDef,
    tables: &StoreTables,
) -> Option<PropValue> {
    let multivalue = (prop_def.flags & PROP_FLAG_MULTIVALUE) != 0;

    match prop_def.value_type {
        PROP_TYPE_BOOL_OR_NULL | PROP_TYPE_BOOL => {
            let b = *body.get(*pos)?;
            *pos += 1;
            Some(PropValue::Bool(b != 0))
        }
        PROP_TYPE_INT_02 | PROP_TYPE_INT_06 | PROP_TYPE_INT_07 => {
            if multivalue {
                let byte_len = read_spotlight_varint(body, pos).ok()? as usize;
                let end = pos.checked_add(byte_len)?;
                if end > body.len() {
                    return None;
                }
                let mut vals = Vec::new();
                while *pos < end && vals.len() < MAX_ARRAY_ITEMS {
                    vals.push(read_spotlight_varint(body, pos).ok()?);
                }
                *pos = end;
                Some(PropValue::IntArray(vals))
            } else {
                let v = read_spotlight_varint(body, pos).ok()?;
                Some(PropValue::Int(v))
            }
        }
        PROP_TYPE_F32 => {
            if multivalue {
                let byte_len = read_spotlight_varint(body, pos).ok()? as usize;
                let end = pos.checked_add(byte_len)?;
                if end > body.len() {
                    return None;
                }
                let mut vals = Vec::new();
                while *pos + 4 <= end && vals.len() < MAX_ARRAY_ITEMS {
                    let f = f32::from_le_bytes([
                        body[*pos],
                        body[*pos + 1],
                        body[*pos + 2],
                        body[*pos + 3],
                    ]) as f64;
                    if f.is_finite() {
                        vals.push(f);
                    }
                    *pos += 4;
                }
                *pos = end;
                Some(PropValue::FloatArray(vals))
            } else {
                if *pos + 4 > body.len() {
                    return None;
                }
                let f = f32::from_le_bytes([
                    body[*pos],
                    body[*pos + 1],
                    body[*pos + 2],
                    body[*pos + 3],
                ]) as f64;
                *pos += 4;
                Some(PropValue::Float(if f.is_finite() { f } else { 0.0 }))
            }
        }
        PROP_TYPE_F64 => {
            if multivalue {
                let byte_len = read_spotlight_varint(body, pos).ok()? as usize;
                let end = pos.checked_add(byte_len)?;
                if end > body.len() {
                    return None;
                }
                let mut vals = Vec::new();
                while *pos + 8 <= end && vals.len() < MAX_ARRAY_ITEMS {
                    let f = read_f64_le(body, *pos);
                    if f.is_finite() {
                        vals.push(f);
                    }
                    *pos += 8;
                }
                *pos = end;
                Some(PropValue::FloatArray(vals))
            } else {
                if *pos + 8 > body.len() {
                    return None;
                }
                let f = read_f64_le(body, *pos);
                *pos += 8;
                Some(PropValue::Float(if f.is_finite() { f } else { 0.0 }))
            }
        }
        PROP_TYPE_DATE => {
            if multivalue {
                let byte_len = read_spotlight_varint(body, pos).ok()? as usize;
                let end = pos.checked_add(byte_len)?;
                if end > body.len() {
                    return None;
                }
                let mut dates = Vec::new();
                while *pos + 8 <= end && dates.len() < MAX_ARRAY_ITEMS {
                    let mac_secs = read_f64_le(body, *pos);
                    if let Some(ts) = mac_absolute_f64_to_rfc3339(mac_secs) {
                        dates.push(ts);
                    }
                    *pos += 8;
                }
                *pos = end;
                Some(PropValue::DateArray(dates))
            } else {
                if *pos + 8 > body.len() {
                    return None;
                }
                let mac_secs = read_f64_le(body, *pos);
                *pos += 8;
                match mac_absolute_f64_to_rfc3339(mac_secs) {
                    Some(ts) => Some(PropValue::Date(ts)),
                    None => Some(PropValue::DateArray(Vec::new())),
                }
            }
        }
        PROP_TYPE_STRING => {
            let byte_len = read_spotlight_varint(body, pos).ok()? as usize;
            let end = pos.checked_add(byte_len)?;
            if end > body.len() {
                return None;
            }
            let slice = &body[*pos..end];
            *pos = end;
            let parts = split_spotlight_strings(slice);
            if multivalue || parts.len() > 1 {
                Some(PropValue::StringArray(parts))
            } else {
                Some(PropValue::String(parts.into_iter().next().unwrap_or_default()))
            }
        }
        PROP_TYPE_BINARY => {
            let byte_len = read_spotlight_varint(body, pos).ok()? as usize;
            let end = pos.checked_add(byte_len)?;
            if end > body.len() {
                return None;
            }
            let slice = &body[*pos..end];
            *pos = end;
            let preview_len = slice.len().min(MAX_BINARY_PREVIEW_BYTES);
            Some(PropValue::BinaryHex(hex::encode(&slice[..preview_len])))
        }
        PROP_TYPE_CATEGORY_REF => {
            let first = read_spotlight_varint(body, pos).ok()?;
            if multivalue {
                // First check if `first` directly references an 0x81 index table entry.
                if let Ok(idx_id) = u32::try_from(first)
                    && let Some(resolved) = resolve_index_entry(idx_id, tables)
                {
                    return Some(PropValue::StringArray(resolved));
                }
                // Otherwise check if `first` is a byte length containing varint category IDs.
                let byte_len = first as usize;
                if byte_len > 0 && pos.checked_add(byte_len).is_some_and(|e| e <= body.len()) {
                    let end = *pos + byte_len;
                    let mut tmp = *pos;
                    let mut items = Vec::new();
                    let mut all_ok = true;
                    while tmp < end && items.len() < MAX_ARRAY_ITEMS {
                        match read_spotlight_varint(body, &mut tmp) {
                            Ok(cid) => {
                                if let Some(s) = resolve_category_or_string(cid as u32, tables) {
                                    items.push(s);
                                } else {
                                    all_ok = false;
                                    break;
                                }
                            }
                            Err(_) => {
                                all_ok = false;
                                break;
                            }
                        }
                    }
                    if all_ok && tmp == end && !items.is_empty() {
                        *pos = end;
                        return Some(PropValue::StringArray(items));
                    }
                }
                let fallback = resolve_category_or_string(first as u32, tables)
                    .unwrap_or_else(|| format!("category:{first}"));
                Some(PropValue::StringArray(vec![fallback]))
            } else {
                let resolved = resolve_category_or_string(first as u32, tables)
                    .unwrap_or_else(|| format!("category:{first}"));
                Some(PropValue::String(resolved))
            }
        }
        PROP_TYPE_STRING_REF => {
            let ref_id = read_spotlight_varint(body, pos).ok()?;
            if let Ok(id_u32) = u32::try_from(ref_id) {
                if let Some(s) = tables.strings.get(&id_u32) {
                    return Some(PropValue::String(s.clone()));
                }
                if let Some(s) = tables.categories.get(&id_u32) {
                    return Some(PropValue::String(s.clone()));
                }
                if let Some(list) = resolve_index_entry(id_u32, tables) {
                    if multivalue || list.len() > 1 {
                        return Some(PropValue::StringArray(list));
                    }
                    return Some(PropValue::String(
                        list.into_iter().next().unwrap_or_default(),
                    ));
                }
            }
            Some(PropValue::String(format!("string:{ref_id}")))
        }
        _ => None,
    }
}

fn resolve_category_or_string(id: u32, tables: &StoreTables) -> Option<String> {
    if let Some(s) = tables.categories.get(&id) {
        return Some(s.clone());
    }
    if let Some(s) = tables.strings.get(&id) {
        return Some(s.clone());
    }
    if let Some(list) = resolve_index_entry(id, tables) {
        return list.into_iter().next();
    }
    None
}

fn resolve_index_entry(id: u32, tables: &StoreTables) -> Option<Vec<String>> {
    let entry = tables.indexes.get(&id)?;
    match entry {
        IndexEntry::Strings(list) => Some(list.clone()),
        IndexEntry::Ids(ids) => {
            let mut out = Vec::new();
            for &cid in ids.iter().take(MAX_ARRAY_ITEMS) {
                if let Some(s) = tables
                    .categories
                    .get(&cid)
                    .or_else(|| tables.strings.get(&cid))
                {
                    out.push(s.clone());
                } else {
                    out.push(format!("category:{cid}"));
                }
            }
            Some(out)
        }
    }
}

fn apply_property(
    rec: &mut DecodedRecord,
    name: &str,
    value: PropValue,
    max_extra_properties: usize,
) {
    match name {
        "kMDItemFSName" => {
            if let Some(s) = value.as_first_string() {
                rec.file_name = Some(s);
            }
        }
        "_kMDItemFileName" => {
            if rec.file_name.is_none()
                && let Some(s) = value.as_first_string()
            {
                rec.file_name = Some(s);
            }
        }
        "kMDItemDisplayName" => {
            if let Some(s) = value.as_first_string() {
                if rec.file_name.is_none() {
                    rec.file_name = Some(s.clone());
                }
                rec.display_name = Some(s);
            }
        }
        "kMDItemContentType" => {
            rec.content_type = value.as_first_string();
        }
        "kMDItemKind" => {
            rec.kind = value.as_first_string();
        }
        "kMDItemFSSize" => {
            rec.file_size = value.as_u64();
        }
        "kMDItemLogicalSize" => {
            if rec.file_size.is_none() {
                rec.file_size = value.as_u64();
            }
        }
        "kMDItemContentCreationDate" | "kMDItemFSCreationDate" => {
            if rec.created_at.is_none() || name == "kMDItemContentCreationDate" {
                rec.created_at = value.as_date();
            }
        }
        "kMDItemContentModificationDate" | "kMDItemFSContentChangeDate" => {
            if rec.modified_at.is_none() || name == "kMDItemContentModificationDate" {
                rec.modified_at = value.as_date();
            }
        }
        "kMDItemLastUsedDate" => {
            rec.last_used_at = value.as_date();
        }
        "kMDItemDownloadedDate" => {
            rec.downloaded_at = value.as_date();
        }
        "kMDItemWhereFroms" => {
            rec.where_froms = value.as_string_vec();
        }
        "kMDItemAuthors" => {
            rec.authors = value.as_string_vec();
        }
        "kMDItemTitle" => {
            rec.title = value.as_first_string();
        }
        "kMDItemEmailAddresses" => {
            rec.email_addresses = value.as_string_vec();
        }
        other => {
            if rec.extra_properties.len() < max_extra_properties {
                let key = truncate_utf8(other, 256);
                rec.extra_properties.insert(key, value.to_json_value());
            }
        }
    }
}

struct ReconstructedPath {
    path: Option<String>,
    is_orphan: bool,
    cycle_detected: bool,
}

fn reconstruct_path(
    inode: u64,
    parent_inode: u64,
    file_name: Option<&str>,
    inode_map: &HashMap<u64, (u64, String)>,
) -> ReconstructedPath {
    if inode == 2 && matches!(file_name, None | Some("") | Some("/")) {
        return ReconstructedPath {
            path: Some("/".into()),
            is_orphan: false,
            cycle_detected: false,
        };
    }

    let mut components: Vec<String> = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    visited.insert(inode);

    let mut current = parent_inode;
    let mut depth = 0usize;
    let mut is_orphan = false;
    let mut cycle_detected = false;
    let mut reached_root = false;

    while depth < MAX_PATH_DEPTH {
        if current == 0 || current == 1 {
            reached_root = current == 1 || inode == 2;
            break;
        }
        if current == 2 {
            if let Some((_, root_name)) = inode_map.get(&2)
                && !root_name.is_empty()
                && root_name != "/"
            {
                components.push(sanitize_component(root_name));
            }
            reached_root = true;
            break;
        }
        if !visited.insert(current) {
            cycle_detected = true;
            break;
        }
        match inode_map.get(&current) {
            Some((next_parent, name)) => {
                if !name.is_empty() && name != "/" {
                    components.push(sanitize_component(name));
                }
                if *next_parent == current {
                    cycle_detected = true;
                    break;
                }
                current = *next_parent;
                depth += 1;
            }
            None => {
                is_orphan = true;
                break;
            }
        }
    }

    if depth >= MAX_PATH_DEPTH && current != 0 && current != 1 && current != 2 {
        is_orphan = true;
    }

    components.reverse();
    if let Some(name) = file_name
        && !name.is_empty()
        && name != "/"
    {
        components.push(sanitize_component(name));
    }

    let path = if components.is_empty() {
        if reached_root {
            Some("/".into())
        } else {
            None
        }
    } else if reached_root && !is_orphan && !cycle_detected {
        Some(truncate_utf8(
            &format!("/{}", components.join("/")),
            MAX_STRING_BYTES,
        ))
    } else if cycle_detected {
        Some(truncate_utf8(
            &format!("<cycle:{current}>/{}", components.join("/")),
            MAX_STRING_BYTES,
        ))
    } else if is_orphan {
        Some(truncate_utf8(
            &format!("<orphan:{current}>/{}", components.join("/")),
            MAX_STRING_BYTES,
        ))
    } else {
        Some(truncate_utf8(
            &format!("/{}", components.join("/")),
            MAX_STRING_BYTES,
        ))
    };

    ReconstructedPath {
        path,
        is_orphan,
        cycle_detected,
    }
}

fn sanitize_component(name: &str) -> String {
    name.replace(['/', '\0'], "_")
}

fn clean_spotlight_string(raw: &[u8]) -> String {
    // Strip Apple Spotlight localization marker (`0x16 0x02` prefix or trailing `\x16\x02...`).
    let mut slice = raw;
    if slice.starts_with(&[0x16, 0x02]) {
        slice = &slice[2..];
    }
    if let Some(marker) = slice.windows(2).position(|w| w == [0x16, 0x02]) {
        slice = &slice[..marker];
    }
    while slice.last() == Some(&0) {
        slice = &slice[..slice.len() - 1];
    }
    let text = String::from_utf8_lossy(slice);
    truncate_utf8(text.trim_matches('\0'), MAX_STRING_BYTES)
}

fn split_spotlight_strings(raw: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for segment in raw.split(|&b| b == 0) {
        if out.len() >= MAX_ARRAY_ITEMS {
            break;
        }
        let cleaned = clean_spotlight_string(segment);
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    out
}

fn opt_str(v: Option<&str>) -> Value {
    match v {
        Some(s) => Value::String(s.to_owned()),
        None => Value::Null,
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_f64_le(buf: &[u8], offset: usize) -> f64 {
    f64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}
