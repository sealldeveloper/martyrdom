use std::{
    collections::HashSet,
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    sync::atomic::AtomicBool,
};

use serde_json::{Map, Value, json};

use crate::{
    ArtifactSink,
    model::{
        HARD_MAX_HTTP_METADATA_BYTES, HARD_MAX_KEY_BYTES, InputMessage, ParseConfig, ParseStats,
        PluginError,
    },
    util::{
        add_safe_key_attributes, add_timestamp, cache_artifact, check_cancelled,
        chromium_time_to_utc, parse_http_metadata, provenance, warning,
    },
};

const SIMPLE_INITIAL_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;
const SIMPLE_FINAL_MAGIC: u64 = 0xf4fa_6f45_970d_41d8;
const SIMPLE_HEADER_SIZE: u64 = 24;
const SIMPLE_EOF_SIZE: u64 = 24;
const SIMPLE_FLAG_HAS_KEY_SHA256: u32 = 1 << 1;

const BLOCK_MAGIC: u32 = 0xc104_cac3;
const BLOCK_VERSION: u32 = 0x0002_0000;
const BLOCK_HEADER_SIZE: u64 = 8192;
const ENTRY_STORE_SIZE: u64 = 256;
const ENTRY_KEY_OFFSET: usize = 96;
const MAX_BLOCKS: usize = (8192 - 80) * 8;
const MAX_INTERNAL_KEY: usize = 4 * 256 - ENTRY_KEY_OFFSET - 1;

pub fn looks_like_chromium_simple(input: &InputMessage) -> bool {
    let name = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .unwrap_or_default();
    name.ends_with("_0")
}

pub fn parse_simple(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let size = input.staged_path.metadata()?.len();
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    if size < SIMPLE_HEADER_SIZE + SIMPLE_EOF_SIZE {
        return Err(PluginError::CorruptInput(
            "Chromium simple-cache entry is shorter than its fixed records".into(),
        ));
    }
    let mut file = File::open(&input.staged_path)?;
    let mut header = [0_u8; SIMPLE_HEADER_SIZE as usize];
    file.read_exact(&mut header)?;
    let initial_magic = le_u64(&header, 0)?;
    if initial_magic != SIMPLE_INITIAL_MAGIC {
        return Err(PluginError::CorruptInput(format!(
            "unexpected Chromium simple-cache initial magic 0x{initial_magic:016x}"
        )));
    }
    let version = le_u32(&header, 8)?;
    let key_length = le_u32(&header, 12)? as usize;
    let key_hash = le_u32(&header, 16)?;
    if key_length == 0 || key_length > HARD_MAX_KEY_BYTES {
        return Err(PluginError::CorruptInput(format!(
            "Chromium simple-cache key length {key_length} is outside the bounded range"
        )));
    }
    let header_key_end = SIMPLE_HEADER_SIZE
        .checked_add(key_length as u64)
        .ok_or_else(|| PluginError::CorruptInput("simple-cache key offset overflow".into()))?;
    if header_key_end + SIMPLE_EOF_SIZE > size {
        return Err(PluginError::CorruptInput(
            "Chromium simple-cache key extends beyond the entry".into(),
        ));
    }
    let mut key = vec![0_u8; key_length];
    file.read_exact(&mut key)?;

    let eof0 = read_at::<24>(&mut file, size - SIMPLE_EOF_SIZE)?;
    let final_magic = le_u64(&eof0, 0)?;
    if final_magic != SIMPLE_FINAL_MAGIC {
        return Err(PluginError::CorruptInput(format!(
            "unexpected Chromium simple-cache final magic 0x{final_magic:016x}"
        )));
    }
    let eof0_flags = le_u32(&eof0, 8)?;
    let stream0_size = u64::from(le_u32(&eof0, 16)?);
    let key_sha_size = if eof0_flags & SIMPLE_FLAG_HAS_KEY_SHA256 != 0 {
        32_u64
    } else {
        0
    };
    let stream0_end = size
        .checked_sub(SIMPLE_EOF_SIZE + key_sha_size)
        .ok_or_else(|| PluginError::CorruptInput("simple-cache footer underflow".into()))?;
    let stream0_start = stream0_end
        .checked_sub(stream0_size)
        .ok_or_else(|| PluginError::CorruptInput("simple-cache stream 0 underflow".into()))?;
    if stream0_start < header_key_end + SIMPLE_EOF_SIZE {
        return Err(PluginError::CorruptInput(
            "Chromium simple-cache stream layout overlaps the key".into(),
        ));
    }
    let eof1_offset = stream0_start - SIMPLE_EOF_SIZE;
    let eof1 = read_at::<24>(&mut file, eof1_offset)?;
    let eof1_magic = le_u64(&eof1, 0)?;
    if eof1_magic != SIMPLE_FINAL_MAGIC {
        return Err(PluginError::CorruptInput(
            "Chromium simple-cache stream 1 footer was absent or corrupt".into(),
        ));
    }
    let body_size = eof1_offset - header_key_end;
    if stream0_size > config.max_metadata_bytes
        || stream0_size > HARD_MAX_HTTP_METADATA_BYTES as u64
    {
        return Err(PluginError::MetadataTooLarge {
            actual: stream0_size,
            limit: config
                .max_metadata_bytes
                .min(HARD_MAX_HTTP_METADATA_BYTES as u64),
        });
    }
    check_cancelled(cancelled)?;
    let mut response_metadata = vec![0_u8; stream0_size as usize];
    file.seek(SeekFrom::Start(stream0_start))?;
    file.read_exact(&mut response_metadata)?;

    let mut attributes = Map::new();
    attributes.insert(
        "cache_format".into(),
        Value::String("chromium-simple".into()),
    );
    attributes.insert("format_version".into(), json!(version));
    attributes.insert("cache_key_hash32".into(), json!(key_hash));
    attributes.insert("response_metadata_size".into(), json!(stream0_size));
    attributes.insert("response_body_size".into(), json!(body_size));
    attributes.insert("response_body_present".into(), Value::Bool(body_size > 0));
    attributes.insert("metadata_crc32_present".into(), json!(eof0_flags & 1 != 0));
    attributes.insert(
        "key_sha256_present".into(),
        json!(eof0_flags & SIMPLE_FLAG_HAS_KEY_SHA256 != 0),
    );
    add_safe_key_attributes(&mut attributes, &key);
    let timestamp = parse_http_metadata(&response_metadata, &mut attributes);

    let artifact = cache_artifact(
        input,
        "chromium",
        "Google Chrome",
        timestamp,
        attributes,
        provenance(
            input,
            "chromium-simple",
            Some(0),
            Some(size),
            None,
            None,
            Some(i64::from(version)),
            vec![
                "SimpleFileHeader".into(),
                "key".into(),
                "stream_1_length".into(),
                "stream_0_http_metadata".into(),
                "SimpleFileEOF".into(),
            ],
        ),
    );
    sink.artifact(artifact)?;
    sink.progress(1, Some(1), "Parsed Chromium simple-cache metadata")?;
    let mut stats = ParseStats::default();
    stats.record("chromium-simple");
    Ok(stats)
}

pub fn looks_like_blockfile(input: &InputMessage) -> bool {
    let name = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .unwrap_or_default();
    name.as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"data_"))
        && name.get(5..).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.chars().all(|value| value.is_ascii_digit())
        })
}

pub fn parse_blockfile(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let size = input.staged_path.metadata()?.len();
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    if size < BLOCK_HEADER_SIZE {
        return Err(PluginError::CorruptInput(
            "Chromium blockfile is shorter than its 8192-byte header".into(),
        ));
    }
    let mut file = BufReader::with_capacity(64 * 1024, File::open(&input.staged_path)?);
    let mut header = vec![0_u8; BLOCK_HEADER_SIZE as usize];
    file.read_exact(&mut header)?;
    let magic = le_u32(&header, 0)?;
    let version = le_u32(&header, 4)?;
    if magic != BLOCK_MAGIC || version != BLOCK_VERSION {
        return Err(PluginError::CorruptInput(format!(
            "unexpected Chromium blockfile header magic/version 0x{magic:08x}/0x{version:08x}"
        )));
    }
    let entry_size = le_i32(&header, 12)?;
    let declared_entries = le_i32(&header, 16)?.max(0) as u64;
    let max_entries = le_i32(&header, 20)?;
    if max_entries < 0 || max_entries as usize > MAX_BLOCKS {
        return Err(PluginError::CorruptInput(format!(
            "Chromium blockfile max_entries {max_entries} is invalid"
        )));
    }
    if entry_size != ENTRY_STORE_SIZE as i32 {
        let mut stats = ParseStats::default();
        sink.warning(warning(
            "BLOCKFILE_METADATA_ONLY",
            format!(
                "Chromium blockfile uses {entry_size}-byte blocks; only 256-byte EntryStore blocks are parsed"
            ),
        ))?;
        stats.warnings += 1;
        return Ok(stats);
    }
    let available = ((size - BLOCK_HEADER_SIZE) / ENTRY_STORE_SIZE) as usize;
    let block_count = available.min(max_entries as usize).min(MAX_BLOCKS);
    let allocation_map = &header[80..BLOCK_HEADER_SIZE as usize];
    let mut stats = ParseStats::default();
    let mut consumed = HashSet::new();
    let mut invalid_allocated = 0_u64;

    for block_index in 0..block_count {
        check_cancelled(cancelled)?;
        if stats.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        if consumed.contains(&block_index) || !allocation_bit(allocation_map, block_index) {
            continue;
        }
        let offset = BLOCK_HEADER_SIZE + block_index as u64 * ENTRY_STORE_SIZE;
        let mut first = [0_u8; ENTRY_STORE_SIZE as usize];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut first)?;
        let state = le_i32(&first, 20)?;
        let key_length = le_i32(&first, 32)?;
        if state != 0 || key_length <= 0 || key_length as usize > HARD_MAX_KEY_BYTES {
            invalid_allocated += 1;
            continue;
        }
        let key_length = key_length as usize;
        let long_key = le_u32(&first, 36)?;
        if key_length > MAX_INTERNAL_KEY {
            sink.warning(warning(
                "LONG_KEY_UNSUPPORTED",
                format!(
                    "Chromium blockfile entry at 0x{offset:x} stores its {key_length}-byte key via CacheAddr 0x{long_key:08x}; external/block long-key resolution is evidence-only"
                ),
            ))?;
            stats.warnings += 1;
            continue;
        }
        if long_key != 0 {
            invalid_allocated += 1;
            continue;
        }
        let needed_bytes = ENTRY_KEY_OFFSET
            .checked_add(key_length)
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| PluginError::CorruptInput("blockfile key length overflow".into()))?;
        let needed_blocks = needed_bytes.div_ceil(ENTRY_STORE_SIZE as usize);
        if block_index + needed_blocks > block_count
            || (0..needed_blocks).any(|delta| !allocation_bit(allocation_map, block_index + delta))
        {
            invalid_allocated += 1;
            continue;
        }
        let mut entry_bytes = vec![0_u8; needed_blocks * ENTRY_STORE_SIZE as usize];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut entry_bytes)?;
        let key_end = ENTRY_KEY_OFFSET + key_length;
        if entry_bytes.get(key_end).copied() != Some(0) {
            invalid_allocated += 1;
            continue;
        }
        let key = &entry_bytes[ENTRY_KEY_OFFSET..key_end];
        let mut attributes = Map::new();
        attributes.insert(
            "cache_format".into(),
            Value::String("chromium-blockfile".into()),
        );
        attributes.insert("entry_hash32".into(), json!(le_u32(&first, 0)?));
        attributes.insert("entry_state".into(), json!(state));
        attributes.insert("reuse_count".into(), json!(le_i32(&first, 12)?));
        attributes.insert("refetch_count".into(), json!(le_i32(&first, 16)?));
        attributes.insert("flags".into(), json!(le_u32(&first, 72)?));
        attributes.insert("block_index".into(), json!(block_index));
        let raw_creation_time = le_u64(&first, 24)?;
        attributes.insert(
            "raw_creation_time".into(),
            Value::String(raw_creation_time.to_string()),
        );
        let timestamp = chromium_time_to_utc(raw_creation_time);
        add_timestamp(
            &mut attributes,
            "creation",
            raw_creation_time.to_string(),
            "EntryStore.creation_time",
            "windows-1601",
            "microseconds",
            "microsecond",
            "UTC",
            timestamp.clone(),
            None,
        );
        let raw_data_sizes = (0..4)
            .map(|index| le_i32(&first, 40 + index * 4))
            .collect::<Result<Vec<_>, _>>()?;
        if raw_data_sizes.iter().any(|value| *value < 0) {
            invalid_allocated += 1;
            continue;
        }
        let data_sizes = raw_data_sizes
            .into_iter()
            .map(|value| value as u64)
            .collect::<Vec<_>>();
        let data_addresses = (0..4)
            .map(|index| le_u32(&first, 56 + index * 4))
            .collect::<Result<Vec<_>, _>>()?;
        attributes.insert("stream_sizes".into(), json!(data_sizes));
        attributes.insert("stream_addresses".into(), json!(data_addresses));
        attributes.insert("response_metadata_size".into(), json!(data_sizes[0]));
        attributes.insert("response_body_size".into(), json!(data_sizes[1]));
        attributes.insert("response_body_present".into(), json!(data_sizes[1] > 0));
        if add_safe_key_attributes(&mut attributes, key).is_none() {
            invalid_allocated += 1;
            continue;
        }
        let artifact = cache_artifact(
            input,
            "chromium",
            "Google Chrome",
            timestamp,
            attributes,
            provenance(
                input,
                "chromium-blockfile",
                Some(offset),
                Some(needed_blocks as u64 * ENTRY_STORE_SIZE),
                None,
                Some(json!(block_index)),
                Some(i64::from(version)),
                vec![
                    "EntryStore.hash".into(),
                    "EntryStore.creation_time".into(),
                    "EntryStore.key".into(),
                    "EntryStore.data_size".into(),
                    "EntryStore.data_addr".into(),
                ],
            ),
        );
        sink.artifact(artifact)?;
        stats.record("chromium-blockfile");
        for delta in 0..needed_blocks {
            consumed.insert(block_index + delta);
        }
        if stats.artifacts.is_multiple_of(config.progress_interval) {
            sink.progress(
                stats.artifacts,
                Some(declared_entries),
                "Parsing Chromium legacy blockfile entries",
            )?;
        }
    }
    if invalid_allocated > 0 {
        sink.warning(warning(
            "PARTIAL_BLOCKFILE",
            format!(
                "Skipped {invalid_allocated} allocated 256-byte blocks that were not conservative live EntryStore records"
            ),
        ))?;
        stats.warnings += 1;
    }
    sink.progress(
        stats.artifacts,
        Some(declared_entries),
        "Parsed Chromium legacy blockfile entry metadata",
    )?;
    Ok(stats)
}

fn allocation_bit(bitmap: &[u8], index: usize) -> bool {
    let word_offset = (index / 32) * 4;
    let Some(word) = bitmap.get(word_offset..word_offset + 4) else {
        return false;
    };
    let value = u32::from_le_bytes(word.try_into().unwrap());
    value & (1_u32 << (index % 32)) != 0
}

fn read_at<const N: usize>(file: &mut File, offset: u64) -> Result<[u8; N], PluginError> {
    let mut output = [0_u8; N];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut output)?;
    Ok(output)
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PluginError::CorruptInput("truncated little-endian u32".into()))?;
    Ok(u32::from_le_bytes(value.try_into().unwrap()))
}

fn le_i32(bytes: &[u8], offset: usize) -> Result<i32, PluginError> {
    Ok(le_u32(bytes, offset)? as i32)
}

fn le_u64(bytes: &[u8], offset: usize) -> Result<u64, PluginError> {
    let value = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| PluginError::CorruptInput("truncated little-endian u64".into()))?;
    Ok(u64::from_le_bytes(value.try_into().unwrap()))
}
