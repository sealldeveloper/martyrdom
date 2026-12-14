use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    sync::atomic::AtomicBool,
};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    ArtifactSink,
    model::{
        HARD_MAX_ARTIFACTS, HARD_MAX_ELEMENT_PAIRS, HARD_MAX_KEY_BYTES, InputMessage, ParseConfig,
        ParseStats, PluginError, RelatedProvenance,
    },
    util::{
        add_safe_key_attributes, add_timestamp, cache_artifact, check_cancelled,
        parse_http_metadata, provenance, unix_seconds_to_utc, warning,
    },
};

const MAP_HEADER_SIZE: u64 = 276;
const MAP_RECORD_SIZE: u64 = 16;
const BLOCK_BITMAP_SIZE: u64 = 4096;
const ENTRY_HEADER_SIZE: usize = 36;
const MIN_RECORD_COUNT: u32 = 512;
const MAX_RECORD_COUNT: u32 = 8192;
const LOCATION_INITIALIZED: u32 = 0x8000_0000;
const LOCATION_SELECTOR_MASK: u32 = 0x3000_0000;
const LOCATION_EXTRA_BLOCKS_MASK: u32 = 0x0300_0000;
const LOCATION_BLOCK_MASK: u32 = 0x00ff_ffff;
const LOCATION_RESERVED_MASK: u32 = 0x4c00_0000;
const LOCATION_FILE_RESERVED_MASK: u32 = 0x4f00_0000;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CacheGroup {
    kind: String,
    source_root: String,
    members: Vec<GroupMember>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupMember {
    role: String,
    staged_path: PathBuf,
    source_path: String,
    relative_path: String,
    size: u64,
}

#[derive(Debug)]
struct ValidatedGroup {
    map: GroupMember,
    blocks: HashMap<u8, GroupMember>,
    separate: HashMap<String, GroupMember>,
    total_bytes: u64,
}

#[derive(Debug)]
struct OpenBlock {
    member: GroupMember,
    file: File,
    block_size: u64,
}

#[derive(Debug, Clone, Copy)]
struct MapHeader {
    major: u16,
    minor: u16,
    data_size: u32,
    entry_count: i32,
    dirty: i32,
    record_count: u32,
    bucket_usage_sum: u64,
}

#[derive(Debug, Clone, Copy)]
struct MapRecord {
    index: u32,
    hash: u32,
    eviction_rank: u32,
    data_location: u32,
    metadata_location: u32,
}

struct EntryBytes {
    bytes: Vec<u8>,
    source_path: String,
    staged_path: PathBuf,
    offset: u64,
    allocated_length: u64,
    storage: &'static str,
}

pub fn looks_like_legacy_group(input: &InputMessage) -> bool {
    input
        .metadata
        .get("cacheGroup")
        .and_then(|value| value.get("kind"))
        .and_then(Value::as_str)
        .is_some_and(|kind| kind == "firefox-cache-v1")
}

pub fn parse_legacy_group(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let group = validate_group(input, config)?;
    let (header, records) = parse_map(&group.map, config, cancelled)?;
    let expected_version = (u32::from(header.major) << 16) | u32::from(header.minor);
    let mut blocks = HashMap::new();
    for (index, member) in &group.blocks {
        blocks.insert(
            *index,
            OpenBlock {
                member: member.clone(),
                file: File::open(&member.staged_path)?,
                block_size: block_size(*index),
            },
        );
    }

    let mut stats = ParseStats::default();
    if header.dirty != 0 {
        sink.warning(warning(
            "DIRTY_FIREFOX_CACHE_MAP",
            "Legacy Firefox cache map was marked dirty; only independently validated entry records are emitted",
        ))?;
        stats.warnings += 1;
    }
    if header.entry_count < 0 || header.entry_count as u64 != header.bucket_usage_sum {
        sink.warning(warning(
            "CACHE_MAP_COUNT_MISMATCH",
            format!(
                "Legacy Firefox cache map entry count {} did not match bucket usage sum {}",
                header.entry_count, header.bucket_usage_sum
            ),
        ))?;
        stats.warnings += 1;
    }

    let mut skipped = 0_u64;
    let mut invalid_payload_relationships = 0_u64;
    for record in records {
        check_cancelled(cancelled)?;
        if stats.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        let Some(entry) =
            read_entry_bytes(&record, &group, &mut blocks, config.max_metadata_bytes)?
        else {
            skipped += 1;
            continue;
        };
        let Some((artifact, entry_warnings, payload_relationship_valid)) = parse_entry(
            input,
            &group.map,
            &header,
            &record,
            entry,
            expected_version,
            &group,
            &mut blocks,
            sink,
        )?
        else {
            skipped += 1;
            continue;
        };
        stats.warnings = stats.warnings.saturating_add(entry_warnings);
        if !payload_relationship_valid {
            invalid_payload_relationships += 1;
        }
        sink.artifact(artifact)?;
        stats.record("firefox-cache-v1");
        if stats.artifacts.is_multiple_of(config.progress_interval) {
            sink.progress(
                stats.artifacts,
                Some(header.entry_count.max(0) as u64),
                "Parsing legacy Firefox cache metadata",
            )?;
        }
    }
    if invalid_payload_relationships > 0 {
        sink.warning(warning(
            "INVALID_LEGACY_DATA_RELATIONSHIPS",
            format!(
                "Retained metadata for {invalid_payload_relationships} validated legacy entries whose separate/block payload location was absent, unallocated, truncated, or smaller than nsDiskCacheEntry.mDataSize; response_body_present is false"
            ),
        ))?;
        stats.warnings += 1;
    }
    if skipped > 0 {
        sink.warning(warning(
            "PARTIAL_LEGACY_FIREFOX_CACHE",
            format!(
                "Skipped {skipped} cache-map records whose location, allocation, version, key, or metadata bounds did not form a conservative live nsDiskCacheEntry"
            ),
        ))?;
        stats.warnings += 1;
    }
    sink.progress(
        stats.artifacts,
        Some(header.entry_count.max(0) as u64),
        &format!(
            "Parsed legacy Firefox cache metadata ({} grouped bytes)",
            group.total_bytes
        ),
    )?;
    Ok(stats)
}

fn parse_entry(
    primary: &InputMessage,
    map_member: &GroupMember,
    map_header: &MapHeader,
    record: &MapRecord,
    entry: EntryBytes,
    expected_version: u32,
    group: &ValidatedGroup,
    blocks: &mut HashMap<u8, OpenBlock>,
    sink: &mut dyn ArtifactSink,
) -> Result<Option<(crate::Artifact, u64, bool)>, PluginError> {
    if entry.bytes.len() < ENTRY_HEADER_SIZE {
        return Ok(None);
    }
    let version = be_u32(&entry.bytes, 0)?;
    let metadata_location_copy = be_u32(&entry.bytes, 4)?;
    let fetch_count = be_i32(&entry.bytes, 8)?;
    let last_fetched = be_u32(&entry.bytes, 12)?;
    let last_modified = be_u32(&entry.bytes, 16)?;
    let expiration = be_u32(&entry.bytes, 20)?;
    let data_size = be_u32(&entry.bytes, 24)?;
    let key_size = be_u32(&entry.bytes, 28)? as usize;
    let metadata_size = be_u32(&entry.bytes, 32)? as usize;
    if version != expected_version
        || key_size == 0
        || key_size > HARD_MAX_KEY_BYTES
        || metadata_size == 0
    {
        return Ok(None);
    }
    let key_end = ENTRY_HEADER_SIZE.checked_add(key_size).ok_or_else(|| {
        PluginError::CorruptInput("legacy Firefox cache key offset overflow".into())
    })?;
    let metadata_end = key_end.checked_add(metadata_size).ok_or_else(|| {
        PluginError::CorruptInput("legacy Firefox cache metadata offset overflow".into())
    })?;
    if metadata_end > entry.bytes.len()
        || entry.bytes.get(key_end - 1).copied() != Some(0)
        || entry.bytes.get(metadata_end - 1).copied() != Some(0)
    {
        return Ok(None);
    }
    let key = &entry.bytes[ENTRY_HEADER_SIZE..key_end - 1];
    let flattened = &entry.bytes[key_end..metadata_end];
    let mut warnings = 0_u64;
    if metadata_location_copy != 0 && metadata_location_copy != record.metadata_location {
        sink.warning(warning(
            "LEGACY_METADATA_LOCATION_COPY_MISMATCH",
            format!(
                "Legacy Firefox cache record {} points to 0x{:08X}, while its advisory nsDiskCacheEntry location copy is 0x{metadata_location_copy:08X}; validated map allocation and entry bounds were retained",
                record.index, record.metadata_location
            ),
        ))?;
        warnings += 1;
    }
    let mut attributes = Map::new();
    attributes.insert(
        "cache_format".into(),
        Value::String("firefox-cache-v1".into()),
    );
    attributes.insert(
        "format_version".into(),
        Value::String(format!("{}.{}", map_header.major, map_header.minor)),
    );
    attributes.insert(
        "header_version_raw".into(),
        Value::String(format!("0x{version:08X}")),
    );
    attributes.insert("cache_map_record_index".into(), json!(record.index));
    attributes.insert(
        "cache_map_hash".into(),
        Value::String(format!("{:08X}", record.hash)),
    );
    attributes.insert(
        "eviction_rank_raw".into(),
        Value::String(format!("0x{:08X}", record.eviction_rank)),
    );
    attributes.insert(
        "data_location_raw".into(),
        Value::String(format!("0x{:08X}", record.data_location)),
    );
    attributes.insert(
        "metadata_location_raw".into(),
        Value::String(format!("0x{:08X}", record.metadata_location)),
    );
    attributes.insert(
        "entry_metadata_location_copy_raw".into(),
        Value::String(format!("0x{metadata_location_copy:08X}")),
    );
    attributes.insert(
        "entry_metadata_location_copy_matches".into(),
        Value::Bool(
            metadata_location_copy == 0 || metadata_location_copy == record.metadata_location,
        ),
    );
    attributes.insert("fetch_count".into(), json!(fetch_count));
    attributes.insert(
        "raw_last_fetched".into(),
        Value::String(last_fetched.to_string()),
    );
    attributes.insert(
        "raw_last_modified".into(),
        Value::String(last_modified.to_string()),
    );
    attributes.insert(
        "raw_expiration_time".into(),
        Value::String(expiration.to_string()),
    );
    attributes.insert("response_body_size".into(), json!(data_size));
    attributes.insert("metadata_size".into(), json!(metadata_size));
    attributes.insert(
        "metadata_storage".into(),
        Value::String(entry.storage.into()),
    );
    attributes.insert("payload_bytes_emitted".into(), Value::Bool(false));
    add_safe_key_attributes(&mut attributes, key);

    let normalized_last_fetched = unix_seconds_to_utc(u64::from(last_fetched));
    let normalized_last_modified = unix_seconds_to_utc(u64::from(last_modified));
    let normalized_expiration = if expiration == u32::MAX {
        None
    } else {
        unix_seconds_to_utc(u64::from(expiration))
    };
    add_timestamp(
        &mut attributes,
        "last_fetched",
        last_fetched.to_string(),
        "nsDiskCacheEntry.mLastFetched",
        "unix",
        "seconds",
        "second",
        "UTC",
        normalized_last_fetched.clone(),
        None,
    );
    add_timestamp(
        &mut attributes,
        "last_modified",
        last_modified.to_string(),
        "nsDiskCacheEntry.mLastModified",
        "unix",
        "seconds",
        "second",
        "UTC",
        normalized_last_modified.clone(),
        None,
    );
    add_timestamp(
        &mut attributes,
        "expiration",
        expiration.to_string(),
        "nsDiskCacheEntry.mExpirationTime",
        "unix",
        "seconds",
        "second",
        "UTC",
        normalized_expiration.clone(),
        (expiration == u32::MAX).then_some("no-expiration sentinel"),
    );
    if let Some(value) = normalized_expiration {
        attributes.insert("expiration_time".into(), Value::String(value));
    }

    let http_timestamp = parse_flattened_metadata(flattened, &mut attributes, &mut warnings, sink)?;
    let body = inspect_body_location(record, data_size, group, blocks)?;
    attributes.insert("response_body_present".into(), Value::Bool(body.present));
    attributes.insert(
        "data_relationship_valid".into(),
        Value::Bool(body.relationship_valid),
    );
    attributes.insert("data_storage".into(), Value::String(body.storage.into()));
    if let Some(path) = &body.source_path {
        attributes.insert("data_source_path".into(), Value::String(path.clone()));
    }
    if let Some(offset) = body.offset {
        attributes.insert("data_offset".into(), json!(offset));
    }
    if let Some(allocated_length) = body.allocated_length {
        attributes.insert("data_allocated_length".into(), json!(allocated_length));
    }

    let mut member_input = primary.clone();
    member_input.staged_path = entry.staged_path.clone();
    member_input.metadata.insert(
        "source_path".into(),
        Value::String(entry.source_path.clone()),
    );
    member_input.metadata.insert(
        "basename".into(),
        Value::String(
            entry
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .into(),
        ),
    );
    let mut artifact_provenance = provenance(
        &member_input,
        "firefox-cache-v1",
        Some(entry.offset),
        Some(metadata_end as u64),
        None,
        Some(json!(record.index)),
        Some(i64::from(version)),
        vec![
            "nsDiskCacheEntry".into(),
            "key".into(),
            "flattened_metadata_allowlist".into(),
        ],
    );
    artifact_provenance.related.push(RelatedProvenance {
        source: map_member.source_path.clone(),
        role: "cache-map-header".into(),
        offset: Some(0),
        length: Some(MAP_HEADER_SIZE),
        fields: vec![
            "nsDiskCacheHeader.mVersion".into(),
            "nsDiskCacheHeader.mDataSize".into(),
            "nsDiskCacheHeader.mEntryCount".into(),
            "nsDiskCacheHeader.mIsDirty".into(),
            "nsDiskCacheHeader.mRecordCount".into(),
        ],
    });
    artifact_provenance.related.push(RelatedProvenance {
        source: map_member.source_path.clone(),
        role: "cache-map-record".into(),
        offset: Some(MAP_HEADER_SIZE + u64::from(record.index) * MAP_RECORD_SIZE),
        length: Some(MAP_RECORD_SIZE),
        fields: vec![
            "nsDiskCacheRecord.mHashNumber".into(),
            "nsDiskCacheRecord.mEvictionRank".into(),
            "nsDiskCacheRecord.mDataLocation".into(),
            "nsDiskCacheRecord.mMetaLocation".into(),
        ],
    });
    if let Some(source) = &body.source_path {
        artifact_provenance.related.push(RelatedProvenance {
            source: source.clone(),
            role: "cache-body-location".into(),
            offset: body.offset,
            length: body.allocated_length,
            fields: vec![
                "nsDiskCacheRecord.mDataLocation".into(),
                "nsDiskCacheEntry.mDataSize".into(),
                "payload bytes intentionally not read".into(),
            ],
        });
    }
    attributes.insert("cache_map_data_size".into(), json!(map_header.data_size));
    attributes.insert(
        "cache_map_record_count".into(),
        json!(map_header.record_count),
    );
    attributes.insert(
        "metadata_allocated_length".into(),
        json!(entry.allocated_length),
    );
    let timestamp = normalized_last_fetched
        .or(normalized_last_modified)
        .or(http_timestamp);
    let artifact = cache_artifact(
        &member_input,
        "firefox",
        "Mozilla Firefox",
        timestamp,
        attributes,
        artifact_provenance,
    );
    Ok(Some((artifact, warnings, body.relationship_valid)))
}

struct BodyLocation {
    present: bool,
    relationship_valid: bool,
    storage: &'static str,
    source_path: Option<String>,
    offset: Option<u64>,
    allocated_length: Option<u64>,
}

fn inspect_body_location(
    record: &MapRecord,
    data_size: u32,
    group: &ValidatedGroup,
    blocks: &mut HashMap<u8, OpenBlock>,
) -> Result<BodyLocation, PluginError> {
    let location = record.data_location;
    if location & LOCATION_INITIALIZED == 0 || location & LOCATION_RESERVED_MASK != 0 {
        return Ok(BodyLocation {
            present: false,
            relationship_valid: data_size == 0,
            storage: "uninitialized",
            source_path: None,
            offset: None,
            allocated_length: None,
        });
    }
    let selector = ((location & LOCATION_SELECTOR_MASK) >> 28) as u8;
    if selector == 0 {
        if location & LOCATION_FILE_RESERVED_MASK != 0 {
            return Ok(BodyLocation {
                present: false,
                relationship_valid: false,
                storage: "invalid-separate",
                source_path: None,
                offset: None,
                allocated_length: None,
            });
        }
        let relative = separate_relative(record.hash, 'd', (location & 0xff) as u8);
        let member = group.separate.get(&relative.to_ascii_lowercase());
        let relationship_valid = member.is_some_and(|member| member.size == u64::from(data_size));
        return Ok(BodyLocation {
            present: data_size > 0 && relationship_valid,
            relationship_valid,
            storage: "separate-file",
            source_path: member.map(|member| member.source_path.clone()),
            offset: Some(0),
            allocated_length: member.map(|member| member.size),
        });
    }
    let Some(block) = blocks.get_mut(&selector) else {
        return Ok(BodyLocation {
            present: false,
            relationship_valid: false,
            storage: "missing-block-file",
            source_path: None,
            offset: None,
            allocated_length: None,
        });
    };
    let (start, count) = block_location(location);
    let offset = BLOCK_BITMAP_SIZE + u64::from(start) * block.block_size;
    let length = u64::from(count) * block.block_size;
    let allocated = block_range_valid(block, start, count)?;
    let relationship_valid = allocated && u64::from(data_size) <= length;
    Ok(BodyLocation {
        present: data_size > 0 && relationship_valid,
        relationship_valid,
        storage: "block-file",
        source_path: Some(block.member.source_path.clone()),
        offset: Some(offset),
        allocated_length: Some(length),
    })
}

fn parse_flattened_metadata(
    bytes: &[u8],
    attributes: &mut Map<String, Value>,
    warnings: &mut u64,
    sink: &mut dyn ArtifactSink,
) -> Result<Option<String>, PluginError> {
    let mut values = bytes.split(|byte| *byte == 0);
    let mut pairs = 0_usize;
    let mut timestamp = None;
    loop {
        let Some(name) = values.next() else {
            break;
        };
        if name.is_empty() {
            break;
        }
        let Some(value) = values.next() else {
            sink.warning(warning(
                "PARTIAL_LEGACY_METADATA",
                "Legacy Firefox flattened metadata ended with an unmatched key",
            ))?;
            *warnings += 1;
            break;
        };
        pairs += 1;
        if pairs > HARD_MAX_ELEMENT_PAIRS {
            sink.warning(warning(
                "LEGACY_METADATA_PAIR_LIMIT",
                "Legacy Firefox flattened metadata pair limit was reached",
            ))?;
            *warnings += 1;
            break;
        }
        let Ok(name) = std::str::from_utf8(name) else {
            continue;
        };
        match name {
            "response-head" | "original-response-headers" => {
                timestamp = parse_http_metadata(value, attributes).or(timestamp);
            }
            "request-method" => {
                if let Ok(method) = std::str::from_utf8(value)
                    && method.len() <= 32
                    && method.chars().all(|value| value.is_ascii_uppercase())
                {
                    attributes.insert("request_method".into(), Value::String(method.into()));
                }
            }
            _ => {}
        }
    }
    attributes.insert("metadata_element_pairs".into(), json!(pairs));
    Ok(timestamp)
}

fn read_entry_bytes(
    record: &MapRecord,
    group: &ValidatedGroup,
    blocks: &mut HashMap<u8, OpenBlock>,
    max_metadata_bytes: u64,
) -> Result<Option<EntryBytes>, PluginError> {
    let location = record.metadata_location;
    if location & LOCATION_INITIALIZED == 0 || location & LOCATION_RESERVED_MASK != 0 {
        return Ok(None);
    }
    let selector = ((location & LOCATION_SELECTOR_MASK) >> 28) as u8;
    if selector == 0 {
        if location & LOCATION_FILE_RESERVED_MASK != 0 {
            return Ok(None);
        }
        let relative = separate_relative(record.hash, 'm', (location & 0xff) as u8);
        let Some(member) = group.separate.get(&relative.to_ascii_lowercase()) else {
            return Ok(None);
        };
        if member.size > max_metadata_bytes {
            return Err(PluginError::MetadataTooLarge {
                actual: member.size,
                limit: max_metadata_bytes,
            });
        }
        let mut bytes = Vec::with_capacity(member.size as usize);
        File::open(&member.staged_path)?.read_to_end(&mut bytes)?;
        return Ok(Some(EntryBytes {
            bytes,
            source_path: member.source_path.clone(),
            staged_path: member.staged_path.clone(),
            offset: 0,
            allocated_length: member.size,
            storage: "separate-file",
        }));
    }
    let Some(block) = blocks.get_mut(&selector) else {
        return Ok(None);
    };
    let (start, count) = block_location(location);
    if !block_range_valid(block, start, count)? {
        return Ok(None);
    }
    let allocated_length = u64::from(count) * block.block_size;
    if allocated_length > max_metadata_bytes {
        return Err(PluginError::MetadataTooLarge {
            actual: allocated_length,
            limit: max_metadata_bytes,
        });
    }
    let offset = BLOCK_BITMAP_SIZE + u64::from(start) * block.block_size;
    let mut bytes = vec![0_u8; allocated_length as usize];
    block.file.seek(SeekFrom::Start(offset))?;
    block.file.read_exact(&mut bytes)?;
    Ok(Some(EntryBytes {
        bytes,
        source_path: block.member.source_path.clone(),
        staged_path: block.member.staged_path.clone(),
        offset,
        allocated_length,
        storage: "block-file",
    }))
}

fn block_range_valid(block: &mut OpenBlock, start: u32, count: u8) -> Result<bool, PluginError> {
    if count == 0 || count > 4 || start >= BLOCK_BITMAP_SIZE as u32 * 8 {
        return Ok(false);
    }
    if start / 8 != (start + u32::from(count) - 1) / 8 {
        return Ok(false);
    }
    let end = BLOCK_BITMAP_SIZE
        .checked_add((u64::from(start) + u64::from(count)) * block.block_size)
        .ok_or_else(|| PluginError::CorruptInput("legacy cache block range overflow".into()))?;
    if end > block.member.size {
        return Ok(false);
    }
    let byte_offset = u64::from(start / 8);
    let mut allocation = [0_u8; 1];
    block.file.seek(SeekFrom::Start(byte_offset))?;
    block.file.read_exact(&mut allocation)?;
    let bit = (start % 8) as u8;
    let mask = (((1_u16 << count) - 1) as u8) << bit;
    Ok(allocation[0] & mask == mask)
}

fn parse_map(
    member: &GroupMember,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(MapHeader, Vec<MapRecord>), PluginError> {
    if member.size < MAP_HEADER_SIZE {
        return Err(PluginError::CorruptInput(
            "legacy Firefox cache map is shorter than its 276-byte header".into(),
        ));
    }
    let mut file = File::open(&member.staged_path)?;
    let mut raw_header = [0_u8; MAP_HEADER_SIZE as usize];
    file.read_exact(&mut raw_header)?;
    let major = be_u16(&raw_header, 0)?;
    let minor = be_u16(&raw_header, 2)?;
    let data_size = be_u32(&raw_header, 4)?;
    let entry_count = be_i32(&raw_header, 8)?;
    let dirty = be_i32(&raw_header, 12)?;
    let record_count = be_i32(&raw_header, 16)?;
    if major != 1 || !(5..=19).contains(&minor) {
        return Err(PluginError::CorruptInput(format!(
            "unsupported legacy Firefox cache map version {major}.{minor}"
        )));
    }
    if record_count < MIN_RECORD_COUNT as i32 || record_count > MAX_RECORD_COUNT as i32 {
        return Err(PluginError::CorruptInput(format!(
            "legacy Firefox cache map record count {record_count} is outside the bounded range"
        )));
    }
    let record_count = record_count as u32;
    let expected_size = MAP_HEADER_SIZE + u64::from(record_count) * MAP_RECORD_SIZE;
    if member.size != expected_size {
        return Err(PluginError::CorruptInput(format!(
            "legacy Firefox cache map size {} did not match {} records ({expected_size} bytes)",
            member.size, record_count
        )));
    }
    let bucket_usage_sum = (0..32).try_fold(0_u64, |sum, index| {
        Ok::<_, PluginError>(sum + u64::from(be_u32(&raw_header, 148 + index * 4)?))
    })?;
    let scan_limit = u64::from(record_count).min(config.max_artifacts.saturating_mul(10));
    let mut records = Vec::new();
    let mut raw = [0_u8; MAP_RECORD_SIZE as usize];
    for index in 0..scan_limit as u32 {
        check_cancelled(cancelled)?;
        file.read_exact(&mut raw)?;
        let hash = be_u32(&raw, 0)?;
        if hash == 0 {
            continue;
        }
        records.push(MapRecord {
            index,
            hash,
            eviction_rank: be_u32(&raw, 4)?,
            data_location: be_u32(&raw, 8)?,
            metadata_location: be_u32(&raw, 12)?,
        });
    }
    Ok((
        MapHeader {
            major,
            minor,
            data_size,
            entry_count,
            dirty,
            record_count,
            bucket_usage_sum,
        },
        records,
    ))
}

fn validate_group(
    input: &InputMessage,
    config: ParseConfig,
) -> Result<ValidatedGroup, PluginError> {
    let value = input
        .metadata
        .get("cacheGroup")
        .ok_or_else(|| PluginError::Protocol("cacheGroup metadata is required".into()))?;
    let group: CacheGroup = serde_json::from_value(value.clone())?;
    if group.kind != "firefox-cache-v1" {
        return Err(PluginError::Protocol(format!(
            "unsupported cacheGroup kind {}",
            group.kind
        )));
    }
    let source_root = normalize_source_path(&group.source_root)?;
    if group.members.len() < 4
        || group.members.len() as u64 > config.max_artifacts.saturating_add(4)
        || group.members.len() as u64 > HARD_MAX_ARTIFACTS.saturating_add(4)
    {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    let staged_root = input
        .staged_path
        .parent()
        .ok_or_else(|| PluginError::Protocol("staged legacy cache map has no parent".into()))?;
    let mut supplied = HashSet::new();
    supplied.insert(input.staged_path.clone());
    for companion in &input.companions {
        if !supplied.insert(companion.clone()) {
            return Err(PluginError::Protocol(format!(
                "duplicate staged legacy cache path {}",
                companion.display()
            )));
        }
    }
    let mut declared = HashSet::new();
    let mut map = None;
    let mut blocks = HashMap::new();
    let mut separate = HashMap::new();
    let mut total_bytes = 0_u64;
    for mut member in group.members {
        check_safe_relative_path(&member.relative_path)?;
        check_safe_staged_path(&member.staged_path)?;
        if member.staged_path != staged_root.join(&member.relative_path) {
            return Err(PluginError::Protocol(format!(
                "legacy cache member {} does not match controlled relative path {}",
                member.staged_path.display(),
                member.relative_path
            )));
        }
        if !declared.insert(member.staged_path.clone()) {
            return Err(PluginError::Protocol(format!(
                "duplicate declared legacy cache path {}",
                member.staged_path.display()
            )));
        }
        let metadata = member.staged_path.metadata()?;
        if !metadata.is_file() || metadata.len() != member.size {
            return Err(PluginError::Protocol(format!(
                "legacy cache member {} was not a regular file of its declared size",
                member.staged_path.display()
            )));
        }
        total_bytes =
            total_bytes
                .checked_add(member.size)
                .ok_or_else(|| PluginError::InputTooLarge {
                    actual: u64::MAX,
                    limit: config.max_input_bytes,
                })?;
        if total_bytes > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: total_bytes,
                limit: config.max_input_bytes,
            });
        }
        member.source_path = normalize_source_path(&member.source_path)?;
        let expected_source = format!("{source_root}/{}", member.relative_path.replace('\\', "/"));
        if member.source_path != expected_source {
            return Err(PluginError::Protocol(format!(
                "legacy cache source path {} did not match sourceRoot/relativePath",
                member.source_path
            )));
        }
        match member.role.as_str() {
            "map" if member.relative_path == "_CACHE_MAP_" => {
                if map.is_some() || member.staged_path != input.staged_path {
                    return Err(PluginError::Protocol(
                        "legacy cache group must declare the primary staged_path as its only map"
                            .into(),
                    ));
                }
                map = Some(member);
            }
            "block" => {
                let Some(index) = block_index(&member.relative_path) else {
                    return Err(PluginError::Protocol(format!(
                        "invalid legacy cache block relativePath {}",
                        member.relative_path
                    )));
                };
                if blocks.insert(index, member).is_some() {
                    return Err(PluginError::Protocol(format!(
                        "duplicate legacy cache block {index}"
                    )));
                }
            }
            "data" | "metadata" => {
                let expected_kind = if member.role == "data" { 'd' } else { 'm' };
                if !valid_separate_relative(&member.relative_path, expected_kind) {
                    return Err(PluginError::Protocol(format!(
                        "invalid legacy cache {} relativePath {}",
                        member.role, member.relative_path
                    )));
                }
                separate.insert(member.relative_path.to_ascii_lowercase(), member);
            }
            _ => {
                return Err(PluginError::Protocol(format!(
                    "invalid legacy cache member role/path {}/{}",
                    member.role, member.relative_path
                )));
            }
        }
    }
    if supplied != declared {
        return Err(PluginError::Protocol(
            "legacy cacheGroup members must match staged_path plus companions exactly".into(),
        ));
    }
    let map = map.ok_or_else(|| PluginError::Protocol("legacy cache map is absent".into()))?;
    if blocks.len() != 3 || !(1..=3).all(|index| blocks.contains_key(&index)) {
        return Err(PluginError::Protocol(
            "legacy cache group requires exactly _CACHE_001_, _CACHE_002_, and _CACHE_003_".into(),
        ));
    }
    Ok(ValidatedGroup {
        map,
        blocks,
        separate,
        total_bytes,
    })
}

fn block_location(location: u32) -> (u32, u8) {
    (
        location & LOCATION_BLOCK_MASK,
        (((location & LOCATION_EXTRA_BLOCKS_MASK) >> 24) + 1) as u8,
    )
}

fn block_size(index: u8) -> u64 {
    match index {
        1 => 256,
        2 => 1024,
        3 => 4096,
        _ => 0,
    }
}

fn block_index(relative: &str) -> Option<u8> {
    match relative {
        "_CACHE_001_" => Some(1),
        "_CACHE_002_" => Some(2),
        "_CACHE_003_" => Some(3),
        _ => None,
    }
}

fn separate_relative(hash: u32, kind: char, generation: u8) -> String {
    let value = format!("{hash:08X}");
    format!(
        "{}/{}/{}{kind}{generation:02X}",
        &value[0..1],
        &value[1..3],
        &value[3..8]
    )
}

fn valid_separate_relative(relative: &str, kind: char) -> bool {
    let normalized = relative.replace('\\', "/");
    let components = normalized.split('/').collect::<Vec<_>>();
    if components.len() != 3
        || components[0].len() != 1
        || components[1].len() != 2
        || components[2].len() != 8
    {
        return false;
    }
    components[0].chars().all(|value| value.is_ascii_hexdigit())
        && components[1].chars().all(|value| value.is_ascii_hexdigit())
        && components[2][0..5]
            .chars()
            .all(|value| value.is_ascii_hexdigit())
        && components[2].as_bytes()[5].eq_ignore_ascii_case(&(kind as u8))
        && components[2][6..8]
            .chars()
            .all(|value| value.is_ascii_hexdigit())
}

fn check_safe_relative_path(path: &str) -> Result<(), PluginError> {
    let candidate = Path::new(path);
    if candidate.is_absolute()
        || candidate.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(PluginError::Protocol(format!(
            "legacy cache relativePath {path} is unsafe"
        )));
    }
    Ok(())
}

fn check_safe_staged_path(path: &Path) -> Result<(), PluginError> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(PluginError::Protocol(format!(
            "legacy cache staged path {} contains parent traversal",
            path.display()
        )));
    }
    Ok(())
}

fn normalize_source_path(path: &str) -> Result<String, PluginError> {
    let replaced = path.replace('\\', "/");
    let absolute = replaced.starts_with('/');
    let mut components = Vec::new();
    for component in replaced.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                return Err(PluginError::Protocol(format!(
                    "legacy cache source path {path} contains parent traversal"
                )));
            }
            value => components.push(value),
        }
    }
    if components.is_empty() {
        return Err(PluginError::Protocol(
            "legacy cache source path is empty".into(),
        ));
    }
    let normalized = components.join("/");
    Ok(if absolute {
        format!("/{normalized}")
    } else {
        normalized
    })
}

fn be_u16(bytes: &[u8], offset: usize) -> Result<u16, PluginError> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| PluginError::CorruptInput("truncated big-endian u16".into()))?;
    Ok(u16::from_be_bytes(value.try_into().unwrap()))
}

fn be_u32(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PluginError::CorruptInput("truncated big-endian u32".into()))?;
    Ok(u32::from_be_bytes(value.try_into().unwrap()))
}

fn be_i32(bytes: &[u8], offset: usize) -> Result<i32, PluginError> {
    Ok(be_u32(bytes, offset)? as i32)
}
