use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};

use crate::{
    ArtifactSink,
    model::{
        Artifact, HARD_MAX_ARTIFACTS, HARD_MAX_ELEMENT_PAIRS, HARD_MAX_KEY_BYTES, InputMessage,
        ParseConfig, ParseStats, PluginError, RelatedProvenance,
    },
    util::{
        add_safe_key_attributes, add_timestamp, cache_artifact, check_cancelled,
        parse_http_metadata, provenance, source_basename, source_name, unix_seconds_to_utc,
        warning,
    },
};

const CHUNK_SIZE: u64 = 256 * 1024;
const CURRENT_VERSION: u32 = 4;
const ENCRYPTED_FLAG: u32 = 0x8000_0000;
const METADATA_HASH_SIZE: u64 = 4;
const CHUNK_HASH_SIZE: u64 = 2;
const HEADER_V1_SIZE: u64 = 28;
const HEADER_CURRENT_SIZE: u64 = 32;
const INDEX_HEADER_SIZE: u64 = 20;
const INDEX_RECORD_SIZE_V13: u64 = 45;
const INDEX_TRAILER_SIZE: u64 = 4;
const INDEX_VERSION_V13: u32 = 0x0000_000d;
const INDEX_FLAG_INITIALIZED: u32 = 0x8000_0000;
const INDEX_FLAG_ANONYMOUS: u32 = 0x4000_0000;
const INDEX_FLAG_REMOVED: u32 = 0x2000_0000;
const INDEX_FLAG_PINNED: u32 = 0x0400_0000;
const INDEX_FLAG_ALT_DATA: u32 = 0x0200_0000;
const INDEX_FLAG_DICTIONARY: u32 = 0x0100_0000;
const INDEX_FLAG_NO_VARY_SEARCH: u32 = 0x0080_0000;
const INDEX_FILE_SIZE_KIB_MASK: u32 = 0x007f_ffff;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CacheGroup {
    kind: String,
    source_root: String,
    members: Vec<CacheGroupMember>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CacheGroupMember {
    role: String,
    staged_path: PathBuf,
    source_path: String,
    size: u64,
}

#[derive(Debug, Clone)]
struct ValidatedGroup {
    index: CacheGroupMember,
    entries: Vec<CacheGroupMember>,
    total_bytes: u64,
}

#[derive(Debug, Clone)]
struct CacheIndexHeader {
    source_path: String,
    version: u32,
    timestamp: u32,
    dirty: u32,
    kib_written: u32,
    encrypted: u32,
}

#[derive(Debug, Clone)]
struct CacheIndexRecord {
    source_path: String,
    offset: u64,
    hash: String,
    frecency: u32,
    origin_attributes_hash: u64,
    last_fetched: u32,
    fetch_count: u32,
    content_type: u8,
    flags: u32,
}

pub fn looks_like_cache2_group(input: &InputMessage) -> bool {
    input
        .metadata
        .get("cacheGroup")
        .and_then(|value| value.get("kind"))
        .and_then(Value::as_str)
        .is_some_and(|kind| kind == "firefox-cache2")
}

pub fn looks_like_cache2_entry(input: &InputMessage) -> bool {
    let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    let basename = source_basename(input);
    source.contains("/cache2/entries/") && is_cache2_entry_name(&basename)
}

pub fn looks_like_legacy_firefox_cache(input: &InputMessage) -> bool {
    let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    let basename = source_basename(input).to_ascii_lowercase();
    source.contains("/cache/")
        && (basename == "_cache_map_"
            || basename.starts_with("_cache_00")
            || (basename.starts_with('d')
                && basename.len() >= 3
                && basename[1..]
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())))
}

pub fn parse_cache2_group(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let group = validate_group(input, config)?;
    let requested = group
        .entries
        .iter()
        .filter_map(|member| {
            member
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
                .map(|value| value.to_ascii_uppercase())
        })
        .collect::<HashSet<_>>();
    let (index_header, records) = parse_index(&group.index, &requested, config, cancelled)?;
    let mut stats = ParseStats::default();

    if index_header.dirty != 0 {
        sink.warning(warning(
            "DIRTY_CACHE2_INDEX",
            "Firefox cache2 index was marked dirty; index access counters and flags are retained as source observations but may be incomplete",
        ))?;
        stats.warnings += 1;
    }
    if index_header.encrypted != 0 {
        sink.warning(warning(
            "ENCRYPTED_CACHE2_INDEX",
            "Firefox cache2 index encryption flag was set; only validated plaintext index fields and independently validated entry metadata are emitted",
        ))?;
        stats.warnings += 1;
    }

    let base_metadata = input
        .metadata
        .iter()
        .filter(|(key, _)| key.as_str() != "cacheGroup")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let mut member_input = InputMessage {
        input_id: input.input_id.clone(),
        object_id: input.object_id.clone(),
        staged_path: std::path::PathBuf::new(),
        companions: input.companions.clone(),
        metadata: base_metadata,
    };

    for member in &group.entries {
        check_cancelled(cancelled)?;
        if stats.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        let basename = member
            .staged_path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_uppercase();
        let Some(index_record) = records.get(&basename) else {
            sink.warning(warning(
                "UNINDEXED_CACHE2_MEMBER",
                format!(
                    "Grouped Firefox cache2 member {} had no initialized v13 index record and was not emitted",
                    member.source_path
                ),
            ))?;
            stats.warnings += 1;
            continue;
        };
        member_input.staged_path.clone_from(&member.staged_path);
        member_input
            .metadata
            .insert("basename".into(), Value::String(basename));
        member_input.metadata.insert(
            "source_path".into(),
            Value::String(member.source_path.clone()),
        );
        let result = parse_cache2_member(
            &member_input,
            config,
            cancelled,
            sink,
            Some((&index_header, index_record)),
        )?;
        stats.warnings = stats.warnings.saturating_add(result.warnings);
        if let Some(artifact) = result.artifact {
            sink.artifact(artifact)?;
            stats.record("firefox-cache2");
        }
        if stats.artifacts.is_multiple_of(config.progress_interval) && stats.artifacts > 0 {
            sink.progress(
                stats.artifacts,
                Some(group.entries.len() as u64),
                "Parsing grouped Firefox cache2 entry metadata",
            )?;
        }
    }
    sink.progress(
        stats.artifacts,
        Some(group.entries.len() as u64),
        &format!(
            "Parsed grouped Firefox cache2 metadata ({} staged bytes)",
            group.total_bytes
        ),
    )?;
    Ok(stats)
}

pub fn parse_cache2(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let result = parse_cache2_member(input, config, cancelled, sink, None)?;
    let mut stats = ParseStats {
        warnings: result.warnings,
        ..ParseStats::default()
    };
    if let Some(artifact) = result.artifact {
        sink.artifact(artifact)?;
        stats.record("firefox-cache2");
    }
    sink.progress(1, Some(1), "Parsed Firefox cache2 entry metadata")?;
    Ok(stats)
}

struct MemberParseResult {
    artifact: Option<Artifact>,
    warnings: u64,
}

fn parse_cache2_member(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    index: Option<(&CacheIndexHeader, &CacheIndexRecord)>,
) -> Result<MemberParseResult, PluginError> {
    check_cancelled(cancelled)?;
    let size = input.staged_path.metadata()?.len();
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    if size < 8 {
        return Err(PluginError::CorruptInput(
            "Firefox cache2 entry is too short to contain a trailer".into(),
        ));
    }
    let mut file = File::open(&input.staged_path)?;
    let tail = read_tail(&mut file, size, 8)?;
    let version_word = be_u32(&tail, 0)?;
    let offset_word = be_u32(&tail, 4)?;

    let layout = if version_word == CURRENT_VERSION {
        let encrypted = offset_word & ENCRYPTED_FLAG != 0;
        let logical_data_size = u64::from(offset_word & !ENCRYPTED_FLAG);
        MetadataLayout {
            trailer_size: 8,
            logical_data_size,
            physical_offset: logical_data_size,
            encrypted,
            trailer_version: Some(version_word),
        }
    } else {
        let legacy_offset = u64::from(be_u32(&tail, 4)?);
        MetadataLayout {
            trailer_size: 4,
            logical_data_size: legacy_offset,
            physical_offset: legacy_offset,
            encrypted: false,
            trailer_version: None,
        }
    };

    if layout.encrypted {
        sink.warning(warning(
            "ENCRYPTED_CACHE2_METADATA",
            format!(
                "Firefox cache2 v4 metadata for {} is AES-GCM encrypted; body and encrypted metadata were not read or emitted",
                source_name(input)
            ),
        ))?;
        return Ok(MemberParseResult {
            artifact: None,
            warnings: 1,
        });
    }
    if size < 4 + METADATA_HASH_SIZE + HEADER_V1_SIZE + 1 {
        return Err(PluginError::CorruptInput(
            "Firefox cache2 entry is too short to contain plaintext metadata".into(),
        ));
    }
    let content_end = size
        .checked_sub(layout.trailer_size)
        .ok_or_else(|| PluginError::CorruptInput("Firefox cache2 trailer underflow".into()))?;
    if layout.physical_offset >= content_end {
        return Err(PluginError::CorruptInput(format!(
            "Firefox cache2 metadata offset {} is outside the {}-byte entry",
            layout.physical_offset, size
        )));
    }
    let metadata_size = content_end - layout.physical_offset;
    if metadata_size > config.max_metadata_bytes {
        return Err(PluginError::MetadataTooLarge {
            actual: metadata_size,
            limit: config.max_metadata_bytes,
        });
    }
    check_cancelled(cancelled)?;
    let mut metadata = vec![0_u8; metadata_size as usize];
    file.seek(SeekFrom::Start(layout.physical_offset))?;
    file.read_exact(&mut metadata)?;

    let hash_count = layout.logical_data_size.div_ceil(CHUNK_SIZE);
    let header_offset = METADATA_HASH_SIZE
        .checked_add(hash_count.saturating_mul(CHUNK_HASH_SIZE))
        .ok_or_else(|| PluginError::CorruptInput("Firefox cache2 hash-array overflow".into()))?;
    if header_offset + 4 > metadata_size {
        return Err(PluginError::CorruptInput(
            "Firefox cache2 metadata is too short for its chunk hash array".into(),
        ));
    }
    let header_offset = header_offset as usize;
    let header_version = be_u32(&metadata, header_offset)?;
    let header_size = match header_version {
        1 => HEADER_V1_SIZE,
        2..=CURRENT_VERSION => HEADER_CURRENT_SIZE,
        _ => {
            return Err(PluginError::CorruptInput(format!(
                "unsupported Firefox cache2 metadata version {header_version}"
            )));
        }
    };
    if let Some(trailer_version) = layout.trailer_version
        && trailer_version != header_version
    {
        return Err(PluginError::CorruptInput(format!(
            "Firefox cache2 trailer/header version mismatch {trailer_version}/{header_version}"
        )));
    }
    let header_end = header_offset
        .checked_add(header_size as usize)
        .ok_or_else(|| PluginError::CorruptInput("Firefox cache2 header overflow".into()))?;
    if header_end > metadata.len() {
        return Err(PluginError::CorruptInput(
            "Firefox cache2 metadata header is truncated".into(),
        ));
    }
    let metadata_fetch_count = be_u32(&metadata, header_offset + 4)?;
    let last_fetched = be_u32(&metadata, header_offset + 8)?;
    let last_modified = be_u32(&metadata, header_offset + 12)?;
    let metadata_frecency = be_u32(&metadata, header_offset + 16)?;
    let expiration_time = be_u32(&metadata, header_offset + 20)?;
    let key_size = be_u32(&metadata, header_offset + 24)? as usize;
    let flags = if header_version >= 2 {
        be_u32(&metadata, header_offset + 28)?
    } else {
        0
    };
    if key_size == 0 || key_size > HARD_MAX_KEY_BYTES {
        return Err(PluginError::CorruptInput(format!(
            "Firefox cache2 key length {key_size} is outside the bounded range"
        )));
    }
    let key_end = header_end
        .checked_add(key_size)
        .ok_or_else(|| PluginError::CorruptInput("Firefox cache2 key offset overflow".into()))?;
    if key_end >= metadata.len() || metadata[key_end] != 0 {
        return Err(PluginError::CorruptInput(
            "Firefox cache2 key was truncated or not NUL terminated".into(),
        ));
    }
    let key = &metadata[header_end..key_end];
    let elements = &metadata[key_end + 1..];
    let mut attributes = Map::new();
    attributes.insert(
        "cache_format".into(),
        Value::String("firefox-cache2".into()),
    );
    attributes.insert("format_version".into(), json!(header_version));
    attributes.insert("metadata_fetch_count".into(), json!(metadata_fetch_count));
    attributes.insert("fetch_count".into(), json!(metadata_fetch_count));
    attributes.insert(
        "raw_last_fetched".into(),
        Value::String(last_fetched.to_string()),
    );
    attributes.insert(
        "raw_last_modified".into(),
        Value::String(last_modified.to_string()),
    );
    attributes.insert("metadata_frecency".into(), json!(metadata_frecency));
    attributes.insert("frecency".into(), json!(metadata_frecency));
    attributes.insert(
        "raw_expiration_time".into(),
        Value::String(expiration_time.to_string()),
    );
    attributes.insert("flags".into(), json!(flags));
    attributes.insert("response_body_size".into(), json!(layout.logical_data_size));
    attributes.insert(
        "response_body_present".into(),
        json!(layout.logical_data_size > 0),
    );
    attributes.insert("payload_bytes_emitted".into(), Value::Bool(false));
    attributes.insert("metadata_size".into(), json!(metadata_size));
    attributes.insert("chunk_hash_count".into(), json!(hash_count));
    attributes.insert("metadata_hash32".into(), json!(be_u32(&metadata, 0)?));
    add_safe_key_attributes(&mut attributes, key);

    let normalized_last_fetched = unix_seconds_to_utc(u64::from(last_fetched));
    let normalized_last_modified = unix_seconds_to_utc(u64::from(last_modified));
    add_timestamp(
        &mut attributes,
        "metadata_last_fetched",
        last_fetched.to_string(),
        "CacheFileMetadataHeader.mLastFetched",
        "unix",
        "seconds",
        "second",
        "UTC",
        normalized_last_fetched.clone(),
        None,
    );
    add_timestamp(
        &mut attributes,
        "metadata_last_modified",
        last_modified.to_string(),
        "CacheFileMetadataHeader.mLastModified",
        "unix",
        "seconds",
        "second",
        "UTC",
        normalized_last_modified.clone(),
        None,
    );
    let expiration_normalized = if expiration_time == u32::MAX {
        None
    } else {
        unix_seconds_to_utc(u64::from(expiration_time))
    };
    add_timestamp(
        &mut attributes,
        "metadata_expiration",
        expiration_time.to_string(),
        "CacheFileMetadataHeader.mExpirationTime",
        "unix",
        "seconds",
        "second",
        "UTC",
        expiration_normalized.clone(),
        (expiration_time == u32::MAX).then_some("no-expiration sentinel"),
    );
    if let Some(value) = &expiration_normalized {
        attributes.insert("expiration_time".into(), Value::String(value.clone()));
    }

    let mut warnings = 0_u64;
    let header_timestamp = parse_elements(elements, &mut attributes, &mut warnings, sink)?;
    let mut timestamp = normalized_last_fetched
        .clone()
        .or(normalized_last_modified)
        .or(header_timestamp);

    let filename = source_basename(input);
    if is_cache2_entry_name(&filename) {
        let digest = Sha1::digest(key);
        let expected = upper_hex(&digest);
        let matches = expected.eq_ignore_ascii_case(&filename);
        attributes.insert("filename_key_hash_matches".into(), Value::Bool(matches));
        if !matches {
            sink.warning(warning(
                "KEY_HASH_MISMATCH",
                "Firefox cache2 entry filename did not match SHA-1 of the embedded key",
            ))?;
            warnings += 1;
        }
    }

    let mut artifact_provenance = provenance(
        input,
        "firefox-cache2",
        Some(layout.physical_offset),
        Some(metadata_size),
        None,
        None,
        Some(i64::from(header_version)),
        vec![
            "metadata_hash32".into(),
            "chunk_hashes".into(),
            "CacheFileMetadataHeader".into(),
            "key".into(),
            "elements_allowlist".into(),
            "metadata_trailer".into(),
        ],
    );

    if let Some((index_header, index_record)) = index {
        attributes.insert("index_version".into(), json!(index_header.version));
        attributes.insert("index_dirty".into(), json!(index_header.dirty != 0));
        attributes.insert("index_kib_written".into(), json!(index_header.kib_written));
        attributes.insert("index_encrypted".into(), json!(index_header.encrypted != 0));
        attributes.insert(
            "index_hash".into(),
            Value::String(index_record.hash.clone()),
        );
        attributes.insert("index_fetch_count".into(), json!(index_record.fetch_count));
        attributes.insert("fetch_count".into(), json!(index_record.fetch_count));
        attributes.insert("index_frecency".into(), json!(index_record.frecency));
        attributes.insert("frecency".into(), json!(index_record.frecency));
        attributes.insert(
            "index_origin_attributes_hash".into(),
            Value::String(index_record.origin_attributes_hash.to_string()),
        );
        attributes.insert(
            "index_content_type".into(),
            json!(index_record.content_type),
        );
        attributes.insert("index_flags".into(), json!(index_record.flags));
        attributes.insert(
            "index_file_size_kib".into(),
            json!(index_record.flags & INDEX_FILE_SIZE_KIB_MASK),
        );
        attributes.insert(
            "index_anonymous".into(),
            json!(index_record.flags & INDEX_FLAG_ANONYMOUS != 0),
        );
        attributes.insert(
            "index_removed".into(),
            json!(index_record.flags & INDEX_FLAG_REMOVED != 0),
        );
        attributes.insert(
            "index_pinned".into(),
            json!(index_record.flags & INDEX_FLAG_PINNED != 0),
        );
        attributes.insert(
            "index_has_alternative_data".into(),
            json!(index_record.flags & INDEX_FLAG_ALT_DATA != 0),
        );
        attributes.insert(
            "index_has_dictionary".into(),
            json!(index_record.flags & INDEX_FLAG_DICTIONARY != 0),
        );
        attributes.insert(
            "index_has_no_vary_search".into(),
            json!(index_record.flags & INDEX_FLAG_NO_VARY_SEARCH != 0),
        );
        let normalized_index_written = unix_seconds_to_utc(u64::from(index_header.timestamp));
        let normalized_index_last_fetched =
            unix_seconds_to_utc(u64::from(index_record.last_fetched));
        add_timestamp(
            &mut attributes,
            "index_written",
            index_header.timestamp.to_string(),
            "CacheIndexHeader.mTimeStamp",
            "unix",
            "seconds",
            "second",
            "UTC",
            normalized_index_written,
            None,
        );
        add_timestamp(
            &mut attributes,
            "index_last_fetched",
            index_record.last_fetched.to_string(),
            "CacheIndexRecord.mLastFetched",
            "unix",
            "seconds",
            "second",
            "UTC",
            normalized_index_last_fetched.clone(),
            None,
        );
        timestamp = normalized_index_last_fetched.or(timestamp);
        artifact_provenance.related.push(RelatedProvenance {
            source: index_header.source_path.clone(),
            role: "cache2-index-header".into(),
            offset: Some(0),
            length: Some(INDEX_HEADER_SIZE),
            fields: vec![
                "CacheIndexHeader.mVersion".into(),
                "CacheIndexHeader.mTimeStamp".into(),
                "CacheIndexHeader.mIsDirty".into(),
                "CacheIndexHeader.mKBWritten".into(),
                "CacheIndexHeader.mIsEncrypted".into(),
            ],
        });
        artifact_provenance.related.push(RelatedProvenance {
            source: index_record.source_path.clone(),
            role: "cache2-index-record".into(),
            offset: Some(index_record.offset),
            length: Some(INDEX_RECORD_SIZE_V13),
            fields: vec![
                "CacheIndexRecord.mHash".into(),
                "CacheIndexRecord.mFrecency".into(),
                "CacheIndexRecord.mOriginAttrsHash".into(),
                "CacheIndexRecord.mLastFetched".into(),
                "CacheIndexRecord.mFetchCount".into(),
                "CacheIndexRecord.mContentType".into(),
                "CacheIndexRecord.mFlags".into(),
            ],
        });
    }

    Ok(MemberParseResult {
        artifact: Some(cache_artifact(
            input,
            "firefox",
            "Mozilla Firefox",
            timestamp,
            attributes,
            artifact_provenance,
        )),
        warnings,
    })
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
    if group.kind != "firefox-cache2" {
        return Err(PluginError::Protocol(format!(
            "unsupported cacheGroup kind {}",
            group.kind
        )));
    }
    let source_root = normalize_source_path(&group.source_root)?;
    if group.members.len() < 2 {
        return Err(PluginError::Protocol(
            "firefox-cache2 group requires one index and at least one entry".into(),
        ));
    }
    if group.members.len() as u64 > config.max_artifacts.saturating_add(1)
        || group.members.len() as u64 > HARD_MAX_ARTIFACTS.saturating_add(1)
    {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }

    let mut supplied = HashSet::new();
    supplied.insert(input.staged_path.clone());
    for path in &input.companions {
        if !supplied.insert(path.clone()) {
            return Err(PluginError::Protocol(format!(
                "duplicate staged cacheGroup path {}",
                path.display()
            )));
        }
    }
    let mut declared = HashSet::new();
    let mut index = None;
    let mut entries = Vec::new();
    let mut total_bytes = 0_u64;
    let staged_root = input
        .staged_path
        .parent()
        .ok_or_else(|| PluginError::Protocol("staged cache2 index has no parent".into()))?;
    let staged_entries = staged_root.join("entries");

    for member in group.members {
        check_safe_staged_path(&member.staged_path)?;
        if !declared.insert(member.staged_path.clone()) {
            return Err(PluginError::Protocol(format!(
                "duplicate declared cacheGroup path {}",
                member.staged_path.display()
            )));
        }
        let metadata = member.staged_path.metadata()?;
        if !metadata.is_file() {
            return Err(PluginError::Protocol(format!(
                "cacheGroup member {} is not a regular file",
                member.staged_path.display()
            )));
        }
        if metadata.len() != member.size {
            return Err(PluginError::Protocol(format!(
                "cacheGroup size mismatch for {} (declared {}, actual {})",
                member.staged_path.display(),
                member.size,
                metadata.len()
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
        let normalized_source = normalize_source_path(&member.source_path)?;
        match member.role.as_str() {
            "index" => {
                if index.is_some() || member.staged_path != input.staged_path {
                    return Err(PluginError::Protocol(
                        "cacheGroup must declare exactly the primary staged_path as its index"
                            .into(),
                    ));
                }
                if member
                    .staged_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    != Some("index")
                    || member.staged_path.parent() != Some(staged_root)
                    || normalized_source != format!("{source_root}/index")
                {
                    return Err(PluginError::Protocol(
                        "cacheGroup index paths do not match the controlled cache2/index layout"
                            .into(),
                    ));
                }
                let mut member = member;
                member.source_path = normalized_source;
                index = Some(member);
            }
            "entry" => {
                let basename = member
                    .staged_path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or_default();
                if !is_cache2_entry_name(basename)
                    || member.staged_path.parent() != Some(staged_entries.as_path())
                    || normalized_source != format!("{source_root}/entries/{}", basename)
                {
                    return Err(PluginError::Protocol(format!(
                        "cacheGroup entry {} does not match the controlled cache2/entries/<40hex> layout",
                        member.staged_path.display()
                    )));
                }
                let mut member = member;
                member.source_path = normalized_source;
                entries.push(member);
            }
            role => {
                return Err(PluginError::Protocol(format!(
                    "unsupported cacheGroup member role {role}"
                )));
            }
        }
    }
    if supplied != declared {
        return Err(PluginError::Protocol(
            "cacheGroup members must match staged_path plus companions exactly".into(),
        ));
    }
    let index = index.ok_or_else(|| PluginError::Protocol("cacheGroup index is absent".into()))?;
    if entries.is_empty() {
        return Err(PluginError::Protocol(
            "cacheGroup requires at least one cache2 entry".into(),
        ));
    }
    entries.sort_by(|left, right| left.source_path.cmp(&right.source_path));
    Ok(ValidatedGroup {
        index,
        entries,
        total_bytes,
    })
}

fn parse_index(
    member: &CacheGroupMember,
    requested: &HashSet<String>,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(CacheIndexHeader, HashMap<String, CacheIndexRecord>), PluginError> {
    let size = member.size;
    if size < INDEX_HEADER_SIZE + INDEX_TRAILER_SIZE {
        return Err(PluginError::CorruptInput(
            "Firefox cache2 index is shorter than its header and checksum".into(),
        ));
    }
    let record_bytes = size - INDEX_HEADER_SIZE - INDEX_TRAILER_SIZE;
    if !record_bytes.is_multiple_of(INDEX_RECORD_SIZE_V13) {
        return Err(PluginError::CorruptInput(format!(
            "Firefox cache2 index has a non-integral v13 record area of {record_bytes} bytes"
        )));
    }
    let mut file = File::open(&member.staged_path)?;
    let mut raw_header = [0_u8; INDEX_HEADER_SIZE as usize];
    file.read_exact(&mut raw_header)?;
    let header = CacheIndexHeader {
        source_path: member.source_path.clone(),
        version: be_u32(&raw_header, 0)?,
        timestamp: be_u32(&raw_header, 4)?,
        dirty: be_u32(&raw_header, 8)?,
        kib_written: be_u32(&raw_header, 12)?,
        encrypted: be_u32(&raw_header, 16)?,
    };
    if header.version != INDEX_VERSION_V13 {
        return Err(PluginError::CorruptInput(format!(
            "unsupported Firefox cache2 index version {} (only current v13 records are parsed)",
            header.version
        )));
    }
    let record_count = record_bytes / INDEX_RECORD_SIZE_V13;
    if record_count > HARD_MAX_ARTIFACTS || record_count > config.max_artifacts.saturating_mul(10) {
        return Err(PluginError::CorruptInput(format!(
            "Firefox cache2 index record count {record_count} exceeds the bounded scan limit"
        )));
    }
    let mut records = HashMap::new();
    let mut raw = [0_u8; INDEX_RECORD_SIZE_V13 as usize];
    for index in 0..record_count {
        check_cancelled(cancelled)?;
        file.read_exact(&mut raw)?;
        let hash = upper_hex(&raw[..20]);
        if !requested.contains(&hash) {
            continue;
        }
        let flags = be_u32(&raw, 41)?;
        if flags & INDEX_FLAG_INITIALIZED == 0 {
            continue;
        }
        records.insert(
            hash.clone(),
            CacheIndexRecord {
                source_path: member.source_path.clone(),
                offset: INDEX_HEADER_SIZE + index * INDEX_RECORD_SIZE_V13,
                hash,
                frecency: be_u32(&raw, 20)?,
                origin_attributes_hash: be_u64(&raw, 24)?,
                last_fetched: be_u32(&raw, 32)?,
                fetch_count: be_u32(&raw, 36)?,
                content_type: raw[40],
                flags,
            },
        );
    }
    Ok((header, records))
}

fn parse_elements(
    elements: &[u8],
    attributes: &mut Map<String, Value>,
    warnings: &mut u64,
    sink: &mut dyn ArtifactSink,
) -> Result<Option<String>, PluginError> {
    if elements.is_empty() {
        return Ok(None);
    }
    if elements.len() > 64 * 1024 {
        sink.warning(warning(
            "ELEMENTS_LIMIT",
            format!(
                "Firefox cache2 element area is {} bytes; only the first 64 KiB was inspected",
                elements.len()
            ),
        ))?;
        *warnings += 1;
    }
    let bounded = &elements[..elements.len().min(64 * 1024)];
    let mut values = bounded.split(|byte| *byte == 0);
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
                "PARTIAL_METADATA",
                "Firefox cache2 element list ended with an unmatched key",
            ))?;
            *warnings += 1;
            break;
        };
        pairs += 1;
        if pairs > HARD_MAX_ELEMENT_PAIRS {
            sink.warning(warning(
                "ELEMENT_COUNT_LIMIT",
                "Firefox cache2 element-pair limit was reached",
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
            "alt-data-type" => {
                if let Ok(value) = std::str::from_utf8(value)
                    && value.len() <= 256
                {
                    attributes.insert("alternative_data_type".into(), Value::String(value.into()));
                }
            }
            _ => {}
        }
    }
    attributes.insert("metadata_element_pairs".into(), json!(pairs));
    Ok(timestamp)
}

#[derive(Debug, Clone, Copy)]
struct MetadataLayout {
    trailer_size: u64,
    logical_data_size: u64,
    physical_offset: u64,
    encrypted: bool,
    trailer_version: Option<u32>,
}

fn read_tail(file: &mut File, size: u64, amount: usize) -> Result<Vec<u8>, PluginError> {
    if size < amount as u64 {
        return Err(PluginError::CorruptInput("truncated cache2 trailer".into()));
    }
    let mut output = vec![0_u8; amount];
    file.seek(SeekFrom::Start(size - amount as u64))?;
    file.read_exact(&mut output)?;
    Ok(output)
}

fn check_safe_staged_path(path: &Path) -> Result<(), PluginError> {
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(PluginError::Protocol(format!(
            "cacheGroup staged path {} contains parent traversal",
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
                    "cacheGroup source path {path} contains parent traversal"
                )));
            }
            value => components.push(value),
        }
    }
    if components.is_empty() {
        return Err(PluginError::Protocol(
            "cacheGroup source path is empty".into(),
        ));
    }
    let normalized = components.join("/");
    Ok(if absolute {
        format!("/{normalized}")
    } else {
        normalized
    })
}

fn is_cache2_entry_name(value: &str) -> bool {
    value.len() == 40 && value.chars().all(|character| character.is_ascii_hexdigit())
}

fn be_u32(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PluginError::CorruptInput("truncated big-endian u32".into()))?;
    Ok(u32::from_be_bytes(value.try_into().unwrap()))
}

fn be_u64(bytes: &[u8], offset: usize) -> Result<u64, PluginError> {
    let value = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| PluginError::CorruptInput("truncated big-endian u64".into()))?;
    Ok(u64::from_be_bytes(value.try_into().unwrap()))
}

fn upper_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
