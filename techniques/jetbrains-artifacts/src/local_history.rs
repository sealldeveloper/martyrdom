//! Offline binary parser for JetBrains `LocalHistory/changes.storageData` and optional
//! `changes.storageRecordIndex` companion files.

use std::{
    collections::HashSet,
    sync::atomic::{AtomicBool, Ordering},
};

use serde::Serialize;

use crate::{
    model::{
        HARD_MAX_CHANGESET_BYTES, HARD_MAX_DELETE_ENTRIES, HARD_MAX_DELETE_TREE_DEPTH,
        ParseConfig, PluginError, Warning, clamp_text,
    },
    time::{epoch_ms_to_rfc3339, is_plausible_jetbrains_ms},
};

/// Change type discriminants used by JetBrains `com.intellij.history.core.StreamUtil`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ChangeKind {
    CreateFile = 1,
    CreateDirectory = 2,
    ContentChange = 3,
    Rename = 4,
    RoStatusChange = 5,
    Move = 6,
    Delete = 7,
    PutLabel = 8,
    PutSystemLabel = 9,
}

impl ChangeKind {
    pub fn from_id(id: i32) -> Option<Self> {
        match id {
            1 => Some(Self::CreateFile),
            2 => Some(Self::CreateDirectory),
            3 => Some(Self::ContentChange),
            4 => Some(Self::Rename),
            5 => Some(Self::RoStatusChange),
            6 => Some(Self::Move),
            7 => Some(Self::Delete),
            8 => Some(Self::PutLabel),
            9 => Some(Self::PutSystemLabel),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::CreateFile => "create_file",
            Self::CreateDirectory => "create_directory",
            Self::ContentChange => "content_change",
            Self::Rename => "rename",
            Self::RoStatusChange => "ro_status_change",
            Self::Move => "move",
            Self::Delete => "delete",
            Self::PutLabel => "put_label",
            Self::PutSystemLabel => "put_system_label",
        }
    }
}

/// Summary of an individual file or directory captured inside a `DeleteChange` entry tree.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DeletedEntrySummary {
    pub name: String,
    pub is_directory: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_id: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_raw_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
}

/// A single decoded change inside a JetBrains LocalHistory `ChangeSet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHistoryChange {
    pub change_index: usize,
    pub change_id: Option<i64>,
    pub kind: ChangeKind,
    pub path: Option<String>,
    pub old_path: Option<String>,
    pub old_name: Option<String>,
    pub content_id: Option<i32>,
    pub old_timestamp_raw_ms: Option<i64>,
    pub old_timestamp: Option<String>,
    pub read_only: Option<bool>,
    pub label_name: Option<String>,
    pub project_id: Option<String>,
    pub label_color: Option<i32>,
    pub deleted_entries: Vec<DeletedEntrySummary>,
}

/// A single decoded LocalHistory `ChangeSet` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHistoryChangeSet {
    pub change_set_id: i64,
    pub timestamp_raw_ms: i64,
    pub timestamp: Option<String>,
    pub action_name: Option<String>,
    pub changes: Vec<LocalHistoryChange>,
    pub byte_offset: u64,
    pub byte_length: u64,
    pub indexed: bool,
    pub index_record_id: Option<u32>,
}

#[derive(Debug, Default)]
pub struct LocalHistoryResult {
    pub change_sets: Vec<LocalHistoryChangeSet>,
    pub warnings: Vec<Warning>,
    pub used_record_index: bool,
}

#[derive(Debug, Clone, Copy)]
struct IndexRecord {
    record_id: u32,
    address: u64,
    size: u64,
}

/// Parses `changes.storageData`, using `changes.storageRecordIndex` record offsets when provided
/// and falling back to bounded sequential framing and scanning when standalone.
pub fn parse_local_history(
    storage_data: &[u8],
    record_index: Option<&[u8]>,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<LocalHistoryResult, PluginError> {
    check_cancelled(cancelled)?;
    if storage_data.is_empty() {
        return Ok(LocalHistoryResult::default());
    }

    let mut result = LocalHistoryResult::default();

    if let Some(index_bytes) = record_index {
        let indexed_ok = parse_using_record_index(
            storage_data,
            index_bytes,
            config,
            cancelled,
            &mut result,
        )?;
        if indexed_ok {
            result.used_record_index = true;
            return Ok(result);
        }
        result.warnings.push(Warning {
            code: "INDEX_FALLBACK".into(),
            message: "changes.storageRecordIndex yielded no valid records; falling back to standalone storageData parsing".into(),
        });
    }

    parse_standalone_storage(storage_data, config, cancelled, &mut result)?;
    Ok(result)
}

fn parse_using_record_index(
    storage_data: &[u8],
    index_bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
    result: &mut LocalHistoryResult,
) -> Result<bool, PluginError> {
    // Try JetBrains LocalHistoryRecordsTable (32-byte stride, 32-byte header),
    // then AbstractRecordsTable (16-byte stride with 16-byte header, then 8-byte header).
    let layouts: &[(usize, usize)] = &[(32, 32), (16, 16), (8, 16)];

    for &(header_size, record_size) in layouts {
        check_cancelled(cancelled)?;
        if index_bytes.len() < header_size + record_size {
            continue;
        }
        if (index_bytes.len() - header_size) % record_size != 0 {
            continue;
        }
        let mut candidates = Vec::new();
        let mut oob_warnings = Vec::new();
        let mut seen_ranges: HashSet<(u64, u64)> = HashSet::new();

        let count = (index_bytes.len() - header_size) / record_size;
        let mut pos = header_size;
        for idx in 0..count {
            check_cancelled(cancelled)?;
            let slot = &index_bytes[pos..pos + record_size];
            pos += record_size;

            let raw_addr = i64::from_be_bytes(slot[0..8].try_into().unwrap());
            let raw_size = i32::from_be_bytes(slot[8..12].try_into().unwrap());
            let raw_cap = i32::from_be_bytes(slot[12..16].try_into().unwrap());

            // Negative/zero size or address denotes a freed or unused slot in AbstractRecordsTable.
            if raw_addr < 0 || raw_size <= 0 {
                continue;
            }
            if raw_cap > 0 && raw_cap < raw_size {
                continue;
            }
            let address = raw_addr as u64;
            let size = raw_size as u64;
            if size as usize > HARD_MAX_CHANGESET_BYTES {
                oob_warnings.push(Warning {
                    code: "INDEX_RECORD_TOO_LARGE".into(),
                    message: format!(
                        "index record {} declares oversized length {} bytes",
                        idx + 1,
                        size
                    ),
                });
                continue;
            }
            match address.checked_add(size) {
                Some(end) if end <= storage_data.len() as u64 => {
                    if seen_ranges.insert((address, size)) {
                        candidates.push(IndexRecord {
                            record_id: (idx + 1) as u32,
                            address,
                            size,
                        });
                    }
                }
                _ => {
                    oob_warnings.push(Warning {
                        code: "INDEX_OUT_OF_BOUNDS".into(),
                        message: format!(
                            "index record {} (offset={}, size={}) exceeds storageData length ({})",
                            idx + 1,
                            address,
                            size,
                            storage_data.len()
                        ),
                    });
                }
            }
        }

        if candidates.is_empty() {
            continue;
        }

        let mut decoded_sets = Vec::new();
        let mut total_events = 0usize;
        let mut decode_warnings = Vec::new();

        for rec in &candidates {
            check_cancelled(cancelled)?;
            if total_events >= config.max_records {
                decode_warnings.push(Warning {
                    code: "RECORD_LIMIT".into(),
                    message: format!(
                        "LocalHistory events truncated at configured maxRecords ({})",
                        config.max_records
                    ),
                });
                break;
            }
            let start = rec.address as usize;
            let end = (rec.address + rec.size) as usize;
            let slice = &storage_data[start..end];
            if let Some(mut cs) = decode_indexed_slot(slice, config, cancelled)? {
                cs.byte_offset = rec.address;
                cs.byte_length = rec.size;
                cs.indexed = true;
                cs.index_record_id = Some(rec.record_id);
                total_events += cs.changes.len();
                decoded_sets.push(cs);
            } else {
                decode_warnings.push(Warning {
                    code: "UNPARSEABLE_INDEXED_RECORD".into(),
                    message: format!(
                        "could not decode indexed ChangeSet record {} at offset {} ({} bytes)",
                        rec.record_id, rec.address, rec.size
                    ),
                });
            }
        }

        if !decoded_sets.is_empty() {
            result.change_sets.extend(decoded_sets);
            result.warnings.extend(oob_warnings);
            result.warnings.extend(decode_warnings);
            return Ok(true);
        }
    }

    Ok(false)
}

fn decode_indexed_slot(
    slice: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Option<LocalHistoryChangeSet>, PluginError> {
    // Some producers store raw ChangeSet bytes at `address..address+size`, while others wrap
    // the slot with a 4-byte big-endian length prefix.
    if let Some(cs) = decode_changeset_exact(slice, config, cancelled)? {
        return Ok(Some(cs));
    }
    if slice.len() >= 8 {
        let prefixed_len = u32::from_be_bytes(slice[0..4].try_into().unwrap()) as usize;
        if prefixed_len == slice.len() - 4 {
            return decode_changeset_exact(&slice[4..], config, cancelled);
        }
    }
    Ok(None)
}

fn parse_standalone_storage(
    data: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
    result: &mut LocalHistoryResult,
) -> Result<(), PluginError> {
    let mut pos = 0usize;
    let mut total_events = 0usize;
    let mut skipped_nonzero_bytes = 0u64;

    // Optional 8-byte AbstractStorage DataTable header if offset 0 does not start a valid record
    // directly, while offset 8 does.
    if data.len() > 12 {
        let starts_at_0 = try_decode_length_prefixed(data, 0, config, cancelled)?.is_some();
        if !starts_at_0 && try_decode_length_prefixed(data, 8, config, cancelled)?.is_some() {
            pos = 8;
        }
    }

    while pos < data.len() {
        check_cancelled(cancelled)?;
        if total_events >= config.max_records {
            result.warnings.push(Warning {
                code: "RECORD_LIMIT".into(),
                message: format!(
                    "LocalHistory events truncated at configured maxRecords ({})",
                    config.max_records
                ),
            });
            break;
        }

        // 1. Try big-endian u32 length-prefixed ChangeSet record at current offset.
        if let Some((mut cs, frame_len)) =
            try_decode_length_prefixed(data, pos, config, cancelled)?
        {
            cs.byte_offset = pos as u64;
            cs.byte_length = frame_len as u64;
            cs.indexed = false;
            total_events += cs.changes.len();
            result.change_sets.push(cs);
            pos += frame_len;
            continue;
        }

        // 2. Fast pre-check for unframed ChangeSet record (DataTable slack-separated slots).
        if has_plausible_timestamp_nearby(data, pos) {
            if let Some((mut cs, consumed)) =
                decode_changeset_prefix(&data[pos..], config, cancelled)?
            {
                cs.byte_offset = pos as u64;
                cs.byte_length = consumed as u64;
                cs.indexed = false;
                total_events += cs.changes.len();
                result.change_sets.push(cs);
                pos += consumed;
                continue;
            }
        }

        if data[pos] != 0 {
            skipped_nonzero_bytes += 1;
        }
        pos += 1;
    }

    if skipped_nonzero_bytes > 0 && !result.change_sets.is_empty() {
        result.warnings.push(Warning {
            code: "UNPARSED_GAP_BYTES".into(),
            message: format!(
                "skipped {skipped_nonzero_bytes} non-zero slack or unparsed bytes while scanning changes.storageData"
            ),
        });
    } else if result.change_sets.is_empty() && skipped_nonzero_bytes > 0 {
        result.warnings.push(Warning {
            code: "NO_CHANGESETS_FOUND".into(),
            message: "no valid JetBrains LocalHistory ChangeSet records found in changes.storageData"
                .into(),
        });
    }

    Ok(())
}

fn try_decode_length_prefixed(
    data: &[u8],
    pos: usize,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Option<(LocalHistoryChangeSet, usize)>, PluginError> {
    if pos + 4 > data.len() {
        return Ok(None);
    }
    let rec_len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
    if !(16..=HARD_MAX_CHANGESET_BYTES).contains(&rec_len) {
        return Ok(None);
    }
    let Some(end) = pos.checked_add(4).and_then(|p| p.checked_add(rec_len)) else {
        return Ok(None);
    };
    if end > data.len() {
        return Ok(None);
    }
    let payload = &data[pos + 4..end];
    if let Some(cs) = decode_changeset_exact(payload, config, cancelled)? {
        return Ok(Some((cs, 4 + rec_len)));
    }
    Ok(None)
}

/// Fast byte-level pre-check before trying unframed ChangeSet parsing at `pos`.
fn has_plausible_timestamp_nearby(data: &[u8], pos: usize) -> bool {
    // Plausible epoch-ms (2000..=2100) has top 2 BE bytes == 0x00, 0x00 and 3rd byte <= 0x03.
    let check_ts_at = |offset: usize| -> bool {
        if offset + 8 > data.len() {
            return false;
        }
        if data[offset] != 0 || data[offset + 1] != 0 || data[offset + 2] > 3 {
            return false;
        }
        let ms = i64::from_be_bytes(data[offset..offset + 8].try_into().unwrap());
        is_plausible_jetbrains_ms(ms)
    };

    // Layout 1: id(8) + timestamp(8)
    if check_ts_at(pos + 8) {
        return true;
    }
    // Layout 2: id(8) + nullable_bool(0) + timestamp(8)
    if pos + 9 < data.len() && data[pos + 8] == 0 && check_ts_at(pos + 9) {
        return true;
    }
    // Layout 3: id(8) + nullable_bool(1) + utf_len(2) + utf(len) + timestamp(8)
    if pos + 11 < data.len() && data[pos + 8] == 1 {
        let len = u16::from_be_bytes([data[pos + 9], data[pos + 10]]) as usize;
        if len <= 256 && check_ts_at(pos + 11 + len) {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy)]
enum HeaderOrder {
    IdTimestampName,
    IdNameTimestamp,
}

#[derive(Clone, Copy)]
enum NameEncoding {
    NullableBoolUtf,
    DirectUtf,
}

#[derive(Clone, Copy)]
struct DecodeStrategy {
    header_order: HeaderOrder,
    name_encoding: NameEncoding,
    per_change_id: bool,
}

const STRATEGIES: &[DecodeStrategy] = &[
    // Canonical IntelliJ: id, nullable name, timestamp, per-change i64 id
    DecodeStrategy {
        header_order: HeaderOrder::IdNameTimestamp,
        name_encoding: NameEncoding::NullableBoolUtf,
        per_change_id: true,
    },
    // id, timestamp, nullable name, per-change i64 id
    DecodeStrategy {
        header_order: HeaderOrder::IdTimestampName,
        name_encoding: NameEncoding::NullableBoolUtf,
        per_change_id: true,
    },
    // id, timestamp, nullable name, compact (no per-change id)
    DecodeStrategy {
        header_order: HeaderOrder::IdTimestampName,
        name_encoding: NameEncoding::NullableBoolUtf,
        per_change_id: false,
    },
    // id, timestamp, direct DataInput UTF name, compact
    DecodeStrategy {
        header_order: HeaderOrder::IdTimestampName,
        name_encoding: NameEncoding::DirectUtf,
        per_change_id: false,
    },
    // id, timestamp, direct DataInput UTF name, per-change i64 id
    DecodeStrategy {
        header_order: HeaderOrder::IdTimestampName,
        name_encoding: NameEncoding::DirectUtf,
        per_change_id: true,
    },
    // id, nullable name, timestamp, compact
    DecodeStrategy {
        header_order: HeaderOrder::IdNameTimestamp,
        name_encoding: NameEncoding::NullableBoolUtf,
        per_change_id: false,
    },
];

fn decode_changeset_exact(
    slice: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Option<LocalHistoryChangeSet>, PluginError> {
    for &strategy in STRATEGIES {
        check_cancelled(cancelled)?;
        if let Some((cs, consumed)) = decode_with_strategy(slice, strategy, config, true, cancelled)?
        {
            if consumed == slice.len() {
                return Ok(Some(cs));
            }
        }
    }
    // Also support an optional leading i32 version tag (1..=16) before ChangeSet.
    if slice.len() > 20 {
        let version = i32::from_be_bytes(slice[0..4].try_into().unwrap());
        if (1..=16).contains(&version) {
            for &strategy in STRATEGIES {
                check_cancelled(cancelled)?;
                if let Some((cs, consumed)) =
                    decode_with_strategy(&slice[4..], strategy, config, true, cancelled)?
                {
                    if consumed == slice.len() - 4 {
                        return Ok(Some(cs));
                    }
                }
            }
        }
    }
    Ok(None)
}

fn decode_changeset_prefix(
    slice: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Option<(LocalHistoryChangeSet, usize)>, PluginError> {
    for &strategy in STRATEGIES {
        check_cancelled(cancelled)?;
        if let Some((cs, consumed)) =
            decode_with_strategy(slice, strategy, config, false, cancelled)?
        {
            if !cs.changes.is_empty() {
                return Ok(Some((cs, consumed)));
            }
        }
    }
    Ok(None)
}

fn decode_with_strategy(
    slice: &[u8],
    strategy: DecodeStrategy,
    config: &ParseConfig,
    exact: bool,
    cancelled: &AtomicBool,
) -> Result<Option<(LocalHistoryChangeSet, usize)>, PluginError> {
    let mut reader = DataReader::new(slice);

    let Some(change_set_id) = reader.read_i64() else {
        return Ok(None);
    };
    if change_set_id < 0 {
        return Ok(None);
    }

    let (timestamp_raw_ms, action_name) = match strategy.header_order {
        HeaderOrder::IdTimestampName => {
            let Some(ts) = reader.read_i64() else {
                return Ok(None);
            };
            if !is_plausible_jetbrains_ms(ts) {
                return Ok(None);
            }
            let Some(name) = read_optional_name(&mut reader, strategy.name_encoding)? else {
                return Ok(None);
            };
            (ts, name)
        }
        HeaderOrder::IdNameTimestamp => {
            let Some(name) = read_optional_name(&mut reader, strategy.name_encoding)? else {
                return Ok(None);
            };
            let Some(ts) = reader.read_i64() else {
                return Ok(None);
            };
            if !is_plausible_jetbrains_ms(ts) {
                return Ok(None);
            }
            (ts, name)
        }
    };

    if let Some(ref name) = action_name {
        if !is_clean_text(name) {
            return Ok(None);
        }
    }

    let Some(raw_count) = reader.read_i32() else {
        return Ok(None);
    };
    if raw_count < 0 || (raw_count as usize) > config.max_changes_per_set {
        return Ok(None);
    }
    let change_count = raw_count as usize;
    if !exact && change_count == 0 {
        return Ok(None);
    }

    let mut changes = Vec::with_capacity(change_count.min(256));
    for idx in 0..change_count {
        check_cancelled(cancelled)?;
        let Some(change) =
            decode_change(&mut reader, idx, strategy.per_change_id, config, cancelled)?
        else {
            return Ok(None);
        };
        changes.push(change);
    }

    let consumed = reader.position();
    if exact && consumed != slice.len() {
        return Ok(None);
    }

    let action_name = action_name.map(|s| clamp_text(&s, config.max_text_bytes));
    let timestamp = epoch_ms_to_rfc3339(timestamp_raw_ms);

    Ok(Some((
        LocalHistoryChangeSet {
            change_set_id,
            timestamp_raw_ms,
            timestamp,
            action_name,
            changes,
            byte_offset: 0,
            byte_length: consumed as u64,
            indexed: false,
            index_record_id: None,
        },
        consumed,
    )))
}

fn read_optional_name(
    reader: &mut DataReader<'_>,
    encoding: NameEncoding,
) -> Result<Option<Option<String>>, PluginError> {
    match encoding {
        NameEncoding::NullableBoolUtf => {
            let Some(present) = reader.read_u8() else {
                return Ok(None);
            };
            match present {
                0 => Ok(Some(None)),
                1 => {
                    let Some(s) = reader.read_utf() else {
                        return Ok(None);
                    };
                    if s.is_empty() {
                        Ok(Some(None))
                    } else {
                        Ok(Some(Some(s)))
                    }
                }
                _ => Ok(None),
            }
        }
        NameEncoding::DirectUtf => {
            let Some(s) = reader.read_utf() else {
                return Ok(None);
            };
            if s.is_empty() {
                Ok(Some(None))
            } else {
                Ok(Some(Some(s)))
            }
        }
    }
}

fn decode_change(
    reader: &mut DataReader<'_>,
    change_index: usize,
    per_change_id: bool,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<Option<LocalHistoryChange>, PluginError> {
    let Some(type_id) = reader.read_i32() else {
        return Ok(None);
    };
    let Some(kind) = ChangeKind::from_id(type_id) else {
        return Ok(None);
    };

    let change_id = if per_change_id {
        let Some(cid) = reader.read_i64() else {
            return Ok(None);
        };
        if cid < 0 {
            return Ok(None);
        }
        Some(cid)
    } else {
        None
    };

    let mut path = None;
    let mut old_path = None;
    let mut old_name = None;
    let mut content_id = None;
    let mut old_timestamp_raw_ms = None;
    let mut read_only = None;
    let mut label_name = None;
    let mut project_id = None;
    let mut label_color = None;
    let mut deleted_entries = Vec::new();

    match kind {
        ChangeKind::CreateFile | ChangeKind::CreateDirectory => {
            let Some(p) = reader.read_utf() else {
                return Ok(None);
            };
            if !is_plausible_path(&p) {
                return Ok(None);
            }
            path = Some(clamp_text(&p, config.max_text_bytes));
        }
        ChangeKind::ContentChange => {
            let Some(p) = reader.read_utf() else {
                return Ok(None);
            };
            if !is_plausible_path(&p) {
                return Ok(None);
            }
            let Some(cid) = reader.read_i32() else {
                return Ok(None);
            };
            let Some(old_ts) = reader.read_i64() else {
                return Ok(None);
            };
            if old_ts < 0 || (old_ts > 0 && !is_plausible_jetbrains_ms(old_ts)) {
                return Ok(None);
            }
            path = Some(clamp_text(&p, config.max_text_bytes));
            content_id = Some(cid);
            if old_ts > 0 {
                old_timestamp_raw_ms = Some(old_ts);
            }
        }
        ChangeKind::Rename => {
            let Some(p) = reader.read_utf() else {
                return Ok(None);
            };
            let Some(on) = reader.read_utf() else {
                return Ok(None);
            };
            if !is_plausible_path(&p) || on.is_empty() || !is_clean_text(&on) {
                return Ok(None);
            }
            let computed_old_path = derive_renamed_old_path(&p, &on);
            path = Some(clamp_text(&p, config.max_text_bytes));
            old_name = Some(clamp_text(&on, config.max_text_bytes));
            old_path = Some(clamp_text(&computed_old_path, config.max_text_bytes));
        }
        ChangeKind::RoStatusChange => {
            let Some(p) = reader.read_utf() else {
                return Ok(None);
            };
            if !is_plausible_path(&p) {
                return Ok(None);
            }
            let Some(status_byte) = reader.read_u8() else {
                return Ok(None);
            };
            if status_byte > 1 {
                return Ok(None);
            }
            path = Some(clamp_text(&p, config.max_text_bytes));
            read_only = Some(status_byte == 1);
        }
        ChangeKind::Move => {
            let Some(p) = reader.read_utf() else {
                return Ok(None);
            };
            let Some(op) = reader.read_utf() else {
                return Ok(None);
            };
            if !is_plausible_path(&p) || !is_plausible_path(&op) {
                return Ok(None);
            }
            let computed_old_path = derive_moved_old_path(&p, &op);
            path = Some(clamp_text(&p, config.max_text_bytes));
            old_path = Some(clamp_text(&computed_old_path, config.max_text_bytes));
        }
        ChangeKind::Delete => {
            let Some(p) = reader.read_utf() else {
                return Ok(None);
            };
            if !is_plausible_path(&p) {
                return Ok(None);
            }
            path = Some(clamp_text(&p, config.max_text_bytes));

            // Attempt canonical IntelliJ deleted Entry tree first, then compact (content_id, old_ts).
            let saved_pos = reader.position();
            if let Some(entries) =
                decode_deleted_entry_tree(reader, config.max_text_bytes, cancelled)?
            {
                if entries.len() == 1 && !entries[0].is_directory {
                    content_id = entries[0].content_id;
                    old_timestamp_raw_ms = entries[0].timestamp_raw_ms;
                    read_only = entries[0].read_only;
                }
                deleted_entries = entries;
            } else {
                reader.seek(saved_pos);
                // Compact delete payload: content_id: i32 BE + old_timestamp: i64 BE
                if let (Some(cid), Some(old_ts)) = (reader.read_i32(), reader.read_i64()) {
                    if old_ts >= 0 && (old_ts == 0 || is_plausible_jetbrains_ms(old_ts)) {
                        content_id = Some(cid);
                        if old_ts > 0 {
                            old_timestamp_raw_ms = Some(old_ts);
                        }
                    } else {
                        reader.seek(saved_pos);
                    }
                } else {
                    reader.seek(saved_pos);
                }
            }
        }
        ChangeKind::PutLabel => {
            let Some(name) = reader.read_utf() else {
                return Ok(None);
            };
            let Some(proj) = reader.read_utf() else {
                return Ok(None);
            };
            if !is_clean_text(&name) || !is_clean_text(&proj) {
                return Ok(None);
            }
            label_name = Some(clamp_text(&name, config.max_text_bytes));
            if !proj.is_empty() {
                project_id = Some(clamp_text(&proj, config.max_text_bytes));
            }
        }
        ChangeKind::PutSystemLabel => {
            let Some(name) = reader.read_utf() else {
                return Ok(None);
            };
            let Some(proj) = reader.read_utf() else {
                return Ok(None);
            };
            let Some(color) = reader.read_i32() else {
                return Ok(None);
            };
            if !is_clean_text(&name) || !is_clean_text(&proj) {
                return Ok(None);
            }
            label_name = Some(clamp_text(&name, config.max_text_bytes));
            if !proj.is_empty() {
                project_id = Some(clamp_text(&proj, config.max_text_bytes));
            }
            label_color = Some(color);
        }
    }

    let old_timestamp = old_timestamp_raw_ms.and_then(epoch_ms_to_rfc3339);

    Ok(Some(LocalHistoryChange {
        change_index,
        change_id,
        kind,
        path,
        old_path,
        old_name,
        content_id,
        old_timestamp_raw_ms,
        old_timestamp,
        read_only,
        label_name,
        project_id,
        label_color,
        deleted_entries,
    }))
}

fn decode_deleted_entry_tree(
    reader: &mut DataReader<'_>,
    max_text_bytes: usize,
    cancelled: &AtomicBool,
) -> Result<Option<Vec<DeletedEntrySummary>>, PluginError> {
    let mut entries = Vec::new();
    let ok = decode_deleted_entry_node(
        reader,
        0,
        max_text_bytes,
        cancelled,
        &mut entries,
    )?;
    if ok {
        Ok(Some(entries))
    } else {
        Ok(None)
    }
}

fn decode_deleted_entry_node(
    reader: &mut DataReader<'_>,
    depth: usize,
    max_text_bytes: usize,
    cancelled: &AtomicBool,
    out: &mut Vec<DeletedEntrySummary>,
) -> Result<bool, PluginError> {
    check_cancelled(cancelled)?;
    if depth > HARD_MAX_DELETE_TREE_DEPTH || out.len() >= HARD_MAX_DELETE_ENTRIES {
        return Ok(false);
    }
    let Some(entry_type) = reader.read_i32() else {
        return Ok(false);
    };
    match entry_type {
        // FileEntry
        0 => {
            let Some(name) = reader.read_utf() else {
                return Ok(false);
            };
            if name.is_empty() || !is_clean_text(&name) {
                return Ok(false);
            }
            let Some(cid) = reader.read_i32() else {
                return Ok(false);
            };
            let Some(ts) = reader.read_i64() else {
                return Ok(false);
            };
            if ts < 0 || (ts > 0 && !is_plausible_jetbrains_ms(ts)) {
                return Ok(false);
            }
            let Some(ro) = reader.read_u8() else {
                return Ok(false);
            };
            if ro > 1 {
                return Ok(false);
            }
            out.push(DeletedEntrySummary {
                name: clamp_text(&name, max_text_bytes),
                is_directory: false,
                content_id: Some(cid),
                timestamp: if ts > 0 { epoch_ms_to_rfc3339(ts) } else { None },
                timestamp_raw_ms: if ts > 0 { Some(ts) } else { None },
                read_only: Some(ro == 1),
            });
            Ok(true)
        }
        // DirectoryEntry
        1 => {
            let Some(name) = reader.read_utf() else {
                return Ok(false);
            };
            if name.is_empty() || !is_clean_text(&name) {
                return Ok(false);
            }
            let Some(child_count) = reader.read_i32() else {
                return Ok(false);
            };
            if child_count < 0 || (child_count as usize) > HARD_MAX_DELETE_ENTRIES {
                return Ok(false);
            }
            out.push(DeletedEntrySummary {
                name: clamp_text(&name, max_text_bytes),
                is_directory: true,
                content_id: None,
                timestamp: None,
                timestamp_raw_ms: None,
                read_only: None,
            });
            for _ in 0..(child_count as usize) {
                if !decode_deleted_entry_node(reader, depth + 1, max_text_bytes, cancelled, out)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn derive_renamed_old_path(new_path: &str, old_name: &str) -> String {
    if old_name.contains('/') || old_name.contains('\\') {
        return old_name.to_owned();
    }
    if let Some((parent, _)) = new_path.rsplit_once('/') {
        format!("{parent}/{old_name}")
    } else if let Some((parent, _)) = new_path.rsplit_once('\\') {
        format!("{parent}\\{old_name}")
    } else {
        old_name.to_owned()
    }
}

fn derive_moved_old_path(new_path: &str, old_parent: &str) -> String {
    let sep = if new_path.contains('\\') && !new_path.contains('/') {
        '\\'
    } else {
        '/'
    };
    let basename = new_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(new_path);
    if old_parent.ends_with(basename) {
        return old_parent.to_owned();
    }
    let trimmed = old_parent.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        format!("{sep}{basename}")
    } else {
        format!("{trimmed}{sep}{basename}")
    }
}

fn is_plausible_path(s: &str) -> bool {
    !s.is_empty() && is_clean_text(s)
}

fn is_clean_text(s: &str) -> bool {
    !s.chars()
        .any(|c| c == '\0' || (c.is_control() && c != '\t' && c != '\n' && c != '\r'))
}

/// Big-endian Java `DataInput` byte slice cursor.
struct DataReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> DataReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn position(&self) -> usize {
        self.pos
    }

    fn seek(&mut self, pos: usize) {
        self.pos = pos.min(self.bytes.len());
    }

    fn read_u8(&mut self) -> Option<u8> {
        let &b = self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(2)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn read_i32(&mut self) -> Option<i32> {
        let end = self.pos.checked_add(4)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_i64(&mut self) -> Option<i64> {
        let end = self.pos.checked_add(8)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(i64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    /// Reads a Java `DataInput.readUTF()` length-prefixed Modified UTF-8 string (`u16 BE` length).
    fn read_utf(&mut self) -> Option<String> {
        let len = usize::from(self.read_u16()?);
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        decode_modified_utf8(slice)
    }
}

/// Decodes Java `DataInput` Modified UTF-8 (fast-pathing valid standard UTF-8).
fn decode_modified_utf8(bytes: &[u8]) -> Option<String> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Some(s.to_owned());
    }
    let mut utf16 = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 & 0x80 == 0 {
            utf16.push(u16::from(b0));
            i += 1;
        } else if b0 & 0xE0 == 0xC0 {
            if i + 1 >= bytes.len() {
                return None;
            }
            let b1 = bytes[i + 1];
            if b1 & 0xC0 != 0x80 {
                return None;
            }
            let unit = ((u16::from(b0 & 0x1F)) << 6) | u16::from(b1 & 0x3F);
            utf16.push(unit);
            i += 2;
        } else if b0 & 0xF0 == 0xE0 {
            if i + 2 >= bytes.len() {
                return None;
            }
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            if b1 & 0xC0 != 0x80 || b2 & 0xC0 != 0x80 {
                return None;
            }
            let unit = ((u16::from(b0 & 0x0F)) << 12)
                | ((u16::from(b1 & 0x3F)) << 6)
                | u16::from(b2 & 0x3F);
            utf16.push(unit);
            i += 3;
        } else {
            return None;
        }
    }
    String::from_utf16(&utf16).ok()
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
