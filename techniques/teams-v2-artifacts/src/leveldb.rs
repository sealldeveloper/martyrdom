use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{
    input::member_source,
    model::{
        HARD_MAX_LEVELDB_BLOCK_BYTES, HARD_MAX_LEVELDB_RECORD_BYTES, InputMessage, ParseConfig,
        PluginError, Warning,
    },
};

const LOG_BLOCK_BYTES: usize = 32 * 1024;
const LOG_HEADER_BYTES: usize = 7;
const TABLE_FOOTER_BYTES: u64 = 48;
const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const MAX_KEY_BYTES: usize = 64 * 1024;
const MAX_WARNINGS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelDbContainer {
    Log,
    Table,
}

impl LevelDbContainer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Log => "leveldb_log",
            Self::Table => "leveldb_table",
        }
    }

    fn priority(self) -> u8 {
        match self {
            Self::Log => 2,
            Self::Table => 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub value_bytes: usize,
    pub value_truncated: bool,
    pub deleted: bool,
    pub tombstoned: bool,
    pub tombstone_sequence: Option<u64>,
    pub sequence: u64,
    pub source: String,
    pub container: LevelDbContainer,
    pub byte_offset: u64,
    pub entry_index: u64,
}

#[derive(Debug, Default)]
pub struct LevelDbResult {
    pub entries: Vec<RawEntry>,
    pub store_names: HashMap<(u64, u64), String>,
    pub warnings: Vec<Warning>,
    pub records_scanned: u64,
    pub files_scanned: u64,
}

#[derive(Debug)]
struct KeySlot {
    live: Option<RawEntry>,
    tombstone: Option<(u64, u8)>,
}

struct Collector {
    slots: HashMap<Vec<u8>, KeySlot>,
    memory_bytes: usize,
    maximum_bytes: usize,
    maximum_entries: usize,
    limit_warned: bool,
}

impl Collector {
    fn new(config: ParseConfig) -> Self {
        Self {
            slots: HashMap::new(),
            memory_bytes: 0,
            maximum_bytes: config.max_collected_bytes,
            maximum_entries: config.max_records as usize,
            limit_warned: false,
        }
    }

    fn insert(&mut self, entry: RawEntry, warnings: &mut Vec<Warning>) {
        if entry.key.len() > MAX_KEY_BYTES {
            push_warning(
                warnings,
                "LEVELDB_KEY_TOO_LARGE",
                format!(
                    "skipped a LevelDB key of {} bytes (limit {MAX_KEY_BYTES})",
                    entry.key.len()
                ),
            );
            return;
        }
        let rank = (entry.sequence, entry.container.priority());
        if let Some(slot) = self.slots.get_mut(&entry.key) {
            if entry.deleted {
                if slot.tombstone.is_none_or(|prev| rank > prev) {
                    slot.tombstone = Some(rank);
                }
                return;
            }
            if let Some(existing) = &slot.live {
                if rank <= (existing.sequence, existing.container.priority()) {
                    return;
                }
                let old_cost = entry_cost(existing);
                let new_cost = entry_cost(&entry);
                let projected = self
                    .memory_bytes
                    .saturating_sub(old_cost)
                    .saturating_add(new_cost);
                if projected > self.maximum_bytes {
                    self.warn_limit(warnings);
                    return;
                }
                self.memory_bytes = projected;
                slot.live = Some(entry);
            } else {
                let new_cost = entry_cost(&entry);
                if self.memory_bytes.saturating_add(new_cost) > self.maximum_bytes {
                    self.warn_limit(warnings);
                    return;
                }
                self.memory_bytes = self.memory_bytes.saturating_add(new_cost);
                slot.live = Some(entry);
            }
            return;
        }

        let new_cost = if entry.deleted {
            entry.key.len().saturating_add(128)
        } else {
            entry_cost(&entry)
        };
        if self.slots.len() >= self.maximum_entries
            || self.memory_bytes.saturating_add(new_cost) > self.maximum_bytes
        {
            self.warn_limit(warnings);
            return;
        }
        self.memory_bytes = self.memory_bytes.saturating_add(new_cost);
        let key = entry.key.clone();
        let slot = if entry.deleted {
            KeySlot {
                live: None,
                tombstone: Some(rank),
            }
        } else {
            KeySlot {
                live: Some(entry),
                tombstone: None,
            }
        };
        self.slots.insert(key, slot);
    }

    fn warn_limit(&mut self, warnings: &mut Vec<Warning>) {
        if !self.limit_warned {
            push_warning(
                warnings,
                "COLLECTION_LIMIT",
                format!(
                    "LevelDB collection stopped at {} keys / {} bytes",
                    self.slots.len(),
                    self.memory_bytes
                ),
            );
            self.limit_warned = true;
        }
    }

    fn finish(self) -> Vec<RawEntry> {
        let mut entries = Vec::with_capacity(self.slots.len());
        for (_, slot) in self.slots {
            if let Some(mut live) = slot.live {
                if let Some((tomb_seq, tomb_prio)) = slot.tombstone {
                    let live_rank = (live.sequence, live.container.priority());
                    if (tomb_seq, tomb_prio) > live_rank {
                        live.tombstoned = true;
                        live.tombstone_sequence = Some(tomb_seq);
                    }
                }
                entries.push(live);
            }
        }
        entries.sort_by(|left, right| {
            left.key
                .cmp(&right.key)
                .then_with(|| left.sequence.cmp(&right.sequence))
        });
        entries
    }
}

fn entry_cost(entry: &RawEntry) -> usize {
    entry
        .key
        .len()
        .saturating_mul(2)
        .saturating_add(entry.value.len())
        .saturating_add(entry.source.len())
        .saturating_add(192)
}

pub fn parse_leveldb(
    input: &InputMessage,
    members: &[PathBuf],
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<LevelDbResult, PluginError> {
    check_cancelled(cancelled)?;
    if members.is_empty() {
        return Err(PluginError::CorruptLevelDb(
            "LevelDB directory contained no data members".into(),
        ));
    }
    let mut result = LevelDbResult::default();
    let mut collector = Collector::new(config);
    for path in members {
        check_cancelled(cancelled)?;
        result.files_scanned += 1;
        let evidence_source = member_source(input, path);
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match extension.as_str() {
            "log" => parse_log_file(
                path,
                &evidence_source,
                config,
                cancelled,
                &mut collector,
                &mut result,
            )?,
            "ldb" | "sst" => parse_table_file(
                path,
                &evidence_source,
                config,
                cancelled,
                &mut collector,
                &mut result,
            )?,
            _ => {}
        }
    }
    result.entries = collector.finish();
    result.store_names = extract_idb_store_names(&result.entries);
    Ok(result)
}

/// Decode Chromium IndexedDB `KeyPrefix` (`db_id`, `object_store_id`, `index_id`)
/// from the start of a LevelDB key, returning `(db_id, store_id, index_id, bytes_consumed)`.
pub fn decode_idb_key_prefix(key: &[u8]) -> Option<(u64, u64, u64, usize)> {
    let header = *key.first()?;
    let db_len = ((header >> 5) & 0x07) as usize;
    let store_len = ((header >> 2) & 0x07) as usize;
    let index_len = (header & 0x03) as usize;
    if db_len > 8 || store_len > 8 || index_len > 4 {
        return None;
    }
    let total = 1 + db_len + store_len + index_len;
    if key.len() < total {
        return None;
    }
    let mut cursor = 1;
    let db_id = read_be_uint(&key[cursor..cursor + db_len]);
    cursor += db_len;
    let store_id = read_be_uint(&key[cursor..cursor + store_len]);
    cursor += store_len;
    let index_id = read_be_uint(&key[cursor..cursor + index_len]);
    cursor += index_len;
    Some((db_id, store_id, index_id, cursor))
}

fn read_be_uint(bytes: &[u8]) -> u64 {
    let mut value = 0_u64;
    for byte in bytes {
        value = (value << 8) | u64::from(*byte);
    }
    value
}

fn extract_idb_store_names(entries: &[RawEntry]) -> HashMap<(u64, u64), String> {
    let mut names = HashMap::new();
    for entry in entries {
        let Some((db_id, store_id, index_id, mut cursor)) = decode_idb_key_prefix(&entry.key)
        else {
            continue;
        };
        // ObjectStoreMetaDataKey: db_id > 0, store_id == 0, index_id == 0,
        // meta_type == 50, varint(target_store_id), sub_type == 0 (kName).
        if db_id == 0 || store_id != 0 || index_id != 0 {
            continue;
        }
        if entry.key.get(cursor).copied() != Some(50) {
            continue;
        }
        cursor += 1;
        let Some(target_store_id) = read_varint64(&entry.key, &mut cursor) else {
            continue;
        };
        if entry.key.get(cursor).copied() != Some(0) {
            continue;
        }
        if let Some(name) = decode_idb_utf16be_string(&entry.value)
            && !name.is_empty()
        {
            names.insert((db_id, target_store_id), name);
        }
    }
    names
}

fn decode_idb_utf16be_string(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) || bytes.len() > 512 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
        .collect();
    let decoded = String::from_utf16(&units).ok()?;
    if decoded.chars().all(|c| !c.is_control()) {
        Some(decoded)
    } else {
        None
    }
}

/// Infer a store hint either from Chromium IDB metadata (`store_names`) or
/// printable ASCII hints embedded in the LevelDB key.
pub fn infer_store_hint(key: &[u8], store_names: &HashMap<(u64, u64), String>) -> Option<String> {
    if let Some((db_id, store_id, index_id, _)) = decode_idb_key_prefix(key)
        && db_id > 0
        && store_id > 0
        && index_id == 1
        && let Some(name) = store_names.get(&(db_id, store_id))
    {
        return Some(name.clone());
    }
    let ascii: String = key
        .iter()
        .take(256)
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                char::from(b)
            } else {
                ' '
            }
        })
        .collect();
    let lower = ascii.to_ascii_lowercase();
    for known in [
        "replychain",
        "messages",
        "conversations",
        "people",
        "users",
        "calls",
        "calllog",
        "attachments",
    ] {
        if lower.contains(known) {
            return Some(known.to_owned());
        }
    }
    None
}

fn parse_log_file(
    path: &Path,
    source: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    collector: &mut Collector,
    result: &mut LevelDbResult,
) -> Result<(), PluginError> {
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(path)?);
    let mut block = vec![0_u8; LOG_BLOCK_BYTES];
    let mut file_offset = 0_u64;
    let mut fragmented = Vec::new();
    let mut fragment_offset = 0_u64;
    let mut fragment_open = false;
    loop {
        check_cancelled(cancelled)?;
        let mut read = 0_usize;
        while read < block.len() {
            let count = reader.read(&mut block[read..])?;
            if count == 0 {
                break;
            }
            read += count;
        }
        if read == 0 {
            break;
        }
        let mut cursor = 0_usize;
        while cursor + LOG_HEADER_BYTES <= read {
            check_cancelled(cancelled)?;
            let record_offset = file_offset + cursor as u64;
            let checksum = u32::from_le_bytes(block[cursor..cursor + 4].try_into().unwrap());
            let length =
                u16::from_le_bytes(block[cursor + 4..cursor + 6].try_into().unwrap()) as usize;
            let record_type = block[cursor + 6];
            cursor += LOG_HEADER_BYTES;
            if checksum == 0 && length == 0 && record_type == 0 {
                break;
            }
            if cursor.saturating_add(length) > read {
                push_warning(
                    &mut result.warnings,
                    "MALFORMED_LEVELDB_RECORD",
                    format!(
                        "{source} has a physical record crossing its block boundary at byte {record_offset}"
                    ),
                );
                break;
            }
            let fragment = &block[cursor..cursor + length];
            cursor += length;
            let actual = mask_crc32c(crc32c_parts(record_type, fragment));
            if actual != checksum {
                push_warning(
                    &mut result.warnings,
                    "CHECKSUM_MISMATCH",
                    format!("{source} has a LevelDB log checksum mismatch at byte {record_offset}"),
                );
            }
            match record_type {
                1 => {
                    fragment_open = false;
                    fragmented.clear();
                    parse_write_batch(
                        fragment,
                        source,
                        record_offset,
                        config,
                        cancelled,
                        collector,
                        result,
                    )?;
                }
                2 => {
                    fragmented.clear();
                    fragment_offset = record_offset;
                    if fragment.len() <= HARD_MAX_LEVELDB_RECORD_BYTES {
                        fragmented.extend_from_slice(fragment);
                        fragment_open = true;
                    } else {
                        fragment_open = false;
                        push_warning(
                            &mut result.warnings,
                            "LEVELDB_RECORD_TOO_LARGE",
                            format!(
                                "{source} record at byte {record_offset} exceeded the record limit"
                            ),
                        );
                    }
                }
                3 if fragment_open => {
                    if fragmented.len().saturating_add(fragment.len())
                        <= HARD_MAX_LEVELDB_RECORD_BYTES
                    {
                        fragmented.extend_from_slice(fragment);
                    } else {
                        fragment_open = false;
                        fragmented.clear();
                        push_warning(
                            &mut result.warnings,
                            "LEVELDB_RECORD_TOO_LARGE",
                            format!(
                                "{source} fragmented record at byte {fragment_offset} exceeded the record limit"
                            ),
                        );
                    }
                }
                4 if fragment_open => {
                    if fragmented.len().saturating_add(fragment.len())
                        <= HARD_MAX_LEVELDB_RECORD_BYTES
                    {
                        fragmented.extend_from_slice(fragment);
                        parse_write_batch(
                            &fragmented,
                            source,
                            fragment_offset,
                            config,
                            cancelled,
                            collector,
                            result,
                        )?;
                    } else {
                        push_warning(
                            &mut result.warnings,
                            "LEVELDB_RECORD_TOO_LARGE",
                            format!(
                                "{source} fragmented record at byte {fragment_offset} exceeded the record limit"
                            ),
                        );
                    }
                    fragment_open = false;
                    fragmented.clear();
                }
                3 | 4 => push_warning(
                    &mut result.warnings,
                    "MALFORMED_LEVELDB_RECORD",
                    format!("{source} has an orphaned LevelDB log fragment at byte {record_offset}"),
                ),
                other => push_warning(
                    &mut result.warnings,
                    "UNSUPPORTED_LEVELDB_RECORD",
                    format!(
                        "{source} uses unknown LevelDB log record type {other} at byte {record_offset}"
                    ),
                ),
            }
        }
        file_offset = file_offset.saturating_add(read as u64);
        if read < LOG_BLOCK_BYTES {
            break;
        }
    }
    if fragment_open {
        push_warning(
            &mut result.warnings,
            "TRUNCATED_LEVELDB_RECORD",
            format!("{source} ended during a fragmented LevelDB record"),
        );
    }
    Ok(())
}

fn parse_write_batch(
    data: &[u8],
    source: &str,
    record_offset: u64,
    config: ParseConfig,
    cancelled: &AtomicBool,
    collector: &mut Collector,
    result: &mut LevelDbResult,
) -> Result<(), PluginError> {
    if data.len() < 12 {
        push_warning(
            &mut result.warnings,
            "MALFORMED_WRITE_BATCH",
            format!("{source} has a short LevelDB write batch at byte {record_offset}"),
        );
        return Ok(());
    }
    let base_sequence = u64::from_le_bytes(data[..8].try_into().unwrap());
    let declared = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let mut cursor = 12_usize;
    let mut parsed = 0_usize;
    while parsed < declared {
        check_cancelled(cancelled)?;
        if result.records_scanned >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        if cursor >= data.len() {
            break;
        }
        let tag = data[cursor];
        cursor += 1;
        let Some(key_length) = read_varint32(data, &mut cursor) else {
            break;
        };
        let key_length = key_length as usize;
        if key_length > MAX_KEY_BYTES || cursor.saturating_add(key_length) > data.len() {
            break;
        }
        let key = data[cursor..cursor + key_length].to_vec();
        cursor += key_length;
        let (value, value_bytes, value_truncated, deleted) = match tag {
            0 => (Vec::new(), 0, false, true),
            1 => {
                let Some(value_length) = read_varint32(data, &mut cursor) else {
                    break;
                };
                let value_length = value_length as usize;
                if cursor.saturating_add(value_length) > data.len() {
                    break;
                }
                let capture = value_length.min(config.max_value_bytes);
                let value = data[cursor..cursor + capture].to_vec();
                cursor += value_length;
                (value, value_length, capture < value_length, false)
            }
            other => {
                push_warning(
                    &mut result.warnings,
                    "UNSUPPORTED_WRITE_BATCH_TAG",
                    format!(
                        "{source} uses unknown LevelDB write batch tag {other} at byte {record_offset}"
                    ),
                );
                break;
            }
        };
        let sequence = base_sequence.saturating_add(parsed as u64);
        collector.insert(
            RawEntry {
                key,
                value,
                value_bytes,
                value_truncated,
                deleted,
                tombstoned: false,
                tombstone_sequence: None,
                sequence,
                source: source.to_owned(),
                container: LevelDbContainer::Log,
                byte_offset: record_offset,
                entry_index: parsed as u64,
            },
            &mut result.warnings,
        );
        parsed += 1;
        result.records_scanned += 1;
    }
    if parsed != declared {
        push_warning(
            &mut result.warnings,
            "MALFORMED_WRITE_BATCH",
            format!(
                "{source} parsed {parsed} of {declared} declared write-batch entries at byte {record_offset}"
            ),
        );
    }
    Ok(())
}

fn parse_table_file(
    path: &Path,
    source: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    collector: &mut Collector,
    result: &mut LevelDbResult,
) -> Result<(), PluginError> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    if length < TABLE_FOOTER_BYTES {
        push_warning(
            &mut result.warnings,
            "TRUNCATED_LEVELDB_TABLE",
            format!("{source} is shorter than a LevelDB table footer"),
        );
        return Ok(());
    }
    file.seek(SeekFrom::Start(length - TABLE_FOOTER_BYTES))?;
    let mut footer = [0_u8; TABLE_FOOTER_BYTES as usize];
    file.read_exact(&mut footer)?;
    let magic = u64::from_le_bytes(footer[40..48].try_into().unwrap());
    if magic != TABLE_MAGIC {
        push_warning(
            &mut result.warnings,
            "UNSUPPORTED_LEVELDB_TABLE",
            format!("{source} did not contain the LevelDB table magic"),
        );
        return Ok(());
    }
    let mut cursor = 0_usize;
    let Some(_metaindex) = read_block_handle(&footer[..40], &mut cursor) else {
        push_warning(
            &mut result.warnings,
            "MALFORMED_LEVELDB_FOOTER",
            format!("{source} has an invalid metaindex handle"),
        );
        return Ok(());
    };
    let Some(index) = read_block_handle(&footer[..40], &mut cursor) else {
        push_warning(
            &mut result.warnings,
            "MALFORMED_LEVELDB_FOOTER",
            format!("{source} has an invalid index handle"),
        );
        return Ok(());
    };
    let Some(index_data) =
        read_table_block(&mut file, length, index, source, &mut result.warnings)?
    else {
        return Ok(());
    };
    let index_entries =
        parse_block_entries(&index_data, source, index.offset, &mut result.warnings);
    let mut handles = Vec::new();
    let mut seen = HashSet::new();
    for entry in index_entries {
        let mut value_cursor = 0_usize;
        let Some(handle) = read_block_handle(&entry.value, &mut value_cursor) else {
            push_warning(
                &mut result.warnings,
                "MALFORMED_LEVELDB_INDEX",
                format!("{source} has an invalid data-block handle"),
            );
            continue;
        };
        if seen.insert((handle.offset, handle.size)) {
            handles.push(handle);
        }
    }
    for handle in handles {
        check_cancelled(cancelled)?;
        let Some(block) =
            read_table_block(&mut file, length, handle, source, &mut result.warnings)?
        else {
            continue;
        };
        for entry in parse_block_entries(&block, source, handle.offset, &mut result.warnings) {
            check_cancelled(cancelled)?;
            if result.records_scanned >= config.max_records {
                return Err(PluginError::RecordLimit(config.max_records));
            }
            if entry.key.len() < 8 {
                push_warning(
                    &mut result.warnings,
                    "MALFORMED_INTERNAL_KEY",
                    format!("{source} has a LevelDB internal key shorter than 8 bytes"),
                );
                continue;
            }
            let trailer_at = entry.key.len() - 8;
            let trailer = u64::from_le_bytes(entry.key[trailer_at..].try_into().unwrap());
            let sequence = trailer >> 8;
            let value_type = (trailer & 0xff) as u8;
            if !matches!(value_type, 0 | 1) {
                push_warning(
                    &mut result.warnings,
                    "UNSUPPORTED_INTERNAL_KEY_TYPE",
                    format!("{source} uses LevelDB value type {value_type}"),
                );
                continue;
            }
            let capture = entry.value.len().min(config.max_value_bytes);
            collector.insert(
                RawEntry {
                    key: entry.key[..trailer_at].to_vec(),
                    value: entry.value[..capture].to_vec(),
                    value_bytes: entry.value.len(),
                    value_truncated: capture < entry.value.len(),
                    deleted: value_type == 0,
                    tombstoned: false,
                    tombstone_sequence: None,
                    sequence,
                    source: source.to_owned(),
                    container: LevelDbContainer::Table,
                    byte_offset: handle.offset,
                    entry_index: entry.index,
                },
                &mut result.warnings,
            );
            result.records_scanned += 1;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct BlockHandle {
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct BlockEntry {
    key: Vec<u8>,
    value: Vec<u8>,
    index: u64,
}

fn read_block_handle(data: &[u8], cursor: &mut usize) -> Option<BlockHandle> {
    Some(BlockHandle {
        offset: read_varint64(data, cursor)?,
        size: read_varint64(data, cursor)?,
    })
}

fn read_table_block(
    file: &mut File,
    file_length: u64,
    handle: BlockHandle,
    source: &str,
    warnings: &mut Vec<Warning>,
) -> Result<Option<Vec<u8>>, PluginError> {
    if handle.size > HARD_MAX_LEVELDB_BLOCK_BYTES as u64
        || handle
            .offset
            .checked_add(handle.size)
            .and_then(|value| value.checked_add(5))
            .is_none_or(|end| end > file_length)
    {
        push_warning(
            warnings,
            "LEVELDB_BLOCK_LIMIT",
            format!("{source} contains an out-of-bounds or oversized block"),
        );
        return Ok(None);
    }
    file.seek(SeekFrom::Start(handle.offset))?;
    let mut encoded = vec![0_u8; handle.size as usize + 5];
    file.read_exact(&mut encoded)?;
    let compression = encoded[handle.size as usize];
    let expected = u32::from_le_bytes(
        encoded[handle.size as usize + 1..handle.size as usize + 5]
            .try_into()
            .unwrap(),
    );
    let actual = mask_crc32c(crc32c_bytes(&encoded[..handle.size as usize + 1]));
    if expected != actual {
        push_warning(
            warnings,
            "CHECKSUM_MISMATCH",
            format!(
                "{source} has a LevelDB table checksum mismatch at byte {}",
                handle.offset
            ),
        );
    }
    match compression {
        0 => {
            encoded.truncate(handle.size as usize);
            Ok(Some(encoded))
        }
        1 => match snappy_decompress(
            &encoded[..handle.size as usize],
            HARD_MAX_LEVELDB_BLOCK_BYTES,
        ) {
            Ok(value) => Ok(Some(value)),
            Err(message) => {
                push_warning(
                    warnings,
                    "MALFORMED_SNAPPY_BLOCK",
                    format!("{source} at byte {}: {message}", handle.offset),
                );
                Ok(None)
            }
        },
        other => {
            push_warning(
                warnings,
                "UNSUPPORTED_COMPRESSION",
                format!("{source} uses LevelDB block compression type {other}"),
            );
            Ok(None)
        }
    }
}

fn parse_block_entries(
    data: &[u8],
    source: &str,
    block_offset: u64,
    warnings: &mut Vec<Warning>,
) -> Vec<BlockEntry> {
    if data.len() < 4 {
        push_warning(
            warnings,
            "MALFORMED_LEVELDB_BLOCK",
            format!("{source} has a short LevelDB block at byte {block_offset}"),
        );
        return Vec::new();
    }
    let restart_count = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap()) as usize;
    let restart_bytes = match restart_count
        .checked_mul(4)
        .and_then(|value| value.checked_add(4))
    {
        Some(value) if value <= data.len() => value,
        _ => {
            push_warning(
                warnings,
                "MALFORMED_LEVELDB_BLOCK",
                format!("{source} has an invalid restart array at byte {block_offset}"),
            );
            return Vec::new();
        }
    };
    let entries_end = data.len() - restart_bytes;
    let mut cursor = 0_usize;
    let mut previous = Vec::<u8>::new();
    let mut output = Vec::new();
    let mut index = 0_u64;
    while cursor < entries_end {
        let Some(shared) = read_varint32(&data[..entries_end], &mut cursor) else {
            break;
        };
        let Some(non_shared) = read_varint32(&data[..entries_end], &mut cursor) else {
            break;
        };
        let Some(value_length) = read_varint32(&data[..entries_end], &mut cursor) else {
            break;
        };
        let shared = shared as usize;
        let non_shared = non_shared as usize;
        let value_length = value_length as usize;
        if shared > previous.len()
            || non_shared > MAX_KEY_BYTES
            || cursor
                .checked_add(non_shared)
                .and_then(|value| value.checked_add(value_length))
                .is_none_or(|end| end > entries_end)
        {
            break;
        }
        let mut key = previous[..shared].to_vec();
        key.extend_from_slice(&data[cursor..cursor + non_shared]);
        cursor += non_shared;
        let value = data[cursor..cursor + value_length].to_vec();
        cursor += value_length;
        previous = key.clone();
        output.push(BlockEntry { key, value, index });
        index += 1;
    }
    if cursor != entries_end {
        push_warning(
            warnings,
            "MALFORMED_LEVELDB_BLOCK",
            format!("{source} stopped early while decoding a block at byte {block_offset}"),
        );
    }
    output
}

pub(crate) fn snappy_decompress(data: &[u8], maximum: usize) -> Result<Vec<u8>, String> {
    let mut cursor = 0_usize;
    let expected = read_varint32(data, &mut cursor)
        .ok_or_else(|| "missing Snappy uncompressed length".to_owned())?
        as usize;
    if expected > maximum {
        return Err(format!("Snappy output {expected} exceeds limit {maximum}"));
    }
    let mut output = Vec::with_capacity(expected);
    while cursor < data.len() && output.len() < expected {
        let tag = data[cursor];
        cursor += 1;
        match tag & 0x03 {
            0 => {
                let mut length = (tag >> 2) as usize;
                if length < 60 {
                    length += 1;
                } else {
                    let extra = length - 59;
                    if extra > 4 || cursor.saturating_add(extra) > data.len() {
                        return Err("invalid Snappy literal length".into());
                    }
                    let mut encoded = 0_usize;
                    for index in 0..extra {
                        encoded |= (data[cursor + index] as usize) << (index * 8);
                    }
                    cursor += extra;
                    length = encoded.saturating_add(1);
                }
                if cursor.saturating_add(length) > data.len()
                    || output.len().saturating_add(length) > expected
                {
                    return Err("Snappy literal exceeds input/output bounds".into());
                }
                output.extend_from_slice(&data[cursor..cursor + length]);
                cursor += length;
            }
            1 => {
                if cursor >= data.len() {
                    return Err("short Snappy COPY_1".into());
                }
                let length = 4 + ((tag >> 2) & 0x07) as usize;
                let offset = (((tag as usize) & 0xe0) << 3) | data[cursor] as usize;
                cursor += 1;
                snappy_copy(&mut output, offset, length, expected)?;
            }
            2 => {
                if cursor + 2 > data.len() {
                    return Err("short Snappy COPY_2".into());
                }
                let length = 1 + (tag >> 2) as usize;
                let offset =
                    u16::from_le_bytes(data[cursor..cursor + 2].try_into().unwrap()) as usize;
                cursor += 2;
                snappy_copy(&mut output, offset, length, expected)?;
            }
            3 => {
                if cursor + 4 > data.len() {
                    return Err("short Snappy COPY_4".into());
                }
                let length = 1 + (tag >> 2) as usize;
                let offset =
                    u32::from_le_bytes(data[cursor..cursor + 4].try_into().unwrap()) as usize;
                cursor += 4;
                snappy_copy(&mut output, offset, length, expected)?;
            }
            _ => unreachable!(),
        }
    }
    if output.len() != expected {
        return Err(format!(
            "Snappy produced {} bytes, expected {expected}",
            output.len()
        ));
    }
    Ok(output)
}

fn snappy_copy(
    output: &mut Vec<u8>,
    offset: usize,
    length: usize,
    expected: usize,
) -> Result<(), String> {
    if offset == 0 || offset > output.len() || output.len().saturating_add(length) > expected {
        return Err("invalid Snappy copy bounds".into());
    }
    for _ in 0..length {
        let byte = output[output.len() - offset];
        output.push(byte);
    }
    Ok(())
}

pub(crate) fn read_varint32(data: &[u8], cursor: &mut usize) -> Option<u32> {
    read_varint64(data, cursor).and_then(|value| u32::try_from(value).ok())
}

pub(crate) fn read_varint64(data: &[u8], cursor: &mut usize) -> Option<u64> {
    let mut value = 0_u64;
    for shift in (0..=63).step_by(7) {
        let byte = *data.get(*cursor)?;
        *cursor += 1;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn crc32c_parts(record_type: u8, data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    crc = crc32c_update(crc, &[record_type]);
    crc = crc32c_update(crc, data);
    !crc
}

fn crc32c_bytes(data: &[u8]) -> u32 {
    !crc32c_update(!0_u32, data)
}

fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    let table = CRC32C_TABLE.get_or_init(make_crc32c_table);
    for byte in data {
        crc = table[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

static CRC32C_TABLE: OnceLock<[u32; 256]> = OnceLock::new();

fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0_u8; 256].map(|_| 0_u32);
    for (index, slot) in table.iter_mut().enumerate() {
        let mut crc = index as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0x82f6_3b78 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
        *slot = crc;
    }
    table
}

fn mask_crc32c(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xa282_ead8)
}

fn push_warning(warnings: &mut Vec<Warning>, code: &str, message: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(Warning {
            code: code.to_owned(),
            message,
        });
    } else if warnings.len() == MAX_WARNINGS {
        warnings.push(Warning {
            code: "WARNING_LIMIT".into(),
            message: "additional LevelDB warnings were suppressed".into(),
        });
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_snappy_literals_and_overlap_copies_are_bounded() {
        // "abcabcabc": uncompressed length 9, literal "abc", COPY_2 offset 3 length 6.
        let encoded = [9, 8, b'a', b'b', b'c', 0x16, 3, 0];
        assert_eq!(snappy_decompress(&encoded, 64).unwrap(), b"abcabcabc");
        assert!(snappy_decompress(&encoded, 8).is_err());
    }

    #[test]
    fn crc32c_matches_standard_check_value() {
        assert_eq!(crc32c_bytes(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn collector_preserves_tombstoned_live_entry() {
        let mut collector = Collector::new(ParseConfig::default());
        let mut warnings = Vec::new();
        collector.insert(
            RawEntry {
                key: b"messages:m1".to_vec(),
                value: b"{\"id\":\"m1\"}".to_vec(),
                value_bytes: 11,
                value_truncated: false,
                deleted: false,
                tombstoned: false,
                tombstone_sequence: None,
                sequence: 10,
                source: "000005.ldb".into(),
                container: LevelDbContainer::Table,
                byte_offset: 0,
                entry_index: 0,
            },
            &mut warnings,
        );
        collector.insert(
            RawEntry {
                key: b"messages:m1".to_vec(),
                value: Vec::new(),
                value_bytes: 0,
                value_truncated: false,
                deleted: true,
                tombstoned: false,
                tombstone_sequence: None,
                sequence: 25,
                source: "000006.log".into(),
                container: LevelDbContainer::Log,
                byte_offset: 0,
                entry_index: 0,
            },
            &mut warnings,
        );
        let entries = collector.finish();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].tombstoned);
        assert_eq!(entries[0].tombstone_sequence, Some(25));
        assert_eq!(entries[0].value, b"{\"id\":\"m1\"}");
    }
}
