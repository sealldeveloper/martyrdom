//! Bounded offline Chromium LevelDB (`.ldb`/`.sst`/`.log`) parser with pure-Rust Snappy
//! decompression and CRC32C verification.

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

use crate::{PluginError, Warning};

pub const HARD_MAX_LEVELDB_BLOCK_BYTES: usize = 8 * 1024 * 1024;
pub const HARD_MAX_LEVELDB_RECORD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_KEY_BYTES: usize = 64 * 1024;

const LOG_BLOCK_BYTES: usize = 32 * 1024;
const LOG_HEADER_BYTES: usize = 7;
const TABLE_FOOTER_BYTES: u64 = 48;
const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const MAX_WARNINGS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelDbContainer {
    Log,
    Table,
}

impl LevelDbContainer {
    fn priority(self) -> u8 {
        match self {
            Self::Log => 2,
            Self::Table => 1,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LevelDbConfig {
    pub max_records: u64,
    pub max_value_bytes: usize,
    pub max_collected_bytes: usize,
}

impl Default for LevelDbConfig {
    fn default() -> Self {
        Self {
            max_records: (i64::MAX - 1) as u64,
            max_value_bytes: 8 * 1024 * 1024,
            max_collected_bytes: (isize::MAX - 1) as usize,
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
    pub sequence: u64,
    pub source: String,
    pub container: LevelDbContainer,
}

#[derive(Debug, Default)]
pub struct LevelDbResult {
    pub entries: Vec<RawEntry>,
    pub warnings: Vec<Warning>,
    pub records_scanned: u64,
}

struct Collector {
    entries: HashMap<Vec<u8>, RawEntry>,
    memory_bytes: usize,
    maximum_bytes: usize,
    maximum_entries: usize,
    limit_warned: bool,
}

impl Collector {
    fn new(config: LevelDbConfig) -> Self {
        Self {
            entries: HashMap::new(),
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
        let new_cost = entry_cost(&entry);
        if let Some(existing) = self.entries.get(&entry.key) {
            if (entry.sequence, entry.container.priority())
                <= (existing.sequence, existing.container.priority())
            {
                return;
            }
            let old_cost = entry_cost(existing);
            let projected = self
                .memory_bytes
                .saturating_sub(old_cost)
                .saturating_add(new_cost);
            if projected > self.maximum_bytes {
                self.warn_limit(warnings);
                return;
            }
            self.memory_bytes = projected;
            self.entries.insert(entry.key.clone(), entry);
            return;
        }
        if self.entries.len() >= self.maximum_entries
            || self.memory_bytes.saturating_add(new_cost) > self.maximum_bytes
        {
            self.warn_limit(warnings);
            return;
        }
        self.memory_bytes = self.memory_bytes.saturating_add(new_cost);
        self.entries.insert(entry.key.clone(), entry);
    }

    fn warn_limit(&mut self, warnings: &mut Vec<Warning>) {
        if !self.limit_warned {
            push_warning(
                warnings,
                "COLLECTION_LIMIT",
                format!(
                    "LevelDB collection stopped at {} entries / {} bytes",
                    self.entries.len(),
                    self.memory_bytes
                ),
            );
            self.limit_warned = true;
        }
    }

    fn finish(self) -> Vec<RawEntry> {
        let mut entries = self.entries.into_values().collect::<Vec<_>>();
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

pub fn parse_leveldb_members(
    members: &[PathBuf],
    config: LevelDbConfig,
    cancelled: &AtomicBool,
) -> Result<LevelDbResult, PluginError> {
    check_cancelled(cancelled)?;
    if members.is_empty() {
        return Err(PluginError::UnsupportedInput(
            "LevelDB group contained no .ldb/.sst/.log data members".into(),
        ));
    }
    let mut result = LevelDbResult::default();
    let mut collector = Collector::new(config);
    for path in members {
        check_cancelled(cancelled)?;
        let member_name = path
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("leveldb-member")
            .to_owned();
        let extension = path
            .extension()
            .and_then(|v| v.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match extension.as_str() {
            "log" => parse_log_file(
                path,
                &member_name,
                config,
                cancelled,
                &mut collector,
                &mut result,
            )?,
            "ldb" | "sst" => parse_table_file(
                path,
                &member_name,
                config,
                cancelled,
                &mut collector,
                &mut result,
            )?,
            _ => {
                return Err(PluginError::UnsupportedInput(
                    "non-LevelDB member reached the LevelDB parser".into(),
                ));
            }
        }
    }
    result.entries = collector.finish();
    Ok(result)
}

fn parse_log_file(
    path: &Path,
    source: &str,
    config: LevelDbConfig,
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
                    format!(
                        "{source} has a LevelDB log checksum mismatch at byte {record_offset}"
                    ),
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
                            format!("{source} record at byte {record_offset} exceeded record limit"),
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
                                "{source} fragmented record at byte {fragment_offset} exceeded record limit"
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
                                "{source} fragmented record at byte {fragment_offset} exceeded record limit"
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
    config: LevelDbConfig,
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
                sequence,
                source: source.to_owned(),
                container: LevelDbContainer::Log,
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
    config: LevelDbConfig,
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
    let _metaindex = read_block_handle(&footer[..40], &mut cursor).ok_or_else(|| {
        PluginError::CorruptLevelDb(format!("invalid metaindex handle in {source}"))
    })?;
    let index = read_block_handle(&footer[..40], &mut cursor)
        .ok_or_else(|| PluginError::CorruptLevelDb(format!("invalid index handle in {source}")))?;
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
                    sequence,
                    source: source.to_owned(),
                    container: LevelDbContainer::Table,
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
        1 => match snappy_decompress(&encoded[..handle.size as usize], HARD_MAX_LEVELDB_BLOCK_BYTES)
        {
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
        output.push(BlockEntry { key, value });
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

pub fn snappy_decompress(data: &[u8], maximum: usize) -> Result<Vec<u8>, String> {
    let mut cursor = 0_usize;
    let expected = read_varint32(data, &mut cursor)
        .ok_or_else(|| "missing Snappy uncompressed length".to_owned())? as usize;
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

fn read_varint32(data: &[u8], cursor: &mut usize) -> Option<u32> {
    read_varint64(data, cursor).and_then(|value| u32::try_from(value).ok())
}

fn read_varint64(data: &[u8], cursor: &mut usize) -> Option<u64> {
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

fn write_varint64(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        } else {
            out.push(byte | 0x80);
        }
    }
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
    let mut table = [0_u32; 256];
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

/// Pure-Rust Snappy encoder (literal framing) for building synthetic LevelDB `.ldb` test fixtures.
#[doc(hidden)]
pub fn snappy_compress_literals(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_varint64(&mut out, input.len() as u64);
    if !input.is_empty() {
        let n = input.len() - 1;
        if n < 60 {
            out.push((n as u8) << 2);
        } else if n <= 0xff {
            out.push(60 << 2);
            out.push(n as u8);
        } else if n <= 0xffff {
            out.push(61 << 2);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        } else if n <= 0xff_ffff {
            out.push(62 << 2);
            out.push((n & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
            out.push(((n >> 16) & 0xff) as u8);
        } else {
            out.push(63 << 2);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        out.extend_from_slice(input);
    }
    out
}

/// Build a valid LevelDB `.ldb` table file with optional Snappy compression for test fixtures.
#[doc(hidden)]
pub fn build_synthetic_ldb(entries: &[(&[u8], &[u8], u64)], snappy: bool) -> Vec<u8> {
    let mut sorted: Vec<(&[u8], &[u8], u64)> = entries.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(b.0).then_with(|| b.2.cmp(&a.2)));

    // Build data block
    let mut data_block = Vec::new();
    let mut last_internal_key = Vec::new();
    for (key, value, seq) in &sorted {
        let mut internal_key = key.to_vec();
        let trailer = (*seq << 8) | 1u64;
        internal_key.extend_from_slice(&trailer.to_le_bytes());
        write_varint64(&mut data_block, 0);
        write_varint64(&mut data_block, internal_key.len() as u64);
        write_varint64(&mut data_block, value.len() as u64);
        data_block.extend_from_slice(&internal_key);
        data_block.extend_from_slice(value);
        last_internal_key = internal_key;
    }
    // Single restart point at offset 0
    data_block.extend_from_slice(&0u32.to_le_bytes());
    data_block.extend_from_slice(&1u32.to_le_bytes());

    let mut file = Vec::new();
    let data_offset = 0u64;
    let (data_payload, compression_type) = if snappy {
        (snappy_compress_literals(&data_block), 1u8)
    } else {
        (data_block, 0u8)
    };
    let data_size = data_payload.len() as u64;
    append_table_block(&mut file, &data_payload, compression_type);

    // Empty metaindex block
    let meta_offset = file.len() as u64;
    let mut meta_block = Vec::new();
    meta_block.extend_from_slice(&0u32.to_le_bytes());
    meta_block.extend_from_slice(&1u32.to_le_bytes());
    let meta_size = meta_block.len() as u64;
    append_table_block(&mut file, &meta_block, 0);

    // Index block pointing to data block
    let index_offset = file.len() as u64;
    let mut handle_encoded = Vec::new();
    write_varint64(&mut handle_encoded, data_offset);
    write_varint64(&mut handle_encoded, data_size);

    let mut index_block = Vec::new();
    if !last_internal_key.is_empty() {
        write_varint64(&mut index_block, 0);
        write_varint64(&mut index_block, last_internal_key.len() as u64);
        write_varint64(&mut index_block, handle_encoded.len() as u64);
        index_block.extend_from_slice(&last_internal_key);
        index_block.extend_from_slice(&handle_encoded);
    }
    index_block.extend_from_slice(&0u32.to_le_bytes());
    index_block.extend_from_slice(&1u32.to_le_bytes());
    let index_size = index_block.len() as u64;
    append_table_block(&mut file, &index_block, 0);

    // 48-byte footer
    let mut footer = Vec::with_capacity(48);
    write_varint64(&mut footer, meta_offset);
    write_varint64(&mut footer, meta_size);
    write_varint64(&mut footer, index_offset);
    write_varint64(&mut footer, index_size);
    footer.resize(40, 0);
    footer.extend_from_slice(&TABLE_MAGIC.to_le_bytes());
    file.extend_from_slice(&footer);
    file
}

fn append_table_block(file: &mut Vec<u8>, payload: &[u8], compression: u8) {
    let start = file.len();
    file.extend_from_slice(payload);
    file.push(compression);
    let crc = mask_crc32c(crc32c_bytes(&file[start..]));
    file.extend_from_slice(&crc.to_le_bytes());
}

/// Build a valid LevelDB `.log` WAL file from `(key, value)` put entries for test fixtures.
#[doc(hidden)]
pub fn build_synthetic_log(base_seq: u64, entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut batch = Vec::new();
    batch.extend_from_slice(&base_seq.to_le_bytes());
    batch.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (key, value) in entries {
        batch.push(1u8); // Put
        write_varint64(&mut batch, key.len() as u64);
        batch.extend_from_slice(key);
        write_varint64(&mut batch, value.len() as u64);
        batch.extend_from_slice(value);
    }

    let mut out = Vec::new();
    let max_chunk = LOG_BLOCK_BYTES - LOG_HEADER_BYTES;
    if batch.len() <= max_chunk {
        write_log_fragment(&mut out, 1, &batch);
    } else {
        let mut offset = 0usize;
        while offset < batch.len() {
            let block_rem = LOG_BLOCK_BYTES - (out.len() % LOG_BLOCK_BYTES);
            if block_rem < LOG_HEADER_BYTES {
                out.resize(out.len() + block_rem, 0);
                continue;
            }
            let avail = block_rem - LOG_HEADER_BYTES;
            let take = avail.min(batch.len() - offset);
            let record_type = if offset == 0 {
                2
            } else if offset + take == batch.len() {
                4
            } else {
                3
            };
            write_log_fragment(&mut out, record_type, &batch[offset..offset + take]);
            offset += take;
        }
    }
    out
}

fn write_log_fragment(out: &mut Vec<u8>, record_type: u8, fragment: &[u8]) {
    let crc = mask_crc32c(crc32c_parts(record_type, fragment));
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(fragment.len() as u16).to_le_bytes());
    out.push(record_type);
    out.extend_from_slice(fragment);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_snappy_literals_and_overlap_copies_are_bounded() {
        let encoded = [9, 8, b'a', b'b', b'c', 0x16, 3, 0];
        assert_eq!(snappy_decompress(&encoded, 64).unwrap(), b"abcabcabc");
        assert!(snappy_decompress(&encoded, 8).is_err());
    }

    #[test]
    fn snappy_compress_roundtrip() {
        let payload = b"{\"KeyringController\":{\"vault\":\"test-payload-1234567890\"}}";
        let compressed = snappy_compress_literals(payload);
        let decompressed = snappy_decompress(&compressed, 1024).unwrap();
        assert_eq!(decompressed, payload);
    }

    #[test]
    fn crc32c_matches_standard_check_value() {
        assert_eq!(crc32c_bytes(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn synthetic_ldb_snappy_and_log_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let ldb_path = dir.path().join("000005.ldb");
        let log_path = dir.path().join("000007.log");

        let ldb_bytes = build_synthetic_ldb(
            &[
                (b"data", b"{\"old\":true}", 1),
                (b"meta", b"{\"app\":\"MetaMask\"}", 2),
            ],
            true,
        );
        std::fs::write(&ldb_path, ldb_bytes).unwrap();

        let log_bytes = build_synthetic_log(10, &[(b"data", b"{\"old\":false,\"seq\":10}")]);
        std::fs::write(&log_path, log_bytes).unwrap();

        let cancelled = AtomicBool::new(false);
        let res = parse_leveldb_members(&[ldb_path, log_path], LevelDbConfig::default(), &cancelled)
            .unwrap();
        assert!(res.warnings.is_empty());
        assert_eq!(res.entries.len(), 2);
        let data_entry = res.entries.iter().find(|e| e.key == b"data").unwrap();
        assert_eq!(data_entry.value, b"{\"old\":false,\"seq\":10}");
    }
}
