use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{
    context::source_name,
    model::{
        HARD_MAX_LEVELDB_BLOCK_BYTES, HARD_MAX_LEVELDB_FILES, HARD_MAX_LEVELDB_RECORD_BYTES,
        InputMessage, ParseConfig, PluginError, Warning,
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
    pub(crate) fn as_str(self) -> &'static str {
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
    pub sequence: u64,
    pub source: Arc<str>,
    pub container: LevelDbContainer,
    pub byte_offset: u64,
    pub entry_index: u64,
}

#[derive(Debug, Default)]
pub struct LevelDbResult {
    pub entries: Vec<RawEntry>,
    pub warnings: Vec<Warning>,
    pub records_scanned: u64,
    pub inputs: u64,
}

struct Collector {
    entries: HashMap<Vec<u8>, RawEntry>,
    memory_bytes: usize,
    maximum_bytes: usize,
    maximum_entries: usize,
    limit_warned: bool,
    history: Option<Vec<RawEntry>>,
}

impl Collector {
    fn new(config: ParseConfig) -> Self {
        Self {
            entries: HashMap::new(),
            memory_bytes: 0,
            maximum_bytes: config.max_collected_bytes,
            maximum_entries: config.max_artifacts as usize,
            limit_warned: false,
            history: None,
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
        if let Some(history) = &mut self.history {
            if history.len() >= self.maximum_entries
                || self.memory_bytes.saturating_add(new_cost) > self.maximum_bytes
            {
                self.warn_limit(warnings);
            } else {
                self.memory_bytes += new_cost;
                history.push(entry);
            }
            return;
        }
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
        let mut entries = self
            .history
            .unwrap_or_else(|| self.entries.into_values().collect());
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

pub(crate) fn parse_leveldb(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<LevelDbResult, PluginError> {
    parse_members(input, config, cancelled, false)
}

/// Preserve physical versions and tombstones rather than selecting the latest value.
pub fn parse_history(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<LevelDbResult, PluginError> {
    parse_members(input, config, cancelled, true)
}

fn parse_members(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    history: bool,
) -> Result<LevelDbResult, PluginError> {
    check_cancelled(cancelled)?;
    let mut result = LevelDbResult::default();
    let files = discover_files(input, config, &mut result.warnings)?;
    if files.is_empty() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} did not expose any staged LevelDB .log/.ldb/.sst members",
            input.staged_path.display()
        )));
    }
    let mut collector = Collector::new(config);
    if history {
        collector.history = Some(Vec::new());
    }
    for path in files {
        check_cancelled(cancelled)?;
        result.inputs += 1;
        let evidence_source: Arc<str> = Arc::from(member_source(input, &path));
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match extension.as_str() {
            "log" => parse_log_file(
                &path,
                &evidence_source,
                config,
                cancelled,
                &mut collector,
                &mut result,
            )?,
            "ldb" | "sst" => parse_table_file(
                &path,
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
    Ok(result)
}

fn discover_files(
    input: &InputMessage,
    config: ParseConfig,
    warnings: &mut Vec<Warning>,
) -> Result<Vec<PathBuf>, PluginError> {
    let mut candidates = Vec::new();
    let metadata = std::fs::metadata(&input.staged_path)?;
    if metadata.is_dir() {
        for entry in std::fs::read_dir(&input.staged_path)?.take(HARD_MAX_LEVELDB_FILES + 1) {
            let entry = entry?;
            if entry.file_type()?.is_file() && is_leveldb_data_file(&entry.path()) {
                candidates.push(entry.path());
            }
        }
    } else if metadata.is_file() {
        if is_leveldb_data_file(&input.staged_path) {
            candidates.push(input.staged_path.clone());
        }
        let basename = input
            .staged_path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        if basename.eq_ignore_ascii_case("CURRENT")
            && let Some(parent) = input.staged_path.parent()
        {
            for entry in std::fs::read_dir(parent)?.take(HARD_MAX_LEVELDB_FILES + 1) {
                let entry = entry?;
                if entry.file_type()?.is_file() && is_leveldb_data_file(&entry.path()) {
                    candidates.push(entry.path());
                }
            }
        }
    }
    for companion in &input.companions {
        if companion.is_file() && is_leveldb_data_file(companion) {
            candidates.push(companion.clone());
        } else if !companion.exists() {
            push_warning(
                warnings,
                "MISSING_COMPANION",
                format!(
                    "declared LevelDB companion {} was unavailable",
                    companion.display()
                ),
            );
        }
    }
    candidates.sort();
    candidates.dedup();
    if candidates.len() > HARD_MAX_LEVELDB_FILES {
        candidates.truncate(HARD_MAX_LEVELDB_FILES);
        push_warning(
            warnings,
            "FILE_LIMIT",
            format!("LevelDB input was truncated to {HARD_MAX_LEVELDB_FILES} files"),
        );
    }
    let mut total = 0_u64;
    for path in &candidates {
        let length = path.metadata()?.len();
        if length > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: length,
                limit: config.max_input_bytes,
            });
        }
        total = total.saturating_add(length);
        if total > config.max_total_input_bytes {
            return Err(PluginError::InputSetTooLarge {
                actual: total,
                limit: config.max_total_input_bytes,
            });
        }
    }
    Ok(candidates)
}

fn is_leveldb_data_file(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .map(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "log" | "ldb" | "sst"
            )
        })
        .unwrap_or(false)
}

fn member_source(input: &InputMessage, member: &Path) -> String {
    let source = source_name(input).replace('\\', "/");
    let member_name = member
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("leveldb-member");
    if input.staged_path.is_dir() {
        return format!("{}/{}", source.trim_end_matches('/'), member_name);
    }
    let basename = input
        .staged_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if source.ends_with(basename) {
        let prefix = source.strip_suffix(basename).unwrap_or(&source);
        format!("{prefix}{member_name}")
    } else {
        format!("{}/{}", source.trim_end_matches('/'), member_name)
    }
}

fn parse_log_file(
    path: &Path,
    source: &Arc<str>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    collector: &mut Collector,
    result: &mut LevelDbResult,
) -> Result<(), PluginError> {
    let mut reader = BufReader::new(File::open(path)?);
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
                        "{} has a physical record crossing its block boundary at byte {record_offset}",
                        source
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
                        "{} has a LevelDB log checksum mismatch at byte {record_offset}",
                        source
                    ),
                );
            }
            match record_type {
                1 => {
                    fragment_open = false;
                    fragmented.clear();
                    parse_write_batch(fragment, source, record_offset, config, collector, result)?;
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
                                "{} record at byte {record_offset} exceeded the record limit",
                                source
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
                                "{} fragmented record at byte {fragment_offset} exceeded the record limit",
                                source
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
                            collector,
                            result,
                        )?;
                    } else {
                        push_warning(
                            &mut result.warnings,
                            "LEVELDB_RECORD_TOO_LARGE",
                            format!(
                                "{} fragmented record at byte {fragment_offset} exceeded the record limit",
                                source
                            ),
                        );
                    }
                    fragment_open = false;
                    fragmented.clear();
                }
                3 | 4 => push_warning(
                    &mut result.warnings,
                    "MALFORMED_LEVELDB_RECORD",
                    format!(
                        "{} has an orphaned LevelDB log fragment at byte {record_offset}",
                        source
                    ),
                ),
                other => push_warning(
                    &mut result.warnings,
                    "UNSUPPORTED_LEVELDB_RECORD",
                    format!(
                        "{} uses unknown LevelDB log record type {other} at byte {record_offset}",
                        source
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
            format!("{} ended during a fragmented LevelDB record", source),
        );
    }
    Ok(())
}

fn parse_write_batch(
    data: &[u8],
    source: &Arc<str>,
    record_offset: u64,
    config: ParseConfig,
    collector: &mut Collector,
    result: &mut LevelDbResult,
) -> Result<(), PluginError> {
    if data.len() < 12 {
        push_warning(
            &mut result.warnings,
            "MALFORMED_WRITE_BATCH",
            format!(
                "{} has a short LevelDB write batch at byte {record_offset}",
                source
            ),
        );
        return Ok(());
    }
    let base_sequence = u64::from_le_bytes(data[..8].try_into().unwrap());
    let declared = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let mut cursor = 12_usize;
    let mut parsed = 0_usize;
    while parsed < declared {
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
                        "{} uses unknown LevelDB write batch tag {other} at byte {record_offset}",
                        source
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
                source: Arc::clone(source),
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
                "{} parsed {parsed} of {declared} declared write-batch entries at byte {record_offset}",
                source
            ),
        );
    }
    Ok(())
}

fn parse_table_file(
    path: &Path,
    source: &Arc<str>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    collector: &mut Collector,
    result: &mut LevelDbResult,
) -> Result<(), PluginError> {
    let raw_file = File::open(path)?;
    let length = raw_file.metadata()?.len();
    let mut file = BufReader::with_capacity(64 * 1024, raw_file);
    if length < TABLE_FOOTER_BYTES {
        push_warning(
            &mut result.warnings,
            "TRUNCATED_LEVELDB_TABLE",
            format!("{} is shorter than a LevelDB table footer", source),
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
            format!("{} did not contain the LevelDB table magic", source),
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
                format!("{} has an invalid data-block handle", source),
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
        for mut entry in parse_block_entries(&block, source, handle.offset, &mut result.warnings) {
            if entry.key.len() < 8 {
                push_warning(
                    &mut result.warnings,
                    "MALFORMED_INTERNAL_KEY",
                    format!("{} has a LevelDB internal key shorter than 8 bytes", source),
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
                    format!("{} uses LevelDB value type {value_type}", source),
                );
                continue;
            }
            let value_bytes = entry.value.len();
            let capture = value_bytes.min(config.max_value_bytes);
            entry.key.truncate(trailer_at);
            entry.value.truncate(capture);
            collector.insert(
                RawEntry {
                    key: entry.key,
                    value: entry.value,
                    value_bytes,
                    value_truncated: capture < value_bytes,
                    deleted: value_type == 0,
                    sequence,
                    source: Arc::clone(source),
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
    file: &mut (impl Read + Seek),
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
            format!("{} contains an out-of-bounds or oversized block", source),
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
                "{} has a LevelDB table checksum mismatch at byte {}",
                source, handle.offset
            ),
        );
    }
    let contents = &encoded[..handle.size as usize];
    match compression {
        0 => Ok(Some(contents.to_vec())),
        1 => match snappy_decompress(contents, HARD_MAX_LEVELDB_BLOCK_BYTES) {
            Ok(value) => Ok(Some(value)),
            Err(message) => {
                push_warning(
                    warnings,
                    "MALFORMED_SNAPPY_BLOCK",
                    format!("{} at byte {}: {message}", source, handle.offset),
                );
                Ok(None)
            }
        },
        other => {
            push_warning(
                warnings,
                "UNSUPPORTED_COMPRESSION",
                format!("{} uses LevelDB block compression type {other}", source),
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
            format!(
                "{} has a short LevelDB block at byte {block_offset}",
                source
            ),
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
                format!(
                    "{} has an invalid restart array at byte {block_offset}",
                    source
                ),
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
            format!(
                "{} stopped early while decoding a block at byte {block_offset}",
                source
            ),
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
    if offset >= length {
        let start = output.len() - offset;
        output.extend_from_within(start..start + length);
    } else {
        for _ in 0..length {
            let byte = output[output.len() - offset];
            output.push(byte);
        }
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
}
