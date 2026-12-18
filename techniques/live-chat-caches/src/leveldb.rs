//! Pure-Rust bounded LevelDB (`.log` and `.ldb`/`.sst`) reader with bounded Snappy decompression,
//! Chromium Local Storage string decoding, and IndexedDB embedded-JSON / V8 value extraction.

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{OnceLock, atomic::AtomicBool},
};

use serde_json::{Map, Number, Value};

use crate::{InputMessage, ParseConfig, PluginError, check};

const LOG_BLOCK_BYTES: usize = 32 * 1024;
const LOG_HEADER_BYTES: usize = 7;
const TABLE_FOOTER_BYTES: u64 = 48;
const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const MAX_KEY_BYTES: usize = 64 * 1024;
const MAX_BLOCK_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
const MAX_MEMBER_FILES: usize = 1_024;
const MAX_INDEX_ENTRIES: usize = 100_000;
const MAX_COLLECTED_ENTRIES: usize = 100_000;
const MAX_COLLECTED_BYTES: usize = 64 * 1024 * 1024;
const MAX_EMBEDDED_JSON: usize = 16;
const MAX_SNAPPY_VALUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_V8_DEPTH: usize = 24;
const MAX_V8_NODES: usize = 8_192;
const MAX_V8_STRING_BYTES: usize = 256 * 1024;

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
pub struct LevelDbEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
    pub deleted: bool,
    pub sequence: u64,
    pub container: LevelDbContainer,
    pub member_name: String,
}

#[derive(Debug, Default)]
pub struct LevelDbScan {
    pub entries: Vec<LevelDbEntry>,
    pub bytes_read: u64,
    pub warnings: u64,
}

/// Discover and validate LevelDB data members (`.ldb`, `.sst`, `.log`) associated with `CURRENT`.
/// Strictly rejects symlinks and non-regular files.
pub fn collect_leveldb_members(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(Vec<PathBuf>, u64), PluginError> {
    check(cancelled)?;
    let parent = input
        .staged_path
        .parent()
        .ok_or(PluginError::InvalidContext)?;

    let mut members: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    if !input.companions.is_empty() {
        for companion in &input.companions {
            check(cancelled)?;
            let meta = fs::symlink_metadata(companion)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PluginError::UnsupportedInput);
            }
            if companion.parent() != Some(parent) {
                return Err(PluginError::InvalidContext);
            }
            let Some(ext) = companion.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            let ext_lower = ext.to_ascii_lowercase();
            if !matches!(ext_lower.as_str(), "ldb" | "sst" | "log") {
                continue;
            }
            if meta.len() > config.max_file_bytes {
                return Err(PluginError::InputLimit);
            }
            total_bytes = total_bytes
                .checked_add(meta.len())
                .ok_or(PluginError::InputLimit)?;
            if total_bytes > config.max_leveldb_total_bytes {
                return Err(PluginError::InputLimit);
            }
            let name = companion
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(PluginError::InvalidContext)?
                .to_owned();
            if members.len() >= MAX_MEMBER_FILES {
                return Err(PluginError::InputLimit);
            }
            members.insert(name, companion.clone());
        }
    } else {
        let rd = fs::read_dir(parent)?;
        for entry in rd {
            check(cancelled)?;
            let entry = entry?;
            let path = entry.path();
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            let ext_lower = ext.to_ascii_lowercase();
            if !matches!(ext_lower.as_str(), "ldb" | "sst" | "log") {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PluginError::UnsupportedInput);
            }
            if meta.len() > config.max_file_bytes {
                return Err(PluginError::InputLimit);
            }
            total_bytes = total_bytes
                .checked_add(meta.len())
                .ok_or(PluginError::InputLimit)?;
            if total_bytes > config.max_leveldb_total_bytes {
                return Err(PluginError::InputLimit);
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if members.len() >= MAX_MEMBER_FILES {
                break;
            }
            members.insert(name.to_owned(), path);
        }
    }

    Ok((members.into_values().collect(), total_bytes))
}

/// Parse a set of LevelDB `.ldb`/`.sst`/`.log` files into deduplicated entries.
/// Preserves the last non-empty value when a deletion tombstone arrives so callers
/// can recover deleted records with `deleted == true`.
pub fn parse_leveldb_members(
    members: &[PathBuf],
    max_file_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<LevelDbScan, PluginError> {
    check(cancelled)?;
    let mut collector = EntryCollector::default();
    let mut scan = LevelDbScan::default();

    for path in members {
        check(cancelled)?;
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::UnsupportedInput);
        }
        if meta.len() > max_file_bytes {
            return Err(PluginError::InputLimit);
        }
        let member_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("member")
            .to_owned();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        scan.bytes_read = scan.bytes_read.saturating_add(meta.len());
        match ext.as_str() {
            "log" => parse_log_file(
                path,
                &member_name,
                cancelled,
                &mut collector,
                &mut scan.warnings,
            )?,
            "ldb" | "sst" => parse_table_file(
                path,
                &member_name,
                cancelled,
                &mut collector,
                &mut scan.warnings,
            )?,
            _ => {}
        }
    }

    scan.entries = collector.finish();
    Ok(scan)
}

#[derive(Default)]
struct EntryCollector {
    entries: HashMap<Vec<u8>, LevelDbEntry>,
    memory_bytes: usize,
}

impl EntryCollector {
    fn insert(&mut self, mut entry: LevelDbEntry, warnings: &mut u64) {
        if entry.key.len() > MAX_KEY_BYTES || entry.value.len() > MAX_RECORD_BYTES {
            *warnings = warnings.saturating_add(1);
            return;
        }
        if let Some(existing) = self.entries.get_mut(&entry.key) {
            let incoming_order = (entry.sequence, entry.container.priority());
            let existing_order = (existing.sequence, existing.container.priority());
            if incoming_order > existing_order {
                // Newer record supersedes older one; if it's a tombstone with empty value,
                // retain the previous payload while marking `deleted = true`.
                if entry.deleted && entry.value.is_empty() && !existing.value.is_empty() {
                    existing.deleted = true;
                    existing.sequence = entry.sequence;
                    existing.container = entry.container;
                    existing.member_name = entry.member_name;
                    return;
                }
                let old_cost = entry_cost(existing);
                let new_cost = entry_cost(&entry);
                let next = self
                    .memory_bytes
                    .saturating_sub(old_cost)
                    .saturating_add(new_cost);
                if next > MAX_COLLECTED_BYTES {
                    *warnings = warnings.saturating_add(1);
                    return;
                }
                self.memory_bytes = next;
                *existing = entry;
            } else if existing.deleted && existing.value.is_empty() && !entry.value.is_empty() {
                // Older Put arrived after a newer Delete tombstone (e.g. .ldb parsed after .log):
                // attach the recovered payload while keeping `deleted = true`.
                let old_cost = entry_cost(existing);
                let added_cost = entry.value.len();
                let next = self.memory_bytes.saturating_add(added_cost);
                if next <= MAX_COLLECTED_BYTES {
                    self.memory_bytes = self
                        .memory_bytes
                        .saturating_sub(old_cost)
                        .saturating_add(old_cost.saturating_add(added_cost));
                    existing.value = entry.value;
                }
            }
            return;
        }
        let cost = entry_cost(&entry);
        if self.entries.len() >= MAX_COLLECTED_ENTRIES
            || self.memory_bytes.saturating_add(cost) > MAX_COLLECTED_BYTES
        {
            *warnings = warnings.saturating_add(1);
            return;
        }
        // Keep even empty tombstones briefly so an older Put in a later file can attach to it.
        self.memory_bytes = self.memory_bytes.saturating_add(cost);
        let key = std::mem::take(&mut entry.key);
        entry.key = key.clone();
        self.entries.insert(key, entry);
    }

    fn finish(self) -> Vec<LevelDbEntry> {
        let mut out: Vec<LevelDbEntry> = self
            .entries
            .into_values()
            .filter(|e| !e.value.is_empty())
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.sequence.cmp(&b.sequence)));
        out
    }
}

fn entry_cost(entry: &LevelDbEntry) -> usize {
    entry
        .key
        .len()
        .saturating_mul(2)
        .saturating_add(entry.value.len())
        .saturating_add(128)
}

fn parse_log_file(
    path: &Path,
    member_name: &str,
    cancelled: &AtomicBool,
    collector: &mut EntryCollector,
    warnings: &mut u64,
) -> Result<(), PluginError> {
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(path)?);
    let mut block = vec![0_u8; LOG_BLOCK_BYTES];
    let mut fragmented = Vec::new();
    let mut fragment_open = false;

    loop {
        check(cancelled)?;
        let mut read = 0_usize;
        while read < block.len() {
            let n = reader.read(&mut block[read..])?;
            if n == 0 {
                break;
            }
            read += n;
        }
        if read == 0 {
            break;
        }
        let mut cursor = 0_usize;
        while cursor + LOG_HEADER_BYTES <= read {
            check(cancelled)?;
            let checksum = u32::from_le_bytes(block[cursor..cursor + 4].try_into().unwrap());
            let length =
                u16::from_le_bytes(block[cursor + 4..cursor + 6].try_into().unwrap()) as usize;
            let record_type = block[cursor + 6];
            cursor += LOG_HEADER_BYTES;
            if checksum == 0 && length == 0 && record_type == 0 {
                break;
            }
            if cursor.saturating_add(length) > read {
                *warnings = warnings.saturating_add(1);
                break;
            }
            let fragment = &block[cursor..cursor + length];
            cursor += length;
            let actual = mask_crc32c(crc32c_parts(record_type, fragment));
            if actual != checksum {
                *warnings = warnings.saturating_add(1);
                fragmented.clear();
                fragment_open = false;
                continue;
            }
            match record_type {
                1 => {
                    fragmented.clear();
                    fragment_open = false;
                    parse_write_batch(fragment, member_name, collector, warnings);
                }
                2 => {
                    fragmented.clear();
                    if fragment.len() <= MAX_RECORD_BYTES {
                        fragmented.extend_from_slice(fragment);
                        fragment_open = true;
                    } else {
                        *warnings = warnings.saturating_add(1);
                        fragment_open = false;
                    }
                }
                3 => {
                    if fragment_open {
                        if fragmented.len().saturating_add(fragment.len()) <= MAX_RECORD_BYTES {
                            fragmented.extend_from_slice(fragment);
                        } else {
                            *warnings = warnings.saturating_add(1);
                            fragmented.clear();
                            fragment_open = false;
                        }
                    }
                }
                4 => {
                    if fragment_open {
                        if fragmented.len().saturating_add(fragment.len()) <= MAX_RECORD_BYTES {
                            fragmented.extend_from_slice(fragment);
                            parse_write_batch(&fragmented, member_name, collector, warnings);
                        } else {
                            *warnings = warnings.saturating_add(1);
                        }
                        fragmented.clear();
                        fragment_open = false;
                    }
                }
                _ => {
                    *warnings = warnings.saturating_add(1);
                    fragmented.clear();
                    fragment_open = false;
                }
            }
        }
    }
    Ok(())
}

fn parse_write_batch(
    data: &[u8],
    member_name: &str,
    collector: &mut EntryCollector,
    warnings: &mut u64,
) {
    if data.len() < 12 {
        *warnings = warnings.saturating_add(1);
        return;
    }
    let mut seq = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let count = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let mut cursor = 12_usize;

    for _ in 0..count {
        if cursor >= data.len() {
            *warnings = warnings.saturating_add(1);
            return;
        }
        let tag = data[cursor];
        cursor += 1;
        let Some(klen) = read_varint32(data, &mut cursor).map(|v| v as usize) else {
            *warnings = warnings.saturating_add(1);
            return;
        };
        if cursor.saturating_add(klen) > data.len() {
            *warnings = warnings.saturating_add(1);
            return;
        }
        let key = data[cursor..cursor + klen].to_vec();
        cursor += klen;

        match tag {
            0 => {
                collector.insert(
                    LevelDbEntry {
                        key,
                        value: Vec::new(),
                        deleted: true,
                        sequence: seq,
                        container: LevelDbContainer::Log,
                        member_name: member_name.to_owned(),
                    },
                    warnings,
                );
            }
            1 => {
                let Some(vlen) = read_varint32(data, &mut cursor).map(|v| v as usize) else {
                    *warnings = warnings.saturating_add(1);
                    return;
                };
                if cursor.saturating_add(vlen) > data.len() {
                    *warnings = warnings.saturating_add(1);
                    return;
                }
                let value = data[cursor..cursor + vlen].to_vec();
                cursor += vlen;
                collector.insert(
                    LevelDbEntry {
                        key,
                        value,
                        deleted: false,
                        sequence: seq,
                        container: LevelDbContainer::Log,
                        member_name: member_name.to_owned(),
                    },
                    warnings,
                );
            }
            _ => {
                *warnings = warnings.saturating_add(1);
                return;
            }
        }
        seq = seq.saturating_add(1);
    }
}

fn parse_table_file(
    path: &Path,
    member_name: &str,
    cancelled: &AtomicBool,
    collector: &mut EntryCollector,
    warnings: &mut u64,
) -> Result<(), PluginError> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len < TABLE_FOOTER_BYTES {
        *warnings = warnings.saturating_add(1);
        return Ok(());
    }
    file.seek(SeekFrom::Start(len - TABLE_FOOTER_BYTES))?;
    let mut footer = [0_u8; TABLE_FOOTER_BYTES as usize];
    file.read_exact(&mut footer)?;
    let magic = u64::from_le_bytes(footer[40..48].try_into().unwrap());
    if magic != TABLE_MAGIC {
        *warnings = warnings.saturating_add(1);
        return Ok(());
    }

    let mut fcursor = 0_usize;
    let Some(_meta_handle) = read_block_handle(&footer[..40], &mut fcursor) else {
        *warnings = warnings.saturating_add(1);
        return Ok(());
    };
    let Some((idx_offset, idx_size)) = read_block_handle(&footer[..40], &mut fcursor) else {
        *warnings = warnings.saturating_add(1);
        return Ok(());
    };

    let Ok(index_data) = read_table_block(&mut file, len, idx_offset, idx_size) else {
        *warnings = warnings.saturating_add(1);
        return Ok(());
    };
    let index_entries = decode_block_entries(&index_data, warnings);

    for entry in index_entries.into_iter().take(MAX_INDEX_ENTRIES) {
        check(cancelled)?;
        let mut hcursor = 0_usize;
        let Some((blk_offset, blk_size)) = read_block_handle(&entry.value, &mut hcursor) else {
            *warnings = warnings.saturating_add(1);
            continue;
        };
        let Ok(block_data) = read_table_block(&mut file, len, blk_offset, blk_size) else {
            *warnings = warnings.saturating_add(1);
            continue;
        };
        for kv in decode_block_entries(&block_data, warnings) {
            if kv.key.len() < 8 {
                *warnings = warnings.saturating_add(1);
                continue;
            }
            let split = kv.key.len() - 8;
            let user_key = kv.key[..split].to_vec();
            let trailer = u64::from_le_bytes(kv.key[split..].try_into().unwrap());
            let value_type = (trailer & 0xff) as u8;
            let sequence = trailer >> 8;
            let deleted = match value_type {
                0 => true,
                1 => false,
                _ => {
                    *warnings = warnings.saturating_add(1);
                    continue;
                }
            };
            collector.insert(
                LevelDbEntry {
                    key: user_key,
                    value: kv.value,
                    deleted,
                    sequence,
                    container: LevelDbContainer::Table,
                    member_name: member_name.to_owned(),
                },
                warnings,
            );
        }
    }
    Ok(())
}

fn read_table_block(
    file: &mut File,
    file_len: u64,
    offset: u64,
    size: u64,
) -> Result<Vec<u8>, &'static str> {
    if size as usize > MAX_BLOCK_BYTES {
        return Err("block exceeds maximum size");
    }
    let total = size.checked_add(5).ok_or("block overflow")?;
    let end = offset.checked_add(total).ok_or("block end overflow")?;
    if end > file_len {
        return Err("block exceeds file length");
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| "seek failed")?;
    let mut raw = vec![0_u8; total as usize];
    file.read_exact(&mut raw).map_err(|_| "read failed")?;
    let payload_len = size as usize;
    let payload = &raw[..payload_len];
    let compression = raw[payload_len];
    let expected_crc =
        u32::from_le_bytes(raw[payload_len + 1..payload_len + 5].try_into().unwrap());
    let actual_crc = mask_crc32c(crc32c_bytes(&raw[..payload_len + 1]));
    if actual_crc != expected_crc {
        return Err("block checksum mismatch");
    }
    match compression {
        0 => Ok(payload.to_vec()),
        1 => snappy_decompress(payload, MAX_BLOCK_BYTES).map_err(|_| "snappy decode failed"),
        _ => Err("unsupported compression"),
    }
}

struct BlockKv {
    key: Vec<u8>,
    value: Vec<u8>,
}

fn decode_block_entries(data: &[u8], warnings: &mut u64) -> Vec<BlockKv> {
    if data.len() < 4 {
        *warnings = warnings.saturating_add(1);
        return Vec::new();
    }
    let num_restarts = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap()) as usize;
    let Some(restart_bytes) = num_restarts.checked_mul(4).and_then(|v| v.checked_add(4)) else {
        *warnings = warnings.saturating_add(1);
        return Vec::new();
    };
    if restart_bytes > data.len() {
        *warnings = warnings.saturating_add(1);
        return Vec::new();
    }
    let entries_end = data.len() - restart_bytes;
    let mut cursor = 0_usize;
    let mut previous = Vec::<u8>::new();
    let mut out = Vec::new();

    while cursor < entries_end {
        let Some(shared) = read_varint32(&data[..entries_end], &mut cursor) else {
            break;
        };
        let Some(non_shared) = read_varint32(&data[..entries_end], &mut cursor) else {
            break;
        };
        let Some(value_len) = read_varint32(&data[..entries_end], &mut cursor) else {
            break;
        };
        let shared = shared as usize;
        let non_shared = non_shared as usize;
        let value_len = value_len as usize;
        if shared > previous.len()
            || non_shared > MAX_KEY_BYTES
            || cursor
                .checked_add(non_shared)
                .and_then(|v| v.checked_add(value_len))
                .is_none_or(|end| end > entries_end)
        {
            *warnings = warnings.saturating_add(1);
            break;
        }
        let mut key = previous[..shared].to_vec();
        key.extend_from_slice(&data[cursor..cursor + non_shared]);
        cursor += non_shared;
        let value = data[cursor..cursor + value_len].to_vec();
        cursor += value_len;
        previous = key.clone();
        out.push(BlockKv { key, value });
    }
    out
}

fn read_block_handle(data: &[u8], cursor: &mut usize) -> Option<(u64, u64)> {
    let offset = read_varint64(data, cursor)?;
    let size = read_varint64(data, cursor)?;
    Some((offset, size))
}

/// Pure-Rust bounded Snappy raw-block decompressor.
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
                    for i in 0..extra {
                        encoded |= (data[cursor + i] as usize) << (i * 8);
                    }
                    cursor += extra;
                    length = encoded.saturating_add(1);
                }
                if cursor.saturating_add(length) > data.len()
                    || output.len().saturating_add(length) > expected
                {
                    return Err("Snappy literal exceeds bounds".into());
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
        let b = output[output.len() - offset];
        output.push(b);
    }
    Ok(())
}

pub(crate) fn read_varint32(data: &[u8], cursor: &mut usize) -> Option<u32> {
    read_varint64(data, cursor).and_then(|v| u32::try_from(v).ok())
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

pub(crate) fn crc32c_bytes(data: &[u8]) -> u32 {
    !crc32c_update(!0_u32, data)
}

fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    let table = CRC32C_TABLE.get_or_init(make_crc32c_table);
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

static CRC32C_TABLE: OnceLock<[u32; 256]> = OnceLock::new();

fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    for (idx, slot) in table.iter_mut().enumerate() {
        let mut crc = idx as u32;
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

pub(crate) fn mask_crc32c(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xa282_ead8)
}

/// Decode a Chromium Local Storage LevelDB key (`_<origin>\x00\x01<key>` or `_<origin>\x00\x00<utf16le>`)
/// or return `(empty_origin, utf8_key)` for plain keys.
pub fn decode_local_storage_key(raw: &[u8]) -> (String, String) {
    if raw.starts_with(b"_") {
        if let Some(nul) = raw[1..].iter().position(|&b| b == 0) {
            let origin = String::from_utf8_lossy(&raw[1..1 + nul]).into_owned();
            let rest = &raw[1 + nul + 1..];
            let key = decode_chromium_string(rest)
                .unwrap_or_else(|| String::from_utf8_lossy(rest).into_owned());
            return (origin, key);
        }
    }
    (String::new(), String::from_utf8_lossy(raw).into_owned())
}

/// Decode a Chromium Local Storage string value (`0x01` + UTF-8/Latin-1, `0x00` + UTF-16LE, or raw UTF-8).
pub fn decode_chromium_string(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    match raw[0] {
        0x01 => {
            let payload = &raw[1..];
            if let Ok(s) = std::str::from_utf8(payload) {
                Some(s.to_owned())
            } else {
                Some(payload.iter().map(|&b| char::from(b)).collect())
            }
        }
        0x00 if raw.len() >= 3 && (raw.len() - 1).is_multiple_of(2) => decode_utf16le(&raw[1..]),
        _ => std::str::from_utf8(raw).ok().map(ToOwned::to_owned),
    }
}

fn decode_utf16le(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// Decode JSON or V8-serialized values from a Chromium LevelDB / IndexedDB / Local Storage entry.
pub fn decode_entry_json_values(raw: &[u8]) -> Vec<Value> {
    if raw.is_empty() {
        return Vec::new();
    }

    // 1. Direct UTF-8 JSON
    if let Ok(val) = serde_json::from_slice::<Value>(raw) {
        if matches!(val, Value::Object(_) | Value::Array(_)) {
            return vec![val];
        }
        if let Value::String(ref inner) = val {
            if let Ok(parsed) = serde_json::from_str::<Value>(inner) {
                if matches!(parsed, Value::Object(_) | Value::Array(_)) {
                    return vec![parsed];
                }
            }
        }
    }

    // 2. Chromium Local Storage `0x01` / `0x00` prefixed string containing JSON
    if let Some(decoded) = decode_chromium_string(raw) {
        let trimmed = decoded.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        {
            return vec![val];
        }
    }

    // 3. Chromium IndexedDB Blink/V8 header (`0xFF <ver>`) + optional Snappy wrapper (`0x01`)
    let max_prefix = raw.len().min(16);
    for offset in 0..max_prefix {
        if raw[offset] != 0xFF || offset + 1 >= raw.len() {
            continue;
        }
        let slice = &raw[offset..];
        if let Some(val) = decode_v8_value(slice) {
            let unpacked = unpack_nested_json_string(val);
            if matches!(unpacked, Value::Object(_) | Value::Array(_)) {
                return vec![unpacked];
            }
        }
        if slice.len() > 4 && slice[2] == 0x01
            && let Ok(decompressed) = snappy_decompress(&slice[3..], MAX_SNAPPY_VALUE_BYTES)
        {
            if let Ok(val) = serde_json::from_slice::<Value>(&decompressed) {
                if matches!(val, Value::Object(_) | Value::Array(_)) {
                    return vec![val];
                }
            }
            if let Some(val) = decode_v8_value(&decompressed) {
                let unpacked = unpack_nested_json_string(val);
                if matches!(unpacked, Value::Object(_) | Value::Array(_)) {
                    return vec![unpacked];
                }
            }
            let embedded = extract_embedded_json_values(&decompressed, MAX_EMBEDDED_JSON);
            if !embedded.is_empty() {
                return embedded;
            }
        }
    }

    // 4. Direct IndexedDB Snappy-prefixed value (`0x02 <snappy>`)
    if raw.len() > 3 && raw[0] == 0x02
        && let Ok(decompressed) = snappy_decompress(&raw[1..], MAX_SNAPPY_VALUE_BYTES)
    {
        if let Ok(val) = serde_json::from_slice::<Value>(&decompressed) {
            if matches!(val, Value::Object(_) | Value::Array(_)) {
                return vec![val];
            }
        }
        let embedded = extract_embedded_json_values(&decompressed, MAX_EMBEDDED_JSON);
        if !embedded.is_empty() {
            return embedded;
        }
    }

    // 5. Embedded UTF-8 balanced JSON objects/arrays inside binary framing
    extract_embedded_json_values(raw, MAX_EMBEDDED_JSON)
}

fn unpack_nested_json_string(val: Value) -> Value {
    if let Value::String(ref s) = val {
        let trimmed = s.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        {
            return parsed;
        }
    }
    val
}

/// Scan arbitrary bytes for up to `max_objects` balanced UTF-8 JSON objects or arrays.
pub fn extract_embedded_json_values(data: &[u8], max_objects: usize) -> Vec<Value> {
    let mut out = Vec::new();
    let mut i = 0_usize;
    while i < data.len() && out.len() < max_objects {
        let open = data[i];
        if open != b'{' && open != b'[' {
            i += 1;
            continue;
        }
        if let Some(end) = find_balanced_json_end(data, i) {
            let slice = &data[i..end];
            if slice.len() >= 2
                && let Ok(val) = serde_json::from_slice::<Value>(slice)
                && matches!(val, Value::Object(_) | Value::Array(_))
            {
                out.push(val);
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn find_balanced_json_end(data: &[u8], start: usize) -> Option<usize> {
    let mut stack: Vec<u8> = Vec::with_capacity(16);
    let mut in_string = false;
    let mut escaped = false;
    let limit = (start + 2 * 1024 * 1024).min(data.len());

    for (idx, &b) in data[start..limit].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                if stack.len() >= 64 {
                    return None;
                }
                stack.push(b'}');
            }
            b'[' => {
                if stack.len() >= 64 {
                    return None;
                }
                stack.push(b']');
            }
            b'}' | b']' => {
                if stack.pop() != Some(b) {
                    return None;
                }
                if stack.is_empty() {
                    return Some(start + idx + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Minimal bounded V8/Blink `SerializedScriptValue` decoder covering common JS primitives,
/// strings, arrays, and plain objects stored in Chromium IndexedDB.
fn decode_v8_value(data: &[u8]) -> Option<Value> {
    let mut cursor = 0_usize;
    if data.get(cursor).copied() != Some(0xFF) {
        return None;
    }
    cursor += 1;
    let _blink_ver = read_varint32(data, &mut cursor)?;
    // Optional second 0xFF <v8_ver> envelope
    if data.get(cursor).copied() == Some(0xFF) {
        cursor += 1;
        let _v8_ver = read_varint32(data, &mut cursor)?;
    }
    let mut nodes = 0_usize;
    v8_read_any(data, &mut cursor, 0, &mut nodes)
}

fn v8_read_any(data: &[u8], cursor: &mut usize, depth: usize, nodes: &mut usize) -> Option<Value> {
    if depth > MAX_V8_DEPTH || *nodes >= MAX_V8_NODES {
        return None;
    }
    *nodes += 1;
    while *cursor < data.len() && data[*cursor] == 0x00 {
        // V8 padding byte
        *cursor += 1;
    }
    let tag = *data.get(*cursor)?;
    *cursor += 1;
    match tag {
        b'_' | b'0' => Some(Value::Null),
        b'T' => Some(Value::Bool(true)),
        b'F' => Some(Value::Bool(false)),
        b'I' => {
            let zigzag = read_varint32(data, cursor)?;
            let signed = ((zigzag >> 1) as i32) ^ -((zigzag & 1) as i32);
            Some(Value::Number(Number::from(signed)))
        }
        b'U' => {
            let u = read_varint32(data, cursor)?;
            Some(Value::Number(Number::from(u)))
        }
        b'N' => {
            if *cursor + 8 > data.len() {
                return None;
            }
            let f = f64::from_le_bytes(data[*cursor..*cursor + 8].try_into().ok()?);
            *cursor += 8;
            Number::from_f64(f).map(Value::Number)
        }
        b'D' => {
            // JS Date: f64 milliseconds since Unix epoch
            if *cursor + 8 > data.len() {
                return None;
            }
            let ms = f64::from_le_bytes(data[*cursor..*cursor + 8].try_into().ok()?);
            *cursor += 8;
            Number::from_f64(ms).map(Value::Number)
        }
        b'"' => {
            // One-byte Latin-1 string
            let len = read_varint32(data, cursor)? as usize;
            if len > MAX_V8_STRING_BYTES || *cursor + len > data.len() {
                return None;
            }
            let bytes = &data[*cursor..*cursor + len];
            *cursor += len;
            let s = match std::str::from_utf8(bytes) {
                Ok(v) => v.to_owned(),
                Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
            };
            Some(Value::String(s))
        }
        b'S' => {
            // UTF-8 string
            let len = read_varint32(data, cursor)? as usize;
            if len > MAX_V8_STRING_BYTES || *cursor + len > data.len() {
                return None;
            }
            let s = String::from_utf8_lossy(&data[*cursor..*cursor + len]).into_owned();
            *cursor += len;
            Some(Value::String(s))
        }
        b'c' => {
            // Two-byte UTF-16LE string
            let byte_len = read_varint32(data, cursor)? as usize;
            if byte_len > MAX_V8_STRING_BYTES
                || !byte_len.is_multiple_of(2)
                || *cursor + byte_len > data.len()
            {
                return None;
            }
            let s = decode_utf16le(&data[*cursor..*cursor + byte_len])?;
            *cursor += byte_len;
            Some(Value::String(s))
        }
        b'o' => {
            // JSObject: pairs until '{' followed by property count varint
            let mut map = Map::new();
            while *cursor < data.len() {
                if data[*cursor] == b'{' {
                    *cursor += 1;
                    let _prop_count = read_varint32(data, cursor)?;
                    return Some(Value::Object(map));
                }
                let k = v8_read_any(data, cursor, depth + 1, nodes)?;
                let v = v8_read_any(data, cursor, depth + 1, nodes)?;
                let key_str = match k {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                map.insert(key_str, v);
            }
            None
        }
        b'A' => {
            // Dense JSArray: length varint, elements, then '$' + prop_count + length
            let len = read_varint32(data, cursor)? as usize;
            if len > 4_096 {
                return None;
            }
            let mut arr = Vec::with_capacity(len);
            for _ in 0..len {
                arr.push(v8_read_any(data, cursor, depth + 1, nodes)?);
            }
            while *cursor < data.len() {
                if data[*cursor] == b'$' {
                    *cursor += 1;
                    let _props = read_varint32(data, cursor)?;
                    let _end_len = read_varint32(data, cursor)?;
                    return Some(Value::Array(arr));
                }
                let _k = v8_read_any(data, cursor, depth + 1, nodes)?;
                let _v = v8_read_any(data, cursor, depth + 1, nodes)?;
            }
            Some(Value::Array(arr))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snappy_decompress_handles_literals_copies_and_bounds() {
        let encoded = [9, 8, b'a', b'b', b'c', 0x16, 3, 0];
        assert_eq!(snappy_decompress(&encoded, 64).unwrap(), b"abcabcabc");
        assert!(snappy_decompress(&encoded, 8).is_err());
    }

    #[test]
    fn decodes_chromium_local_storage_key_and_utf16_value() {
        let key = b"_https://discord.com\x00\x01SelectedChannelStore";
        let (origin, name) = decode_local_storage_key(key);
        assert_eq!(origin, "https://discord.com");
        assert_eq!(name, "SelectedChannelStore");

        let mut val = vec![0x00_u8];
        for u in "{\"a\":1}".encode_utf16() {
            val.extend_from_slice(&u.to_le_bytes());
        }
        let decoded = decode_entry_json_values(&val);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0]["a"], 1);
    }

    #[test]
    fn decodes_v8_object_payload() {
        // 0xFF 0x0F (Blink ver 15) 0xFF 0x0D (V8 ver 13) 'o' '"' 2 "ts" '"' 5 "123.4" '{' 1
        let payload = [
            0xFF, 0x0F, 0xFF, 0x0D, b'o', b'"', 2, b't', b's', b'"', 5, b'1', b'2', b'3', b'.',
            b'4', b'{', 1,
        ];
        let vals = decode_entry_json_values(&payload);
        assert_eq!(vals.len(), 1);
        assert_eq!(vals[0]["ts"], "123.4");
    }
}
