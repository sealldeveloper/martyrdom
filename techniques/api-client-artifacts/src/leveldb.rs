//! Pure-Rust bounded LevelDB (`.log` and `.ldb`/`.sst`) reader with bounded Snappy decompression
//! for Postman Chromium IndexedDB directories.

use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{OnceLock, atomic::AtomicBool},
};

use crate::{InputMessage, ParseConfig, PluginError, check};

const LOG_BLOCK_BYTES: usize = 32 * 1024;
const LOG_HEADER_BYTES: usize = 7;
const TABLE_FOOTER_BYTES: u64 = 48;
const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const MAX_KEY_BYTES: usize = 64 * 1024;
const MAX_BLOCK_BYTES: usize = 8 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
const MAX_MEMBER_FILES: usize = 512;
const MAX_INDEX_ENTRIES: usize = 100_000;
const MAX_COLLECTED_ENTRIES: usize = 100_000;
const MAX_COLLECTED_BYTES: usize = 64 * 1024 * 1024;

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
/// Never follows symlinks.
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
            if !meta.is_file() || meta.file_type().is_symlink() {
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
        // Fallback: inspect sibling `.ldb`/`.sst`/`.log` regular files in the same directory.
        let rd = fs::read_dir(parent)?;
        for entry in rd {
            check(cancelled)?;
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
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

/// Parse a set of LevelDB `.ldb`/`.sst`/`.log` files into deduplicated live key-value entries.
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
        if !meta.is_file() || meta.file_type().is_symlink() {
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
    fn insert(&mut self, entry: LevelDbEntry, warnings: &mut u64) {
        if entry.key.len() > MAX_KEY_BYTES || entry.value.len() > MAX_RECORD_BYTES {
            *warnings = warnings.saturating_add(1);
            return;
        }
        let cost = entry
            .key
            .len()
            .saturating_mul(2)
            .saturating_add(entry.value.len())
            .saturating_add(128);
        if let Some(existing) = self.entries.get(&entry.key) {
            if (entry.sequence, entry.container.priority())
                <= (existing.sequence, existing.container.priority())
            {
                return;
            }
            let old_cost = existing
                .key
                .len()
                .saturating_mul(2)
                .saturating_add(existing.value.len())
                .saturating_add(128);
            let next = self
                .memory_bytes
                .saturating_sub(old_cost)
                .saturating_add(cost);
            if next > MAX_COLLECTED_BYTES {
                *warnings = warnings.saturating_add(1);
                return;
            }
            self.memory_bytes = next;
            self.entries.insert(entry.key.clone(), entry);
            return;
        }
        if self.entries.len() >= MAX_COLLECTED_ENTRIES
            || self.memory_bytes.saturating_add(cost) > MAX_COLLECTED_BYTES
        {
            *warnings = warnings.saturating_add(1);
            return;
        }
        self.memory_bytes = self.memory_bytes.saturating_add(cost);
        self.entries.insert(entry.key.clone(), entry);
    }

    fn finish(self) -> Vec<LevelDbEntry> {
        let mut out: Vec<LevelDbEntry> = self
            .entries
            .into_values()
            .filter(|e| !e.deleted)
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.sequence.cmp(&b.sequence)));
        out
    }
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
                    // FULL
                    fragmented.clear();
                    fragment_open = false;
                    parse_write_batch(fragment, member_name, collector, warnings);
                }
                2 => {
                    // FIRST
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
                    // MIDDLE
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
                    // LAST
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
    let num_restarts =
        u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap()) as usize;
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

fn read_varint32(data: &[u8], cursor: &mut usize) -> Option<u32> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snappy_decompress_handles_literals_copies_and_bounds() {
        // "abcabcabc": uncompressed len 9, literal "abc", COPY_2 offset=3 len=6
        let encoded = [9, 8, b'a', b'b', b'c', 0x16, 3, 0];
        assert_eq!(snappy_decompress(&encoded, 64).unwrap(), b"abcabcabc");
        assert!(snappy_decompress(&encoded, 8).is_err());
    }

    #[test]
    fn crc32c_standard_vector() {
        assert_eq!(crc32c_bytes(b"123456789"), 0xe306_9283);
    }
}
