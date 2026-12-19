//! Chromium Simple Cache and Blockfile HTTP Cache parser for Discord Desktop (`Cache_Data/`).
//!
//! Supports:
//! - Standalone external cache files (`Cache_Data/f_*`): Chromium Simple Cache entries,
//!   raw gzip payloads, raw HTTP responses (plain or gzipped), direct JSON, and embedded gzip/JSON.
//! - Chromium Blockfile cache files (`Cache_Data/data_*` and `Cache_Data/index`): 256-byte
//!   `EntryStore` blocks resolving stream 0 (HTTP response headers) and stream 1 (HTTP response
//!   body, including external `f_XXXXXX` files and `data_1`/`data_2`/`data_3` blocks) with
//!   bounded `flate2` gzip decompression.
//!
//! Strictly rejects symlinks and non-regular files on primary and companion/sibling cache files.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use flate2::read::GzDecoder;
use serde_json::Value;

use crate::{
    InputMessage, ParseConfig, ParsedOutput, PluginError, check, discord,
    leveldb::extract_embedded_json_values,
    read_regular_file_bounded,
    time::{chromium_time_to_utc, parse_http_date_to_utc},
    validate_and_hash_file,
};

const SIMPLE_INITIAL_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;
const SIMPLE_FINAL_MAGIC: u64 = 0xf4fa_6f45_970d_41d8;
const SIMPLE_HEADER_SIZE: usize = 24;
const SIMPLE_EOF_SIZE: usize = 24;
const SIMPLE_FLAG_HAS_KEY_SHA256: u32 = 1 << 1;

const BLOCK_MAGIC: u32 = 0xc104_cac3;
const BLOCK_VERSION: u32 = 0x0002_0000;
const BLOCK_HEADER_SIZE: u64 = 8_192;
const ENTRY_STORE_SIZE: u64 = 256;
const ENTRY_KEY_OFFSET: usize = 96;
const MAX_BLOCKS: usize = (8_192 - 80) * 8;
const MAX_INTERNAL_KEY: usize = 4 * 256 - ENTRY_KEY_OFFSET - 1;
const MAX_KEY_BYTES: usize = 64 * 1024;
const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHE_COMPANIONS: usize = 512;

/// Entry point for Discord `Cache_Data/index`, `Cache_Data/data_*`, and `Cache_Data/f_*`.
pub fn parse_discord_cache_input(
    input: &InputMessage,
    basename_lower: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(ParsedOutput, u64, String), PluginError> {
    check(cancelled)?;

    if basename_lower.starts_with("f_") {
        let (bytes, sha) =
            read_regular_file_bounded(&input.staged_path, config.max_file_bytes, cancelled)?;
        let member = input
            .staged_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("f_cache");
        let mut out = ParsedOutput::default();
        parse_f_cache_bytes(&bytes, member, config, cancelled, &mut out)?;
        return Ok((out, bytes.len() as u64, sha));
    }

    if basename_lower.starts_with("data_") {
        let (bytes_read, sha) =
            validate_and_hash_file(&input.staged_path, config.max_file_bytes, cancelled)?;
        let companions = collect_cache_companions(input, config, cancelled)?;
        let mut out = ParsedOutput::default();
        let mut total_read = bytes_read;
        let mut resolved_externals = HashSet::new();
        parse_blockfile_path(
            &input.staged_path,
            &companions,
            config,
            cancelled,
            &mut total_read,
            &mut resolved_externals,
            &mut out,
        )?;
        return Ok((out, total_read, sha));
    }

    if basename_lower == "index" {
        let (bytes_read, sha) =
            validate_and_hash_file(&input.staged_path, config.max_file_bytes, cancelled)?;
        let companions = collect_cache_companions(input, config, cancelled)?;
        let mut out = ParsedOutput::default();
        let mut total_read = bytes_read;
        let mut resolved_externals = HashSet::new();

        // Parse blockfiles (`data_*`) first so EntryStore URLs resolve external `f_*` files with full URL context.
        for (name, path) in &companions {
            check(cancelled)?;
            if name.starts_with("data_") {
                parse_blockfile_path(
                    path,
                    &companions,
                    config,
                    cancelled,
                    &mut total_read,
                    &mut resolved_externals,
                    &mut out,
                )?;
            }
        }
        // Parse any remaining external `f_*` files not already consumed via EntryStore.
        for (name, path) in &companions {
            check(cancelled)?;
            if name.starts_with("f_") && !resolved_externals.contains(name) {
                let (bytes, _) = read_regular_file_bounded(path, config.max_file_bytes, cancelled)?;
                total_read = total_read.saturating_add(bytes.len() as u64);
                if total_read > config.max_leveldb_total_bytes {
                    return Err(PluginError::InputLimit);
                }
                parse_f_cache_bytes(&bytes, name, config, cancelled, &mut out)?;
            }
        }
        return Ok((out, total_read, sha));
    }

    Err(PluginError::UnsupportedInput)
}

/// Discover and validate sibling/companion Chromium cache files (`data_*`, `f_*`).
/// Strictly rejects symlinks and non-regular files.
fn collect_cache_companions(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<String, PathBuf>, PluginError> {
    let parent = input
        .staged_path
        .parent()
        .ok_or(PluginError::InvalidContext)?;
    let mut map = BTreeMap::new();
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
            let Some(name) = companion.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if !(lower.starts_with("data_") || lower.starts_with("f_")) {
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
            if map.len() >= MAX_CACHE_COMPANIONS {
                return Err(PluginError::InputLimit);
            }
            map.insert(lower, companion.clone());
        }
    } else {
        for entry in fs::read_dir(parent)? {
            check(cancelled)?;
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if !(lower.starts_with("data_") || lower.starts_with("f_")) {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PluginError::UnsupportedInput);
            }
            if meta.len() > config.max_file_bytes {
                continue;
            }
            total_bytes = total_bytes.saturating_add(meta.len());
            if total_bytes > config.max_leveldb_total_bytes || map.len() >= MAX_CACHE_COMPANIONS {
                break;
            }
            map.insert(lower, path);
        }
    }

    Ok(map)
}

/// Parse a standalone Chromium cache external file (`f_*`) or Simple Cache entry.
fn parse_f_cache_bytes(
    bytes: &[u8],
    member_name: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    if bytes.is_empty() {
        return Ok(());
    }

    // 1. Chromium Simple Cache entry (`SIMPLE_INITIAL_MAGIC`)
    if bytes.len() >= SIMPLE_HEADER_SIZE + SIMPLE_EOF_SIZE
        && u64::from_le_bytes(bytes[0..8].try_into().unwrap()) == SIMPLE_INITIAL_MAGIC
    {
        if parse_simple_cache_entry(bytes, member_name, config, cancelled, out)? {
            return Ok(());
        }
    }

    // 2. Direct gzip stream (`0x1f 0x8b`)
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        if let Ok(decompressed) = gunzip_bounded(bytes, MAX_DECOMPRESSED_BYTES) {
            return parse_http_or_json_body(
                &decompressed,
                None,
                None,
                member_name,
                "discord_cache_gzip",
                config,
                cancelled,
                out,
            );
        }
        out.warnings = out.warnings.saturating_add(1);
        return Ok(());
    }

    // 3. Raw HTTP response (`HTTP/1.` or `HTTP/2`)
    if bytes.starts_with(b"HTTP/1.") || bytes.starts_with(b"HTTP/2") {
        return parse_raw_http_response(
            bytes,
            None,
            None,
            member_name,
            "discord_cache_http",
            config,
            cancelled,
            out,
        );
    }

    // 4. Direct JSON body
    let trimmed = trim_ascii_start(bytes);
    if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        if let Ok(val) = serde_json::from_slice::<Value>(trimmed) {
            return discord::extract_discord_api_json(
                &val,
                None,
                None,
                Some(member_name),
                "discord_cache_json",
                false,
                config.max_records,
                cancelled,
                out,
            );
        }
    }

    // 5. Embedded gzip stream (e.g., Chromium HttpResponseInfo pickle header + gzipped body)
    let search_end = bytes.len().min(8_192);
    if let Some(gz_pos) = find_gzip_header(&bytes[..search_end]) {
        if let Ok(decompressed) = gunzip_bounded(&bytes[gz_pos..], MAX_DECOMPRESSED_BYTES) {
            return parse_http_or_json_body(
                &decompressed,
                None,
                None,
                member_name,
                "discord_cache_gzip",
                config,
                cancelled,
                out,
            );
        }
    }

    // 6. Embedded JSON fallback
    for val in extract_embedded_json_values(bytes, 16) {
        check(cancelled)?;
        discord::extract_discord_api_json(
            &val,
            None,
            None,
            Some(member_name),
            "discord_cache_embedded_json",
            false,
            config.max_records,
            cancelled,
            out,
        )?;
    }
    Ok(())
}

/// Parse a Chromium Simple Cache entry (`SimpleFileHeader` + key + stream 1 body + EOF1 + stream 0 metadata + EOF0).
fn parse_simple_cache_entry(
    bytes: &[u8],
    member_name: &str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<bool, PluginError> {
    if bytes.len() < SIMPLE_HEADER_SIZE + SIMPLE_EOF_SIZE {
        return Ok(false);
    }
    let key_length = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    if key_length == 0 || key_length > MAX_KEY_BYTES {
        return Ok(false);
    }
    let key_end = match SIMPLE_HEADER_SIZE.checked_add(key_length) {
        Some(v) if v + SIMPLE_EOF_SIZE <= bytes.len() => v,
        _ => return Ok(false),
    };
    let key_str = String::from_utf8_lossy(&bytes[SIMPLE_HEADER_SIZE..key_end]);
    let cache_url = extract_url_from_cache_key(&key_str);

    let eof0_start = bytes.len() - SIMPLE_EOF_SIZE;
    let eof0 = &bytes[eof0_start..];
    if u64::from_le_bytes(eof0[0..8].try_into().unwrap()) != SIMPLE_FINAL_MAGIC {
        return Ok(false);
    }
    let eof0_flags = u32::from_le_bytes(eof0[8..12].try_into().unwrap());
    let stream0_size = u32::from_le_bytes(eof0[16..20].try_into().unwrap()) as usize;
    let key_sha_size = if eof0_flags & SIMPLE_FLAG_HAS_KEY_SHA256 != 0 {
        32
    } else {
        0
    };

    let Some(stream0_end) = eof0_start.checked_sub(key_sha_size) else {
        return Ok(false);
    };
    let Some(stream0_start) = stream0_end.checked_sub(stream0_size) else {
        return Ok(false);
    };
    if stream0_start < key_end + SIMPLE_EOF_SIZE {
        return Ok(false);
    }
    let eof1_start = stream0_start - SIMPLE_EOF_SIZE;
    if u64::from_le_bytes(bytes[eof1_start..eof1_start + 8].try_into().unwrap())
        != SIMPLE_FINAL_MAGIC
    {
        return Ok(false);
    }

    let stream0 = &bytes[stream0_start..stream0_end];
    let stream1 = &bytes[key_end..eof1_start];

    let (is_gzip, date_ts) = inspect_http_metadata_bytes(stream0);
    let body_owned: Vec<u8>;
    let body_slice = if is_gzip || (stream1.len() >= 2 && stream1[0] == 0x1f && stream1[1] == 0x8b) {
        match gunzip_bounded(stream1, MAX_DECOMPRESSED_BYTES) {
            Ok(d) => {
                body_owned = d;
                &body_owned[..]
            }
            Err(_) => {
                out.warnings = out.warnings.saturating_add(1);
                return Ok(true);
            }
        }
    } else {
        stream1
    };

    parse_http_or_json_body(
        body_slice,
        cache_url.as_deref(),
        date_ts.as_deref(),
        member_name,
        "discord_chromium_simple_cache",
        config,
        cancelled,
        out,
    )?;
    Ok(true)
}

/// Parse a Chromium Blockfile (`data_*`).
#[allow(clippy::too_many_arguments)]
fn parse_blockfile_path(
    path: &Path,
    companions: &BTreeMap<String, PathBuf>,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    total_read: &mut u64,
    resolved_externals: &mut HashSet<String>,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    let size = meta.len();
    if size > config.max_file_bytes {
        return Err(PluginError::InputLimit);
    }
    if size < BLOCK_HEADER_SIZE {
        out.warnings = out.warnings.saturating_add(1);
        return Ok(());
    }

    let member_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data_blockfile");

    let mut file = File::open(path)?;
    let mut header = vec![0_u8; BLOCK_HEADER_SIZE as usize];
    file.read_exact(&mut header)?;

    let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
    let version = u32::from_le_bytes(header[4..8].try_into().unwrap());
    if magic != BLOCK_MAGIC || version != BLOCK_VERSION {
        out.warnings = out.warnings.saturating_add(1);
        return Ok(());
    }
    let entry_size = i32::from_le_bytes(header[12..16].try_into().unwrap());
    let max_entries = i32::from_le_bytes(header[20..24].try_into().unwrap());
    if entry_size <= 0 || max_entries <= 0 || max_entries as usize > MAX_BLOCKS {
        out.warnings = out.warnings.saturating_add(1);
        return Ok(());
    }

    let allocation_map = &header[80..BLOCK_HEADER_SIZE as usize];

    if entry_size as u64 == ENTRY_STORE_SIZE {
        // 256-byte EntryStore blocks (`data_1`)
        let available = ((size - BLOCK_HEADER_SIZE) / ENTRY_STORE_SIZE) as usize;
        let block_count = available.min(max_entries as usize).min(MAX_BLOCKS);
        let mut consumed = HashSet::new();

        for block_index in 0..block_count {
            check(cancelled)?;
            if consumed.contains(&block_index) || !allocation_bit(allocation_map, block_index) {
                continue;
            }
            let offset = BLOCK_HEADER_SIZE + block_index as u64 * ENTRY_STORE_SIZE;
            let mut first = [0_u8; ENTRY_STORE_SIZE as usize];
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut first)?;

            let state = i32::from_le_bytes(first[20..24].try_into().unwrap());
            let key_length = i32::from_le_bytes(first[32..36].try_into().unwrap());
            let long_key = u32::from_le_bytes(first[36..40].try_into().unwrap());
            if state != 0 || key_length <= 0 || key_length as usize > MAX_INTERNAL_KEY || long_key != 0 {
                continue;
            }
            let key_length = key_length as usize;
            let needed_bytes = ENTRY_KEY_OFFSET + key_length + 1;
            let needed_blocks = needed_bytes.div_ceil(ENTRY_STORE_SIZE as usize);
            if block_index + needed_blocks > block_count
                || (0..needed_blocks).any(|d| !allocation_bit(allocation_map, block_index + d))
            {
                continue;
            }
            let mut entry_bytes = vec![0_u8; needed_blocks * ENTRY_STORE_SIZE as usize];
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut entry_bytes)?;
            for d in 0..needed_blocks {
                consumed.insert(block_index + d);
            }
            if entry_bytes.get(ENTRY_KEY_OFFSET + key_length).copied() != Some(0) {
                continue;
            }
            let key_str = String::from_utf8_lossy(&entry_bytes[ENTRY_KEY_OFFSET..ENTRY_KEY_OFFSET + key_length]);
            let Some(url) = extract_url_from_cache_key(&key_str) else {
                continue;
            };
            if !is_discord_api_url(&url) {
                continue;
            }

            let raw_creation_time = u64::from_le_bytes(first[24..32].try_into().unwrap());
            let creation_ts = chromium_time_to_utc(raw_creation_time);
            let data_size_0 = i32::from_le_bytes(first[40..44].try_into().unwrap());
            let data_size_1 = i32::from_le_bytes(first[44..48].try_into().unwrap());
            let data_addr_0 = u32::from_le_bytes(first[56..60].try_into().unwrap());
            let data_addr_1 = u32::from_le_bytes(first[60..64].try_into().unwrap());
            if data_size_1 <= 0 || data_addr_1 == 0 {
                continue;
            }

            let stream0_bytes = if data_size_0 > 0 && data_addr_0 != 0 {
                read_cache_addr(
                    data_addr_0,
                    data_size_0 as usize,
                    companions,
                    config,
                    cancelled,
                    total_read,
                    resolved_externals,
                )
                .ok()
                .flatten()
            } else {
                None
            };
            let (is_gzip, header_date) = stream0_bytes
                .as_deref()
                .map(inspect_http_metadata_bytes)
                .unwrap_or((false, None));

            let Some(stream1_bytes) = read_cache_addr(
                data_addr_1,
                data_size_1 as usize,
                companions,
                config,
                cancelled,
                total_read,
                resolved_externals,
            )?
            else {
                continue;
            };

            let body_owned: Vec<u8>;
            let body_slice =
                if is_gzip || (stream1_bytes.len() >= 2 && stream1_bytes[0] == 0x1f && stream1_bytes[1] == 0x8b) {
                    match gunzip_bounded(&stream1_bytes, MAX_DECOMPRESSED_BYTES) {
                        Ok(d) => {
                            body_owned = d;
                            &body_owned[..]
                        }
                        Err(_) => {
                            out.warnings = out.warnings.saturating_add(1);
                            continue;
                        }
                    }
                } else {
                    &stream1_bytes[..]
                };

            let fallback_ts = header_date.or(creation_ts);
            parse_http_or_json_body(
                body_slice,
                Some(&url),
                fallback_ts.as_deref(),
                member_name,
                "discord_chromium_blockfile_cache",
                config,
                cancelled,
                out,
            )?;
        }
    } else if matches!(entry_size, 1024 | 4096) {
        // Data blockfile (`data_2` / `data_3`) passed standalone: scan allocated blocks for gzipped/plain Discord API JSON.
        let block_size = entry_size as usize;
        let available = ((size - BLOCK_HEADER_SIZE) / block_size as u64) as usize;
        let block_count = available.min(max_entries as usize).min(MAX_BLOCKS);
        let mut buf = vec![0_u8; block_size];

        for block_index in 0..block_count {
            check(cancelled)?;
            if !allocation_bit(allocation_map, block_index) {
                continue;
            }
            let offset = BLOCK_HEADER_SIZE + block_index as u64 * block_size as u64;
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut buf)?;

            if buf.len() >= 3 && buf[0] == 0x1f && buf[1] == 0x8b && buf[2] == 0x08 {
                // Up to 4 contiguous allocated blocks may hold a single stream.
                let mut combined = buf.clone();
                for extra in 1..4 {
                    if block_index + extra < block_count
                        && allocation_bit(allocation_map, block_index + extra)
                    {
                        let mut next = vec![0_u8; block_size];
                        if file.read_exact(&mut next).is_ok() {
                            combined.extend_from_slice(&next);
                        }
                    } else {
                        break;
                    }
                }
                if let Ok(decompressed) = gunzip_bounded(&combined, MAX_DECOMPRESSED_BYTES) {
                    parse_http_or_json_body(
                        &decompressed,
                        None,
                        None,
                        member_name,
                        "discord_chromium_blockfile_data",
                        config,
                        cancelled,
                        out,
                    )?;
                }
            } else {
                let trimmed = trim_ascii_start(&buf);
                if (trimmed.starts_with(b"{") || trimmed.starts_with(b"["))
                    && let Ok(val) = serde_json::from_slice::<Value>(trimmed)
                {
                    discord::extract_discord_api_json(
                        &val,
                        None,
                        None,
                        Some(member_name),
                        "discord_chromium_blockfile_data",
                        false,
                        config.max_records,
                        cancelled,
                        out,
                    )?;
                }
            }
        }
    }

    Ok(())
}

/// Resolve a Chromium Blockfile `CacheAddr` to its underlying bytes in an external `f_XXXXXX`
/// or blockfile `data_N` companion.
#[allow(clippy::too_many_arguments)]
fn read_cache_addr(
    addr: u32,
    expected_len: usize,
    companions: &BTreeMap<String, PathBuf>,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    total_read: &mut u64,
    resolved_externals: &mut HashSet<String>,
) -> Result<Option<Vec<u8>>, PluginError> {
    if (addr & 0x8000_0000) == 0 || expected_len == 0 || expected_len as u64 > config.max_file_bytes {
        return Ok(None);
    }
    let file_type = (addr >> 28) & 0x7;
    if file_type == 0 {
        // External file `f_XXXXXX`
        let file_num = addr & 0x0fff_ffff;
        let name = format!("f_{file_num:06x}");
        let Some(path) = companions.get(&name) else {
            return Ok(None);
        };
        let (bytes, _) = read_regular_file_bounded(path, config.max_file_bytes, cancelled)?;
        *total_read = total_read.saturating_add(bytes.len() as u64);
        if *total_read > config.max_leveldb_total_bytes {
            return Err(PluginError::InputLimit);
        }
        resolved_externals.insert(name);
        let take = expected_len.min(bytes.len());
        return Ok(Some(bytes[..take].to_vec()));
    }

    let block_size: u64 = match file_type {
        1 => 36,
        2 => 256,
        3 => 1_024,
        4 => 4_096,
        _ => return Ok(None),
    };
    let num_blocks = (((addr >> 24) & 0x3) + 1) as u64;
    let file_num = (addr >> 16) & 0xff;
    let start_block = (addr & 0xffff) as u64;
    let name = format!("data_{file_num}");
    let Some(path) = companions.get(&name) else {
        return Ok(None);
    };
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    let offset = BLOCK_HEADER_SIZE + start_block * block_size;
    let max_span = num_blocks * block_size;
    let to_read = (expected_len as u64).min(max_span);
    if offset.saturating_add(to_read) > meta.len() {
        return Ok(None);
    }
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0_u8; to_read as usize];
    f.read_exact(&mut buf)?;
    *total_read = total_read.saturating_add(to_read);
    if *total_read > config.max_leveldb_total_bytes {
        return Err(PluginError::InputLimit);
    }
    Ok(Some(buf))
}

#[allow(clippy::too_many_arguments)]
fn parse_http_or_json_body(
    bytes: &[u8],
    cache_url: Option<&str>,
    fallback_timestamp: Option<&str>,
    member_name: &str,
    storage_format: &'static str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    if bytes.starts_with(b"HTTP/1.") || bytes.starts_with(b"HTTP/2") {
        return parse_raw_http_response(
            bytes,
            cache_url,
            fallback_timestamp,
            member_name,
            storage_format,
            config,
            cancelled,
            out,
        );
    }
    let trimmed = trim_ascii_start(bytes);
    if let Ok(val) = serde_json::from_slice::<Value>(trimmed) {
        return discord::extract_discord_api_json(
            &val,
            cache_url,
            fallback_timestamp,
            Some(member_name),
            storage_format,
            false,
            config.max_records,
            cancelled,
            out,
        );
    }
    for val in extract_embedded_json_values(bytes, 16) {
        check(cancelled)?;
        discord::extract_discord_api_json(
            &val,
            cache_url,
            fallback_timestamp,
            Some(member_name),
            storage_format,
            false,
            config.max_records,
            cancelled,
            out,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_raw_http_response(
    bytes: &[u8],
    cache_url: Option<&str>,
    fallback_timestamp: Option<&str>,
    member_name: &str,
    storage_format: &'static str,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let (header_bytes, body_raw) = if let Some(pos) = find_subslice(bytes, b"\r\n\r\n") {
        (&bytes[..pos], &bytes[pos + 4..])
    } else if let Some(pos) = find_subslice(bytes, b"\n\n") {
        (&bytes[..pos], &bytes[pos + 2..])
    } else {
        return Ok(());
    };

    let header_str = String::from_utf8_lossy(header_bytes);
    let mut is_gzip = false;
    let mut is_chunked = false;
    let mut date_ts: Option<String> = None;
    let mut header_url: Option<String> = None;

    for line in header_str.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trim = value.trim();
            match name_lower.as_str() {
                "content-encoding" if val_trim.to_ascii_lowercase().contains("gzip") => {
                    is_gzip = true;
                }
                "transfer-encoding" if val_trim.to_ascii_lowercase().contains("chunked") => {
                    is_chunked = true;
                }
                "date" => {
                    date_ts = parse_http_date_to_utc(val_trim);
                }
                "content-location" | "x-request-url" => {
                    if val_trim.starts_with("http://") || val_trim.starts_with("https://") {
                        header_url = Some(val_trim.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    let dechunked: Vec<u8>;
    let body_after_chunk = if is_chunked {
        dechunked = decode_chunked_body(body_raw, MAX_DECOMPRESSED_BYTES);
        &dechunked[..]
    } else {
        body_raw
    };

    let decompressed: Vec<u8>;
    let final_body = if is_gzip
        || (body_after_chunk.len() >= 2
            && body_after_chunk[0] == 0x1f
            && body_after_chunk[1] == 0x8b)
    {
        match gunzip_bounded(body_after_chunk, MAX_DECOMPRESSED_BYTES) {
            Ok(d) => {
                decompressed = d;
                &decompressed[..]
            }
            Err(_) => {
                out.warnings = out.warnings.saturating_add(1);
                return Ok(());
            }
        }
    } else {
        body_after_chunk
    };

    let effective_url = cache_url.or(header_url.as_deref());
    let effective_ts = date_ts.as_deref().or(fallback_timestamp);
    let trimmed = trim_ascii_start(final_body);
    if let Ok(val) = serde_json::from_slice::<Value>(trimmed) {
        return discord::extract_discord_api_json(
            &val,
            effective_url,
            effective_ts,
            Some(member_name),
            storage_format,
            false,
            config.max_records,
            cancelled,
            out,
        );
    }
    Ok(())
}

/// Inspect Chromium stream-0 `HttpResponseInfo` binary metadata for `Content-Encoding: gzip`
/// and `Date:` header (headers are stored as NUL-separated ASCII strings inside the pickle).
fn inspect_http_metadata_bytes(stream0: &[u8]) -> (bool, Option<String>) {
    let mut is_gzip = false;
    let mut date_ts = None;
    for part in stream0.split(|&b| b == 0 || b == b'\r' || b == b'\n') {
        if let Ok(s) = std::str::from_utf8(part) {
            let lower = s.to_ascii_lowercase();
            if lower.starts_with("content-encoding:") && lower.contains("gzip") {
                is_gzip = true;
            } else if lower.starts_with("date:") {
                if let Some((_, val)) = s.split_once(':') {
                    date_ts = parse_http_date_to_utc(val.trim());
                }
            }
        }
    }
    (is_gzip, date_ts)
}

/// Bounded gzip decompression protecting against decompression bombs.
pub fn gunzip_bounded(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, std::io::Error> {
    let decoder = GzDecoder::new(input);
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "gzip stream exceeded bounded limit",
        ));
    }
    Ok(out)
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cursor = 0_usize;
    while cursor < raw.len() && out.len() < max_bytes {
        let Some(crlf) = find_subslice(&raw[cursor..], b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[cursor..cursor + crlf]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        cursor += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let end = cursor.saturating_add(chunk_len).min(raw.len());
        let remaining = max_bytes.saturating_sub(out.len());
        let take = (end - cursor).min(remaining);
        out.extend_from_slice(&raw[cursor..cursor + take]);
        cursor = end;
        if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
        }
    }
    out
}

fn extract_url_from_cache_key(key: &str) -> Option<String> {
    // Chromium cache keys may be plain URLs or double-keyed: `1/0/_dk_https://discord.com https://discord.com https://discord.com/api/v9/...`
    let mut last_url = None;
    for token in key.split_whitespace() {
        let cleaned = token.trim_start_matches("_dk_");
        if cleaned.starts_with("https://") || cleaned.starts_with("http://") {
            last_url = Some(cleaned.to_owned());
        }
    }
    last_url
}

fn is_discord_api_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    (lower.contains("discord.com/api/") || lower.contains("discordapp.com/api/"))
        || lower.contains("/api/v9/")
        || lower.contains("/api/v10/")
        || lower.contains("/api/v8/")
}

fn allocation_bit(bitmap: &[u8], index: usize) -> bool {
    let word_offset = (index / 32) * 4;
    let Some(word) = bitmap.get(word_offset..word_offset + 4) else {
        return false;
    };
    let value = u32::from_le_bytes(word.try_into().unwrap());
    value & (1_u32 << (index % 32)) != 0
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_gzip_header(data: &[u8]) -> Option<usize> {
    data.windows(3).position(|w| w == [0x1f, 0x8b, 0x08])
}

fn trim_ascii_start(bytes: &[u8]) -> &[u8] {
    let idx = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    &bytes[idx..]
}
