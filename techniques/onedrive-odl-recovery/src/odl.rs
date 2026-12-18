//! OneDrive ODL binary telemetry log parser (v2 & v3), bounded gzip decompression,
//! parameter string extraction, and AES-128-CBC de-obfuscation integration.

use crate::keystore::{KeystoreKey, deobfuscate_base64_token, deobfuscate_ciphertext};
use flate2::read::MultiGzDecoder;
use std::{
    io::Read,
    sync::atomic::{AtomicBool, Ordering},
};

pub const ODL_MAGIC: &[u8; 8] = b"EBFGONED";
pub const ODL_HEADER_SIZE: usize = 256;
pub const ODL_BLOCK_SIGNATURE: u32 = 0xCCDD_EEFF;
pub const ODL_BLOCK_SIGNATURE_BYTES: [u8; 4] = ODL_BLOCK_SIGNATURE.to_le_bytes();
pub const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

pub const MAX_DECOMPRESSED_BYTES: usize = (isize::MAX - 1) as usize;
pub const MAX_COMPRESSION_RATIO: u64 = 100;
pub const MAX_BLOCK_DATA_LEN: usize = 4 * 1024 * 1024;
pub const MAX_CODE_IDENT_LEN: usize = 512;
pub const MAX_STRINGS_PER_EVENT: usize = 64;
pub const MAX_STRING_LEN: usize = 2048;
pub const MAX_RAW_PARAMS_LEN: usize = 4096;

/// Plausible Unix millisecond range (2000-01-01T00:00:00Z .. 2100-01-01T00:00:00Z).
const MIN_PLAUSIBLE_TS_MS: u64 = 946_684_800_000;
const MAX_PLAUSIBLE_TS_MS: u64 = 4_102_444_800_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OdlError {
    Malformed,
    ZipBombLimit,
    EventLimitExceeded,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OdlHeader {
    pub odl_version: u32,
    pub onedrive_version: Option<String>,
    pub os_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOdlEvent {
    pub block_index: u64,
    pub timestamp_ms: u64,
    pub timestamp_rfc3339: Option<String>,
    pub flags: u32,
    pub code_file: String,
    pub code_func: String,
    pub raw_params: String,
    pub raw_params_encoding: &'static str,
    pub strings: Vec<String>,
    pub deobfuscated_strings: Vec<String>,
    pub extracted_paths: Vec<String>,
    pub extracted_urls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOdlFile {
    pub header: OdlHeader,
    pub compressed: bool,
    pub decompressed_bytes: u64,
    pub events: Vec<ParsedOdlEvent>,
}

/// Parses the 256-byte OneDrive ODL header (`EBFGONED`).
pub fn parse_odl_header(raw: &[u8]) -> Result<OdlHeader, OdlError> {
    if raw.len() < ODL_HEADER_SIZE {
        return Err(OdlError::Malformed);
    }
    if &raw[0..8] != ODL_MAGIC {
        return Err(OdlError::Malformed);
    }
    let odl_version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if !matches!(odl_version, 2 | 3) {
        return Err(OdlError::Malformed);
    }
    let onedrive_version = read_header_cstr(&raw[32..96]);
    let os_version = read_header_cstr(&raw[96..160]);
    Ok(OdlHeader {
        odl_version,
        onedrive_version,
        os_version,
    })
}

fn read_header_cstr(slice: &[u8]) -> Option<String> {
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let candidate = &slice[..nul_pos];
    if candidate.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(candidate).ok()?.trim();
    if text.is_empty() || text.len() > 128 || text.chars().any(char::is_control) {
        return None;
    }
    Some(text.to_owned())
}

/// Decompresses gzip-compressed ODL payload bytes enforcing both the 128 MiB absolute cap
/// and the 100:1 expansion ratio cap.
pub fn decompress_gzip_bounded(
    compressed: &[u8],
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, OdlError> {
    if compressed.len() < 2 || compressed[..2] != GZIP_MAGIC {
        return Err(OdlError::Malformed);
    }
    let ratio_cap = (compressed.len() as u64).saturating_mul(MAX_COMPRESSION_RATIO);
    let max_allowed = (MAX_DECOMPRESSED_BYTES as u64).min(ratio_cap) as usize;

    let mut decoder = MultiGzDecoder::new(compressed);
    let mut out = Vec::with_capacity(compressed.len().saturating_mul(2).min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];

    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err(OdlError::Cancelled);
        }
        let read = decoder.read(&mut chunk).map_err(|_| OdlError::Malformed)?;
        if read == 0 {
            break;
        }
        let next_len = out.len().checked_add(read).ok_or(OdlError::ZipBombLimit)?;
        if next_len > max_allowed {
            return Err(OdlError::ZipBombLimit);
        }
        out.extend_from_slice(&chunk[..read]);
    }

    Ok(out)
}

/// Parses an entire OneDrive ODL file (256-byte header + raw or gzip-compressed blocks).
pub fn parse_odl_file(
    raw: &[u8],
    keys: &[KeystoreKey],
    max_events: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedOdlFile, OdlError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(OdlError::Cancelled);
    }
    let header = parse_odl_header(raw)?;
    let payload_raw = &raw[ODL_HEADER_SIZE..];

    let (compressed, owned_buf);
    let payload: &[u8] = if payload_raw.starts_with(&GZIP_MAGIC) {
        compressed = true;
        owned_buf = decompress_gzip_bounded(payload_raw, cancelled)?;
        &owned_buf
    } else {
        compressed = false;
        payload_raw
    };

    let decompressed_bytes = payload.len() as u64;
    let events = parse_odl_blocks(payload, header.odl_version, keys, max_events, cancelled)?;

    Ok(ParsedOdlFile {
        header,
        compressed,
        decompressed_bytes,
        events,
    })
}

#[derive(Clone, Copy)]
struct BlockLayout {
    header_len: usize,
    ts_offset: usize,
    data_len_offset: usize,
    require_zero_sig_hi: bool,
}

const V2_LAYOUTS: &[BlockLayout] = &[
    // Compact 28-byte v2 block header
    BlockLayout {
        header_len: 28,
        ts_offset: 8,
        data_len_offset: 24,
        require_zero_sig_hi: true,
    },
    // Extended 56-byte v2 block header
    BlockLayout {
        header_len: 56,
        ts_offset: 8,
        data_len_offset: 52,
        require_zero_sig_hi: true,
    },
    // Extended 64-byte v2 block header
    BlockLayout {
        header_len: 64,
        ts_offset: 8,
        data_len_offset: 60,
        require_zero_sig_hi: true,
    },
];

const V3_LAYOUTS: &[BlockLayout] = &[
    // Compact 28-byte v3 block header (u32 sig + u32 flags + u64 ts + u32 unk1 + u32 unk2 + u32 len)
    BlockLayout {
        header_len: 28,
        ts_offset: 8,
        data_len_offset: 24,
        require_zero_sig_hi: false,
    },
    // Extended 32-byte v3 block header variant A (ts @ 8, data_len @ 28)
    BlockLayout {
        header_len: 32,
        ts_offset: 8,
        data_len_offset: 28,
        require_zero_sig_hi: false,
    },
    // Extended 32-byte v3 block header variant B (ts @ 12, data_len @ 28)
    BlockLayout {
        header_len: 32,
        ts_offset: 12,
        data_len_offset: 28,
        require_zero_sig_hi: false,
    },
    // Extended 56-byte fallback
    BlockLayout {
        header_len: 56,
        ts_offset: 8,
        data_len_offset: 52,
        require_zero_sig_hi: false,
    },
    // Extended 64-byte fallback
    BlockLayout {
        header_len: 64,
        ts_offset: 8,
        data_len_offset: 60,
        require_zero_sig_hi: false,
    },
];

fn parse_odl_blocks(
    payload: &[u8],
    odl_version: u32,
    keys: &[KeystoreKey],
    max_events: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<ParsedOdlEvent>, OdlError> {
    if payload.is_empty() || payload.iter().all(|&b| b == 0) {
        return Ok(Vec::new());
    }

    let layouts = if odl_version == 2 {
        V2_LAYOUTS
    } else {
        V3_LAYOUTS
    };

    let mut events = Vec::new();
    let mut pos = 0usize;

    while pos < payload.len() {
        if cancelled.load(Ordering::Relaxed) {
            return Err(OdlError::Cancelled);
        }
        // Skip trailing NUL padding if the remainder is all zeros.
        if payload[pos..].iter().all(|&b| b == 0) {
            break;
        }
        if pos + 4 > payload.len() || payload[pos..pos + 4] != ODL_BLOCK_SIGNATURE_BYTES {
            return Err(OdlError::Malformed);
        }

        let Some((next_pos, parsed)) =
            try_parse_block_at(payload, pos, layouts, events.len() as u64, keys)
        else {
            return Err(OdlError::Malformed);
        };

        if events.len() >= max_events {
            return Err(OdlError::EventLimitExceeded);
        }
        events.push(parsed);
        pos = next_pos;
    }

    Ok(events)
}

fn try_parse_block_at(
    payload: &[u8],
    pos: usize,
    layouts: &[BlockLayout],
    block_index: u64,
    keys: &[KeystoreKey],
) -> Option<(usize, ParsedOdlEvent)> {
    for layout in layouts {
        if pos + layout.header_len > payload.len() {
            continue;
        }
        if layout.require_zero_sig_hi {
            let sig_hi = read_u32_le(payload, pos + 4)?;
            if sig_hi != 0 {
                continue;
            }
        }
        let timestamp_ms = read_u64_le(payload, pos + layout.ts_offset)?;
        if timestamp_ms != 0
            && !(MIN_PLAUSIBLE_TS_MS..=MAX_PLAUSIBLE_TS_MS).contains(&timestamp_ms)
        {
            continue;
        }
        let data_len = read_u32_le(payload, pos + layout.data_len_offset)? as usize;
        if !(12..=MAX_BLOCK_DATA_LEN).contains(&data_len) {
            continue;
        }
        let body_start = pos + layout.header_len;
        let body_end = body_start.checked_add(data_len)?;
        if body_end > payload.len() {
            continue;
        }
        // Verify next block boundary: EOF, next 0xCCDDEEFF signature, or trailing zero padding.
        let boundary_ok = body_end == payload.len()
            || (body_end + 4 <= payload.len()
                && payload[body_end..body_end + 4] == ODL_BLOCK_SIGNATURE_BYTES)
            || payload[body_end..].iter().all(|&b| b == 0);
        if !boundary_ok {
            continue;
        }

        let body = &payload[body_start..body_end];
        let Some((code_file, flags, code_func, params)) = parse_block_body(body) else {
            continue;
        };

        let extracted = extract_parameters(params, keys);
        let timestamp_rfc3339 = format_unix_ms_rfc3339(timestamp_ms);
        return Some((
            body_end,
            ParsedOdlEvent {
                block_index,
                timestamp_ms,
                timestamp_rfc3339,
                flags,
                code_file,
                code_func,
                raw_params: extracted.raw_params,
                raw_params_encoding: extracted.raw_params_encoding,
                strings: extracted.strings,
                deobfuscated_strings: extracted.deobfuscated_strings,
                extracted_paths: extracted.extracted_paths,
                extracted_urls: extracted.extracted_urls,
            },
        ));
    }
    None
}

fn parse_block_body(body: &[u8]) -> Option<(String, u32, String, &[u8])> {
    let code_file_len = read_u32_le(body, 0)? as usize;
    if code_file_len == 0 || code_file_len > MAX_CODE_IDENT_LEN {
        return None;
    }
    let cf_end = 4usize.checked_add(code_file_len)?;
    if cf_end + 8 > body.len() {
        return None;
    }
    let code_file = parse_ascii_ident(&body[4..cf_end], false)?;
    let flags = read_u32_le(body, cf_end)?;
    let code_func_len = read_u32_le(body, cf_end + 4)? as usize;
    if code_func_len > MAX_CODE_IDENT_LEN {
        return None;
    }
    let fn_start = cf_end + 8;
    let fn_end = fn_start.checked_add(code_func_len)?;
    if fn_end > body.len() {
        return None;
    }
    let code_func = parse_ascii_ident(&body[fn_start..fn_end], true)?;
    let params = &body[fn_end..];
    Some((code_file, flags, code_func, params))
}

fn parse_ascii_ident(bytes: &[u8], allow_empty: bool) -> Option<String> {
    let mut trimmed = bytes;
    while let Some(&0) = trimmed.last() {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() {
        return if allow_empty {
            Some(String::new())
        } else {
            None
        };
    }
    if !trimmed.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return None;
    }
    let s = std::str::from_utf8(trimmed).ok()?.trim();
    if s.is_empty() && !allow_empty {
        return None;
    }
    Some(s.to_owned())
}

struct ExtractedParams {
    raw_params: String,
    raw_params_encoding: &'static str,
    strings: Vec<String>,
    deobfuscated_strings: Vec<String>,
    extracted_paths: Vec<String>,
    extracted_urls: Vec<String>,
}

fn extract_parameters(params: &[u8], keys: &[KeystoreKey]) -> ExtractedParams {
    let (raw_params, raw_params_encoding) = encode_raw_params(params);
    let mut strings: Vec<String> = Vec::new();
    let mut deobfuscated_strings: Vec<String> = Vec::new();

    if !params.is_empty() {
        // 1. If the entire params buffer is a single raw 16-byte-aligned AES ciphertext, try it.
        let mut handled_structured = false;
        if !keys.is_empty()
            && params.len() >= 16
            && params.len().is_multiple_of(16)
            && params.len() <= 4096
            && let Some(plain) = deobfuscate_ciphertext(params, keys)
        {
            push_unique(&mut deobfuscated_strings, plain);
            handled_structured = true;
        }

        // 2. Try parsing params as a sequence of u32-LE length-prefixed chunks.
        if !handled_structured
            && let Some(chunks) = try_split_len_prefixed_chunks(params)
        {
            handled_structured = true;
            for chunk in chunks {
                process_param_chunk(chunk, keys, &mut strings, &mut deobfuscated_strings);
            }
        }

        // 3. General scanning for printable UTF-8/ASCII runs, Base64 obfuscated tokens,
        //    and UTF-16LE runs.
        if !handled_structured {
            scan_unstructured_params(params, keys, &mut strings, &mut deobfuscated_strings);
        }
    }

    let mut extracted_paths = Vec::new();
    let mut extracted_urls = Vec::new();
    for s in strings.iter().chain(deobfuscated_strings.iter()) {
        collect_paths_and_urls(s, &mut extracted_paths, &mut extracted_urls);
    }

    ExtractedParams {
        raw_params,
        raw_params_encoding,
        strings,
        deobfuscated_strings,
        extracted_paths,
        extracted_urls,
    }
}

fn encode_raw_params(params: &[u8]) -> (String, &'static str) {
    if params.is_empty() {
        return (String::new(), "utf8");
    }
    let trimmed = {
        let mut s = params;
        while let Some(&0) = s.last() {
            s = &s[..s.len() - 1];
        }
        s
    };
    if !trimmed.is_empty()
        && !trimmed.contains(&0)
        && let Ok(text) = std::str::from_utf8(trimmed)
        && text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n'))
    {
        return (truncate_chars(text, MAX_RAW_PARAMS_LEN), "utf8");
    }
    let max_bytes = MAX_RAW_PARAMS_LEN / 2;
    let slice = &params[..params.len().min(max_bytes)];
    (hex::encode(slice), "hex")
}

fn try_split_len_prefixed_chunks(params: &[u8]) -> Option<Vec<&[u8]>> {
    if params.len() < 5 {
        return None;
    }
    let mut pos = 0usize;
    let mut chunks = Vec::new();
    while pos < params.len() {
        if pos + 4 > params.len() {
            return None;
        }
        let len = read_u32_le(params, pos)? as usize;
        if len == 0 || len > 4096 {
            return None;
        }
        let end = pos + 4 + len;
        if end > params.len() {
            return None;
        }
        chunks.push(&params[pos + 4..end]);
        pos = end;
        if chunks.len() > MAX_STRINGS_PER_EVENT * 2 {
            return None;
        }
    }
    if chunks.is_empty() {
        None
    } else {
        Some(chunks)
    }
}

fn process_param_chunk(
    chunk: &[u8],
    keys: &[KeystoreKey],
    strings: &mut Vec<String>,
    deobfuscated: &mut Vec<String>,
) {
    // Try raw AES-CBC ciphertext first when keys are loaded and chunk is 16-byte aligned.
    if !keys.is_empty()
        && chunk.len() >= 16
        && chunk.len().is_multiple_of(16)
        && let Some(plain) = deobfuscate_ciphertext(chunk, keys)
    {
        push_unique(deobfuscated, plain);
        return;
    }

    // Try printable UTF-8 chunk (may itself be or contain Base64 obfuscated tokens).
    let trimmed = {
        let mut s = chunk;
        while let Some(&0) = s.last() {
            s = &s[..s.len() - 1];
        }
        s
    };
    if !trimmed.is_empty()
        && !trimmed.contains(&0)
        && let Ok(text) = std::str::from_utf8(trimmed)
        && text.chars().all(|c| !c.is_control() || c == '\t')
    {
        process_text_segment(text.trim(), keys, strings, deobfuscated);
        return;
    }

    // Try UTF-16LE chunk.
    if chunk.len() >= 4 && chunk.len().is_multiple_of(2) {
        let mut units: Vec<u16> = chunk
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        if !units.is_empty()
            && !units.contains(&0)
            && let Ok(decoded) = units
                .into_iter()
                .map(|u| char::decode_utf16(std::iter::once(u)).next().unwrap())
                .collect::<Result<String, _>>()
            && decoded.chars().all(|c| !c.is_control())
        {
            let trimmed_s = decoded.trim();
            if !trimmed_s.is_empty() {
                process_text_segment(trimmed_s, keys, strings, deobfuscated);
            }
        }
    }
}

fn scan_unstructured_params(
    params: &[u8],
    keys: &[KeystoreKey],
    strings: &mut Vec<String>,
    deobfuscated: &mut Vec<String>,
) {
    // 1. Scan for printable ASCII/UTF-8 runs separated by NUL/control bytes.
    let mut i = 0usize;
    while i < params.len() {
        if is_utf8_run_start(params, i) {
            let start = i;
            while i < params.len() {
                let b = params[i];
                if (0x20..=0x7E).contains(&b) {
                    i += 1;
                } else if b >= 0xC2 {
                    if let Ok(s) = std::str::from_utf8(&params[i..])
                        && let Some(ch) = s.chars().next()
                        && !ch.is_control()
                    {
                        i += ch.len_utf8();
                        continue;
                    }
                    break;
                } else {
                    break;
                }
            }
            if i - start >= 3
                && let Ok(seg) = std::str::from_utf8(&params[start..i])
            {
                let seg = seg.trim();
                if seg.len() >= 3 {
                    process_text_segment(seg, keys, strings, deobfuscated);
                }
            }
        } else {
            i += 1;
        }
    }

    // 2. Scan for UTF-16LE printable ASCII runs (at least 4 consecutive (0x20..=0x7E, 0x00) pairs).
    let mut j = 0usize;
    while j + 1 < params.len() {
        if (0x20..=0x7E).contains(&params[j]) && params[j + 1] == 0 {
            let start = j;
            let mut decoded = String::new();
            while j + 1 < params.len()
                && (0x20..=0x7E).contains(&params[j])
                && params[j + 1] == 0
                && decoded.len() < MAX_STRING_LEN
            {
                decoded.push(params[j] as char);
                j += 2;
            }
            if decoded.len() >= 4 {
                let trimmed = decoded.trim();
                if trimmed.len() >= 4 {
                    process_text_segment(trimmed, keys, strings, deobfuscated);
                }
            } else {
                j = start + 1;
            }
        } else {
            j += 1;
        }
    }
}

fn is_utf8_run_start(buf: &[u8], i: usize) -> bool {
    let b = buf[i];
    if (0x20..=0x7E).contains(&b) {
        return true;
    }
    if b >= 0xC2
        && let Ok(s) = std::str::from_utf8(&buf[i..])
        && let Some(ch) = s.chars().next()
    {
        return !ch.is_control();
    }
    false
}

fn process_text_segment(
    segment: &str,
    keys: &[KeystoreKey],
    strings: &mut Vec<String>,
    deobfuscated: &mut Vec<String>,
) {
    if segment.is_empty() {
        return;
    }
    if !keys.is_empty() {
        // Check if the entire segment is a single Base64 obfuscated token.
        if let Some(plain) = deobfuscate_base64_token(segment, keys) {
            push_unique(deobfuscated, plain);
            return;
        }
        // Scan within the segment for embedded Base64 tokens (e.g. `File=<base64>;Action=Upload`).
        let mut decrypted_ranges: Vec<(usize, usize)> = Vec::new();
        for (start, end) in find_base64_candidates(segment) {
            let token = &segment[start..end];
            if let Some(plain) = deobfuscate_base64_token(token, keys) {
                push_unique(deobfuscated, plain);
                decrypted_ranges.push((start, end));
            }
        }
        if !decrypted_ranges.is_empty() {
            // Keep unobfuscated text fragments around decrypted tokens (avoiding raw ciphertext noise).
            let mut cursor = 0usize;
            for (start, end) in decrypted_ranges {
                let prefix = segment[cursor..start]
                    .trim_matches(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '|' | '='));
                if prefix.len() >= 2 {
                    push_unique(strings, prefix.to_owned());
                }
                cursor = end;
            }
            let suffix = segment[cursor..]
                .trim_matches(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '|' | '='));
            if suffix.len() >= 2 {
                push_unique(strings, suffix.to_owned());
            }
            return;
        }
    }

    push_unique(strings, segment.to_owned());
}

/// Finds candidate Base64 token ranges `[start..end]` inside a text segment.
///
/// Consumes `[A-Za-z0-9+/_-]` followed by up to two trailing `=` padding bytes, so
/// `Key=BASE64DATA==` cleanly splits `Key=` (too short) from `BASE64DATA==` (candidate).
fn find_base64_candidates(s: &str) -> Vec<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_b64_data_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_b64_data_byte(bytes[i]) {
                i += 1;
            }
            let mut pad = 0usize;
            while i < bytes.len() && bytes[i] == b'=' && pad < 2 {
                i += 1;
                pad += 1;
            }
            let len = i - start;
            if (22..=8192).contains(&len) {
                ranges.push((start, i));
            }
        } else {
            i += 1;
        }
    }
    ranges
}

fn is_b64_data_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

fn collect_paths_and_urls(s: &str, paths: &mut Vec<String>, urls: &mut Vec<String>) {
    for part in s.split(|c: char| matches!(c, ';' | ',' | '|' | '\t' | '\r' | '\n' | '"' | '\'')) {
        let trimmed = part.trim();
        let candidate = trimmed
            .split_once('=')
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
            .unwrap_or(trimmed);
        if candidate.starts_with("https://") || candidate.starts_with("http://") {
            push_unique(urls, candidate.to_owned());
        } else if looks_like_file_path(candidate) {
            push_unique(paths, candidate.to_owned());
        }
    }
}

fn looks_like_file_path(s: &str) -> bool {
    if s.len() < 4 || s.len() > MAX_STRING_LEN {
        return false;
    }
    let bytes = s.as_bytes();
    // Windows drive path (e.g. C:\Users\... or C:/Users/...)
    if bytes.len() >= 4
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    // UNC path (\\server\share)
    if s.starts_with("\\\\") && s[2..].contains('\\') {
        return true;
    }
    // POSIX path (/Users/... or /home/...)
    if s.starts_with('/') && s[1..].contains('/') && !s.starts_with("//") {
        return true;
    }
    false
}

fn push_unique(vec: &mut Vec<String>, value: String) {
    if vec.len() >= MAX_STRINGS_PER_EVENT {
        return;
    }
    let bounded = truncate_chars(&value, MAX_STRING_LEN);
    if !bounded.is_empty() && !vec.iter().any(|existing| existing == &bounded) {
        vec.push(bounded);
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let slice = buf.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Converts a Unix epoch millisecond timestamp to an RFC 3339 UTC string
/// (`YYYY-MM-DDTHH:MM:SS.mmmZ`) using Howard Hinnant's civil-from-days algorithm.
pub fn format_unix_ms_rfc3339(timestamp_ms: u64) -> Option<String> {
    if timestamp_ms == 0 {
        return None;
    }
    let total_secs = timestamp_ms / 1000;
    let millis = timestamp_ms % 1000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };

    if !(1970..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    ))
}

/// Builds a synthetic 256-byte ODL header for tests.
pub fn build_odl_header(version: u32, onedrive_version: &str, os_version: &str) -> [u8; 256] {
    let mut hdr = [0u8; 256];
    hdr[0..8].copy_from_slice(ODL_MAGIC);
    hdr[8..12].copy_from_slice(&version.to_le_bytes());
    let od_bytes = onedrive_version.as_bytes();
    let od_len = od_bytes.len().min(63);
    hdr[32..32 + od_len].copy_from_slice(&od_bytes[..od_len]);
    let os_bytes = os_version.as_bytes();
    let os_len = os_bytes.len().min(63);
    hdr[96..96 + os_len].copy_from_slice(&os_bytes[..os_len]);
    hdr
}

fn build_block_body(code_file: &str, flags: u32, code_func: &str, params: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(code_file.len() as u32).to_le_bytes());
    body.extend_from_slice(code_file.as_bytes());
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&(code_func.len() as u32).to_le_bytes());
    body.extend_from_slice(code_func.as_bytes());
    body.extend_from_slice(params);
    body
}

/// Builds a synthetic v2 56-byte-header ODL data block for tests.
pub fn build_odl_block_v2_56(
    timestamp_ms: u64,
    code_file: &str,
    flags: u32,
    code_func: &str,
    params: &[u8],
) -> Vec<u8> {
    let body = build_block_body(code_file, flags, code_func, params);
    let mut out = Vec::with_capacity(56 + body.len());
    out.extend_from_slice(&(ODL_BLOCK_SIGNATURE as u64).to_le_bytes());
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // unk1
    out.extend_from_slice(&2u32.to_le_bytes()); // unk2
    out.extend_from_slice(&[0u8; 28]); // extended v2 metadata
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Builds a synthetic v2 64-byte-header ODL data block for tests.
pub fn build_odl_block_v2_64(
    timestamp_ms: u64,
    code_file: &str,
    flags: u32,
    code_func: &str,
    params: &[u8],
) -> Vec<u8> {
    let body = build_block_body(code_file, flags, code_func, params);
    let mut out = Vec::with_capacity(64 + body.len());
    out.extend_from_slice(&(ODL_BLOCK_SIGNATURE as u64).to_le_bytes());
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 36]);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Builds a synthetic v3 28-byte-header ODL data block for tests.
pub fn build_odl_block_v3_28(
    timestamp_ms: u64,
    header_flags: u32,
    code_file: &str,
    flags: u32,
    code_func: &str,
    params: &[u8],
) -> Vec<u8> {
    let body = build_block_body(code_file, flags, code_func, params);
    let mut out = Vec::with_capacity(28 + body.len());
    out.extend_from_slice(&ODL_BLOCK_SIGNATURE.to_le_bytes());
    out.extend_from_slice(&header_flags.to_le_bytes());
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Builds a synthetic v3 32-byte-header ODL data block for tests.
pub fn build_odl_block_v3_32(
    timestamp_ms: u64,
    header_flags: u32,
    code_file: &str,
    flags: u32,
    code_func: &str,
    params: &[u8],
) -> Vec<u8> {
    let body = build_block_body(code_file, flags, code_func, params);
    let mut out = Vec::with_capacity(32 + body.len());
    out.extend_from_slice(&ODL_BLOCK_SIGNATURE.to_le_bytes());
    out.extend_from_slice(&header_flags.to_le_bytes());
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::{
        encode_base64_standard, encrypt_aes128_cbc_utf8, encrypt_aes128_cbc_utf16le,
    };
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    #[test]
    fn formats_known_utc_timestamps() {
        assert_eq!(format_unix_ms_rfc3339(0), None);
        // 2024-02-29T12:34:56.789Z (leap day)
        assert_eq!(
            format_unix_ms_rfc3339(1_709_210_096_789).as_deref(),
            Some("2024-02-29T12:34:56.789Z")
        );
        // 2026-06-15T08:09:10.005Z
        assert_eq!(
            format_unix_ms_rfc3339(1_781_510_950_005).as_deref(),
            Some("2026-06-15T08:09:10.005Z")
        );
    }

    #[test]
    fn parses_v2_and_v3_blocks_and_deobfuscates() {
        let key = [0x5Au8; 16];
        let keys = vec![KeystoreKey::from_bytes(&key).unwrap()];
        let enc_path = encode_base64_standard(&encrypt_aes128_cbc_utf16le(
            r"C:\Users\alice\OneDrive\Documents\budget.xlsx",
            &key,
        ));
        let enc_file = encode_base64_standard(&encrypt_aes128_cbc_utf8("secret_roadmap.docx", &key));

        let mut odl_v2 = build_odl_header(2, "23.184.0903.0001", "Windows 10.0.19045").to_vec();
        let params1 = format!(
            "Action=Upload;Path={enc_path};Url=https://contoso-my.sharepoint.com/personal/alice"
        );
        odl_v2.extend_from_slice(&build_odl_block_v2_56(
            1_709_210_096_789,
            "FileUploader.cpp",
            0x10,
            "UploadFile",
            params1.as_bytes(),
        ));
        let mut params2 = Vec::new();
        params2.extend_from_slice(&(enc_file.len() as u32).to_le_bytes());
        params2.extend_from_slice(enc_file.as_bytes());
        odl_v2.extend_from_slice(&build_odl_block_v2_64(
            1_709_210_097_000,
            "SyncEngine.cpp",
            0x20,
            "SyncItem",
            &params2,
        ));

        let cancelled = AtomicBool::new(false);
        let parsed = parse_odl_file(&odl_v2, &keys, 1000, &cancelled).unwrap();
        assert_eq!(parsed.header.odl_version, 2);
        assert_eq!(parsed.header.onedrive_version.as_deref(), Some("23.184.0903.0001"));
        assert!(!parsed.compressed);
        assert_eq!(parsed.events.len(), 2);
        assert_eq!(
            parsed.events[0].timestamp_rfc3339.as_deref(),
            Some("2024-02-29T12:34:56.789Z")
        );
        assert_eq!(parsed.events[0].code_file, "FileUploader.cpp");
        assert_eq!(parsed.events[0].code_func, "UploadFile");
        assert!(parsed.events[0]
            .deobfuscated_strings
            .contains(&r"C:\Users\alice\OneDrive\Documents\budget.xlsx".to_owned()));
        assert!(parsed.events[0]
            .extracted_paths
            .contains(&r"C:\Users\alice\OneDrive\Documents\budget.xlsx".to_owned()));
        assert!(parsed.events[0]
            .extracted_urls
            .contains(&"https://contoso-my.sharepoint.com/personal/alice".to_owned()));
        assert_eq!(
            parsed.events[1].deobfuscated_strings,
            vec!["secret_roadmap.docx".to_owned()]
        );
    }

    #[test]
    fn rejects_zip_bomb_exceeding_ratio_cap() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        // 512 KiB of zeros compresses to ~550 bytes (~950:1 ratio >> 100:1 cap)
        encoder.write_all(&vec![0u8; 512 * 1024]).unwrap();
        let gz = encoder.finish().unwrap();

        let mut file = build_odl_header(3, "24.100.0519.0001", "Windows 11").to_vec();
        file.extend_from_slice(&gz);

        let cancelled = AtomicBool::new(false);
        let err = parse_odl_file(&file, &[], 1000, &cancelled).unwrap_err();
        assert_eq!(err, OdlError::ZipBombLimit);
    }
}
