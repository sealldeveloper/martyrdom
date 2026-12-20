//! Windows 11 Notepad `TabState/*.bin` binary parser.

use serde::Serialize;

use crate::{PluginError, time::filetime_to_rfc3339};

/// Maximum UTF-8 bytes retained for `content_text`.
pub const MAX_CONTENT_TEXT_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 bytes retained for a single unsaved chunk addition.
pub const MAX_CHUNK_TEXT_BYTES: usize = 4 * 1024;
/// Maximum number of unsaved chunks collected per tab state file.
pub const MAX_UNSAVED_CHUNKS: usize = 2048;

const NP_MAGIC: &[u8; 2] = b"NP";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnsavedChunk {
    pub cursor_position: u64,
    pub deletion_count: u64,
    pub addition_count: u64,
    pub added_text: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabIdentity {
    pub tab_guid: Option<String>,
    pub state_kind: &'static str,
    pub copy_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTabState {
    pub sequence_byte: u8,
    pub is_saved_file: bool,
    pub file_path: Option<String>,
    pub encoding: Option<String>,
    pub line_ending: Option<String>,
    pub saved_file_size: Option<u64>,
    pub saved_sha256: Option<String>,
    pub last_write_filetime: Option<u64>,
    pub last_write_timestamp: Option<String>,
    pub cursor_start: u64,
    pub cursor_end: u64,
    pub content_text: String,
    pub content_length: u64,
    pub content_truncated: bool,
    pub unsaved_chunks: Vec<UnsavedChunk>,
    pub unsaved_chunks_truncated: bool,
    pub warnings: u64,
}

/// Extract `tab_guid`, `state_kind` (`"primary"` or `"saved_copy"`), and optional `copy_index`
/// from a TabState path such as `<GUID>.bin`, `<GUID>.0.bin`, or `<GUID>.1.bin`.
pub fn classify_tab_filename(source_path: &str) -> TabIdentity {
    let basename = source_path
        .rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or("");

    let lower = basename.to_ascii_lowercase();
    let Some(without_bin) = lower.strip_suffix(".bin") else {
        return TabIdentity {
            tab_guid: None,
            state_kind: "primary",
            copy_index: None,
        };
    };

    // Preserve original casing length slice from basename.
    let stem = &basename[..basename.len() - 4];

    if let Some((prefix, suffix)) = stem.rsplit_once('.')
        && !prefix.is_empty()
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && let Ok(copy_idx) = suffix.parse::<u32>()
    {
        return TabIdentity {
            tab_guid: normalize_guid_or_stem(prefix),
            state_kind: "saved_copy",
            copy_index: Some(copy_idx),
        };
    }

    let _ = without_bin;
    TabIdentity {
        tab_guid: normalize_guid_or_stem(stem),
        state_kind: "primary",
        copy_index: None,
    }
}

fn normalize_guid_or_stem(stem: &str) -> Option<String> {
    if stem.is_empty() {
        return None;
    }
    let trimmed = stem.trim_matches(|c| c == '{' || c == '}');
    if looks_like_guid(trimmed) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        Some(stem.to_owned())
    }
}

fn looks_like_guid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (idx, b) in s.bytes().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn read_uleb128(data: &[u8], offset: &mut usize) -> Result<u64, PluginError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        let byte = *data
            .get(*offset)
            .ok_or(PluginError::Malformed("truncated ULEB128 integer"))?;
        *offset += 1;
        let low = u64::from(byte & 0x7F);
        if shift == 63 && low > 1 {
            return Err(PluginError::Malformed("ULEB128 integer overflow"));
        }
        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(PluginError::Malformed("overlong ULEB128 integer"))
}

fn read_utf16le_units(
    data: &[u8],
    offset: &mut usize,
    code_units: u64,
) -> Result<String, PluginError> {
    let byte_len = usize::try_from(code_units)
        .ok()
        .and_then(|n| n.checked_mul(2))
        .ok_or(PluginError::Malformed("UTF-16LE string length overflow"))?;
    let end = offset
        .checked_add(byte_len)
        .ok_or(PluginError::Malformed("UTF-16LE string offset overflow"))?;
    let slice = data
        .get(*offset..end)
        .ok_or(PluginError::Malformed("truncated UTF-16LE buffer"))?;
    *offset = end;

    let mut units = Vec::with_capacity(byte_len / 2);
    for pair in slice.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return Err(PluginError::Malformed(
                "unexpected NUL code unit in UTF-16LE buffer",
            ));
        }
        units.push(unit);
    }
    String::from_utf16(&units)
        .map_err(|_| PluginError::Malformed("invalid UTF-16LE surrogate sequence"))
}

fn decode_encoding(code: u8) -> String {
    match code {
        1 => "ANSI".to_owned(),
        2 => "UTF-16LE".to_owned(),
        3 => "UTF-16BE".to_owned(),
        4 => "UTF-8-BOM".to_owned(),
        5 => "UTF-8".to_owned(),
        other => format!("unknown({other})"),
    }
}

fn decode_line_ending(code: u8) -> String {
    match code {
        1 => "CRLF".to_owned(),
        2 => "CR".to_owned(),
        3 => "LF".to_owned(),
        other => format!("unknown({other})"),
    }
}

/// Truncate a UTF-8 string cleanly at `max_bytes` on a character boundary.
pub fn truncate_utf8(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

#[derive(Debug)]
struct BodyResult {
    cursor_start: u64,
    cursor_end: u64,
    content_text: String,
    content_length: u64,
    content_truncated: bool,
    unsaved_chunks: Vec<UnsavedChunk>,
    unsaved_chunks_truncated: bool,
    warnings: u64,
}

fn try_parse_chunks_exact(
    mut slice: &[u8],
    per_chunk_crc: bool,
) -> Option<(Vec<UnsavedChunk>, bool)> {
    let mut chunks = Vec::new();
    let mut truncated = false;
    while !slice.is_empty() {
        let mut off = 0usize;
        let cursor_position = read_uleb128(slice, &mut off).ok()?;
        let deletion_count = read_uleb128(slice, &mut off).ok()?;
        let addition_count = read_uleb128(slice, &mut off).ok()?;
        let added = read_utf16le_units(slice, &mut off, addition_count).ok()?;
        if per_chunk_crc {
            if slice.len().saturating_sub(off) < 4 {
                return None;
            }
            off += 4;
        }
        if chunks.len() < MAX_UNSAVED_CHUNKS {
            let (bounded, text_trunc) = truncate_utf8(&added, MAX_CHUNK_TEXT_BYTES);
            chunks.push(UnsavedChunk {
                cursor_position,
                deletion_count,
                addition_count,
                added_text: bounded,
                truncated: text_trunc,
            });
        } else {
            truncated = true;
        }
        slice = &slice[off..];
    }
    Some((chunks, truncated))
}

fn try_parse_tail(tail: &[u8]) -> Option<(Vec<UnsavedChunk>, bool)> {
    // 1. No trailing bytes (minimal format)
    if tail.is_empty() {
        return Some((Vec::new(), false));
    }
    // 2. Standard 1-byte unsaved flag + 4-byte CRC32 with no chunks
    if tail.len() == 5 && tail[0] <= 1 {
        return Some((Vec::new(), false));
    }
    // 3. 4-byte CRC32 only with no chunks
    if tail.len() == 4 {
        return Some((Vec::new(), false));
    }
    // 4. Standard: 1-byte flag + 4-byte CRC32 + one or more unsaved chunks (each with 4-byte CRC32)
    if tail.len() > 5
        && tail[0] <= 1
        && let Some(parsed) = try_parse_chunks_exact(&tail[5..], true)
    {
        return Some(parsed);
    }
    // 5. Variant: 1-byte flag + chunks without per-chunk CRC + final 4-byte CRC32
    if tail.len() > 5
        && tail[0] <= 1
        && let Some(parsed) = try_parse_chunks_exact(&tail[1..tail.len() - 4], false)
    {
        return Some(parsed);
    }
    // 6. Variant: raw chunks (per-chunk CRC) directly after content
    if let Some(parsed) = try_parse_chunks_exact(tail, true) {
        return Some(parsed);
    }
    None
}

fn try_parse_body_variant(
    bytes: &[u8],
    base_offset: usize,
    delim_len: usize,
    config_len: usize,
) -> Option<BodyResult> {
    let mut off = base_offset.checked_add(delim_len)?;
    if off > bytes.len() {
        return None;
    }

    let cursor_start = read_uleb128(bytes, &mut off).ok()?;
    let cursor_end = read_uleb128(bytes, &mut off).ok()?;

    off = off.checked_add(config_len)?;
    if off > bytes.len() {
        return None;
    }

    let content_char_len = read_uleb128(bytes, &mut off).ok()?;
    // Sanity bound before decoding: remaining bytes must cover content_char_len * 2.
    let needed_bytes = usize::try_from(content_char_len).ok()?.checked_mul(2)?;
    if bytes.len().saturating_sub(off) < needed_bytes {
        return None;
    }

    let full_content = read_utf16le_units(bytes, &mut off, content_char_len).ok()?;
    let (unsaved_chunks, unsaved_chunks_truncated) = try_parse_tail(&bytes[off..])?;

    let (content_text, content_truncated) = truncate_utf8(&full_content, MAX_CONTENT_TEXT_BYTES);
    Some(BodyResult {
        cursor_start,
        cursor_end,
        content_text,
        content_length: content_char_len,
        content_truncated,
        unsaved_chunks,
        unsaved_chunks_truncated,
        warnings: 0,
    })
}

/// Parse a raw Windows 11 Notepad `TabState/*.bin` byte buffer.
pub fn parse_tabstate_bytes(bytes: &[u8]) -> Result<ParsedTabState, PluginError> {
    if bytes.len() < 4 {
        return Err(PluginError::Malformed("TabState file shorter than 4 bytes"));
    }
    if &bytes[0..2] != NP_MAGIC {
        return Err(PluginError::Malformed(
            "missing NP (0x4E 0x50) TabState header magic",
        ));
    }

    let sequence_byte = bytes[2];
    if sequence_byte != 0x00 {
        return Err(PluginError::Malformed(
            "unsupported NP state sequence byte (expected 0x00 TabState)",
        ));
    }

    let saved_flag = bytes[3];
    match saved_flag {
        0x01 => parse_saved_tab(bytes, sequence_byte),
        0x00 => parse_unsaved_tab(bytes, sequence_byte),
        _ => Err(PluginError::Malformed(
            "invalid saved-file flag byte (expected 0x00 or 0x01)",
        )),
    }
}

fn parse_saved_tab(bytes: &[u8], sequence_byte: u8) -> Result<ParsedTabState, PluginError> {
    let mut off = 4usize;

    let path_len = read_uleb128(bytes, &mut off)?;
    if path_len == 0 || path_len > 32_768 {
        return Err(PluginError::Malformed("invalid saved file path length"));
    }
    let file_path = read_utf16le_units(bytes, &mut off, path_len)?;
    let saved_file_size = read_uleb128(bytes, &mut off)?;

    let encoding_byte = *bytes
        .get(off)
        .ok_or(PluginError::Malformed("truncated encoding byte"))?;
    off += 1;
    let line_ending_byte = *bytes
        .get(off)
        .ok_or(PluginError::Malformed("truncated line-ending byte"))?;
    off += 1;

    let filetime_ticks = read_uleb128(bytes, &mut off)?;
    let last_write_timestamp = filetime_to_rfc3339(filetime_ticks);

    let sha_end = off
        .checked_add(32)
        .ok_or(PluginError::Malformed("SHA-256 offset overflow"))?;
    let sha_slice = bytes
        .get(off..sha_end)
        .ok_or(PluginError::Malformed("truncated saved-file SHA-256 hash"))?;
    let saved_sha256 = hex::encode(sha_slice);
    off = sha_end;

    // Try standard Windows 11 22H2/23H2 (2-byte delimiter + 4-byte config),
    // 24H2 (2-byte delimiter + 5-byte config), and compact fallback layouts.
    const SAVED_VARIANTS: &[(usize, usize)] = &[(2, 4), (2, 5), (2, 0), (1, 4), (0, 4), (0, 0)];
    for &(delim_len, config_len) in SAVED_VARIANTS {
        if let Some(body) = try_parse_body_variant(bytes, off, delim_len, config_len) {
            return Ok(ParsedTabState {
                sequence_byte,
                is_saved_file: true,
                file_path: Some(file_path),
                encoding: Some(decode_encoding(encoding_byte)),
                line_ending: Some(decode_line_ending(line_ending_byte)),
                saved_file_size: Some(saved_file_size),
                saved_sha256: Some(saved_sha256),
                last_write_filetime: (filetime_ticks > 0).then_some(filetime_ticks),
                last_write_timestamp,
                cursor_start: body.cursor_start,
                cursor_end: body.cursor_end,
                content_text: body.content_text,
                content_length: body.content_length,
                content_truncated: body.content_truncated,
                unsaved_chunks: body.unsaved_chunks,
                unsaved_chunks_truncated: body.unsaved_chunks_truncated,
                warnings: body.warnings,
            });
        }
    }

    Err(PluginError::Malformed(
        "unable to parse saved-file TabState selection and content body",
    ))
}

fn parse_unsaved_tab(bytes: &[u8], sequence_byte: u8) -> Result<ParsedTabState, PluginError> {
    let off = 4usize;

    // Standard Windows 11 unsaved TabState has a 1-byte delimiter (0x01), cursor_start,
    // cursor_end, 4-byte (or 5-byte in 24H2) config block, content_len, UTF-16LE buffer,
    // flag + CRC32 + optional unsaved chunks. Also support compact layouts.
    const UNSAVED_VARIANTS: &[(usize, usize)] = &[(1, 4), (1, 5), (2, 4), (1, 0), (0, 4), (0, 0)];
    for &(delim_len, config_len) in UNSAVED_VARIANTS {
        if let Some(body) = try_parse_body_variant(bytes, off, delim_len, config_len) {
            return Ok(ParsedTabState {
                sequence_byte,
                is_saved_file: false,
                file_path: None,
                encoding: None,
                line_ending: None,
                saved_file_size: None,
                saved_sha256: None,
                last_write_filetime: None,
                last_write_timestamp: None,
                cursor_start: body.cursor_start,
                cursor_end: body.cursor_end,
                content_text: body.content_text,
                content_length: body.content_length,
                content_truncated: body.content_truncated,
                unsaved_chunks: body.unsaved_chunks,
                unsaved_chunks_truncated: body.unsaved_chunks_truncated,
                warnings: body.warnings,
            });
        }
    }

    Err(PluginError::Malformed(
        "unable to parse unsaved TabState selection and content body",
    ))
}

/// Helper to encode a `u64` as ULEB128 (used in tests and fixture generation).
pub fn encode_uleb128(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_primary_and_saved_copy_filenames() {
        let primary = classify_tab_filename(
            r"C:\Users\Alice\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\TabState\A1B2C3D4-1111-2222-3333-444455556666.bin",
        );
        assert_eq!(primary.state_kind, "primary");
        assert_eq!(primary.copy_index, None);
        assert_eq!(
            primary.tab_guid.as_deref(),
            Some("a1b2c3d4-1111-2222-3333-444455556666")
        );

        let copy0 = classify_tab_filename(
            "/Users/Alice/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState/a1b2c3d4-1111-2222-3333-444455556666.0.bin",
        );
        assert_eq!(copy0.state_kind, "saved_copy");
        assert_eq!(copy0.copy_index, Some(0));
        assert_eq!(
            copy0.tab_guid.as_deref(),
            Some("a1b2c3d4-1111-2222-3333-444455556666")
        );

        let copy1 = classify_tab_filename("TabState/a1b2c3d4-1111-2222-3333-444455556666.1.bin");
        assert_eq!(copy1.state_kind, "saved_copy");
        assert_eq!(copy1.copy_index, Some(1));
    }

    #[test]
    fn uleb128_roundtrip_handles_filetime_range() {
        let values = [0u64, 1, 127, 128, 16_384, 133_600_000_000_000_000, u64::MAX];
        for v in values {
            let mut buf = Vec::new();
            encode_uleb128(v, &mut buf);
            let mut off = 0;
            let decoded = read_uleb128(&buf, &mut off).unwrap();
            assert_eq!(decoded, v);
            assert_eq!(off, buf.len());
        }
    }
}
