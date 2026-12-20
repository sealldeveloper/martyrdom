//! Safe text decoding, timestamp formatting, and path helpers for editor sessions.

use crate::PluginError;

pub const MAX_SCRATCH_CONTENT_BYTES: usize = 64 * 1024;
const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
const MAX_RFC3339_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf8Lossy,
    Utf16Le,
    Utf16LeBom,
    Utf16BeBom,
}

impl TextEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf8Bom => "utf-8-bom",
            Self::Utf8Lossy => "utf-8-lossy",
            Self::Utf16Le => "utf-16le",
            Self::Utf16LeBom => "utf-16le-bom",
            Self::Utf16BeBom => "utf-16be-bom",
        }
    }
}

fn decode_utf16le(slice: &[u8]) -> Result<String, PluginError> {
    if slice.len() % 2 != 0 {
        return Err(PluginError::Malformed("truncated UTF-16LE byte sequence"));
    }
    let mut units = Vec::with_capacity(slice.len() / 2);
    for pair in slice.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            continue;
        }
        units.push(u);
    }
    Ok(String::from_utf16_lossy(&units))
}

fn decode_utf16be(slice: &[u8]) -> Result<String, PluginError> {
    if slice.len() % 2 != 0 {
        return Err(PluginError::Malformed("truncated UTF-16BE byte sequence"));
    }
    let mut units = Vec::with_capacity(slice.len() / 2);
    for pair in slice.chunks_exact(2) {
        let u = u16::from_be_bytes([pair[0], pair[1]]);
        if u == 0 {
            continue;
        }
        units.push(u);
    }
    Ok(String::from_utf16_lossy(&units))
}

fn is_ascii_text_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E)
}

fn looks_like_bomless_utf16le(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || bytes.len() % 2 != 0 {
        return false;
    }
    if !is_ascii_text_byte(bytes[0])
        || bytes[1] != 0
        || !is_ascii_text_byte(bytes[2])
        || bytes[3] != 0
    {
        return false;
    }
    let sample_len = bytes.len().min(256) & !1;
    let mut ascii_units = 0usize;
    let total_units = sample_len / 2;
    for pair in bytes[..sample_len].chunks_exact(2) {
        if pair[0] == 0 && pair[1] == 0 {
            return false;
        }
        if is_ascii_text_byte(pair[0]) && pair[1] == 0 {
            ascii_units += 1;
        }
    }
    ascii_units * 2 >= total_units
}

/// Decode structured XML/JSON text files supporting UTF-8 (with/without BOM),
/// UTF-16LE (with/without BOM), and UTF-16BE (with BOM).
pub fn decode_structured_text(bytes: &[u8]) -> Result<(String, TextEncoding), PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return Ok((decode_utf16le(rest)?, TextEncoding::Utf16LeBom));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return Ok((decode_utf16be(rest)?, TextEncoding::Utf16BeBom));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let s = std::str::from_utf8(rest)
            .map_err(|_| PluginError::Malformed("invalid UTF-8 byte sequence"))?;
        return Ok((s.to_owned(), TextEncoding::Utf8Bom));
    }
    if looks_like_bomless_utf16le(bytes) {
        return Ok((decode_utf16le(bytes)?, TextEncoding::Utf16Le));
    }
    let s = std::str::from_utf8(bytes)
        .map_err(|_| PluginError::Malformed("invalid UTF-8 byte sequence"))?;
    Ok((s.to_owned(), TextEncoding::Utf8))
}

/// Decode a raw Notepad++ scratch backup buffer bounded to `max_bytes` (64 KiB).
/// Preserves content uncensored and degrades gracefully to lossy UTF-8 if needed.
pub fn decode_scratch_buffer(bytes: &[u8], max_bytes: usize) -> (String, TextEncoding, bool) {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let cap = (max_bytes * 2).min(rest.len()) & !1;
        let truncated = rest.len() > cap;
        let units: Vec<u16> = rest[..cap]
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        let (s, text_trunc) = truncate_utf8_bytes(&String::from_utf16_lossy(&units), max_bytes);
        return (s, TextEncoding::Utf16LeBom, truncated || text_trunc);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let cap = (max_bytes * 2).min(rest.len()) & !1;
        let truncated = rest.len() > cap;
        let units: Vec<u16> = rest[..cap]
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect();
        let (s, text_trunc) = truncate_utf8_bytes(&String::from_utf16_lossy(&units), max_bytes);
        return (s, TextEncoding::Utf16BeBom, truncated || text_trunc);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let raw_truncated = rest.len() > max_bytes;
        let slice = &rest[..rest.len().min(max_bytes)];
        return match std::str::from_utf8(slice) {
            Ok(s) => (s.to_owned(), TextEncoding::Utf8Bom, raw_truncated),
            Err(_) => {
                let lossy = String::from_utf8_lossy(slice).into_owned();
                let (s, t) = truncate_utf8_bytes(&lossy, max_bytes);
                (s, TextEncoding::Utf8Lossy, raw_truncated || t)
            }
        };
    }
    if looks_like_bomless_utf16le(bytes) {
        let cap = (max_bytes * 2).min(bytes.len()) & !1;
        let truncated = bytes.len() > cap;
        let units: Vec<u16> = bytes[..cap]
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        let (s, text_trunc) = truncate_utf8_bytes(&String::from_utf16_lossy(&units), max_bytes);
        return (s, TextEncoding::Utf16Le, truncated || text_trunc);
    }

    let raw_truncated = bytes.len() > max_bytes;
    let slice = &bytes[..bytes.len().min(max_bytes)];
    match std::str::from_utf8(slice) {
        Ok(s) => (s.to_owned(), TextEncoding::Utf8, raw_truncated),
        Err(err) => {
            if raw_truncated && err.error_len().is_none() {
                // Truncation split a multi-byte UTF-8 character at the boundary.
                let valid = &slice[..err.valid_up_to()];
                if let Ok(s) = std::str::from_utf8(valid) {
                    return (s.to_owned(), TextEncoding::Utf8, true);
                }
            }
            let lossy = String::from_utf8_lossy(slice).into_owned();
            let (s, t) = truncate_utf8_bytes(&lossy, max_bytes);
            (s, TextEncoding::Utf8Lossy, raw_truncated || t)
        }
    }
}

/// Truncate a UTF-8 string to at most `max_bytes` bytes on a valid char boundary.
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_owned(), true)
}

/// Parse Notepad++ backup filename timestamp like `new 1@2026-05-01_143022`.
/// Returns `(original_name, rfc3339_timestamp)`.
pub fn parse_backup_filename_timestamp(basename: &str) -> (Option<String>, Option<String>) {
    let Some(at_pos) = basename.rfind('@') else {
        return (None, None);
    };
    let original = basename[..at_pos].to_owned();
    let tail = &basename[at_pos + 1..];
    if tail.len() < 17 {
        return (
            (!original.is_empty()).then_some(original),
            None,
        );
    }
    let b = tail.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'_' {
        return (
            (!original.is_empty()).then_some(original),
            None,
        );
    }
    let Ok(year) = tail[0..4].parse::<u32>() else {
        return ((!original.is_empty()).then_some(original), None);
    };
    let Ok(month) = tail[5..7].parse::<u32>() else {
        return ((!original.is_empty()).then_some(original), None);
    };
    let Ok(day) = tail[8..10].parse::<u32>() else {
        return ((!original.is_empty()).then_some(original), None);
    };
    let Ok(hour) = tail[11..13].parse::<u32>() else {
        return ((!original.is_empty()).then_some(original), None);
    };
    let Ok(minute) = tail[13..15].parse::<u32>() else {
        return ((!original.is_empty()).then_some(original), None);
    };
    let Ok(second) = tail[15..17].parse::<u32>() else {
        return ((!original.is_empty()).then_some(original), None);
    };
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return ((!original.is_empty()).then_some(original), None);
    }

    let ts = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    ((!original.is_empty()).then_some(original), Some(ts))
}

/// Convert a Notepad++ `originalFileLastModifTimestamp` (and optional `High` dword)
/// into an RFC 3339 UTC timestamp string.
pub fn parse_notepadpp_modif_timestamp(low_raw: &str, high_raw: Option<&str>) -> Option<String> {
    let low_trimmed = low_raw.trim();
    if low_trimmed.is_empty() || low_trimmed == "0" {
        return None;
    }

    if let Some(high_str) = high_raw {
        let high_trimmed = high_str.trim();
        if !high_trimmed.is_empty() && high_trimmed != "0" {
            if let (Ok(low), Ok(high)) = (low_trimmed.parse::<u32>(), high_trimmed.parse::<u32>()) {
                let filetime = (u64::from(high) << 32) | u64::from(low);
                if let Some(ts) = filetime_to_rfc3339(filetime) {
                    return Some(ts);
                }
            }
        }
    }

    // Some Notepad++ versions write a 64-bit FILETIME or Unix epoch seconds in the low field.
    let val = low_trimmed.parse::<u64>().ok()?;
    if val >= 100_000_000_000_000_000 {
        return filetime_to_rfc3339(val);
    }
    if (946_684_800..=4_102_444_800).contains(&val) {
        return unix_seconds_to_rfc3339(val as i64);
    }
    None
}

pub fn unix_seconds_to_rfc3339(unix_seconds: i64) -> Option<String> {
    if !(0..=MAX_RFC3339_UNIX_SECONDS).contains(&unix_seconds) {
        return None;
    }
    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

pub fn filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if ticks == 0 || ticks == u64::MAX {
        return None;
    }
    let ticks_i128 = i128::from(ticks);
    let seconds_since_1601 = ticks_i128.div_euclid(FILETIME_TICKS_PER_SECOND);
    let unix_seconds_i128 = seconds_since_1601 - FILETIME_UNIX_OFFSET_SECONDS;
    let unix_seconds = i64::try_from(unix_seconds_i128).ok()?;
    if unix_seconds < 0 || unix_seconds > MAX_RFC3339_UNIX_SECONDS {
        return None;
    }
    unix_seconds_to_rfc3339(unix_seconds)
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
}

pub fn extract_user_profile(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    let idx = parts
        .iter()
        .position(|p| p.eq_ignore_ascii_case("Users") || p.eq_ignore_ascii_case("home"))?;
    let profile = parts.get(idx + 1).copied()?;
    if profile.is_empty()
        || profile == "."
        || profile == ".."
        || profile.len() > 256
        || profile.chars().any(char::is_control)
    {
        return None;
    }
    Some(profile.to_owned())
}

pub fn validate_source_path(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let normalized = path.replace('\\', "/");
    if normalized
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}
