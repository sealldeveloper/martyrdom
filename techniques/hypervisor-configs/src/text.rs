//! Text decoding (UTF-8 and UTF-16LE/BE), XML entity helpers, and path/time utilities.

use quick_xml::events::{BytesRef, BytesStart};

use crate::PluginError;

const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
const MAX_RFC3339_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16LeBom,
    Utf16BeBom,
}

impl TextEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf8Bom => "utf-8-bom",
            Self::Utf16Le => "utf-16le",
            Self::Utf16LeBom => "utf-16le-bom",
            Self::Utf16BeBom => "utf-16be-bom",
        }
    }
}

fn decode_utf16le(slice: &[u8]) -> Result<String, PluginError> {
    if slice.len() % 2 != 0 {
        return Err(PluginError::Malformed("truncated UTF-16LE sequence"));
    }
    let units: Vec<u16> = slice
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .filter(|u| *u != 0)
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

fn decode_utf16be(slice: &[u8]) -> Result<String, PluginError> {
    if slice.len() % 2 != 0 {
        return Err(PluginError::Malformed("truncated UTF-16BE sequence"));
    }
    let units: Vec<u16> = slice
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .filter(|u| *u != 0)
        .collect();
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

pub fn decode_text(bytes: &[u8]) -> Result<(String, TextEncoding), PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return Ok((decode_utf16le(rest)?, TextEncoding::Utf16LeBom));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return Ok((decode_utf16be(rest)?, TextEncoding::Utf16BeBom));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let s = std::str::from_utf8(rest)
            .map_err(|_| PluginError::Malformed("invalid UTF-8 sequence"))?;
        return Ok((s.to_owned(), TextEncoding::Utf8Bom));
    }
    if looks_like_bomless_utf16le(bytes) {
        return Ok((decode_utf16le(bytes)?, TextEncoding::Utf16Le));
    }
    let s = std::str::from_utf8(bytes)
        .map_err(|_| PluginError::Malformed("invalid UTF-8 sequence"))?;
    Ok((s.to_owned(), TextEncoding::Utf8))
}

pub fn xml_attr(elem: &BytesStart<'_>, name: &str) -> Option<String> {
    for attr in elem.attributes().flatten() {
        let key: &str = attr.key.as_ref();
        if key.eq_ignore_ascii_case(name) {
            if let Ok(decoded) = attr.normalized_value(Default::default()) {
                return Some(decoded.into_owned());
            }
            return Some(attr.value.into_owned());
        }
    }
    None
}

pub fn push_general_ref(buf: &mut String, e: &BytesRef<'_>) {
    if let Ok(Some(ch)) = e.resolve_char_ref() {
        buf.push(ch);
    } else {
        match e.xml10_content().as_ref() {
            "amp" => buf.push('&'),
            "lt" => buf.push('<'),
            "gt" => buf.push('>'),
            "quot" => buf.push('"'),
            "apos" => buf.push('\''),
            other => {
                buf.push('&');
                buf.push_str(other);
                buf.push(';');
            }
        }
    }
}

pub fn filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if ticks == 0 || ticks == u64::MAX {
        return None;
    }
    let ticks_i128 = i128::from(ticks);
    let seconds_since_1601 = ticks_i128.div_euclid(FILETIME_TICKS_PER_SECOND);
    let unix_seconds_i128 = seconds_since_1601 - FILETIME_UNIX_OFFSET_SECONDS;
    let unix_seconds = i64::try_from(unix_seconds_i128).ok()?;
    if !(0..=MAX_RFC3339_UNIX_SECONDS).contains(&unix_seconds) {
        return None;
    }
    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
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
