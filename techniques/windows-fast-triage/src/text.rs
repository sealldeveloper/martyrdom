//! Safe text decoding, line iteration, and Windows path extraction helpers.

use crate::PluginError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16LeBom,
    Latin1,
}

impl TextEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf8Bom => "utf-8-bom",
            Self::Utf16Le => "utf-16le",
            Self::Utf16LeBom => "utf-16le-bom",
            Self::Latin1 => "latin1",
        }
    }
}

fn decode_utf16le_slice(slice: &[u8]) -> Result<String, PluginError> {
    if slice.len() % 2 != 0 {
        return Err(PluginError::Malformed("truncated UTF-16LE byte sequence"));
    }
    let mut units = Vec::with_capacity(slice.len() / 2);
    for pair in slice.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return Err(PluginError::Malformed(
                "unexpected NUL character in UTF-16LE text",
            ));
        }
        units.push(unit);
    }
    String::from_utf16(&units).map_err(|_| PluginError::Malformed("invalid UTF-16LE sequence"))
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

/// Safely decode UTF-8 (with or without BOM), UTF-16LE (with or without BOM),
/// or optional Latin-1 fallback for ANSI Windows text files without NUL bytes.
pub fn decode_text(bytes: &[u8], allow_latin1_fallback: bool) -> Result<(String, TextEncoding), PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let text = decode_utf16le_slice(rest)?;
        return Ok((text, TextEncoding::Utf16LeBom));
    }

    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(PluginError::Malformed("unsupported UTF-16BE BOM encoding"));
    }

    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        if rest.contains(&0) {
            return Err(PluginError::Malformed("unexpected NUL byte in UTF-8 input"));
        }
        let text = std::str::from_utf8(rest)
            .map_err(|_| PluginError::Malformed("invalid UTF-8 byte sequence"))?
            .to_owned();
        return Ok((text, TextEncoding::Utf8Bom));
    }

    if looks_like_bomless_utf16le(bytes) {
        let text = decode_utf16le_slice(bytes)?;
        return Ok((text, TextEncoding::Utf16Le));
    }

    if bytes.contains(&0) {
        return Err(PluginError::Malformed("unexpected NUL byte in text input"));
    }

    match std::str::from_utf8(bytes) {
        Ok(text) => Ok((text.to_owned(), TextEncoding::Utf8)),
        Err(_) if allow_latin1_fallback => {
            let text: String = bytes.iter().map(|&b| char::from(b)).collect();
            Ok((text, TextEncoding::Latin1))
        }
        Err(_) => Err(PluginError::Malformed("invalid UTF-8 byte sequence")),
    }
}

pub fn iter_lines_numbered(text: &str) -> impl Iterator<Item = (u64, &str)> {
    text.split('\n')
        .enumerate()
        .map(|(idx, line)| ((idx as u64) + 1, line.strip_suffix('\r').unwrap_or(line)))
}

pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
}

pub fn path_extension_lower(path: &str) -> Option<String> {
    let base = path_basename(path);
    let (_, ext) = base.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

pub fn extract_user_profile(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    let idx = parts.iter().position(|p| p.eq_ignore_ascii_case("Users"))?;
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
