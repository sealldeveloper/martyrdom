//! Safe text decoding, timestamp normalization, and Windows path extraction helpers.

use crate::PluginError;

/// Detected text encoding of the source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
}

impl TextEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf8Bom => "utf-8-bom",
            Self::Utf16LeBom => "utf-16le",
        }
    }
}

/// Safely decode UTF-8 (with optional BOM) or UTF-16LE with BOM.
/// Rejects UTF-16BE BOM, invalid encodings, odd UTF-16 byte lengths, and NUL bytes.
pub fn decode_text(bytes: &[u8]) -> Result<(String, TextEncoding), PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 {
            return Err(PluginError::Malformed("truncated UTF-16LE byte sequence"));
        }
        let mut units = Vec::with_capacity(rest.len() / 2);
        for pair in rest.chunks_exact(2) {
            units.push(u16::from_le_bytes([pair[0], pair[1]]));
        }
        let text = String::from_utf16(&units)
            .map_err(|_| PluginError::Malformed("invalid UTF-16LE sequence"))?;
        if text.contains('\0') {
            return Err(PluginError::Malformed("unexpected NUL character in UTF-16LE text"));
        }
        return Ok((text, TextEncoding::Utf16LeBom));
    }

    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(PluginError::Malformed("unsupported UTF-16BE BOM encoding"));
    }

    let (slice, encoding) = if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        (rest, TextEncoding::Utf8Bom)
    } else {
        (bytes, TextEncoding::Utf8)
    };

    if slice.contains(&0) {
        return Err(PluginError::Malformed("unexpected NUL byte in text input"));
    }

    let text = std::str::from_utf8(slice)
        .map_err(|_| PluginError::Malformed("invalid UTF-8 byte sequence"))?
        .to_owned();
    Ok((text, encoding))
}

/// Split decoded text into lines without trailing `\r` or `\n`, yielding 1-based line numbers.
pub fn split_lines_numbered(text: &str) -> Vec<(u64, &str)> {
    text.split('\n')
        .enumerate()
        .map(|(idx, line)| ((idx as u64) + 1, line.strip_suffix('\r').unwrap_or(line)))
        .collect()
}

/// Extract Windows user profile name from `Users/<profile>/...` (case-insensitive `Users`).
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

/// Extract basename from a Windows or POSIX path string.
pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
}

/// Validate a supplied metadata `source_path` against control chars, length limits, and traversal.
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

/// Parse a PowerShell `YYYYMMDDHHMMSS` timestamp into RFC 3339 UTC format (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn parse_ps_timestamp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 14 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: u32 = trimmed[0..4].parse().ok()?;
    let month: u32 = trimmed[4..6].parse().ok()?;
    let day: u32 = trimmed[6..8].parse().ok()?;
    let hour: u32 = trimmed[8..10].parse().ok()?;
    let minute: u32 = trimmed[10..12].parse().ok()?;
    let second: u32 = trimmed[12..14].parse().ok()?;

    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_and_utf16le_safely() {
        let (t, enc) = decode_text(b"Get-Process\r\n").unwrap();
        assert_eq!(t, "Get-Process\r\n");
        assert_eq!(enc, TextEncoding::Utf8);

        let (t, enc) = decode_text(b"\xEF\xBB\xBFwhoami\n").unwrap();
        assert_eq!(t, "whoami\n");
        assert_eq!(enc, TextEncoding::Utf8Bom);

        let mut utf16 = vec![0xFF, 0xFE];
        for unit in "Get-Date\r\n".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let (t, enc) = decode_text(&utf16).unwrap();
        assert_eq!(t, "Get-Date\r\n");
        assert_eq!(enc, TextEncoding::Utf16LeBom);

        // Reject truncated UTF-16LE, UTF-16BE, and NUL bytes.
        assert!(decode_text(&[0xFF, 0xFE, b'a']).is_err());
        assert!(decode_text(&[0xFE, 0xFF, 0x00, b'a']).is_err());
        assert!(decode_text(b"abc\x00def").is_err());
    }

    #[test]
    fn extracts_user_profile_and_timestamps() {
        assert_eq!(
            extract_user_profile(
                r"C:\Users\Alice.Admin\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
            )
            .as_deref(),
            Some("Alice.Admin")
        );
        assert_eq!(
            extract_user_profile("/mnt/c/users/bob/Documents/PowerShell_transcript.txt").as_deref(),
            Some("bob")
        );
        assert_eq!(extract_user_profile("/var/log/other.txt"), None);

        assert_eq!(
            parse_ps_timestamp("20240229142305").as_deref(),
            Some("2024-02-29T14:23:05Z")
        );
        assert_eq!(parse_ps_timestamp("20230229142305"), None);
        assert_eq!(parse_ps_timestamp("20241301000000"), None);
        assert_eq!(parse_ps_timestamp("short"), None);
    }
}
