//! Safe text decoding, line iteration, and Windows path extraction helpers.

use crate::PluginError;

/// Detected text encoding of the source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16LeBom,
}

impl TextEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf8Bom => "utf-8-bom",
            Self::Utf16Le => "utf-16le",
            Self::Utf16LeBom => "utf-16le-bom",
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

/// Heuristic to detect BOM-less UTF-16LE text files (such as Windows 11 `PcaGeneralDb0.txt`).
fn looks_like_bomless_utf16le(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || bytes.len() % 2 != 0 {
        return false;
    }
    // Require the first two UTF-16 code units to be ASCII text bytes with 0x00 high bytes.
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

/// Safely decode UTF-8 (with or without BOM) or UTF-16LE (with or without BOM).
/// Rejects UTF-16BE BOM, invalid encodings, odd UTF-16 byte lengths, and NUL bytes.
pub fn decode_text(bytes: &[u8]) -> Result<(String, TextEncoding), PluginError> {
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

    let text = std::str::from_utf8(bytes)
        .map_err(|_| PluginError::Malformed("invalid UTF-8 byte sequence"))?
        .to_owned();
    Ok((text, TextEncoding::Utf8))
}

/// Split decoded text into lines without trailing `\r` or `\n`, yielding 1-based line numbers.
pub fn iter_lines_numbered(text: &str) -> impl Iterator<Item = (u64, &str)> {
    text.split('\n')
        .enumerate()
        .map(|(idx, line)| ((idx as u64) + 1, line.strip_suffix('\r').unwrap_or(line)))
}

/// Extract basename from a Windows or POSIX path string.
pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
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

#[cfg(test)]
mod tests {
    use super::*;

    fn to_utf16le(text: &str, with_bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if with_bom {
            out.extend_from_slice(&[0xFF, 0xFE]);
        }
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    #[test]
    fn decodes_supported_encodings_and_rejects_malformed() {
        let (t, enc) = decode_text(b"C:\\app.exe|2024-05-12 14:23:05.123\r\n").unwrap();
        assert_eq!(t, "C:\\app.exe|2024-05-12 14:23:05.123\r\n");
        assert_eq!(enc, TextEncoding::Utf8);

        let (t, enc) = decode_text(b"\xEF\xBB\xBFVersion=1\n").unwrap();
        assert_eq!(t, "Version=1\n");
        assert_eq!(enc, TextEncoding::Utf8Bom);

        let bom_utf16 = to_utf16le("Version=1\r\nEventType=APPCRASH\r\n", true);
        let (t, enc) = decode_text(&bom_utf16).unwrap();
        assert_eq!(t, "Version=1\r\nEventType=APPCRASH\r\n");
        assert_eq!(enc, TextEncoding::Utf16LeBom);

        let bomless_utf16 = to_utf16le("2024-05-12 14:23:05.123|2|C:\\app.exe|||||\r\n", false);
        let (t, enc) = decode_text(&bomless_utf16).unwrap();
        assert_eq!(t, "2024-05-12 14:23:05.123|2|C:\\app.exe|||||\r\n");
        assert_eq!(enc, TextEncoding::Utf16Le);

        // Reject truncated UTF-16LE, UTF-16BE BOM, invalid UTF-8, and embedded NULs.
        assert!(decode_text(&[0xFF, 0xFE, b'a']).is_err());
        assert!(decode_text(&[0xFE, 0xFF, 0x00, b'a']).is_err());
        assert!(decode_text(&[0xFF, 0xFE, b'a', 0x00, 0x00, 0x00]).is_err());
        assert!(decode_text(b"abc\x00def").is_err());
        assert!(decode_text(b"a\x00bc").is_err());
        assert!(decode_text(&[0x80, 0x81, 0x82]).is_err());
    }

    #[test]
    fn extracts_basenames_and_validates_source_paths() {
        assert_eq!(
            path_basename(r"C:\Windows\System32\cmd.exe"),
            "cmd.exe"
        );
        assert_eq!(
            path_basename("/mnt/c/Windows/appcompat/pca/PcaAppLaunchDic.txt"),
            "PcaAppLaunchDic.txt"
        );
        assert_eq!(
            extract_user_profile(
                r"C:\Users\Alice\AppData\Local\Microsoft\Windows\WER\ReportArchive\Report.wer"
            )
            .as_deref(),
            Some("Alice")
        );
        assert!(validate_source_path(r"C:\Windows\appcompat\pca\PcaGeneralDb0.txt").is_ok());
        assert!(validate_source_path("../escape/Report.wer").is_err());
        assert!(validate_source_path("bad\x00path").is_err());
    }
}
