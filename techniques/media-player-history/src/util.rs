//! URL decoding, media source classification, timestamp normalization, and path helpers.

use crate::PluginError;

const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
const MAX_RFC3339_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaSourceClassification {
    pub scheme: Option<String>,
    pub decoded_path: Option<String>,
    pub is_network_source: bool,
    pub drive_letter: Option<String>,
    pub is_removable_or_non_system_drive: bool,
}

/// Percent-decode a URL component into UTF-8 (lossy on non-UTF-8 byte sequences).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Analyze a media MRL/URI or filesystem path, decoding `file:///` URLs and
/// flagging network protocols (`smb://`, `http://`, `rtsp://`, etc.) and
/// non-system/removable Windows drive letters (e.g., `D:`, `E:`, `F:`).
pub fn classify_media_location(raw: &str) -> MediaSourceClassification {
    let trimmed = raw.trim();
    let scheme = extract_scheme(trimmed);

    let (decoded_path, is_unc) = if let Some(rest) = strip_scheme_ci(trimmed, "file://") {
        if let Some(local) = rest.strip_prefix('/') {
            let decoded = percent_decode(local);
            // Windows drive URL: file:///C:/Users/... -> C:/Users/...
            if is_windows_drive_path(&decoded) {
                (Some(decoded), false)
            } else {
                // POSIX URL: file:///home/alice/... -> /home/alice/...
                (Some(format!("/{decoded}")), false)
            }
        } else {
            // UNC or host file URL: file://server/share/video.mp4
            let decoded = percent_decode(rest);
            (Some(format!("//{decoded}")), true)
        }
    } else if scheme.is_none() {
        let is_unc_path = trimmed.starts_with("\\\\") || trimmed.starts_with("//");
        (Some(trimmed.to_owned()), is_unc_path)
    } else {
        (None, false)
    };

    let is_network_source = is_unc
        || matches!(
            scheme.as_deref(),
            Some(
                "smb"
                    | "cifs"
                    | "http"
                    | "https"
                    | "rtsp"
                    | "rtsps"
                    | "rtmp"
                    | "rtmps"
                    | "ftp"
                    | "ftps"
                    | "sftp"
                    | "nfs"
                    | "mms"
                    | "mmsh"
                    | "udp"
                    | "rtp"
                    | "dav"
                    | "davs"
            )
        );

    let drive_letter = decoded_path
        .as_deref()
        .and_then(extract_windows_drive_letter);
    let is_removable_or_non_system_drive = drive_letter
        .as_deref()
        .is_some_and(|d| !d.eq_ignore_ascii_case("C"));

    MediaSourceClassification {
        scheme,
        decoded_path,
        is_network_source,
        drive_letter,
        is_removable_or_non_system_drive,
    }
}

fn extract_scheme(raw: &str) -> Option<String> {
    let pos = raw.find("://")?;
    let candidate = &raw[..pos];
    if candidate.is_empty()
        || !candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    Some(candidate.to_ascii_lowercase())
}

fn strip_scheme_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn is_windows_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn extract_windows_drive_letter(path: &str) -> Option<String> {
    if is_windows_drive_path(path) {
        Some((path.as_bytes()[0] as char).to_ascii_uppercase().to_string())
    } else {
        None
    }
}

/// Decode UTF-8 (with or without BOM) or UTF-16LE (with BOM) text files.
pub fn decode_text(bytes: &[u8]) -> Result<String, PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 {
            return Err(PluginError::Malformed("truncated UTF-16LE sequence"));
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .filter(|u| *u != 0)
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok(String::from_utf8_lossy(rest).into_owned());
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// Convert a Windows FILETIME (100-ns ticks since 1601-01-01T00:00:00Z) to RFC 3339 UTC.
pub fn filetime_to_rfc3339(ticks: i64) -> Option<String> {
    if ticks <= 0 {
        return None;
    }
    let ticks_i128 = i128::from(ticks);
    let seconds_since_1601 = ticks_i128.div_euclid(FILETIME_TICKS_PER_SECOND);
    let subsec_ticks = ticks_i128.rem_euclid(FILETIME_TICKS_PER_SECOND) as u32;
    let unix_seconds_i128 = seconds_since_1601 - FILETIME_UNIX_OFFSET_SECONDS;
    let unix_seconds = i64::try_from(unix_seconds_i128).ok()?;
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
    let millis = (subsec_ticks * 100) / 1_000_000;
    if millis == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
        ))
    }
}

/// Convert a Windows Photos timestamp column value (64-bit FILETIME or ISO string) to RFC 3339.
pub fn normalize_photos_timestamp(int_val: Option<i64>, str_val: Option<&str>) -> Option<String> {
    if let Some(n) = int_val {
        if n >= 100_000_000_000_000_000 {
            return filetime_to_rfc3339(n);
        }
        // Fallback if stored as Unix seconds.
        if (946_684_800..=4_102_444_800).contains(&n) {
            return unix_seconds_to_rfc3339(n);
        }
    }
    if let Some(s) = str_val {
        let trimmed = s.trim();
        if trimmed.len() >= 19 && trimmed.as_bytes()[4] == b'-' && trimmed.as_bytes()[7] == b'-' {
            return Some(trimmed.to_owned());
        }
        if let Ok(n) = trimmed.parse::<i64>() {
            return normalize_photos_timestamp(Some(n), None);
        }
    }
    None
}

fn unix_seconds_to_rfc3339(unix_seconds: i64) -> Option<String> {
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
