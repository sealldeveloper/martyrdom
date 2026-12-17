//! Experimental, opt-in structural parser for the v1.17.14 OpenCode application log.
//! Log bodies, run IDs, annotations, paths, causes and possible secrets never enter artifacts.
mod model;
mod reader;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use model::{MAX_LINE_BYTES, MAX_PHYSICAL_BYTES, MAX_RECORDS, PLUGIN_ID, PLUGIN_VERSION};
use reader::{check_cancelled, read_staged};
use serde_json::Value;
use std::sync::{Arc, atomic::AtomicBool};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, code: &'static str, message: &'static str) -> Result<(), PluginError>;
}

/// Verify the complete bounded log before emitting an event. In particular, a
/// malformed tail cannot produce a partial success or a misleading sample.
pub fn parse_input(input: &InputMessage, config: &ParseConfig, cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    if config.max_input_bytes == 0 || config.max_input_bytes > MAX_PHYSICAL_BYTES {
        return Err(PluginError::InvalidConfig);
    }
    if !input.companions.is_empty() || input.metadata.contains_key("materialization")
        || input.staged_path.as_os_str().len() > 16 * 1024 { return Err(PluginError::UnsupportedInput); }
    // KAPE's log root is recursive; the manifest's basename/path selector
    // also routes nested lookalikes. Skip those safely before staged I/O so
    // an unrelated nested log cannot fail the entire selected technique.
    let source = input.metadata.get("source_path").and_then(Value::as_str);
    if !source.is_some_and(valid_source)
        || input.metadata.get("sourcePath").is_some_and(|v| v.as_str() != source)
        || input.metadata.get("basename").is_some_and(|v| v.as_str() != Some("opencode.log")) {
        sink.warning("UNSUPPORTED_OPENCODE_SOURCE", "Not a direct OpenCode application log; no staged file was read.")?;
        return Ok(ParseStats { warnings: 1, ..ParseStats::default() });
    }
    #[cfg(windows)]
    require_local_windows_stage(&input.staged_path)?;
    let declared_size = input.metadata.get("size").and_then(Value::as_u64)
        .ok_or(PluginError::Protocol)?;
    if declared_size > config.max_input_bytes { return Err(PluginError::InputLimit); }
    let staged = read_staged(&input.staged_path, config.max_input_bytes, Some(declared_size), &cancelled)?;
    let records = parse_lines(&staged.bytes, &cancelled)?;
    let mut stats = ParseStats { bytes_read: staged.staged_size, ..ParseStats::default() };
    for (line_number, byte_offset, timestamp, level) in records {
        check_cancelled(&cancelled)?;
        sink.artifact(Artifact {
            artifact_type: "chat.opencode_log_event", category: "chat", sensitivity: "private",
            timestamp,
            attributes: Attributes { level },
            provenance: Provenance { source: "opencode_v1_17_14_structured_log", line_number,
                byte_offset, parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

/// Only a direct opencode.log under the pinned KAPE OpenCode Logs directory;
/// the recursive KAPE root and coarse manifest selector are not sufficient.
fn valid_source(source: &str) -> bool {
    if source.is_empty() || source.len() > 4096 || source.chars().any(char::is_control)
        || source.starts_with("//") || source.starts_with("\\\\") { return false; }
    let raw = source.as_bytes();
    let drive = raw.len() >= 3 && raw[0].is_ascii_alphabetic() && raw[1] == b':'
        && (raw[2] == b'/' || raw[2] == b'\\');
    let rest = if drive { &source[3..] } else { source.strip_prefix('/').unwrap_or(source) };
    if (!drive && source.starts_with('\\')) || rest.contains(':') { return false; }
    let sep = if drive && raw[2] == b'\\' { '\\' } else { '/' };
    if rest.contains(if sep == '/' { '\\' } else { '/' }) { return false; }
    let parts: Vec<_> = rest.split(sep).collect();
    if parts.len() != 7 || !parts[0].eq_ignore_ascii_case("Users")
        || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..")
        || parts[1].len() > 255 || parts[1].ends_with([' ', '.'])
        || parts[1].bytes().any(|b| b"<>:\"|?*".contains(&b)) || windows_device_name(parts[1]) {
        return false;
    }
    [".local", "share", "opencode", "log"].iter().zip(parts[2..6].iter())
        .all(|(expected, actual)| actual.eq_ignore_ascii_case(expected))
        && parts[6] == "opencode.log"
}

// Extract the profile even from nested KAPE log lookalikes: a warning frame
// must not echo a profile-derived input ID merely because the source is skipped.
pub(crate) fn source_profile_name(source: &str) -> Option<&str> {
    if source.len() > 4096 || source.chars().any(char::is_control)
        || source.starts_with("//") || source.starts_with("\\\\") { return None; }
    let b = source.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':'
        && matches!(b[2], b'/' | b'\\');
    let rest = if drive { &source[3..] } else { source.strip_prefix('/').unwrap_or(source) };
    let sep = if drive && b[2] == b'\\' { '\\' } else { '/' };
    let mut parts = rest.split(sep);
    if !parts.next()?.eq_ignore_ascii_case("Users") { return None; }
    let profile = parts.next()?;
    (!profile.is_empty() && profile.len() <= 255 && !profile.contains(['/', '\\', ':'])
        && profile != "." && profile != "..").then_some(profile)
}

/// The only grammar accepted is the v1.17.14 logger's ordered public prefix:
/// timestamp=ISO-Z level=DEBUG|INFO|WARN|ERROR run=<8 hex digits>.
/// The remaining line is entirely opaque and intentionally never decoded or
/// reflected. Its content can include credentials, prompts and tool outputs.
fn parse_lines(bytes: &[u8], cancelled: &AtomicBool) -> Result<Vec<(usize, u64, String, &'static str)>, PluginError> {
    if bytes.is_empty() || !bytes.ends_with(b"\n") || bytes.contains(&0) { return Err(PluginError::Malformed); }
    let mut records = Vec::new();
    let mut offset = 0_u64;
    for raw in bytes.split_inclusive(|b| *b == b'\n') {
        check_cancelled(cancelled)?;
        if records.len() >= MAX_RECORDS { return Err(PluginError::RecordLimit); }
        if raw.len() > MAX_LINE_BYTES { return Err(PluginError::InputLimit); }
        let body = raw[..raw.len()-1].strip_suffix(b"\r").unwrap_or(&raw[..raw.len()-1]);
        if body.contains(&b'\r') || body.is_empty() { return Err(PluginError::Malformed); }
        let (timestamp, level) = parse_prefix(body)?;
        records.push((records.len() + 1, offset, timestamp, level));
        offset += raw.len() as u64;
    }
    Ok(records)
}
fn parse_prefix(line: &[u8]) -> Result<(String, &'static str), PluginError> {
    let rest = line.strip_prefix(b"timestamp=").ok_or(PluginError::Malformed)?;
    if rest.len() < 24 { return Err(PluginError::Malformed); }
    let timestamp = &rest[..24];
    if !valid_timestamp(timestamp) { return Err(PluginError::Malformed); }
    let rest = rest[24..].strip_prefix(b" level=").ok_or(PluginError::Malformed)?;
    let (level, rest): (&'static str, &[u8]) = ["DEBUG", "INFO", "WARN", "ERROR"]
        .into_iter().find_map(|level| rest.strip_prefix(level.as_bytes())
            .and_then(|tail| tail.strip_prefix(b" run=").map(|body| (level, body))))
        .ok_or(PluginError::Malformed)?;
    let run = rest.get(..8).ok_or(PluginError::Malformed)?;
    if !run.iter().all(u8::is_ascii_hexdigit) ||
        !matches!(rest.get(8), None | Some(b' ')) { return Err(PluginError::Malformed); }
    if let Some(tail) = rest.get(9..) {
        // Logger JSON-escapes private strings, but don't enforce its highly
        // version-sensitive body grammar; just ensure it is a single valid UTF-8 line.
        if tail.is_empty() || std::str::from_utf8(tail).is_err() { return Err(PluginError::Malformed); }
    }
    let text = std::str::from_utf8(timestamp).map_err(|_| PluginError::Malformed)?.to_owned();
    Ok((text, level))
}
fn valid_timestamp(ts: &[u8]) -> bool {
    if ts.len() != 24 { return false; }
    for (i, byte) in ts.iter().copied().enumerate() {
        let expected = match i { 4 | 7 => Some(b'-'), 10 => Some(b'T'), 13 | 16 => Some(b':'),
            19 => Some(b'.'), 23 => Some(b'Z'), _ => None };
        if expected.is_some_and(|x| byte != x) || expected.is_none() && !byte.is_ascii_digit() { return false; }
    }
    let d = |i: usize| (ts[i] - b'0') as u32;
    let year = d(0)*1000 + d(1)*100 + d(2)*10 + d(3);
    let month = d(5)*10 + d(6);
    let day = d(8)*10 + d(9);
    let hour = d(11)*10 + d(12);
    let min = d(14)*10 + d(15);
    let sec = d(17)*10 + d(18);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30,
        2 if leap => 29, 2 => 28, _ => 0 };
    year >= 1970 && day >= 1 && day <= days && hour < 24 && min < 60 && sec < 60
}

#[cfg(any(windows, test))]
fn windows_local_drive_root(text: &str) -> Option<[u16; 4]> {
    let b = text.as_bytes();
    if b.len() < 5 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' { return None; }
    let parts: Vec<_> = text[3..].split('\\').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "." || *p == ".." || p.contains(['/', ':'])
        || p.ends_with([' ', '.']) || p.chars().any(char::is_control) || windows_device_name(p)) { return None; }
    Some([b[0].to_ascii_uppercase() as u16, b':' as u16, b'\\' as u16, 0])
}
fn windows_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") { return true; }
    stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|s| matches!(s, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
}
#[cfg(any(windows, test))]
fn local_volume_device(target: &str) -> bool {
    let target = target.to_ascii_uppercase();
    target.strip_prefix("\\DEVICE\\HARDDISKVOLUME")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        || target.strip_prefix("\\DEVICE\\VOLUME{")
            .is_some_and(|s| s.strip_suffix('}').is_some_and(|guid| {
                guid.len() == 36 && guid.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
                })
            }))
}
#[cfg(any(windows, test))]
fn local_drive_type(kind: u32) -> bool { matches!(kind, 2 | 3) }
#[cfg(windows)]
fn require_local_windows_stage(path: &std::path::Path) -> Result<(), PluginError> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, QueryDosDeviceW, FILE_ATTRIBUTE_REPARSE_POINT};
    let text = path.to_str().ok_or(PluginError::UnsupportedInput)?;
    let root = windows_local_drive_root(text).ok_or(PluginError::UnsupportedInput)?;
    let drive = [root[0], root[1], 0];
    let mut resolved = [0_u16; 1024];
    let count = unsafe { QueryDosDeviceW(drive.as_ptr(), resolved.as_mut_ptr(), resolved.len() as u32) };
    if count == 0 { return Err(PluginError::UnsupportedInput); }
    let end = resolved.iter().position(|unit| *unit == 0).ok_or(PluginError::UnsupportedInput)?;
    let device = String::from_utf16(&resolved[..end]).map_err(|_| PluginError::UnsupportedInput)?;
    if !local_volume_device(&device) || !local_drive_type(unsafe { GetDriveTypeW(root.as_ptr()) }) {
        return Err(PluginError::UnsupportedInput);
    }
    let mut ancestor = std::path::PathBuf::from(&text[..3]);
    let parts: Vec<_> = text[3..].split('\\').collect();
    for part in &parts[..parts.len()-1] {
        ancestor.push(part);
        let meta = std::fs::symlink_metadata(&ancestor).map_err(|_| PluginError::UnsupportedInput)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PluginError::UnsupportedInput);
        }
    }
    Ok(())
}

#[cfg(test)]
mod unit {
    use super::*;
    #[test]
    fn exact_source_only() {
        for path in ["Users/alice/.local/share/opencode/log/opencode.log",
            "/Users/alice/.local/share/opencode/log/opencode.log",
            r"C:\Users\alice\.local\share\opencode\log\opencode.log"] {
            assert!(valid_source(path), "{path}");
            assert_eq!(source_profile_name(path), Some("alice"));
        }
        assert_eq!(source_profile_name("Users/alice/.local/share/opencode/log/nested/opencode.log"), Some("alice"));
        for path in ["Users/a/.local/share/opencode/log/sub/opencode.log",
            "Users/a/.local/share/opencode/log/opencode.LOG",
            "Users/a/.local/share/opencode/log/trace.jsonl",
            "Users/a/.local/share/opencode/opencode.log",
            "Users/a/.local/share/opencode/log/opencode.log:ADS",
            "Users/../a/.local/share/opencode/log/opencode.log",
            "//server/Users/a/.local/share/opencode/log/opencode.log",
            "Users/NUL/.local/share/opencode/log/opencode.log"] {
            assert!(!valid_source(path), "{path}");
        }
    }
    #[test]
    fn valid_utc_instants_and_gregorian_dates_only() {
        for ts in ["2026-07-06T21:08:22.134Z", "2024-02-29T23:59:59.999Z"] { assert!(valid_timestamp(ts.as_bytes())); }
        for ts in ["2026-02-29T00:00:00.000Z", "2026-07-32T00:00:00.000Z",
            "2026-01-01T24:00:00.000Z", "2026-01-01T00:60:00.000Z",
            "2026-01-01T00:00:60.000Z", "2026-01-01T00:00:00.000+00:00",
            "2026-01-01T00:00:00Z", "0000-01-01T00:00:00.000Z"] { assert!(!valid_timestamp(ts.as_bytes())); }
    }
    #[test]
    fn windows_staging_gates() {
        assert_eq!(windows_local_drive_root(r"C:\stage\opaque"), Some([67, 58, 92, 0]));
        for path in [r"\\server\share\file", r"\\?\C:\stage\file", r"C:stage\file",
            r"C:/stage/file", r"C:\stage\..\file", r"C:\stage\NUL.txt", r"C:\stage\file:ads"] {
            assert!(windows_local_drive_root(path).is_none(), "{path}");
        }
        for remote in [r"\Device\Mup", r"\Device\LanmanRedirector\host", r"\??\C:\stage"] { assert!(!local_volume_device(remote)); }
        assert!(local_volume_device(r"\Device\HarddiskVolume3"));
        assert!(!local_drive_type(4));
    }
}
