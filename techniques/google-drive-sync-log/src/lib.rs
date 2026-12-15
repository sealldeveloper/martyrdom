//! Offline legacy Windows Google Drive `user_default/sync_log.log` structural events.
//! Continuation bodies and header messages are never retained or emitted.
mod model;
mod reader;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use model::{MAX_LINE_BYTES, MAX_PHYSICAL_BYTES, MAX_RECORDS, PLUGIN_ID, PLUGIN_VERSION};
use reader::{check_cancelled, read_staged};
use chrono::{DateTime, Datelike, SecondsFormat};
use serde_json::Value;
use std::sync::{Arc, atomic::AtomicBool};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
}

/// Validate the *whole* staged file before emitting events. Any invalid header,
/// orphan continuation, truncated final line or bound failure yields no timeline.
pub fn parse_input(input: &InputMessage, config: &ParseConfig, cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    if config.max_input_bytes == 0 || config.max_input_bytes > MAX_PHYSICAL_BYTES {
        return Err(PluginError::InvalidConfig);
    }
    if !input.companions.is_empty() || input.metadata.contains_key("materialization")
        || input.staged_path.as_os_str().len() > 16 * 1024 { return Err(PluginError::UnsupportedInput); }
    #[cfg(windows)]
    require_local_windows_stage(&input.staged_path)?;
    let source = input.metadata.get("source_path").and_then(Value::as_str)
        .ok_or(PluginError::UnsupportedInput)?;
    if !valid_source(source) { return Err(PluginError::UnsupportedInput); }
    if input.metadata.get("sourcePath").is_some_and(|v| v.as_str() != Some(source))
        || input.metadata.get("basename").is_some_and(|v| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case("sync_log.log"))) {
        return Err(PluginError::UnsupportedInput);
    }
    // The coordinator supplies the original logical size. Require it so a
    // prefix staged as a smaller complete-looking file cannot be accepted.
    let declared_size = input.metadata.get("size").and_then(Value::as_u64)
        .ok_or(PluginError::Protocol)?;
    if declared_size > config.max_input_bytes { return Err(PluginError::InputLimit); }
    let staged = read_staged(&input.staged_path, config.max_input_bytes, Some(declared_size), &cancelled)?;
    let records = parse_lines(&staged.bytes, &cancelled)?;
    let mut stats = ParseStats { bytes_read: staged.staged_size, ..ParseStats::default() };
    for record in records {
        check_cancelled(&cancelled)?;
        sink.artifact(Artifact {
            artifact_type: "cloud.google_drive_sync_log_event", category: "cloud", sensitivity: "sensitive",
            attributes: Attributes { level: record.level, code_filename: record.filename, code_line: record.code_line },
            timestamp: record.timestamp,
            provenance: Provenance { source: "legacy_google_drive_sync_log", line_number: record.line_number,
                parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

/// Exact pinned KAPE legacy user path only. DriveFS is a different log format.
/// Input source_path is a selector, *never* copied into artifact output.
fn valid_source(source: &str) -> bool {
    if source.is_empty() || source.len() > 4096 || source.chars().any(char::is_control)
        || source.starts_with("//") || source.starts_with("\\\\") { return false; }
    let raw = source.as_bytes();
    let drive = raw.len() >= 3 && raw[0].eq_ignore_ascii_case(&b'C') && raw[1] == b':'
        && (raw[2] == b'/' || raw[2] == b'\\');
    let rest = if drive { &source[3..] } else { source.strip_prefix('/').unwrap_or(source) };
    if (!drive && source.starts_with('\\')) || rest.contains(':') { return false; }
    let sep = if drive && raw[2] == b'\\' { '\\' } else { '/' };
    if rest.contains(if sep == '/' { '\\' } else { '/' }) { return false; }
    let parts: Vec<_> = rest.split(sep).collect();
    if parts.len() != 8 || parts.iter().any(|s| s.is_empty() || *s == "." || *s == "..")
        || parts[1].len() > 255 || !parts[0].eq_ignore_ascii_case("Users") { return false; }
    ["AppData", "Local", "Google", "Drive", "user_default", "sync_log.log"]
        .iter().zip(parts[2..].iter()).all(|(expected, actual)| actual.eq_ignore_ascii_case(expected))
}

// A network:false worker must not resolve staged UNC/device/mapped-network paths.
// Staging ancestors are coordinator-controlled (not an openat2 ancestor guarantee).
#[cfg(windows)]
fn require_local_windows_stage(path: &std::path::Path) -> Result<(), PluginError> {
    use std::path::{Component, Prefix};
    let drive = match path.components().next() {
        Some(Component::Prefix(prefix)) if path.is_absolute() => match prefix.kind() {
            Prefix::Disk(letter) => letter, _ => return Err(PluginError::UnsupportedInput),
        }, _ => return Err(PluginError::UnsupportedInput),
    };
    let root = [drive as u16, b':' as u16, b'\\' as u16, 0];
    let kind = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) };
    if !matches!(kind, 2 | 3) { return Err(PluginError::UnsupportedInput); }
    Ok(())
}

struct Record { line_number: usize, timestamp: String, level: &'static str, filename: String, code_line: u32 }
fn parse_lines(bytes: &[u8], cancelled: &AtomicBool) -> Result<Vec<Record>, PluginError> {
    if bytes.is_empty() || !bytes.ends_with(b"\n") || bytes.contains(&0) { return Err(PluginError::Malformed); }
    let text = std::str::from_utf8(bytes).map_err(|_| PluginError::Malformed)?;
    let mut records = Vec::new();
    for (index, raw) in text.split_terminator('\n').enumerate() {
        check_cancelled(cancelled)?;
        if index >= 40_000 { return Err(PluginError::RecordLimit); }
        if raw.len() + 1 > MAX_LINE_BYTES { return Err(PluginError::InputLimit); }
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(record) = parse_header(line, index + 1)? {
            if records.len() >= MAX_RECORDS { return Err(PluginError::RecordLimit); }
            records.push(record);
        } else if records.is_empty() || looks_like_timestamp(line) {
            // Plaso joins continuations to private message. We never save them.
            // An invalid timestamp-like line must not masquerade as a continuation.
            return Err(PluginError::Malformed);
        }
    }
    if records.is_empty() { return Err(PluginError::Malformed); }
    Ok(records)
}
fn looks_like_timestamp(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 5 || !bytes[..4].iter().all(u8::is_ascii_digit) { return false; }
    let year = u16::from(bytes[0] - b'0') * 1000 + u16::from(bytes[1] - b'0') * 100
        + u16::from(bytes[2] - b'0') * 10 + u16::from(bytes[3] - b'0');
    bytes[4] == b'-' || (1970..=2100).contains(&year)
}
fn parse_header(line: &str, line_number: usize) -> Result<Option<Record>, PluginError> {
    if !looks_like_timestamp(line) { return Ok(None); }
    let date = line.get(..29).ok_or(PluginError::Malformed)?;
    let after = line.get(29..).ok_or(PluginError::Malformed)?;
    if !after.starts_with(' ') { return Err(PluginError::Malformed); }
    let (level, after) = after[1..].split_once(' ').ok_or(PluginError::Malformed)?;
    let level = match level {
        "DEBUG" => "DEBUG", "INFO" => "INFO", "WARNING" => "WARNING",
        "WARN" => "WARN", "ERROR" => "ERROR", "FATAL" => "FATAL",
        _ => return Err(PluginError::Malformed),
    };
    let (pid, after) = after.split_once(' ').ok_or(PluginError::Malformed)?;
    if !pid.starts_with("pid=") || !decimal(&pid[4..], 12) { return Err(PluginError::Malformed); }
    let (thread, after) = after.split_once(' ').ok_or(PluginError::Malformed)?;
    let (thread_id, name) = thread.split_once(':').ok_or(PluginError::Malformed)?;
    if !decimal(thread_id, 12) || name.is_empty() || name.len() > 128
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b)) { return Err(PluginError::Malformed); }
    let (code, _private_message) = after.trim_start_matches(' ').split_once(' ').ok_or(PluginError::Malformed)?;
    let (filename, line_text) = code.rsplit_once(':').ok_or(PluginError::Malformed)?;
    if filename.len() > 80 || !filename.ends_with(".py") || filename.starts_with('.')
        || !filename.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || !decimal(line_text, 7) { return Err(PluginError::Malformed); }
    let code_line: u32 = line_text.parse().map_err(|_| PluginError::Malformed)?;
    if code_line == 0 || code_line > 1_000_000 { return Err(PluginError::Malformed); }
    // Format grammar is fixed-width; chrono checks calendar and wall-clock,
    // while the explicit check disallows nonsensical offset hour/minute.
    let d = date.as_bytes();
    if d[4] != b'-' || d[7] != b'-' || d[10] != b' ' || d[13] != b':' || d[16] != b':'
        || !matches!(d[19], b',' | b'.') || d[23] != b' ' || !matches!(d[24], b'+' | b'-')
        || !d.iter().enumerate().all(|(i, b)| [4, 7, 10, 13, 16, 19, 23, 24].contains(&i) || b.is_ascii_digit())
        || d[25..27].iter().any(|b| !b.is_ascii_digit()) || d[27..29].iter().any(|b| !b.is_ascii_digit()) {
        return Err(PluginError::Malformed);
    }
    let offset_hour = (d[25]-b'0')*10 + d[26]-b'0';
    let offset_minute = (d[27]-b'0')*10 + d[28]-b'0';
    if offset_hour > 23 || offset_minute > 59 { return Err(PluginError::Malformed); }
    let mut normalized = date.to_owned();
    normalized.replace_range(19..20, ".");
    let time = DateTime::parse_from_str(&normalized, "%Y-%m-%d %H:%M:%S%.3f %z")
        .map_err(|_| PluginError::Malformed)?;
    if !(1970..=2100).contains(&time.year()) { return Err(PluginError::Malformed); }
    Ok(Some(Record { line_number, timestamp: time.to_rfc3339_opts(SecondsFormat::Millis, true),
        level, filename: filename.to_owned(), code_line }))
}
fn decimal(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && value.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod unit {
    use super::*;
    #[test]
    fn accepts_only_pinned_legacy_source() {
        for s in ["Users/alice/AppData/Local/Google/Drive/user_default/sync_log.log",
            "/Users/alice/AppData/Local/Google/Drive/user_default/sync_log.log",
            r"C:\Users\alice\AppData\Local\Google\Drive\user_default\sync_log.log"] {
            assert!(valid_source(s), "{s}");
        }
        for s in ["Users/u/AppData/Local/Google/DriveFS/user_default/sync_log.log",
            "Users/u/AppData/Local/Google/Drive/other/sync_log.log",
            "Users/u/AppData/Local/Google/Drive/user_default/sync_log.log.bak",
            "Users/u/AppData/Local/Google/Drive/user_default/sub/sync_log.log",
            "Users/u/AppData/Local/Google/Drive/user_default/../sync_log.log",
            "//server/Users/u/AppData/Local/Google/Drive/user_default/sync_log.log",
            "Users/u/AppData/Local/Google/Drive/user_default/sync_log.log/",
            "Users/u/AppData/Local/Google/Drive/user_default/sync_log.log:ads"] {
            assert!(!valid_source(s), "{s}");
        }
    }
    #[cfg(windows)]
    #[test]
    fn reject_unc_device_and_relative_staging() {
        for path in [r"\\server\share\stage", r"\\?\C:\stage", "stage"] {
            assert!(require_local_windows_stage(std::path::Path::new(path)).is_err());
        }
    }
}
