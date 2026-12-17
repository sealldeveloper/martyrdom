//! Telegram Desktop plaintext *main log* lifecycle markers; no chat, auth, or raw log messages.
mod model;
mod reader;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use chrono::NaiveDate;
use model::{MAX_LIFECYCLE_EVENTS, MAX_LINE_BYTES, MAX_LINES, MAX_PHYSICAL_BYTES, PLUGIN_ID, PLUGIN_VERSION};
use reader::{check_cancelled, read_staged};
use serde_json::Value;
use std::sync::{Arc, atomic::AtomicBool};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, code: &'static str, message: &'static str) -> Result<(), PluginError>;
}

/// Validate the *whole* file before emitting any event, to avoid a plausible
/// partial lifecycle sequence when a later record is corrupt or over limit.
pub fn parse_input(input: &InputMessage, config: &ParseConfig, cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    if config.max_input_bytes == 0 || config.max_input_bytes > MAX_PHYSICAL_BYTES {
        return Err(PluginError::InvalidConfig);
    }
    if !input.companions.is_empty() || input.metadata.contains_key("materialization")
        || input.staged_path.as_os_str().len() > 16 * 1024 {
        return Err(PluginError::UnsupportedInput);
    }
    let mut stats = ParseStats::default();
    let Some(source) = input.metadata.get("source_path").and_then(Value::as_str)
        .and_then(valid_source) else {
        sink.warning("UNSUPPORTED_TELEGRAM_LOG_SOURCE", "Source is not a supported Windows Telegram Desktop main log location; no file was read.")?;
        stats.warnings += 1;
        return Ok(stats);
    };
    let declared_size = match input.metadata.get("size") {
        None => None,
        Some(value) => Some(value.as_u64().or_else(|| {
            let text = value.as_str()?;
            (text.len() <= 20 && !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                .then(|| text.parse::<u64>().ok()).flatten()
        }).ok_or(PluginError::Protocol)?),
    };
    if declared_size.is_some_and(|size| size > config.max_input_bytes) { return Err(PluginError::InputLimit); }
    let staged = read_staged(&input.staged_path, config.max_input_bytes, declared_size, &cancelled)?;
    stats.bytes_read = staged.staged_size;
    let events = parse_lines(&staged.bytes, &cancelled)?;
    for event in events {
        check_cancelled(&cancelled)?;
        sink.artifact(Artifact {
            artifact_type: "chat.telegram_log_lifecycle",
            category: "communications",
            attributes: Attributes { event_kind: event.kind, local_clock: event.local_clock,
                clock_basis: "device_local_without_timezone" },
            provenance: Provenance { source: source.to_owned(), record_path: format!("/line/{}", event.line),
                parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
            sensitivity: "private",
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

/// Exact per-user Windows Roaming root, not arbitrary pathContains substring;
/// excludes portable working directories and the recursive KAPE Downloads root.
fn valid_source(source: &str) -> Option<&str> {
    if source.is_empty() || source.len() > 1024 || source.chars().any(char::is_control) { return None; }
    let raw = source.as_bytes();
    let drive = raw.len() >= 3 && raw[0].is_ascii_alphabetic() && raw[1] == b':'
        && (raw[2] == b'/' || raw[2] == b'\\');
    let rest = if drive { &source[3..] } else { source.trim_start_matches('/') };
    if source.starts_with("//") || source.starts_with("\\\\") || rest.contains(':') { return None; }
    let sep = if drive && raw[2] == b'\\' { '\\' } else { '/' };
    if rest.contains(if sep == '/' { '\\' } else { '/' }) { return None; }
    if !drive && source.starts_with('\\') { return None; }
    let parts: Vec<_> = rest.split(sep).collect();
    if parts.len() != 6 || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") { return None; }
    if !parts[0].eq_ignore_ascii_case("Users") || !parts[2].eq_ignore_ascii_case("AppData")
        || !parts[3].eq_ignore_ascii_case("Roaming")
        || !parts[4].eq_ignore_ascii_case("Telegram Desktop")
        || !parts[5].eq_ignore_ascii_case("log.txt") { return None; }
    Some(source)
}

struct Event { line: usize, local_clock: String, kind: &'static str }
fn parse_lines(bytes: &[u8], cancelled: &AtomicBool) -> Result<Vec<Event>, PluginError> {
    if bytes.is_empty() || !bytes.ends_with(b"\n") { return Err(PluginError::Malformed); }
    let mut events = Vec::new();
    let mut has_launch = false;
    let mut has_log_start = false;
    let mut line_number = 0usize;
    for raw in bytes.split_inclusive(|b| *b == b'\n') {
        check_cancelled(cancelled)?;
        line_number += 1;
        if line_number > MAX_LINES || raw.len() > MAX_LINE_BYTES { return Err(PluginError::RecordLimit); }
        let content = raw.strip_suffix(b"\n").ok_or(PluginError::Malformed)?;
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if content.len() < 22 || content[0] != b'[' || content[20] != b']' || content[21] != b' ' {
            return Err(PluginError::Malformed);
        }
        let stamp = &content[1..20];
        let local_clock = parse_local_clock(stamp).ok_or(PluginError::Malformed)?;
        let message = &content[22..];
        let kind = if message.starts_with(b"Launched version: ") {
            has_launch = true;
            Some("launch")
        } else if message == b"Logs started" {
            has_log_start = true;
            Some("logs_started")
        } else if message.starts_with(b"Moved logging from '") && message.ends_with(b"'!")
            && message.windows(6).any(|part| part == b"' to '") {
            Some("logging_moved")
        } else { None };
        if let Some(kind) = kind {
            if events.len() >= MAX_LIFECYCLE_EVENTS { return Err(PluginError::RecordLimit); }
            events.push(Event { line: line_number, local_clock, kind });
        }
    }
    // Both markers are produced by the pinned first-party logger. A path and
    // date alone cannot identify an arbitrary user-authored plaintext log.
    // Startup-incomplete logs are intentionally outside this limited parser.
    if !has_launch || !has_log_start { return Err(PluginError::Malformed); }
    Ok(events)
}

fn parse_local_clock(raw: &[u8]) -> Option<String> {
    if raw.len() != 19 || !raw.iter().enumerate().all(|(i, b)| {
        if matches!(i, 4 | 7) { *b == b'.' }
        else if i == 10 { *b == b' ' }
        else if i == 13 || i == 16 { *b == b':' }
        else { b.is_ascii_digit() }
    }) { return None; }
    let as_text = std::str::from_utf8(raw).ok()?;
    let year = as_text[0..4].parse().ok()?;
    if !(2000..=2100).contains(&year) { return None; }
    NaiveDate::from_ymd_opt(year, as_text[5..7].parse().ok()?, as_text[8..10].parse().ok()?)?
        .and_hms_opt(as_text[11..13].parse().ok()?, as_text[14..16].parse().ok()?,
            as_text[17..19].parse().ok()?)?;
    // Keep the original wall-clock notation; no local timezone or UTC inference.
    Some(as_text.to_owned())
}

#[cfg(test)]
mod unit {
    use super::*;
    #[test]
    fn exact_windows_user_main_log_only() {
        for s in ["Users/u/AppData/Roaming/Telegram Desktop/log.txt",
            "/Users/u/AppData/Roaming/Telegram Desktop/log.txt",
            "C:\\Users\\u\\AppData\\Roaming\\Telegram Desktop\\log.txt"] {
            assert!(valid_source(s).is_some(), "{s}");
        }
        for s in ["tmp/Users/u/AppData/Roaming/Telegram Desktop/log.txt",
            "Users/u/AppData/Roaming/Telegram Desktop/tdata/log.txt",
            "Users/u/AppData/Roaming/Telegram Desktop/log_start0.txt",
            "Users/u/Downloads/log.txt",
            "Users/u/AppData/Roaming/Telegram Desktop/../log.txt",
            "//server/Users/u/AppData/Roaming/Telegram Desktop/log.txt",
            "C:\\Users/u/AppData/Roaming/Telegram Desktop/log.txt"] {
            assert!(valid_source(s).is_none(), "{s}");
        }
    }
    #[test]
    fn rejects_invalid_local_calendar_and_unzoned_time() {
        assert!(parse_local_clock(b"2024.02.29 23:59:59").is_some());
        for s in [b"2024.02.30 23:59:59".as_slice(), b"2023.02.29 10:00:00",
            b"2024.01.01 24:00:00", b"2024-01-01 10:00:00", b"1999.12.31 12:00:00"] {
            assert!(parse_local_clock(s).is_none());
        }
    }
}
