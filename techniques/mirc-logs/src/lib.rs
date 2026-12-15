//! Historical mIRC user log: one structural session-start observation, not chat history.
mod model;
mod reader;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use chrono::{Datelike, NaiveDateTime};
use model::{MAX_LINE_BYTES, MAX_LINES, MAX_PHYSICAL_BYTES, PLUGIN_ID, PLUGIN_VERSION};
use reader::{check_cancelled, read_staged};
use serde_json::Value;
use std::sync::{Arc, atomic::AtomicBool};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, code: &'static str, message: &'static str) -> Result<(), PluginError>;
}

/// Never emit an artifact until the entire supported file has been read and
/// its bounded line grammar checked. The staged basename is not evidence of
/// application provenance: original source path and acquisition still matter.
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
    let Some(_source) = input.metadata.get("source_path").and_then(Value::as_str)
        .and_then(valid_source) else {
        sink.warning("UNSUPPORTED_MIRC_LOG_SOURCE", "Source is not a supported per-user mIRC log; no file was read.")?;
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
    match parse_lines(&staged.bytes, &cancelled)? {
        Some(event) => {
            check_cancelled(&cancelled)?;
            sink.artifact(Artifact {
                artifact_type: "chat.mirc_log_session",
                category: "communications",
                attributes: Attributes { event_kind: "session_start", local_clock: event.local_clock,
                    clock_basis: "source_wall_clock_without_timezone" },
                // The log filename can itself be a private channel/nickname.
                // The surrounding input_id links the artifact to its staged
                // input without copying that filename or the Windows username.
                provenance: Provenance { source: "mIRC user log (path withheld)".to_owned(), record_path: format!("/line/{}", event.line),
                    parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
                sensitivity: "private",
            })?;
            stats.artifacts = 1;
        }
        None => {
            sink.warning("UNSUPPORTED_MIRC_LOG_FORMAT", "Log has no validated historic session header; this does not imply absence of IRC activity.")?;
            stats.warnings += 1;
        }
    }
    Ok(stats)
}

/// Only a direct child of a Windows per-user Roaming mIRC/logs folder, or the
/// legacy XP Application Data equivalent. Accept image-relative and /-absolute
/// representations plus native DOS drive paths; never normalize traversal,
/// mixed slashes, UNC aliases, extra subfolders, or misleading substrings.
fn valid_source(source: &str) -> Option<&str> {
    if source.is_empty() || source.len() > 1024 || source.chars().any(char::is_control) { return None; }
    let raw = source.as_bytes();
    let drive = raw.len() >= 3 && raw[0].is_ascii_alphabetic() && raw[1] == b':' && raw[2] == b'\\';
    if source.starts_with("//") || source.starts_with("\\\\") || (!drive && source.contains('\\')) { return None; }
    let rest = if drive { &source[3..] } else { source.strip_prefix('/').unwrap_or(source) };
    let sep = if drive { '\\' } else { '/' };
    if rest.contains(':') || rest.contains(if drive { '/' } else { '\\' }) { return None; }
    let parts: Vec<_> = rest.split(sep).collect();
    if parts.iter().any(|part| part.is_empty() || *part == "." || *part == ".."
        || part.ends_with([' ', '.']) || part.chars().any(char::is_control)) { return None; }
    // The actual shape is Users/<user>/AppData/Roaming/mIRC/logs/<file>
    // and Documents and Settings/<user>/Application Data/mIRC/logs/<file>.
    let vista = parts.len() == 7 && parts[0].eq_ignore_ascii_case("Users")
        && parts[2].eq_ignore_ascii_case("AppData") && parts[3].eq_ignore_ascii_case("Roaming")
        && parts[4].eq_ignore_ascii_case("mIRC") && parts[5].eq_ignore_ascii_case("logs");
    let xp = parts.len() == 6 && parts[0].eq_ignore_ascii_case("Documents and Settings")
        && parts[2].eq_ignore_ascii_case("Application Data") && parts[3].eq_ignore_ascii_case("mIRC")
        && parts[4].eq_ignore_ascii_case("logs");
    if !(vista || xp) { return None; }
    let user = parts[1];
    if user.len() > 128 || user.contains('/') || user.contains(':') || user.ends_with(' ') { return None; }
    let name = parts.last()?;
    if name.len() > 128 || !name.to_ascii_lowercase().ends_with(".log") || name.len() <= 4
        || name.chars().any(|c| !(c.is_ascii_alphanumeric() || "._-#+[]{}".contains(c))) { return None; }
    Some(source)
}

struct Event { line: usize, local_clock: String }
fn parse_lines(bytes: &[u8], cancelled: &AtomicBool) -> Result<Option<Event>, PluginError> {
    if bytes.is_empty() || !bytes.ends_with(b"\n") { return Ok(None); }
    let mut state = 0_u8; // 0: header, 1: ident, 2: body, 3: closed
    let mut event = None;
    let mut line_number = 0;
    let mut initial_blank = false;
    for raw in bytes.split_inclusive(|byte| *byte == b'\n') {
        check_cancelled(cancelled)?;
        line_number += 1;
        if line_number > MAX_LINES || raw.len() > MAX_LINE_BYTES { return Err(PluginError::RecordLimit); }
        let line = raw.strip_suffix(b"\n").ok_or(PluginError::Malformed)?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.is_ascii() || line.contains(&0) { return Ok(None); }
        if state == 0 && line.is_empty() && !initial_blank { initial_blank = true; continue; }
        match state {
            0 => {
                let Some(stamp) = line.strip_prefix(b"Session Start: ").and_then(parse_local_clock) else { return Ok(None); };
                event = Some(Event { line: line_number, local_clock: stamp });
                state = 1;
            }
            1 => {
                let Some(ident) = line.strip_prefix(b"Session Ident: ") else { return Ok(None); };
                if ident.is_empty() || ident.len() > 256 || ident.contains(&0) { return Ok(None); }
                state = 2;
            }
            2 => {
                if line.starts_with(b"*** ") || line.starts_with(b"* ")
                    || (line.starts_with(b"<") && line.iter().take(100).position(|byte| *byte == b'>').is_some_and(|i| i > 1)) {
                    continue;
                }
                if line.starts_with(b"Session Close: ") && line[15..].len() == 24
                    && parse_local_clock(&line[15..]).is_some() { state = 3; continue; }
                return Err(PluginError::Malformed);
            }
            _ => return Err(PluginError::Malformed),
        }
    }
    if state < 2 { return Ok(None); }
    Ok(event)
}

/// Validate an English mIRC historical session-header calendar and retain its
/// exact unzoned notation. No UTC conversion; acquisition timezone is unknown.
fn parse_local_clock(raw: &[u8]) -> Option<String> {
    if raw.len() != 24 || raw[3] != b' ' || raw[7] != b' ' || raw[10] != b' '
        || raw[13] != b':' || raw[16] != b':' || raw[19] != b' '
        || !raw[..3].iter().chain(&raw[4..7]).all(u8::is_ascii_alphabetic)
        || !(raw[8] == b' ' || raw[8].is_ascii_digit())
        || !raw[9].is_ascii_digit()
        || !raw[11..13].iter().chain(&raw[14..16]).chain(&raw[17..19]).chain(&raw[20..24]).all(u8::is_ascii_digit) {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let parsed = NaiveDateTime::parse_from_str(text, "%a %b %e %H:%M:%S %Y").ok()?;
    if !(1970..=2100).contains(&parsed.year()) { return None; }
    Some(text.to_owned())
}

#[cfg(test)]
mod unit {
    use super::*;
    #[test]
    fn only_direct_per_user_original_paths() {
        for path in ["Users/u/AppData/Roaming/mIRC/logs/chat.log",
            "/Users/u/AppData/Roaming/mIRC/logs/#channel.log",
            "C:\\Users\\u\\AppData\\Roaming\\mIRC\\logs\\chat.log",
            "Documents and Settings/u/Application Data/mIRC/logs/chat.log"] {
            assert!(valid_source(path).is_some(), "{path}");
        }
        for path in ["Users/u/Downloads/mIRC/logs/chat.log", "tmp/Users/u/AppData/Roaming/mIRC/logs/chat.log",
            "Users/u/AppData/Roaming/mIRC/logs/network/chat.log",
            "Users/u/AppData/Roaming/mIRC/logs/chat.log-wal", "Users/u/AppData/Roaming/mIRC/logs/.log",
            "Users/u/AppData/Roaming/mIRC/logs/../chat.log", "Users/u/AppData/Roaming/mIRC/logs/chat.txt",
            "Users/u/AppData/Roaming/mIRC/logs/chat.log:ads", "//host/Users/u/AppData/Roaming/mIRC/logs/chat.log",
            "C:\\Users/u/AppData/Roaming/mIRC/logs/chat.log", "C:/Users/u/AppData/Roaming/mIRC/logs/chat.log"] {
            assert!(valid_source(path).is_none(), "{path}");
        }
    }
    #[test]
    fn strict_clock_calendar_and_weekday() {
        assert_eq!(parse_local_clock(b"Thu Feb 29 01:02:03 2024").as_deref(), Some("Thu Feb 29 01:02:03 2024"));
        for clock in [b"Tue Feb 29 01:02:03 2024".as_slice(), b"Thu Feb 30 01:02:03 2024",
            b"Thu Feb 29 24:02:03 2024", b"Thu Feb 29 01:02:03 2024Z", b"Thu Feb 29 01:02:03 202"] {
            assert!(parse_local_clock(clock).is_none());
        }
    }
}
