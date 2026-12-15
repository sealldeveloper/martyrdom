//! Offline MEGAsync 5.7.1 log *structure* only. No message, thread or full
//! timestamp is retained, and a log entry never implies sync success.
mod model;
mod reader;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use model::{MAX_LINE_BYTES, MAX_LINES, MAX_PHYSICAL_BYTES, MAX_RECORDS, PLUGIN_ID};
use reader::{check_cancelled, read_staged};
use serde_json::Value;
use std::sync::{Arc, atomic::AtomicBool};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
}

/// Validate the entire complete staged file before emitting a single event.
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
    #[cfg(windows)]
    require_local_windows_stage(&input.staged_path)?;
    let source = input.metadata.get("source_path").and_then(Value::as_str)
        .ok_or(PluginError::UnsupportedInput)?;
    if !valid_source(source) { return Err(PluginError::UnsupportedInput); }
    if input.metadata.get("sourcePath").is_some_and(|v| v.as_str() != Some(source))
        || input.metadata.get("basename").is_some_and(|v| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case("MEGAsync.log"))) {
        return Err(PluginError::UnsupportedInput);
    }
    // Require original logical size so a convincing prefix cannot be accepted.
    let declared_size = input.metadata.get("size").and_then(Value::as_u64)
        .ok_or(PluginError::Protocol)?;
    if declared_size > config.max_input_bytes { return Err(PluginError::InputLimit); }
    let staged = read_staged(&input.staged_path, config.max_input_bytes, Some(declared_size), &cancelled)?;
    let records = parse_lines(&staged.bytes, &cancelled)?;
    let mut stats = ParseStats { bytes_read: staged.staged_size, ..ParseStats::default() };
    for record in records {
        check_cancelled(&cancelled)?;
        sink.artifact(Artifact {
            artifact_type: "cloud.megasync_log_level", category: "cloud", sensitivity: "sensitive",
            attributes: Attributes { level: record.level, utc_clock: record.utc_clock },
            provenance: Provenance { source: "megasync_log", line_number: record.line_number,
                byte_offset: record.byte_offset, parser: PLUGIN_ID },
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

/// Only KAPE's Windows per-user data directory, at image root or a DOS drive.
/// Neither the install directory nor its debug Desktop log is selected.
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
    if parts.len() != 8 || !parts[0].eq_ignore_ascii_case("Users")
        || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..")
        || parts[1].len() > 255 || parts[1].ends_with([' ', '.'])
        || parts[1].bytes().any(|b| b"<>:\"|?*".contains(&b))
        || windows_device_name(parts[1]) { return false; }
    ["AppData", "Local", "Mega Limited", "MEGAsync", "logs", "MEGAsync.log"]
        .iter().zip(parts[2..].iter()).all(|(expected, actual)| actual.eq_ignore_ascii_case(expected))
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
    // Resolve DOS aliases before *any* metadata/open to avoid remote contact.
    let drive = [root[0], root[1], 0];
    let mut resolved = [0_u16; 1024];
    let count = unsafe { QueryDosDeviceW(drive.as_ptr(), resolved.as_mut_ptr(), resolved.len() as u32) };
    if count == 0 { return Err(PluginError::UnsupportedInput); }
    let end = resolved.iter().position(|unit| *unit == 0).ok_or(PluginError::UnsupportedInput)?;
    let device = String::from_utf16(&resolved[..end]).map_err(|_| PluginError::UnsupportedInput)?;
    if !local_volume_device(&device) || !local_drive_type(unsafe { GetDriveTypeW(root.as_ptr()) }) {
        return Err(PluginError::UnsupportedInput);
    }
    // Coordinator staging owns ancestors; reject all reparse-point parents.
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

struct Record { line_number: usize, byte_offset: u64, utc_clock: String, level: &'static str }
fn parse_lines(bytes: &[u8], cancelled: &AtomicBool) -> Result<Vec<Record>, PluginError> {
    if bytes.is_empty() || !bytes.ends_with(b"\n") || bytes.contains(&0) { return Err(PluginError::Malformed); }
    let text = std::str::from_utf8(bytes).map_err(|_| PluginError::Malformed)?;
    let mut records = Vec::new();
    let mut offset = 0_usize;
    let mut can_repeat = false;
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        check_cancelled(cancelled)?;
        if index >= MAX_LINES { return Err(PluginError::RecordLimit); }
        if raw.len() > MAX_LINE_BYTES { return Err(PluginError::InputLimit); }
        let line = raw.strip_suffix('\n').unwrap().strip_suffix('\r')
            .unwrap_or_else(|| raw.strip_suffix('\n').unwrap());
        if line.contains('\r') { return Err(PluginError::Malformed); }
        if line == "----------------------------- program start -----------------------------" {
            // Source writer appends this on startup, potentially mid-file.
            can_repeat = false;
        } else if line.starts_with("[repeated x") {
            if !can_repeat || !valid_repeat(line) { return Err(PluginError::Malformed); }
            can_repeat = false; // never create phantom events for repetitions
        } else {
            if records.len() >= MAX_RECORDS { return Err(PluginError::RecordLimit); }
            let (clock, level) = parse_header(line)?;
            records.push(Record { line_number: index + 1, byte_offset: offset as u64,
                utc_clock: clock.to_owned(), level });
            can_repeat = true;
        }
        offset += raw.len();
    }
    if records.is_empty() { return Err(PluginError::Malformed); }
    Ok(records)
}
fn valid_repeat(line: &str) -> bool {
    let Some(n) = line.strip_prefix("[repeated x").and_then(|s| s.strip_suffix(']')) else { return false; };
    n.len() <= 10 && !n.is_empty() && !n.starts_with('0')
        && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u32>().is_ok()
}
/// Fixed-width 5.7.1 Windows logger header. Messages are opaque and discarded;
/// even an apparent version/path/transfer marker is not examined.
fn parse_header(line: &str) -> Result<(&str, &'static str), PluginError> {
    let b = line.as_bytes();
    if b.len() < 29 || b[2] != b'/' || b[5] != b'-' || b[8] != b':' || b[11] != b':' || b[14] != b'.'
        || b[21] != b' ' || !b[..21].iter().enumerate().all(|(i, byte)| [2, 5, 8, 11, 14].contains(&i) || byte.is_ascii_digit()) {
        return Err(PluginError::Malformed);
    }
    let number = |range: std::ops::Range<usize>| -> u8 {
        (b[range.start] - b'0') * 10 + (b[range.start + 1] - b'0')
    };
    let month = number(0..2);
    let day = number(3..5);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 29, // unknown year: do not invent leap-year status
        _ => return Err(PluginError::Malformed),
    };
    if day == 0 || day > max_day || number(6..8) > 23 || number(9..11) > 59 || number(12..14) > 59 {
        return Err(PluginError::Malformed);
    }
    let after_time = line.get(22..).ok_or(PluginError::Malformed)?;
    let (thread, body) = after_time.split_once(' ').ok_or(PluginError::Malformed)?;
    if thread.is_empty() || thread.len() > 20 || !thread.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PluginError::Malformed);
    }
    let level = [(&b"CRIT "[..], "CRIT"), (&b"ERR  "[..], "ERR"),
        (&b"WARN "[..], "WARN"), (&b"INFO "[..], "INFO"),
        (&b"DBG  "[..], "DBG"), (&b"DTL  "[..], "DTL")]
        .into_iter().find_map(|(header, name)| body.as_bytes().starts_with(header).then_some(name))
        .ok_or(PluginError::Malformed)?;
    Ok((&line[..21], level))
}

#[cfg(test)]
mod unit {
    use super::*;
    #[test]
    fn accepts_exact_kape_user_log_only() {
        for path in ["Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log",
            "/Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log",
            r"C:\Users\alice\AppData\Local\Mega Limited\MEGAsync\logs\MEGAsync.log",
            "D:/Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log"] {
            assert!(valid_source(path), "{path}");
        }
        for path in ["evidence/Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log",
            "Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.0.log",
            "Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log.gz",
            "Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log/sub/log",
            "Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log:ads",
            "Users/alice/AppData/Local/Mega Limited/MEGAsync/MEGAsync.log",
            "Users/alice/AppData/Local/MEGAsync/logs/MEGAsync.log",
            "Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/../MEGAsync.log",
            "Users/alice./AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log",
            "//server/Users/alice/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log"] {
            assert!(!valid_source(path), "{path}");
        }
    }
    #[test]
    fn windows_staging_rejects_remote_and_device_aliases() {
        assert_eq!(windows_local_drive_root(r"C:\stage\opaque"), Some([67, 58, 92, 0]));
        for path in [r"\\server\share\opaque", r"\\?\C:\stage\opaque", r"\\.\C:\stage\opaque",
            r"C:stage\opaque", r"C:/stage/opaque", r"C:\stage/opaque", r"C:\stage\..\opaque",
            r"C:\stage\opaque:ads", r"C:\stage\\opaque", r"C:\stage\NUL.txt"] {
            assert!(windows_local_drive_root(path).is_none(), "{path}");
        }
        for target in [r"\Device\Mup", r"\Device\LanmanRedirector\server", r"\??\C:\remote",
            r"\Device\HarddiskVolume4\path", r"\Device\Volume{A-2B}"] {
            assert!(!local_volume_device(target), "{target}");
        }
        assert!(local_volume_device(r"\Device\HarddiskVolume4"));
        assert!(local_volume_device(r"\Device\Volume{01234567-89AB-CDEF-0123-456789ABCDEF}"));
        assert!(!local_drive_type(4));
        assert!(local_drive_type(2) && local_drive_type(3));
    }
}
