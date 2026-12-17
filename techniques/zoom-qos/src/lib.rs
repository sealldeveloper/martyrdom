//! Experimental, opt-in offline parser for Zoom Autosave QoS Stats JSONL.
//! No app-authored complete fixture or native Windows runtime validation exists.
mod model;
mod reader;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use model::{Directions, Metrics, MAX_LINE_BYTES, MAX_PHYSICAL_BYTES, MAX_RECORDS, PLUGIN_ID, PLUGIN_VERSION};
use reader::{check_cancelled, read_staged};
use serde_json::{Map, Value};
use std::sync::{Arc, atomic::AtomicBool};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
}

/// Full-file validation happens before the first artifact. A malformed later
/// line cannot leave an apparently successful prefix of observations behind.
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
        || input.metadata.get("basename").is_some_and(|v| v.as_str().is_none_or(|s| {
            source.rsplit(['/', '\\']).next().is_none_or(|name| !s.eq_ignore_ascii_case(name))
        })) { return Err(PluginError::UnsupportedInput); }
    let declared_size = input.metadata.get("size").and_then(Value::as_u64)
        .ok_or(PluginError::Protocol)?;
    if declared_size > config.max_input_bytes { return Err(PluginError::InputLimit); }
    let staged = read_staged(&input.staged_path, config.max_input_bytes, Some(declared_size), &cancelled)?;
    let records = parse_lines(&staged.bytes, &cancelled)?;
    let mut stats = ParseStats { bytes_read: staged.staged_size, ..ParseStats::default() };
    for (line_number, byte_offset, attributes) in records {
        check_cancelled(&cancelled)?;
        sink.artifact(Artifact {
            artifact_type: "app.zoom_qos_observation", category: "application", sensitivity: "private",
            attributes,
            provenance: Provenance { source: "zoom_autosave_qos_jsonl", line_number, byte_offset,
                parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

// Only direct tpstat children of the pinned KAPE recursive %APPDATA%/Zoom/logs
// target. The meeting-number filename is a selector, never artifact provenance.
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
        || parts[1].bytes().any(|b| b"<>:\"|?*".contains(&b)) || windows_device_name(parts[1]) {
        return false;
    }
    ["AppData", "Roaming", "Zoom", "logs", "tpstat"].iter().zip(parts[2..7].iter())
        .all(|(expected, actual)| actual.eq_ignore_ascii_case(expected))
        && valid_filename(parts[7])
}
pub(crate) fn source_meeting_number(source: &str) -> Option<&str> {
    if !valid_source(source) { return None; }
    source.rsplit(['/', '\\']).next()?.strip_prefix("tp_stat_")?.split_once('_').map(|(number, _)| number)
}
fn valid_filename(name: &str) -> bool {
    let Some(core) = name.strip_prefix("tp_stat_").and_then(|s| s.strip_suffix(".log")) else { return false; };
    let Some((meeting, index)) = core.split_once('_') else { return false; };
    !meeting.is_empty() && meeting.len() <= 20 && meeting.bytes().all(|b| b.is_ascii_digit())
        && !index.is_empty() && index.len() <= 5 && index.bytes().all(|b| b.is_ascii_digit())
}

// Strict duplicate-key validation recurses through unknown/private fields too;
// JSON values are discarded immediately after each physical line is parsed.
fn parse_lines(bytes: &[u8], cancelled: &AtomicBool) -> Result<Vec<(usize, u64, Attributes)>, PluginError> {
    if bytes.is_empty() || !bytes.ends_with(b"\n") || bytes.contains(&0) { return Err(PluginError::Malformed); }
    let mut records = Vec::new();
    let mut offset = 0_u64;
    for raw in bytes.split_inclusive(|b| *b == b'\n') {
        check_cancelled(cancelled)?;
        if records.len() >= MAX_RECORDS { return Err(PluginError::RecordLimit); }
        if raw.len() > MAX_LINE_BYTES { return Err(PluginError::InputLimit); }
        let body = &raw[..raw.len() - 1];
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        if body.contains(&b'\r') || body.is_empty() { return Err(PluginError::Malformed); }
        let value = protocol::parse_json_unique(body).map_err(|_| PluginError::Malformed)?;
        let attributes = parse_observation(&value)?;
        records.push((records.len() + 1, offset, attributes));
        offset += raw.len() as u64;
    }
    Ok(records)
}
fn parse_observation(value: &Value) -> Result<Attributes, PluginError> {
    let object = value.as_object().ok_or(PluginError::Malformed)?;
    let raw_time_stamp = object.get("timeStamp").and_then(Value::as_u64)
        .filter(|time| *time > 0 && *time <= i64::MAX as u64).ok_or(PluginError::Malformed)?;
    let audio = parse_media(object.get("audio"), false)?;
    let video = parse_media(object.get("video"), true)?;
    let share = parse_media(object.get("share"), true)?;
    if audio.is_none() && video.is_none() && share.is_none() { return Err(PluginError::Malformed); }
    Ok(Attributes { raw_time_stamp, audio, video, share })
}
fn parse_media(value: Option<&Value>, visual: bool) -> Result<Option<Directions>, PluginError> {
    let Some(value) = value else { return Ok(None); };
    let object = value.as_object().ok_or(PluginError::Malformed)?;
    let recv = parse_metrics(object.get("recvInfo"), visual)?;
    let send = parse_metrics(object.get("sendInfo"), visual)?;
    Ok((recv.is_some() || send.is_some()).then_some(Directions { recv, send }))
}
fn parse_metrics(value: Option<&Value>, visual: bool) -> Result<Option<Metrics>, PluginError> {
    let Some(value) = value else { return Ok(None); };
    let object = value.as_object().ok_or(PluginError::Malformed)?;
    let (resolution_width_px, resolution_height_px) = if visual {
        match object.get("res") {
            Some(Value::String(s)) if s == "N/A" => (None, None),
            Some(Value::String(s)) => {
                let (w, h) = s.split_once('*').ok_or(PluginError::Malformed)?;
                (Some(dimension(w)?), Some(dimension(h)?))
            }
            Some(_) => return Err(PluginError::Malformed),
            None => (None, None),
        }
    } else { (None, None) };
    let metrics = Metrics {
        avg_loss_percent: measurement(object, "avgLoss", "%", 100.0)?,
        max_loss_percent: measurement(object, "maxLoss", "%", 100.0)?,
        jitter_ms: measurement(object, "jitter", "ms", 60_000.0)?,
        latency_ms: measurement(object, "latency", "ms", 60_000.0)?,
        fps: if visual { measurement(object, "fps", "fps", 240.0)? } else { None },
        resolution_width_px, resolution_height_px,
    };
    Ok((!metrics.is_empty()).then_some(metrics))
}
fn dimension(raw: &str) -> Result<u16, PluginError> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PluginError::Malformed);
    }
    raw.parse::<u16>().ok().filter(|v| (1..=16384).contains(v)).ok_or(PluginError::Malformed)
}
fn measurement(object: &Map<String, Value>, key: &str, unit: &str, max: f64) -> Result<Option<f64>, PluginError> {
    let Some(value) = object.get(key) else { return Ok(None); };
    let raw = value.as_str().ok_or(PluginError::Malformed)?;
    if raw == "N/A" { return Ok(None); }
    let number = raw.strip_suffix(unit).ok_or(PluginError::Malformed)?;
    let (integer, fraction) = number.split_once('.').map_or((number, None), |(i, f)| (i, Some(f)));
    if integer.is_empty() || integer.len() > 6 || !integer.bytes().all(|b| b.is_ascii_digit())
        || fraction.is_some_and(|f| f.is_empty() || f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit())) {
        return Err(PluginError::Malformed);
    }
    let value = number.parse::<f64>().map_err(|_| PluginError::Malformed)?;
    if !value.is_finite() || value > max { return Err(PluginError::Malformed); }
    Ok(Some(value))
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
        for path in ["Users/alice/AppData/Roaming/Zoom/logs/tpstat/tp_stat_12345678915_0.log",
            "/Users/alice/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_1.log",
            r"C:\Users\alice\AppData\Roaming\Zoom\logs\tpstat\tp_stat_123_1.log"] {
            assert!(valid_source(path), "{path}");
        }
        for path in ["Users/a/AppData/Local/Zoom/logs/tpstat/tp_stat_123_0.log",
            "Users/a/AppData/Roaming/Zoom/logs/tpstat/nested/tp_stat_123_0.log",
            "Users/a/AppData/Roaming/Zoom/logs/tp_stat_123_0.log",
            "Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.log.bak",
            "Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_x_0.log",
            "Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.LOG",
            "Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.log:ads",
            "Users/a/../a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.log",
            "//server/Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.log"] {
            assert!(!valid_source(path), "{path}");
        }
    }
    #[test]
    fn windows_staging_gates() {
        assert_eq!(windows_local_drive_root(r"C:\stage\opaque"), Some([67, 58, 92, 0]));
        for path in [r"\\server\share\file", r"\\?\C:\stage\file", r"C:stage\file",
            r"C:/stage/file", r"C:\stage\..\file", r"C:\stage\NUL.txt", r"C:\stage\file:ads"] {
            assert!(windows_local_drive_root(path).is_none(), "{path}");
        }
        for remote in [r"\Device\Mup", r"\Device\LanmanRedirector\host", r"\??\C:\stage"] {
            assert!(!local_volume_device(remote));
        }
        assert!(local_volume_device(r"\Device\HarddiskVolume3"));
        assert!(!local_drive_type(4));
    }
}
