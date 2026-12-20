//! Offline structural ODL/ODLGZ reader. Parameters, IDs and keystore material are never parsed.
mod model;
mod reader;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use model::{MAX_EXPANDED_BYTES, MAX_PHYSICAL_BYTES, MAX_RECORDS, PLUGIN_ID, PLUGIN_VERSION};
use reader::{check_cancelled, read_staged};
use chrono::{DateTime, Datelike, SecondsFormat, Utc};
use flate2::bufread::GzDecoder;
use serde_json::Value;
use std::{io::{Cursor, Read}, sync::{Arc, atomic::AtomicBool}};

const FIRST_BLOCK: usize = 256;
const HEADER_SIZE: usize = 56;
const RECORD_SIGNATURE: &[u8; 8] = b"\xcc\xdd\xee\xff\0\0\0\0";
const MAX_COMPRESSION_RATIO: u64 = 100;

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, code: &'static str, message: &'static str) -> Result<(), PluginError>;
}

/// Parse entire input and validate every record before emitting anything. This avoids
/// apparently complete partial timelines when a later block/CRC is corrupt.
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
    let mut stats = ParseStats::default();
    let Some((source, gzipped)) = input.metadata.get("source_path").and_then(Value::as_str)
        .and_then(valid_source) else {
        sink.warning("UNSUPPORTED_ONEDRIVE_SOURCE", "Source path is not a supported Windows OneDrive ODL location; no file was read.")?;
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
    let bytes = staged.bytes;
    if bytes.len() < FIRST_BLOCK + 8 || &bytes[..8] != b"EBFGONED"
        || u32_at(&bytes, 8) != Some(2) { return Err(PluginError::Malformed); }
    let data = if gzipped {
        if bytes[FIRST_BLOCK..].get(..3) != Some(&b"\x1f\x8b\x08"[..]) { return Err(PluginError::Malformed); }
        expand(&bytes[FIRST_BLOCK..], &cancelled)?
    } else {
        if bytes[FIRST_BLOCK..].get(..8) != Some(RECORD_SIGNATURE) { return Err(PluginError::Malformed); }
        bytes[FIRST_BLOCK..].to_vec()
    };
    let records = parse_records(&data, &cancelled)?;
    for record in records {
        check_cancelled(&cancelled)?;
        let byte_offset = if gzipped { record.offset } else { record.offset + FIRST_BLOCK };
        let path = if gzipped { format!("/inflated-byte-offset/{byte_offset}") }
            else { format!("/file-byte-offset/{byte_offset}") };
        sink.artifact(Artifact {
            artifact_type: "cloud.onedrive_odl_record", category: "cloud",
            attributes: Attributes { code_filename: record.filename, code_function_name: record.function },
            timestamp: record.timestamp,
            provenance: Provenance { source: source.to_owned(), record_path: path,
                parser: PLUGIN_ID, parser_version: PLUGIN_VERSION }, sensitivity: "sensitive",
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

/// Only an exact user-profile log subfolder (not arbitrary nested matches).
/// Accept image-relative and absolute POSIX separators or native drive-rooted
/// Windows separators; reject mixed separators, UNC, dot/empty components.
fn valid_source(source: &str) -> Option<(&str, bool)> {
    if source.is_empty() || source.len() > 4096 || source.chars().any(char::is_control) { return None; }
    let raw = source.as_bytes();
    let drive = raw.len() >= 3 && raw[0].is_ascii_alphabetic() && raw[1] == b':'
        && (raw[2] == b'/' || raw[2] == b'\\');
    let rest = if drive { &source[3..] } else { source.trim_start_matches('/') };
    if source.starts_with("//") || source.starts_with("\\\\") || rest.contains(':') { return None; }
    let sep = if drive && raw[2] == b'\\' { '\\' } else { '/' };
    if rest.contains(if sep == '/' { '\\' } else { '/' }) { return None; }
    if !drive && source.starts_with('\\') { return None; }
    let parts: Vec<_> = rest.split(sep).collect();
    if parts.len() != 9 || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") { return None; }
    let expected = ["AppData", "Local", "Microsoft", "OneDrive", "logs"];
    if !parts[0].eq_ignore_ascii_case("Users") || parts[1].contains(':')
        || !parts[2..7].iter().zip(expected).all(|(a,b)| a.eq_ignore_ascii_case(b)) { return None; }
    if !matches_scope(parts[7]) { return None; }
    let file = parts[8];
    if !file.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)) { return None; }
    let (_, extension) = file.rsplit_once('.')?;
    let gzipped = extension.eq_ignore_ascii_case("odlgz");
    if !gzipped && !extension.eq_ignore_ascii_case("odl") { return None; }
    if file.len() <= extension.len() + 1 || file.starts_with('.') { return None; }
    Some((source, gzipped))
}

// A network:false worker must not resolve an attacker-supplied staged UNC,
// device, or mapped-SMB drive. Staging ancestors remain coordinator-owned.
#[cfg(windows)]
fn require_local_windows_stage(path: &std::path::Path) -> Result<(), PluginError> {
    use std::path::{Component, Prefix};
    let drive = match path.components().next() {
        Some(Component::Prefix(prefix)) if path.is_absolute() => match prefix.kind() {
            Prefix::Disk(letter) => letter,
            _ => return Err(PluginError::UnsupportedInput),
        },
        _ => return Err(PluginError::UnsupportedInput),
    };
    let root = [drive as u16, b':' as u16, b'\\' as u16, 0];
    let kind = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) };
    if !matches!(kind, 2 | 3) { return Err(PluginError::UnsupportedInput); }
    Ok(())
}

fn matches_scope(value: &str) -> bool {
    ["Personal", "Business1", "Common"].iter().any(|scope| value.eq_ignore_ascii_case(scope))
}

fn expand(compressed: &[u8], cancelled: &AtomicBool) -> Result<Vec<u8>, PluginError> {
    let ratio_limit = (compressed.len() as u64)
        .saturating_mul(MAX_COMPRESSION_RATIO)
        .max(64 * 1024);
    let max_expanded = (MAX_EXPANDED_BYTES as u64).min(ratio_limit) as usize;
    let mut decoder = GzDecoder::new(Cursor::new(compressed));
    let mut data = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        check_cancelled(cancelled)?;
        let amount = decoder.read(&mut buffer).map_err(|_| PluginError::Malformed)?;
        if amount == 0 { break; }
        if data.len().saturating_add(amount) > max_expanded { return Err(PluginError::ExpandedLimit); }
        data.extend_from_slice(&buffer[..amount]);
    }
    if decoder.into_inner().position() != compressed.len() as u64 { return Err(PluginError::Malformed); }
    Ok(data)
}

struct Record { offset: usize, timestamp: String, filename: String, function: String }
fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at.checked_add(8)?)?.try_into().ok()?))
}
fn parse_records(data: &[u8], cancelled: &AtomicBool) -> Result<Vec<Record>, PluginError> {
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        check_cancelled(cancelled)?;
        if records.len() >= MAX_RECORDS { return Err(PluginError::RecordLimit); }
        let header = data.get(offset..offset.checked_add(HEADER_SIZE).ok_or(PluginError::Malformed)?)
            .ok_or(PluginError::Malformed)?;
        if header.get(..8) != Some(RECORD_SIGNATURE) { return Err(PluginError::Malformed); }
        let stamp = i64::try_from(u64_at(header, 8).ok_or(PluginError::Malformed)?).map_err(|_| PluginError::Malformed)?;
        let date = DateTime::<Utc>::from_timestamp_millis(stamp).ok_or(PluginError::Malformed)?;
        if !(2000..=2100).contains(&date.year()) { return Err(PluginError::Malformed); }
        let size = u32_at(header, 48).ok_or(PluginError::Malformed)? as usize;
        let body_start = offset + HEADER_SIZE;
        let body = data.get(body_start..body_start.checked_add(size).ok_or(PluginError::Malformed)?)
            .ok_or(PluginError::Malformed)?;
        let name_size = u32_at(body, 0).ok_or(PluginError::Malformed)? as usize;
        let filename = body.get(4..4usize.checked_add(name_size).ok_or(PluginError::Malformed)?)
            .ok_or(PluginError::Malformed)?;
        let function_size_offset = 8usize.checked_add(name_size).ok_or(PluginError::Malformed)?;
        let function_size = u32_at(body, function_size_offset).ok_or(PluginError::Malformed)? as usize;
        let function_start = function_size_offset.checked_add(4).ok_or(PluginError::Malformed)?;
        let function = body.get(function_start..function_start.checked_add(function_size).ok_or(PluginError::Malformed)?)
            .ok_or(PluginError::Malformed)?;
        // Restrict code location identifiers to printable C++ symbol syntax.
        // Never interpret anything after function as strings or parameters.
        if filename.is_empty() || filename.len() > 256 || function.is_empty() || function.len() > 256
            || !filename.iter().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
            || !function.iter().all(|c| c.is_ascii_alphanumeric() || b"_:.<>~() ,#&*+-".contains(c)) {
            return Err(PluginError::Malformed);
        }
        let filename = std::str::from_utf8(filename).map_err(|_| PluginError::Malformed)?.to_owned();
        let function = std::str::from_utf8(function).map_err(|_| PluginError::Malformed)?.to_owned();
        records.push(Record { offset, timestamp: date.to_rfc3339_opts(SecondsFormat::Millis, true), filename, function });
        offset = body_start + size;
    }
    if records.is_empty() { return Err(PluginError::Malformed); }
    Ok(records)
}

#[cfg(test)]
mod unit {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn staged_network_and_device_paths_are_refused_without_opening_them() {
        for path in [r"\\server\share\staged.odl", r"\\?\C:\staged.odl", r"staged.odl"] {
            assert!(require_local_windows_stage(std::path::Path::new(path)).is_err());
        }
    }

    #[test]
    fn only_windows_user_scopes_and_file_suffixes() {
        for source in ["Users/u/AppData/Local/Microsoft/OneDrive/logs/Personal/a.odl",
            "/Users/u/AppData/Local/Microsoft/OneDrive/logs/Business1/b.odlgz",
            "C:\\Users\\u\\AppData\\Local\\Microsoft\\OneDrive\\logs\\Common\\x.odl"] {
            assert!(valid_source(source).is_some(), "{source}");
        }
        for source in ["/tmp/AppData/Local/Microsoft/OneDrive/logs/Personal/a.odl",
            "Users/u/AppData/Roaming/Microsoft/OneDrive/logs/Personal/a.odl",
            "Users/u/AppData/Local/Microsoft/OneDrive/logs/Business2/a.odl",
            "Users/u/AppData/Local/Microsoft/OneDrive/logs/Personal/sub/a.odl",
            "Users/u/AppData/Local/Microsoft/OneDrive/logs/Personal/../a.odl",
            "//server/Users/u/AppData/Local/Microsoft/OneDrive/logs/Common/a.odl",
            "Users/u/AppData/Local/Microsoft/OneDrive/logs/Common/a.txt"] {
            assert!(valid_source(source).is_none(), "{source}");
        }
    }
}
