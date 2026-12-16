//! Experimental structural reading of a direct Windows-user rclone.conf only.
//! The INI subset is intentionally smaller than rclone's goconfig grammar; reject
//! ambiguity rather than selecting a secret-bearing last-wins interpretation.
mod reader;
pub mod protocol;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::HashSet, io, path::PathBuf, sync::atomic::{AtomicBool, Ordering}};
use thiserror::Error;

pub const ID: &str = "org.martyrdom.cloud.rclone-config";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_INPUT: u64 = 1024 * 1024;
const MAX_LINE: usize = 8192;
const MAX_LINES: usize = 8192;
const MAX_SECTIONS: usize = 128;
const MAX_KEYS: usize = 256;

#[derive(Debug, Error)]
pub enum Error {
    #[error("operation cancelled")] Cancelled,
    #[error("unsupported evidence location, encrypted configuration or staged file type")] Unsupported,
    #[error("staged input changed while reading")] Changed,
    #[error("input exceeds hard byte or structure limit")] InputLimit,
    #[error("invalid source metadata or configuration")] Metadata,
    #[error("malformed or ambiguous rclone INI subset")] Malformed,
    #[error("invalid or out-of-order protocol command")] Protocol,
    #[error("output limit reached")] OutputLimit,
    #[error("I/O operation failed")] Io(#[from] io::Error),
}
impl Error {
    pub fn code(&self) -> &'static str { match self {
        Self::Cancelled => "CANCELLED", Self::Unsupported => "UNSUPPORTED_INPUT",
        Self::Changed => "INPUT_CHANGED", Self::InputLimit => "INPUT_LIMIT",
        Self::Metadata => "INVALID_METADATA", Self::Malformed => "MALFORMED_EVIDENCE",
        Self::Protocol => "PROTOCOL_ERROR", Self::OutputLimit => "OUTPUT_LIMIT", Self::Io(_) => "IO_ERROR",
    } }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub input_id: String,
    pub staged_path: PathBuf,
    #[serde(default)] pub object_id: Option<Value>,
    #[serde(default)] pub companions: Vec<PathBuf>,
    #[serde(default)] pub metadata: Map<String, Value>,
}
#[derive(Debug, Default, Serialize)]
pub struct Stats { pub artifacts: u64, pub warnings: u64, pub bytes_read: u64 }
#[derive(Debug, Serialize)]
pub struct Artifact {
    #[serde(rename="type")] pub kind: &'static str,
    pub category: &'static str,
    pub sensitivity: &'static str,
    pub attributes: Attributes,
    pub provenance: Provenance,
}
#[derive(Debug, Serialize)]
pub struct Attributes {
    pub application: &'static str,
    pub assessment: &'static str,
    pub backend_type: &'static str,
}
#[derive(Debug, Serialize)]
pub struct Provenance {
    pub source: &'static str,
    pub parser: &'static str,
    pub parser_version: &'static str,
    pub section_ordinal: usize,
}
pub enum Observation { Warning(&'static str, &'static str), Artifact(Artifact) }

fn windows_device_name(part: &str) -> bool {
    let name = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    matches!(name.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || name.strip_prefix("COM").or_else(|| name.strip_prefix("LPT"))
            .is_some_and(|s| matches!(s, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
}
fn source_profile_name(source: &str) -> Option<&str> {
    if source.len() > 4096 || source.chars().any(char::is_control) || source.starts_with("//") || source.starts_with("\\\\") {
        return None;
    }
    let b = source.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
    let rest = if drive { &source[3..] } else { source.strip_prefix('/').unwrap_or(source) };
    let sep = if drive && b[2] == b'\\' { '\\' } else { '/' };
    let mut parts = rest.split(sep);
    if !parts.next()?.eq_ignore_ascii_case("Users") { return None; }
    let profile = parts.next()?;
    (!profile.is_empty() && profile.len() <= 255 && !profile.contains(['/', '\\', ':'])
        && profile != "." && profile != "..").then_some(profile)
}
/// Exact user-Roaming rule only; KAPE's legacy, service and recursive C: rules
/// are intentionally excluded. Original-path metadata is not emitted.
pub fn admissible_source(source: &str) -> bool {
    if source.is_empty() || source.len() > 4096 || source.chars().any(char::is_control)
        || source.starts_with("//") || source.starts_with("\\\\") { return false; }
    let b = source.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
    // KAPE's C: denotes the selected volume; other local drive letters can
    // represent the same direct user path. Never admit UNC or device roots.
    let rest = if drive { &source[3..] } else { source.strip_prefix('/').unwrap_or(source) };
    if !drive && source.starts_with('\\') || rest.contains(':') { return false; }
    let sep = if drive && b[2] == b'\\' { '\\' } else { '/' };
    if rest.contains(if sep == '/' { '\\' } else { '/' }) { return false; }
    let parts: Vec<_> = rest.split(sep).collect();
    if parts.len() != 6 || !parts[0].eq_ignore_ascii_case("Users")
        || parts.iter().any(|p| p.is_empty() || *p == "." || *p == ".." || p.ends_with([' ', '.'])
            || p.bytes().any(|ch| b"<>:\"|?*".contains(&ch)) || windows_device_name(p))
        || parts[1].len() > 255 { return false; }
    ["AppData", "Roaming", "rclone", "rclone.conf"].iter()
        .zip(parts[2..].iter()).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn cancelled(cancelled: &AtomicBool) -> Result<(), Error> {
    if cancelled.load(Ordering::Relaxed) { Err(Error::Cancelled) } else { Ok(()) }
}

pub fn parse(input: &Input, cancelled_flag: &AtomicBool) -> Result<(Stats, Vec<Observation>), Error> {
    parse_with_limit(input, cancelled_flag, MAX_INPUT)
}
pub fn parse_with_limit(input: &Input, cancelled_flag: &AtomicBool, max_bytes: u64) -> Result<(Stats, Vec<Observation>), Error> {
    if !(1..=MAX_INPUT).contains(&max_bytes) { return Err(Error::Metadata); }
    cancelled(cancelled_flag)?;
    if !input.companions.is_empty() || input.metadata.contains_key("materialization") { return Err(Error::Unsupported); }
    let source = input.metadata.get("source_path").and_then(Value::as_str).ok_or(Error::Metadata)?;
    if input.metadata.get("sourcePath").is_some_and(|s| s.as_str() != Some(source)) {
        return Err(Error::Metadata);
    }
    // The coarse manifest selector may route nested or service-profile
    // lookalikes. Do not read staged bytes; emit one fixed warning and keep
    // the invocation available for subsequent direct-user inputs.
    if !admissible_source(source)
        || input.metadata.get("basename").is_some_and(|s| s.as_str().is_none_or(|s| !s.eq_ignore_ascii_case("rclone.conf"))) {
        return Ok((Stats { warnings: 1, ..Stats::default() },
            vec![Observation::Warning("UNSUPPORTED_RCLONE_SOURCE", "Not a direct Windows-user rclone configuration; no staged file was read.")]));
    }
    let size = input.metadata.get("size").and_then(Value::as_u64).ok_or(Error::Metadata)?;
    if size > max_bytes { return Err(Error::InputLimit); }
    let bytes = reader::read_bounded(&input.staged_path, size, max_bytes, cancelled_flag)?;
    let sections = parse_ini(&bytes, cancelled_flag)?;
    cancelled(cancelled_flag)?;
    let mut stats = Stats { bytes_read: bytes.len() as u64, ..Stats::default() };
    let mut out = Vec::new();
    for (index, backend) in sections.into_iter().enumerate() {
        if let Some(backend_type) = backend {
            out.push(Observation::Artifact(Artifact {
                kind: "cloud.rclone_configured_backend", category: "cloud", sensitivity: "private",
                attributes: Attributes { application: "rclone", assessment: "configuration_only_not_proof_of_transfer", backend_type },
                provenance: Provenance { source: "rclone_v1_56_plus_direct_windows_user_config", section_ordinal: index + 1,
                    parser: ID, parser_version: VERSION },
            }));
            stats.artifacts += 1;
        } else {
            out.push(Observation::Warning("UNSUPPORTED_RCLONE_BACKEND", "Section has no allowlisted backend type; no secret-bearing values were emitted."));
            stats.warnings += 1;
        }
    }
    if stats.artifacts == 0 && stats.warnings == 0 {
        out.push(Observation::Warning("NO_RCLONE_REMOTES", "No remote sections found; no transfer can be inferred."));
        stats.warnings += 1;
    }
    Ok((stats, out))
}

/// The backend identifiers below are fixed first-party imports from rclone
/// v1.56.0 backend/all/all.go, NOT interpolated arbitrary config values.
fn backend(value: &str) -> Option<&'static str> {
    match value {
        "local" => Some("local"), "drive" => Some("drive"), "dropbox" => Some("dropbox"),
        "onedrive" => Some("onedrive"), "s3" => Some("s3"), "box" => Some("box"),
        "webdav" => Some("webdav"), "mega" => Some("mega"), _ => None,
    }
}

/// Reject encrypted V0 and any ambiguous grammar; INI keys/sections are only
/// held temporarily to detect duplicates, never returned or serialized.
fn parse_ini(bytes: &[u8], cancelled_flag: &AtomicBool) -> Result<Vec<Option<&'static str>>, Error> {
    if bytes.is_empty() || bytes.contains(&0) { return Err(Error::Malformed); }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Malformed)?;
    let mut sections = Vec::new();
    let mut names = HashSet::new();
    let mut keys = HashSet::new();
    let mut significant_seen = false;
    for (line_index, original) in text.split_terminator('\n').enumerate() {
        cancelled(cancelled_flag)?;
        if line_index >= MAX_LINES || original.len() > MAX_LINE { return Err(Error::InputLimit); }
        let line = original.strip_suffix('\r').unwrap_or(original);
        if line.contains('\r') || line.chars().any(|ch| ch.is_control() && ch != '\t') { return Err(Error::Malformed); }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) { continue; }
        if !significant_seen && trimmed.starts_with("RCLONE_ENCRYPT_V0:") { return Err(Error::Unsupported); }
        significant_seen = true;
        if trimmed.starts_with('[') {
            let name = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')).ok_or(Error::Malformed)?;
            if name.is_empty() || name.len() > 255 || name.trim() != name
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._- ".contains(&b)) {
                return Err(Error::Malformed);
            }
            if sections.len() >= MAX_SECTIONS || !names.insert(name.to_ascii_lowercase()) { return Err(Error::Malformed); }
            sections.push(None);
            keys.clear();
            continue;
        }
        if sections.is_empty() || trimmed.starts_with("RCLONE_ENCRYPT_V0:") { return Err(Error::Malformed); }
        let delimiter = trimmed.find(['=', ':']).ok_or(Error::Malformed)?;
        let key = trimmed[..delimiter].trim();
        let value = trimmed[delimiter + 1..].trim();
        if key.is_empty() || key.len() > 128 || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || keys.len() >= MAX_KEYS || !keys.insert(key.to_ascii_lowercase()) { return Err(Error::Malformed); }
        if key.eq_ignore_ascii_case("type") {
            if value.len() > 128 || value.is_empty() { return Err(Error::Malformed); }
            *sections.last_mut().ok_or(Error::Malformed)? = backend(value);
        }
    }
    if text.lines().count() > MAX_LINES || !significant_seen { return Err(Error::Malformed); }
    Ok(sections)
}

// serde_json::Value normally accepts duplicate keys: reject them throughout
// the protocol, including duplicate source_path/size selector metadata.
pub(crate) fn parse_json_unique(bytes: &[u8]) -> Result<Value, Error> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValue::deserialize(&mut d).map_err(|_| Error::Protocol)?.0;
    d.end().map_err(|_| Error::Protocol)?;
    Ok(value)
}
struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{self, MapAccess, SeqAccess, Visitor};
        struct Visit;
        impl<'de> Visitor<'de> for Visit {
            type Value = StrictValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "JSON with unique keys") }
            fn visit_bool<E: de::Error>(self, x: bool) -> Result<Self::Value, E> { Ok(StrictValue(Value::Bool(x))) }
            fn visit_i64<E: de::Error>(self, x: i64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(x))) }
            fn visit_u64<E: de::Error>(self, x: u64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(x))) }
            fn visit_f64<E: de::Error>(self, x: f64) -> Result<Self::Value, E> { serde_json::Number::from_f64(x).map(Value::Number).map(StrictValue).ok_or_else(|| E::custom("nonfinite")) }
            fn visit_str<E: de::Error>(self, x: &str) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(x.to_owned()))) }
            fn visit_string<E: de::Error>(self, x: String) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(x))) }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut list = Vec::new(); while let Some(v) = a.next_element::<StrictValue>()? { list.push(v.0); }
                Ok(StrictValue(Value::Array(list)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut keys = HashSet::new(); let mut out = Map::new();
                while let Some(key) = a.next_key::<String>()? {
                    if !keys.insert(key.clone()) { return Err(de::Error::custom("duplicate key")); }
                    out.insert(key, a.next_value::<StrictValue>()?.0);
                }
                Ok(StrictValue(Value::Object(out)))
            }
        }
        d.deserialize_any(Visit)
    }
}

#[cfg(test)]
mod unit {
    use super::*;
    #[test]
    fn exact_source_only() {
        for path in ["Users/alice/AppData/Roaming/rclone/rclone.conf", "/Users/alice/AppData/Roaming/rclone/rclone.conf",
            r"C:\Users\alice\AppData\Roaming\rclone\rclone.conf",
            "D:/Users/alice/AppData/Roaming/rclone/rclone.conf"] { assert!(admissible_source(path), "{path}"); }
        for path in ["Users/alice/AppData/Local/rclone/rclone.conf", "Users/alice/AppData/Roaming/rclone/extra/rclone.conf",
            "Users/../alice/AppData/Roaming/rclone/rclone.conf", "Users/NUL/AppData/Roaming/rclone/rclone.conf",
            r"\\server\share\Users\alice\AppData\Roaming\rclone\rclone.conf",
            r"C:\Users\alice\AppData\Roaming\rclone\rclone.conf:ADS",
            "Users/alice/AppData/Roaming/rclone/rclone.conf/", "Users/alice/AppData/Roaming/rclone.conf"] {
            assert!(!admissible_source(path), "{path}");
        }
    }
    #[test]
    fn unsupported_encrypted_v0_not_section_name() {
        let flag = AtomicBool::new(false);
        assert!(matches!(parse_ini(b"; comment\n RCLONE_ENCRYPT_V0: AAAA\n", &flag), Err(Error::Unsupported)));
        assert!(parse_ini(b"[RCLONE_ENCRYPT_V0]\ntype=local\n", &flag).is_ok());
    }
    #[test]
    fn duplicate_and_ambiguous_whole_file_rejection() {
        let flag = AtomicBool::new(false);
        for bytes in [b"[a]\ntype=local\n[A]\ntype=s3".as_slice(), b"[a]\ntype=local\nTYPE=dropbox",
            b"[a]\ntype=local\n[b]\ntype=s3\ninvalid", b"[a]\ntype=local\0"] {
            assert!(matches!(parse_ini(bytes, &flag), Err(Error::Malformed)));
        }
    }
}
