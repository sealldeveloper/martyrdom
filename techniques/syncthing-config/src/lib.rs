//! Offline Syncthing config.xml *folder declarations* only. No other file in
//! the Syncthing profile may be opened, including certificates and keys.
mod reader;
pub mod protocol;

use std::{collections::HashSet, io, path::PathBuf, sync::atomic::{AtomicBool, Ordering}};
use quick_xml::{Reader, events::{BytesStart, Event}};
use serde::{Deserialize, Deserializer, Serialize, de::{self, MapAccess, SeqAccess, Visitor}};
use serde_json::{Map, Value};
use thiserror::Error;

const ID: &str = "org.martyrdom.cloud.syncthing-config";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_INPUT: u64 = 1024 * 1024;
const MAX_EVENTS: usize = (isize::MAX - 1) as usize;
const MAX_DEPTH: usize = 32;
const MAX_FOLDERS: usize = 128;

#[derive(Debug, Error)]
pub enum Error {
    #[error("operation cancelled")] Cancelled,
    #[error("unsupported evidence location or staged file type")] Unsupported,
    #[error("staged input changed while reading")] Changed,
    #[error("input exceeds hard byte limit")] InputLimit,
    #[error("invalid configuration or source metadata")] Metadata,
    #[error("malformed or unsafe XML evidence")] Malformed,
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
pub struct Provenance {
    pub source: String,
    pub parser: &'static str,
    pub parser_version: &'static str,
    pub record_index: usize,
}
#[derive(Debug, Serialize)]
pub struct Attributes {
    pub application: &'static str,
    pub assessment: &'static str,
    pub folder_id: String,
    #[serde(skip_serializing_if="Option::is_none")] pub label: Option<String>,
    pub folder_path: String,
    #[serde(skip_serializing_if="Option::is_none")] pub folder_type: Option<&'static str>,
}
pub enum Observation { Warning(&'static str, &'static str), Artifact(Artifact) }

fn admissible_source(source: &str) -> bool {
    if source.len() > 4096 || source.chars().any(char::is_control) { return false; }
    let normalized = source.replace('\\', "/");
    // A single leading slash is an image-root path; UNC, relative escapes,
    // device paths, and non-C drives are not this pinned KAPE target.
    if normalized.starts_with("//") { return false; }
    let relative = normalized.strip_prefix('/').unwrap_or(&normalized);
    let relative = if relative.len() >= 3 && relative.as_bytes()[1] == b':' {
        if !relative[..3].eq_ignore_ascii_case("C:/") { return false; }
        &relative[3..]
    } else { relative };
    let p: Vec<_> = relative.split('/').collect();
    p.len() == 6 && p.iter().all(|s| !s.is_empty() && *s != "." && *s != ".." && !s.contains(':'))
        && p[0].eq_ignore_ascii_case("Users") && p[1].len() <= 255
        && p[2].eq_ignore_ascii_case("AppData") && p[3].eq_ignore_ascii_case("Local")
        && p[4].eq_ignore_ascii_case("Syncthing") && p[5].eq_ignore_ascii_case("config.xml")
}
fn declared_size(meta: &Map<String, Value>) -> Result<Option<u64>, Error> {
    meta.get("size").map(|v| v.as_u64().or_else(|| {
        let s = v.as_str()?;
        (s.len() <= 20 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
    }).ok_or(Error::Metadata)).transpose()
}
pub fn parse(input: &Input, cancelled: &AtomicBool) -> Result<(Stats, Vec<Observation>), Error> {
    parse_with_limit(input, cancelled, MAX_INPUT)
}
pub fn parse_with_limit(input: &Input, cancelled: &AtomicBool, max_input_bytes: u64) -> Result<(Stats, Vec<Observation>), Error> {
    if !(1..=MAX_INPUT).contains(&max_input_bytes) { return Err(Error::Metadata); }
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    if !input.companions.is_empty() || input.metadata.contains_key("materialization") { return Err(Error::Unsupported); }
    let source = input.metadata.get("source_path").and_then(Value::as_str).ok_or(Error::Metadata)?;
    if !admissible_source(source) { return Err(Error::Unsupported); }
    if input.metadata.contains_key("sourcePath") && input.metadata.get("sourcePath").and_then(Value::as_str) != Some(source) { return Err(Error::Metadata); }
    if input.metadata.get("basename").is_some_and(|v| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case("config.xml"))) { return Err(Error::Metadata); }
    let size = declared_size(&input.metadata)?;
    if size.is_some_and(|n| n > max_input_bytes) { return Err(Error::InputLimit); }
    let bytes = reader::read_bounded(&input.staged_path, size, max_input_bytes, cancelled)?;
    let (folders, old_mode) = parse_xml(&bytes, cancelled)?;
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    let mut result = Stats { bytes_read: bytes.len() as u64, ..Stats::default() };
    let mut observations = Vec::new();
    if old_mode {
        observations.push(Observation::Warning("LEGACY_MODE_UNSUPPORTED", "A historical folder mode was not inferred from legacy attributes."));
        result.warnings += 1;
    }
    if folders.is_empty() {
        observations.push(Observation::Warning("NO_SUPPORTED_FOLDERS", "No supported top-level folder declarations found; synchronization cannot be inferred."));
        result.warnings += 1;
    }
    let source = source.replace('\\', "/");
    for (index, folder) in folders.into_iter().enumerate() {
        observations.push(Observation::Artifact(Artifact {
            kind: "cloud.syncthing_configured_folder", category: "cloud", sensitivity: "sensitive",
            attributes: Attributes { application: "syncthing", assessment: "configuration_only_not_proof_of_sync",
                folder_id: folder.id, label: folder.label, folder_path: folder.path, folder_type: folder.kind },
            provenance: Provenance { source: source.clone(), parser: ID, parser_version: VERSION, record_index: index + 1 },
        }));
        result.artifacts += 1;
    }
    Ok((result, observations))
}
struct Folder { id: String, label: Option<String>, path: String, kind: Option<&'static str> }
fn folder_from(element: &BytesStart<'_>) -> Result<(Folder, bool), Error> {
    let mut id = None;
    let mut label = None;
    let mut path = None;
    let mut kind = None;
    let mut legacy = false;
    for attr in element.attributes().with_checks(true) {
        let attr = attr.map_err(|_| Error::Malformed)?;
        let slot = match attr.key.as_ref() {
            b"id" => &mut id, b"label" => &mut label, b"path" => &mut path,
            b"type" => &mut kind, b"ro" => { legacy = true; continue; },
            _ => continue, // Never decode or retain unknown attributes.
        };
        let value = attr.unescape_value().map_err(|_| Error::Malformed)?;
        if value.len() > 1024 || value.chars().any(|c| c.is_control()) { return Err(Error::Malformed); }
        *slot = Some(value.into_owned());
    }
    let id = id.filter(|s| !s.is_empty() && s.len() <= 256).ok_or(Error::Malformed)?;
    let path = path.filter(|s| !s.is_empty()).ok_or(Error::Malformed)?;
    if label.as_ref().is_some_and(|s| s.len() > 256) { return Err(Error::Malformed); }
    let kind = match kind.as_deref() {
        None => None, Some("sendreceive") => Some("sendreceive"),
        Some("sendonly") => Some("sendonly"), Some("receiveonly") => Some("receiveonly"),
        Some("receiveencrypted") => Some("receiveencrypted"),
        // Historic names are documented as accepted but not normalized here.
        Some("readwrite" | "readonly") => { legacy = true; None },
        Some(_) => return Err(Error::Malformed),
    };
    Ok((Folder { id, label, path, kind }, legacy))
}
fn parse_xml(bytes: &[u8], cancelled: &AtomicBool) -> Result<(Vec<Folder>, bool), Error> {
    std::str::from_utf8(bytes).map_err(|_| Error::Malformed)?; // UTF-8 only; never decode external encodings.
    let mut xml = Reader::from_reader(bytes);
    xml.config_mut().check_end_names = true;
    xml.config_mut().trim_text(false);
    let mut buffer = Vec::new();
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut folders = Vec::new();
    let mut old_mode = false;
    let mut root_closed = false;
    let mut decl_seen = false;
    let mut events = 0;
    loop {
        if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
        events += 1;
        if events > MAX_EVENTS { return Err(Error::Malformed); }
        match xml.read_event_into(&mut buffer).map_err(|_| Error::Malformed)? {
            event @ (Event::Start(_) | Event::Empty(_)) => {
                let empty = matches!(event, Event::Empty(_));
                let e = match &event { Event::Start(e) | Event::Empty(e) => e, _ => unreachable!() };
                let name = e.name().as_ref().to_vec();
                let depth = stack.len() + 1;
                if depth > MAX_DEPTH || root_closed { return Err(Error::Malformed); }
                if depth == 1 {
                    if name != b"configuration" { return Err(Error::Malformed); }
                    let mut version = None;
                    for attr in e.attributes().with_checks(true) {
                        let attr = attr.map_err(|_| Error::Malformed)?;
                        if attr.key.as_ref() == b"version" {
                            version = Some(attr.unescape_value().map_err(|_| Error::Malformed)?.into_owned());
                        }
                    }
                    let n: u16 = version.ok_or(Error::Malformed)?.parse().map_err(|_| Error::Malformed)?;
                    if !(10..=37).contains(&n) { return Err(Error::Unsupported); }
                } else if depth == 2 && name == b"folder" && stack[0] == b"configuration" {
                    if folders.len() >= MAX_FOLDERS { return Err(Error::Malformed); }
                    let (folder, legacy) = folder_from(e)?;
                    old_mode |= legacy;
                    folders.push(folder);
                }
                // Validate duplicate XML attributes even inside ignored sensitive subtrees.
                if e.attributes().count() > 64 || e.attributes().with_checks(true).any(|a| a.is_err()) { return Err(Error::Malformed); }
                if empty {
                    if depth == 1 { root_closed = true; }
                } else {
                    stack.push(name);
                }
            }
            Event::End(ref e) => {
                let name = stack.pop().ok_or(Error::Malformed)?;
                if name != e.name().as_ref() { return Err(Error::Malformed); }
                if stack.is_empty() { root_closed = true; }
            }
            Event::Text(ref e) => {
                if stack.is_empty() && !e.as_ref().iter().all(u8::is_ascii_whitespace) { return Err(Error::Malformed); }
            }
            Event::DocType(_) | Event::GeneralRef(_) | Event::PI(_) => return Err(Error::Malformed),
            Event::CData(_) if stack.is_empty() => return Err(Error::Malformed),
            Event::Decl(ref decl) => {
                if !stack.is_empty() || root_closed || decl_seen || events != 1 { return Err(Error::Malformed); }
                decl_seen = true;
                if decl.version().map_err(|_| Error::Malformed)?.as_ref() != b"1.0" { return Err(Error::Malformed); }
                if let Some(encoding) = decl.encoding() {
                    if !encoding.map_err(|_| Error::Malformed)?.eq_ignore_ascii_case(b"UTF-8") { return Err(Error::Malformed); }
                }
            }
            Event::Eof => break,
            Event::CData(_) | Event::Comment(_) => {}
        }
        buffer.clear();
    }
    if !root_closed || !stack.is_empty() { return Err(Error::Malformed); }
    Ok((folders, old_mode))
}

// serde_json::Value silently accepts duplicate keys, even in source metadata.
// Reject duplicates at any nesting depth without echoing input on failure.
pub(crate) fn parse_json_unique(bytes: &[u8]) -> Result<Value, Error> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValue::deserialize(&mut d).map_err(|_| Error::Protocol)?.0;
    d.end().map_err(|_| Error::Protocol)?;
    Ok(value)
}
struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> Visitor<'de> for Visit {
            type Value = StrictValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "a JSON value with unique keys") }
            fn visit_bool<E: de::Error>(self, x: bool) -> Result<Self::Value, E> { Ok(StrictValue(Value::Bool(x))) }
            fn visit_i64<E: de::Error>(self, x: i64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(x))) }
            fn visit_u64<E: de::Error>(self, x: u64) -> Result<Self::Value, E> { Ok(StrictValue(Value::from(x))) }
            fn visit_f64<E: de::Error>(self, x: f64) -> Result<Self::Value, E> { serde_json::Number::from_f64(x).map(Value::Number).map(StrictValue).ok_or_else(|| E::custom("non-finite number")) }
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
