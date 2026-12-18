//! Offline inventory of two default Windows FileZilla Client settings files.
//! Never interpret credentials, bookmarks, logs, databases, or XML from other paths.
mod reader;
pub mod protocol;

use std::{collections::HashSet, io, path::PathBuf, sync::atomic::{AtomicBool, Ordering}};
use quick_xml::{Reader, events::Event};
use serde::{Deserialize, Deserializer, Serialize, de::{self, MapAccess, SeqAccess, Visitor}};
use serde_json::{Map, Value};
use thiserror::Error;

const ID: &str = "org.martyrdom.transfer.filezilla-client";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_INPUT: u64 = 1024 * 1024;
const MAX_EVENTS: usize = (isize::MAX - 1) as usize;
const MAX_DEPTH: usize = 24;
const MAX_SERVERS: usize = 128;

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
    pub source_kind: &'static str,
    pub host: String,
    pub port: u16,
    pub protocol: &'static str,
}
pub enum Observation { Warning(&'static str, &'static str), Artifact(Artifact) }

#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceKind { Recent, Sites }
impl SourceKind {
    fn filename(self) -> &'static str { match self { Self::Recent => "recentservers.xml", Self::Sites => "sitemanager.xml" } }
    fn container(self) -> &'static [u8] { match self { Self::Recent => b"RecentServers", Self::Sites => b"Servers" } }
    fn label(self) -> &'static str { match self { Self::Recent => "recent_servers", Self::Sites => "site_manager" } }
}
fn admissible_source(source: &str) -> Option<SourceKind> {
    if source.len() > 4096 || source.chars().any(char::is_control) { return None; }
    let normalized = source.replace('\\', "/");
    // NativeCore image-directory indexing supplies `Users/...` without a drive
    // or leading slash. The exact six-component check below rejects other
    // relative roots, traversal, UNC/device paths and arbitrary suffixes.
    if normalized.starts_with("//") { return None; }
    let relative = normalized.strip_prefix('/').unwrap_or(&normalized);
    let relative = if relative.len() >= 3 && relative.as_bytes()[1] == b':' {
        if !relative[..3].eq_ignore_ascii_case("C:/") { return None; }
        &relative[3..]
    } else { relative };
    let p: Vec<_> = relative.split('/').collect();
    if p.len() != 6 || p.iter().any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains(':'))
        || !p[0].eq_ignore_ascii_case("Users") || p[1].len() > 128
        || !p[1].bytes().all(|b| b.is_ascii_alphanumeric() || b"._- ".contains(&b))
        || !p[2].eq_ignore_ascii_case("AppData") || !p[3].eq_ignore_ascii_case("Roaming")
        || !p[4].eq_ignore_ascii_case("FileZilla") { return None; }
    if p[5].eq_ignore_ascii_case("recentservers.xml") { Some(SourceKind::Recent) }
    else if p[5].eq_ignore_ascii_case("sitemanager.xml") { Some(SourceKind::Sites) }
    else { None }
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
    let kind = admissible_source(source).ok_or(Error::Unsupported)?;
    if input.metadata.contains_key("sourcePath") && input.metadata.get("sourcePath").and_then(Value::as_str) != Some(source) { return Err(Error::Metadata); }
    if input.metadata.get("basename").is_some_and(|v| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case(kind.filename()))) { return Err(Error::Metadata); }
    let size = declared_size(&input.metadata)?;
    if size.is_some_and(|n| n > max_input_bytes) { return Err(Error::InputLimit); }
    let bytes = reader::read_bounded(&input.staged_path, size, max_input_bytes, cancelled)?;
    // Finish the entire document before emitting anything: malformed trailing XML cannot leak partial findings.
    let servers = parse_xml(&bytes, kind, cancelled)?;
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    let mut stats = Stats { bytes_read: bytes.len() as u64, ..Stats::default() };
    let mut observations = Vec::new();
    if servers.is_empty() {
        observations.push(Observation::Warning("NO_SUPPORTED_SERVERS", "No supported server settings were found; no connection activity is inferred."));
        stats.warnings += 1;
    }
    for (index, server) in servers.into_iter().enumerate() {
        observations.push(Observation::Artifact(Artifact {
            kind: "app.filezilla_server_config", category: "app", sensitivity: "sensitive",
            attributes: Attributes { application: "filezilla_client", assessment: "stored_settings_not_proof_of_connection",
                source_kind: kind.label(), host: server.host, port: server.port, protocol: server.protocol },
            provenance: Provenance { source: source.replace('\\', "/"), parser: ID, parser_version: VERSION, record_index: index + 1 },
        }));
        stats.artifacts += 1;
    }
    Ok((stats, observations))
}
#[derive(Default)]
struct ServerFields { host: Option<String>, port: Option<String>, protocol: Option<String> }
struct Server { host: String, port: u16, protocol: &'static str }
fn valid_host(host: &str) -> bool {
    // Never output arbitrary URLs, userinfo, paths, IPv6 zones, whitespace or control text.
    // Conservative ASCII DNS / IPv4 subset; non-ASCII IDNs or IPv6 are unsupported.
    if host.is_empty() || host.len() > 253 || !host.is_ascii() { return false; }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return host.parse::<std::net::Ipv4Addr>().is_ok();
    }
    host.split('.').all(|label| !label.is_empty() && label.len() <= 63
        && label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
fn finalize(fields: ServerFields) -> Result<Server, Error> {
    let host = fields.host.ok_or(Error::Malformed)?;
    if !valid_host(&host) { return Err(Error::Unsupported); }
    let port = fields.port.ok_or(Error::Malformed)?;
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) { return Err(Error::Malformed); }
    let port: u16 = port.parse().map_err(|_| Error::Malformed)?;
    if port == 0 { return Err(Error::Malformed); }
    let protocol = match fields.protocol.as_deref() {
        Some("0") => "ftp", Some("1") => "sftp", Some("2") => "http", Some("3") => "ftps",
        Some("4") => "ftpes", Some("5") => "https", Some("6") => "insecure_ftp",
        _ => return Err(Error::Unsupported), // Deliberately no guesses about later protocols.
    };
    Ok(Server { host, port, protocol })
}
fn selected_field(name: &[u8]) -> bool { matches!(name, b"Host" | b"Port" | b"Protocol") }
fn parse_xml(bytes: &[u8], kind: SourceKind, cancelled: &AtomicBool) -> Result<Vec<Server>, Error> {
    std::str::from_utf8(bytes).map_err(|_| Error::Malformed)?; // UTF-8 only.
    let mut xml = Reader::from_reader(bytes);
    xml.config_mut().check_end_names = true;
    xml.config_mut().trim_text(false);
    let mut buffer = Vec::new();
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut servers = Vec::new();
    let mut current: Option<ServerFields> = None;
    let mut field: Option<(Vec<u8>, String)> = None;
    let mut root_closed = false;
    let mut decl_seen = false;
    let mut events = 0;
    let mut container_seen = false;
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
                if root_closed || depth > MAX_DEPTH || field.is_some() { return Err(Error::Malformed); }
                if depth == 1 && name != b"FileZilla3" { return Err(Error::Malformed); }
                if depth == 2 {
                    if name != kind.container() || container_seen { return Err(Error::Malformed); }
                    container_seen = true;
                }
                let parent = stack.last().map(Vec::as_slice);
                let in_folder = kind == SourceKind::Sites && parent == Some(b"Folder".as_slice());
                let server_parent = parent == Some(kind.container()) || in_folder;
                if server_parent && name != b"Server" && !(kind == SourceKind::Sites && (name == b"Folder" || in_folder && name == b"Name")) {
                    return Err(Error::Malformed);
                }
                if name == b"Server" {
                    if !server_parent || empty || current.is_some() || servers.len() >= MAX_SERVERS { return Err(Error::Malformed); }
                    current = Some(ServerFields::default());
                } else if name == b"Folder" && !server_parent {
                    return Err(Error::Malformed);
                }
                if let Some(parent) = parent {
                    if parent == b"Server" && selected_field(&name) {
                        if current.is_none() || empty { return Err(Error::Malformed); }
                        field = Some((name.clone(), String::new()));
                    }
                }
                // Duplicate/unsafe attributes are rejected even inside ignored sensitive nodes.
                let mut attr_count = 0;
                for attr in e.attributes().with_checks(true) {
                    let attr = attr.map_err(|_| Error::Malformed)?;
                    attr_count += 1;
                    if attr_count > 64 || attr.value.contains(&b'&') { return Err(Error::Malformed); }
                }
                if empty { if depth == 1 { root_closed = true; } }
                else { stack.push(name); }
            }
            Event::End(e) => {
                let name = stack.pop().ok_or(Error::Malformed)?;
                if name != e.name().as_ref() { return Err(Error::Malformed); }
                if field.as_ref().is_some_and(|(n, _)| *n == name) {
                    let (_, value) = field.take().ok_or(Error::Malformed)?;
                    let fields = current.as_mut().ok_or(Error::Malformed)?;
                    let slot = match name.as_slice() {
                        b"Host" => &mut fields.host, b"Port" => &mut fields.port,
                        b"Protocol" => &mut fields.protocol, _ => return Err(Error::Malformed),
                    };
                    if slot.replace(value).is_some() { return Err(Error::Malformed); }
                }
                if name == b"Server" {
                    servers.push(finalize(current.take().ok_or(Error::Malformed)?)?);
                }
                if stack.is_empty() { root_closed = true; }
            }
            Event::Text(e) => {
                if e.as_ref().contains(&b'&') { return Err(Error::Malformed); } // No entity expansion, even built-ins.
                if let Some((_, text)) = &mut field {
                    let chunk = std::str::from_utf8(e.as_ref()).map_err(|_| Error::Malformed)?;
                    if text.len() + chunk.len() > 253 { return Err(Error::Malformed); }
                    text.push_str(chunk);
                } else if stack.is_empty() && !e.as_ref().iter().all(u8::is_ascii_whitespace) { return Err(Error::Malformed); }
            }
            Event::DocType(_) | Event::GeneralRef(_) | Event::PI(_) | Event::CData(_) => return Err(Error::Malformed),
            Event::Decl(decl) => {
                if !stack.is_empty() || root_closed || decl_seen || events != 1 { return Err(Error::Malformed); }
                decl_seen = true;
                if decl.version().map_err(|_| Error::Malformed)?.as_ref() != b"1.0" { return Err(Error::Malformed); }
                if let Some(encoding) = decl.encoding() {
                    if !encoding.map_err(|_| Error::Malformed)?.eq_ignore_ascii_case(b"UTF-8") { return Err(Error::Malformed); }
                }
            }
            Event::Eof => break,
            Event::Comment(_) => {}
        }
        buffer.clear();
    }
    if !root_closed || !stack.is_empty() || !container_seen { return Err(Error::Malformed); }
    Ok(servers)
}

// serde_json::Value otherwise silently accepts duplicate keys in metadata.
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
