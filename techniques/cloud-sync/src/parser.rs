use std::{fs, sync::{Arc, atomic::{AtomicBool, Ordering}}};
use serde_json::{Map, Value};
use crate::model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning, PLUGIN_ID, PLUGIN_VERSION};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str) -> Result<(), PluginError>;
}
#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>, pub warnings: Vec<Warning>, pub progress: Vec<(u64, Option<u64>, String)>,
}
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> { self.artifacts.push(artifact); Ok(()) }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> { self.warnings.push(warning); Ok(()) }
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.to_owned())); Ok(())
    }
}
fn cancelled(flag: &AtomicBool) -> Result<(), PluginError> {
    if flag.load(Ordering::Relaxed) { Err(PluginError::Cancelled) } else { Ok(()) }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum DropboxFormat { InfoJson, LegacyHostDb }

fn source(input: &InputMessage) -> Result<(String, DropboxFormat), PluginError> {
    let raw = input.metadata.get("source_path").or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str).ok_or_else(|| PluginError::UnsupportedInput("source path required".into()))?;
    if raw.len() > 4096 || raw.contains(['\0', '\n', '\r']) {
        return Err(PluginError::UnsupportedInput("invalid source path".into()));
    }
    let normalized = raw.replace('\\', "/");
    let parts: Vec<_> = normalized.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() < 3 || parts.iter().any(|part| *part == "." || *part == "..") {
        return Err(PluginError::UnsupportedInput("invalid Dropbox configuration path".into()));
    }
    let format = match parts.last() {
        Some(name) if name.eq_ignore_ascii_case("info.json") => DropboxFormat::InfoJson,
        Some(name) if name.eq_ignore_ascii_case("host.db") => DropboxFormat::LegacyHostDb,
        _ => return Err(PluginError::UnsupportedInput("not a supported Dropbox configuration file".into())),
    };
    let parent = parts[parts.len() - 2];
    let unix = normalized.starts_with('/') && parent == ".dropbox"
        && ((parts.len() == 4 && matches!(parts[0], "Users" | "home") && !parts[1].is_empty())
            || (parts.len() == 3 && parts[0] == "root"));
    let windows = parent.eq_ignore_ascii_case("Dropbox") && parts.len() == 7
        && parts[0].len() == 2 && parts[0].as_bytes()[0].is_ascii_alphabetic()
        && parts[0].as_bytes()[1] == b':' && parts[1].eq_ignore_ascii_case("Users")
        && !parts[2].is_empty() && parts[3].eq_ignore_ascii_case("AppData")
        && (parts[4].eq_ignore_ascii_case("Roaming") || parts[4].eq_ignore_ascii_case("Local"));
    if !unix && !windows { return Err(PluginError::UnsupportedInput("not a recognized Dropbox account configuration path".into())); }
    Ok((normalized, format))
}
fn safe_root(path: &str) -> bool {
    let absolute = path.starts_with('/') || (path.as_bytes().get(1) == Some(&b':')
        && path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && matches!(path.as_bytes().get(2), Some(b'/' | b'\\')));
    absolute && path.len() <= 2048 && !path.chars().any(|c| c.is_control())
}

// The legacy host.db format has exactly two ASCII lines: an opaque 40-hex identifier
// and a Base64-encoded local root. It is not the encrypted host.dbx format.
fn decode_host_root(encoded: &str) -> Result<String, PluginError> {
    fn digit(byte: u8) -> Option<u32> {
        match byte { b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' => Some(62), b'/' => Some(63), _ => None }
    }
    let invalid = || PluginError::MalformedInput("invalid legacy Dropbox host.db".into());
    let data = encoded.as_bytes();
    if data.is_empty() || data.len() > 4096 || !data.len().is_multiple_of(4) { return Err(invalid()); }
    let mut output = Vec::with_capacity(data.len() / 4 * 3);
    for (index, chunk) in data.chunks_exact(4).enumerate() {
        let last = index + 1 == data.len() / 4;
        let padding = if chunk[2] == b'=' { 2 } else if chunk[3] == b'=' { 1 } else { 0 };
        if (padding != 0 && !last) || (padding == 2 && chunk[3] != b'=') { return Err(invalid()); }
        let a = digit(chunk[0]).ok_or_else(invalid)?;
        let b = digit(chunk[1]).ok_or_else(invalid)?;
        let c = if padding == 2 { 0 } else { digit(chunk[2]).ok_or_else(invalid)? };
        let d = if padding != 0 { 0 } else { digit(chunk[3]).ok_or_else(invalid)? };
        if (padding == 2 && b & 0x0f != 0) || (padding == 1 && c & 0x03 != 0) { return Err(invalid()); }
        output.push(((a << 2) | (b >> 4)) as u8);
        if padding < 2 { output.push(((b << 4) | (c >> 2)) as u8); }
        if padding == 0 { output.push(((c << 6) | d) as u8); }
    }
    let root = String::from_utf8(output).map_err(|_| invalid())?;
    if !safe_root(&root) { return Err(invalid()); }
    Ok(root)
}

fn parse_legacy_host_db(bytes: &[u8], source: String, flag: &AtomicBool, sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    cancelled(flag)?;
    let invalid = || PluginError::MalformedInput("invalid legacy Dropbox host.db".into());
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut lines = text.split_terminator('\n').map(|line| line.strip_suffix('\r').unwrap_or(line));
    let identifier = lines.next().ok_or_else(invalid)?;
    let encoded = lines.next().ok_or_else(invalid)?;
    if lines.next().is_some() || identifier.len() != 40 || !identifier.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let path = decode_host_root(encoded)?;
    cancelled(flag)?;
    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String("Dropbox".into()));
    attributes.insert("root_path".into(), Value::String(path));
    attributes.insert("evidence_scope".into(), Value::String("configured_local_root_only".into()));
    attributes.insert("sync_activity_claim".into(), Value::Bool(false));
    attributes.insert("source_line".into(), Value::Number(2.into()));
    sink.artifact(Artifact { artifact_type: "cloud.account_root".into(), category: "configuration".into(), timestamp: None,
        attributes, sensitivity: "private".into(), provenance: Provenance { source, format: "dropbox-legacy-host-db".into(),
            json_pointer: String::new(), parser: PLUGIN_ID.into(), parser_version: PLUGIN_VERSION.into() } })?;
    let mut stats = ParseStats { artifacts: 1, ..ParseStats::default() };
    stats.formats.insert("dropbox-legacy-host-db".into(), 1);
    Ok(stats)
}

pub fn parse_input(input: &InputMessage, config: ParseConfig, flag: Arc<AtomicBool>, sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    cancelled(&flag)?;
    let (source, format) = source(input)?;
    if config.max_artifacts == 0 { return Err(PluginError::ArtifactLimit(0)); }
    if !input.companions.is_empty() { return Err(PluginError::UnsupportedInput("Dropbox configuration does not use companions".into())); }
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if !meta.file_type().is_file() { return Err(PluginError::UnsupportedInput("staged input must be a regular file".into())); }
    let limit = config.max_input_bytes.min(if format == DropboxFormat::LegacyHostDb { 8192 } else { 1024 * 1024 });
    if meta.len() > limit { return Err(PluginError::InputTooLarge { actual: meta.len(), limit }); }
    sink.progress(0, Some(1), "Reading Dropbox account roots")?;
    let bytes = fs::read(&input.staged_path)?;
    if bytes.len() as u64 > limit { return Err(PluginError::InputTooLarge { actual: bytes.len() as u64, limit }); }
    cancelled(&flag)?;
    if format == DropboxFormat::LegacyHostDb {
        let stats = parse_legacy_host_db(&bytes, source, &flag, sink)?;
        sink.progress(1, Some(1), "Parsed legacy Dropbox account root")?;
        return Ok(stats);
    }
    let root: Value = serde_json::from_slice(&bytes).map_err(|_| PluginError::MalformedInput("invalid JSON".into()))?;
    let object = root.as_object().ok_or_else(|| PluginError::MalformedInput("expected JSON object".into()))?;
    let mut stats = ParseStats::default();
    for kind in ["personal", "business"] {
        cancelled(&flag)?;
        let Some(account) = object.get(kind).and_then(Value::as_object) else { continue; };
        let Some(path) = account.get("path").and_then(Value::as_str).filter(|p| safe_root(p)) else {
            sink.warning(Warning { code: "INVALID_ROOT_PATH".into(), message: format!("Dropbox {kind} account has no supported absolute root path") })?;
            stats.warnings += 1; continue;
        };
        if stats.artifacts >= config.max_artifacts { return Err(PluginError::ArtifactLimit(config.max_artifacts)); }
        let mut attributes = Map::new();
        attributes.insert("client".into(), Value::String("Dropbox".into()));
        attributes.insert("account_kind".into(), Value::String(kind.into()));
        attributes.insert("root_path".into(), Value::String(path.into()));
        attributes.insert("evidence_scope".into(), Value::String("configured_local_root_only".into()));
        attributes.insert("sync_activity_claim".into(), Value::Bool(false));
        if let Some(v) = account.get("is_team").and_then(Value::as_bool) { attributes.insert("is_team".into(), Value::Bool(v)); }
        if let Some(host) = account.get("host").and_then(|v| match v { Value::Number(n) if n.is_u64() => Some(n.to_string()), Value::String(s) if !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_digit()) => Some(s.clone()), _ => None }) {
            attributes.insert("host_id".into(), Value::String(host));
        }
        if let Some(tier) = account.get("subscription_type").and_then(Value::as_str).filter(|t| matches!(*t, "Basic" | "Plus" | "Professional" | "Family" | "Standard" | "Advanced" | "Enterprise" | "Essentials" | "Business")) {
            attributes.insert("subscription_type".into(), Value::String(tier.into()));
        }
        sink.artifact(Artifact { artifact_type: "cloud.account_root".into(), category: "configuration".into(), timestamp: None,
            attributes, sensitivity: "private".into(), provenance: Provenance { source: source.clone(), format: "dropbox-info-json".into(),
                json_pointer: format!("/{kind}"), parser: PLUGIN_ID.into(), parser_version: PLUGIN_VERSION.into() } })?;
        stats.artifacts += 1;
    }
    stats.formats.insert("dropbox-info-json".into(), stats.artifacts);
    sink.progress(1, Some(1), "Parsed Dropbox account roots")?;
    Ok(stats)
}
