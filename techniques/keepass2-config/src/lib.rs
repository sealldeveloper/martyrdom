//! Offline, per-user KeePass 2 MRU path references. Never opens referenced
//! databases, keyfiles, remote connections or companion paths.
mod reader;
pub mod protocol;

use std::{collections::HashSet, path::PathBuf, sync::{Arc, atomic::AtomicBool}};
use reader::{check_cancelled, read_prefix};
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.password.keepass2-config";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
pub const MAX_PHYSICAL_BYTES: u64 = 262_144;
pub const MAX_FRAME_BYTES: usize = 65_536;
pub const MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MRU: usize = 32;
const MAX_NODES: usize = 4096;
const MAX_DEPTH: usize = 32;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)] pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)] pub companions: Vec<PathBuf>,
    #[serde(default)] pub metadata: Map<String, Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ParseConfig {
    #[serde(default = "default_limit")] pub max_input_bytes: u64,
}
fn default_limit() -> u64 { MAX_PHYSICAL_BYTES }
impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let config: Self = serde_json::from_value(value.clone()).map_err(|_| PluginError::InvalidConfig)?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<(), PluginError> {
        if !(1..=MAX_PHYSICAL_BYTES).contains(&self.max_input_bytes) { return Err(PluginError::InvalidConfig); }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct Artifact {
    #[serde(rename = "type")] pub artifact_type: &'static str,
    pub category: &'static str,
    pub attributes: Value,
    pub provenance: Provenance,
    pub sensitivity: &'static str,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    pub parser: &'static str,
    pub parser_version: &'static str,
}
#[derive(Debug)]
pub struct Warning { pub code: &'static str, pub message: &'static str }
#[derive(Debug, Default, Serialize)]
pub struct ParseStats { pub artifacts: u64, pub bytes_read: u64, pub cancelled: bool }

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")] Cancelled,
    #[error("secure regular-file checks failed or unsupported source path")] UnsupportedInput,
    #[error("staged file changed during inspection")] InputChanged,
    #[error("invalid input metadata")] InvalidMetadata,
    #[error("invalid parser configuration")] InvalidConfig,
    #[error("input exceeded the 256 KiB ceiling")] InputLimit,
    #[error("output byte limit reached")] OutputLimit,
    #[error("invalid or out-of-order protocol command")] Protocol,
    #[error("malformed or ambiguous KeePass 2 configuration XML")] MalformedXml,
    #[error("input/output operation failed")] Io(#[from] std::io::Error),
    #[error("JSON serialization failed")] Json(#[from] serde_json::Error),
}
impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED", Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputChanged => "INPUT_CHANGED", Self::InvalidMetadata => "INVALID_METADATA",
            Self::InvalidConfig => "INVALID_CONFIG", Self::InputLimit => "INPUT_LIMIT",
            Self::OutputLimit => "OUTPUT_LIMIT", Self::Protocol => "PROTOCOL_ERROR",
            Self::MalformedXml => "MALFORMED_XML", Self::Io(_) => "IO_ERROR", Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool { false }
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
}
#[derive(Default)]
pub struct CollectingSink { pub artifacts: Vec<Artifact>, pub warnings: Vec<&'static str> }
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> { self.artifacts.push(artifact); Ok(()) }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> { self.warnings.push(warning.code); Ok(()) }
}

// The user-local KeePass 2 location documented by KeePass. No basename-only
// matching, global/portable/enforced/VirtualStore XML, Linux or arbitrary roots.
// Both drive-rooted and acquisition-root-relative Windows evidence paths work.
fn valid_source(source: &str) -> bool {
    if source.len() > 4096 || source.chars().any(char::is_control) { return false; }
    let normalized = source.replace('\\', "/");
    if normalized.contains("//") || normalized.ends_with('/') { return false; }
    let rootless = normalized.strip_prefix('/').unwrap_or(&normalized);
    let rootless = if rootless.as_bytes().get(1) == Some(&b':')
        && rootless.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        match rootless.get(2..).and_then(|rest| rest.strip_prefix('/')) {
            Some(rest) => rest, None => return false,
        }
    } else { rootless };
    let p: Vec<&str> = rootless.split('/').collect();
    p.len() == 6 && p.iter().all(|s| !s.is_empty() && *s != "." && *s != ".." && !s.contains(':'))
        && p[0].eq_ignore_ascii_case("Users")
        && p[2].eq_ignore_ascii_case("AppData")
        && p[3].eq_ignore_ascii_case("Roaming")
        && p[4].eq_ignore_ascii_case("KeePass")
        && p[5].eq_ignore_ascii_case("KeePass.config.xml")
}

fn declared_size(metadata: &Map<String, Value>) -> Result<Option<u64>, PluginError> {
    let Some(value) = metadata.get("size") else { return Ok(None) };
    let size = value.as_u64().or_else(|| {
        let text = value.as_str()?;
        (text.len() <= 20 && !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
            .then(|| text.parse().ok()).flatten()
    }).ok_or(PluginError::InvalidMetadata)?;
    Ok(Some(size))
}

pub fn parse_input(input: &InputMessage, config: &ParseConfig, cancelled: Arc<AtomicBool>, sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    config.validate()?;
    check_cancelled(&cancelled)?;
    if !input.companions.is_empty() || input.staged_path.as_os_str().len() > 16 * 1024
        || input.staged_path.components().any(|part| matches!(part, std::path::Component::ParentDir)) {
        return Err(PluginError::UnsupportedInput);
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        // A staged UNC/device or mapped remote drive must not cause SMB I/O.
        let drive = match input.staged_path.components().next() {
            Some(Component::Prefix(prefix)) if input.staged_path.is_absolute() => {
                match prefix.kind() { Prefix::Disk(letter) => letter, _ => return Err(PluginError::UnsupportedInput) }
            }
            _ => return Err(PluginError::UnsupportedInput),
        };
        let root = [drive as u16, b':' as u16, b'\\' as u16, 0];
        let drive_type = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) };
        if !matches!(drive_type, 2 | 3) { return Err(PluginError::UnsupportedInput); }
    }
    let source = input.metadata.get("source_path").or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str).ok_or(PluginError::InvalidMetadata)?;
    if input.metadata.contains_key("source_path") && input.metadata.contains_key("sourcePath")
        && input.metadata["source_path"] != input.metadata["sourcePath"] { return Err(PluginError::InvalidMetadata); }
    if !valid_source(source) { return Err(PluginError::UnsupportedInput); }
    if input.metadata.get("basename").is_some_and(|name| name.as_str().is_none_or(|name| !name.eq_ignore_ascii_case("KeePass.config.xml"))) {
        return Err(PluginError::InvalidMetadata);
    }
    // A coordinator prefix is not a complete config: missing tail nodes could
    // contradict or duplicate paths. Only an attested full-length prefix works.
    let materialized_size = if let Some(marker) = input.metadata.get("materialization") {
        let object = marker.as_object().ok_or(PluginError::InvalidMetadata)?;
        let length = object.get("length").and_then(Value::as_u64);
        if object.len() != 4 || object.get("kind").and_then(Value::as_str) != Some("prefix")
            || object.get("offset").and_then(Value::as_u64) != Some(0)
            || length.is_none() || length != object.get("logical_size").and_then(Value::as_u64) {
            return Err(PluginError::UnsupportedInput);
        }
        length
    } else { None };
    let size = declared_size(&input.metadata)?;
    if size.is_some_and(|size| size > config.max_input_bytes) { return Err(PluginError::InputLimit); }
    if materialized_size.is_some() && size.is_some() && materialized_size != size {
        return Err(PluginError::InvalidMetadata);
    }
    let data = read_prefix(&input.staged_path, MAX_PHYSICAL_BYTES as usize, config.max_input_bytes, materialized_size.or(size), &cancelled)?;
    if size.is_some_and(|size| size != data.staged_size) { return Err(PluginError::InvalidMetadata); }
    let (paths, skipped) = parse_mru(&data.bytes, &cancelled)?;
    let mut stats = ParseStats { bytes_read: data.bytes.len() as u64, ..ParseStats::default() };
    check_cancelled(&cancelled)?;
    if skipped {
        sink.warning(Warning { code: "UNSUPPORTED_RECENT_PATH", message: "One or more MRU entries lacked a supported local database path and were omitted." })?;
    }
    if paths.is_empty() {
        sink.warning(Warning { code: "NO_SUPPORTED_RECENT_PATH", message: "No supported local recent database path found; this does not establish absence of vault activity." })?;
    }
    for (index, path) in paths {
        check_cancelled(&cancelled)?;
        sink.artifact(Artifact {
            artifact_type: "security.keepass2_recent_vault", category: "security", sensitivity: "sensitive",
            attributes: json!({"vault_path":path,"mru_index":index,"slot":"most_recently_used","vault_existence_assessed":false,"vault_opened":false}),
            provenance: Provenance { source: source.to_owned(), parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
        })?;
        stats.artifacts += 1;
    }
    check_cancelled(&cancelled)?;
    Ok(stats)
}

fn direct<'a>(parent: Node<'a, 'a>, name: &str) -> Result<Option<Node<'a, 'a>>, PluginError> {
    let mut found = None;
    for node in parent.children().filter(|n| n.is_element() && n.tag_name().name() == name) {
        if node.tag_name().namespace().is_some() || found.replace(node).is_some() { return Err(PluginError::MalformedXml); }
    }
    Ok(found)
}

fn parse_mru(bytes: &[u8], cancelled: &AtomicBool) -> Result<(Vec<(usize, String)>, bool), PluginError> {
    // Disallow *all* entity syntax (including predefined/numeric) rather than
    // trusting an expansion policy. KeePass paths containing encoded '&' are
    // intentionally unsupported. roxmltree also rejects DTD by default and
    // never fetches any external resources.
    if bytes.contains(&b'&') || bytes.windows(b"<![CDATA[".len()).any(|part| part == b"<![CDATA[") {
        return Err(PluginError::MalformedXml);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PluginError::MalformedXml)?;
    let doc = Document::parse(text).map_err(|_| PluginError::MalformedXml)?;
    let root = doc.root_element();
    if root.tag_name().name() != "Configuration" || root.tag_name().namespace().is_some() {
        return Err(PluginError::MalformedXml);
    }
    let mut nodes = 0;
    for node in doc.descendants() {
        check_cancelled(cancelled)?;
        nodes += 1;
        if nodes > MAX_NODES || node.ancestors().count() > MAX_DEPTH { return Err(PluginError::MalformedXml); }
        if node.is_pi() { return Err(PluginError::MalformedXml); }
    }
    let Some(app) = direct(root, "Application")? else { return Ok((vec![], false)); };
    let Some(mru) = direct(app, "MostRecentlyUsed")? else { return Ok((vec![], false)); };
    let Some(items) = direct(mru, "Items")? else { return Ok((vec![], false)); };
    let mut result = Vec::new();
    let mut skipped = false;
    let mut seen = HashSet::new();
    let mut count = 0;
    for info in items.children().filter(|n| n.is_element() && n.tag_name().name() == "ConnectionInfo") {
        check_cancelled(cancelled)?;
        count += 1;
        if count > MAX_MRU || info.tag_name().namespace().is_some() { return Err(PluginError::MalformedXml); }
        // Ignore UserName/Password and every other connection property, even
        // when present. Only the direct, unique Path element is eligible.
        if let Some(path_node) = direct(info, "Path")? {
            // `Node::text()` returns just the first text node. Mixed content,
            // comments, CDATA splits or other children would be ambiguous.
            let mut children = path_node.children();
            let first = children.next();
            if path_node.attributes().len() != 0
                || first.is_some_and(|node| !node.is_text())
                || children.next().is_some() {
                return Err(PluginError::MalformedXml);
            }
            let path = first.and_then(|node| node.text()).unwrap_or("");
            if let Some(path) = local_database_path(path) {
                let identity = path.replace('/', "\\").to_lowercase();
                if !seen.insert(identity) { return Err(PluginError::MalformedXml); }
                result.push((count - 1, path.to_owned()));
            } else { skipped = true; }
        } else { skipped = true; }
    }
    Ok((result, skipped))
}

// Only syntactically local drive-rooted Windows database references. This
// cannot prove a drive is not mapped to a network share, or that a vault exists.
fn local_database_path(path: &str) -> Option<&str> {
    if path.len() < 8 || path.len() > 4096 || path.trim() != path
        || path.chars().any(char::is_control)
        || path.contains(['*', '?', '"', '<', '>', '|', '#', '%']) { return None; }
    let raw = path.as_bytes();
    if !raw[0].is_ascii_alphabetic() || raw[1] != b':' || !matches!(raw[2], b'\\' | b'/') { return None; }
    let normalized = path.replace('\\', "/");
    if normalized.contains("//") || normalized.ends_with('/') || normalized[3..].contains(':')
        || normalized[3..].split('/').any(|part| part.is_empty() || part == "." || part == ".." || part.ends_with([' ', '.'])) { return None; }
    let suffix = normalized.rsplit('/').next()?;
    if !suffix.to_ascii_lowercase().ends_with(".kdbx") && !suffix.to_ascii_lowercase().ends_with(".kdb") { return None; }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, sync::atomic::AtomicBool};
    const SOURCE: &str = "Users/Alice/AppData/Roaming/KeePass/KeePass.config.xml";
    fn check(xml: &str, source: &str) -> Result<CollectingSink, PluginError> {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), xml).unwrap();
        let mut metadata = Map::new(); metadata.insert("source_path".into(), json!(source));
        let input = InputMessage { input_id: "i".into(), object_id: None, staged_path: file.path().to_owned(), companions: vec![], metadata };
        let mut sink = CollectingSink::default();
        parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, Arc::new(AtomicBool::new(false)), &mut sink)?;
        Ok(sink)
    }
    fn xml(item: &str) -> String { format!("<Configuration><Application><MostRecentlyUsed><Items>{item}</Items></MostRecentlyUsed></Application></Configuration>") }

    #[test]
    fn official_mru_xpath_only_and_no_transport_secrets() {
        let input = xml("<ConnectionInfo><Path>C:\\Users\\Alice\\vault.kdbx</Path><UserName>SECRET_USER</UserName><Password>SECRET_PASSWORD</Password></ConnectionInfo><ConnectionInfo><Path>D:/data/other.kdb</Path></ConnectionInfo>");
        let sink = check(&input, SOURCE).unwrap();
        assert_eq!(sink.artifacts.len(), 2);
        let output = serde_json::to_string(&sink.artifacts).unwrap();
        assert!(!output.contains("SECRET"));
        assert_eq!(sink.artifacts[0].attributes["vault_path"], "C:\\Users\\Alice\\vault.kdbx");
        assert_eq!(sink.artifacts[0].attributes["mru_index"], 0);
        assert_eq!(sink.artifacts[0].attributes["vault_existence_assessed"], false);
        assert_eq!(sink.artifacts[0].attributes["vault_opened"], false);
        assert_eq!(sink.artifacts[0].sensitivity, "sensitive");
        assert_eq!(sink.artifacts[0].provenance.source, SOURCE);
    }
    #[test]
    fn official_namespace_declaration_and_unsupported_mru_slot() {
        let xml = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?><Configuration xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\"><Application><MostRecentlyUsed><MaxItemCount>12</MaxItemCount><Items><ConnectionInfo><Path>https://host/skip.kdbx</Path></ConnectionInfo><ConnectionInfo><Path>C:\\x.kdb</Path><UserName>CANARY</UserName></ConnectionInfo></Items></MostRecentlyUsed></Application></Configuration>";
        let sink = check(xml, SOURCE).unwrap();
        assert_eq!(sink.artifacts.len(), 1);
        assert_eq!(sink.artifacts[0].attributes["mru_index"], 1);
        assert!(sink.warnings.contains(&"UNSUPPORTED_RECENT_PATH"));
        assert_eq!(sink.artifacts[0].attributes["vault_path"], "C:\\x.kdb");
        assert!(!serde_json::to_string(&sink.artifacts).unwrap().contains("CANARY"));
    }
    #[test]
    fn unsupported_values_are_skipped_not_inferred() {
        for value in ["file:///C:/vault.kdbx", "https://host/vault.kdbx", "\\\\host\\share\\vault.kdbx", "vault.kdbx", "C:relative.kdbx", "C:/a/../secret.kdbx", "C:/test/file.key", "C:/a//vault.kdbx", "C:/a/vault.kdbx?secret", "C:/a/vault.kdbx:stream"] {
            let sink = check(&xml(&format!("<ConnectionInfo><Path>{value}</Path><UserName>not-a-path</UserName></ConnectionInfo>")), SOURCE).unwrap();
            assert!(sink.artifacts.is_empty(), "unsupported locator must not be emitted");
        }
        assert!(check("<Configuration><Application><LastUsedFile><Path>C:/secret.kdbx</Path></LastUsedFile></Application></Configuration>", SOURCE).unwrap().artifacts.is_empty());
        assert!(check("<Configuration><Defaults><KeySources><Association><DatabasePath>C:/secret.kdbx</DatabasePath></Association></KeySources></Defaults></Configuration>", SOURCE).unwrap().artifacts.is_empty());
    }
    #[test]
    fn ambiguous_or_hostile_xml_is_rejected_before_emission() {
        for (index, input) in [
            xml("<ConnectionInfo><Path>C:/one.kdbx</Path><Path>C:/two.kdbx</Path></ConnectionInfo>"),
            xml("<ConnectionInfo><Path>C:/one.kdbx</Path></ConnectionInfo><ConnectionInfo><Path>c:\\ONE.kdbx</Path></ConnectionInfo>"),
            "<Configuration><Application/><Application/></Configuration>".to_owned(),
            "<!DOCTYPE Configuration [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><Configuration/>".to_owned(),
            xml("<ConnectionInfo><Path>C:/&amp;name.kdbx</Path></ConnectionInfo>"),
            xml("<ConnectionInfo><Path><Value>C:/nested.kdbx</Value></Path></ConnectionInfo>"),
            xml("<ConnectionInfo><Path>C:/first.kdbx<!--comment-->C:/second.kdbx</Path></ConnectionInfo>"),
            xml("<ConnectionInfo><Path><![CDATA[C:/first.kdbx]]>C:/second.kdbx</Path></ConnectionInfo>"),
            "<Configuration><Application><MostRecentlyUsed><Items/><Items/></MostRecentlyUsed></Application></Configuration>".to_owned(),
        ].into_iter().enumerate() {
            assert!(matches!(check(&input, SOURCE), Err(PluginError::MalformedXml)), "case {index}");
        }
        let oversized_list = xml(&"<ConnectionInfo><Path>C:/unique.kdbx</Path></ConnectionInfo>".repeat(33));
        assert!(matches!(check(&oversized_list, SOURCE), Err(PluginError::MalformedXml)));
        let deep = format!("<Configuration>{}{}</Configuration>", "<x>".repeat(35), "</x>".repeat(35));
        assert!(matches!(check(&deep, SOURCE), Err(PluginError::MalformedXml)));
    }
    #[test]
    fn reject_wrong_source_even_if_basename_matches() {
        for source in ["tmp/KeePass.config.xml", "Users/Alice/AppData/Local/KeePass/KeePass.config.xml", "Users/Alice/AppData/Roaming/KeePass/../KeePass/KeePass.config.xml", "Program Files/KeePass Password Safe 2/KeePass.config.xml", "Users/Alice/AppData/Roaming/KeePass/KeePass.config.enforced.xml", "//server/Users/Alice/AppData/Roaming/KeePass/KeePass.config.xml"] {
            assert!(matches!(check(&xml("<ConnectionInfo><Path>C:/vault.kdbx</Path></ConnectionInfo>"), source), Err(PluginError::UnsupportedInput)));
        }
        assert!(valid_source("C:\\Users\\Alice\\AppData\\Roaming\\KeePass\\KeePass.config.xml"));
    }
    #[test]
    fn no_companions_symlink_partial_materialization_oversized_or_cancelled() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), xml("<ConnectionInfo><Path>C:/vault.kdbx</Path></ConnectionInfo>")).unwrap();
        let mut metadata = Map::new(); metadata.insert("source_path".into(), json!(SOURCE));
        let mut input = InputMessage { input_id: "i".into(), object_id: None, staged_path: file.path().to_owned(), companions: vec![], metadata };
        let cancel = Arc::new(AtomicBool::new(false));
        input.companions.push(file.path().to_owned());
        assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel.clone(), &mut CollectingSink::default()), Err(PluginError::UnsupportedInput)));
        input.companions.clear();
        input.metadata.insert("materialization".into(), json!({"kind":"prefix","offset":0,"length":4,"logical_size":500}));
        assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel.clone(), &mut CollectingSink::default()), Err(PluginError::UnsupportedInput)));
        input.metadata.remove("materialization");
        fs::write(file.path(), vec![b'x'; MAX_PHYSICAL_BYTES as usize + 1]).unwrap();
        assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel.clone(), &mut CollectingSink::default()), Err(PluginError::InputLimit)));
        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel.clone(), &mut CollectingSink::default()), Err(PluginError::Cancelled)));
        #[cfg(unix)] {
            cancel.store(false, std::sync::atomic::Ordering::Relaxed);
            use std::os::unix::fs::symlink;
            let temp = tempfile::tempdir().unwrap();
            let linked = temp.path().join("config.xml");
            symlink(file.path(), &linked).unwrap(); input.staged_path = linked;
            assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel, &mut CollectingSink::default()), Err(PluginError::UnsupportedInput)));
        }
    }
}
