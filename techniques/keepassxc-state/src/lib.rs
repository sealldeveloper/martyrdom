//! Offline KeePassXC settings and recent-vault *locator* analysis. Never opens
//! recorded vaults, key files, databases, URLs, or other companion paths.
mod reader;
pub mod protocol;

use std::{collections::HashSet, path::PathBuf, sync::{Arc, atomic::AtomicBool}};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use reader::{check_cancelled, read_prefix};

pub const PLUGIN_ID: &str = "org.martyrdom.password.keepassxc-state";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
pub const MAX_PHYSICAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_FRAME_BYTES: usize = 65_536;
pub const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;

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
    #[error("input exceeded the 64 KiB ceiling")] InputLimit,
    #[error("output byte limit reached")] OutputLimit,
    #[error("invalid or out-of-order protocol command")] Protocol,
    #[error("malformed or ambiguous KeePassXC INI file")] MalformedIni,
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
            Self::MalformedIni => "MALFORMED_INI", Self::Io(_) => "IO_ERROR", Self::Json(_) => "JSON_ERROR",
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StateKind { Local, Roaming }

// These are default-location selectors, not claims about portable builds or
// KPXC_CONFIG/KPXC_CONFIG_LOCAL overrides. Source metadata MUST come from the
// coordinator's original evidence locator; a staged filename proves nothing.
fn source_kind(source: &str) -> Option<StateKind> {
    if source.len() > 4096 || source.chars().any(char::is_control) { return None; }
    let normalized = source.replace('\\', "/");
    if normalized.ends_with('/') || normalized.contains("//") { return None; }
    let no_root = normalized.strip_prefix('/').unwrap_or(&normalized);
    let no_drive = if no_root.as_bytes().get(1) == Some(&b':') && no_root.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        no_root.get(2..)?.strip_prefix('/')?
    } else { no_root };
    let parts: Vec<&str> = no_drive.split('/').collect();
    if parts.iter().any(|part| part.is_empty() || *part == "." || *part == ".." || part.contains(':')) { return None; }
    let eq = |index: usize, word: &str| parts.get(index).is_some_and(|part| part.eq_ignore_ascii_case(word));
    if parts.len() == 6 && eq(0, "Users") && !parts[1].is_empty() && eq(2, "AppData")
        && eq(4, "KeePassXC") && eq(5, "keepassxc.ini") {
        return if eq(3, "Local") { Some(StateKind::Local) }
               else if eq(3, "Roaming") { Some(StateKind::Roaming) } else { None };
    }
    if parts.len() == 6 && parts[0] == "Users" && !parts[1].is_empty()
        && parts[2] == "Library" && parts[3] == "Caches"
        && parts[4] == "KeePassXC" && parts[5] == "keepassxc.ini" { return Some(StateKind::Local); }
    if parts.len() == 6 && parts[0] == "Users" && !parts[1].is_empty()
        && parts[2] == "Library" && parts[3] == "Application Support"
        && parts[4] == "KeePassXC" && parts[5] == "keepassxc.ini" { return Some(StateKind::Roaming); }
    if parts.len() == 6 && parts[0] == "home" && !parts[1].is_empty()
        && parts[2] == ".local" && parts[3] == "state" && parts[4] == "keepassxc"
        && parts[5] == "keepassxc.ini" { return Some(StateKind::Local); }
    if parts.len() == 5 && parts[0] == "home" && !parts[1].is_empty()
        && parts[2] == ".config" && parts[3] == "keepassxc"
        && parts[4] == "keepassxc.ini" { return Some(StateKind::Roaming); }
    None
}

fn declared_size(metadata: &Map<String, Value>) -> Result<Option<u64>, PluginError> {
    let Some(value) = metadata.get("size") else { return Ok(None) };
    let size = value.as_u64().or_else(|| {
        let text = value.as_str()?;
        (text.len() <= 20 && !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse().ok()).flatten()
    }).ok_or(PluginError::InvalidMetadata)?;
    Ok(Some(size))
}

pub fn parse_input(input: &InputMessage, config: &ParseConfig, cancelled: Arc<AtomicBool>, sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    config.validate()?;
    check_cancelled(&cancelled)?;
    if !input.companions.is_empty() || input.staged_path.as_os_str().len() > 16 * 1024
        || input.staged_path.components().any(|component| matches!(component, std::path::Component::ParentDir)) {
        return Err(PluginError::UnsupportedInput);
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        // Never let a supplied staged UNC/device path turn an offline worker
        // into an SMB or device client. Only coordinator-local drive roots.
        let drive = match input.staged_path.components().next() {
            Some(Component::Prefix(prefix)) if input.staged_path.is_absolute() => {
                match prefix.kind() { Prefix::Disk(letter) => letter, _ => return Err(PluginError::UnsupportedInput) }
            }
            _ => return Err(PluginError::UnsupportedInput),
        };
        // An apparently local drive letter can still be an SMB mapping.
        let root = [drive as u16, b':' as u16, b'\\' as u16, 0];
        let drive_type = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) };
        if !matches!(drive_type, 2 | 3) { return Err(PluginError::UnsupportedInput); }
    }
    let source = input.metadata.get("source_path").or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str).ok_or(PluginError::InvalidMetadata)?;
    if input.metadata.contains_key("source_path") && input.metadata.contains_key("sourcePath")
        && input.metadata["source_path"] != input.metadata["sourcePath"] { return Err(PluginError::InvalidMetadata); }
    let kind = source_kind(source).ok_or(PluginError::UnsupportedInput)?;
    if input.metadata.get("basename").is_some_and(|name| name.as_str().is_none_or(|name| !name.eq_ignore_ascii_case("keepassxc.ini"))) {
        return Err(PluginError::InvalidMetadata);
    }
    // A materialized prefix is not a complete INI. Never quietly analyze it as
    // if the remaining bytes (and possibly security-relevant keys) were absent.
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
    let prefix = read_prefix(&input.staged_path, MAX_PHYSICAL_BYTES as usize, config.max_input_bytes, materialized_size.or(size), &cancelled)?;
    if size.is_some_and(|size| size != prefix.staged_size) { return Err(PluginError::InvalidMetadata); }
    let parsed = parse_ini(&prefix.bytes)?;
    let mut stats = ParseStats { bytes_read: prefix.bytes.len() as u64, ..ParseStats::default() };
    check_cancelled(&cancelled)?;
    if kind == StateKind::Local {
        if parsed.lists_present {
            sink.warning(Warning { code: "UNSUPPORTED_QSTRINGLIST", message: "KeePassXC recent/open database lists use Qt serialization; no list items were inferred." })?;
        }
        if let Some(raw) = parsed.last_active {
            if let Some(path) = validate_qt_path(&raw) {
                sink.artifact(Artifact {
                    artifact_type: "security.keepassxc_recent_vault", category: "security", sensitivity: "sensitive",
                    attributes: json!({"vault_path": path, "slot": "last_active_database", "vault_existence_assessed": false, "vault_opened": false}),
                    provenance: Provenance { source: source.to_owned(), parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
                })?;
                stats.artifacts += 1;
            } else {
                sink.warning(Warning { code: "UNSUPPORTED_RECENT_PATH", message: "LastActiveDatabase is not an unambiguous absolute path; value was not emitted." })?;
            }
        }
        if stats.artifacts == 0 {
            sink.warning(Warning { code: "NO_SUPPORTED_RECENT_PATH", message: "No supported single recent-vault locator found; this does not establish absence of vault activity." })?;
        }
    } else {
        if parsed.last_active.is_some() || parsed.lists_present {
            sink.warning(Warning { code: "UNEXPECTED_LOCAL_STATE", message: "Recent-vault keys in roaming settings were ignored; default KeePassXC stores them in local state." })?;
        }
        if let Some(settings) = parsed.settings {
            sink.artifact(Artifact {
                artifact_type: "security.keepassxc_settings", category: "security", sensitivity: "sensitive",
                attributes: settings,
                provenance: Provenance { source: source.to_owned(), parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
            })?;
            stats.artifacts += 1;
        }
        if parsed.invalid_settings { sink.warning(Warning { code: "UNSUPPORTED_SETTINGS_VALUE", message: "One or more recognized settings had unsupported values and were omitted." })?; }
    }
    check_cancelled(&cancelled)?;
    Ok(stats)
}

#[derive(Default)]
struct IniResult { last_active: Option<String>, lists_present: bool, settings: Option<Value>, invalid_settings: bool }
fn parse_ini(bytes: &[u8]) -> Result<IniResult, PluginError> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(bytes).map_err(|_| PluginError::MalformedIni)?;
    if text.chars().any(|c| c.is_control() && !matches!(c, '\r'|'\n'|'\t')) { return Err(PluginError::MalformedIni); }
    let mut sections = HashSet::new();
    let mut keys = HashSet::new();
    let mut section = String::new();
    let mut result = IniResult::default();
    let mut settings = serde_json::Map::new();
    for line in text.lines() {
        if line.len() > 8192 { return Err(PluginError::MalformedIni); }
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') { continue; }
        if line.starts_with('[') {
            let name = line.strip_prefix('[').and_then(|part| part.strip_suffix(']')).ok_or(PluginError::MalformedIni)?;
            if name.len() > 256 || name.is_empty() || !sections.insert(name.to_ascii_lowercase()) { return Err(PluginError::MalformedIni); }
            section = name.to_owned();
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(PluginError::MalformedIni)?;
        let key = key.trim();
        if key.is_empty() || key.len() > 256 || !keys.insert((section.to_ascii_lowercase(), key.to_ascii_lowercase())) {
            return Err(PluginError::MalformedIni);
        }
        if section != "General" { continue; }
        let value = value.trim();
        match key {
            "LastActiveDatabase" => result.last_active = Some(value.to_owned()),
            "LastDatabases" | "LastOpenedDatabases" => result.lists_present |= !value.is_empty(),
            "RememberLastDatabases" | "OpenPreviousDatabasesOnStartup" => {
                let field = if key == "RememberLastDatabases" { "remember_last_databases" } else { "open_previous_databases_on_startup" };
                match value {
                    "true" | "1" => { settings.insert(field.into(), json!(true)); }
                    "false" | "0" => { settings.insert(field.into(), json!(false)); }
                    _ => result.invalid_settings = true,
                }
            },
            "NumberOfRememberedLastDatabases" => {
                if let Ok(number) = value.parse::<u16>() {
                    if number <= 100 { settings.insert("number_of_remembered_last_databases".into(), json!(number)); }
                    else { result.invalid_settings = true; }
                } else { result.invalid_settings = true; }
            },
            _ => (),
        }
    }
    result.settings = if settings.is_empty() { None } else { Some(Value::Object(settings)) };
    Ok(result)
}

// Qt QSettings/IniFormat may encode QVariant, QStringList, quoted fields and
// several backslash escapes. Interpret only a plain single path or a sequence
// of doubled backslashes; an ambiguous form is omitted, never guessed.
fn validate_qt_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 4096 || raw.starts_with('@') || raw.starts_with('"')
        || raw.chars().any(char::is_control) { return None; }
    let mut decoded = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if chars.next()? != '\\' { return None; }
            decoded.push('\\');
        } else { decoded.push(ch); }
    }
    let normalized = decoded.replace('\\', "/");
    if normalized.contains("//") || normalized.contains(['?', '#', ','])
        || normalized.split('/').any(|component| component == "." || component == "..") { return None; }
    let bytes = normalized.as_bytes();
    let windows = bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
        && !normalized[3..].is_empty() && !normalized[3..].contains(':');
    let unix = normalized.starts_with('/') && normalized.len() > 1 && !normalized[1..].contains(':');
    (windows || unix).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, sync::atomic::AtomicBool};

    fn check(bytes: &[u8], source: &str) -> Result<CollectingSink, PluginError> {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), bytes).unwrap();
        let mut metadata = Map::new(); metadata.insert("source_path".into(), json!(source));
        let input = InputMessage { input_id: "i".into(), object_id: None, staged_path: file.path().to_owned(), companions: vec![], metadata };
        let mut sink = CollectingSink::default();
        parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, Arc::new(AtomicBool::new(false)), &mut sink)?;
        Ok(sink)
    }
    const LOCAL: &str = "Users/Alice/AppData/Local/KeePassXC/keepassxc.ini";
    const ROAMING: &str = "Users/Alice/AppData/Roaming/KeePassXC/keepassxc.ini";

    #[test]
    fn last_active_is_a_locator_not_vault_confirmation() {
        let sink = check(b"[General]\nLastActiveDatabase=C:/Users/Alice/Vaults/private.kdbx\nLastKeyFiles=secret.kdbx.key\nLastDatabases=@Variant(SECRET)\n", LOCAL).unwrap();
        assert_eq!(sink.artifacts.len(), 1);
        let result = serde_json::to_string(&sink.artifacts[0]).unwrap();
        assert!(result.contains("C:/Users/Alice/Vaults/private.kdbx"));
        assert_eq!(sink.artifacts[0].attributes["vault_existence_assessed"], false);
        assert!(!result.contains("secret.kdbx.key") && !result.contains("SECRET"));
        assert!(sink.warnings.contains(&"UNSUPPORTED_QSTRINGLIST"));
    }
    #[test]
    fn escaped_windows_paths_and_nonsecret_roaming_settings() {
        let local = check(b"[General]\nLastActiveDatabase=C:\\\\Users\\\\Alice\\\\vault.kdbx\n", LOCAL).unwrap();
        assert_eq!(local.artifacts[0].attributes["vault_path"], "C:\\Users\\Alice\\vault.kdbx");
        let roaming = check(b"[General]\nRememberLastDatabases=true\nOpenPreviousDatabasesOnStartup=false\nNumberOfRememberedLastDatabases=5\nLastKeyFiles=secret\n", ROAMING).unwrap();
        assert_eq!(roaming.artifacts[0].artifact_type, "security.keepassxc_settings");
        assert_eq!(roaming.artifacts[0].attributes["number_of_remembered_last_databases"], 5);
        assert!(!serde_json::to_string(&roaming.artifacts).unwrap().contains("secret"));
    }
    #[test]
    fn cannot_pass_fake_paths_lists_or_unknown_serialization() {
        for source in ["tmp/KeePassXC/keepassxc.ini", "Users/Alice/AppData/Local/KeePassXC/../KeePassXC/keepassxc.ini", "Users/Alice/AppData/Local/KeePassXC/other.ini"] {
            assert!(check(b"[General]\nLastActiveDatabase=/tmp/a.kdbx\n", source).is_err());
        }
        for value in ["@Variant(SECRET)", "C:\\Users\\Alice\\vault.kdbx", "../../vault.kdbx", "C:/foo/../secret.kdbx", "vault.kdbx", "//host/share.kdbx", "C:/vault.kdbx, C:/other.kdbx"] {
            let sink = check(format!("[General]\nLastActiveDatabase={value}\n").as_bytes(), LOCAL).unwrap();
            assert!(sink.artifacts.is_empty(), "must reject {value}");
        }
    }
    #[test]
    fn malformed_and_duplicates_fail_without_partial_artifacts() {
        for bytes in [b"[General]\nLastActiveDatabase=/tmp/one.kdbx\nLastActiveDatabase=/tmp/two.kdbx\n".as_slice(),
                      b"[General]\nLastActiveDatabase=/tmp/one.kdbx\n[General]\nLastActiveDatabase=/tmp/two.kdbx\n".as_slice(),
                      b"[General]\nLastActiveDatabase=/tmp/a.kdbx\nUnknown=\0token\n".as_slice(),
                      b"[General]\nLastActiveDatabase=/tmp/a.kdbx\n\xff".as_slice()] {
            assert!(matches!(check(bytes, LOCAL), Err(PluginError::MalformedIni)));
        }
    }
    #[test]
    fn no_symlinks_companions_partial_materializations_or_oversize() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), b"[General]\nLastActiveDatabase=/tmp/vault.kdbx\n").unwrap();
        let mut metadata = Map::new(); metadata.insert("source_path".into(), json!(LOCAL));
        let mut input = InputMessage { input_id: "item".into(), object_id: None, staged_path: file.path().to_owned(), companions: vec![], metadata };
        let cancel = Arc::new(AtomicBool::new(false));
        input.companions.push(file.path().to_owned());
        assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel.clone(), &mut CollectingSink::default()), Err(PluginError::UnsupportedInput)));
        input.companions.clear();
        input.metadata.insert("materialization".into(), json!({"kind":"prefix", "offset":0, "length":4, "logical_size":4096}));
        assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel.clone(), &mut CollectingSink::default()), Err(PluginError::UnsupportedInput)));
        input.metadata.remove("materialization");
        fs::write(file.path(), vec![b'x'; 65_537]).unwrap();
        assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel.clone(), &mut CollectingSink::default()), Err(PluginError::InputLimit)));
        #[cfg(unix)] {
            use std::os::unix::fs::symlink;
            let temp = tempfile::tempdir().unwrap();
            let linked = temp.path().join("state.ini");
            symlink(file.path(), &linked).unwrap();
            input.staged_path = linked;
            assert!(matches!(parse_input(&input, &ParseConfig { max_input_bytes: MAX_PHYSICAL_BYTES }, cancel, &mut CollectingSink::default()), Err(PluginError::UnsupportedInput)));
        }
    }
    #[test]
    fn first_party_paths_only() {
        for source in ["C:/Users/Alice/AppData/Local/KeePassXC/keepassxc.ini", "home/alice/.local/state/keepassxc/keepassxc.ini", "/Users/Alice/Library/Caches/KeePassXC/keepassxc.ini"] {
            assert_eq!(source_kind(source), Some(StateKind::Local));
        }
        for source in [ROAMING, "/Users/Alice/Library/Application Support/KeePassXC/keepassxc.ini", "/home/alice/.config/keepassxc/keepassxc.ini"] {
            assert_eq!(source_kind(source), Some(StateKind::Roaming));
        }
    }
}
