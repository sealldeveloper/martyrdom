//! Offline, read-only Dropbox info.json parser. Never opens the indicated sync root.
mod model;
mod reader;
mod history;
pub mod protocol;

pub use model::{Artifact, Attributes, InputMessage, ParseConfig, ParseStats, PluginError, Provenance};
use model::{MAX_INFO_BYTES, MAX_PHYSICAL_BYTES, PLUGIN_ID, PLUGIN_VERSION};
use reader::{check_cancelled, read_prefix};
use serde::{Deserialize, Deserializer, de::{self, MapAccess, SeqAccess, Visitor}};
use serde_json::{Map, Number, Value};
use std::{collections::HashSet, fmt, sync::{Arc, atomic::AtomicBool}};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, code: &'static str, message: &'static str) -> Result<(), PluginError>;
}

/// Tests may inspect parsed frames without exposing untrusted JSON in errors.
pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    if config.max_input_bytes == 0 || config.max_input_bytes > MAX_PHYSICAL_BYTES {
        return Err(PluginError::InvalidConfig);
    }
    if !input.companions.is_empty() || input.metadata.contains_key("materialization")
        || input.staged_path.as_os_str().len() > 16 * 1024
    {
        return Err(PluginError::UnsupportedInput);
    }
    let mut stats = ParseStats::default();
    let Some(source) = input.metadata.get("source_path").and_then(Value::as_str) else {
        sink.warning("UNSUPPORTED_DROPBOX_SOURCE", "Source path is not a recognized Dropbox profile location; no file was read.")?;
        stats.warnings = 1;
        return Ok(stats);
    };
    let is_history = source_is_sync_history(source);
    if !is_history && !source_is_info_json(source) {
        sink.warning("UNSUPPORTED_DROPBOX_SOURCE", "Source path is not a recognized Dropbox profile location; no file was read.")?;
        stats.warnings = 1;
        return Ok(stats);
    }
    let physical_cap = if is_history { MAX_PHYSICAL_BYTES } else { MAX_INFO_BYTES };
    let declared_size = match input.metadata.get("size") {
        None => None,
        Some(value) => Some(value.as_u64().or_else(|| {
            let text = value.as_str()?;
            (text.len() <= 20 && !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                .then(|| text.parse::<u64>().ok()).flatten()
        }).ok_or(PluginError::Protocol)?),
    };
    if declared_size.is_some_and(|size| size > config.max_input_bytes.min(physical_cap)) {
        return Err(PluginError::InputLimit);
    }
    let document = read_prefix(&input.staged_path, physical_cap as usize,
        config.max_input_bytes.min(physical_cap), declared_size, &cancelled)?;
    stats.bytes_read = document.bytes.len() as u64;
    debug_assert_eq!(document.staged_size, stats.bytes_read);
    if is_history {
        return history::parse_history(source, &document.bytes, stats, &cancelled, sink);
    }
    let mut decoder = serde_json::Deserializer::from_slice(&document.bytes);
    let parsed = StrictValue::deserialize(&mut decoder).and_then(|doc| { decoder.end()?; Ok(doc.0) });
    let root = match parsed {
        Ok(Value::Object(root)) => root,
        Ok(_) => {
            sink.warning("UNKNOWN_DROPBOX_SCHEMA", "Dropbox info.json is not an account object; no sync paths were emitted.")?;
            stats.warnings = 1;
            return Ok(stats);
        }
        Err(error) => {
            let (code, message) = if error.to_string().starts_with("duplicate JSON key") {
                ("DUPLICATE_DROPBOX_KEY", "Dropbox info.json contains duplicate keys; no sync paths were emitted.")
            } else {
                ("MALFORMED_DROPBOX_INFO", "Dropbox info.json is not valid supported JSON; no sync paths were emitted.")
            };
            sink.warning(code, message)?;
            stats.warnings = 1;
            return Ok(stats);
        }
    };
    // Validate *all* recognized accounts before any output to avoid an
    // apparently complete partial result for a contradictory profile.
    let mut accounts = Vec::with_capacity(2);
    for (key, record_path) in [("personal", "/personal"), ("business", "/business")] {
        if let Some(value) = root.get(key) {
            let Some(account) = value.as_object().and_then(|obj| parse_account(obj, key, record_path)) else {
                sink.warning("UNKNOWN_DROPBOX_SCHEMA", "Dropbox account fields have an unsupported shape or path; no sync paths were emitted.")?;
                stats.warnings = 1;
                return Ok(stats);
            };
            accounts.push(account);
        }
    }
    if accounts.is_empty() {
        sink.warning("UNKNOWN_DROPBOX_SCHEMA", "Dropbox info.json has no personal or business account; no sync paths were emitted.")?;
        stats.warnings = 1;
        return Ok(stats);
    }
    for (attributes, record_path) in accounts {
        check_cancelled(&cancelled)?;
        sink.artifact(Artifact {
            artifact_type: "cloud.dropbox_sync_root",
            category: "cloud",
            attributes: serde_json::to_value(attributes)?,
            timestamp: None,
            provenance: Provenance {
                source: source.to_owned(), record_path: record_path.to_owned(), parser: PLUGIN_ID, parser_version: PLUGIN_VERSION,
            },
            sensitivity: "sensitive",
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}

fn parse_account(value: &Map<String, Value>, kind: &'static str, record_path: &'static str)
    -> Option<(Attributes, &'static str)> {
    let local_sync_path = value.get("path")?.as_str()?;
    if !valid_sync_path(local_sync_path) { return None; }
    // Host is an account/device identifier. Check its documented type, but
    // never persist or expose it as forensic output.
    value.get("host").map(|host| host.as_u64()).transpose_option()?;
    let is_team = value.get("is_team").map(Value::as_bool).transpose_option()?;
    let subscription_type = value.get("subscription_type").map(|value| {
        let text = value.as_str()?;
        (text.len() <= 64 && !text.is_empty() && !text.chars().any(char::is_control))
            .then(|| text.to_owned())
    }).transpose_option()?;
    Some((Attributes { account_type: kind, local_sync_path: local_sync_path.to_owned(),
        is_team, subscription_type,
        local_path_observed: true, synced_contents_assessed: false }, record_path))
}
trait TransposeOption<T> { fn transpose_option(self) -> Option<Option<T>>; }
impl<T> TransposeOption<T> for Option<Option<T>> {
    fn transpose_option(self) -> Option<Option<T>> {
        match self { None => Some(None), Some(Some(value)) => Some(Some(value)), Some(None) => None }
    }
}

/// Only exact standard profile locations, not nested/renamed files or replayed
/// staged filenames. Source attribution alone is not evidence of authorship.
fn source_is_info_json(source: &str) -> bool {
    let Some((parts, drive)) = clean_parts(source, true) else { return false; };
    match parts.as_slice() {
        [root, _, data, scope, app, filename] => root.eq_ignore_ascii_case("Users")
            && data.eq_ignore_ascii_case("AppData")
            && (scope.eq_ignore_ascii_case("Local") || scope.eq_ignore_ascii_case("Roaming"))
            && app.eq_ignore_ascii_case("Dropbox") && filename.eq_ignore_ascii_case("info.json"),
        [root, _, dot_dropbox, filename] => !drive && (*root == "Users" || *root == "home")
            && *dot_dropbox == ".dropbox" && *filename == "info.json",
        _ => false,
    }
}

pub(crate) fn source_is_sync_history(source: &str) -> bool {
    let Some((parts, drive)) = clean_parts(source, true) else { return false; };
    let valid_instance = |name: &str| name.strip_prefix("instance")
        .is_some_and(|suffix| !suffix.is_empty() && suffix.starts_with(|c: char| c.is_ascii_digit())
            && suffix.bytes().all(|b| b.is_ascii_digit()) && suffix != "0");
    match parts.as_slice() {
        [root, _, data, scope, app, instance, filename] => root.eq_ignore_ascii_case("Users")
            && data.eq_ignore_ascii_case("AppData") && scope.eq_ignore_ascii_case("Local")
            && app.eq_ignore_ascii_case("Dropbox") && valid_instance(instance)
            && filename.eq_ignore_ascii_case("sync_history.db"),
        [root, _, dot_dropbox, instance, filename] => !drive && (*root == "Users" || *root == "home")
            && *dot_dropbox == ".dropbox" && valid_instance(instance)
            && *filename == "sync_history.db",
        _ => false,
    }
}

pub(crate) fn valid_sync_path(path: &str) -> bool {
    clean_parts(path, false).is_some()
}

/// Accept absolute POSIX and drive-rooted Windows paths only. Reject UNC,
/// relative paths, dot segments and controls. Never dereference these paths.
fn clean_parts(path: &str, allow_relative: bool) -> Option<(Vec<&str>, bool)> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) { return None; }
    // Use slash normalization only on native drive-rooted paths. A backslash
    // in a POSIX filename must never become a path separator.
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\');
    let rest = if drive { &path[2..] } else { path };
    let absolute = rest.starts_with('/') || (drive && rest.starts_with('\\'));
    if !absolute && !allow_relative { return None; }
    if rest.starts_with("//") || rest.starts_with("\\\\") || rest.contains(':') { return None; }
    if !drive && rest.contains('\\') { return None; }
    // `replace` creates a temporary; collecting borrowed str slices would
    // outlive it. Split using the native separator instead.
    let separator = if drive && rest.starts_with('\\') { '\\' } else { '/' };
    if drive && rest.contains(if separator == '/' { '\\' } else { '/' }) { return None; }
    let normalized = if absolute { rest.strip_prefix(separator)? } else { rest };
    let parts: Vec<&str> = normalized.split(separator).collect();
    if parts.is_empty() || parts.iter().any(|piece| piece.is_empty() || *piece == "." || *piece == "..") {
        return None;
    }
    Some((parts, drive))
}

/// Entire JSON input is at most 64 KiB. Reject duplicate keys at *any* depth,
/// including inside unknown fields, rather than letting last-key-wins mask
/// inconsistencies or nested secret data. serde_json retains depth bounds.
struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result { formatter.write_str("a JSON value") }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> { Ok(StrictValue(Value::Bool(value))) }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> { Ok(StrictValue(Value::Number(value.into()))) }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> { Ok(StrictValue(Value::Number(value.into()))) }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Number::from_f64(value).map(|number| StrictValue(Value::Number(number)))
                    .ok_or_else(|| E::custom("invalid JSON number"))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(value.to_owned()))) }
            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(value))) }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element::<StrictValue>()? { values.push(value.0); }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = Map::new();
                let mut seen = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) { return Err(de::Error::custom("duplicate JSON key")); }
                    fields.insert(key, map.next_value::<StrictValue>()?.0);
                }
                Ok(StrictValue(Value::Object(fields)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}
