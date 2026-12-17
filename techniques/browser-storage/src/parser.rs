use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value};

use crate::{
    context::{browser_context, extend_attributes, metadata_string, source_name},
    decode::{bounded_string, decode_web_string, hex, insert_value, origin_host},
    leveldb::{RawEntry, parse_leveldb},
    model::{
        Artifact, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, Provenance,
        Warning,
    },
    sqlite::parse_sqlite,
};

const MAX_ATTRIBUTE_CHARS: usize = 4096;

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_messages: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_messages
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    if input.staged_path.is_file() && sqlite_header(&input.staged_path)? {
        if source_name(input)
            .replace('\\', "/")
            .to_ascii_lowercase()
            .contains("/local extension settings/")
        {
            return Err(PluginError::UnsupportedInput(
                "Chromium extension settings require a LevelDB database, not SQLite".into(),
            ));
        }
        return parse_sqlite(input, config, &cancelled, sink);
    }
    parse_leveldb_input(input, config, &cancelled, sink)
}

fn parse_leveldb_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let source = source_name(input).replace('\\', "/");
    let lower = source.to_ascii_lowercase();
    if lower.contains("/indexeddb/") {
        return Err(PluginError::UnsupportedInput(
            "IndexedDB, V8 serialization, and blob stores are intentionally unsupported".into(),
        ));
    }
    if let Some(extension_id) = extension_storage_id(&source) {
        let parsed = parse_leveldb(input, config, cancelled)?;
        let mut stats = ParseStats {
            inputs: parsed.inputs,
            records_scanned: parsed.records_scanned,
            ..ParseStats::default()
        };
        for warning in parsed.warnings {
            sink.warning(warning)?;
            stats.warnings += 1;
        }
        emit_extension_entries(
            parsed.entries,
            &browser_context(input),
            &extension_id,
            config,
            cancelled,
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }
    // Never interpret a similarly named or malformed extension database as ordinary
    // web storage, even when caller-supplied storage_type metadata says otherwise.
    if lower.contains("/local extension settings/") {
        return Err(PluginError::UnsupportedInput(
            "expected Local Extension Settings/<canonical extension ID>/<LevelDB member>".into(),
        ));
    }
    let explicit_type = metadata_string(&input.metadata, &["storage_type", "storageType"]);
    let storage_type = if explicit_type
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("session_storage"))
        || lower.contains("/session storage/")
        || lower.contains("/sessionstorage/")
    {
        "session_storage"
    } else if explicit_type
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("local_storage"))
        || lower.contains("/local storage/")
        || lower.contains("/localstorage/")
    {
        "local_storage"
    } else {
        return Err(PluginError::UnsupportedInput(
            "LevelDB input requires a known browser Local Storage/Session Storage source path or explicit storage_type metadata".into(),
        ));
    };

    let parsed = parse_leveldb(input, config, cancelled)?;
    let mut stats = ParseStats {
        inputs: parsed.inputs,
        records_scanned: parsed.records_scanned,
        ..ParseStats::default()
    };
    for warning in parsed.warnings {
        sink.warning(warning)?;
        stats.warnings += 1;
    }
    let context = browser_context(input);
    if storage_type == "session_storage" {
        emit_session_entries(
            parsed.entries,
            &context,
            config,
            cancelled,
            &mut stats,
            sink,
        )?;
    } else {
        emit_local_entries(
            parsed.entries,
            &context,
            config,
            cancelled,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

// Extension chrome.storage.local is a separate LevelDB keyspace: UTF-8 property
// names map directly to JSON-encoded values. Do not apply Blink's origin-prefixed
// localStorage key decoder, or confuse Extension State with this database.
fn extension_storage_id(source: &str) -> Option<String> {
    let normalized = source.replace('\\', "/");
    let components: Vec<_> = normalized
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    let index = components
        .iter()
        .rposition(|part| part.eq_ignore_ascii_case("Local Extension Settings"))?;
    let id = *components.get(index + 1)?;
    if id.len() != 32 || !id.bytes().all(|byte| (b'a'..=b'p').contains(&byte)) {
        return None;
    }
    if components.len() != index + 2 {
        let member = *components.get(index + 2)?;
        let suffix = member.rsplit('.').next()?.to_ascii_lowercase();
        if components.len() != index + 3 || !["log", "ldb", "sst"].contains(&suffix.as_str()) {
            return None;
        }
    }
    Some(id.to_owned())
}

fn emit_extension_entries(
    entries: Vec<RawEntry>,
    context: &Map<String, Value>,
    extension_id: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut skipped = 0_u64;
    for entry in entries {
        check_cancelled(cancelled)?;
        let Ok(key) = std::str::from_utf8(&entry.key) else {
            skipped += 1;
            continue;
        };
        if key.is_empty() || key.chars().any(char::is_control) {
            skipped += 1;
            continue;
        }
        let mut attributes = Map::new();
        attributes.insert(
            "record_kind".into(),
            Value::String("extension_local_storage".into()),
        );
        attributes.insert(
            "storage_type".into(),
            Value::String("extension_local_storage".into()),
        );
        attributes.insert("storage_engine".into(), Value::String("leveldb".into()));
        attributes.insert(
            "extension_id".into(),
            Value::String(extension_id.to_owned()),
        );
        let (name, truncated) = bounded_string(key, MAX_ATTRIBUTE_CHARS);
        attributes.insert("name".into(), Value::String(name.clone()));
        attributes.insert("key".into(), Value::String(name));
        if truncated {
            attributes.insert("key_truncated".into(), Value::Bool(true));
        }
        attributes.insert("key_encoding".into(), Value::String("utf-8".into()));
        add_leveldb_record_attributes(&mut attributes, &entry);
        if !entry.deleted {
            attributes.insert("value_bytes".into(), Value::from(entry.value_bytes as u64));
            attributes.insert("value_present".into(), Value::Bool(entry.value_bytes > 0));
            // Extension-defined JSON can hide credentials at any depth, including
            // innocently named keys. Never emit the value or decode a partial JSON.
            attributes.insert("value_redacted".into(), Value::Bool(true));
            if !entry.value_truncated {
                if let Ok(value) = serde_json::from_slice::<Value>(&entry.value) {
                    let kind = match value {
                        Value::Null => "null",
                        Value::Bool(_) => "boolean",
                        Value::Number(_) => "number",
                        Value::String(_) => "string",
                        Value::Array(_) => "array",
                        Value::Object(_) => "object",
                    };
                    attributes.insert("value_json_type".into(), Value::String(kind.into()));
                } else {
                    attributes.insert("value_json_valid".into(), Value::Bool(false));
                }
            } else {
                attributes.insert("value_truncated".into(), Value::Bool(true));
            }
        }
        extend_attributes(&mut attributes, context);
        emit_artifact(
            Artifact {
                artifact_type: "web.storage".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: leveldb_provenance(&entry),
                sensitivity: "sensitive".into(),
            },
            entry.container.as_str(),
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing extension local storage", sink)?;
    }
    if skipped > 0 {
        emit_warning(
            "UNSUPPORTED_EXTENSION_KEYS",
            format!(
                "skipped {skipped} non-UTF-8, empty, or control-character extension storage keys"
            ),
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn emit_local_entries(
    entries: Vec<RawEntry>,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut skipped = 0_u64;
    for entry in entries {
        check_cancelled(cancelled)?;
        let Some((origin, key_bytes)) = chromium_local_key(&entry.key) else {
            skipped += 1;
            continue;
        };
        let Some(key) = decode_web_string(key_bytes) else {
            skipped += 1;
            continue;
        };
        let mut attributes = Map::new();
        attributes.insert("record_kind".into(), Value::String("local_storage".into()));
        attributes.insert("storage_type".into(), Value::String("local_storage".into()));
        attributes.insert("storage_engine".into(), Value::String("leveldb".into()));
        let (bounded_origin, origin_truncated) = bounded_string(&origin, MAX_ATTRIBUTE_CHARS);
        attributes.insert("origin".into(), Value::String(bounded_origin));
        if origin_truncated {
            attributes.insert("origin_truncated".into(), Value::Bool(true));
        }
        if let Some(host) = origin_host(&origin) {
            let (host, truncated) = bounded_string(&host, MAX_ATTRIBUTE_CHARS);
            attributes.insert("host".into(), Value::String(host));
            if truncated {
                attributes.insert("host_truncated".into(), Value::Bool(true));
            }
        }
        let (bounded_key, key_truncated) = bounded_string(&key.text, MAX_ATTRIBUTE_CHARS);
        attributes.insert("name".into(), Value::String(bounded_key.clone()));
        attributes.insert("key".into(), Value::String(bounded_key));
        if key_truncated {
            attributes.insert("key_truncated".into(), Value::Bool(true));
        }
        attributes.insert(
            "key_encoding".into(),
            Value::String(key.encoding.to_owned()),
        );
        add_leveldb_record_attributes(&mut attributes, &entry);
        if !entry.deleted {
            insert_value(
                &mut attributes,
                &key.text,
                &entry.value,
                entry.value_bytes,
                entry.value_truncated,
                config,
                true,
            );
        }
        extend_attributes(&mut attributes, context);
        emit_artifact(
            Artifact {
                artifact_type: "web.storage".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: leveldb_provenance(&entry),
                sensitivity: "sensitive".into(),
            },
            entry.container.as_str(),
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium local storage", sink)?;
    }
    if skipped > 0 {
        emit_warning(
            "UNSUPPORTED_LEVELDB_KEYS",
            format!("skipped {skipped} LevelDB metadata or unrecognized local-storage keys"),
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn emit_session_entries(
    entries: Vec<RawEntry>,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut map_origins = HashMap::<String, String>::new();
    for entry in &entries {
        if entry.deleted {
            continue;
        }
        let Ok(key) = std::str::from_utf8(&entry.key) else {
            continue;
        };
        if !key.starts_with("namespace-") {
            continue;
        }
        let Some(origin) = session_namespace_origin(key) else {
            continue;
        };
        let Some(map_id) = decode_web_string(&entry.value) else {
            continue;
        };
        let map_id = map_id.text.trim_matches(char::from(0)).to_owned();
        if !map_id.is_empty() {
            map_origins.insert(map_id, origin);
        }
    }
    let mut map_ids = map_origins.keys().cloned().collect::<Vec<_>>();
    map_ids.sort_by_key(|value| std::cmp::Reverse(value.len()));
    let mut skipped = 0_u64;
    for entry in entries {
        check_cancelled(cancelled)?;
        let Ok(raw_key) = std::str::from_utf8(&entry.key) else {
            skipped += 1;
            continue;
        };
        if !raw_key.starts_with("map-") {
            skipped += 1;
            continue;
        }
        let Some((map_id, script_key)) = session_map_key(raw_key, &map_ids) else {
            skipped += 1;
            continue;
        };
        let key = decode_web_string(script_key.as_bytes()).unwrap_or_else(|| {
            crate::decode::DecodedText {
                text: script_key.to_owned(),
                encoding: "utf-8",
            }
        });
        let mut attributes = Map::new();
        attributes.insert(
            "record_kind".into(),
            Value::String("session_storage".into()),
        );
        attributes.insert(
            "storage_type".into(),
            Value::String("session_storage".into()),
        );
        attributes.insert("storage_engine".into(), Value::String("leveldb".into()));
        let (bounded_map_id, map_id_truncated) = bounded_string(&map_id, MAX_ATTRIBUTE_CHARS);
        attributes.insert("map_id".into(), Value::String(bounded_map_id));
        if map_id_truncated {
            attributes.insert("map_id_truncated".into(), Value::Bool(true));
        }
        if let Some(origin) = map_origins.get(&map_id) {
            let (bounded_origin, origin_truncated) = bounded_string(origin, MAX_ATTRIBUTE_CHARS);
            attributes.insert("origin".into(), Value::String(bounded_origin));
            if origin_truncated {
                attributes.insert("origin_truncated".into(), Value::Bool(true));
            }
            if let Some(host) = origin_host(origin) {
                let (host, truncated) = bounded_string(&host, MAX_ATTRIBUTE_CHARS);
                attributes.insert("host".into(), Value::String(host));
                if truncated {
                    attributes.insert("host_truncated".into(), Value::Bool(true));
                }
            }
        } else {
            attributes.insert("origin_unresolved".into(), Value::Bool(true));
        }
        let (bounded_key, key_truncated) = bounded_string(&key.text, MAX_ATTRIBUTE_CHARS);
        attributes.insert("name".into(), Value::String(bounded_key.clone()));
        attributes.insert("key".into(), Value::String(bounded_key));
        if key_truncated {
            attributes.insert("key_truncated".into(), Value::Bool(true));
        }
        attributes.insert(
            "key_encoding".into(),
            Value::String(key.encoding.to_owned()),
        );
        add_leveldb_record_attributes(&mut attributes, &entry);
        if !entry.deleted {
            insert_value(
                &mut attributes,
                &key.text,
                &entry.value,
                entry.value_bytes,
                entry.value_truncated,
                config,
                true,
            );
        }
        extend_attributes(&mut attributes, context);
        emit_artifact(
            Artifact {
                artifact_type: "web.storage".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: leveldb_provenance(&entry),
                sensitivity: "sensitive".into(),
            },
            entry.container.as_str(),
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium session storage", sink)?;
    }
    if skipped > 0 {
        emit_warning(
            "UNSUPPORTED_LEVELDB_KEYS",
            format!(
                "skipped {skipped} LevelDB namespace, metadata, or unrecognized session-storage keys"
            ),
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn chromium_local_key(key: &[u8]) -> Option<(String, &[u8])> {
    if key.first() != Some(&b'_') {
        return None;
    }
    let separator = key[1..].iter().position(|byte| *byte == 0)? + 1;
    let origin = std::str::from_utf8(&key[1..separator]).ok()?.to_owned();
    if origin.is_empty() || separator + 1 > key.len() {
        return None;
    }
    Some((origin, &key[separator + 1..]))
}

fn session_namespace_origin(key: &str) -> Option<String> {
    ["https://", "http://", "file://", "chrome-extension://"]
        .into_iter()
        .filter_map(|marker| key.find(marker))
        .min()
        .map(|index| key[index..].to_owned())
}

fn session_map_key<'a>(key: &'a str, map_ids: &[String]) -> Option<(String, &'a str)> {
    for map_id in map_ids {
        let prefix = format!("map-{map_id}-");
        if let Some(script_key) = key.strip_prefix(&prefix) {
            return Some((map_id.clone(), script_key));
        }
    }
    let remainder = key.strip_prefix("map-")?;
    let (map_id, script_key) = remainder.split_once('-')?;
    Some((map_id.to_owned(), script_key))
}

fn add_leveldb_record_attributes(attributes: &mut Map<String, Value>, entry: &RawEntry) {
    attributes.insert("sequence".into(), Value::from(entry.sequence));
    attributes.insert("deleted".into(), Value::Bool(entry.deleted));
    attributes.insert(
        "record_state".into(),
        Value::String(if entry.deleted { "deleted" } else { "present" }.into()),
    );
    attributes.insert(
        "source_container".into(),
        Value::String(entry.container.as_str().into()),
    );
}

fn leveldb_provenance(entry: &RawEntry) -> Provenance {
    Provenance {
        source: entry.source.to_string(),
        table: None,
        rowid: None,
        schema_version: None,
        columns: Vec::new(),
        container: Some(entry.container.as_str().into()),
        byte_offset: Some(entry.byte_offset),
        entry_index: Some(entry.entry_index),
        sequence: Some(entry.sequence),
        leveldb_key_hex: Some(hex(&entry.key, entry.key.len())),
        parser: "org.martyrdom.browser.storage".into(),
        parser_version: PLUGIN_VERSION.into(),
    }
}

fn sqlite_header(path: &std::path::Path) -> Result<bool, PluginError> {
    let mut file = File::open(path)?;
    let mut header = [0_u8; 16];
    let read = file.read(&mut header)?;
    Ok(read == header.len() && &header == b"SQLite format 3\0")
}

pub(crate) fn emit_artifact(
    artifact: Artifact,
    source: &str,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    sink.artifact(artifact)?;
    stats.record(source);
    Ok(())
}

pub(crate) fn emit_warning(
    code: &str,
    message: impl Into<String>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.to_owned(),
        message: message.into(),
    })?;
    stats.warnings += 1;
    Ok(())
}

pub(crate) fn maybe_progress(
    stats: &ParseStats,
    config: ParseConfig,
    message: &str,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts > 0 && stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(stats.artifacts, None, message)?;
    }
    Ok(())
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
