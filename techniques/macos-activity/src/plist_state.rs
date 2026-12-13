use crate::model::{provenance, source_name};
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit, warning,
};
use plist::{Dictionary, Value as Plist};
use serde_json::{Map, Value, json};
use std::sync::{Arc, atomic::AtomicBool};

pub fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let root = Plist::from_file(&input.staged_path)?;
    validate_depth(&root, 0, config.max_plist_depth)?;
    let size = std::fs::metadata(&input.staged_path)?.len();
    let mut stats = ParseStats {
        bytes_read: size,
        ..Default::default()
    };
    let entries = root.as_array().ok_or_else(|| {
        PluginError::Malformed("saved-state windows.plist root is not an array".into())
    })?;
    let bundle = bundle_id(&source_name(input));
    for (index, item) in entries.iter().enumerate() {
        check_cancelled(&cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let Some(d) = item.as_dictionary() else {
            warning(
                "SAVED_STATE_ENTRY_IGNORED",
                format!("windows.plist entry {index} is not a dictionary"),
                &mut stats,
                sink,
            )?;
            continue;
        };
        let mut a = Map::new();
        if let Some(b) = &bundle {
            a.insert("application_bundle_id".into(), json!(b));
        }
        a.insert("entry_index".into(), json!(index.to_string()));
        for (s, k) in [
            ("NSTitle", "window_title"),
            ("NSWindowFrame", "window_frame"),
            ("NSWindowWorkspaceID", "workspace_id"),
            ("CFBundleVersion", "application_bundle_version"),
        ] {
            if let Some(x) = text(d, s, config.max_text_bytes) {
                a.insert(k.into(), json!(x));
            }
        }
        for (s, k) in [
            ("NSWindowID", "window_id"),
            ("NSWindowNumber", "window_number"),
            ("NSWindowLevel", "window_level"),
            ("NSExecutableInode", "executable_inode"),
        ] {
            if let Some(x) = integer(d, s) {
                a.insert(k.into(), json!(x));
            }
        }
        for (s, k) in [
            ("NSIsMainMenuBar", "is_main_menu_bar"),
            ("NSIsGlobal", "is_global"),
            ("NSUIPersistenceIsKey", "is_key_window"),
            ("NSUIPersistenceIsMain", "is_main_window"),
        ] {
            if let Some(x) = d.get(s).and_then(Plist::as_boolean) {
                a.insert(k.into(), json!(x));
            }
        }
        if let Some(v) = d.get("NSDataKey").and_then(Plist::as_data) {
            a.insert(
                "state_data_key_byte_length".into(),
                json!(v.len().to_string()),
            );
        }
        if let Some(v) = d.get("NSWindowZOrder").and_then(Plist::as_array) {
            a.insert(
                "window_z_order".into(),
                Value::Array(v.iter().filter_map(plist_scalar).collect()),
            );
        }
        if let Some(v) = d.get("NSSystemVersion").and_then(Plist::as_array) {
            a.insert(
                "system_version_components".into(),
                Value::Array(v.iter().filter_map(plist_scalar).collect()),
            );
        }
        if let Some(v) = d.get("NSDockMenu").and_then(Plist::as_array) {
            let names: Vec<Value> = v
                .iter()
                .filter_map(|x| x.as_dictionary())
                .filter_map(|x| text(x, "name", config.max_text_bytes))
                .filter(|x| !x.is_empty())
                .map(Value::String)
                .collect();
            if !names.is_empty() {
                a.insert("dock_menu_item_names".into(), Value::Array(names));
            }
        }
        a.insert("state_semantics".into(),json!("Cocoa saved application window state; presence indicates persisted UI state, not a precise execution time"));
        emit(
            Artifact {
                artifact_type: "os.application_state".into(),
                category: "operating-system".into(),
                timestamp: None,
                attributes: a,
                provenance: provenance(input, "apple-saved-state-plist", format!("array[{index}]")),
                sensitivity: "internal".into(),
            },
            config,
            &mut stats,
            sink,
        )?;
        if stats.records_seen.is_multiple_of(config.progress_interval) {
            sink.progress(
                stats.records_seen,
                Some(entries.len() as u64),
                "parsing saved application state",
            )?;
        }
    }
    Ok(stats)
}
fn validate_depth(value: &Plist, depth: usize, limit: usize) -> Result<(), PluginError> {
    if depth > limit {
        return Err(PluginError::PlistDepthLimit(limit));
    }
    match value {
        Plist::Array(values) => {
            for value in values {
                validate_depth(value, depth + 1, limit)?
            }
        }
        Plist::Dictionary(values) => {
            for value in values.values() {
                validate_depth(value, depth + 1, limit)?
            }
        }
        _ => {}
    }
    Ok(())
}
fn bundle_id(path: &str) -> Option<String> {
    path.replace('\\', "/").split('/').find_map(|part| {
        part.strip_suffix(".savedState")
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
    })
}
fn text(d: &Dictionary, key: &str, max: usize) -> Option<String> {
    let s = d.get(key)?.as_string()?.trim_matches('\0');
    if s.len() > max {
        return None;
    }
    Some(s.to_owned())
}
fn integer(d: &Dictionary, key: &str) -> Option<String> {
    let i = d
        .get(key)?
        .as_unsigned_integer()
        .map(|x| x.to_string())
        .or_else(|| d.get(key)?.as_signed_integer().map(|x| x.to_string()))?;
    Some(i)
}
fn plist_scalar(v: &Plist) -> Option<Value> {
    if let Some(x) = v.as_unsigned_integer() {
        Some(json!(x.to_string()))
    } else if let Some(x) = v.as_signed_integer() {
        Some(json!(x.to_string()))
    } else if let Some(x) = v.as_string() {
        Some(json!(x))
    } else {
        v.as_boolean().map(|x| json!(x))
    }
}
