//! Explicit Dock configuration only: never installation, execution, or event time.
use std::sync::atomic::AtomicBool;

use plist::{Dictionary, Value as Plist};
use serde_json::{Map, Value, json};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError},
    parser::{ArtifactSink, artifact, check_cancelled, emit_artifact, looks_secret, safe_text},
};

pub fn parse(
    input: &InputMessage,
    root: &Plist,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut nodes = 0;
    validate_tree(root, 0, &mut nodes, config, cancelled)?;
    let dict = root
        .as_dictionary()
        .ok_or_else(|| malformed("Dock root must be a dictionary"))?;
    let collections = ["persistent-apps", "persistent-others", "recent-apps"];
    if !collections.iter().any(|key| dict.contains_key(key)) {
        return Err(malformed("Dock has no recognized tile collections"));
    }
    let mut stats = ParseStats::default();
    for collection in collections {
        let Some(value) = dict.get(collection) else {
            continue;
        };
        let items = value
            .as_array()
            .ok_or_else(|| malformed("Dock tile collection must be an array"))?;
        for (index, item) in items.iter().enumerate() {
            check_cancelled(cancelled)?;
            stats.records_seen += 1;
            let item = item
                .as_dictionary()
                .ok_or_else(|| malformed("Dock tile must be a dictionary"))?;
            let locator = format!("/{collection}/{index}");
            let mut attrs = Map::from_iter([
                ("platform".into(), json!("macos")),
                ("evidence_kind".into(), json!("dock_configuration")),
                ("collection".into(), json!(collection)),
                ("position".into(), json!(index.to_string())),
                (
                    "interpretation".into(),
                    json!(
                        "Recorded Dock configuration only; not proof of installation, execution, or event time"
                    ),
                ),
            ]);
            let mut fields = Map::new();
            copy_text(
                item,
                "tile-type",
                "tile_type",
                &locator,
                config,
                &mut attrs,
                &mut fields,
            )?;
            if let Some(guid) = item.get("GUID") {
                let text = if let Some(n) = guid.as_unsigned_integer() {
                    Some(n.to_string())
                } else {
                    guid.as_signed_integer().map(|n| n.to_string())
                };
                if let Some(text) = text {
                    attrs.insert("guid".into(), json!(text));
                    fields.insert("guid".into(), json!(format!("{locator}/GUID")));
                }
            }
            if let Some(data) = item.get("tile-data") {
                let data = data
                    .as_dictionary()
                    .ok_or_else(|| malformed("Dock tile-data must be a dictionary"))?;
                let path = format!("{locator}/tile-data");
                copy_text(
                    data,
                    "file-label",
                    "label",
                    &path,
                    config,
                    &mut attrs,
                    &mut fields,
                )?;
                copy_text(
                    data,
                    "bundle-identifier",
                    "bundle_identifier",
                    &path,
                    config,
                    &mut attrs,
                    &mut fields,
                )?;
                if let Some(file_data) = data.get("file-data") {
                    let file_data = file_data
                        .as_dictionary()
                        .ok_or_else(|| malformed("Dock file-data must be a dictionary"))?;
                    copy_text(
                        file_data,
                        "_CFURLString",
                        "target_url",
                        &format!("{path}/file-data"),
                        config,
                        &mut attrs,
                        &mut fields,
                    )?;
                    if let Some(kind) = file_data
                        .get("_CFURLStringType")
                        .and_then(Plist::as_unsigned_integer)
                    {
                        attrs.insert("url_string_type".into(), json!(kind.to_string()));
                        fields.insert(
                            "url_string_type".into(),
                            json!(format!("{path}/file-data/_CFURLStringType")),
                        );
                    }
                }
            }
            // Spacers and unresolved bookmark-only tiles still constitute configuration;
            // no target is synthesized from labels or opaque binary payloads.
            attrs.insert("field_provenance".into(), Value::Object(fields));
            let trace = crate::application_trace::dock(input, &attrs, &locator, config);
            emit_artifact(
                artifact(
                    input,
                    "os.dock_item",
                    None,
                    attrs,
                    "apple-property-list",
                    locator,
                    "private",
                    None,
                ),
                config,
                &mut stats,
                sink,
            )?;
            if let Some(trace) = trace {
                emit_artifact(trace, config, &mut stats, sink)?;
            }
        }
    }
    Ok(stats)
}

fn malformed(message: &str) -> PluginError {
    PluginError::Malformed(message.into())
}

fn copy_text(
    dict: &Dictionary,
    source: &str,
    target: &str,
    path: &str,
    config: ParseConfig,
    attrs: &mut Map<String, Value>,
    fields: &mut Map<String, Value>,
) -> Result<(), PluginError> {
    let Some(value) = dict.get(source) else {
        return Ok(());
    };
    let value = value
        .as_string()
        .ok_or_else(|| malformed("Dock text field must be a string"))?;
    if value.len() > config.max_text_bytes {
        return Err(malformed("Dock text exceeds configured bound"));
    }
    let lower = value.to_ascii_lowercase();
    let authority = value
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""));
    let secret = looks_secret(value)
        || authority.is_some_and(|v| v.contains('@'))
        || [
            "session=",
            "sessionid=",
            "credential=",
            "access_key=",
            "signature=",
            "sig=",
            "auth=",
            "jwt=",
            "code=",
            "key=",
            "%3d",
            "%40",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
        || value
            .split_once(['?', '#'])
            .is_some_and(|(_, query)| query.contains('%'));
    if secret {
        attrs.insert("redacted_fields".into(), Value::Bool(true));
        return Ok(());
    }
    if let Some(value) = safe_text(value, config.max_text_bytes) {
        attrs.insert(target.into(), json!(value));
        fields.insert(target.into(), json!(format!("{path}/{source}")));
    }
    Ok(())
}

fn validate_tree(
    value: &Plist,
    depth: usize,
    nodes: &mut u64,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(), PluginError> {
    check_cancelled(cancelled)?;
    if depth > config.max_plist_depth {
        return Err(PluginError::PlistDepthLimit(config.max_plist_depth));
    }
    *nodes += 1;
    if *nodes > config.max_records {
        return Err(PluginError::RecordLimit(config.max_records));
    }
    match value {
        Plist::Dictionary(values) => {
            for child in values.values() {
                validate_tree(child, depth + 1, nodes, config, cancelled)?
            }
        }
        Plist::Array(values) => {
            for child in values {
                validate_tree(child, depth + 1, nodes, config, cancelled)?
            }
        }
        _ => {}
    }
    Ok(())
}
