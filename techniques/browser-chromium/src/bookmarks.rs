use std::sync::{Arc, atomic::AtomicBool};

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{browser_context, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    timestamp::{Encoding, add_json_timestamp},
};

pub(crate) fn parse_bookmarks(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let bytes = std::fs::read(&input.staged_path)?;
    let root: Value = serde_json::from_slice(&bytes)
        .map_err(|error| PluginError::MalformedBookmarks(error.to_string()))?;
    let object = root.as_object().ok_or_else(|| {
        PluginError::MalformedBookmarks("top-level value was not an object".into())
    })?;
    let roots = object
        .get("roots")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginError::MalformedBookmarks("roots object was unavailable".into()))?;
    let context = browser_context(input);
    let source_kind = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| input.staged_path.file_name().and_then(|name| name.to_str()))
        .unwrap_or("Bookmarks");
    let bookmark_version = value_as_i64(object.get("version"));
    let checksum = object.get("checksum").and_then(Value::as_str);
    let mut stats = ParseStats::default();
    let mut stack = Vec::new();

    for (root_name, node) in roots.iter().rev() {
        stack.push((
            node,
            format!("/roots/{}", escape_pointer(root_name)),
            vec![root_name.clone()],
            0usize,
        ));
    }

    while let Some((node, pointer, folder_path, depth)) = stack.pop() {
        check_cancelled(cancelled)?;
        if depth > 256 {
            emit_warning(
                "DEPTH_LIMIT",
                format!("bookmark node depth exceeded 256 at {pointer}"),
                &mut stats,
                sink,
            )?;
            continue;
        }
        let Some(node) = node.as_object() else {
            emit_warning(
                "MALFORMED_NODE",
                format!("bookmark node at {pointer} was not an object"),
                &mut stats,
                sink,
            )?;
            continue;
        };
        let node_type = node
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if node_type == "url" || (node.contains_key("url") && !node.contains_key("children")) {
            emit_bookmark(
                node,
                &pointer,
                &folder_path,
                bookmark_version,
                checksum,
                source_kind,
                input,
                &context,
                config,
                sink,
                &mut stats,
            )?;
            maybe_progress(&stats, config, "Parsing Chromium bookmarks", sink)?;
            continue;
        }
        if let Some(children) = node.get("children").and_then(Value::as_array) {
            let folder_name = node.get("name").and_then(Value::as_str).unwrap_or_default();
            let mut child_path = folder_path;
            if !folder_name.is_empty() && child_path.last().is_none_or(|last| last != folder_name) {
                child_path.push(folder_name.to_owned());
            }
            for (index, child) in children.iter().enumerate().rev() {
                stack.push((
                    child,
                    format!("{pointer}/children/{index}"),
                    child_path.clone(),
                    depth + 1,
                ));
            }
        } else if node_type != "folder" {
            emit_warning(
                "MALFORMED_NODE",
                format!("unsupported bookmark node type {node_type:?} at {pointer}"),
                &mut stats,
                sink,
            )?;
        }
    }

    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn emit_bookmark(
    node: &Map<String, Value>,
    pointer: &str,
    folder_path: &[String],
    bookmark_version: Option<i64>,
    checksum: Option<&str>,
    source_kind: &str,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mut attributes = context.clone();
    let id = node.get("id").cloned();
    insert_value(&mut attributes, "bookmark_id", id.clone());
    insert_string(
        &mut attributes,
        "guid",
        node.get("guid").and_then(Value::as_str),
    );
    insert_string(
        &mut attributes,
        "name",
        node.get("name").and_then(Value::as_str),
    );
    insert_string(
        &mut attributes,
        "url",
        node.get("url").and_then(Value::as_str),
    );
    attributes.insert(
        "folder_path".into(),
        Value::Array(folder_path.iter().cloned().map(Value::String).collect()),
    );
    if let Some(version) = bookmark_version {
        attributes.insert("bookmarks_version".into(), version.into());
    }
    insert_string(&mut attributes, "bookmarks_checksum", checksum);

    let timestamp = add_json_timestamp(
        &mut attributes,
        "added",
        node.get("date_added"),
        &format!("{pointer}/date_added"),
        Encoding::WebkitMicroseconds,
        Some("raw_date_added"),
    );
    if let Some(value) = add_json_timestamp(
        &mut attributes,
        "last_used",
        node.get("date_last_used"),
        &format!("{pointer}/date_last_used"),
        Encoding::WebkitMicroseconds,
        Some("raw_date_last_used"),
    ) {
        attributes.insert("date_last_used".into(), Value::String(value));
    }
    if let Some(value) = add_json_timestamp(
        &mut attributes,
        "modified",
        node.get("date_modified"),
        &format!("{pointer}/date_modified"),
        Encoding::WebkitMicroseconds,
        Some("raw_date_modified"),
    ) {
        attributes.insert("date_modified".into(), Value::String(value));
    }
    if let Some(meta_info) = node.get("meta_info") {
        attributes.insert("meta_info".into(), meta_info.clone());
    }

    emit_artifact(
        Artifact {
            artifact_type: "web.bookmark".into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: provenance(
                input,
                Some(source_kind),
                id,
                bookmark_version,
                Some(pointer.to_owned()),
            ),
            sensitivity: "private".into(),
        },
        source_kind,
        config,
        stats,
        sink,
    )
}

fn value_as_i64(value: Option<&Value>) -> Option<i64> {
    value.and_then(|value| match value {
        Value::Number(value) => value.as_i64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    })
}

fn insert_value(attributes: &mut Map<String, Value>, name: &str, value: Option<Value>) {
    if let Some(value) = value {
        attributes.insert(name.to_owned(), value);
    }
}

fn insert_string(attributes: &mut Map<String, Value>, name: &str, value: Option<&str>) {
    if let Some(value) = value {
        attributes.insert(name.to_owned(), Value::String(value.to_owned()));
    }
}

fn escape_pointer(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}
