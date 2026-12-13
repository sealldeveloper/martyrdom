use std::{
    fs::File,
    io::{self, BufRead, BufReader},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    ArtifactSink,
    config::{PluginCategory, PluginSpec, VolatilityConfig},
    model::{Artifact, InputMessage, ParseStats, PluginError, Warning},
};

const MAX_FIELDS: usize = 256;
const MAX_FIELD_KEY_BYTES: usize = 512;
const MAX_FIELD_VALUE_BYTES: usize = 64 * 1024;

#[allow(clippy::too_many_arguments)]
pub fn stream_export(
    path: &Path,
    input: &InputMessage,
    config: &VolatilityConfig,
    plugin: &PluginSpec,
    volatility_version: &str,
    backend_name: &str,
    deadline: Instant,
    cancelled: &AtomicBool,
    total_rows: &mut u64,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let metadata = path.metadata()?;
    if !metadata.is_file() {
        return Err(PluginError::ExternalProcess(
            "Volatility JSONL output is not a regular file".into(),
        ));
    }
    if metadata.len() > config.max_plugin_output_bytes {
        return Err(PluginError::ExportLimit(config.max_plugin_output_bytes));
    }

    let mut reader = BufReader::new(File::open(path)?);
    let mut stats = ParseStats {
        backend: backend_name.into(),
        ..ParseStats::default()
    };
    let mut line_number = 0_u64;
    loop {
        check_runtime(cancelled, deadline)?;
        let Some(line) = read_bounded_line(&mut reader, config.max_row_bytes)? else {
            break;
        };
        line_number += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let root: Value = match serde_json::from_slice(&line) {
            Ok(value) => value,
            Err(error) => {
                stats.warnings += 1;
                sink.warning(Warning {
                    code: "INVALID_VOLATILITY_ROW".into(),
                    message: format!(
                        "{} output line {line_number} was not valid JSON: {error}",
                        plugin.name
                    ),
                })?;
                continue;
            }
        };
        if !root.is_object() {
            stats.warnings += 1;
            sink.warning(Warning {
                code: "INVALID_VOLATILITY_ROW".into(),
                message: format!(
                    "{} output line {line_number} was not a JSON object",
                    plugin.name
                ),
            })?;
            continue;
        }

        let mut stack = vec![(root, 0_usize, Vec::<usize>::new())];
        while let Some((value, depth, tree_path)) = stack.pop() {
            check_runtime(cancelled, deadline)?;
            if depth > config.max_tree_depth {
                return Err(PluginError::TreeDepthLimit(config.max_tree_depth));
            }
            *total_rows = total_rows
                .checked_add(1)
                .ok_or(PluginError::RowLimit(config.max_rows))?;
            if *total_rows > config.max_rows {
                return Err(PluginError::RowLimit(config.max_rows));
            }
            let mut row = value.as_object().cloned().ok_or_else(|| {
                PluginError::ExternalProcess("nested Volatility row was not an object".into())
            })?;
            let children = row.remove("__children");
            if let Some(children) = children {
                match children {
                    Value::Array(children) => {
                        for (child_index, child) in children.into_iter().enumerate().rev() {
                            if !child.is_object() {
                                stats.warnings += 1;
                                sink.warning(Warning {
                                    code: "INVALID_VOLATILITY_CHILD".into(),
                                    message: format!(
                                        "{} output line {line_number} contained a non-object child",
                                        plugin.name
                                    ),
                                })?;
                                continue;
                            }
                            let mut child_path = tree_path.clone();
                            child_path.push(child_index);
                            stack.push((child, depth + 1, child_path));
                        }
                    }
                    _ => {
                        stats.warnings += 1;
                        sink.warning(Warning {
                            code: "INVALID_VOLATILITY_CHILDREN".into(),
                            message: format!(
                                "{} output line {line_number} had a non-array __children value",
                                plugin.name
                            ),
                        })?;
                    }
                }
            }

            let artifacts = make_artifacts(
                &row,
                input,
                plugin,
                volatility_version,
                backend_name,
                line_number,
                depth,
                &tree_path,
                &config.symbol_directories,
            );
            for artifact in artifacts {
                sink.artifact(artifact)?;
                stats.artifacts += 1;
                if stats.artifacts == 1 || stats.artifacts % 1000 == 0 {
                    sink.progress(
                        stats.artifacts,
                        None,
                        &format!("Normalized {} rows from {}", stats.artifacts, plugin.name),
                    )?;
                }
            }
        }
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn make_artifacts(
    row: &Map<String, Value>,
    input: &InputMessage,
    plugin: &PluginSpec,
    volatility_version: &str,
    backend_name: &str,
    line_number: u64,
    tree_depth: usize,
    tree_path: &[usize],
    symbol_directories: &[std::path::PathBuf],
) -> Vec<Artifact> {
    let raw_fields = sanitized_fields(row);
    let mut attributes = canonical_attributes(row, plugin.category);
    attributes.insert("volatility_fields".into(), Value::Object(raw_fields));
    attributes.insert(
        "volatility_version".into(),
        Value::String(truncate(volatility_version, 512)),
    );
    attributes.insert("backend".into(), Value::String(backend_name.into()));
    if backend_name == "fake" {
        attributes.insert("test_only".into(), Value::Bool(true));
    }

    let base_provenance = provenance(
        row,
        input,
        plugin,
        line_number,
        tree_depth,
        tree_path,
        symbol_directories,
    );
    if plugin.category == PluginCategory::Timeline {
        let timestamp_fields = [
            (
                "created",
                ["Created Date", "Created", "CreateTime"].as_slice(),
            ),
            (
                "modified",
                ["Modified Date", "Modified", "ModifyTime"].as_slice(),
            ),
            (
                "accessed",
                ["Accessed Date", "Accessed", "AccessTime"].as_slice(),
            ),
            (
                "changed",
                ["Changed Date", "Changed", "ChangeTime"].as_slice(),
            ),
        ];
        let mut artifacts = Vec::new();
        for (kind, aliases) in timestamp_fields {
            let Some(raw) = field(row, aliases) else {
                continue;
            };
            let Some(timestamp) = normalize_timestamp(raw) else {
                continue;
            };
            let mut event_attributes = attributes.clone();
            event_attributes.insert("timestamp_kind".into(), Value::String(kind.into()));
            event_attributes.insert("timestamp_raw".into(), raw.clone());
            artifacts.push(Artifact {
                artifact_type: plugin.category.artifact_type().into(),
                category: "data".into(),
                timestamp: Some(timestamp),
                attributes: event_attributes,
                provenance: base_provenance.clone(),
                sensitivity: "private".into(),
            });
        }
        if !artifacts.is_empty() {
            return artifacts;
        }
    }

    let raw_timestamp = primary_timestamp(row, plugin.category);
    if let Some(raw) = raw_timestamp {
        attributes.insert("timestamp_raw".into(), raw.clone());
    }
    vec![Artifact {
        artifact_type: plugin.category.artifact_type().into(),
        category: "data".into(),
        timestamp: raw_timestamp.and_then(normalize_timestamp),
        attributes,
        provenance: base_provenance,
        sensitivity: "private".into(),
    }]
}

fn canonical_attributes(row: &Map<String, Value>, category: PluginCategory) -> Map<String, Value> {
    let mappings: &[(&str, &[&str])] = match category {
        PluginCategory::Process => &[
            ("pid", &["PID", "ProcessId", "Process ID"]),
            ("ppid", &["PPID", "ParentPid", "Parent PID"]),
            ("process_name", &["ImageFileName", "Name", "Process"]),
            ("offset", &["Offset(V)", "Offset(P)", "Offset"]),
            ("threads", &["Threads", "ThreadCount"]),
            ("handles", &["Handles", "HandleCount"]),
            ("session_id", &["SessionId", "Session ID"]),
            ("wow64", &["Wow64"]),
            ("create_time", &["CreateTime", "Created"]),
            ("exit_time", &["ExitTime", "Exited"]),
            ("path", &["Path", "FilePath"]),
            ("command_line", &["CommandLine", "Command Line", "Cmd"]),
        ],
        PluginCategory::Network => &[
            ("protocol", &["Proto", "Protocol"]),
            (
                "local_address",
                &["LocalAddr", "Local Address", "Source IP"],
            ),
            ("local_port", &["LocalPort", "Local Port", "Source Port"]),
            (
                "remote_address",
                &[
                    "ForeignAddr",
                    "RemoteAddr",
                    "Remote Address",
                    "Destination IP",
                ],
            ),
            (
                "remote_port",
                &[
                    "ForeignPort",
                    "RemotePort",
                    "Remote Port",
                    "Destination Port",
                ],
            ),
            ("state", &["State"]),
            ("pid", &["PID", "ProcessId"]),
            ("process_name", &["Owner", "Process", "ImageFileName"]),
            ("created", &["Created", "CreateTime"]),
            ("offset", &["Offset", "Offset(V)", "Offset(P)"]),
        ],
        PluginCategory::Module => &[
            ("pid", &["PID", "ProcessId"]),
            ("process_name", &["Process", "ImageFileName"]),
            ("base", &["Base", "DllBase", "Virtual"]),
            ("size", &["Size", "SizeOfImage"]),
            ("module_name", &["Name", "BaseDllName"]),
            ("path", &["Path", "FullDllName", "File"]),
            ("offset", &["Offset", "Offset(V)", "Offset(P)"]),
        ],
        PluginCategory::Handle => &[
            ("pid", &["PID", "ProcessId"]),
            ("process_name", &["Process", "ImageFileName"]),
            ("handle", &["HandleValue", "Handle"]),
            ("object_type", &["Type", "ObjectType"]),
            ("granted_access", &["GrantedAccess", "Access"]),
            ("name", &["Name", "Details"]),
            ("offset", &["Offset", "Offset(V)", "Object"]),
        ],
        PluginCategory::Registry => &[
            ("hive_offset", &["Hive Offset", "HiveOffset", "Offset"]),
            ("hive_name", &["HiveName", "FileFullPath", "File"]),
            ("key", &["Key", "KeyPath"]),
            ("value_name", &["Name", "ValueName"]),
            ("value_type", &["Type", "ValueType"]),
            ("value_data", &["Data", "ValueData"]),
            ("last_write_time", &["Last Write Time", "LastWriteTime"]),
            ("volatile", &["Volatile"]),
        ],
        PluginCategory::Timeline => &[
            ("source_plugin", &["Plugin", "Source"]),
            ("description", &["Description", "Details"]),
            ("path", &["Path", "File", "Name"]),
            ("created", &["Created Date", "Created"]),
            ("modified", &["Modified Date", "Modified"]),
            ("accessed", &["Accessed Date", "Accessed"]),
            ("changed", &["Changed Date", "Changed"]),
        ],
    };
    let mut result = Map::new();
    for (target, aliases) in mappings {
        if let Some(value) = field(row, aliases) {
            result.insert((*target).into(), sanitize_value(value));
        }
    }
    result
}

fn primary_timestamp(row: &Map<String, Value>, category: PluginCategory) -> Option<&Value> {
    let aliases: &[&str] = match category {
        PluginCategory::Process => &["CreateTime", "Created"],
        PluginCategory::Network => &["Created", "CreateTime"],
        PluginCategory::Module => &["LoadTime", "Created"],
        PluginCategory::Handle => &[],
        PluginCategory::Registry => &["Last Write Time", "LastWriteTime"],
        PluginCategory::Timeline => &["Created Date", "Created", "Modified Date", "Modified"],
    };
    field(row, aliases)
}

#[allow(clippy::too_many_arguments)]
fn provenance(
    row: &Map<String, Value>,
    input: &InputMessage,
    plugin: &PluginSpec,
    line_number: u64,
    tree_depth: usize,
    tree_path: &[usize],
    symbol_directories: &[std::path::PathBuf],
) -> Map<String, Value> {
    let source_path = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string());
    let mut provenance = Map::new();
    provenance.insert("source_path".into(), Value::String(source_path));
    if let Some(object_id) = &input.object_id {
        provenance.insert("source_object_id".into(), object_id.clone());
    }
    provenance.insert(
        "volatility_plugin".into(),
        Value::String(plugin.name.clone()),
    );
    provenance.insert(
        "plugin_arguments".into(),
        Value::Array(
            plugin
                .arguments
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    provenance.insert("renderer".into(), Value::String("jsonl".into()));
    provenance.insert("output_line".into(), Value::Number(line_number.into()));
    provenance.insert(
        "tree_depth".into(),
        Value::Number((tree_depth as u64).into()),
    );
    provenance.insert(
        "tree_path".into(),
        Value::String(
            tree_path
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join("/"),
        ),
    );
    provenance.insert(
        "symbol_directories".into(),
        Value::Array(
            symbol_directories
                .iter()
                .map(|path| Value::String(path.display().to_string()))
                .collect(),
        ),
    );
    let encoded = serde_json::to_vec(row).unwrap_or_default();
    provenance.insert(
        "volatility_row_sha256".into(),
        Value::String(format!("{:x}", Sha256::digest(encoded))),
    );
    provenance
}

fn sanitized_fields(row: &Map<String, Value>) -> Map<String, Value> {
    row.iter()
        .take(MAX_FIELDS)
        .map(|(key, value)| (truncate(key, MAX_FIELD_KEY_BYTES), sanitize_value(value)))
        .collect()
}

fn sanitize_value(value: &Value) -> Value {
    match value {
        Value::String(value) => Value::String(truncate(value, MAX_FIELD_VALUE_BYTES)),
        Value::Number(_) | Value::Bool(_) | Value::Null => value.clone(),
        Value::Array(_) | Value::Object(_) => {
            let encoded = serde_json::to_string(value).unwrap_or_default();
            Value::String(truncate(&encoded, MAX_FIELD_VALUE_BYTES))
        }
    }
}

fn field<'a>(row: &'a Map<String, Value>, aliases: &[&str]) -> Option<&'a Value> {
    aliases.iter().find_map(|alias| {
        let normalized_alias = normalize_key(alias);
        row.iter()
            .find(|(key, _)| normalize_key(key) == normalized_alias)
            .map(|(_, value)| value)
    })
}

fn normalize_key(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn normalize_timestamp(value: &Value) -> Option<String> {
    if value.is_null() {
        return None;
    }
    if let Some(text) = value.as_str() {
        if matches!(
            text.trim(),
            "" | "-" | "N/A" | "NotApplicable" | "Unreadable"
        ) {
            return None;
        }
        if let Ok(timestamp) = DateTime::parse_from_rfc3339(text) {
            return Some(
                timestamp
                    .with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Micros, true),
            );
        }
        for format in [
            "%Y-%m-%d %H:%M:%S%.f%:z",
            "%Y-%m-%d %H:%M:%S%.f%z",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S%.f",
        ] {
            if format.ends_with('z') {
                if let Ok(timestamp) = DateTime::parse_from_str(text, format) {
                    return Some(
                        timestamp
                            .with_timezone(&Utc)
                            .to_rfc3339_opts(SecondsFormat::Micros, true),
                    );
                }
            } else if let Ok(timestamp) = NaiveDateTime::parse_from_str(text, format) {
                return Some(
                    timestamp
                        .and_utc()
                        .to_rfc3339_opts(SecondsFormat::Micros, true),
                );
            }
        }
        return None;
    }
    value.as_i64().and_then(|seconds| {
        DateTime::<Utc>::from_timestamp(seconds, 0)
            .map(|timestamp| timestamp.to_rfc3339_opts(SecondsFormat::Micros, true))
    })
}

fn truncate(value: &str, maximum: usize) -> String {
    if value.len() <= maximum {
        return value.to_owned();
    }
    let mut boundary = maximum;
    while boundary > 0 && !value.is_char_boundary(boundary) {
        boundary -= 1;
    }
    value[..boundary].to_owned()
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    maximum: usize,
) -> Result<Option<Vec<u8>>, PluginError> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            let consumed = position + 1;
            if line.len().saturating_add(position) > maximum {
                reader.consume(consumed);
                return Err(PluginError::RowTooLarge(maximum));
            }
            line.extend_from_slice(&available[..position]);
            reader.consume(consumed);
            return Ok(Some(line));
        }
        if line.len().saturating_add(available.len()) > maximum {
            let consumed = available.len();
            reader.consume(consumed);
            discard_to_newline(reader)?;
            return Err(PluginError::RowTooLarge(maximum));
        }
        let consumed = available.len();
        line.extend_from_slice(available);
        reader.consume(consumed);
    }
}

fn discard_to_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            reader.consume(position + 1);
            return Ok(());
        }
        let consumed = available.len();
        reader.consume(consumed);
    }
}

fn check_runtime(cancelled: &AtomicBool, deadline: Instant) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(PluginError::Timeout)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::atomic::AtomicBool};

    use serde_json::{Map, json};

    use super::*;
    use crate::{CollectingSink, VolatilityConfig};

    #[test]
    fn flattens_tree_rows_and_preserves_exact_provenance() {
        let directory = tempfile::tempdir().unwrap();
        let export = directory.path().join("ps.jsonl");
        std::fs::write(
            &export,
            "{\"PID\":4,\"PPID\":0,\"ImageFileName\":\"System\",\"CreateTime\":\"2024-01-02T03:04:05+00:00\",\"__children\":[{\"PID\":100,\"PPID\":4,\"ImageFileName\":\"child.exe\",\"__children\":[]}]}\n",
        )
        .unwrap();
        let input = InputMessage {
            input_id: "memory".into(),
            object_id: Some(json!(42)),
            staged_path: Path::new("/stage/memory.raw").into(),
            companions: vec![],
            metadata: Map::from_iter([("source_path".into(), json!("/evidence/memory.raw"))]),
        };
        let config = VolatilityConfig::from_json(&json!({
            "backend":"fake",
            "allowTestBackend":true,
            "plugins":["windows.pstree.PsTree"]
        }))
        .unwrap();
        let mut sink = CollectingSink::default();
        let mut rows = 0;
        let stats = stream_export(
            &export,
            &input,
            &config,
            &config.plugins[0],
            "2.29.0",
            "fake",
            Instant::now() + std::time::Duration::from_secs(10),
            &AtomicBool::new(false),
            &mut rows,
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 2);
        assert_eq!(sink.artifacts[0].attributes["pid"], 4);
        assert_eq!(sink.artifacts[1].provenance["tree_depth"], 1);
        assert_eq!(sink.artifacts[1].provenance["tree_path"], "0");
        assert_eq!(
            sink.artifacts[0].timestamp.as_deref(),
            Some("2024-01-02T03:04:05.000000Z")
        );
        assert_eq!(sink.artifacts[0].provenance["source_object_id"], 42);
    }

    #[test]
    fn timeline_row_becomes_one_event_per_present_timestamp() {
        let row = json!({
            "Plugin":"windows.mftscan.MFTScan",
            "Description":"file.txt",
            "Created Date":"2024-01-01T00:00:00+00:00",
            "Modified Date":"2024-01-02T00:00:00+00:00"
        })
        .as_object()
        .unwrap()
        .clone();
        let input = InputMessage {
            input_id: "memory".into(),
            object_id: None,
            staged_path: Path::new("memory.raw").into(),
            companions: vec![],
            metadata: Map::new(),
        };
        let plugin = PluginSpec {
            name: "timeliner.Timeliner".into(),
            arguments: vec![],
            category: PluginCategory::Timeline,
        };
        let artifacts = make_artifacts(&row, &input, &plugin, "2.29.0", "external", 1, 0, &[], &[]);
        assert_eq!(artifacts.len(), 2);
        assert_eq!(artifacts[0].attributes["timestamp_kind"], "created");
        assert_eq!(artifacts[1].attributes["timestamp_kind"], "modified");
    }
}
