use std::{
    fs::File,
    io::{self, BufRead, BufReader},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};

use crate::{
    ArtifactSink,
    config::PlasoConfig,
    model::{Artifact, InputMessage, ParseStats, PluginError, Warning},
};

pub fn stream_export(
    path: &Path,
    input: &InputMessage,
    config: &PlasoConfig,
    plaso_version: &str,
    backend_name: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let metadata = path.metadata()?;
    if !metadata.is_file() {
        return Err(PluginError::ExternalProcess(
            "Plaso JSONL export is not a regular file".into(),
        ));
    }
    if metadata.len() > config.max_export_bytes {
        return Err(PluginError::ExportLimit(config.max_export_bytes));
    }

    const EXPORT_READER_BYTES: usize = 64 * 1024;
    const RETAINED_LINE_CAPACITY: usize = 64 * 1024;

    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(EXPORT_READER_BYTES, file);
    let mut stats = ParseStats {
        backend: backend_name.into(),
        ..ParseStats::default()
    };
    let source_path = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string());
    let truncated_version = truncate(plaso_version, 512);
    let mut line = Vec::with_capacity(4096);
    let mut line_number = 0_u64;
    loop {
        check_cancelled(cancelled)?;
        if !read_bounded_line_into(&mut reader, config.max_event_bytes, &mut line)? {
            break;
        }
        line_number += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if line_number > config.max_events {
            return Err(PluginError::EventLimit(config.max_events));
        }
        let event: Value = match serde_json::from_slice(&line) {
            Ok(value) => value,
            Err(error) => {
                stats.warnings += 1;
                sink.warning(Warning {
                    code: "INVALID_PLASO_EVENT".into(),
                    message: format!("event line {line_number} was not valid JSON: {error}"),
                })?;
                if line.capacity() > RETAINED_LINE_CAPACITY {
                    line.clear();
                    line.shrink_to(RETAINED_LINE_CAPACITY);
                }
                continue;
            }
        };
        if line.capacity() > RETAINED_LINE_CAPACITY {
            line.clear();
            line.shrink_to(RETAINED_LINE_CAPACITY);
        }
        let Some(object) = event.as_object() else {
            stats.warnings += 1;
            sink.warning(Warning {
                code: "INVALID_PLASO_EVENT".into(),
                message: format!("event line {line_number} was not a JSON object"),
            })?;
            continue;
        };

        if should_skip(object, config) {
            stats.skipped += 1;
            continue;
        }

        let (timestamp, raw_timestamp) = normalize_timestamp(object);
        if timestamp.is_none() && raw_timestamp.is_some() {
            stats.warnings += 1;
            sink.warning(Warning {
                code: "UNNORMALIZED_TIMESTAMP".into(),
                message: format!(
                    "event line {line_number} retained a timestamp that could not be normalized"
                ),
            })?;
        }

        let artifact = make_artifact(
            object,
            input,
            &source_path,
            line_number,
            timestamp,
            raw_timestamp,
            &truncated_version,
            backend_name,
            &config.timezone,
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if stats.artifacts == 1 || stats.artifacts % 1000 == 0 {
            sink.progress(
                stats.artifacts,
                None,
                &format!("Normalized {} Plaso timeline events", stats.artifacts),
            )?;
        }
    }
    Ok(stats)
}

fn should_skip(event: &Map<String, Value>, config: &PlasoConfig) -> bool {
    if !config.excluded_event_sources.is_empty() {
        let source = string_field(event, &["source_short", "source", "source_name"])
            .unwrap_or_default();
        let excluded = if source.bytes().all(|byte| !byte.is_ascii_lowercase()) {
            config.excluded_event_sources.contains(source)
        } else {
            config
                .excluded_event_sources
                .contains(&source.to_ascii_uppercase())
        };
        if excluded {
            return true;
        }
    }
    if !config.excluded_timestamp_descriptions.is_empty() {
        let description = string_field(
            event,
            &[
                "timestamp_desc",
                "timestamp_description",
                "date_time_description",
            ],
        )
        .unwrap_or_default();
        return if description.bytes().all(|byte| !byte.is_ascii_uppercase()) {
            config.excluded_timestamp_descriptions.contains(description)
        } else {
            config
                .excluded_timestamp_descriptions
                .contains(&description.to_ascii_lowercase())
        };
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn make_artifact(
    event: &Map<String, Value>,
    input: &InputMessage,
    source_path: &str,
    line_number: u64,
    timestamp: Option<String>,
    raw_timestamp: Option<Value>,
    truncated_plaso_version: &str,
    backend_name: &str,
    source_timezone: &str,
) -> Artifact {
    let mut attributes = Map::new();
    copy_string(
        event,
        &mut attributes,
        "data_type",
        &["data_type", "event_data_type"],
        512,
    );
    copy_string(event, &mut attributes, "parser", &["parser"], 256);
    copy_string(event, &mut attributes, "plugin", &["plugin"], 256);
    copy_string(
        event,
        &mut attributes,
        "source_short",
        &["source_short", "source"],
        128,
    );
    copy_string(event, &mut attributes, "source_long", &["source_long"], 512);
    copy_string(
        event,
        &mut attributes,
        "timestamp_description",
        &[
            "timestamp_desc",
            "timestamp_description",
            "date_time_description",
        ],
        512,
    );
    copy_string(event, &mut attributes, "message", &["message"], 64 * 1024);
    copy_string(
        event,
        &mut attributes,
        "short_message",
        &["short_message"],
        4096,
    );
    copy_string(event, &mut attributes, "hostname", &["hostname"], 1024);
    copy_string(event, &mut attributes, "username", &["username"], 1024);
    copy_string(event, &mut attributes, "filename", &["filename"], 4096);
    copy_string(
        event,
        &mut attributes,
        "display_name",
        &["display_name"],
        4096,
    );
    copy_scalar(event, &mut attributes, "inode", &["inode"]);
    copy_scalar(event, &mut attributes, "offset", &["offset"]);
    copy_scalar(
        event,
        &mut attributes,
        "event_identifier",
        &["uuid", "event_identifier"],
    );
    if let Some(raw) = raw_timestamp {
        attributes.insert("timestamp_raw".into(), raw);
    }
    attributes.insert(
        "source_timezone".into(),
        Value::String(source_timezone.to_owned()),
    );
    attributes.insert(
        "plaso_version".into(),
        Value::String(truncated_plaso_version.to_owned()),
    );
    attributes.insert("backend".into(), Value::String(backend_name.into()));
    if backend_name == "fake" {
        attributes.insert("test_only".into(), Value::Bool(true));
    }

    let mut provenance = Map::new();
    provenance.insert("source_path".into(), Value::String(source_path.to_owned()));
    provenance.insert("exporter".into(), Value::String("psort/json_line".into()));
    provenance.insert("event_line".into(), Value::Number(line_number.into()));
    if let Some(object_id) = &input.object_id {
        provenance.insert("source_object_id".into(), object_id.clone());
    }
    if let Some(location) = event_path(event) {
        provenance.insert("event_source_path".into(), Value::String(location));
    }
    if let Some(pathspec) = event.get("pathspec") {
        if let Some(type_indicator) = nested_string(pathspec, &["type_indicator", "type"]) {
            provenance.insert(
                "pathspec_type".into(),
                Value::String(truncate(type_indicator, 256)),
            );
        }
    }

    Artifact {
        artifact_type: "timeline.event".into(),
        category: "data".into(),
        timestamp,
        attributes,
        provenance,
        sensitivity: "private".into(),
    }
}

fn normalize_timestamp(event: &Map<String, Value>) -> (Option<String>, Option<Value>) {
    let mut first_raw = None;
    for key in ["datetime", "date_time", "timestamp"] {
        let Some(raw) = event.get(key) else { continue };
        if raw.is_null() {
            continue;
        }
        first_raw.get_or_insert_with(|| raw.clone());
        if let Some(text) = raw.as_str() {
            if let Some(normalized) = parse_datetime(text) {
                return (Some(normalized), Some(raw.clone()));
            }
            if let Ok(micros) = text.parse::<i64>()
                && let Some(normalized) = micros_to_rfc3339(micros)
            {
                return (Some(normalized), Some(raw.clone()));
            }
        } else if let Some(micros) = raw.as_i64()
            && let Some(normalized) = micros_to_rfc3339(micros)
        {
            return (Some(normalized), Some(raw.clone()));
        } else if let Some(micros) = raw.as_u64()
            && micros <= i64::MAX as u64
            && let Some(normalized) = micros_to_rfc3339(micros as i64)
        {
            return (Some(normalized), Some(raw.clone()));
        }
    }
    (None, first_raw)
}

fn parse_datetime(value: &str) -> Option<String> {
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(value) {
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
            if let Ok(timestamp) = DateTime::parse_from_str(value, format) {
                return Some(
                    timestamp
                        .with_timezone(&Utc)
                        .to_rfc3339_opts(SecondsFormat::Micros, true),
                );
            }
        } else if let Ok(timestamp) = NaiveDateTime::parse_from_str(value, format) {
            return Some(
                timestamp
                    .and_utc()
                    .to_rfc3339_opts(SecondsFormat::Micros, true),
            );
        }
    }
    None
}

fn micros_to_rfc3339(value: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_micros(value)
        .map(|timestamp| timestamp.to_rfc3339_opts(SecondsFormat::Micros, true))
}

fn copy_string(
    source: &Map<String, Value>,
    target: &mut Map<String, Value>,
    target_key: &str,
    source_keys: &[&str],
    limit: usize,
) {
    if let Some(value) = string_field(source, source_keys) {
        target.insert(target_key.into(), Value::String(truncate(value, limit)));
    }
}

fn copy_scalar(
    source: &Map<String, Value>,
    target: &mut Map<String, Value>,
    target_key: &str,
    source_keys: &[&str],
) {
    if let Some(value) = source_keys.iter().find_map(|key| source.get(*key)) {
        match value {
            Value::String(value) => {
                target.insert(target_key.into(), Value::String(truncate(value, 4096)));
            }
            Value::Number(_) | Value::Bool(_) => {
                target.insert(target_key.into(), value.clone());
            }
            _ => {}
        }
    }
}

fn string_field<'a>(source: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| source.get(*key).and_then(Value::as_str))
}

fn nested_string<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let object = value.as_object()?;
    keys.iter()
        .find_map(|key| object.get(*key).and_then(Value::as_str))
}

fn event_path(event: &Map<String, Value>) -> Option<String> {
    if let Some(path) = string_field(event, &["path", "pathspec_location"]) {
        return Some(truncate(path, 8192));
    }
    let pathspec = event.get("pathspec")?;
    for key in ["location", "path", "data_stream"] {
        if let Some(value) = nested_string(pathspec, &[key]) {
            return Some(truncate(value, 8192));
        }
    }
    None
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

fn read_bounded_line_into<R: BufRead>(
    reader: &mut R,
    maximum: usize,
    line: &mut Vec<u8>,
) -> Result<bool, PluginError> {
    line.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(!line.is_empty());
        }
        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            let count = position + 1;
            if line.len().saturating_add(position) > maximum {
                reader.consume(count);
                return Err(PluginError::EventTooLarge(maximum));
            }
            line.extend_from_slice(&available[..position]);
            reader.consume(count);
            return Ok(true);
        }
        if line.len().saturating_add(available.len()) > maximum {
            let consumed = available.len();
            reader.consume(consumed);
            discard_to_newline(reader)?;
            return Err(PluginError::EventTooLarge(maximum));
        }
        let count = available.len();
        line.extend_from_slice(available);
        reader.consume(count);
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
        let count = available.len();
        reader.consume(count);
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use serde_json::{Map, json};

    use super::*;
    use crate::{CollectingSink, config::PlasoConfig};

    #[test]
    fn normalizes_microsecond_and_iso_timestamps() {
        let micro = json!({"timestamp":1_700_000_000_123_456_i64})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(
            normalize_timestamp(&micro).0.as_deref(),
            Some("2023-11-14T22:13:20.123456Z")
        );
        let iso = json!({"datetime":"2024-01-02T03:04:05+10:00"})
            .as_object()
            .unwrap()
            .clone();
        assert_eq!(
            normalize_timestamp(&iso).0.as_deref(),
            Some("2024-01-01T17:04:05.000000Z")
        );
    }

    #[test]
    fn streams_and_filters_autopsy_duplicate_sources() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        std::fs::write(
            &path,
            concat!(
                "{\"timestamp\":1700000000000000,\"source_short\":\"EVT\",\"message\":\"login\",\"pathspec\":{\"location\":\"/Windows/log.evtx\"}}\n",
                "{\"timestamp\":1700000001000000,\"source_short\":\"FILE\",\"message\":\"duplicate\"}\n"
            ),
        )
        .unwrap();
        let input = InputMessage {
            input_id: "image".into(),
            object_id: Some(json!(42)),
            staged_path: Path::new("/staged/image.E01").into(),
            companions: vec![],
            metadata: Map::from_iter([("source_path".into(), json!("/evidence/disk.E01"))]),
        };
        let config = PlasoConfig::from_json(&json!({})).unwrap();
        let mut sink = CollectingSink::default();
        let stats = stream_export(
            &path,
            &input,
            &config,
            "2024.10",
            "external",
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 1);
        assert_eq!(stats.skipped, 1);
        assert_eq!(
            sink.artifacts[0].provenance["source_path"],
            "/evidence/disk.E01"
        );
        assert_eq!(
            sink.artifacts[0].provenance["event_source_path"],
            "/Windows/log.evtx"
        );
    }
}
