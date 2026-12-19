use std::{
    fs::File,
    io::{ErrorKind, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Number, Value};

use crate::{
    detector::detect_type,
    model::{
        Artifact, HARD_MAX_READ_BYTES, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
        ParseStats, PluginError, Provenance, Warning,
    },
};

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
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut read_buf = Vec::new();
    parse_input_with_buffer(input, config, &cancelled, sink, &mut read_buf)
}

pub fn parse_input_with_buffer(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    read_buf: &mut Vec<u8>,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let mut file = File::open(&input.staged_path)?;
    let file_metadata = file.metadata()?;
    if !file_metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    let staged_size = file_metadata.len();
    // Validate the explicit contract before any progress, warning, or artifact.
    let materialized_size = materialized_logical_size(&input.metadata, staged_size, config)?;
    let logical_size = materialized_size.unwrap_or(staged_size);
    let bytes_read = read_prefix_into(
        &mut file,
        staged_size,
        config,
        cancelled,
        sink,
        materialized_size.is_some(),
        read_buf,
    )?;
    check_cancelled(cancelled)?;
    let prefix = &read_buf[..bytes_read as usize];
    emit_detection_from_prefix(
        input,
        config,
        sink,
        prefix,
        bytes_read,
        staged_size,
        logical_size,
        materialized_size.is_some(),
    )
}

/// Identifies a file directly from an already-read in-memory prefix without
/// opening `input.staged_path` on disk. Caller guarantees `prefix` contains at
/// least `min(logical_size, config.max_read_bytes)` leading bytes of the file.
pub fn parse_input_bytes(
    input: &InputMessage,
    prefix: &[u8],
    logical_size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let usable_len = prefix
        .len()
        .min(config.max_read_bytes)
        .min(usize::try_from(logical_size).unwrap_or(usize::MAX));
    let slice = &prefix[..usable_len];
    emit_detection_from_prefix(
        input,
        config,
        sink,
        slice,
        usable_len as u64,
        logical_size,
        logical_size,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_detection_from_prefix(
    input: &InputMessage,
    config: &ParseConfig,
    sink: &mut dyn ArtifactSink,
    prefix: &[u8],
    bytes_read: u64,
    staged_size: u64,
    logical_size: u64,
    is_prefix_materialized: bool,
) -> Result<ParseStats, PluginError> {
    let declared_size = metadata_u64(&input.metadata, &["size", "declared_size", "declaredSize"]);
    let partial_input =
        !is_prefix_materialized && declared_size.is_some_and(|size| size > staged_size);
    let mut stats = ParseStats {
        bytes_read,
        ..ParseStats::default()
    };
    if partial_input {
        sink.warning(Warning {
            code: "PARTIAL_INPUT".into(),
            message: format!(
                "staged input contains {staged_size} bytes but coordinator metadata declares {} bytes",
                declared_size.unwrap_or_default()
            ),
        })?;
        stats.warnings += 1;
    }

    let detection = detect_type(prefix, logical_size, &config.signatures);
    let source = source_path(input);
    let mut attributes = Map::new();
    attributes.insert(
        "mime_type".into(),
        Value::String(detection.mime_type.clone()),
    );
    if let Some((media_type, media_subtype)) = detection.mime_type.split_once('/') {
        attributes.insert("media_type".into(), Value::String(media_type.into()));
        attributes.insert("media_subtype".into(), Value::String(media_subtype.into()));
    }
    attributes.insert("description".into(), Value::String(detection.description));
    attributes.insert(
        "confidence".into(),
        Value::String(detection.confidence.into()),
    );
    attributes.insert(
        "confidence_score".into(),
        Value::Number(Number::from(detection.confidence_score)),
    );
    attributes.insert("method".into(), Value::String(detection.method.into()));
    attributes.insert(
        "file_size".into(),
        Value::Number(Number::from(logical_size)),
    );
    if is_prefix_materialized {
        attributes.insert(
            "materialization_kind".into(),
            Value::String("prefix".into()),
        );
        attributes.insert(
            "staged_size".into(),
            Value::Number(Number::from(staged_size)),
        );
    }
    attributes.insert(
        "bytes_examined".into(),
        Value::Number(Number::from(bytes_read)),
    );
    attributes.insert(
        "identification_window_complete".into(),
        Value::Bool(bytes_read >= logical_size),
    );
    attributes.insert("partial_input".into(), Value::Bool(partial_input));
    if let Some(size) = declared_size {
        attributes.insert("declared_size".into(), Value::Number(Number::from(size)));
    }
    if let Some(name) = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| source.rsplit('/').next())
        .filter(|name| !name.is_empty())
    {
        attributes.insert("file_name".into(), Value::String(name.to_owned()));
        if let Some(extension) = name.rsplit_once('.').map(|(_, extension)| extension) {
            attributes.insert(
                "reported_extension".into(),
                Value::String(extension.to_ascii_lowercase()),
            );
        }
    }
    if let Some(coordinator_mime) = input
        .metadata
        .get("mime_type")
        .or_else(|| input.metadata.get("mimeType"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        attributes.insert(
            "coordinator_mime_type".into(),
            Value::String(coordinator_mime.to_owned()),
        );
    }
    attributes.insert(
        "signature_rule_count".into(),
        Value::Number(Number::from(config.signatures.rule_count() as u64)),
    );

    let artifact = Artifact {
        artifact_type: "file.type".into(),
        category: "data".into(),
        attributes,
        provenance: Provenance {
            source,
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            signature_database: detection.signature_database,
            signature_database_version: detection.signature_database_version,
            signature_id: detection.signature_id,
            byte_ranges: detection.byte_ranges,
        },
        sensitivity: "normal".into(),
    };
    sink.artifact(artifact)?;
    stats.record_type(detection.mime_type);
    sink.progress(
        bytes_read,
        Some(staged_size.min(config.max_read_bytes as u64)),
        "File type identified",
    )?;
    Ok(stats)
}

fn read_prefix_into(
    file: &mut File,
    staged_size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    intentional_prefix: bool,
    buffer: &mut Vec<u8>,
) -> Result<u64, PluginError> {
    let limit = config
        .max_read_bytes
        .min(usize::try_from(staged_size).unwrap_or(usize::MAX));
    if buffer.len() < limit {
        buffer.resize(limit, 0);
    }
    let mut used = 0;
    let mut next_progress = config.progress_interval_bytes;
    while used < limit {
        check_cancelled(cancelled)?;
        let remaining = limit - used;
        let read_size = remaining.min(config.read_chunk_bytes);
        let count = match file.read(&mut buffer[used..used + read_size]) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(PluginError::Io(error)),
        };
        used += count;
        // A marked input is silent until its staged bytes have been checked.
        if !intentional_prefix && used >= next_progress {
            sink.progress(
                used as u64,
                Some(staged_size.min(config.max_read_bytes as u64)),
                "Reading bounded signature window",
            )?;
            next_progress = next_progress.saturating_add(config.progress_interval_bytes);
        }
    }
    let bytes_read = used as u64;
    if intentional_prefix && (bytes_read != limit as u64 || file.metadata()?.len() != staged_size) {
        return Err(PluginError::Protocol(
            "materialized prefix changed size while reading".into(),
        ));
    }
    Ok(bytes_read)
}

#[cfg(test)]
fn read_prefix(
    path: &std::path::Path,
    staged_size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    intentional_prefix: bool,
) -> Result<(Vec<u8>, u64), PluginError> {
    let mut file = File::open(path)?;
    let mut buffer = Vec::new();
    let bytes_read = read_prefix_into(
        &mut file,
        staged_size,
        config,
        cancelled,
        sink,
        intentional_prefix,
        &mut buffer,
    )?;
    buffer.truncate(bytes_read as usize);
    Ok((buffer, bytes_read))
}

#[test]
fn short_read_excludes_unfilled_prefix_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("short.bin");
    let config = ParseConfig::from_json(&serde_json::json!({
        "readChunkBytes": 512, "progressIntervalBytes": 512
    }))
    .unwrap();
    for len in [0, 1, 511, 512, 513, 1023, 1024] {
        let bytes = vec![0x53; len];
        std::fs::write(&path, &bytes).unwrap();
        let mut sink = CollectingSink::default();
        // Simulate a file shortened after the initial metadata lookup.
        let (prefix, count) = read_prefix(
            &path,
            2048,
            &config,
            &AtomicBool::new(false),
            &mut sink,
            false,
        )
        .unwrap();
        assert_eq!(prefix, bytes);
        assert_eq!(count, len as u64);
        assert_eq!(sink.progress_messages.len(), len / 512);
    }
}

fn materialized_logical_size(
    metadata: &Map<String, Value>,
    staged_size: u64,
    config: &ParseConfig,
) -> Result<Option<u64>, PluginError> {
    let Some(marker) = metadata.get("materialization") else {
        return Ok(None);
    };
    let invalid =
        |message: &str| PluginError::Protocol(format!("metadata.materialization: {message}"));
    let marker = marker
        .as_object()
        .ok_or_else(|| invalid("must be an object"))?;
    if marker.len() != 4
        || marker
            .keys()
            .any(|key| !matches!(key.as_str(), "kind" | "offset" | "length" | "logical_size"))
    {
        return Err(invalid(
            "requires exactly kind, offset, length, and logical_size",
        ));
    }
    if marker.get("kind").and_then(Value::as_str) != Some("prefix") {
        return Err(invalid("kind must be prefix"));
    }
    if marker.get("offset").and_then(Value::as_u64) != Some(0) {
        return Err(invalid("offset must be the unsigned integer zero"));
    }
    let length = marker
        .get("length")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("length must be an unsigned 64-bit integer"))?;
    let logical_size = marker
        .get("logical_size")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("logical_size must be an unsigned 64-bit integer"))?;
    if length > HARD_MAX_READ_BYTES as u64 {
        return Err(invalid("length exceeds the 4 MiB materialization ceiling"));
    }
    if length != staged_size {
        return Err(invalid("length must equal the staged file size"));
    }
    if length > logical_size {
        return Err(invalid("length must not exceed logical_size"));
    }
    if length < logical_size.min(config.max_read_bytes as u64) {
        return Err(invalid(
            "prefix does not fill the configured identification window",
        ));
    }
    // Preserve legacy numeric-string size metadata, but never accept a
    // contradictory or malformed declared size on an intentional prefix.
    for key in ["size", "declared_size", "declaredSize"] {
        if metadata.contains_key(key) && metadata_u64(metadata, &[key]) != Some(logical_size) {
            return Err(invalid("declared size must equal logical_size"));
        }
    }
    Ok(Some(logical_size))
}

fn metadata_u64(metadata: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|key| {
        let value = metadata.get(*key)?;
        value
            .as_u64()
            .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
    })
}

fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            input
                .staged_path
                .to_str()
                .unwrap_or("<non-utf8-staged-path>")
        })
        .to_owned()
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
