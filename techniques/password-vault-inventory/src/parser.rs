use std::sync::{Arc, atomic::AtomicBool};

use serde_json::{Map, Value};

use crate::{
    classifier::classify,
    model::{
        Artifact, Attributes, InputMessage, MAX_FILENAME_BYTES, MAX_LOCATOR_BYTES,
        MAX_PREFIX_BYTES, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
        Provenance,
    },
    reader::{check_cancelled, read_prefix},
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    config.validate()?;
    check_cancelled(&cancelled)?;
    if input.staged_path.as_os_str().len() > 16 * 1024 {
        return Err(PluginError::UnsupportedInput);
    }
    let source = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            input
                .staged_path
                .to_str()
                .unwrap_or("<non-utf8-staged-path>")
        });
    let file_name = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .unwrap_or_else(|| source.rsplit(['/', '\\']).next().unwrap_or_default());
    if source.len() > 16 * 1024 || file_name.len() > 4096 {
        return Err(PluginError::InvalidMetadata);
    }
    let materialization = materialization(&input.metadata)?;
    let declared_size = declared_size(&input.metadata).map_err(|error| {
        if materialization.is_some() {
            PluginError::Protocol
        } else {
            error
        }
    })?;
    if materialization
        .as_ref()
        .is_some_and(|marker| declared_size.is_some_and(|size| size != marker.logical_size))
    {
        return Err(PluginError::Protocol);
    }
    let known_logical_size = materialization
        .as_ref()
        .map(|marker| marker.logical_size)
        .or(declared_size);
    if known_logical_size.is_some_and(|size| size > config.max_input_bytes) {
        return Err(PluginError::InputLimit);
    }
    let prefix = read_prefix(
        &input.staged_path,
        config.max_read_bytes,
        config.max_input_bytes,
        materialization.as_ref().map(|marker| marker.length),
        &cancelled,
    )?;
    let logical_size = known_logical_size.unwrap_or(prefix.staged_size);
    if logical_size < prefix.staged_size {
        return Err(PluginError::InvalidMetadata);
    }
    let bytes_read = prefix.bytes.len() as u64;
    let window_limited = prefix.bytes.len() == config.max_read_bytes && logical_size > bytes_read;
    let mut stats = ParseStats {
        bytes_read,
        ..ParseStats::default()
    };
    let detection = classify(&prefix.bytes, source, window_limited)
        .or_else(|| classify(&prefix.bytes, file_name, window_limited));
    let Some(detection) = detection else {
        // An unrelated admitted file is not a false "verified vault" artifact.
        return Ok(stats);
    };
    check_cancelled(&cancelled)?;
    let (file_path, path_truncated) = bounded_string(source, MAX_LOCATOR_BYTES);
    let (file_name, name_truncated) = bounded_string(file_name, MAX_FILENAME_BYTES);
    let artifact = Artifact {
        artifact_type: "security.password_store".into(),
        category: "security".into(),
        sensitivity: "sensitive".into(),
        attributes: Attributes {
            file_path: file_path.clone(),
            file_name,
            locator_truncated: path_truncated || name_truncated,
            service_family: detection.family,
            format: detection.format,
            detected_version: detection.version,
            detection_state: detection.state,
            signature_valid: detection.signature_valid,
            header_state: detection.header_state,
            header_reason: detection.header_reason,
            candidate_basis: detection.candidate_basis,
            encryption_assessed: detection.encryption,
            credentials_extracted: false,
            decryption_attempted: false,
            entry_count_known: false,
            database_integrity_assessed: false,
            logical_size,
            staged_size: prefix.staged_size,
            bytes_examined: bytes_read,
            partial_input: logical_size > prefix.staged_size,
            prefix_limited: logical_size > bytes_read,
        },
        provenance: Provenance {
            source: file_path,
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
        },
    };
    sink.artifact(artifact)?;
    stats.artifacts = 1;
    Ok(stats)
}

struct Materialization {
    length: u64,
    logical_size: u64,
}

fn materialization(metadata: &Map<String, Value>) -> Result<Option<Materialization>, PluginError> {
    let Some(value) = metadata.get("materialization") else {
        return Ok(None);
    };
    let marker = value.as_object().ok_or(PluginError::Protocol)?;
    if marker.len() != 4
        || marker
            .keys()
            .any(|key| !matches!(key.as_str(), "kind" | "offset" | "length" | "logical_size"))
        || marker.get("kind").and_then(Value::as_str) != Some("prefix")
        || marker.get("offset").and_then(Value::as_u64) != Some(0)
    {
        return Err(PluginError::Protocol);
    }
    let length = marker
        .get("length")
        .and_then(Value::as_u64)
        .ok_or(PluginError::Protocol)?;
    let logical_size = marker
        .get("logical_size")
        .and_then(Value::as_u64)
        .ok_or(PluginError::Protocol)?;
    if length > MAX_PREFIX_BYTES as u64
        || length > logical_size
        || length < logical_size.min(MAX_PREFIX_BYTES as u64)
    {
        return Err(PluginError::Protocol);
    }
    Ok(Some(Materialization {
        length,
        logical_size,
    }))
}

fn declared_size(metadata: &Map<String, Value>) -> Result<Option<u64>, PluginError> {
    let Some(value) = metadata.get("size") else {
        return Ok(None);
    };
    let number = value
        .as_u64()
        .or_else(|| {
            let text = value.as_str()?;
            if text.len() > 20 || text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            text.parse().ok()
        })
        .ok_or(PluginError::InvalidMetadata)?;
    Ok(Some(number))
}

fn bounded_string(value: &str, max_bytes: usize) -> (String, bool) {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    // Keep locator text usable without emitting terminal-control characters.
    let result = value[..end]
        .chars()
        .map(|ch| if ch.is_control() { '\u{fffd}' } else { ch })
        .collect::<String>();
    // Replacing a one-byte control with U+FFFD can grow UTF-8; cap again.
    let mut final_end = result.len().min(max_bytes);
    while !result.is_char_boundary(final_end) {
        final_end -= 1;
    }
    let truncated = end < value.len() || final_end < result.len();
    (result[..final_end].to_owned(), truncated)
}
