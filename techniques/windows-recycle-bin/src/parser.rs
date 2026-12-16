use std::{
    fs::{self, File},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value, json};

use crate::{
    model::{
        Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
        Provenance, Warning, source_name,
    },
    time::filetime_to_rfc3339,
};

const V1_RECORD_BYTES: usize = 544;
const MAX_COMPANIONS: usize = 1024;

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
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
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input must be a regular, non-symlink file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }

    let mut file = File::open(&input.staged_path)?;
    let mut data = Vec::with_capacity(metadata.len() as usize);
    let mut chunk = [0u8; 8192];
    loop {
        check_cancelled(&cancelled)?;
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        if data.len().saturating_add(read) as u64 > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: data.len() as u64 + read as u64,
                limit: config.max_input_bytes,
            });
        }
        data.extend_from_slice(&chunk[..read]);
    }
    check_cancelled(&cancelled)?;
    sink.progress(
        data.len() as u64,
        Some(data.len() as u64),
        "validating Recycle Bin metadata",
    )?;

    let parsed = parse_record(&data, config)?;
    let source = source_name(input);
    let record_name = basename_from_source(&source)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|v| v.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "$I".into());
    let recycle_token = record_name
        .strip_prefix("$I")
        .or_else(|| record_name.strip_prefix("$i"))
        .map(ToOwned::to_owned);
    let expected_payload = recycle_token.as_deref().map(|suffix| format!("$R{suffix}"));
    let sid = recycle_sid(&source);

    let mut stats = ParseStats {
        records_seen: 1,
        bytes_scanned: data.len() as u64,
        ..ParseStats::default()
    };
    if parsed.trailing_zero_bytes > 0 {
        emit_warning(
            sink,
            &mut stats,
            "TRAILING_ZERO_PADDING",
            format!(
                "ignored {} trailing zero bytes after the declared v2 record",
                parsed.trailing_zero_bytes
            ),
        )?;
    }
    let timestamp = filetime_to_rfc3339(parsed.deletion_filetime);
    if timestamp.is_none() {
        emit_warning(sink, &mut stats, "UNNORMALIZED_FILETIME", "the deletion FILETIME is zero or outside the supported UTC range; raw evidence was preserved".into())?;
    }

    let payload = correlate_payload(
        input,
        expected_payload.as_deref(),
        &cancelled,
        sink,
        &mut stats,
    )?;
    let mut attributes = Map::new();
    attributes.insert(
        "original_path".into(),
        Value::String(parsed.original_path.clone()),
    );
    attributes.insert(
        "original_name".into(),
        Value::String(windows_basename(&parsed.original_path).to_owned()),
    );
    attributes.insert(
        "original_size_bytes".into(),
        Value::String(parsed.original_size.to_string()),
    );
    attributes.insert(
        "deletion_time_raw_filetime".into(),
        Value::String(parsed.deletion_filetime.to_string()),
    );
    attributes.insert("recycle_record_version".into(), json!(parsed.version));
    attributes.insert("recycle_metadata_name".into(), Value::String(record_name));
    attributes.insert(
        "recycle_token".into(),
        recycle_token.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert(
        "recycle_bin_sid".into(),
        sid.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert(
        "expected_payload_name".into(),
        expected_payload
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    attributes.insert("payload_supplied".into(), Value::Bool(payload.is_some()));
    attributes.insert("content_recovered".into(), Value::Bool(false));
    attributes.insert(
        "relationship".into(),
        Value::String("metadata_describes_recycled_payload".into()),
    );
    if let Some((name, size)) = payload {
        attributes.insert("supplied_payload_name".into(), Value::String(name));
        attributes.insert(
            "supplied_payload_size_bytes".into(),
            Value::String(size.to_string()),
        );
        attributes.insert(
            "payload_state".into(),
            Value::String("supplied_not_parsed".into()),
        );
    } else {
        attributes.insert("payload_state".into(), Value::String("not_supplied".into()));
    }
    attributes.insert(
        "timestamps".into(),
        json!({
            "deleted": {
                "raw": parsed.deletion_filetime.to_string(),
                "sourceField": "$I deletion FILETIME",
                "epoch": "windows_filetime",
                "unit": "100ns",
                "precision": "100ns",
                "timezone": "UTC",
                "normalizedUtc": timestamp
            }
        }),
    );
    attributes.insert("field_sources".into(), json!({
        "record_version": {"byteOffset":0,"byteLength":8,"encoding":"little-endian u64"},
        "original_size_bytes": {"byteOffset":8,"byteLength":8,"encoding":"little-endian u64"},
        "deletion_time_raw_filetime": {"byteOffset":16,"byteLength":8,"encoding":"little-endian u64"},
        "path_length": parsed.path_length_field.map(|(offset, length)| json!({"byteOffset":offset,"byteLength":length,"encoding":"little-endian u32 UTF-16 code units including terminator"})),
        "original_path": {"byteOffset":parsed.path_offset,"byteLength":parsed.path_bytes,"encoding":"UTF-16LE NUL-terminated"}
    }));

    let artifact = Artifact {
        artifact_type: "os.deleted_item".into(),
        category: "data".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source,
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: format!("windows-recycle-bin-$I-v{}", parsed.version),
            locator: format!(
                "$I:header[0..24];path[{}..{}]",
                parsed.path_offset,
                parsed.path_offset + parsed.path_bytes
            ),
            schema_version: "os.deleted_item/v1".into(),
            byte_offset: 0,
            byte_length: parsed.record_bytes as u64,
        },
        sensitivity: "private".into(),
    };
    sink.artifact(artifact)?;
    stats.record("os.deleted_item");
    sink.progress(
        data.len() as u64,
        Some(data.len() as u64),
        "Recycle Bin metadata parsed",
    )?;
    Ok(stats)
}

struct ParsedRecord {
    version: u64,
    original_size: u64,
    deletion_filetime: u64,
    original_path: String,
    path_offset: usize,
    path_bytes: usize,
    path_length_field: Option<(usize, usize)>,
    record_bytes: usize,
    trailing_zero_bytes: usize,
}

fn parse_record(data: &[u8], config: &ParseConfig) -> Result<ParsedRecord, PluginError> {
    if data.len() < 24 {
        return Err(PluginError::Malformed(
            "record is shorter than the 24-byte header".into(),
        ));
    }
    let version = le_u64(data, 0)?;
    let original_size = le_u64(data, 8)?;
    let deletion_filetime = le_u64(data, 16)?;
    let (path_offset, declared_units, path_length_field, record_bytes, trailing_zero_bytes) =
        match version {
            1 => {
                if data.len() != V1_RECORD_BYTES {
                    return Err(PluginError::Malformed(format!(
                        "version 1 records must be exactly {V1_RECORD_BYTES} bytes, got {}",
                        data.len()
                    )));
                }
                (24, 260, None, V1_RECORD_BYTES, 0)
            }
            2 => {
                if data.len() < 30 {
                    return Err(PluginError::Malformed(
                        "version 2 record is shorter than its length field plus UTF-16 terminator"
                            .into(),
                    ));
                }
                let units = le_u32(data, 24)? as usize;
                if units == 0 || units as u64 > config.max_path_units {
                    return Err(PluginError::Malformed(format!(
                        "version 2 path length {units} is outside the configured bound"
                    )));
                }
                let path_bytes = units
                    .checked_mul(2)
                    .ok_or_else(|| PluginError::Malformed("path length overflow".into()))?;
                let expected = 28usize
                    .checked_add(path_bytes)
                    .ok_or_else(|| PluginError::Malformed("record length overflow".into()))?;
                if data.len() < expected {
                    return Err(PluginError::Malformed(format!(
                        "version 2 declares {units} UTF-16 units but only {} are available",
                        (data.len() - 28) / 2
                    )));
                }
                if data[expected..].iter().any(|byte| *byte != 0) {
                    return Err(PluginError::Malformed(
                        "non-zero bytes follow the declared version 2 record".into(),
                    ));
                }
                (28, units, Some((24, 4)), expected, data.len() - expected)
            }
            other => {
                return Err(PluginError::Malformed(format!(
                    "unsupported $I record version {other}"
                )));
            }
        };
    if declared_units as u64 > config.max_path_units {
        return Err(PluginError::Malformed(format!(
            "path has {declared_units} UTF-16 units, above configured bound {}",
            config.max_path_units
        )));
    }
    let raw_path = &data[path_offset..path_offset + declared_units * 2];
    let units = raw_path
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    let terminator = units
        .iter()
        .position(|unit| *unit == 0)
        .ok_or_else(|| PluginError::Malformed("original path is not NUL-terminated".into()))?;
    if version == 2 && terminator + 1 != declared_units {
        return Err(PluginError::Malformed(
            "version 2 path length does not end at the first NUL terminator".into(),
        ));
    }
    if units[..terminator].contains(&0) || terminator == 0 {
        return Err(PluginError::Malformed(
            "original path is empty or contains an embedded NUL".into(),
        ));
    }
    let original_path = String::from_utf16(&units[..terminator])
        .map_err(|_| PluginError::Malformed("original path contains invalid UTF-16".into()))?;
    if original_path.chars().any(|ch| ch.is_control()) {
        return Err(PluginError::Malformed(
            "original path contains control characters".into(),
        ));
    }
    Ok(ParsedRecord {
        version,
        original_size,
        deletion_filetime,
        original_path,
        path_offset,
        path_bytes: declared_units * 2,
        path_length_field,
        record_bytes,
        trailing_zero_bytes,
    })
}

fn correlate_payload(
    input: &InputMessage,
    expected: Option<&str>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<Option<(String, u64)>, PluginError> {
    if input.companions.len() > MAX_COMPANIONS {
        return Err(PluginError::Malformed(format!(
            "companion count exceeds hard limit {MAX_COMPANIONS}"
        )));
    }
    let Some(expected) = expected else {
        return Ok(None);
    };
    let mut found = None;
    for companion in &input.companions {
        check_cancelled(cancelled)?;
        stats.companions_examined += 1;
        let Some(name) = companion.file_name().and_then(|v| v.to_str()) else {
            continue;
        };
        if !name.eq_ignore_ascii_case(expected) {
            continue;
        }
        let metadata = fs::symlink_metadata(companion)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            emit_warning(
                sink,
                stats,
                "UNSAFE_PAYLOAD_COMPANION",
                format!(
                    "matching companion {name:?} is not a regular non-symlink file and was ignored"
                ),
            )?;
            continue;
        }
        if found.is_some() {
            return Err(PluginError::Malformed(format!(
                "multiple companions match expected payload name {expected:?}"
            )));
        }
        found = Some((name.to_owned(), metadata.len()));
    }
    Ok(found)
}

fn emit_warning(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: String,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message,
    })?;
    stats.warnings += 1;
    Ok(())
}
fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
fn le_u64(data: &[u8], offset: usize) -> Result<u64, PluginError> {
    Ok(u64::from_le_bytes(
        data.get(offset..offset + 8)
            .ok_or_else(|| PluginError::Malformed("truncated u64".into()))?
            .try_into()
            .unwrap(),
    ))
}
fn le_u32(data: &[u8], offset: usize) -> Result<u32, PluginError> {
    Ok(u32::from_le_bytes(
        data.get(offset..offset + 4)
            .ok_or_else(|| PluginError::Malformed("truncated u32".into()))?
            .try_into()
            .unwrap(),
    ))
}
fn basename_from_source(source: &str) -> Option<String> {
    source
        .rsplit(['/', '\\'])
        .find(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}
fn recycle_sid(source: &str) -> Option<String> {
    let normalized = source.replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    let bin = parts.iter().position(|part| {
        part.eq_ignore_ascii_case("$Recycle.Bin") || part.eq_ignore_ascii_case("Recycler")
    })?;
    parts
        .get(bin + 1)
        .filter(|part| part.to_ascii_uppercase().starts_with("S-1-"))
        .map(|part| (*part).to_owned())
}
fn windows_basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::{ParseConfig, parse_record};

    #[test]
    fn rejects_unknown_version() {
        let mut data = vec![0; 24];
        data[0..8].copy_from_slice(&3u64.to_le_bytes());
        assert!(parse_record(&data, &ParseConfig::default()).is_err());
    }
}
