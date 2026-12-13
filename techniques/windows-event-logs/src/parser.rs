use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use evtx::{EvtxParser, ParserSettings};
use serde_json::Value;

use crate::{
    model::{ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, Warning},
    normalize::normalize_record,
};

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut stats = ParseStats::default();

    if metadata_bool(input, &["allocated", "is_allocated", "isAllocated"]) == Some(false) {
        emit_warning(
            sink,
            &mut stats,
            "SKIPPED_UNALLOCATED",
            "only allocated EVTX files are parsed",
        )?;
        return Ok(stats);
    }
    if let Some(file_type) = metadata_string(input, &["file_type", "fileType", "type"])
        && !matches!(
            file_type.to_ascii_lowercase().as_str(),
            "file" | "regular" | "regular_file" | "regular-file"
        )
    {
        emit_warning(
            sink,
            &mut stats,
            "SKIPPED_NON_REGULAR",
            &format!("input metadata identifies a non-regular file type: {file_type}"),
        )?;
        return Ok(stats);
    }

    let metadata = std::fs::symlink_metadata(&input.staged_path)?;
    if !metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not an allocated regular file",
            input.staged_path.display()
        )));
    }
    let size = metadata.len();
    stats.bytes_read = size;
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    if size == 0 {
        emit_warning(
            sink,
            &mut stats,
            "EMPTY_EVTX",
            "zero-byte EVTX input was skipped",
        )?;
        return Ok(stats);
    }
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }

    let settings = ParserSettings::new()
        .indent(false)
        .validate_checksums(config.validate_checksums)
        .recover_records(config.recover_records);
    let mut parser = EvtxParser::from_path(&input.staged_path)
        .map_err(|error| PluginError::Malformed(error.to_string()))?
        .with_configuration(settings);

    let mut record_attempts = 0_u64;
    for result in parser.records_json_value() {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        if record_attempts >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        record_attempts += 1;

        let record = match result {
            Ok(record) => record,
            Err(error) => {
                stats.parse_errors += 1;
                emit_warning(
                    sink,
                    &mut stats,
                    "EVTX_RECORD_PARSE_ERROR",
                    &bounded_message(&error.to_string(), 4096),
                )?;
                if stats.parse_errors >= config.max_parse_errors {
                    return Err(PluginError::ParseErrorLimit(config.max_parse_errors));
                }
                continue;
            }
        };

        stats.records_seen += 1;
        match normalize_record(
            input,
            record.event_record_id,
            record.recovered,
            &record.data,
            config,
        ) {
            Ok(normalized) => {
                for warning in normalized.warnings {
                    stats.warnings += 1;
                    sink.warning(warning)?;
                }
                for artifact in normalized.artifacts {
                    if stats.artifacts >= config.max_artifacts {
                        return Err(PluginError::ArtifactLimit(config.max_artifacts));
                    }
                    let artifact_type = artifact.artifact_type.clone();
                    sink.artifact(artifact)?;
                    stats.record(&artifact_type);
                }
            }
            Err(error) => {
                stats.parse_errors += 1;
                emit_warning(
                    sink,
                    &mut stats,
                    "EVTX_RECORD_NORMALIZATION_ERROR",
                    &format!(
                        "record {}: {}",
                        record.event_record_id,
                        bounded_message(&error.to_string(), 4096)
                    ),
                )?;
                if stats.parse_errors >= config.max_parse_errors {
                    return Err(PluginError::ParseErrorLimit(config.max_parse_errors));
                }
            }
        }

        if record_attempts.is_multiple_of(config.progress_interval) {
            sink.progress(stats.records_seen, None, "Parsing EVTX records")?;
        }
    }

    Ok(stats)
}

fn emit_warning(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: &str,
) -> Result<(), PluginError> {
    stats.warnings += 1;
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
    })
}

fn metadata_bool(input: &InputMessage, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|key| input.metadata.get(*key).and_then(Value::as_bool))
}

fn metadata_string<'a>(input: &'a InputMessage, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| input.metadata.get(*key).and_then(Value::as_str))
}

fn bounded_message(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.into();
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}
