//! Standalone, opt-in offline Microsoft Outlook Autocomplete (`Stream_Autocomplete_*.dat` and
//! legacy `.nk2`) forensic parser for Martyrdom.

pub mod model;
pub mod parser;
pub mod protocol;
pub mod time;

use std::{
    fs::File,
    io::Read,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    model::{HARD_MAX_BINARY_EMIT_BYTES, input_basename, source_name},
    parser::{
        AutocompleteRow, FileFooter, MapiValue, PR_ADDRTYPE, PR_CREATION_TIME, PR_DISPLAY_NAME,
        PR_DISPLAY_TYPE, PR_EMAIL_ADDRESS, PR_ENTRYID, PR_LAST_MODIFICATION_TIME,
        PR_NICK_NAME_DROPDOWN_DISPLAY_NAME, PR_NICK_NAME_SEND_RICH_INFO, PR_NICK_NAME_WEIGHT,
        PR_OBJECT_TYPE, PR_SEARCH_KEY, PR_SMTP_ADDRESS, PR_TRANSMITTABLE_DISPLAY_NAME,
        decode_printable_search_key, parse_autocomplete,
    },
};

pub use model::{
    Artifact, ArtifactSink, CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
    ParseStats, PluginError, Provenance, Warning,
};

pub const ARTIFACT_TYPE_AUTOCOMPLETE_ENTRY: &str = "email.autocomplete_entry";

/// Parses a single staged Outlook Autocomplete file and emits `email.autocomplete_entry` artifacts.
pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;

    let bytes = read_bounded_regular_file(&input.staged_path, config.max_input_bytes, &cancelled)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let source = source_name(input);
    let basename = input_basename(input);

    let parsed = parse_autocomplete(&bytes, &config, &cancelled)?;

    let mut stats = ParseStats {
        bytes_read,
        format_version: parsed.header.metadata1,
        ..ParseStats::default()
    };

    for warning in parsed.warnings {
        sink.warning(warning)?;
        stats.warnings += 1;
    }

    let source_format = detect_source_format(&basename, parsed.header.metadata1);
    let total_rows = parsed.rows.len() as u64;

    for row in &parsed.rows {
        check_cancelled(&cancelled)?;
        let artifact = build_row_artifact(
            input,
            &source,
            &sha256,
            source_format,
            parsed.header.metadata1,
            parsed.header.metadata2,
            row,
            parsed.footer.as_ref(),
            &config,
        );
        sink.artifact(artifact)?;
        stats.rows_parsed += 1;
        stats.record(ARTIFACT_TYPE_AUTOCOMPLETE_ENTRY);

        if stats.rows_parsed.is_multiple_of(config.progress_interval) {
            sink.progress(
                stats.rows_parsed,
                Some(total_rows),
                "extracting Outlook autocomplete entries",
            )?;
        }
    }

    sink.progress(
        stats.rows_parsed,
        Some(total_rows),
        "Outlook autocomplete parsing complete",
    )?;
    Ok(stats)
}

fn detect_source_format(basename: &str, format_version: u32) -> &'static str {
    let lower = basename.to_ascii_lowercase();
    if lower.ends_with(".nk2") {
        "outlook_nk2"
    } else if lower.starts_with("stream_autocomplete_") {
        "outlook_stream_autocomplete"
    } else if format_version == 0x0A {
        "outlook_nk2"
    } else {
        "outlook_stream_autocomplete"
    }
}

#[allow(clippy::too_many_arguments)]
fn build_row_artifact(
    input: &InputMessage,
    source: &str,
    sha256: &str,
    source_format: &str,
    format_version: u32,
    format_minor_version: u32,
    row: &AutocompleteRow,
    footer: Option<&FileFooter>,
    config: &ParseConfig,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("row_index".into(), json!(row.row_index));
    attributes.insert("property_count".into(), json!(row.properties.len()));
    attributes.insert("format_version".into(), json!(format_version));
    attributes.insert("format_minor_version".into(), json!(format_minor_version));

    let mut display_name: Option<String> = None;
    let mut email_address: Option<String> = None;
    let mut smtp_address: Option<String> = None;
    let mut address_type: Option<String> = None;
    let mut dropdown_name: Option<String> = None;
    let mut transmittable_display_name: Option<String> = None;
    let mut weight: Option<u64> = None;
    let mut send_rich_info: Option<bool> = None;
    let mut object_type: Option<u32> = None;
    let mut display_type: Option<u32> = None;
    let mut search_key: Option<&[u8]> = None;
    let mut entry_id: Option<&[u8]> = None;
    let mut row_last_mod: Option<String> = None;
    let mut row_creation: Option<String> = None;
    let mut multi_value_props = Map::new();

    for prop in &row.properties {
        match prop.prop_id {
            PR_DISPLAY_NAME => {
                if let MapiValue::String(s) = &prop.value {
                    display_name = Some(s.clone());
                }
            }
            PR_EMAIL_ADDRESS => {
                if let MapiValue::String(s) = &prop.value {
                    email_address = Some(s.clone());
                }
            }
            PR_SMTP_ADDRESS => {
                if let MapiValue::String(s) = &prop.value {
                    smtp_address = Some(s.clone());
                }
            }
            PR_ADDRTYPE => {
                if let MapiValue::String(s) = &prop.value {
                    address_type = Some(s.clone());
                }
            }
            PR_NICK_NAME_DROPDOWN_DISPLAY_NAME => {
                if let MapiValue::String(s) = &prop.value {
                    dropdown_name = Some(s.clone());
                }
            }
            PR_TRANSMITTABLE_DISPLAY_NAME => {
                if let MapiValue::String(s) = &prop.value {
                    transmittable_display_name = Some(s.clone());
                }
            }
            PR_NICK_NAME_WEIGHT => match prop.value {
                MapiValue::U32(v) => weight = Some(u64::from(v)),
                MapiValue::I64(v) if v >= 0 => weight = Some(v as u64),
                MapiValue::I16(v) if v >= 0 => weight = Some(v as u64),
                _ => {}
            },
            PR_NICK_NAME_SEND_RICH_INFO => {
                if let MapiValue::Bool(b) = prop.value {
                    send_rich_info = Some(b);
                }
            }
            PR_OBJECT_TYPE => {
                if let MapiValue::U32(v) = prop.value {
                    object_type = Some(v);
                }
            }
            PR_DISPLAY_TYPE => {
                if let MapiValue::U32(v) = prop.value {
                    display_type = Some(v);
                }
            }
            PR_SEARCH_KEY => {
                if let MapiValue::Binary(bytes) = &prop.value {
                    search_key = Some(bytes.as_slice());
                }
            }
            PR_ENTRYID => {
                if let MapiValue::Binary(bytes) = &prop.value {
                    entry_id = Some(bytes.as_slice());
                }
            }
            PR_LAST_MODIFICATION_TIME => {
                if let MapiValue::Systime {
                    rfc3339: Some(ts), ..
                } = &prop.value
                {
                    row_last_mod = Some(ts.clone());
                }
            }
            PR_CREATION_TIME => {
                if let MapiValue::Systime {
                    rfc3339: Some(ts), ..
                } = &prop.value
                {
                    row_creation = Some(ts.clone());
                }
            }
            _ => {}
        }

        // Preserve any multi-valued MAPI properties for forensic completeness.
        match &prop.value {
            MapiValue::MultiString(items) => {
                multi_value_props.insert(format!("0x{:04X}", prop.prop_id), json!(items));
            }
            MapiValue::MultiBinary(items) => {
                let encoded: Vec<String> = items
                    .iter()
                    .map(|b| hex::encode(&b[..b.len().min(HARD_MAX_BINARY_EMIT_BYTES)]))
                    .collect();
                multi_value_props.insert(format!("0x{:04X}", prop.prop_id), json!(encoded));
            }
            MapiValue::MultiI64(items) => {
                multi_value_props.insert(format!("0x{:04X}", prop.prop_id), json!(items));
            }
            MapiValue::MultiSystime(items) => {
                multi_value_props.insert(format!("0x{:04X}", prop.prop_id), json!(items));
            }
            _ => {}
        }
    }

    if let Some(v) = display_name {
        attributes.insert("display_name".into(), Value::String(v));
    }
    if let Some(v) = email_address {
        attributes.insert("email_address".into(), Value::String(v));
    }
    if let Some(v) = smtp_address {
        attributes.insert("smtp_address".into(), Value::String(v));
    }
    if let Some(v) = address_type {
        attributes.insert("address_type".into(), Value::String(v));
    }
    if let Some(v) = dropdown_name {
        attributes.insert("dropdown_name".into(), Value::String(v));
    }
    if let Some(v) = transmittable_display_name {
        attributes.insert("transmittable_display_name".into(), Value::String(v));
    }
    if let Some(v) = weight {
        attributes.insert("weight".into(), json!(v));
    }
    if let Some(v) = send_rich_info {
        attributes.insert("send_rich_info".into(), json!(v));
    }
    if let Some(v) = object_type {
        attributes.insert("object_type".into(), json!(v));
    }
    if let Some(v) = display_type {
        attributes.insert("display_type".into(), json!(v));
    }
    if let Some(bytes) = search_key {
        let emit_len = bytes.len().min(HARD_MAX_BINARY_EMIT_BYTES);
        attributes.insert("search_key_hex".into(), json!(hex::encode(&bytes[..emit_len])));
        attributes.insert("search_key_length".into(), json!(bytes.len()));
        if let Some(text) = decode_printable_search_key(bytes, config.max_text_bytes) {
            attributes.insert("search_key_text".into(), Value::String(text));
        }
    }
    if let Some(bytes) = entry_id {
        let emit_len = bytes.len().min(HARD_MAX_BINARY_EMIT_BYTES);
        attributes.insert("entry_id_hex".into(), json!(hex::encode(&bytes[..emit_len])));
        attributes.insert("entry_id_length".into(), json!(bytes.len()));
    }
    if let Some(ts) = &row_last_mod {
        attributes.insert("last_modification_time".into(), Value::String(ts.clone()));
    }
    if let Some(ts) = &row_creation {
        attributes.insert("creation_time".into(), Value::String(ts.clone()));
    }
    if !multi_value_props.is_empty() {
        attributes.insert(
            "multi_value_properties".into(),
            Value::Object(multi_value_props),
        );
    }

    let mut footer_last_mod: Option<String> = None;
    if let Some(footer) = footer {
        attributes.insert("footer_extra_info_len".into(), json!(footer.extra_info_len));
        if let Some(ts) = &footer.last_modified {
            attributes.insert("footer_last_modified".into(), Value::String(ts.clone()));
            footer_last_mod = Some(ts.clone());
        }
    }

    let (timestamp, timestamp_source) = if let Some(ts) = row_last_mod {
        (Some(ts), Some("row_last_modification_time"))
    } else if let Some(ts) = row_creation {
        (Some(ts), Some("row_creation_time"))
    } else if let Some(ts) = footer_last_mod {
        (Some(ts), Some("footer_last_modified"))
    } else {
        (None, None)
    };

    if let Some(ts_source) = timestamp_source {
        attributes.insert("timestamp_source".into(), Value::String(ts_source.into()));
    }

    Artifact {
        artifact_type: ARTIFACT_TYPE_AUTOCOMPLETE_ENTRY.into(),
        category: "communications".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            source_object_id: input.object_id.clone(),
            input_id: input.input_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: source_format.into(),
            locator: format!("row:{}", row.row_index),
            sha256: sha256.to_owned(),
            byte_offset: Some(row.byte_offset),
            byte_length: Some(row.byte_length),
        },
        sensitivity: "private".into(),
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded_regular_file(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, PluginError> {
    check_cancelled(cancelled)?;
    let before = std::fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(format!(
            "refusing to read symlink {}",
            path.display()
        )));
    }
    if !before.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if before.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: before.len(),
            limit,
        });
    }

    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || !same_file(&before, &opened) {
        return Err(PluginError::UnsupportedInput(format!(
            "{} changed or is not a regular file",
            path.display()
        )));
    }

    let mut buffer = Vec::with_capacity((opened.len() as usize).min(4 * 1024 * 1024));
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let next_len = buffer.len() as u64 + n as u64;
        if next_len > limit {
            return Err(PluginError::InputTooLarge {
                actual: next_len,
                limit,
            });
        }
        buffer.extend_from_slice(&chunk[..n]);
    }

    let after = std::fs::symlink_metadata(path)?;
    if after.file_type().is_symlink() || !after.is_file() || !same_file(&opened, &after) {
        return Err(PluginError::UnsupportedInput(format!(
            "{} changed during read",
            path.display()
        )));
    }

    Ok(buffer)
}

#[cfg(unix)]
fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino() && left.len() == right.len()
}

#[cfg(not(unix))]
fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    left.len() == right.len()
}
