use std::sync::atomic::AtomicBool;

use serde_json::{Map, Value, json};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, PluginError, provenance},
    parser::{ParsedInput, check_cancelled},
    time::local_calendar_json,
};

#[derive(Debug, Clone)]
struct Line {
    text: String,
    offset: u64,
    length: u64,
}

#[derive(Debug, Clone)]
struct Section {
    action: String,
    device_instance_id: String,
    start_raw: Option<String>,
    exit_status: Option<String>,
    offset: u64,
    length: u64,
}

pub fn parse_setupapi(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedInput, PluginError> {
    check_cancelled(cancelled)?;
    let bytes = std::fs::read(&input.staged_path)?;
    if bytes.len() as u64 > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: bytes.len() as u64,
            limit: config.max_input_bytes,
        });
    }
    let lines = decode_lines(&bytes)?;
    let mut parsed = ParsedInput {
        bytes_read: bytes.len() as u64,
        ..ParsedInput::default()
    };
    let mut index = 0usize;
    while index < lines.len() {
        check_cancelled(cancelled)?;
        parsed.records_seen += 1;
        if parsed.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let Some((action, device)) = parse_section_header(&lines[index].text) else {
            index += 1;
            continue;
        };
        if !supported_device_instance(&device) {
            index += 1;
            continue;
        }
        let start_index = index;
        let mut start_raw = None;
        let mut exit_status = None;
        index += 1;
        while index < lines.len() && index - start_index <= 10_000 {
            check_cancelled(cancelled)?;
            if parse_section_header(&lines[index].text).is_some() {
                break;
            }
            let trimmed = lines[index].text.trim();
            if let Some(value) = trimmed
                .strip_prefix(">>>  Section start ")
                .or_else(|| trimmed.strip_prefix(">>> Section start "))
            {
                start_raw = nonempty(value.trim());
            }
            if let Some(value) = trimmed
                .strip_prefix("<<<  [Exit status:")
                .or_else(|| trimmed.strip_prefix("<<< [Exit status:"))
            {
                exit_status = nonempty(value.trim().trim_end_matches(']').trim());
            }
            if trimmed.starts_with("<<<  Section end") || trimmed.starts_with("<<< Section end") {
                index += 1;
                break;
            }
            index += 1;
        }
        let end_index = index.saturating_sub(1).max(start_index);
        let end = lines[end_index]
            .offset
            .saturating_add(lines[end_index].length);
        emit_section(
            input,
            Section {
                action,
                device_instance_id: device,
                start_raw,
                exit_status,
                offset: lines[start_index].offset,
                length: end.saturating_sub(lines[start_index].offset),
            },
            config,
            &mut parsed,
        )?;
    }
    if parsed.artifacts.is_empty() {
        parsed.warnings.push(crate::model::Warning {
            code: "NO_SUPPORTED_SETUPAPI_DEVICE_SECTIONS".into(),
            message: "SetupAPI log parsed successfully but contained no bounded USB/Bluetooth device sections".into(),
        });
    }
    Ok(parsed)
}

fn emit_section(
    input: &InputMessage,
    section: Section,
    config: ParseConfig,
    parsed: &mut ParsedInput,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    attributes.insert("platform".into(), Value::String("windows".into()));
    attributes.insert(
        "connection_kind".into(),
        Value::String("setupapi_device_install".into()),
    );
    attributes.insert(
        "evidence_kind".into(),
        Value::String("setupapi_section".into()),
    );
    attributes.insert("install_action".into(), Value::String(section.action));
    attributes.insert(
        "device_instance_id".into(),
        Value::String(section.device_instance_id),
    );
    attributes.insert(
        "device_family".into(),
        Value::String(
            device_family(
                attributes["device_instance_id"]
                    .as_str()
                    .unwrap_or_default(),
            )
            .into(),
        ),
    );
    if let Some(value) = section.exit_status {
        attributes.insert("exit_status".into(), Value::String(value));
    }
    if let Some(value) = section.start_raw {
        attributes.insert(
            "timestamps".into(),
            json!({"setup_section_start":local_calendar_json(&value,"SetupAPI.dev.log Section start")}),
        );
        attributes.insert(
            "timestamp_scope".into(),
            Value::String(
                "SetupAPI local wall-clock time; timezone was not recorded and UTC is not invented"
                    .into(),
            ),
        );
    }
    attributes.insert(
        "field_provenance".into(),
        json!({
            "device_instance_id":{"format":"setupapi.dev.log","byteOffset":section.offset.to_string(),"byteLength":section.length.to_string()},
            "setup_section_start":{"format":"setupapi.dev.log","byteOffset":section.offset.to_string(),"byteLength":section.length.to_string()}
        }),
    );
    let mut prov = provenance(
        input,
        "windows-setupapi-device-log",
        format!("byte-range:{}+{}", section.offset, section.length),
        Some("setupapi-device-section/v1"),
    );
    prov.byte_offset = Some(section.offset);
    prov.byte_length = Some(section.length);
    parsed.push(
        &input.input_id,
        Artifact {
            artifact_type: "os.device_connection".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: prov,
            sensitivity: "private".into(),
        },
        config,
    )
}

fn parse_section_header(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let body = trimmed
        .strip_prefix(">>>  [")
        .or_else(|| trimmed.strip_prefix(">>> ["))?
        .trim_end_matches(']')
        .trim();
    let (action, device) = body.rsplit_once(" - ")?;
    let device = device.trim();
    (!action.is_empty() && !device.is_empty())
        .then(|| (action.trim().to_owned(), device.to_owned()))
}

fn supported_device_instance(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    upper.starts_with(r"USBSTOR\")
        || upper.starts_with(r"USB\VID_")
        || upper.starts_with(r"BTHENUM\")
        || upper.starts_with(r"BTHLEDEVICE\")
}

fn device_family(value: &str) -> &'static str {
    let upper = value.to_ascii_uppercase();
    if upper.starts_with(r"USBSTOR\") {
        "usb_mass_storage"
    } else if upper.starts_with(r"USB\") {
        "usb"
    } else {
        "bluetooth"
    }
}

fn decode_lines(bytes: &[u8]) -> Result<Vec<Line>, PluginError> {
    if bytes.starts_with(&[0xff, 0xfe]) {
        return decode_utf16_lines(&bytes[2..], true, 2);
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        return decode_utf16_lines(&bytes[2..], false, 2);
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b'\n' {
            continue;
        }
        let end = if index > start && bytes[index - 1] == b'\r' {
            index - 1
        } else {
            index
        };
        lines.push(Line {
            text: String::from_utf8_lossy(&bytes[start..end]).into_owned(),
            offset: start as u64,
            length: index.saturating_add(1).saturating_sub(start) as u64,
        });
        start = index + 1;
    }
    if start < bytes.len() {
        lines.push(Line {
            text: String::from_utf8_lossy(&bytes[start..]).into_owned(),
            offset: start as u64,
            length: bytes.len().saturating_sub(start) as u64,
        });
    }
    Ok(lines)
}

fn decode_utf16_lines(
    bytes: &[u8],
    little_endian: bool,
    bom_length: usize,
) -> Result<Vec<Line>, PluginError> {
    if bytes.len() % 2 != 0 {
        return Err(PluginError::Malformed(
            "odd-length UTF-16 SetupAPI log".into(),
        ));
    }
    let words = bytes
        .chunks_exact(2)
        .map(|chunk| {
            if little_endian {
                u16::from_le_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], chunk[1]])
            }
        })
        .collect::<Vec<_>>();
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (index, word) in words.iter().enumerate() {
        if *word != 0x000a {
            continue;
        }
        let end = if index > start && words[index - 1] == 0x000d {
            index - 1
        } else {
            index
        };
        lines.push(Line {
            text: String::from_utf16_lossy(&words[start..end]),
            offset: (bom_length + start * 2) as u64,
            length: ((index + 1 - start) * 2) as u64,
        });
        start = index + 1;
    }
    if start < words.len() {
        lines.push(Line {
            text: String::from_utf16_lossy(&words[start..]),
            offset: (bom_length + start * 2) as u64,
            length: ((words.len() - start) * 2) as u64,
        });
    }
    Ok(lines)
}

fn nonempty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn setupapi_section_is_bounded_and_timezone_safe() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("setupapi.dev.log");
        std::fs::write(&path, include_bytes!("../fixtures/setupapi.dev.log")).unwrap();
        let input = InputMessage {
            input_id: "setup".into(),
            object_id: None,
            staged_path: path,
            companions: vec![],
            metadata: Map::new(),
        };
        let parsed =
            parse_setupapi(&input, ParseConfig::default(), &AtomicBool::new(false)).unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        let artifact = &parsed.artifacts[0].artifact;
        assert_eq!(artifact.artifact_type, "os.device_connection");
        assert!(artifact.timestamp.is_none());
        assert_eq!(
            artifact.attributes["timestamps"]["setup_section_start"]["timezone"],
            "local-unknown"
        );
        assert!(
            artifact.attributes["timestamps"]["setup_section_start"]
                .get("normalizedUtc")
                .is_none()
        );
    }
}
