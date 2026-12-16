use std::{fs, sync::atomic::AtomicBool};

use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, HARD_MAX_TEXT_BYTES, InputMessage, ParseConfig, ParseStats,
    PluginError,
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance,
    time::{add_timestamp, parse_decimal_or_hex_epoch},
};

pub fn parse_wifi_xml(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes = read_bounded(input, config)?;
    let mut reader = Reader::from_reader(bytes.as_slice());
    reader.config_mut().trim_text(true);
    let mut stats = ParseStats::default();
    let mut current: Option<Map<String, Value>> = None;
    let mut network_start = 0;
    let mut selected: Option<String> = None;
    let mut event_count = 0usize;
    loop {
        check_cancelled(cancelled)?;
        event_count += 1;
        if event_count > 1_000_000 {
            return Err(PluginError::MalformedXml("XML event limit exceeded".into()));
        }
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                let local = local_name(element.name().as_ref());
                if local.eq_ignore_ascii_case("Network") {
                    // The slice reader has consumed the raw tag plus '<' and '>',
                    // including any skipped indentation before the tag.
                    network_start = bytes.len() - reader.get_ref().len() - element.len() - 2;
                    current = Some(Map::new());
                }
                if current.is_some() {
                    selected = attribute_name(&reader, &element);
                    if let Some(attributes) = current.as_mut() {
                        for attribute in element.attributes().with_checks(false).flatten() {
                            let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
                            if key.eq_ignore_ascii_case("name") {
                                continue;
                            }
                            if let Ok(value) = attribute.decode_and_unescape_value(reader.decoder())
                            {
                                add_wifi_value(attributes, &key, &value);
                            }
                        }
                    }
                }
            }
            Ok(Event::Empty(element)) => {
                if let Some(attributes) = current.as_mut() {
                    if let Some(name) = attribute_name(&reader, &element) {
                        let value =
                            attribute_value(&reader, &element).unwrap_or_else(|| "true".to_owned());
                        add_wifi_value(attributes, &name, &value);
                    }
                }
            }
            Ok(Event::Text(text)) => {
                if let (Some(attributes), Some(name)) = (current.as_mut(), selected.as_deref()) {
                    if let Ok(value) = text.decode() {
                        if let Ok(value) = quick_xml::escape::unescape(&value) {
                            add_wifi_value(attributes, name, &value);
                        }
                    }
                }
            }
            Ok(Event::End(element)) => {
                let local = local_name(element.name().as_ref());
                if local.eq_ignore_ascii_case("Network") {
                    if let Some(attributes) = current.take() {
                        let end = bytes.len() - reader.get_ref().len();
                        emit_wifi(
                            attributes,
                            input,
                            config,
                            &mut stats,
                            sink,
                            "/Network",
                            Some(network_start..end),
                        )?;
                    }
                }
                selected = None;
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => {
                return Err(PluginError::MalformedXml(format!(
                    "byte {}: {error}",
                    reader.error_position()
                )));
            }
        }
    }
    if stats.artifacts == 0 {
        emit_warning(
            "PARTIAL_SCHEMA",
            "no WifiConfigStore Network entries were found",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

pub fn parse_wpa_supplicant(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes = read_bounded(input, config)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut stats = ParseStats::default();
    let mut current: Option<Map<String, Value>> = None;
    for line in text.lines() {
        check_cancelled(cancelled)?;
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with("network={") {
            current = Some(Map::new());
            continue;
        }
        if line == "}" {
            if let Some(attributes) = current.take() {
                emit_wifi(
                    attributes, input, config, &mut stats, sink, "/network", None,
                )?;
            }
            continue;
        }
        let Some(attributes) = current.as_mut() else {
            continue;
        };
        if let Some((key, value)) = line.split_once('=') {
            add_wifi_value(attributes, key.trim(), trim_quotes(value.trim()));
        }
    }
    if current.is_some() {
        emit_warning(
            "TRUNCATED_INPUT",
            "unterminated wpa_supplicant network block",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn emit_wifi(
    mut attributes: Map<String, Value>,
    input: &InputMessage,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
    pointer: &str,
    xml_span: Option<std::ops::Range<usize>>,
) -> Result<(), PluginError> {
    if !attributes.contains_key("ssid")
        && !attributes.contains_key("config_key")
        && !attributes.contains_key("bssid")
    {
        return Ok(());
    }
    let raw_time = ["last_connected_raw", "last_update_raw"]
        .iter()
        .find_map(|key| attributes.get(*key).and_then(Value::as_i64));
    let timestamp = add_timestamp(&mut attributes, "last_connected", raw_time);
    let mut source = provenance(
        input,
        Some("wifi_configuration"),
        None,
        None,
        Some(pointer.into()),
    );
    if let Some(span) = xml_span {
        source.byte_offset = Some(span.start as u64);
        source.byte_length = Some(span.len() as u64);
    }
    emit_artifact(
        Artifact {
            artifact_type: "network.wifi".into(),
            category: "network".into(),
            timestamp,
            attributes,
            provenance: source,
            sensitivity: "sensitive".into(),
        },
        "network.wifi",
        input,
        config,
        stats,
        sink,
    )
}

fn add_wifi_value(attributes: &mut Map<String, Value>, raw_key: &str, raw_value: &str) {
    let key = canonical_key(raw_key);
    let value = trim_quotes(raw_value.trim());
    if value.is_empty() {
        return;
    }
    if is_secret(&key) {
        attributes.insert("credential_material_redacted".into(), Value::Bool(true));
        let redacted = attributes
            .entry("redacted_fields")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(values) = redacted {
            if !values.iter().any(|item| item.as_str() == Some(&key)) {
                values.push(Value::String(key));
            }
        }
        return;
    }
    let output_key = match key.as_str() {
        "ssid" => "ssid",
        "bssid" => "bssid",
        "configkey" => "config_key",
        "keymgmt" | "allowedkeymanagement" => "key_management",
        "creatoruid" => "creator_uid",
        "lastupdateuid" => "last_update_uid",
        "status" => "status",
        "priority" => "priority",
        "haseverconnected" => "has_ever_connected",
        "hidden_ssid" | "hiddenssid" => "hidden_ssid",
        "disabled" => "disabled",
        "lastconnected" | "lastconnectedtime" => "last_connected_raw",
        "lastupdatetime" => "last_update_raw",
        "id_str" => "id_string",
        "fqdn" => "fqdn",
        "providerfriendlyname" => "provider_friendly_name",
        "identity" => "identity",
        _ => return,
    };
    let parsed = if matches!(
        output_key,
        "creator_uid" | "last_update_uid" | "priority" | "last_connected_raw" | "last_update_raw"
    ) {
        parse_decimal_or_hex_epoch(value)
            .map(Value::from)
            .unwrap_or_else(|| Value::String(truncate(value, 8_192)))
    } else if matches!(
        output_key,
        "has_ever_connected" | "hidden_ssid" | "disabled"
    ) {
        Value::Bool(value.eq_ignore_ascii_case("true") || value == "1")
    } else {
        Value::String(truncate(value, 65_536))
    };
    attributes.insert(output_key.into(), parsed);
}

fn canonical_key(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect::<String>()
        .to_ascii_lowercase()
}
fn is_secret(key: &str) -> bool {
    key.contains("presharedkey")
        || key == "psk"
        || key.contains("password")
        || key.contains("wepkey")
        || key.contains("privkey")
        || key.contains("clientcert")
}
fn trim_quotes(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}
fn local_name(value: &[u8]) -> String {
    String::from_utf8_lossy(value)
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_owned()
}
fn attribute_name(
    reader: &Reader<&[u8]>,
    element: &quick_xml::events::BytesStart<'_>,
) -> Option<String> {
    attribute(reader, element, b"name")
}
fn attribute_value(
    reader: &Reader<&[u8]>,
    element: &quick_xml::events::BytesStart<'_>,
) -> Option<String> {
    attribute(reader, element, b"value")
}
fn attribute(
    reader: &Reader<&[u8]>,
    element: &quick_xml::events::BytesStart<'_>,
    name: &[u8],
) -> Option<String> {
    element
        .attributes()
        .with_checks(false)
        .flatten()
        .find(|attribute| attribute.key.as_ref().eq_ignore_ascii_case(name))
        .and_then(|attribute| {
            attribute
                .decode_and_unescape_value(reader.decoder())
                .ok()
                .map(|value| value.into_owned())
        })
}
fn read_bounded(input: &InputMessage, config: ParseConfig) -> Result<Vec<u8>, PluginError> {
    let metadata = fs::metadata(&input.staged_path)?;
    let limit = config.max_input_bytes.min(HARD_MAX_TEXT_BYTES);
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    };
    Ok(fs::read(&input.staged_path)?)
}
fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        value.to_owned()
    } else {
        let mut end = max;
        while !value.is_char_boundary(end) {
            end -= 1
        }
        format!("{}…", &value[..end])
    }
}
