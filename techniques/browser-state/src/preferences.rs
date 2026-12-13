use std::{
    collections::BTreeSet,
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    chromium_time::chromium_time_to_rfc3339,
    model::{browser_context, escape_pointer, provenance, value_as_i64},
    parser::{check_cancelled, emit_artifact, emit_warning},
};

const PERMISSION_TYPES: &[&str] = &[
    "ar",
    "automatic_downloads",
    "background_sync",
    "bluetooth_guard",
    "camera_pan_tilt_zoom",
    "captured_surface_control",
    "clipboard_read_write",
    "durable_storage",
    "file_system_read_guard",
    "file_system_write_guard",
    "geolocation",
    "hid_guard",
    "idle_detection",
    "local_fonts",
    "media_stream_camera",
    "media_stream_mic",
    "midi_sysex",
    "notifications",
    "payment_handler",
    "sensors",
    "serial_guard",
    "smart_card_readers",
    "storage_access",
    "usb_guard",
    "vr",
    "window_management",
];

const SITE_SETTING_TYPES: &[&str] = &[
    "ads",
    "anti_abuse",
    "auto_select_certificate",
    "cookies",
    "fedcm_active_session",
    "fedcm_idp_signin_status",
    "fullscreen",
    "images",
    "insecure_content",
    "javascript",
    "media_engagement",
    "mixed_script",
    "mouselock",
    "popups",
    "protected_media_identifier",
    "protocol_handler",
    "sound",
];

pub(crate) fn parse_preferences(
    input: &InputMessage,
    source_kind: &str,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let bytes = std::fs::read(&input.staged_path)?;
    let root: Value = serde_json::from_slice(&bytes)?;
    let mut stats = ParseStats::default();
    let mut ignored_types = BTreeSet::new();

    parse_exceptions(
        input,
        source_kind,
        &root,
        config,
        cancelled,
        sink,
        &mut stats,
        &mut ignored_types,
    )?;
    parse_defaults(
        input,
        source_kind,
        &root,
        config,
        cancelled,
        sink,
        &mut stats,
        &mut ignored_types,
    )?;
    parse_protocol_handlers(
        input,
        source_kind,
        &root,
        config,
        cancelled,
        sink,
        &mut stats,
    )?;

    if !ignored_types.is_empty() {
        emit_warning(
            "UNSUPPORTED_CONTENT_SETTING_TYPES",
            format!(
                "ignored {} non-allowlisted Chromium content-setting type(s): {}",
                ignored_types.len(),
                ignored_types.into_iter().collect::<Vec<_>>().join(", ")
            ),
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_exceptions(
    input: &InputMessage,
    source_kind: &str,
    root: &Value,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    ignored_types: &mut BTreeSet<String>,
) -> Result<(), PluginError> {
    let Some(types) = root
        .pointer("/profile/content_settings/exceptions")
        .and_then(Value::as_object)
    else {
        return Ok(());
    };

    for (content_type, entries) in types {
        check_cancelled(cancelled)?;
        let Some(artifact_type) = artifact_type_for(content_type) else {
            ignored_types.insert(content_type.clone());
            continue;
        };
        let Some(entries) = entries.as_object() else {
            continue;
        };
        for (pattern_pair, record) in entries {
            check_cancelled(cancelled)?;
            let Some(setting) = record_setting(record) else {
                continue;
            };
            let (primary_pattern, secondary_pattern) = split_pattern_pair(pattern_pair);
            let pointer = format!(
                "/profile/content_settings/exceptions/{}/{}",
                escape_pointer(content_type),
                escape_pointer(pattern_pair)
            );
            let mut attributes = browser_context(input);
            attributes.insert(
                "name".into(),
                Value::String(format!("{content_type}: {primary_pattern}")),
            );
            attributes.insert("value".into(), Value::String(setting_label(&setting)));
            attributes.insert("record_kind".into(), Value::String("exception".into()));
            attributes.insert("content_type".into(), Value::String(content_type.clone()));
            attributes.insert(
                "primary_pattern".into(),
                Value::String(primary_pattern.to_owned()),
            );
            if let Some(secondary_pattern) = secondary_pattern {
                attributes.insert(
                    "secondary_pattern".into(),
                    Value::String(secondary_pattern.to_owned()),
                );
            }
            attributes.insert("setting".into(), setting.clone());
            attributes.insert(
                "setting_label".into(),
                Value::String(setting_label(&setting)),
            );
            if let Some(domain) = pattern_domain(primary_pattern) {
                attributes.insert("domain".into(), Value::String(domain));
            }

            let last_modified = record.get("last_modified").and_then(value_as_i64);
            if let Some(raw) = last_modified {
                attributes.insert("raw_last_modified_chromium".into(), Value::from(raw));
            }
            if let Some(raw) = record.get("expiration").and_then(value_as_i64) {
                attributes.insert("raw_expiration_chromium".into(), Value::from(raw));
                if let Some(normalized) = chromium_time_to_rfc3339(raw) {
                    attributes.insert("expiration".into(), Value::String(normalized));
                }
            }
            copy_bool(record, &mut attributes, "incognito");
            copy_string(record, &mut attributes, "source");

            emit_artifact(
                Artifact {
                    artifact_type: artifact_type.into(),
                    category: "configuration".into(),
                    timestamp: last_modified.and_then(chromium_time_to_rfc3339),
                    attributes,
                    provenance: provenance(input, source_kind, pointer),
                    sensitivity: "private".into(),
                },
                artifact_type,
                config,
                stats,
                sink,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_defaults(
    input: &InputMessage,
    source_kind: &str,
    root: &Value,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    ignored_types: &mut BTreeSet<String>,
) -> Result<(), PluginError> {
    for base_pointer in [
        "/profile/default_content_setting_values",
        "/profile/default_content_settings",
    ] {
        let Some(defaults) = root.pointer(base_pointer).and_then(Value::as_object) else {
            continue;
        };
        for (content_type, setting) in defaults {
            check_cancelled(cancelled)?;
            let Some(artifact_type) = artifact_type_for(content_type) else {
                ignored_types.insert(content_type.clone());
                continue;
            };
            if !is_scalar(setting) {
                continue;
            }
            let pointer = format!("{base_pointer}/{}", escape_pointer(content_type));
            let mut attributes = browser_context(input);
            attributes.insert(
                "name".into(),
                Value::String(format!("Default {content_type}")),
            );
            attributes.insert("value".into(), Value::String(setting_label(setting)));
            attributes.insert("record_kind".into(), Value::String("default".into()));
            attributes.insert("content_type".into(), Value::String(content_type.clone()));
            attributes.insert("setting".into(), setting.clone());
            attributes.insert(
                "setting_label".into(),
                Value::String(setting_label(setting)),
            );
            emit_artifact(
                Artifact {
                    artifact_type: artifact_type.into(),
                    category: "configuration".into(),
                    timestamp: None,
                    attributes,
                    provenance: provenance(input, source_kind, pointer),
                    sensitivity: "private".into(),
                },
                artifact_type,
                config,
                stats,
                sink,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_protocol_handlers(
    input: &InputMessage,
    source_kind: &str,
    root: &Value,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let Some(handlers) = root
        .pointer("/custom_handlers/registered_protocol_handlers")
        .and_then(Value::as_array)
    else {
        return Ok(());
    };
    for (index, handler) in handlers.iter().enumerate() {
        check_cancelled(cancelled)?;
        let Some(protocol) = handler.get("protocol").and_then(Value::as_str) else {
            continue;
        };
        let Some(url) = handler.get("url").and_then(Value::as_str) else {
            continue;
        };
        let mut attributes = browser_context(input);
        attributes.insert(
            "name".into(),
            Value::String(format!("Protocol handler: {protocol}")),
        );
        attributes.insert("value".into(), Value::String(protocol.to_owned()));
        attributes.insert(
            "record_kind".into(),
            Value::String("protocol_handler".into()),
        );
        attributes.insert(
            "content_type".into(),
            Value::String("protocol_handler".into()),
        );
        attributes.insert("protocol".into(), Value::String(protocol.to_owned()));
        attributes.insert("handler_url".into(), Value::String(redact_url(url)));
        copy_bool(handler, &mut attributes, "default");
        emit_artifact(
            Artifact {
                artifact_type: "web.site_setting".into(),
                category: "configuration".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    input,
                    source_kind,
                    format!("/custom_handlers/registered_protocol_handlers/{index}"),
                ),
                sensitivity: "private".into(),
            },
            "web.site_setting",
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn artifact_type_for(content_type: &str) -> Option<&'static str> {
    if PERMISSION_TYPES.contains(&content_type) {
        Some("web.permission")
    } else if SITE_SETTING_TYPES.contains(&content_type) {
        Some("web.site_setting")
    } else {
        None
    }
}

fn record_setting(record: &Value) -> Option<Value> {
    match record {
        Value::Object(object) => object
            .get("setting")
            .filter(|value| is_scalar(value))
            .cloned(),
        value if is_scalar(value) => Some(value.clone()),
        _ => None,
    }
}

fn split_pattern_pair(value: &str) -> (&str, Option<&str>) {
    value
        .split_once(',')
        .map_or((value, None), |(first, second)| (first, Some(second)))
}

fn setting_label(value: &Value) -> String {
    match value {
        Value::Number(number) => match number.as_i64() {
            Some(0) => "default".into(),
            Some(1) => "allow".into(),
            Some(2) => "block".into(),
            Some(3) => "ask".into(),
            Some(4) => "session_only".into(),
            Some(5) => "detect_important_content".into(),
            _ => number.to_string(),
        },
        Value::String(value) => value.clone(),
        Value::Bool(value) => value.to_string(),
        Value::Null => "null".into(),
        _ => "unsupported".into(),
    }
}

fn pattern_domain(pattern: &str) -> Option<String> {
    if pattern == "*" || pattern.starts_with('<') {
        return None;
    }
    let remainder = pattern
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(pattern)
        .trim_start_matches("[*.]")
        .trim_start_matches("*.");
    let authority = remainder.split(['/', '?', '#']).next()?;
    let host = authority
        .rsplit('@')
        .next()?
        .trim_matches(['[', ']'])
        .split(':')
        .next()?
        .trim();
    (!host.is_empty()
        && host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-'))
    .then(|| host.to_owned())
}

fn redact_url(url: &str) -> String {
    let mut value = url.split('#').next().unwrap_or(url).to_owned();
    if let Some((head, _query)) = value.split_once('?') {
        value = format!("{head}?[redacted]");
    }
    if let Some(scheme_end) = value.find("://") {
        let authority_start = scheme_end + 3;
        let authority_end = value[authority_start..]
            .find('/')
            .map(|offset| authority_start + offset)
            .unwrap_or(value.len());
        if let Some(at_offset) = value[authority_start..authority_end].rfind('@') {
            let at = authority_start + at_offset;
            value.replace_range(authority_start..at, "[redacted]");
        }
    }
    value.chars().take(4_096).collect()
}

fn copy_bool(source: &Value, target: &mut Map<String, Value>, key: &str) {
    if let Some(value) = source.get(key).and_then(Value::as_bool) {
        target.insert(key.into(), Value::Bool(value));
    }
}

fn copy_string(source: &Value, target: &mut Map<String, Value>, key: &str) {
    if let Some(value) = source.get(key).and_then(Value::as_str) {
        target.insert(key.into(), Value::String(value.chars().take(256).collect()));
    }
}

fn is_scalar(value: &Value) -> bool {
    matches!(
        value,
        Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null
    )
}

#[cfg(test)]
mod tests {
    use super::{pattern_domain, redact_url, setting_label};
    use serde_json::json;

    #[test]
    fn maps_settings_and_pattern_domains() {
        assert_eq!(setting_label(&json!(1)), "allow");
        assert_eq!(setting_label(&json!(2)), "block");
        assert_eq!(
            pattern_domain("https://[*.]example.test:443"),
            Some("example.test".into())
        );
        assert_eq!(pattern_domain("<all_urls>"), None);
    }

    #[test]
    fn redacts_url_credentials_query_and_fragment() {
        assert_eq!(
            redact_url("https://user:secret@example.test/open?token=secret#frag"),
            "https://[redacted]@example.test/open?[redacted]"
        );
    }
}
