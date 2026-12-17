use std::{
    fs::File,
    io::BufReader,
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    chromium_time::chromium_time_to_rfc3339,
    model::{browser_context, escape_pointer, provenance, value_as_i64},
    parser::{check_cancelled, emit_artifact, emit_warning},
};

const MAX_ALTERNATIVE_SERVICES_PER_SERVER: usize = 128;

pub(crate) fn parse_network_state(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let reader = BufReader::with_capacity(64 * 1024, File::open(&input.staged_path)?);
    let root: Value = serde_json::from_reader(reader)?;
    let mut stats = ParseStats::default();
    let Some(properties) = root.pointer("/net/http_server_properties") else {
        return Ok(stats);
    };
    let version = properties.get("version").and_then(value_as_i64);
    let Some(servers) = properties.get("servers") else {
        return Ok(stats);
    };
    let base_context = browser_context(input);

    match servers {
        Value::Array(entries) => {
            for (index, entry) in entries.iter().enumerate() {
                check_cancelled(cancelled)?;
                let Some(server) = entry.get("server").and_then(Value::as_str) else {
                    continue;
                };
                emit_server(
                    input,
                    &base_context,
                    server,
                    entry,
                    version,
                    format!("/net/http_server_properties/servers/{index}"),
                    config,
                    &mut stats,
                    sink,
                )?;
            }
        }
        Value::Object(entries) => {
            for (server, entry) in entries {
                check_cancelled(cancelled)?;
                if !entry.is_object() {
                    continue;
                }
                emit_server(
                    input,
                    &base_context,
                    server,
                    entry,
                    version,
                    format!(
                        "/net/http_server_properties/servers/{}",
                        escape_pointer(server)
                    ),
                    config,
                    &mut stats,
                    sink,
                )?;
            }
        }
        _ => {
            emit_warning(
                "UNSUPPORTED_NETWORK_STATE_SHAPE",
                "Network Persistent State has an unsupported servers representation",
                &mut stats,
                sink,
            )?;
        }
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn emit_server(
    input: &InputMessage,
    base_context: &Map<String, Value>,
    raw_server: &str,
    entry: &Value,
    version: Option<i64>,
    pointer: String,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let server = sanitize_origin(raw_server);
    let mut attributes = base_context.clone();
    attributes.insert(
        "name".into(),
        Value::String(format!("Network state: {server}")),
    );
    attributes.insert("value".into(), Value::String(server.clone()));
    attributes.insert("server".into(), Value::String(server.clone()));
    attributes.insert("record_kind".into(), Value::String("http_server".into()));
    if server.contains("://") {
        attributes.insert("url".into(), Value::String(server.clone()));
    }
    if let Some(host) = origin_host(&server) {
        attributes.insert("domain".into(), Value::String(host));
    }
    if let Some(version) = version {
        attributes.insert("state_version".into(), Value::from(version));
    }
    copy_bool(entry, &mut attributes, "supports_spdy");
    copy_bool(entry, &mut attributes, "supports_quic");
    if let Some(srtt) = entry.pointer("/network_stats/srtt").and_then(Value::as_i64) {
        attributes.insert("smoothed_rtt_us".into(), Value::from(srtt));
    }

    if let Some(alternatives) = entry.get("alternative_service").and_then(Value::as_array) {
        let sanitized = alternatives
            .iter()
            .take(MAX_ALTERNATIVE_SERVICES_PER_SERVER)
            .filter_map(sanitize_alternative_service)
            .collect::<Vec<_>>();
        if !sanitized.is_empty() {
            attributes.insert("alternative_services".into(), Value::Array(sanitized));
            attributes.insert(
                "alternative_service_count".into(),
                Value::from(alternatives.len() as u64),
            );
        }
    }

    emit_artifact(
        Artifact {
            artifact_type: "web.network_state".into(),
            category: "configuration".into(),
            timestamp: None,
            attributes,
            provenance: provenance(input, "Network Persistent State", pointer),
            sensitivity: "private".into(),
        },
        "web.network_state",
        config,
        stats,
        sink,
    )
}

fn sanitize_alternative_service(value: &Value) -> Option<Value> {
    let object = value.as_object()?;
    let mut output = Map::new();
    for source_key in ["protocol_str", "protocol"] {
        if let Some(protocol) = object.get(source_key).and_then(Value::as_str) {
            output.insert(
                "protocol".into(),
                Value::String(protocol.chars().take(64).collect()),
            );
            break;
        }
    }
    if let Some(host) = object.get("host").and_then(Value::as_str) {
        output.insert(
            "host".into(),
            Value::String(host.chars().take(1_024).collect()),
        );
    }
    if let Some(port) = object.get("port").and_then(Value::as_u64) {
        if port <= u16::MAX.into() {
            output.insert("port".into(), Value::from(port));
        }
    }
    if let Some(raw) = object.get("expiration").and_then(value_as_i64) {
        output.insert("raw_expiration_chromium".into(), Value::from(raw));
        if let Some(expiration) = chromium_time_to_rfc3339(raw) {
            output.insert("expiration".into(), Value::String(expiration));
        }
    }
    if let Some(alpns) = object.get("advertised_alpns").and_then(Value::as_array) {
        let values = alpns
            .iter()
            .filter_map(Value::as_str)
            .take(32)
            .map(|value| Value::String(value.chars().take(64).collect()))
            .collect::<Vec<_>>();
        if !values.is_empty() {
            output.insert("advertised_alpns".into(), Value::Array(values));
        }
    }
    (!output.is_empty()).then_some(Value::Object(output))
}

fn sanitize_origin(value: &str) -> String {
    let without_fragment = value.split('#').next().unwrap_or(value);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let mut output = without_query.to_owned();
    if let Some(scheme_end) = output.find("://") {
        let authority_start = scheme_end + 3;
        let authority_end = output[authority_start..]
            .find('/')
            .map(|offset| authority_start + offset)
            .unwrap_or(output.len());
        if let Some(at_offset) = output[authority_start..authority_end].rfind('@') {
            let at = authority_start + at_offset;
            output.replace_range(authority_start..at, "[redacted]");
        }
    }
    output.chars().take(4_096).collect()
}

fn origin_host(value: &str) -> Option<String> {
    let remainder = value
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(value);
    let authority = remainder.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_owned())
}

fn copy_bool(source: &Value, target: &mut Map<String, Value>, key: &str) {
    if let Some(value) = source.get(key).and_then(Value::as_bool) {
        target.insert(key.into(), Value::Bool(value));
    }
}

#[cfg(test)]
mod tests {
    use super::{origin_host, sanitize_origin};

    #[test]
    fn sanitizes_network_origins() {
        assert_eq!(
            sanitize_origin("https://user:secret@example.test:443/path?token=bad#frag"),
            "https://[redacted]@example.test:443/path"
        );
        assert_eq!(
            origin_host("https://example.test:443"),
            Some("example.test".into())
        );
    }
}
