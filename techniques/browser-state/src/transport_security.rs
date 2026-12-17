use std::{
    fs::File,
    io::BufReader,
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::Value;

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    chromium_time::unix_seconds_to_rfc3339,
    model::{browser_context, provenance},
    parser::{check_cancelled, emit_artifact},
};

pub(crate) fn parse_transport_security(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let reader = BufReader::with_capacity(64 * 1024, File::open(&input.staged_path)?);
    let root: Value = serde_json::from_reader(reader)?;
    let version = root.get("version").and_then(numeric_i64);
    let mut stats = ParseStats::default();
    let Some(entries) = root.get("sts").and_then(Value::as_array) else {
        return Ok(stats);
    };
    let base_context = browser_context(input);

    for (index, entry) in entries.iter().enumerate() {
        check_cancelled(cancelled)?;
        let Some(host_hash) = entry.get("host").and_then(Value::as_str) else {
            continue;
        };
        let mut attributes = base_context.clone();
        attributes.insert(
            "name".into(),
            Value::String(format!("HSTS policy: {host_hash}")),
        );
        attributes.insert("value".into(), Value::String(host_hash.to_owned()));
        attributes.insert("record_kind".into(), Value::String("hsts".into()));
        attributes.insert("policy_kind".into(), Value::String("sts".into()));
        attributes.insert("host_hash".into(), Value::String(host_hash.to_owned()));
        attributes.insert("host_is_hashed".into(), Value::Bool(true));
        if let Some(version) = version {
            attributes.insert("state_version".into(), Value::from(version));
        }
        if let Some(mode) = entry.get("mode").and_then(Value::as_str) {
            attributes.insert(
                "mode".into(),
                Value::String(mode.chars().take(128).collect()),
            );
        }
        if let Some(value) = entry.get("sts_include_subdomains").and_then(Value::as_bool) {
            attributes.insert("include_subdomains".into(), Value::Bool(value));
        }
        if let Some(raw) = entry.get("expiry").and_then(numeric_i64) {
            attributes.insert("raw_expiry_unix_seconds".into(), Value::from(raw));
            if let Some(expiry) = unix_seconds_to_rfc3339(raw) {
                attributes.insert("expiry".into(), Value::String(expiry));
            }
        }
        emit_artifact(
            Artifact {
                artifact_type: "web.transport_security".into(),
                category: "configuration".into(),
                // Expiry is policy state, not an observed event time. Keep it in attributes.
                timestamp: None,
                attributes,
                provenance: provenance(input, "TransportSecurity", format!("/sts/{index}")),
                sensitivity: "private".into(),
            },
            "web.transport_security",
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn numeric_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|value| value as i64)),
        Value::String(value) => value.parse::<f64>().ok().map(|value| value as i64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::numeric_i64;
    use serde_json::json;

    #[test]
    fn accepts_integer_and_legacy_float_expiry() {
        assert_eq!(numeric_i64(&json!(1730000000)), Some(1_730_000_000));
        assert_eq!(numeric_i64(&json!(1730000000.0)), Some(1_730_000_000));
        assert_eq!(numeric_i64(&json!("1730000000")), Some(1_730_000_000));
    }
}
