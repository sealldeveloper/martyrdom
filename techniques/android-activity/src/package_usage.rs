use crate::parser::{check_cancelled, emit_artifact, emit_warning};
use crate::time::normalize_epoch;
use crate::{
    Artifact, ArtifactSink, HARD_MAX_TEXT_BYTES, InputMessage, ParseConfig, ParseStats,
    PluginError, provenance,
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::{BufRead, BufReader},
    sync::atomic::AtomicBool,
};

pub fn parse_package_usage(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let md = fs::metadata(&input.staged_path)?;
    let limit = config.max_input_bytes.min(HARD_MAX_TEXT_BYTES);
    if md.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: md.len(),
            limit,
        });
    }
    let file = fs::File::open(&input.staged_path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line_buf = Vec::with_capacity(256);
    let header_bytes = reader.read_until(b'\n', &mut line_buf)?;
    let header_lossy = String::from_utf8_lossy(&line_buf[..header_bytes]);
    let header = header_lossy.trim();
    if header != "PACKAGE_USAGE__VERSION_1" {
        return Err(PluginError::UnsupportedInput(format!(
            "unsupported package usage header {header:?}"
        )));
    }
    let mut stats = ParseStats::default();
    let mut malformed = 0u64;
    let mut offset = 0usize;
    loop {
        line_buf.clear();
        let read = reader.read_until(b'\n', &mut line_buf)?;
        if read == 0 {
            break;
        }
        check_cancelled(cancelled)?;
        let line_lossy = String::from_utf8_lossy(&line_buf);
        let line = line_lossy.trim_end_matches(&['\r', '\n'][..]);
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 {
            malformed += 1;
            offset += 1;
            continue;
        }
        let package = fields[0];
        if package.len() > 1024 {
            malformed += 1;
            offset += 1;
            continue;
        }
        let mut timestamps = Vec::new();
        let mut newest: Option<(i64, String)> = None;
        for (slot, raw) in fields.iter().skip(1).take(32).enumerate() {
            let Ok(raw) = raw.parse::<i64>() else {
                continue;
            };
            if raw <= 0 {
                continue;
            }
            let utc = normalize_epoch(raw);
            if let Some(value) = utc.clone() {
                timestamps.push(json!({"slot":slot,"raw":raw,"utc":value}));
                if newest.as_ref().is_none_or(|(seen, _)| raw > *seen) {
                    newest = Some((raw, value));
                }
            } else {
                timestamps.push(json!({"slot":slot,"raw":raw}));
            }
        }
        if timestamps.is_empty() {
            offset += 1;
            continue;
        }
        let mut a = Map::new();
        a.insert("package_name".into(), Value::String(package.into()));
        a.insert("format_version".into(), Value::from(1));
        a.insert("usage_timestamps".into(), Value::Array(timestamps));
        a.insert("slot_semantics".into(),Value::String("Slots preserve PackageManager's version-1 ordering; numeric meanings vary by Android release and are intentionally not guessed".into()));
        if fields.len() > 33 {
            a.insert(
                "truncated_slot_count".into(),
                Value::from(fields.len() - 33),
            );
        }
        let timestamp = newest.map(|(_, v)| v);
        emit_artifact(
            Artifact {
                artifact_type: "mobile.application_usage".into(),
                category: "mobile".into(),
                timestamp,
                attributes: a,
                provenance: provenance(
                    input,
                    Some("package-usage.list"),
                    Some(Value::from((offset + 2) as u64)),
                    None,
                    Some(format!("/line/{}", offset + 2)),
                ),
                sensitivity: "normal".into(),
            },
            "mobile.application_usage",
            input,
            config,
            &mut stats,
            sink,
        )?;
        offset += 1;
    }
    if malformed > 0 {
        emit_warning(
            "MALFORMED_RECORD",
            format!("ignored {malformed} malformed package usage lines"),
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}
