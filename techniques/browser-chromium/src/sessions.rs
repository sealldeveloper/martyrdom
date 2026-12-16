use std::{
    collections::HashMap,
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::{Value, json};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{HARD_MAX_SESSION_BYTES, browser_context, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    timestamp::{Encoding, add_timestamp},
};

pub(crate) fn parse_session(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let size = std::fs::metadata(&input.staged_path)?.len();
    if size > HARD_MAX_SESSION_BYTES {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: HARD_MAX_SESSION_BYTES,
        });
    }
    let bytes = std::fs::read(&input.staged_path)?;
    let mut stats = ParseStats::default();
    if bytes.len() < 8 || &bytes[..4] != b"SNSS" {
        emit_warning(
            "UNSUPPORTED_SESSION_FORMAT",
            "session file did not have an SNSS header; no records were emitted",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }
    let version = i32::from_le_bytes(bytes[4..8].try_into().expect("fixed four-byte slice"));
    if version != snss::SUPPORTED_VERSION {
        emit_warning(
            "UNSUPPORTED_SESSION_VERSION",
            format!(
                "SNSS version {version} is not safely supported (only version {} is); no records were emitted",
                snss::SUPPORTED_VERSION
            ),
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }
    let stream = match snss::read_records(&bytes[..]) {
        Ok(stream) => stream,
        Err(error) => {
            emit_warning(
                "CORRUPT_SESSION_STREAM",
                format!("SNSS record decoding failed: {error}"),
                &mut stats,
                sink,
            )?;
            return Ok(stats);
        }
    };
    check_cancelled(cancelled)?;
    let basename = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| input.staged_path.file_name().and_then(|name| name.to_str()))
        .unwrap_or_default();
    let dialect = if basename.to_ascii_lowercase().contains("tabs") {
        snss::Dialect::Tabs
    } else {
        snss::Dialect::Session
    };
    let replayed = snss::replay(&stream, dialect);
    let raw_window_activity = raw_window_activity(&stream, dialect);
    let context = browser_context(input);

    for window in &replayed.windows {
        check_cancelled(cancelled)?;
        for (tab_order, tab) in window.tabs.iter().enumerate() {
            check_cancelled(cancelled)?;
            let Some(navigation) = tab.history.get(tab.current) else {
                continue;
            };
            let mut attributes = context.clone();
            attributes.insert("url".into(), Value::String(navigation.url.clone()));
            attributes.insert("title".into(), Value::String(navigation.title.clone()));
            attributes.insert("tab_id".into(), Value::from(tab.id));
            attributes.insert("window_id".into(), Value::from(window.id));
            attributes.insert("pinned".into(), Value::Bool(tab.pinned));
            attributes.insert("navigation_index".into(), Value::from(navigation.index));
            attributes.insert("current_history_position".into(), Value::from(tab.current));
            attributes.insert("history_length".into(), Value::from(tab.history.len()));
            attributes.insert("tab_order".into(), Value::from(tab_order));
            attributes.insert(
                "navigation_history".into(),
                Value::Array(
                    tab.history
                        .iter()
                        .map(|entry| {
                            json!({
                                "index": entry.index,
                                "url": entry.url,
                                "title": entry.title,
                                "current": entry.index == navigation.index,
                            })
                        })
                        .collect(),
                ),
            );
            let timestamp = raw_window_activity
                .get(&window.id)
                .and_then(|(active_tab_id, raw)| {
                    attributes.insert("last_active_tab_id".into(), Value::from(*active_tab_id));
                    attributes.insert(
                        "last_active_scope".into(),
                        Value::String("window maximum".into()),
                    );
                    add_timestamp(
                        &mut attributes,
                        "last_active",
                        raw.to_string(),
                        format!("SNSS command 21 for tab {active_tab_id} payload.last_active_time"),
                        Encoding::WebkitMicroseconds,
                        Some("raw_last_active_time"),
                    )
                });
            attributes.insert("session_version".into(), Value::from(version));
            attributes.insert(
                "session_dialect".into(),
                Value::String(
                    if basename.to_ascii_lowercase().contains("tabs") {
                        "tabs"
                    } else {
                        "session"
                    }
                    .into(),
                ),
            );
            emit_artifact(
                Artifact {
                    artifact_type: "web.session".into(),
                    category: "data".into(),
                    timestamp: timestamp.clone(),
                    attributes,
                    provenance: provenance(
                        input,
                        Some("SNSS"),
                        Some(json!({
                            "window_id": window.id,
                            "tab_id": tab.id,
                            "navigation_index": navigation.index,
                        })),
                        Some(i64::from(version)),
                        None,
                    ),
                    sensitivity: "private".into(),
                },
                "SNSS",
                config,
                &mut stats,
                sink,
            )?;
            maybe_progress(&stats, config, "Parsing Chromium session state", sink)?;
        }
    }
    if stats.artifacts == 0 {
        emit_warning(
            "NO_SUPPORTED_SESSION_RECORDS",
            "SNSS container was valid but had no supported current-navigation records",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn raw_window_activity(
    stream: &snss::RecordStream,
    dialect: snss::Dialect,
) -> HashMap<i32, (i32, i64)> {
    if dialect != snss::Dialect::Session {
        return HashMap::new();
    }
    let mut tab_windows = HashMap::new();
    let mut tab_activity = HashMap::new();
    for record in &stream.records {
        if record.id == 0 && record.payload.len() >= 8 {
            let window = i32::from_le_bytes(record.payload[0..4].try_into().expect("four bytes"));
            let tab = i32::from_le_bytes(record.payload[4..8].try_into().expect("four bytes"));
            tab_windows.insert(tab, window);
        } else if record.id == 21 && record.payload.len() >= 16 {
            let tab = i32::from_le_bytes(record.payload[0..4].try_into().expect("four bytes"));
            let raw = i64::from_le_bytes(record.payload[8..16].try_into().expect("eight bytes"));
            tab_activity.insert(tab, raw);
        }
    }
    let mut windows: HashMap<i32, (i32, i64)> = HashMap::new();
    for (tab, raw) in tab_activity {
        let window = tab_windows.get(&tab).copied().unwrap_or(0);
        windows
            .entry(window)
            .and_modify(|current| {
                if raw > current.1 {
                    *current = (tab, raw);
                }
            })
            .or_insert((tab, raw));
    }
    windows
}
