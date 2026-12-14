use crate::{Context, Error, emit};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

fn event(text: &str) -> Option<&'static str> {
    let lower = text.trim().to_ascii_lowercase();
    let text = lower
        .trim_start_matches("[main] ")
        .trim_start_matches("[renderer] ");
    for (kind, markers) in [
        (
            "launch",
            &[
                "app started",
                "app starting",
                "starting app",
                "app launch",
                "app-start",
                "startup",
                "launching app",
            ][..],
        ),
        (
            "ready",
            &["app ready", "app is ready", "app-ready", "ready-to-show"],
        ),
        (
            "load_started",
            &[
                "did-start-loading",
                "did-start-navigation",
                "loading",
                "loadurl",
                "load started",
            ],
        ),
        (
            "load_finished",
            &[
                "did-finish-load",
                "did-stop-loading",
                "load complete",
                "finished loading",
                "window loaded",
                "app loaded",
                "dom-ready",
            ],
        ),
        (
            "load_failed",
            &["did-fail-load", "failed to load", "load failed"],
        ),
        (
            "shutdown",
            &[
                "app quit",
                "before-quit",
                "will-quit",
                "shutting down",
                "shutdown",
            ],
        ),
    ] {
        if markers.iter().any(|marker| {
            text.strip_prefix(marker)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ':', '(', '.', ',']))
        }) {
            return Some(kind);
        }
    }
    None
}
fn level(s: &str) -> Option<&'static str> {
    match s.to_ascii_lowercase().as_str() {
        "10" | "trace" => Some("trace"),
        "20" | "debug" => Some("debug"),
        "30" | "info" => Some("info"),
        "40" | "warn" | "warning" => Some("warn"),
        "50" | "error" => Some("error"),
        "60" | "fatal" => Some("fatal"),
        _ => None,
    }
}
fn timestamp(s: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.with_timezone(&Utc).to_rfc3339())
}
struct Entry {
    event: &'static str,
    level: Option<&'static str>,
    timestamp: Option<String>,
}
fn entry(line: &str) -> Option<Entry> {
    let mut text = line.trim();
    if text.starts_with('{') {
        let v: Value = serde_json::from_str(text).ok()?;
        let message = v
            .get("event")
            .or_else(|| v.get("msg"))
            .or_else(|| v.get("message"))?
            .as_str()?;
        let time = v.get("time").or_else(|| v.get("timestamp"));
        return Some(Entry {
            event: event(message)?,
            level: v
                .get("level")
                .and_then(|l| level(l.as_str().unwrap_or(&l.to_string()))),
            timestamp: time.and_then(|v| timestamp(v.as_str()?)),
        });
    }
    let mut time = None;
    let mut severity = None;
    for _ in 0..3 {
        let Some((token, tail)) = text
            .strip_prefix('[')
            .and_then(|s| s.split_once(']'))
            .or_else(|| text.split_once(char::is_whitespace))
        else {
            break;
        };
        if let Some(l) = level(token.trim_end_matches(':')) {
            severity = Some(l);
        } else if let Some(t) = timestamp(token) {
            time = Some(t);
        } else if chrono::NaiveDateTime::parse_from_str(token, "%Y-%m-%d %H:%M:%S%.f").is_err() {
            break;
        }
        text = tail.trim_start_matches([' ', ':', '-', '\t']);
    }
    Some(Entry {
        event: event(text)?,
        level: severity,
        timestamp: time,
    })
}

pub fn parse(c: &mut Context, app: &str, bytes: &[u8]) -> Result<(), Error> {
    for (i, line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
        c.record()?;
        if line.len() > 65536 || line.contains(&0) {
            continue;
        }
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let Some(e) = entry(line) else { continue };
        let mut fields = json!({"event":e.event,"line_number":i+1});
        if let Some(l) = e.level {
            fields["level"] = json!(l);
        }
        emit(
            c,
            app,
            "app.log_event",
            &format!("line:{}", i + 1),
            fields,
            e.timestamp,
        )?;
    }
    if c.stats.artifacts == 0 {
        c.warn(
            "NO_LOG_EVENTS",
            "No supported readable lifecycle markers found.",
        )?;
    }
    Ok(())
}
