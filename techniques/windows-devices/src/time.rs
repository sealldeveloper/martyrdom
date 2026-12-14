use chrono::{Datelike, SecondsFormat, TimeZone, Utc};
use serde_json::{Map, Value};

const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;

pub fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 || raw == u64::MAX {
        return None;
    }
    let ticks = i128::from(raw) - FILETIME_UNIX_EPOCH;
    if ticks < 0 {
        return None;
    }
    let seconds = ticks / FILETIME_TICKS_PER_SECOND;
    let nanos = (ticks % FILETIME_TICKS_PER_SECOND) * 100;
    if seconds > i128::from(i64::MAX) {
        return None;
    }
    Utc.timestamp_opt(seconds as i64, nanos as u32)
        .single()
        .filter(|value| (1601..=9999).contains(&value.year()))
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

pub fn unix_seconds_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 || raw > i64::MAX as u64 {
        return None;
    }
    Utc.timestamp_opt(raw as i64, 0)
        .single()
        .filter(|value| (1970..=9999).contains(&value.year()))
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Secs, true))
}

pub fn timestamp_json(
    raw: impl Into<String>,
    source_field: impl Into<String>,
    epoch: &str,
    unit: &str,
    precision: &str,
    timezone: &str,
    normalized_utc: Option<String>,
) -> Value {
    let mut value = Map::new();
    value.insert("raw".into(), Value::String(raw.into()));
    value.insert("sourceField".into(), Value::String(source_field.into()));
    value.insert("epoch".into(), Value::String(epoch.into()));
    value.insert("unit".into(), Value::String(unit.into()));
    value.insert("precision".into(), Value::String(precision.into()));
    value.insert("timezone".into(), Value::String(timezone.into()));
    if let Some(normalized) = normalized_utc {
        value.insert("normalizedUtc".into(), Value::String(normalized));
    }
    Value::Object(value)
}

pub fn filetime_json(raw: u64, source_field: impl Into<String>) -> Value {
    timestamp_json(
        raw.to_string(),
        source_field,
        "windows-filetime",
        "100ns",
        "100ns",
        "UTC",
        filetime_to_rfc3339(raw),
    )
}

pub fn unix_seconds_json(raw: u64, source_field: impl Into<String>) -> Value {
    timestamp_json(
        raw.to_string(),
        source_field,
        "unix",
        "seconds",
        "seconds",
        "UTC",
        unix_seconds_to_rfc3339(raw),
    )
}

pub fn local_calendar_json(raw: &str, source_field: impl Into<String>) -> Value {
    let precision = if raw.contains('.') {
        "milliseconds"
    } else {
        "seconds"
    };
    timestamp_json(
        raw,
        source_field,
        "calendar",
        precision,
        precision,
        "local-unknown",
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_filetime_preserves_decimal_raw_value() {
        let value = filetime_json(116_444_736_000_000_000, "fixture");
        assert_eq!(value["raw"], "116444736000000000");
        assert_eq!(value["normalizedUtc"], "1970-01-01T00:00:00.000000000Z");
        assert_eq!(value["unit"], "100ns");
    }

    #[test]
    fn local_calendar_never_invents_utc() {
        let value = local_calendar_json("2024/01/02 03:04:05.006", "fixture");
        assert_eq!(value["timezone"], "local-unknown");
        assert!(value.get("normalizedUtc").is_none());
    }
}
