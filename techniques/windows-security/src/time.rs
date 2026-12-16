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

pub fn registry_filetime_json(raw: u64, hive: &str, key: &str) -> Value {
    timestamp_json(
        raw.to_string(),
        format!("{hive}\\{key} key last-write"),
        "windows-filetime",
        "100ns",
        "100ns",
        "UTC",
        filetime_to_rfc3339(raw),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_filetime_preserves_exact_decimal() {
        let value =
            registry_filetime_json(116_444_736_000_000_000, "SYSTEM", "ControlSet001\\Control");
        assert_eq!(value["raw"], "116444736000000000");
        assert_eq!(value["normalizedUtc"], "1970-01-01T00:00:00.000000000Z");
        assert_eq!(value["epoch"], "windows-filetime");
        assert_eq!(value["unit"], "100ns");
        assert_eq!(value["timezone"], "UTC");
    }

    #[test]
    fn invalid_filetime_is_lossless_but_not_normalized() {
        let value = registry_filetime_json(0, "SYSTEM", "fixture");
        assert_eq!(value["raw"], "0");
        assert!(value.get("normalizedUtc").is_none());
    }
}
