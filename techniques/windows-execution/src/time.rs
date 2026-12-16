use chrono::{DateTime, Datelike, SecondsFormat, TimeZone, Utc};
use serde_json::{Value, json};

const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;

pub fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 || raw == u64::MAX {
        return None;
    }
    let unix_ticks = i128::from(raw) - FILETIME_UNIX_EPOCH;
    if unix_ticks < 0 {
        return None;
    }
    let seconds = unix_ticks / FILETIME_TICKS_PER_SECOND;
    let nanos = (unix_ticks % FILETIME_TICKS_PER_SECOND) * 100;
    if seconds > i128::from(i64::MAX) {
        return None;
    }
    Utc.timestamp_opt(seconds as i64, nanos as u32)
        .single()
        .filter(|value| (1601..=9999).contains(&value.year()))
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

pub fn filetime_json(raw: u64, source: Value) -> Value {
    json!({
        "raw": raw.to_string(),
        "encoding": "windows-filetime",
        "normalized": filetime_to_rfc3339(raw),
        "source": source
    })
}

pub fn xml_time_json(raw: &str, source: Value) -> Value {
    let normalized = DateTime::parse_from_rfc3339(raw).ok().map(|value| {
        value
            .with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Nanos, true)
    });
    json!({
        "raw": raw,
        "encoding": "xml-dateTime",
        "normalized": normalized,
        "source": source
    })
}

pub fn primary_timestamp(value: &Value) -> Option<String> {
    value
        .get("normalized")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::filetime_to_rfc3339;

    #[test]
    fn canonical_filetime_conversion() {
        assert_eq!(
            filetime_to_rfc3339(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01T00:00:00.000000000Z")
        );
        assert_eq!(filetime_to_rfc3339(0), None);
    }
}
