use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TimestampEvidence {
    pub raw: String,
    pub source_field: String,
    pub epoch: String,
    pub unit: String,
    pub precision: String,
    pub timezone: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_utc: Option<String>,
}

pub fn raw_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        Value::String(value) => Some(value.clone()),
        Value::Array(_) | Value::Object(_) => serde_json::to_string(value).ok(),
    }
}

pub fn timeline_timestamp(value: &Value, field: &str) -> Option<TimestampEvidence> {
    let raw = raw_string(value)?;
    if let Some(integer) = value.as_i64().or_else(|| raw.parse::<i64>().ok()) {
        return unix_timestamp(raw, field, integer, "seconds", "seconds");
    }
    parse_text_timestamp(raw, field)
}

pub fn srum_timestamp(value: &Value, field: &str) -> Option<TimestampEvidence> {
    let raw = raw_string(value)?;
    if let Some(integer) = value.as_i64().or_else(|| raw.parse::<i64>().ok()) {
        let magnitude = i128::from(integer).abs();
        if magnitude >= 1_000_000_000_000_000_000 {
            return unix_timestamp(raw, field, integer, "nanoseconds", "nanoseconds");
        }
        if magnitude >= 100_000_000_000_000_000 {
            return filetime_timestamp(raw, field, integer);
        }
        if magnitude >= 1_000_000_000_000_000 {
            return unix_timestamp(raw, field, integer, "microseconds", "microseconds");
        }
        if magnitude >= 1_000_000_000_000 {
            return unix_timestamp(raw, field, integer, "milliseconds", "milliseconds");
        }
        return unix_timestamp(raw, field, integer, "seconds", "seconds");
    }
    parse_text_timestamp(raw, field)
}

fn unix_timestamp(
    raw: String,
    field: &str,
    value: i64,
    unit: &str,
    precision: &str,
) -> Option<TimestampEvidence> {
    let (seconds, nanos) = match unit {
        "nanoseconds" => (
            value.div_euclid(1_000_000_000),
            value.rem_euclid(1_000_000_000) as u32,
        ),
        "microseconds" => (
            value.div_euclid(1_000_000),
            (value.rem_euclid(1_000_000) * 1_000) as u32,
        ),
        "milliseconds" => (
            value.div_euclid(1_000),
            (value.rem_euclid(1_000) * 1_000_000) as u32,
        ),
        _ => (value, 0),
    };
    let normalized_utc = DateTime::<Utc>::from_timestamp(seconds, nanos).map(format_utc);
    Some(TimestampEvidence {
        raw,
        source_field: field.into(),
        epoch: "unix".into(),
        unit: unit.into(),
        precision: precision.into(),
        timezone: "UTC".into(),
        normalized_utc,
    })
}

fn filetime_timestamp(raw: String, field: &str, ticks: i64) -> Option<TimestampEvidence> {
    const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
    let ticks = i128::from(ticks);
    let seconds_since_1601 = ticks.div_euclid(10_000_000);
    let subsecond_ticks = ticks.rem_euclid(10_000_000);
    let unix_seconds = seconds_since_1601 - FILETIME_UNIX_OFFSET_SECONDS;
    let normalized_utc = i64::try_from(unix_seconds)
        .ok()
        .and_then(|seconds| {
            DateTime::<Utc>::from_timestamp(seconds, (subsecond_ticks * 100) as u32)
        })
        .map(format_utc);
    Some(TimestampEvidence {
        raw,
        source_field: field.into(),
        epoch: "windows_filetime".into(),
        unit: "100ns".into(),
        precision: "100ns".into(),
        timezone: "UTC".into(),
        normalized_utc,
    })
}

fn parse_text_timestamp(raw: String, field: &str) -> Option<TimestampEvidence> {
    if let Ok(parsed) = DateTime::parse_from_rfc3339(&raw) {
        let precision = fractional_precision(&raw);
        return Some(TimestampEvidence {
            raw,
            source_field: field.into(),
            epoch: "iso8601".into(),
            unit: "calendar".into(),
            precision,
            timezone: parsed.offset().to_string(),
            normalized_utc: Some(format_utc(parsed.with_timezone(&Utc))),
        });
    }
    for format in [
        "%Y-%m-%d %H:%M:%S%.f UTC",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
    ] {
        if let Ok(parsed) = NaiveDateTime::parse_from_str(&raw, format) {
            return Some(TimestampEvidence {
                raw: raw.clone(),
                source_field: field.into(),
                epoch: "calendar".into(),
                unit: "calendar".into(),
                precision: fractional_precision(&raw),
                timezone: "UTC".into(),
                normalized_utc: Some(format_utc(parsed.and_utc())),
            });
        }
    }
    Some(TimestampEvidence {
        raw,
        source_field: field.into(),
        epoch: "unknown".into(),
        unit: "unknown".into(),
        precision: "unknown".into(),
        timezone: "unknown".into(),
        normalized_utc: None,
    })
}

fn fractional_precision(raw: &str) -> String {
    let digits = raw
        .split_once('.')
        .map(|(_, suffix)| suffix.chars().take_while(char::is_ascii_digit).count())
        .unwrap_or(0);
    match digits {
        0 => "seconds".into(),
        1..=3 => "milliseconds".into(),
        4..=6 => "microseconds".into(),
        _ => "nanoseconds".into(),
    }
}

fn format_utc(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn preserves_exact_unix_raw_value() {
        let timestamp = timeline_timestamp(&json!(1_700_000_000), "LastModifiedTime").unwrap();
        assert_eq!(timestamp.raw, "1700000000");
        assert_eq!(
            timestamp.normalized_utc.as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
    }

    #[test]
    fn distinguishes_modern_unix_nanoseconds_from_filetime() {
        let timestamp = srum_timestamp(&json!(1_700_000_000_123_456_789_i64), "TimeStamp").unwrap();
        assert_eq!(
            timestamp.normalized_utc.as_deref(),
            Some("2023-11-14T22:13:20.123456789Z")
        );
    }

    #[test]
    fn interprets_filetime_without_losing_ticks() {
        let timestamp = srum_timestamp(&json!(133444736001234567_i64), "TimeStamp").unwrap();
        assert_eq!(timestamp.raw, "133444736001234567");
        assert_eq!(timestamp.epoch, "windows_filetime");
        assert!(
            timestamp
                .normalized_utc
                .as_deref()
                .unwrap()
                .contains("2023")
        );
    }
}
