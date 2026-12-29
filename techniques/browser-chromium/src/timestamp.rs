use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};

const WINDOWS_TO_UNIX_MICROS: i64 = 11_644_473_600_000_000;
const WINDOWS_TO_UNIX_SECONDS: i64 = 11_644_473_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    WebkitMicroseconds,
    WebkitSeconds,
    UnixSeconds,
    UnixMilliseconds,
    UnixDecimalSeconds,
    Unknown,
}

impl Encoding {
    fn epoch(self) -> &'static str {
        match self {
            Self::WebkitMicroseconds | Self::WebkitSeconds => "webkit-1601",
            Self::UnixSeconds | Self::UnixMilliseconds | Self::UnixDecimalSeconds => "unix",
            Self::Unknown => "unknown",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::WebkitMicroseconds => "microseconds",
            Self::UnixMilliseconds => "milliseconds",
            Self::WebkitSeconds | Self::UnixSeconds => "seconds",
            Self::UnixDecimalSeconds => "decimal-seconds",
            Self::Unknown => "unknown",
        }
    }

    fn precision(self, raw: &str) -> &'static str {
        match self {
            Self::WebkitMicroseconds => "microsecond",
            Self::UnixMilliseconds => "millisecond",
            Self::WebkitSeconds | Self::UnixSeconds => "second",
            Self::UnixDecimalSeconds if raw.contains('.') => "subsecond",
            Self::UnixDecimalSeconds => "second",
            Self::Unknown => "unknown",
        }
    }

    fn normalize(self, raw: &str) -> Option<String> {
        match self {
            Self::WebkitMicroseconds => normalize_integer(raw, WINDOWS_TO_UNIX_MICROS, 1_000_000),
            Self::WebkitSeconds => normalize_integer(raw, WINDOWS_TO_UNIX_SECONDS, 1),
            Self::UnixSeconds => normalize_integer(raw, 0, 1),
            Self::UnixMilliseconds => normalize_integer(raw, 0, 1_000),
            Self::UnixDecimalSeconds => normalize_decimal_seconds(raw),
            Self::Unknown => None,
        }
    }
}

/// Adds the canonical forensic timestamp representation and, when requested, a
/// temporary legacy raw attribute. Raw values are always strings so consumers
/// cannot lose 64-bit precision in JavaScript.
pub(crate) fn add_timestamp(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    raw: impl Into<String>,
    source_field: impl Into<String>,
    encoding: Encoding,
    legacy_raw_key: Option<&str>,
) -> Option<String> {
    let raw = raw.into();
    let normalized = encoding.normalize(&raw);
    let mut metadata = Map::new();
    metadata.insert("raw".into(), Value::String(raw.clone()));
    metadata.insert("sourceField".into(), Value::String(source_field.into()));
    metadata.insert("epoch".into(), Value::String(encoding.epoch().into()));
    metadata.insert("unit".into(), Value::String(encoding.unit().into()));
    metadata.insert(
        "precision".into(),
        Value::String(encoding.precision(&raw).into()),
    );
    metadata.insert(
        "timezone".into(),
        Value::String(
            if encoding == Encoding::Unknown {
                "unknown"
            } else {
                "UTC"
            }
            .into(),
        ),
    );
    if let Some(value) = &normalized {
        metadata.insert("normalizedUtc".into(), Value::String(value.clone()));
    }
    timestamps(attributes).insert(semantic.into(), Value::Object(metadata));
    if let Some(key) = legacy_raw_key {
        attributes.insert(key.into(), Value::String(raw));
    }
    normalized
}

pub(crate) fn raw_json_scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

pub(crate) fn add_json_timestamp(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    raw: Option<&Value>,
    source_field: &str,
    encoding: Encoding,
    legacy_raw_key: Option<&str>,
) -> Option<String> {
    raw.and_then(raw_json_scalar).and_then(|raw| {
        add_timestamp(
            attributes,
            semantic,
            raw,
            source_field,
            encoding,
            legacy_raw_key,
        )
    })
}

pub(crate) fn add_i64_timestamp(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    raw: Option<i64>,
    source_field: &str,
    encoding: Encoding,
    legacy_raw_key: Option<&str>,
) -> Option<String> {
    raw.and_then(|value| {
        add_timestamp(
            attributes,
            semantic,
            value.to_string(),
            source_field,
            encoding,
            legacy_raw_key,
        )
    })
}

fn timestamps(attributes: &mut Map<String, Value>) -> &mut Map<String, Value> {
    let entry = attributes
        .entry("timestamps")
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    entry
        .as_object_mut()
        .expect("timestamps was just made an object")
}

fn normalize_integer(raw: &str, epoch_offset: i64, units_per_second: i64) -> Option<String> {
    let raw = raw.parse::<i64>().ok()?;
    if raw <= 0 {
        return None;
    }
    let shifted = raw.checked_sub(epoch_offset)?;
    let seconds = shifted.div_euclid(units_per_second);
    let remainder = shifted.rem_euclid(units_per_second);
    let nanos = match units_per_second {
        1 => 0,
        1_000 => u32::try_from(remainder).ok()?.checked_mul(1_000_000)?,
        1_000_000 => u32::try_from(remainder).ok()?.checked_mul(1_000)?,
        _ => return None,
    };
    format_utc(seconds, nanos)
}

fn normalize_decimal_seconds(raw: &str) -> Option<String> {
    let value = raw.parse::<f64>().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let seconds_f = value.floor();
    if seconds_f < i64::MIN as f64 || seconds_f > i64::MAX as f64 {
        return None;
    }
    let seconds = seconds_f as i64;
    let nanos = ((value - seconds_f) * 1_000_000_000.0).round();
    if !(0.0..=1_000_000_000.0).contains(&nanos) {
        return None;
    }
    if nanos == 1_000_000_000.0 {
        format_utc(seconds.checked_add(1)?, 0)
    } else {
        format_utc(seconds, nanos as u32)
    }
}

fn format_utc(seconds: i64, nanos: u32) -> Option<String> {
    DateTime::<Utc>::from_timestamp(seconds, nanos)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Micros, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_values_above_javascript_safe_integer() {
        let mut attributes = Map::new();
        let normalized = add_i64_timestamp(
            &mut attributes,
            "visit",
            Some(13_317_102_240_123_456),
            "visits.visit_time",
            Encoding::WebkitMicroseconds,
            Some("raw_visit_time"),
        );
        assert_eq!(normalized.as_deref(), Some("2023-01-02T03:04:00.123456Z"));
        assert_eq!(attributes["raw_visit_time"], "13317102240123456");
        assert_eq!(
            attributes["timestamps"]["visit"]["raw"],
            "13317102240123456"
        );
        assert_eq!(
            attributes["timestamps"]["visit"]["sourceField"],
            "visits.visit_time"
        );
    }

    #[test]
    fn invalid_raw_time_remains_visible_without_normalized_value() {
        let mut attributes = Map::new();
        assert_eq!(
            add_timestamp(
                &mut attributes,
                "created",
                "not-a-time",
                "/profile/creation_time",
                Encoding::WebkitMicroseconds,
                Some("raw_chromium_time"),
            ),
            None
        );
        assert_eq!(attributes["timestamps"]["created"]["raw"], "not-a-time");
        assert!(
            attributes["timestamps"]["created"]
                .get("normalizedUtc")
                .is_none()
        );
    }
}
