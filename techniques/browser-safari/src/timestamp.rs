use chrono::{DateTime, SecondsFormat, Utc};
use plist::Value as PlistValue;
use rusqlite::types::Value as SqlValue;
use serde_json::{Map, Value};

const COCOA_EPOCH_UNIX_SECONDS: i64 = 978_307_200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    CocoaSeconds,
    UnixSeconds,
    UnixMilliseconds,
    UnixMicroseconds,
    UnixNanoseconds,
    Rfc3339,
    Unknown,
}

impl Encoding {
    fn epoch(self) -> &'static str {
        match self {
            Self::CocoaSeconds => "cocoa-2001",
            Self::UnixSeconds
            | Self::UnixMilliseconds
            | Self::UnixMicroseconds
            | Self::UnixNanoseconds => "unix",
            Self::Rfc3339 => "rfc3339",
            Self::Unknown => "unknown",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::CocoaSeconds | Self::UnixSeconds => "seconds",
            Self::UnixMilliseconds => "milliseconds",
            Self::UnixMicroseconds => "microseconds",
            Self::UnixNanoseconds => "nanoseconds",
            Self::Rfc3339 => "rfc3339-text",
            Self::Unknown => "unknown",
        }
    }

    fn precision(self, raw: &str) -> &'static str {
        match self {
            Self::UnixMilliseconds => "millisecond",
            Self::UnixMicroseconds => "microsecond",
            Self::UnixNanoseconds => "nanosecond",
            Self::CocoaSeconds | Self::UnixSeconds if raw.contains('.') => "subsecond",
            Self::CocoaSeconds | Self::UnixSeconds => "second",
            Self::Rfc3339 if raw.contains('.') => "source-subsecond",
            Self::Rfc3339 => "second",
            Self::Unknown => "unknown",
        }
    }

    fn timezone(self, raw: &str) -> String {
        match self {
            Self::Rfc3339 => explicit_offset(raw).unwrap_or_else(|| "unknown".into()),
            Self::Unknown => "unknown".into(),
            _ => "UTC".into(),
        }
    }

    fn normalize(self, raw: &str) -> Option<String> {
        match self {
            Self::CocoaSeconds => normalize_decimal(raw, COCOA_EPOCH_UNIX_SECONDS),
            Self::UnixSeconds => normalize_decimal(raw, 0),
            Self::UnixMilliseconds => normalize_scaled_integer(raw, 1_000),
            Self::UnixMicroseconds => normalize_scaled_integer(raw, 1_000_000),
            Self::UnixNanoseconds => normalize_scaled_integer(raw, 1_000_000_000),
            Self::Rfc3339 => DateTime::parse_from_rfc3339(raw).ok().map(|value| {
                value
                    .with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Micros, true)
            }),
            Self::Unknown => None,
        }
    }
}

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
    metadata.insert("timezone".into(), Value::String(encoding.timezone(&raw)));
    if let Some(value) = &normalized {
        metadata.insert("normalizedUtc".into(), Value::String(value.clone()));
    }
    timestamps(attributes).insert(semantic.into(), Value::Object(metadata));
    if let Some(key) = legacy_raw_key {
        attributes.insert(key.into(), Value::String(raw));
    }
    normalized
}

pub(crate) fn add_plist_timestamp(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    value: Option<&PlistValue>,
    source_field: &str,
    legacy_raw_key: Option<&str>,
) -> Option<String> {
    let value = value?;
    let (raw, encoding) = match value {
        PlistValue::Date(value) => (value.to_xml_format(), Encoding::Rfc3339),
        PlistValue::Real(value) if value.is_finite() => (value.to_string(), Encoding::CocoaSeconds),
        PlistValue::Integer(value) => {
            let raw = value
                .as_signed()
                .map(|value| value.to_string())
                .or_else(|| value.as_unsigned().map(|value| value.to_string()))?;
            (raw, Encoding::CocoaSeconds)
        }
        PlistValue::String(value) if DateTime::parse_from_rfc3339(value).is_ok() => {
            (value.clone(), Encoding::Rfc3339)
        }
        PlistValue::String(value) => (value.clone(), Encoding::Unknown),
        _ => return None,
    };
    add_timestamp(
        attributes,
        semantic,
        raw,
        source_field,
        encoding,
        legacy_raw_key,
    )
}

pub(crate) fn add_sqlite_safari_timestamp(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    value: Option<&SqlValue>,
    source_field: &str,
    legacy_raw_key: Option<&str>,
) -> Option<String> {
    let value = value?;
    let raw = sql_raw(value)?;
    let encoding = infer_safari_encoding(&raw);
    add_timestamp(
        attributes,
        semantic,
        raw,
        source_field,
        encoding,
        legacy_raw_key,
    )
}

pub(crate) fn add_sqlite_unix_timestamp(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    value: Option<&SqlValue>,
    source_field: &str,
    legacy_raw_key: Option<&str>,
) -> Option<String> {
    let value = value?;
    let raw = sql_raw(value)?;
    let numeric = raw.parse::<f64>().ok()?;
    if !numeric.is_finite() || numeric <= 0.0 {
        return None;
    }
    add_timestamp(
        attributes,
        semantic,
        raw,
        source_field,
        Encoding::UnixSeconds,
        legacy_raw_key,
    )
}

pub(crate) fn sql_raw(value: &SqlValue) -> Option<String> {
    match value {
        SqlValue::Integer(value) => Some(value.to_string()),
        SqlValue::Real(value) if value.is_finite() => Some(value.to_string()),
        SqlValue::Text(value) => Some(value.clone()),
        _ => None,
    }
}

pub(crate) fn infer_safari_encoding(raw: &str) -> Encoding {
    let Ok(value) = raw.parse::<f64>() else {
        return if DateTime::parse_from_rfc3339(raw).is_ok() {
            Encoding::Rfc3339
        } else {
            Encoding::Unknown
        };
    };
    if !value.is_finite() || value <= 0.0 {
        Encoding::CocoaSeconds
    } else if value >= 1.0e17 {
        Encoding::UnixNanoseconds
    } else if value >= 1.0e14 {
        Encoding::UnixMicroseconds
    } else if value >= 1.0e11 {
        Encoding::UnixMilliseconds
    } else if value > COCOA_EPOCH_UNIX_SECONDS as f64 {
        Encoding::UnixSeconds
    } else {
        Encoding::CocoaSeconds
    }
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

fn normalize_decimal(raw: &str, epoch_seconds: i64) -> Option<String> {
    let value = raw.parse::<f64>().ok()?;
    if !value.is_finite() {
        return None;
    }
    let whole = value.floor();
    if whole < i64::MIN as f64 || whole > i64::MAX as f64 {
        return None;
    }
    let nanos = ((value - whole) * 1_000_000_000.0).round();
    if !(0.0..=1_000_000_000.0).contains(&nanos) {
        return None;
    }
    let seconds = (whole as i64).checked_add(epoch_seconds)?;
    let (seconds, nanos) = if nanos == 1_000_000_000.0 {
        (seconds.checked_add(1)?, 0)
    } else {
        (seconds, nanos as u32)
    };
    format_utc(seconds, nanos)
}

fn normalize_scaled_integer(raw: &str, units_per_second: i128) -> Option<String> {
    let raw = raw.parse::<i128>().ok()?;
    if raw <= 0 {
        return None;
    }
    let seconds = raw.div_euclid(units_per_second);
    let remainder = raw.rem_euclid(units_per_second);
    let nanos = remainder.checked_mul(1_000_000_000_i128.checked_div(units_per_second)?)?;
    format_utc(i64::try_from(seconds).ok()?, u32::try_from(nanos).ok()?)
}

fn format_utc(seconds: i64, nanos: u32) -> Option<String> {
    DateTime::<Utc>::from_timestamp(seconds, nanos)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Micros, true))
}

fn explicit_offset(raw: &str) -> Option<String> {
    if raw.ends_with('Z') || raw.ends_with('z') {
        return Some("UTC".into());
    }
    let time = raw.find('T').or_else(|| raw.find('t'))?;
    let suffix = &raw[time + 1..];
    let offset_index = suffix.rfind(['+', '-'])?;
    let offset = &suffix[offset_index..];
    (offset.len() >= 6).then(|| offset.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_large_integer_raw_value() {
        let mut attributes = Map::new();
        let raw = SqlValue::Integer(9_007_199_254_740_993);
        add_sqlite_safari_timestamp(
            &mut attributes,
            "last_viewed",
            Some(&raw),
            "tabs.last_viewed_time",
            Some("raw_session_time"),
        );
        assert_eq!(attributes["raw_session_time"], "9007199254740993");
        assert_eq!(
            attributes["timestamps"]["last_viewed"]["raw"],
            "9007199254740993"
        );
    }

    #[test]
    fn malformed_or_timezone_free_text_is_not_normalized() {
        let mut attributes = Map::new();
        assert!(
            add_timestamp(
                &mut attributes,
                "closed",
                "2024-01-02 03:04:05",
                "$.DateClosed",
                Encoding::Unknown,
                Some("raw_session_time"),
            )
            .is_none()
        );
        assert_eq!(attributes["timestamps"]["closed"]["timezone"], "unknown");
        assert!(
            attributes["timestamps"]["closed"]
                .get("normalizedUtc")
                .is_none()
        );
    }
}
