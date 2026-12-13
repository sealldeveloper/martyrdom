use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value};

pub fn normalize_epoch(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }
    let absolute = raw.unsigned_abs();
    let (seconds, nanos) = if absolute >= 100_000_000_000_000 {
        (
            raw / 1_000_000,
            ((raw % 1_000_000).unsigned_abs() * 1_000) as u32,
        )
    } else if absolute >= 100_000_000_000 {
        (
            raw / 1_000,
            ((raw % 1_000).unsigned_abs() * 1_000_000) as u32,
        )
    } else {
        (raw, 0)
    };
    DateTime::<Utc>::from_timestamp(seconds, nanos)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Millis, true))
}

pub fn add_timestamp(
    attributes: &mut Map<String, Value>,
    field: &str,
    raw: Option<i64>,
) -> Option<String> {
    let raw = raw?;
    attributes.insert(format!("{field}_raw"), raw.into());
    let normalized = normalize_epoch(raw)?;
    attributes.insert(format!("{field}_utc"), Value::String(normalized.clone()));
    Some(normalized)
}

pub fn parse_decimal_or_hex_epoch(value: &str) -> Option<i64> {
    let value = value.trim();
    value.parse::<i64>().ok().or_else(|| {
        let value = value.strip_prefix("0x").unwrap_or(value);
        i64::from_str_radix(value, 16).ok()
    })
}

#[cfg(test)]
mod tests {
    use super::{normalize_epoch, parse_decimal_or_hex_epoch};

    #[test]
    fn normalizes_seconds_milliseconds_and_microseconds() {
        assert_eq!(
            normalize_epoch(1_700_000_000).as_deref(),
            Some("2023-11-14T22:13:20.000Z")
        );
        assert_eq!(
            normalize_epoch(1_700_000_000_123).as_deref(),
            Some("2023-11-14T22:13:20.123Z")
        );
        assert_eq!(
            normalize_epoch(1_700_000_000_123_000).as_deref(),
            Some("2023-11-14T22:13:20.123Z")
        );
        assert_eq!(
            parse_decimal_or_hex_epoch("18bcfe56800"),
            Some(1_700_000_000_000)
        );
    }
}
