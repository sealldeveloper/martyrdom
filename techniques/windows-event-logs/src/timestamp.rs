use chrono::{DateTime, NaiveDateTime, Timelike, Utc};
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampValue {
    pub raw: String,
    pub source_field: String,
    pub epoch: &'static str,
    pub unit: &'static str,
    pub precision: String,
    pub timezone: String,
    pub normalized_utc: Option<String>,
}

impl TimestampValue {
    pub fn from_evtx(
        raw: impl Into<String>,
        source_field: impl Into<String>,
        utc_hint: bool,
    ) -> Self {
        let raw = raw.into();
        let source_field = source_field.into();
        let fraction_digits = fraction_digits(&raw);
        let precision = precision_name(fraction_digits);

        if let Ok(parsed) = DateTime::parse_from_rfc3339(&raw) {
            let timezone = timezone_from_rfc3339(&raw);
            return Self {
                raw,
                source_field,
                epoch: "iso-8601",
                unit: "string",
                precision,
                timezone,
                normalized_utc: Some(format_utc(parsed.with_timezone(&Utc), fraction_digits)),
            };
        }

        if utc_hint {
            for format in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
                if let Ok(parsed) = NaiveDateTime::parse_from_str(&raw, format) {
                    return Self {
                        raw,
                        source_field,
                        epoch: "iso-8601",
                        unit: "string",
                        precision,
                        timezone: "UTC".into(),
                        normalized_utc: Some(format_utc(parsed.and_utc(), fraction_digits)),
                    };
                }
            }
        }

        Self {
            raw,
            source_field,
            epoch: "unknown",
            unit: "unknown",
            precision: "unknown".into(),
            timezone: if utc_hint { "UTC" } else { "unknown" }.into(),
            normalized_utc: None,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut value = Map::new();
        value.insert("raw".into(), Value::String(self.raw.clone()));
        value.insert(
            "sourceField".into(),
            Value::String(self.source_field.clone()),
        );
        value.insert("epoch".into(), Value::String(self.epoch.into()));
        value.insert("unit".into(), Value::String(self.unit.into()));
        value.insert("precision".into(), Value::String(self.precision.clone()));
        value.insert("timezone".into(), Value::String(self.timezone.clone()));
        if let Some(normalized) = &self.normalized_utc {
            value.insert("normalizedUtc".into(), Value::String(normalized.clone()));
        }
        Value::Object(value)
    }
}

fn timezone_from_rfc3339(raw: &str) -> String {
    if raw.ends_with('Z') || raw.ends_with('z') {
        return "UTC".into();
    }
    let bytes = raw.as_bytes();
    for index in (10..bytes.len()).rev() {
        if matches!(bytes[index], b'+' | b'-') {
            return raw[index..].to_owned();
        }
    }
    "unknown".into()
}

fn fraction_digits(raw: &str) -> usize {
    let Some(dot) = raw.find('.') else {
        return 0;
    };
    raw[dot + 1..]
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count()
        .min(9)
}

fn precision_name(digits: usize) -> String {
    match digits {
        0 => "second".into(),
        3 => "millisecond".into(),
        6 => "microsecond".into(),
        7 => "100-nanosecond".into(),
        9 => "nanosecond".into(),
        value => format!("fractional-{value}-digit"),
    }
}

fn format_utc(value: DateTime<Utc>, fraction_digits: usize) -> String {
    let mut rendered = value.format("%Y-%m-%dT%H:%M:%S").to_string();
    if fraction_digits > 0 {
        let nanos = format!("{:09}", value.nanosecond());
        rendered.push('.');
        rendered.push_str(&nanos[..fraction_digits.min(9)]);
    }
    rendered.push('Z');
    rendered
}

#[cfg(test)]
mod tests {
    use super::TimestampValue;

    #[test]
    fn preserves_windows_seven_digit_precision() {
        let value = TimestampValue::from_evtx(
            "2024-05-01T10:20:30.1234567Z",
            "$.Event.System.TimeCreated.#attributes.SystemTime",
            false,
        );
        assert_eq!(value.raw, "2024-05-01T10:20:30.1234567Z");
        assert_eq!(value.precision, "100-nanosecond");
        assert_eq!(
            value.normalized_utc.as_deref(),
            Some("2024-05-01T10:20:30.1234567Z")
        );
    }

    #[test]
    fn does_not_normalize_timezone_free_time_without_hint() {
        let value = TimestampValue::from_evtx("2024-05-01 10:20:30.123", "UtcTime", false);
        assert_eq!(value.normalized_utc, None);
        assert_eq!(value.epoch, "unknown");
    }

    #[test]
    fn normalizes_explicit_utc_hint() {
        let value = TimestampValue::from_evtx("2024-05-01 10:20:30.123", "UtcTime", true);
        assert_eq!(
            value.normalized_utc.as_deref(),
            Some("2024-05-01T10:20:30.123Z")
        );
    }
}
