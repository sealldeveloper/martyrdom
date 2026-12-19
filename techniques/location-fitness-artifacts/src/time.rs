use chrono::{DateTime, FixedOffset, NaiveDateTime, SecondsFormat, Utc};

/// Unix epoch seconds corresponding to Garmin FIT epoch `1989-12-31T00:00:00Z`.
pub const FIT_EPOCH_UNIX_SECS: i64 = 631_065_600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTime {
    pub utc: Option<String>,
    pub raw: String,
    pub source_timezone: Option<String>,
    pub epoch_ms: Option<i64>,
}

/// Format an explicit `FixedOffset` into a concise human-readable timezone label.
fn format_offset_label(offset: FixedOffset, raw_ends_with_z: bool) -> String {
    let secs = offset.local_minus_utc();
    if secs == 0 {
        if raw_ends_with_z {
            "UTC (explicit Z)".to_owned()
        } else {
            "UTC (+00:00)".to_owned()
        }
    } else {
        let sign = if secs >= 0 { '+' } else { '-' };
        let abs = secs.unsigned_abs();
        let hours = abs / 3600;
        let minutes = (abs % 3600) / 60;
        format!("UTC{sign}{hours:02}:{minutes:02}")
    }
}

/// Parse RFC 3339, ISO 8601 with offset, Apple Health date format (`YYYY-MM-DD HH:MM:SS -0700`),
/// or naive timestamps (without inferring UTC).
pub fn parse_timestamp_str(input: &str) -> Option<ParsedTime> {
    let raw = input.trim();
    if raw.is_empty() || raw.len() > 128 {
        return None;
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        let ends_z = raw.ends_with('Z') || raw.ends_with('z');
        let tz = format_offset_label(*dt.offset(), ends_z);
        let utc_dt = dt.with_timezone(&Utc);
        return Some(ParsedTime {
            utc: Some(utc_dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
            raw: raw.to_owned(),
            source_timezone: Some(tz),
            epoch_ms: Some(utc_dt.timestamp_millis()),
        });
    }

    // Apple Health & ISO-like timestamps with space separator and numeric offset.
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f %z",
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%.f %:z",
        "%Y-%m-%d %H:%M:%S %:z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(raw, fmt) {
            let tz = format_offset_label(*dt.offset(), false);
            let utc_dt = dt.with_timezone(&Utc);
            return Some(ParsedTime {
                utc: Some(utc_dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
                raw: raw.to_owned(),
                source_timezone: Some(tz),
                epoch_ms: Some(utc_dt.timestamp_millis()),
            });
        }
    }

    // Naive timestamps without explicit timezone offset: preserve raw text, do not fabricate UTC.
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if NaiveDateTime::parse_from_str(raw, fmt).is_ok() {
            return Some(ParsedTime {
                utc: None,
                raw: raw.to_owned(),
                source_timezone: Some("unspecified (naive local time)".to_owned()),
                epoch_ms: None,
            });
        }
    }

    None
}

/// Parse Unix epoch milliseconds (as signed integer) into UTC RFC 3339.
pub fn from_unix_ms(ms: i64, raw: String) -> Option<ParsedTime> {
    let dt = DateTime::<Utc>::from_timestamp_millis(ms)?;
    Some(ParsedTime {
        utc: Some(dt.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
        raw,
        source_timezone: Some("UTC (unix_ms)".to_owned()),
        epoch_ms: Some(ms),
    })
}

/// Parse a timestamp that may be an RFC 3339 string or a Unix-ms numeric string.
pub fn parse_flexible_timestamp(raw: &str) -> Option<ParsedTime> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if let Some(parsed) = parse_timestamp_str(trimmed) {
        return Some(parsed);
    }
    if let Ok(ms) = trimmed.parse::<i64>() {
        return from_unix_ms(ms, trimmed.to_owned());
    }
    None
}

/// Convert a Garmin FIT timestamp (seconds since `1989-12-31T00:00:00Z`) to UTC RFC 3339.
/// Rejects the FIT invalid sentinel `0xFFFF_FFFF`.
pub fn from_fit_timestamp(fit_secs: u32) -> Option<ParsedTime> {
    if fit_secs == u32::MAX {
        return None;
    }
    let unix_secs = FIT_EPOCH_UNIX_SECS.checked_add(i64::from(fit_secs))?;
    let dt = DateTime::<Utc>::from_timestamp(unix_secs, 0)?;
    Some(ParsedTime {
        utc: Some(dt.to_rfc3339_opts(SecondsFormat::Secs, true)),
        raw: fit_secs.to_string(),
        source_timezone: Some("UTC (FIT epoch)".to_owned()),
        epoch_ms: Some(dt.timestamp_millis()),
    })
}

/// Compute non-negative elapsed seconds between two UTC-resolved timestamps.
pub fn duration_seconds(start: &ParsedTime, end: &ParsedTime) -> Option<f64> {
    let s = start.epoch_ms?;
    let e = end.epoch_ms?;
    let diff = e.checked_sub(s)?;
    if diff < 0 {
        return None;
    }
    Some((diff as f64) / 1000.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    #[test]
    fn fit_epoch_constant_is_exact() {
        let expected = NaiveDate::from_ymd_opt(1989, 12, 31)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp();
        assert_eq!(FIT_EPOCH_UNIX_SECS, expected);

        let t0 = from_fit_timestamp(0).unwrap();
        assert_eq!(t0.utc.as_deref(), Some("1989-12-31T00:00:00Z"));
        assert!(from_fit_timestamp(u32::MAX).is_none());
    }

    #[test]
    fn parses_apple_health_and_rfc3339_and_unix_ms() {
        let ah = parse_timestamp_str("2024-03-15 14:22:10 -0700").unwrap();
        assert_eq!(ah.utc.as_deref(), Some("2024-03-15T21:22:10Z"));
        assert_eq!(ah.source_timezone.as_deref(), Some("UTC-07:00"));

        let rfc = parse_timestamp_str("2024-03-15T14:22:10.500Z").unwrap();
        assert_eq!(rfc.utc.as_deref(), Some("2024-03-15T14:22:10.500Z"));
        assert_eq!(rfc.source_timezone.as_deref(), Some("UTC (explicit Z)"));

        let ms = parse_flexible_timestamp("1710512530000").unwrap();
        assert_eq!(ms.utc.as_deref(), Some("2024-03-15T14:22:10Z"));
    }

    #[test]
    fn naive_timestamp_does_not_fabricate_utc() {
        let naive = parse_timestamp_str("2024-03-15T14:22:10").unwrap();
        assert!(naive.utc.is_none());
        assert_eq!(naive.raw, "2024-03-15T14:22:10");
    }
}
