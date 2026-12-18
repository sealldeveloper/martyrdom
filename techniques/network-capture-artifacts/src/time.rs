//! Pure-Rust bounded epoch timestamp formatting and ISO-8601 sanitization.

/// Maximum supported Unix timestamp (9999-12-31T23:59:59Z).
const MAX_EPOCH_SECS: i64 = 253_402_300_799;

/// Format a Unix epoch `(secs, nanos)` pair as an RFC 3339 UTC string
/// (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).
pub fn format_epoch_utc(secs: i64, nanos: u32) -> Option<String> {
    if !(0..=MAX_EPOCH_SECS).contains(&secs) || nanos >= 1_000_000_000 {
        return None;
    }

    let epoch_secs = secs as u64;
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let micros = nanos / 1_000;

    // Howard Hinnant's civil_from_days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    if !(1970..=9999).contains(&year) {
        return None;
    }

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z"
    ))
}

/// Validate and normalize an ISO-8601 / RFC 3339 timestamp string from HAR or Fiddler metadata.
/// Rejects control characters, oversized values, and .NET unset `0001-01-01` sentinels.
pub fn sanitize_iso_timestamp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 10 || trimmed.len() > 64 {
        return None;
    }
    if trimmed.starts_with("0001-01-01") {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'.' | b'+' | b'T' | b'Z' | b' '))
    {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if !(bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_epoch_timestamps() {
        assert_eq!(
            format_epoch_utc(0, 0).as_deref(),
            Some("1970-01-01T00:00:00.000000Z")
        );
        assert_eq!(
            format_epoch_utc(1_700_000_100, 123_456_789).as_deref(),
            Some("2023-11-14T22:15:00.123456Z")
        );
        assert_eq!(
            format_epoch_utc(1_709_208_000, 500_000_000).as_deref(),
            Some("2024-02-29T12:00:00.500000Z")
        );
    }

    #[test]
    fn rejects_invalid_timestamps() {
        assert_eq!(format_epoch_utc(-1, 0), None);
        assert_eq!(format_epoch_utc(1_700_000_000, 1_000_000_000), None);
        assert_eq!(sanitize_iso_timestamp("0001-01-01T00:00:00"), None);
        assert_eq!(sanitize_iso_timestamp("not-a-date"), None);
        assert_eq!(
            sanitize_iso_timestamp("2024-05-01T12:34:56.789Z").as_deref(),
            Some("2024-05-01T12:34:56.789Z")
        );
    }
}
