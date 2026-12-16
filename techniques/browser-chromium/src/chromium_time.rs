use chrono::{DateTime, SecondsFormat, Utc};

/// Chromium stores many timestamps as microseconds since 1601-01-01 UTC.
pub fn chromium_time_to_rfc3339(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }
    const WINDOWS_TO_UNIX_MICROS: i64 = 11_644_473_600_000_000;
    let unix_micros = raw.checked_sub(WINDOWS_TO_UNIX_MICROS)?;
    timestamp_to_rfc3339(
        unix_micros.div_euclid(1_000_000),
        unix_micros.rem_euclid(1_000_000) as u32,
    )
}

fn timestamp_to_rfc3339(seconds: i64, micros: u32) -> Option<String> {
    DateTime::<Utc>::from_timestamp(seconds, micros * 1_000)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Micros, true))
}

#[cfg(test)]
mod tests {
    use super::chromium_time_to_rfc3339;

    #[test]
    fn converts_chromium_epoch() {
        assert_eq!(
            chromium_time_to_rfc3339(13_317_102_240_123_456).as_deref(),
            Some("2023-01-02T03:04:00.123456Z")
        );
        assert_eq!(chromium_time_to_rfc3339(0), None);
        assert_eq!(chromium_time_to_rfc3339(-1), None);
    }
}
