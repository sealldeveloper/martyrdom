//! Pure-Rust Unix epoch milliseconds to RFC 3339 UTC timestamp conversion.

/// Seconds per UTC day (no leap seconds).
const SECONDS_PER_DAY: i64 = 86_400;
/// `9999-12-31T23:59:59Z` expressed as Unix seconds.
const MAX_RFC3339_UNIX_SECONDS: i64 = 253_402_300_799;
/// `1970-01-01T00:00:00Z` lower bound for non-negative JetBrains epoch-ms timestamps.
const MIN_RFC3339_UNIX_SECONDS: i64 = -62_167_219_200; // 0000-01-01T00:00:00Z

/// Lower plausible JetBrains timestamp bound (`2000-01-01T00:00:00Z` in epoch ms).
pub const MIN_PLAUSIBLE_JETBRAINS_MS: i64 = 946_684_800_000;
/// Upper plausible JetBrains timestamp bound (`2100-01-01T00:00:00Z` in epoch ms).
pub const MAX_PLAUSIBLE_JETBRAINS_MS: i64 = 4_102_444_800_000;

/// Returns `true` if `epoch_ms` falls within a plausible JetBrains IDE timestamp window
/// (`2000-01-01T00:00:00Z` through `2100-01-01T00:00:00Z`).
pub fn is_plausible_jetbrains_ms(epoch_ms: i64) -> bool {
    (MIN_PLAUSIBLE_JETBRAINS_MS..=MAX_PLAUSIBLE_JETBRAINS_MS).contains(&epoch_ms)
}

/// Converts a Unix epoch millisecond timestamp to an RFC 3339 UTC string.
///
/// Returns `None` for sentinel zero/negative values (`<= 0`) or out-of-range calendar years.
pub fn epoch_ms_to_rfc3339(epoch_ms: i64) -> Option<String> {
    if epoch_ms <= 0 {
        return None;
    }
    let unix_seconds = epoch_ms.div_euclid(1_000);
    let millis = epoch_ms.rem_euclid(1_000) as u32;
    if !(MIN_RFC3339_UNIX_SECONDS..=MAX_RFC3339_UNIX_SECONDS).contains(&unix_seconds) {
        return None;
    }

    let days_since_unix = unix_seconds.div_euclid(SECONDS_PER_DAY);
    let seconds_of_day = unix_seconds.rem_euclid(SECONDS_PER_DAY) as u32;
    let (year, month, day) = civil_from_days(days_since_unix);
    if !(1970..=9999).contains(&year) {
        return None;
    }

    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;

    if millis == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
        ))
    }
}

/// Converts Unix epoch milliseconds to RFC 3339 UTC only if plausible for JetBrains (`2000..=2100`).
pub fn plausible_jetbrains_ms_to_rfc3339(epoch_ms: i64) -> Option<String> {
    if !is_plausible_jetbrains_ms(epoch_ms) {
        return None;
    }
    epoch_ms_to_rfc3339(epoch_ms)
}

/// Converts days since Unix epoch (`1970-01-01`) to proleptic Gregorian `(year, month, day)`.
///
/// Uses Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days_since_unix: i64) -> (i64, u32, u32) {
    let z = days_since_unix + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_known_epoch_ms_timestamps() {
        assert_eq!(
            epoch_ms_to_rfc3339(1_700_000_000_000).as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        assert_eq!(
            epoch_ms_to_rfc3339(1_700_000_000_456).as_deref(),
            Some("2023-11-14T22:13:20.456Z")
        );
        assert_eq!(
            epoch_ms_to_rfc3339(MIN_PLAUSIBLE_JETBRAINS_MS).as_deref(),
            Some("2000-01-01T00:00:00Z")
        );
        assert_eq!(
            epoch_ms_to_rfc3339(MAX_PLAUSIBLE_JETBRAINS_MS).as_deref(),
            Some("2100-01-01T00:00:00Z")
        );
        // Leap day 2024-02-29T23:59:59.005Z
        assert_eq!(
            epoch_ms_to_rfc3339(1_709_251_199_005).as_deref(),
            Some("2024-02-29T23:59:59.005Z")
        );
    }

    #[test]
    fn rejects_zero_negative_and_implausible_values() {
        assert_eq!(epoch_ms_to_rfc3339(0), None);
        assert_eq!(epoch_ms_to_rfc3339(-1), None);
        assert_eq!(plausible_jetbrains_ms_to_rfc3339(100_000), None);
        assert_eq!(plausible_jetbrains_ms_to_rfc3339(i64::MAX), None);
    }
}
