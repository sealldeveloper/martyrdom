//! Pure-Rust Windows FILETIME to RFC 3339 UTC timestamp conversion.

/// Seconds between Windows FILETIME epoch (`1601-01-01T00:00:00Z`) and Unix epoch
/// (`1970-01-01T00:00:00Z`).
pub const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
/// 100-nanosecond ticks per second.
pub const TICKS_PER_SECOND: i128 = 10_000_000;
/// Seconds per UTC day (no leap seconds).
const SECONDS_PER_DAY: i64 = 86_400;
/// `9999-12-31T23:59:59Z` expressed as Unix seconds.
const MAX_RFC3339_UNIX_SECONDS: i64 = 253_402_300_799;

/// Lower plausible Outlook FILETIME bound (`1980-01-01T00:00:00Z`).
pub const MIN_PLAUSIBLE_OUTLOOK_FILETIME: u64 = 119_600_064_000_000_000;
/// Upper plausible Outlook FILETIME bound (`2100-01-01T00:00:00Z`).
pub const MAX_PLAUSIBLE_OUTLOOK_FILETIME: u64 = 157_469_184_000_000_000;

/// Converts a Windows FILETIME (100-ns ticks since `1601-01-01T00:00:00Z`) to an RFC 3339 UTC
/// timestamp string.
///
/// Returns `None` for sentinel zero (`0`), `u64::MAX`, or values outside representable RFC 3339
/// calendar bounds (`1601..=9999`).
pub fn filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if ticks == 0 || ticks == u64::MAX {
        return None;
    }
    let ticks_i128 = i128::from(ticks);
    let seconds_since_1601 = ticks_i128.div_euclid(TICKS_PER_SECOND);
    let subsecond_ticks = u32::try_from(ticks_i128.rem_euclid(TICKS_PER_SECOND)).ok()?;
    let unix_seconds = i64::try_from(seconds_since_1601 - FILETIME_UNIX_OFFSET_SECONDS).ok()?;

    if unix_seconds > MAX_RFC3339_UNIX_SECONDS {
        return None;
    }

    let days_since_unix = unix_seconds.div_euclid(SECONDS_PER_DAY);
    let seconds_of_day = unix_seconds.rem_euclid(SECONDS_PER_DAY) as u32;
    let (year, month, day) = civil_from_days(days_since_unix);
    if !(1601..=9999).contains(&year) {
        return None;
    }

    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;

    if subsecond_ticks == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        let frac = format!("{subsecond_ticks:07}");
        let trimmed = frac.trim_end_matches('0');
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{trimmed}Z"
        ))
    }
}

/// Returns `true` if `ticks` lies within a plausible Outlook timestamp window (`1980..=2100`).
pub fn is_plausible_outlook_filetime(ticks: u64) -> bool {
    (MIN_PLAUSIBLE_OUTLOOK_FILETIME..=MAX_PLAUSIBLE_OUTLOOK_FILETIME).contains(&ticks)
}

/// Converts a Windows FILETIME to RFC 3339 UTC only if it falls within the plausible Outlook
/// timestamp window (`1980..=2100`).
pub fn plausible_outlook_filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if !is_plausible_outlook_filetime(ticks) {
        return None;
    }
    filetime_to_rfc3339(ticks)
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

    fn ticks_from_unix(unix_secs: i64, subsec_100ns: u32) -> u64 {
        ((i128::from(unix_secs) + FILETIME_UNIX_OFFSET_SECONDS) * TICKS_PER_SECOND
            + i128::from(subsec_100ns)) as u64
    }

    #[test]
    fn converts_unix_epoch_and_known_dates() {
        assert_eq!(
            filetime_to_rfc3339(ticks_from_unix(0, 0)).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        // 1980-01-01T00:00:00Z
        assert_eq!(
            filetime_to_rfc3339(MIN_PLAUSIBLE_OUTLOOK_FILETIME).as_deref(),
            Some("1980-01-01T00:00:00Z")
        );
        // 2100-01-01T00:00:00Z
        assert_eq!(
            filetime_to_rfc3339(MAX_PLAUSIBLE_OUTLOOK_FILETIME).as_deref(),
            Some("2100-01-01T00:00:00Z")
        );
        // 2000-02-29T12:34:56Z (century leap year)
        assert_eq!(
            filetime_to_rfc3339(ticks_from_unix(951_827_696, 0)).as_deref(),
            Some("2000-02-29T12:34:56Z")
        );
        // 2024-02-29T23:59:59.5Z
        assert_eq!(
            filetime_to_rfc3339(ticks_from_unix(1_709_251_199, 5_000_000)).as_deref(),
            Some("2024-02-29T23:59:59.5Z")
        );
    }

    #[test]
    fn preserves_subsecond_precision() {
        // 2023-11-14T22:13:20.1234567Z
        let ticks = ticks_from_unix(1_700_000_000, 1_234_567);
        assert_eq!(
            filetime_to_rfc3339(ticks).as_deref(),
            Some("2023-11-14T22:13:20.1234567Z")
        );
        assert!(is_plausible_outlook_filetime(ticks));
    }

    #[test]
    fn converts_pre_1970_filetime() {
        // 1601-01-01T00:00:01Z
        assert_eq!(
            filetime_to_rfc3339(10_000_000).as_deref(),
            Some("1601-01-01T00:00:01Z")
        );
        assert!(!is_plausible_outlook_filetime(10_000_000));
    }

    #[test]
    fn rejects_sentinels_and_overflow() {
        assert_eq!(filetime_to_rfc3339(0), None);
        assert_eq!(filetime_to_rfc3339(u64::MAX), None);
        assert_eq!(filetime_to_rfc3339(u64::MAX - 1), None);
        assert_eq!(plausible_outlook_filetime_to_rfc3339(10_000_000), None);
    }
}
