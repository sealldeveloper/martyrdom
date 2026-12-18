use chrono::{DateTime, SecondsFormat, Utc};

/// Seconds between Windows FILETIME epoch (1601-01-01T00:00:00Z) and Unix epoch (1970-01-01T00:00:00Z).
pub const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
/// 100-nanosecond ticks per second.
pub const TICKS_PER_SECOND: i128 = 10_000_000;

/// Plausible BITS FILETIME lower bound: 1995-01-01T00:00:00Z.
/// (BITS was introduced with Windows XP / 2000 SP3 in 2001.)
pub const MIN_PLAUSIBLE_BITS_FILETIME: u64 = 124_334_784_000_000_000;
/// Plausible BITS FILETIME upper bound: 2100-01-01T00:00:00Z.
pub const MAX_PLAUSIBLE_BITS_FILETIME: u64 = 157_469_184_000_000_000;

/// Converts a Windows FILETIME (100-ns ticks since 1601-01-01T00:00:00Z) to an RFC 3339 UTC string.
///
/// Returns `None` for sentinel zero (`0`), `u64::MAX` (unset/infinite), or timestamps outside
/// representable calendar bounds (`year 1601..=9999`).
pub fn filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if ticks == 0 || ticks == u64::MAX {
        return None;
    }
    let ticks_i128 = i128::from(ticks);
    let seconds_since_1601 = ticks_i128.div_euclid(TICKS_PER_SECOND);
    let subsecond_ticks = ticks_i128.rem_euclid(TICKS_PER_SECOND);
    let unix_seconds = seconds_since_1601 - FILETIME_UNIX_OFFSET_SECONDS;
    let seconds = i64::try_from(unix_seconds).ok()?;
    let nanos = u32::try_from(subsecond_ticks * 100).ok()?;
    // Guard against extreme calendar years beyond RFC 3339 4-digit year range (1601..=9999).
    // 9999-12-31T23:59:59Z is 253_402_300_799 seconds since Unix epoch.
    if seconds > 253_402_300_799 {
        return None;
    }
    let dt = DateTime::<Utc>::from_timestamp(seconds, nanos)?;
    Some(dt.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

/// Returns true if `ticks` falls within a plausible Windows BITS timestamp window (1995..=2100).
pub fn is_plausible_bits_filetime(ticks: u64) -> bool {
    (MIN_PLAUSIBLE_BITS_FILETIME..=MAX_PLAUSIBLE_BITS_FILETIME).contains(&ticks)
}

/// Converts a Windows FILETIME to RFC 3339 only if it is within the plausible BITS window.
pub fn plausible_bits_filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if !is_plausible_bits_filetime(ticks) {
        return None;
    }
    filetime_to_rfc3339(ticks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_epoch_filetime_converts_accurately() {
        let unix_epoch_ticks = (FILETIME_UNIX_OFFSET_SECONDS * TICKS_PER_SECOND) as u64;
        assert_eq!(
            filetime_to_rfc3339(unix_epoch_ticks).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
    }

    #[test]
    fn modern_filetime_preserves_subsecond_precision() {
        // 2023-11-14T22:13:20.123456700Z
        let ticks = ((1_700_000_000_i128 + FILETIME_UNIX_OFFSET_SECONDS) * TICKS_PER_SECOND
            + 1_234_567) as u64;
        assert_eq!(
            filetime_to_rfc3339(ticks).as_deref(),
            Some("2023-11-14T22:13:20.123456700Z")
        );
        assert!(is_plausible_bits_filetime(ticks));
    }

    #[test]
    fn pre_1970_valid_filetime_converts() {
        // 1601-01-01T00:00:01Z
        assert_eq!(
            filetime_to_rfc3339(10_000_000).as_deref(),
            Some("1601-01-01T00:00:01Z")
        );
        assert!(!is_plausible_bits_filetime(10_000_000));
    }

    #[test]
    fn zero_max_and_overflow_return_none() {
        assert_eq!(filetime_to_rfc3339(0), None);
        assert_eq!(filetime_to_rfc3339(u64::MAX), None);
        // Year > 9999
        assert_eq!(filetime_to_rfc3339(u64::MAX - 1), None);
    }
}
