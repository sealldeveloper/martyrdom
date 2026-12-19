/// Seconds between Windows FILETIME epoch (1601-01-01T00:00:00Z) and Unix epoch (1970-01-01T00:00:00Z).
pub const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
/// 100-nanosecond ticks per second.
pub const TICKS_PER_SECOND: i128 = 10_000_000;
/// Maximum RFC 3339 Unix seconds for 9999-12-31T23:59:59Z.
const MAX_RFC3339_UNIX_SECONDS: i128 = 253_402_300_799;

/// Plausible HTTP/PKI modification FILETIME lower bound: 1970-01-01T00:00:00Z.
pub const MIN_PLAUSIBLE_MODIFICATION_FILETIME: u64 = 116_444_736_000_000_000;
/// Plausible HTTP/PKI modification FILETIME upper bound: 2200-01-01T00:00:00Z.
pub const MAX_PLAUSIBLE_MODIFICATION_FILETIME: u64 = 189_026_208_000_000_000;

/// Converts a Windows FILETIME (100-ns ticks since 1601-01-01T00:00:00Z) to an RFC 3339 UTC string.
///
/// Returns `None` for sentinel zero (`0`), `u64::MAX`, or values outside years `1601..=9999`.
pub fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 || raw == u64::MAX {
        return None;
    }
    let ticks = i128::from(raw);
    let seconds_since_1601 = ticks / TICKS_PER_SECOND;
    let subsec_ticks = ticks % TICKS_PER_SECOND;
    let unix_seconds = seconds_since_1601 - FILETIME_UNIX_OFFSET_SECONDS;
    if unix_seconds > MAX_RFC3339_UNIX_SECONDS {
        return None;
    }

    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    if !(1601..=9999).contains(&year) {
        return None;
    }

    let nanos = (subsec_ticks * 100) as u32;
    if nanos == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else if nanos.is_multiple_of(1_000_000) {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
            nanos / 1_000_000
        ))
    } else if nanos.is_multiple_of(1_000) {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:06}Z",
            nanos / 1_000
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z"
        ))
    }
}

/// Returns true when `raw` falls within a plausible HTTP/PKI FILETIME range (`1970..=2200`).
pub fn is_plausible_modification_filetime(raw: u64) -> bool {
    (MIN_PLAUSIBLE_MODIFICATION_FILETIME..=MAX_PLAUSIBLE_MODIFICATION_FILETIME).contains(&raw)
}

/// Howard Hinnant's civil-from-days algorithm converting days since 1970-01-01 to `(year, month, day)`.
fn civil_from_days(days: i128) -> (i128, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_unix_epoch_and_modern_timestamps() {
        assert_eq!(
            filetime_to_rfc3339(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(
            filetime_to_rfc3339(116_444_736_001_234_567).as_deref(),
            Some("1970-01-01T00:00:00.123456700Z")
        );
        // 2024-02-29T12:34:56Z (leap day): unix_seconds = 1709210096
        let leap = ((1_709_210_096_i128 + FILETIME_UNIX_OFFSET_SECONDS) * TICKS_PER_SECOND) as u64;
        assert_eq!(
            filetime_to_rfc3339(leap).as_deref(),
            Some("2024-02-29T12:34:56Z")
        );
    }

    #[test]
    fn converts_pre_1970_and_rejects_zero_or_overflow() {
        assert_eq!(
            filetime_to_rfc3339(10_000_000).as_deref(),
            Some("1601-01-01T00:00:01Z")
        );
        assert!(!is_plausible_modification_filetime(10_000_000));
        assert_eq!(filetime_to_rfc3339(0), None);
        assert_eq!(filetime_to_rfc3339(u64::MAX), None);
        assert_eq!(filetime_to_rfc3339(u64::MAX - 1), None);
    }
}
