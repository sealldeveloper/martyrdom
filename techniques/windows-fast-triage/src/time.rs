//! Pure-Rust Windows FILETIME conversion to RFC 3339 UTC timestamps.

/// Seconds between Windows FILETIME epoch (1601-01-01T00:00:00Z) and Unix epoch (1970-01-01T00:00:00Z).
pub const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
/// 100-nanosecond ticks per second.
pub const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
/// Maximum RFC 3339 4-digit year timestamp (`9999-12-31T23:59:59Z`) in Unix seconds.
const MAX_RFC3339_UNIX_SECONDS: i64 = 253_402_300_799;

/// Convert a decimal Windows FILETIME string (such as Everything's `Last Search Date`)
/// into an RFC 3339 UTC timestamp string.
pub fn parse_filetime_decimal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ticks: u64 = trimmed.parse().ok()?;
    filetime_to_rfc3339(ticks)
}

/// Convert a Windows FILETIME (100-nanosecond ticks since `1601-01-01T00:00:00Z`)
/// into an RFC 3339 UTC timestamp string.
pub fn filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if ticks == 0 || ticks == u64::MAX {
        return None;
    }
    let ticks_i128 = i128::from(ticks);
    let seconds_since_1601 = ticks_i128.div_euclid(FILETIME_TICKS_PER_SECOND);
    let subsec_ticks = ticks_i128.rem_euclid(FILETIME_TICKS_PER_SECOND) as u32;
    let unix_seconds_i128 = seconds_since_1601 - FILETIME_UNIX_OFFSET_SECONDS;
    let unix_seconds = i64::try_from(unix_seconds_i128).ok()?;

    if unix_seconds > MAX_RFC3339_UNIX_SECONDS {
        return None;
    }

    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    if !(1601..=9999).contains(&year) {
        return None;
    }

    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let nanos = subsec_ticks * 100;

    let formatted = if nanos == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else if nanos % 1_000_000 == 0 {
        let millis = nanos / 1_000_000;
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    } else if nanos % 1_000 == 0 {
        let micros = nanos / 1_000;
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
    };
    Some(formatted)
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_decimal_filetime() {
        assert_eq!(
            parse_filetime_decimal("116444736000000000").as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        let ticks = ((1_715_523_785_i128 + FILETIME_UNIX_OFFSET_SECONDS)
            * FILETIME_TICKS_PER_SECOND) as u64;
        assert_eq!(
            parse_filetime_decimal(&ticks.to_string()).as_deref(),
            Some("2024-05-12T14:23:05Z")
        );
        assert_eq!(parse_filetime_decimal("0"), None);
        assert_eq!(parse_filetime_decimal("not-a-number"), None);
    }
}
