//! Pure-Rust timestamp normalization for Windows PCA logs and WER FILETIME values.

/// Seconds between Windows FILETIME epoch (1601-01-01T00:00:00Z) and Unix epoch (1970-01-01T00:00:00Z).
pub const FILETIME_UNIX_OFFSET_SECONDS: i128 = 11_644_473_600;
/// 100-nanosecond ticks per second.
pub const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
/// Maximum RFC 3339 4-digit year timestamp (`9999-12-31T23:59:59Z`) in Unix seconds.
const MAX_RFC3339_UNIX_SECONDS: i64 = 253_402_300_799;

/// Parse a PCA UTC timestamp (`YYYY-MM-DD HH:MM:SS.fff` or without fractional seconds)
/// into an RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SS.fffZ`).
pub fn parse_pca_timestamp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .unwrap_or(trimmed);

    let (base, frac) = match trimmed.split_once('.') {
        Some((b, f)) => (b, Some(f)),
        None => (trimmed, None),
    };

    if base.len() != 19 {
        return None;
    }
    let bytes = base.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b' ' | b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year: u32 = base[0..4].parse().ok()?;
    let month: u32 = base[5..7].parse().ok()?;
    let day: u32 = base[8..10].parse().ok()?;
    let hour: u32 = base[11..13].parse().ok()?;
    let minute: u32 = base[14..16].parse().ok()?;
    let second: u32 = base[17..19].parse().ok()?;

    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    if let Some(f) = frac {
        if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{f}Z"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    }
}

/// Convert a decimal Windows FILETIME string (e.g., 18-digit `EventTime` in `Report.wer`)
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

/// Howard Hinnant's civil-from-days algorithm converting days since 1970-01-01 to `(year, month, day)`.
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

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pca_timestamps_to_rfc3339() {
        assert_eq!(
            parse_pca_timestamp("2024-05-12 14:23:05.123").as_deref(),
            Some("2024-05-12T14:23:05.123Z")
        );
        assert_eq!(
            parse_pca_timestamp("2024-02-29 23:59:59.000").as_deref(),
            Some("2024-02-29T23:59:59.000Z")
        );
        assert_eq!(
            parse_pca_timestamp("2024-05-12 14:23:05").as_deref(),
            Some("2024-05-12T14:23:05Z")
        );
        assert_eq!(parse_pca_timestamp("2023-02-29 12:00:00.000"), None);
        assert_eq!(parse_pca_timestamp("2024-13-01 00:00:00.000"), None);
        assert_eq!(parse_pca_timestamp("not-a-timestamp"), None);
    }

    #[test]
    fn converts_windows_filetime_to_rfc3339() {
        // Unix epoch: 1970-01-01T00:00:00Z
        assert_eq!(
            filetime_to_rfc3339(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        // 2023-11-14T22:13:20.123456700Z (Unix 1_700_000_000 + 0.1234567s)
        let ticks = ((1_700_000_000_i128 + FILETIME_UNIX_OFFSET_SECONDS)
            * FILETIME_TICKS_PER_SECOND
            + 1_234_567) as u64;
        assert_eq!(
            parse_filetime_decimal(&ticks.to_string()).as_deref(),
            Some("2023-11-14T22:13:20.123456700Z")
        );
        // 2024-05-12T14:23:05.500Z (Unix 1_715_523_785 + 0.500s -> 133600000000000000 range)
        let ticks_ms = ((1_715_523_785_i128 + FILETIME_UNIX_OFFSET_SECONDS)
            * FILETIME_TICKS_PER_SECOND
            + 5_000_000) as u64;
        assert_eq!(
            filetime_to_rfc3339(ticks_ms).as_deref(),
            Some("2024-05-12T14:23:05.500Z")
        );
        // Leap day: 2024-02-29T00:00:00Z (Unix 1_709_164_800)
        let leap_ticks = ((1_709_164_800_i128 + FILETIME_UNIX_OFFSET_SECONDS)
            * FILETIME_TICKS_PER_SECOND) as u64;
        assert_eq!(
            filetime_to_rfc3339(leap_ticks).as_deref(),
            Some("2024-02-29T00:00:00Z")
        );
        // Pre-1970 valid FILETIME: 1601-01-01T00:00:01Z
        assert_eq!(
            filetime_to_rfc3339(10_000_000).as_deref(),
            Some("1601-01-01T00:00:01Z")
        );
        // Sentinels and invalid values
        assert_eq!(filetime_to_rfc3339(0), None);
        assert_eq!(filetime_to_rfc3339(u64::MAX), None);
        assert_eq!(filetime_to_rfc3339(u64::MAX - 1), None);
        assert_eq!(parse_filetime_decimal("abc"), None);
        assert_eq!(parse_filetime_decimal("-1"), None);
    }
}
