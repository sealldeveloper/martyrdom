//! Dependency-free UTC timestamp parsing and RFC 3339 formatting.

use serde_json::Value;

const MIN_UNIX_SECS: i64 = 946_684_800; // 2000-01-01T00:00:00Z
const MAX_UNIX_SECS: i64 = 4_102_444_800; // 2100-01-01T00:00:00Z

/// Normalize a JSON value (epoch seconds, epoch milliseconds, or ISO-8601 string)
/// into an RFC 3339 UTC timestamp string.
pub fn normalize_json_timestamp(val: &Value) -> Option<String> {
    match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                normalize_epoch_i64(i)
            } else if let Some(f) = n.as_f64() {
                normalize_epoch_f64(f)
            } else {
                None
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(i) = trimmed.parse::<i64>() {
                return normalize_epoch_i64(i);
            }
            if let Ok(f) = trimmed.parse::<f64>() {
                return normalize_epoch_f64(f);
            }
            normalize_iso_timestamp(trimmed)
        }
        _ => None,
    }
}

/// Normalize an integer Unix timestamp in seconds or milliseconds.
pub fn normalize_epoch_i64(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }
    // Milliseconds (e.g. 1736935200123) vs seconds (e.g. 1736935200) vs microseconds
    let (secs, millis) = if raw >= 100_000_000_000_000 {
        // Microseconds
        let ms = raw / 1_000;
        (ms.div_euclid(1_000), ms.rem_euclid(1_000) as u32)
    } else if raw >= 100_000_000_000 {
        // Milliseconds
        (raw.div_euclid(1_000), raw.rem_euclid(1_000) as u32)
    } else {
        // Seconds
        (raw, 0)
    };
    format_unix_utc(secs, millis)
}

/// Normalize a floating-point Unix timestamp in seconds or milliseconds.
pub fn normalize_epoch_f64(raw: f64) -> Option<String> {
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    let total_ms = if raw >= 100_000_000_000.0 {
        raw.round() as i64
    } else {
        (raw * 1000.0).round() as i64
    };
    let secs = total_ms.div_euclid(1_000);
    let millis = total_ms.rem_euclid(1_000) as u32;
    format_unix_utc(secs, millis)
}

/// Parse an ISO-8601 / RFC 3339 or `YYYY-MM-DD HH:MM:SS(.fff)` timestamp string
/// into canonical RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS[.fff]Z`).
pub fn normalize_iso_timestamp(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ' {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }

    let year: i32 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if !(2000..=2099).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    if day > days_in_month(year, month) {
        return None;
    }

    let mut rest = &s[19..];
    let mut millis: u32 = 0;

    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits_len == 0 {
            return None;
        }
        let frac = &after_dot[..digits_len];
        millis = parse_millis_fraction(frac)?;
        rest = &after_dot[digits_len..];
    }

    let offset_secs: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("z") {
        0
    } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() >= 5 {
        let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
        let tz = &rest[1..];
        let (tz_h, tz_m) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
            (tz[0..2].parse::<i64>().ok()?, tz[3..5].parse::<i64>().ok()?)
        } else if tz.len() == 4 {
            (tz[0..2].parse::<i64>().ok()?, tz[2..4].parse::<i64>().ok()?)
        } else {
            return None;
        };
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let clamped_sec = second.min(59) as i64;
    let unix_secs = days * 86_400 + (hour as i64) * 3600 + (minute as i64) * 60 + clamped_sec
        - offset_secs;

    format_unix_utc(unix_secs, millis)
}

fn parse_millis_fraction(frac: &str) -> Option<u32> {
    let mut digits = [b'0'; 3];
    for (i, b) in frac.bytes().take(3).enumerate() {
        if !b.is_ascii_digit() {
            return None;
        }
        digits[i] = b;
    }
    let s = std::str::from_utf8(&digits).ok()?;
    s.parse::<u32>().ok()
}

pub fn format_unix_utc(secs: i64, millis: u32) -> Option<String> {
    if !(MIN_UNIX_SECS..=MAX_UNIX_SECS).contains(&secs) || millis >= 1000 {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400);
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    let second = sec_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    if millis > 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's algorithm: days since 1970-01-01 from civil date.
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's algorithm: civil date from days since 1970-01-01.
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_epoch_and_iso_formats() {
        assert_eq!(
            normalize_json_timestamp(&json!(1_768_471_200_123_i64)).as_deref(),
            Some("2026-01-15T10:00:00.123Z")
        );
        assert_eq!(
            normalize_json_timestamp(&json!(1_768_471_200_i64)).as_deref(),
            Some("2026-01-15T10:00:00Z")
        );
        assert_eq!(
            normalize_iso_timestamp("2026-01-15T12:00:00+02:00").as_deref(),
            Some("2026-01-15T10:00:00Z")
        );
        assert_eq!(
            normalize_iso_timestamp("2026-01-15 10:15:30.456").as_deref(),
            Some("2026-01-15T10:15:30.456Z")
        );
        assert_eq!(normalize_iso_timestamp("2026-02-30T10:00:00Z"), None);
        assert_eq!(normalize_epoch_i64(0), None);
    }
}
