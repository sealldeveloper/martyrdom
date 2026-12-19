//! Timestamp normalization to RFC 3339 UTC for Notion, Joplin, and Evernote artifacts.

use rusqlite::types::ValueRef;

const MIN_UNIX_SECONDS: i64 = 1; // Treat 0 as unset in note app schemas.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const FILETIME_EPOCH_DIFF_SECS: i64 = 11_644_473_600; // 1601-01-01 to 1970-01-01

/// Normalize a numeric Unix timestamp (auto-detecting seconds, milliseconds, microseconds,
/// or Windows FILETIME) to an RFC 3339 UTC string.
pub fn normalize_numeric_timestamp(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }

    // Windows FILETIME (100-ns intervals since 1601-01-01) for 1970..=2500:
    // 116_444_736_000_000_000 ..= 283_690_000_000_000_000
    if (116_444_736_000_000_000..=283_690_000_000_000_000).contains(&raw) {
        let secs = raw / 10_000_000 - FILETIME_EPOCH_DIFF_SECS;
        let micros = ((raw % 10_000_000) / 10) as u32;
        return unix_secs_micros_to_rfc3339(secs, micros);
    }

    // Unix nanoseconds (>= 1e18, e.g. 2001..=2262)
    if raw >= 1_000_000_000_000_000_000 {
        let secs = raw / 1_000_000_000;
        let micros = ((raw % 1_000_000_000) / 1_000) as u32;
        return unix_secs_micros_to_rfc3339(secs, micros);
    }

    // Unix microseconds (1e14..1e17, e.g. 1973..=5138)
    if raw >= 100_000_000_000_000 {
        let secs = raw / 1_000_000;
        let micros = (raw % 1_000_000) as u32;
        return unix_secs_micros_to_rfc3339(secs, micros);
    }

    // Unix milliseconds (1e11..1e14, e.g. 1973..=5138)
    if raw >= 100_000_000_000 {
        let secs = raw / 1_000;
        let micros = ((raw % 1_000) * 1_000) as u32;
        return unix_secs_micros_to_rfc3339(secs, micros);
    }

    // Unix seconds
    unix_secs_micros_to_rfc3339(raw, 0)
}

/// Normalize a floating-point Unix timestamp (seconds or milliseconds) to RFC 3339 UTC.
pub fn normalize_f64_timestamp(raw: f64) -> Option<String> {
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    if raw >= 100_000_000_000.0 {
        return normalize_numeric_timestamp(raw.round() as i64);
    }
    if raw > (MAX_UNIX_SECONDS as f64) + 0.999_999 {
        return None;
    }
    let whole = raw.floor();
    let frac = raw - whole;
    let mut secs = whole as i64;
    let mut micros = (frac * 1_000_000.0).round() as u32;
    if micros >= 1_000_000 {
        secs = secs.checked_add(1)?;
        micros -= 1_000_000;
    }
    unix_secs_micros_to_rfc3339(secs, micros)
}

/// Normalize a string timestamp (numeric string, ISO-8601/RFC 3339, SQLite datetime,
/// or Evernote compact `YYYYMMDDTHHMMSSZ`) to RFC 3339 UTC.
pub fn normalize_str_timestamp(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        return normalize_numeric_timestamp(n);
    }
    if let Ok(f) = s.parse::<f64>()
        && !s.contains('-')
        && !s.contains(':')
    {
        return normalize_f64_timestamp(f);
    }

    // Evernote compact UTC format: YYYYMMDDTHHMMSSZ (16 chars)
    if s.len() == 16
        && s.as_bytes()[8] == b'T'
        && (s.as_bytes()[15] == b'Z' || s.as_bytes()[15] == b'z')
    {
        let year = s[0..4].parse::<i64>().ok()?;
        let month = s[4..6].parse::<u32>().ok()?;
        let day = s[6..8].parse::<u32>().ok()?;
        let hour = s[9..11].parse::<u32>().ok()?;
        let minute = s[11..13].parse::<u32>().ok()?;
        let second = s[13..15].parse::<u32>().ok()?;
        let secs = unix_from_ymdhms(year, month, day, hour, minute, second)?;
        return unix_secs_micros_to_rfc3339(secs, 0);
    }

    // Standard ISO-8601 / RFC 3339 / SQLite "YYYY-MM-DD[T| ]HH:MM:SS[.frac][Z|+HH:MM|-HH:MM]"
    if s.len() >= 19
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && (s.as_bytes()[10] == b'T' || s.as_bytes()[10] == b't' || s.as_bytes()[10] == b' ')
        && s.as_bytes()[13] == b':'
        && s.as_bytes()[16] == b':'
    {
        let year = s[0..4].parse::<i64>().ok()?;
        let month = s[5..7].parse::<u32>().ok()?;
        let day = s[8..10].parse::<u32>().ok()?;
        let hour = s[11..13].parse::<u32>().ok()?;
        let minute = s[14..16].parse::<u32>().ok()?;
        let second = s[17..19].parse::<u32>().ok()?;
        let mut rest = &s[19..];

        let mut micros = 0u32;
        if let Some(after_dot) = rest.strip_prefix('.') {
            let digits_end = after_dot
                .bytes()
                .position(|b| !b.is_ascii_digit())
                .unwrap_or(after_dot.len());
            if digits_end > 0 {
                let frac_digits = &after_dot[..digits_end.min(6)];
                let mut val = frac_digits.parse::<u32>().ok()?;
                for _ in frac_digits.len()..6 {
                    val *= 10;
                }
                micros = val;
            }
            rest = &after_dot[digits_end..];
        }

        let offset_secs: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
            0
        } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() >= 5 {
            let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
            let tz = &rest[1..];
            let (oh, om) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
                (tz[0..2].parse::<i64>().ok()?, tz[3..5].parse::<i64>().ok()?)
            } else if tz.len() == 4 {
                (tz[0..2].parse::<i64>().ok()?, tz[2..4].parse::<i64>().ok()?)
            } else {
                return None;
            };
            if oh > 23 || om > 59 {
                return None;
            }
            sign * (oh * 3600 + om * 60)
        } else {
            return None;
        };

        let local_secs = unix_from_ymdhms(year, month, day, hour, minute, second)?;
        let utc_secs = local_secs.checked_sub(offset_secs)?;
        return unix_secs_micros_to_rfc3339(utc_secs, micros);
    }

    None
}

/// Normalize a SQLite `ValueRef` to RFC 3339 UTC.
pub fn normalize_sqlite_value(val: ValueRef<'_>) -> Option<String> {
    match val {
        ValueRef::Integer(i) => normalize_numeric_timestamp(i),
        ValueRef::Real(f) => normalize_f64_timestamp(f),
        ValueRef::Text(b) => std::str::from_utf8(b).ok().and_then(normalize_str_timestamp),
        _ => None,
    }
}

/// Normalize a `serde_json::Value` timestamp (integer, float, or string) to RFC 3339 UTC.
pub fn normalize_json_value(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                normalize_numeric_timestamp(i)
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).ok().and_then(normalize_numeric_timestamp)
            } else {
                n.as_f64().and_then(normalize_f64_timestamp)
            }
        }
        serde_json::Value::String(s) => normalize_str_timestamp(s),
        _ => None,
    }
}

pub fn unix_secs_micros_to_rfc3339(secs: i64, micros: u32) -> Option<String> {
    if !(MIN_UNIX_SECONDS..=MAX_UNIX_SECONDS).contains(&secs) || micros >= 1_000_000 {
        return None;
    }

    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400) as u32;
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return None;
    }

    if micros == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        let mut frac = format!("{micros:06}");
        while frac.ends_with('0') {
            frac.pop();
        }
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{frac}Z"
        ))
    }
}

fn unix_from_ymdhms(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<i64> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's proleptic Gregorian calendar algorithm: days since 1970-01-01 -> (Y, M, D).
fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Howard Hinnant's inverse algorithm: (Y, M, D) -> days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_seconds_milliseconds_and_strings() {
        assert_eq!(
            normalize_numeric_timestamp(1_700_000_000).as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        assert_eq!(
            normalize_numeric_timestamp(1_700_000_000_250).as_deref(),
            Some("2023-11-14T22:13:20.25Z")
        );
        assert_eq!(
            normalize_str_timestamp("2024-02-29T12:34:56+02:00").as_deref(),
            Some("2024-02-29T10:34:56Z")
        );
        assert_eq!(
            normalize_str_timestamp("20240229T123456Z").as_deref(),
            Some("2024-02-29T12:34:56Z")
        );
        assert_eq!(normalize_numeric_timestamp(0), None);
        assert_eq!(normalize_numeric_timestamp(-5), None);
    }
}
