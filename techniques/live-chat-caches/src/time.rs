//! Pure-Rust UTC RFC 3339 timestamp conversion utilities for Slack, Discord, Matrix, and Chromium.

use serde_json::Value;

/// Discord custom epoch: 2015-01-01T00:00:00.000Z in Unix milliseconds.
pub const DISCORD_EPOCH_MS: u64 = 1_420_070_400_000;

/// Difference between 1601-01-01 and 1970-01-01 in microseconds (Chromium/WebKit timestamp epoch).
const CHROMIUM_EPOCH_OFFSET_US: u64 = 11_644_473_600_000_000;

/// Reasonable timestamp bounds (1970-01-01 to 2100-01-01 in Unix seconds).
const MIN_VALID_SECS: i64 = 0;
const MAX_VALID_SECS: i64 = 4_102_444_800;

/// Convert Unix epoch seconds to RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_secs_utc(secs: i64) -> Option<String> {
    format_unix_parts_utc(secs, 0, 0)
}

/// Convert Unix epoch milliseconds to RFC 3339 UTC string.
pub fn format_unix_millis_utc(ms: i64) -> Option<String> {
    if ms < 0 {
        return None;
    }
    let secs = ms.div_euclid(1_000);
    let sub_ms = ms.rem_euclid(1_000) as u32;
    if sub_ms == 0 {
        format_unix_parts_utc(secs, 0, 0)
    } else {
        format_unix_parts_utc(secs, sub_ms, 3)
    }
}

/// Convert Unix epoch microseconds to RFC 3339 UTC string.
pub fn format_unix_micros_utc(us: i64) -> Option<String> {
    if us < 0 {
        return None;
    }
    let secs = us.div_euclid(1_000_000);
    let sub_us = us.rem_euclid(1_000_000) as u32;
    if sub_us == 0 {
        format_unix_parts_utc(secs, 0, 0)
    } else {
        format_unix_parts_utc(secs, sub_us, 6)
    }
}

/// Format Unix seconds and optional sub-second digits into RFC 3339 UTC using Howard Hinnant's
/// civil-from-days algorithm.
fn format_unix_parts_utc(secs: i64, subsec: u32, digits: usize) -> Option<String> {
    if !(MIN_VALID_SECS..=MAX_VALID_SECS).contains(&secs) {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400) as u32;
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    if digits == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else if digits == 3 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec:03}Z"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec:06}Z"
        ))
    }
}

/// Convert days since 1970-01-01 to proleptic Gregorian `(year, month, day)`.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// Parse a Slack `ts` string such as `"1700000000.123456"` into RFC 3339 UTC.
pub fn slack_ts_to_utc(ts: &str) -> Option<String> {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((sec_part, frac_part)) = trimmed.split_once('.') {
        if sec_part.is_empty()
            || !sec_part.bytes().all(|b| b.is_ascii_digit())
            || frac_part.is_empty()
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let secs: i64 = sec_part.parse().ok()?;
        // Normalize fractional part to 6-digit microseconds.
        let mut frac_norm = String::with_capacity(6);
        for ch in frac_part.chars().take(6) {
            frac_norm.push(ch);
        }
        while frac_norm.len() < 6 {
            frac_norm.push('0');
        }
        let usec: u32 = frac_norm.parse().ok()?;
        if usec == 0 {
            format_unix_parts_utc(secs, 0, 0)
        } else {
            format_unix_parts_utc(secs, usec, 6)
        }
    } else {
        if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let secs: i64 = trimmed.parse().ok()?;
        // Slack `ts` without decimal must be plausible epoch seconds (>= 2000-01-01).
        if secs < 946_684_800 {
            return None;
        }
        format_unix_secs_utc(secs)
    }
}

/// Derive a UTC RFC 3339 timestamp from a Discord Snowflake ID (`(id >> 22) + 1420070400000` ms).
pub fn discord_snowflake_to_utc(id: &str) -> Option<String> {
    let trimmed = id.trim();
    if !(17..=20).contains(&trimmed.len()) || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let snowflake: u64 = trimmed.parse().ok()?;
    let delta_ms = snowflake >> 22;
    if delta_ms == 0 {
        return None;
    }
    let unix_ms = delta_ms.checked_add(DISCORD_EPOCH_MS)?;
    let unix_ms_i64 = i64::try_from(unix_ms).ok()?;
    format_unix_millis_utc(unix_ms_i64)
}

/// Convert Chromium WebKit/Windows-1601 microseconds timestamp to RFC 3339 UTC.
pub fn chromium_time_to_utc(us_since_1601: u64) -> Option<String> {
    let unix_us = us_since_1601.checked_sub(CHROMIUM_EPOCH_OFFSET_US)?;
    let unix_us_i64 = i64::try_from(unix_us).ok()?;
    format_unix_micros_utc(unix_us_i64)
}

/// Normalize a JSON timestamp value (RFC 3339 / ISO 8601 string, Slack `ts`, or numeric epoch)
/// into an RFC 3339 UTC string.
pub fn normalize_timestamp_value(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => normalize_timestamp_str(s),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                normalize_epoch_int(i)
            } else if let Some(u) = n.as_u64() {
                i64::try_from(u).ok().and_then(normalize_epoch_int)
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() || f <= 0.0 {
                    return None;
                }
                if f > 1e14 {
                    format_unix_micros_utc(f as i64)
                } else if f > 1e11 {
                    format_unix_millis_utc(f as i64)
                } else if f >= 946_684_800.0 {
                    let secs = f.trunc() as i64;
                    let usec = ((f - f.trunc()) * 1_000_000.0).round() as u32;
                    if usec == 0 || usec >= 1_000_000 {
                        format_unix_secs_utc(secs)
                    } else {
                        format_unix_parts_utc(secs, usec, 6)
                    }
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Normalize an integer Unix timestamp in seconds, milliseconds, or microseconds.
pub fn normalize_epoch_int(v: i64) -> Option<String> {
    if v <= 0 {
        return None;
    }
    if v >= 100_000_000_000_000 {
        format_unix_micros_utc(v)
    } else if v >= 100_000_000_000 {
        format_unix_millis_utc(v)
    } else if v >= 946_684_800 {
        format_unix_secs_utc(v)
    } else {
        None
    }
}

/// Normalize a timestamp string (ISO 8601 / RFC 3339, Slack `ts`, numeric epoch, or HTTP date).
pub fn normalize_timestamp_str(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(iso) = normalize_iso8601_utc(s) {
        return Some(iso);
    }
    if let Some(slack) = slack_ts_to_utc(s) {
        return Some(slack);
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = s.parse::<i64>() {
            if let Some(ts) = normalize_epoch_int(v) {
                return Some(ts);
            }
        }
    }
    parse_http_date_to_utc(s)
}

/// Validate and normalize ISO 8601 / RFC 3339 timestamp strings to UTC (`Z`).
fn normalize_iso8601_utc(s: &str) -> Option<String> {
    // Expect YYYY-MM-DD[T ]HH:MM:SS(.frac)?(Z|+HH:MM|-HH:MM|+HHMM|-HHMM)?
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || !(bytes[10] == b'T' || bytes[10] == b' ') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;
    if !(1970..=2100).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let rest = &s[19..];
    let (frac_part, tz_part) = if let Some(after_dot) = rest.strip_prefix('.') {
        let digit_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        (&after_dot[..digit_len], &after_dot[digit_len..])
    } else {
        ("", rest)
    };

    let offset_secs: i64 = match tz_part {
        "" | "Z" | "z" => 0,
        tz if (tz.starts_with('+') || tz.starts_with('-')) => {
            let sign: i64 = if tz.starts_with('+') { 1 } else { -1 };
            let digits = &tz[1..];
            let (oh, om) = if let Some((h, m)) = digits.split_once(':') {
                (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
            } else if digits.len() == 4 {
                (
                    digits[0..2].parse::<i64>().ok()?,
                    digits[2..4].parse::<i64>().ok()?,
                )
            } else {
                return None;
            };
            if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
                return None;
            }
            sign * (oh * 3_600 + om * 60)
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second.min(59))
        - offset_secs;

    if frac_part.is_empty() {
        format_unix_parts_utc(secs, 0, 0)
    } else {
        let mut frac_norm = String::with_capacity(6);
        for ch in frac_part.chars().take(6) {
            frac_norm.push(ch);
        }
        while frac_norm.len() < 6 {
            frac_norm.push('0');
        }
        let usec: u32 = frac_norm.parse().ok()?;
        if usec == 0 {
            format_unix_parts_utc(secs, 0, 0)
        } else if usec % 1_000 == 0 && frac_part.len() <= 3 {
            format_unix_parts_utc(secs, usec / 1_000, 3)
        } else {
            format_unix_parts_utc(secs, usec, 6)
        }
    }
}

/// Convert proleptic Gregorian `(year, month, day)` to days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Parse an HTTP `Date` header (IMF-fixdate: `Tue, 14 Nov 2023 22:13:20 GMT`) to RFC 3339 UTC.
pub fn parse_http_date_to_utc(raw: &str) -> Option<String> {
    let s = raw.trim();
    let after_comma = s.split_once(',').map_or(s, |(_, rest)| rest).trim();
    let parts: Vec<&str> = after_comma.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day: u32 = parts[0].parse().ok()?;
    let month: u32 = match parts[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let mut hms = parts[3].split(':');
    let hour: u32 = hms.next()?.parse().ok()?;
    let minute: u32 = hms.next()?.parse().ok()?;
    let second: u32 = hms.next()?.parse().ok()?;
    if !(1970..=2100).contains(&year) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second.min(59));
    format_unix_secs_utc(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_slack_ts_to_rfc3339() {
        assert_eq!(
            slack_ts_to_utc("1700000000.123456").as_deref(),
            Some("2023-11-14T22:13:20.123456Z")
        );
        assert_eq!(
            slack_ts_to_utc("1700000000.000000").as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
    }

    #[test]
    fn converts_discord_snowflake_to_rfc3339() {
        // 175928847299117063 -> (175928847299117063 >> 22) + 1420070400000 = 1462015105796 ms
        // = 2016-04-30T11:18:25.796Z (Discord API docs example)
        assert_eq!(
            discord_snowflake_to_utc("175928847299117063").as_deref(),
            Some("2016-04-30T11:18:25.796Z")
        );
    }

    #[test]
    fn normalizes_iso_with_offset() {
        assert_eq!(
            normalize_timestamp_str("2024-05-01T14:30:00+02:00").as_deref(),
            Some("2024-05-01T12:30:00Z")
        );
    }

    #[test]
    fn parses_http_date() {
        assert_eq!(
            parse_http_date_to_utc("Tue, 14 Nov 2023 22:13:20 GMT").as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
    }
}
