//! Timestamp normalization helpers for macOS plist dates, Cocoa epochs, and Homebrew logs.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds between Unix epoch (1970-01-01T00:00:00Z) and Apple Cocoa epoch (2001-01-01T00:00:00Z).
pub const COCOA_EPOCH_OFFSET_SECS: i64 = 978_307_200;

/// Seconds between HFS+ epoch (1904-01-01T00:00:00Z) and Unix epoch (1970-01-01T00:00:00Z).
pub const HFS_EPOCH_OFFSET_SECS: i64 = 2_082_844_800;

/// Format Unix seconds and optional milliseconds as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ` or `.sssZ`).
pub fn format_unix_utc(unix_secs: i64, millis: Option<u32>) -> Option<String> {
    // Reject absurd years outside [1970, 2200].
    if !(0..=7_258_118_400).contains(&unix_secs) {
        return None;
    }
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    match millis {
        Some(ms) if ms > 0 && ms < 1000 => Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z"
        )),
        _ => Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        )),
    }
}

/// Convert a `plist::Date` to ISO-8601 UTC string.
pub fn format_plist_date(date: plist::Date) -> Option<String> {
    let sys: SystemTime = date.into();
    let dur = sys.duration_since(UNIX_EPOCH).ok()?;
    let secs = i64::try_from(dur.as_secs()).ok()?;
    let ms = dur.subsec_millis();
    format_unix_utc(secs, if ms > 0 { Some(ms) } else { None })
}

/// Convert an Apple Cocoa / CoreFoundation timestamp (seconds since 2001-01-01T00:00:00Z) to ISO-8601 UTC.
pub fn format_cocoa_timestamp(cocoa_secs: f64) -> Option<String> {
    if !cocoa_secs.is_finite() {
        return None;
    }
    let unix = cocoa_secs + (COCOA_EPOCH_OFFSET_SECS as f64);
    if !(0.0..=7_258_118_400.0).contains(&unix) {
        return None;
    }
    let secs = unix.floor() as i64;
    let ms = ((unix - (secs as f64)) * 1000.0).round() as u32;
    if ms >= 1000 {
        format_unix_utc(secs + 1, None)
    } else {
        format_unix_utc(secs, if ms > 0 { Some(ms) } else { None })
    }
}

/// Convert an HFS+ timestamp (seconds since 1904-01-01T00:00:00Z, used in Dock mod dates) to ISO-8601 UTC.
pub fn format_hfs_timestamp(hfs_secs: i64) -> Option<String> {
    let unix = hfs_secs.checked_sub(HFS_EPOCH_OFFSET_SECS)?;
    if !(946_684_800..=4_102_444_800).contains(&unix) {
        return None;
    }
    format_unix_utc(unix, None)
}

/// Parse a `plist::Value` representing a timestamp (Date, Cocoa Real/Integer, or ISO-8601 string).
pub fn parse_plist_timestamp(val: &plist::Value) -> Option<String> {
    match val {
        plist::Value::Date(d) => format_plist_date(*d),
        plist::Value::Real(f) => format_cocoa_timestamp(*f),
        plist::Value::Integer(i) => {
            if let Some(n) = i.as_signed() {
                // Distinguish Cocoa epoch (< 1.5e9) vs Unix epoch (>= 1.5e9 and < 2.5e9) vs HFS+.
                if (1..1_500_000_000).contains(&n) {
                    format_cocoa_timestamp(n as f64)
                } else if (1_500_000_000..2_500_000_000).contains(&n) {
                    format_unix_utc(n, None)
                } else {
                    format_hfs_timestamp(n)
                }
            } else {
                None
            }
        }
        plist::Value::String(s) => parse_text_timestamp(s),
        _ => None,
    }
}

/// Parse common Homebrew / ISO-8601 timestamps such as:
/// - `2024-05-12 14:23:05 +0000`
/// - `2024-05-12 10:23:05 -0400`
/// - `2024-05-12T14:23:05Z`
/// - `2024-05-12T14:23:05+02:00`
pub fn parse_text_timestamp(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b' ' | b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year: i32 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if !(1970..=2200).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut rest = &s[19..];
    let mut millis: Option<u32> = None;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits: String = after_dot
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !digits.is_empty() {
            let padded = format!("{digits:0<3}");
            millis = padded[..3].parse().ok();
            rest = &after_dot[digits.len()..];
        }
    }

    let rest = rest.trim();
    let tz_offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" || rest == "UTC" {
        0
    } else if let Some(sign) = rest.chars().next().filter(|c| *c == '+' || *c == '-') {
        let tz = &rest[1..];
        let (tz_h, tz_m) = if tz.len() >= 5 && tz.as_bytes()[2] == b':' {
            (tz[0..2].parse::<i64>().ok()?, tz[3..5].parse::<i64>().ok()?)
        } else if tz.len() >= 4 {
            (tz[0..2].parse::<i64>().ok()?, tz[2..4].parse::<i64>().ok()?)
        } else {
            return None;
        };
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        let mag = tz_h * 3600 + tz_m * 60;
        if sign == '+' { mag } else { -mag }
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let utc_secs = local_secs - tz_offset_secs;
    format_unix_utc(utc_secs, millis)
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

/// Howard Hinnant's civil-from-days algorithm (Unix epoch days -> Y-M-D).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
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
    fn converts_cocoa_and_homebrew_timestamps() {
        assert_eq!(
            format_cocoa_timestamp(0.0).as_deref(),
            Some("2001-01-01T00:00:00Z")
        );
        assert_eq!(
            parse_text_timestamp("2024-05-12 10:23:05 -0400").as_deref(),
            Some("2024-05-12T14:23:05Z")
        );
        assert_eq!(
            parse_text_timestamp("2024-05-12T14:23:05.250Z").as_deref(),
            Some("2024-05-12T14:23:05.250Z")
        );
    }
}
