//! Pure-Rust bounded timestamp parsing and normalization to RFC 3339 UTC.

/// Seconds between 0001-01-01T00:00:00Z and 1970-01-01T00:00:00Z (Go `time.Time` epoch offset).
const GO_UNIX_EPOCH_OFFSET: i64 = 62_135_596_800;

/// Parse an Apache / Nginx CLF timestamp such as `18/Dec/2026:12:34:56 +0000`
/// or a HAProxy accept date such as `18/Dec/2026:12:34:56.789` (with optional TZ offset)
/// into normalized RFC 3339 UTC.
pub fn parse_clf_timestamp(raw: &str) -> Option<String> {
    let s = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    let b = s.as_bytes();
    // Minimum: `DD/Mon/YYYY:HH:MM:SS` = 20 bytes
    if b.len() < 20 {
        return None;
    }
    if b[2] != b'/' || b[6] != b'/' || b[11] != b':' || b[14] != b':' || b[17] != b':' {
        return None;
    }
    let day = parse_u32_ascii(&b[0..2])?;
    let month = parse_month_abbr(&s[3..6])?;
    let year = parse_u32_ascii(&b[7..11])? as i32;
    let hour = parse_u32_ascii(&b[12..14])?;
    let minute = parse_u32_ascii(&b[15..17])?;
    let second = parse_u32_ascii(&b[18..20])?;

    validate_date_time(year, month, day, hour, minute, second)?;

    let mut pos = 20;
    let mut frac = String::new();
    if pos < b.len() && b[pos] == b'.' {
        let start = pos + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end == start {
            return None;
        }
        let capped = &s[start..end.min(start + 9)];
        frac.push('.');
        frac.push_str(capped);
        pos = end;
    }

    while pos < b.len() && b[pos] == b' ' {
        pos += 1;
    }

    let mut offset_minutes: i64 = 0;
    if pos < b.len() {
        let (off, consumed) = parse_tz_offset(&b[pos..])?;
        offset_minutes = off;
        pos += consumed;
    }

    if pos != b.len() {
        return None;
    }

    format_utc(year, month, day, hour, minute, second, &frac, offset_minutes)
}

/// Parse an RFC 3339 / ISO 8601 timestamp string into normalized RFC 3339 UTC.
/// Returns `None` for zero timestamps (e.g., `0001-01-01T00:00:00Z`) or invalid dates.
pub fn parse_rfc3339_utc(raw: &str) -> Option<String> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }

    let year = parse_u32_ascii(&b[0..4])? as i32;
    let month = parse_u32_ascii(&b[5..7])?;
    let day = parse_u32_ascii(&b[8..10])?;
    let hour = parse_u32_ascii(&b[11..13])?;
    let minute = parse_u32_ascii(&b[14..16])?;
    let second = parse_u32_ascii(&b[17..19])?;

    validate_date_time(year, month, day, hour, minute, second)?;

    let mut pos = 19;
    let mut frac = String::new();
    if pos < b.len() && (b[pos] == b'.' || b[pos] == b',') {
        let start = pos + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end == start {
            return None;
        }
        let trimmed = s[start..end.min(start + 9)].trim_end_matches('0');
        if !trimmed.is_empty() {
            frac.push('.');
            frac.push_str(trimmed);
        }
        pos = end;
    }

    let mut offset_minutes: i64 = 0;
    if pos < b.len() {
        let (off, consumed) = parse_tz_offset(&b[pos..])?;
        offset_minutes = off;
        pos += consumed;
    }

    if pos != b.len() {
        return None;
    }

    format_utc(year, month, day, hour, minute, second, &frac, offset_minutes)
}

/// Convert Unix epoch seconds and nanoseconds into RFC 3339 UTC.
pub fn format_unix_utc(secs: i64, nanos: u32) -> Option<String> {
    if secs < 0 || nanos >= 1_000_000_000 {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let hour = (rem / 3600) as u32;
    let minute = ((rem % 3600) / 60) as u32;
    let second = (rem % 60) as u32;

    if nanos == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        let ns_str = format!("{nanos:09}");
        let trimmed = ns_str.trim_end_matches('0');
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{trimmed}Z"
        ))
    }
}

/// Parse a decimal epoch timestamp string like `1766061296.450` or `1766061296`.
pub fn parse_epoch_decimal(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (sec_part, frac_part) = match s.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    if sec_part.is_empty() || !sec_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: i64 = sec_part.parse().ok()?;
    let nanos: u32 = match frac_part {
        None => 0,
        Some(f) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut buf = [b'0'; 9];
            let take = f.len().min(9);
            buf[..take].copy_from_slice(&f.as_bytes()[..take]);
            std::str::from_utf8(&buf).ok()?.parse().ok()?
        }
    };
    format_unix_utc(secs, nanos)
}

/// Convert a floating-point Unix timestamp (seconds, or milliseconds if > 1e12) to RFC 3339 UTC.
pub fn parse_epoch_f64(ts: f64) -> Option<String> {
    if !ts.is_finite() || ts < 0.0 {
        return None;
    }
    let secs_f = if ts > 1e12 { ts / 1000.0 } else { ts };
    let secs = secs_f.trunc() as i64;
    let frac = secs_f - (secs as f64);
    let mut nanos = (frac * 1_000_000_000.0).round() as u32;
    let mut adj_secs = secs;
    if nanos >= 1_000_000_000 {
        adj_secs = adj_secs.checked_add(1)?;
        nanos -= 1_000_000_000;
    }
    format_unix_utc(adj_secs, nanos)
}

/// Decode Go's `time.Time.MarshalBinary()` format (15 or 16 bytes) used by containerd BoltDB.
pub fn parse_go_time_binary(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 15 && bytes.len() != 16 {
        return None;
    }
    let version = bytes[0];
    if version != 1 && version != 2 {
        return None;
    }
    let mut sec_arr = [0u8; 8];
    sec_arr.copy_from_slice(&bytes[1..9]);
    let internal_sec = i64::from_be_bytes(sec_arr);
    let mut nsec_arr = [0u8; 4];
    nsec_arr.copy_from_slice(&bytes[9..13]);
    let nanos = u32::from_be_bytes(nsec_arr);
    if nanos >= 1_000_000_000 {
        return None;
    }
    let unix_sec = internal_sec.checked_sub(GO_UNIX_EPOCH_OFFSET)?;
    format_unix_utc(unix_sec, nanos)
}

fn parse_tz_offset(b: &[u8]) -> Option<(i64, usize)> {
    if b.is_empty() {
        return None;
    }
    match b[0] {
        b'Z' | b'z' => Some((0, 1)),
        b'+' | b'-' => {
            let sign: i64 = if b[0] == b'+' { 1 } else { -1 };
            if b.len() >= 6 && b[3] == b':' {
                let oh = parse_u32_ascii(&b[1..3])?;
                let om = parse_u32_ascii(&b[4..6])?;
                if oh <= 23 && om <= 59 {
                    return Some((sign * ((oh as i64) * 60 + (om as i64)), 6));
                }
            } else if b.len() >= 5 {
                let oh = parse_u32_ascii(&b[1..3])?;
                let om = parse_u32_ascii(&b[3..5])?;
                if oh <= 23 && om <= 59 {
                    return Some((sign * ((oh as i64) * 60 + (om as i64)), 5));
                }
            }
            None
        }
        _ => None,
    }
}

fn parse_month_abbr(m: &str) -> Option<u32> {
    match m {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn parse_u32_ascii(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc: u32 = 0;
    for &byte in bytes {
        acc = acc.checked_mul(10)?.checked_add((byte - b'0') as u32)?;
    }
    Some(acc)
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

fn validate_date_time(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<()> {
    if !(1970..=9999).contains(&year) {
        return None;
    }
    if !(1..=12).contains(&month) {
        return None;
    }
    let dim = days_in_month(year, month);
    if day == 0 || day > dim {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some(())
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

#[allow(clippy::too_many_arguments)]
fn format_utc(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    frac: &str,
    offset_minutes: i64,
) -> Option<String> {
    if offset_minutes == 0 {
        return Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{frac}Z"
        ));
    }

    let clamped_sec = second.min(59) as i64;
    let days = days_from_civil(year, month, day);
    let total_seconds =
        days * 86_400 + (hour as i64) * 3600 + (minute as i64) * 60 + clamped_sec
            - offset_minutes * 60;
    let utc_days = total_seconds.div_euclid(86_400);
    let rem = total_seconds.rem_euclid(86_400);
    let (uy, um, ud) = civil_from_days(utc_days);
    let uh = (rem / 3600) as u32;
    let umin = ((rem % 3600) / 60) as u32;
    let usec = (rem % 60) as u32;

    if !(1970..=9999).contains(&uy) {
        return None;
    }

    Some(format!(
        "{uy:04}-{um:02}-{ud:02}T{uh:02}:{umin:02}:{usec:02}{frac}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clf_with_offset() {
        assert_eq!(
            parse_clf_timestamp("[18/Dec/2026:12:34:56 +0000]").as_deref(),
            Some("2026-12-18T12:34:56Z")
        );
        assert_eq!(
            parse_clf_timestamp("18/Dec/2026:23:30:00 -0500").as_deref(),
            Some("2026-12-19T04:30:00Z")
        );
        assert_eq!(
            parse_clf_timestamp("[18/Dec/2026:12:34:56.789]").as_deref(),
            Some("2026-12-18T12:34:56.789Z")
        );
    }

    #[test]
    fn parses_epoch_decimal_and_go_binary() {
        assert_eq!(
            parse_epoch_decimal("1797597296.450").as_deref(),
            Some("2026-12-18T12:34:56.45Z")
        );

        let unix_sec: i64 = 1_797_597_296; // 2026-12-18T12:34:56Z
        let mut buf = [0u8; 15];
        buf[0] = 1;
        buf[1..9].copy_from_slice(&(unix_sec + GO_UNIX_EPOCH_OFFSET).to_be_bytes());
        buf[9..13].copy_from_slice(&123_000_000u32.to_be_bytes());
        buf[13..15].copy_from_slice(&(-1i16).to_be_bytes());
        assert_eq!(
            parse_go_time_binary(&buf).as_deref(),
            Some("2026-12-18T12:34:56.123Z")
        );
    }

    #[test]
    fn rejects_zero_docker_timestamp() {
        assert!(parse_rfc3339_utc("0001-01-01T00:00:00Z").is_none());
        assert_eq!(
            parse_rfc3339_utc("2026-12-18T14:34:56.123000+02:00").as_deref(),
            Some("2026-12-18T12:34:56.123Z")
        );
    }
}
