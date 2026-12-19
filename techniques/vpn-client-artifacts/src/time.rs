//! Pure-Rust bounded timestamp parsing and normalization to RFC 3339 UTC.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTimestamp {
    /// Normalized RFC 3339 UTC timestamp, e.g. `2025-02-14T14:22:10.123Z`.
    pub rfc3339_utc: String,
    /// Original timestamp slice extracted from the log line.
    pub raw: String,
    /// True if the source timestamp omitted a timezone offset and UTC was assumed.
    pub assumed_utc: bool,
    /// Byte index in the original line immediately after the consumed timestamp token.
    pub rest_offset: usize,
}

/// Parse a timestamp at the beginning of `line` (allowing an optional leading `[`).
///
/// Supported forms:
/// - `[YYYY-MM-DD HH:MM:SS(.fff)?]` (Mullvad daemon.log)
/// - `YYYY-MM-DD[T ]HH:MM:SS([.,]f+)?(Z|[+-]HH:?MM)?` (ProtonVPN, OpenVPN ISO, Tailscale ISO)
/// - `YYYY/MM/DD HH:MM:SS(.f+)?` (Go `log` / `tailscaled`)
/// - `Wdy Mon DD HH:MM:SS YYYY` (OpenVPN classic ctime)
pub fn parse_leading_timestamp(line: &str) -> Option<ParsedTimestamp> {
    let trimmed_start = line.len() - line.trim_start_matches([' ', '\t']).len();
    let s = &line[trimmed_start..];

    if let Some(inner) = s.strip_prefix('[') {
        if let Some(close) = inner.find(']') {
            let raw = inner[..close].trim();
            if let Some((rfc3339_utc, assumed_utc)) = parse_iso_or_slash(raw) {
                return Some(ParsedTimestamp {
                    rfc3339_utc,
                    raw: raw.to_owned(),
                    assumed_utc,
                    rest_offset: trimmed_start + 1 + close + 1,
                });
            }
        }
    }

    if let Some((ts, consumed)) = parse_iso_or_slash_prefix(s) {
        return Some(ParsedTimestamp {
            rfc3339_utc: ts.0,
            raw: s[..consumed].to_owned(),
            assumed_utc: ts.1,
            rest_offset: trimmed_start + consumed,
        });
    }

    if let Some((ts, consumed)) = parse_ctime_prefix(s) {
        return Some(ParsedTimestamp {
            rfc3339_utc: ts,
            raw: s[..consumed].to_owned(),
            assumed_utc: true,
            rest_offset: trimmed_start + consumed,
        });
    }

    None
}

/// Parse a standalone ISO/RFC3339 timestamp string into RFC 3339 UTC.
pub fn parse_iso_timestamp(raw: &str) -> Option<(String, bool)> {
    parse_iso_or_slash(raw.trim())
}

fn parse_iso_or_slash(raw: &str) -> Option<(String, bool)> {
    let ((ts, assumed), consumed) = parse_iso_or_slash_prefix(raw)?;
    if consumed == raw.len() {
        Some((ts, assumed))
    } else {
        None
    }
}

fn parse_iso_or_slash_prefix(s: &str) -> Option<((String, bool), usize)> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let sep = b[4];
    if (sep != b'-' && sep != b'/') || b[7] != sep {
        return None;
    }
    let dt_sep = b[10];
    if dt_sep != b'T' && dt_sep != b't' && dt_sep != b' ' {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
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
        let frac_start = pos + 1;
        let mut frac_end = frac_start;
        while frac_end < b.len() && b[frac_end].is_ascii_digit() {
            frac_end += 1;
        }
        if frac_end > frac_start {
            let digits = &s[frac_start..frac_end];
            let capped = &digits[..digits.len().min(9)];
            frac.push('.');
            frac.push_str(capped);
            pos = frac_end;
        }
    }

    // Optional OpenVPN ` us=123456` suffix when no fractional seconds were present.
    if frac.is_empty() && s[pos..].starts_with(" us=") {
        let us_start = pos + 4;
        let mut us_end = us_start;
        while us_end < b.len() && b[us_end].is_ascii_digit() {
            us_end += 1;
        }
        if us_end > us_start && us_end - us_start <= 6 {
            let us_val = parse_u32_ascii(&b[us_start..us_end])?;
            frac = format!(".{us_val:06}");
            pos = us_end;
        }
    }

    let mut offset_minutes: i64 = 0;
    let mut assumed_utc = true;

    if pos < b.len() {
        match b[pos] {
            b'Z' | b'z' => {
                assumed_utc = false;
                pos += 1;
            }
            b'+' | b'-' => {
                let sign: i64 = if b[pos] == b'+' { 1 } else { -1 };
                if pos + 6 <= b.len() && b[pos + 3] == b':' {
                    if let (Some(oh), Some(om)) = (
                        parse_u32_ascii(&b[pos + 1..pos + 3]),
                        parse_u32_ascii(&b[pos + 4..pos + 6]),
                    ) {
                        if oh <= 23 && om <= 59 {
                            offset_minutes = sign * ((oh as i64) * 60 + (om as i64));
                            assumed_utc = false;
                            pos += 6;
                        }
                    }
                } else if pos + 5 <= b.len() {
                    if let (Some(oh), Some(om)) = (
                        parse_u32_ascii(&b[pos + 1..pos + 3]),
                        parse_u32_ascii(&b[pos + 3..pos + 5]),
                    ) {
                        if oh <= 23 && om <= 59 {
                            offset_minutes = sign * ((oh as i64) * 60 + (om as i64));
                            assumed_utc = false;
                            pos += 5;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Must terminate cleanly at end-of-string or delimiter.
    if pos < b.len()
        && !matches!(
            b[pos],
            b' ' | b'\t' | b'|' | b']' | b',' | b';' | b'\r' | b'\n'
        )
    {
        return None;
    }

    let normalized = format_utc(year, month, day, hour, minute, second, &frac, offset_minutes)?;
    Some(((normalized, assumed_utc), pos))
}

fn parse_ctime_prefix(s: &str) -> Option<(String, usize)> {
    // Format: `Fri Feb 14 10:20:30 2025` or `Fri Feb  4 10:20:30 2025` (24 chars)
    let b = s.as_bytes();
    if b.len() < 24 {
        return None;
    }
    let wday = &s[0..3];
    if !matches!(wday, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun") {
        return None;
    }
    if b[3] != b' ' || b[7] != b' ' || b[10] != b' ' || b[19] != b' ' {
        return None;
    }
    let month = match &s[4..7] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day_str = s[8..10].trim_start();
    let day = parse_u32_ascii(day_str.as_bytes())?;
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let hour = parse_u32_ascii(&b[11..13])?;
    let minute = parse_u32_ascii(&b[14..16])?;
    let second = parse_u32_ascii(&b[17..19])?;
    let year = parse_u32_ascii(&b[20..24])? as i32;

    if b.len() > 24 && !matches!(b[24], b' ' | b'\t' | b'\r' | b'\n') {
        return None;
    }

    validate_date_time(year, month, day, hour, minute, second)?;
    let normalized = format_utc(year, month, day, hour, minute, second, "", 0)?;
    Some((normalized, 24))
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
    fn parses_mullvad_bracketed_timestamp() {
        let p = parse_leading_timestamp("[2025-02-14 14:22:10.123][mullvad_daemon][INFO] ok")
            .unwrap();
        assert_eq!(p.rfc3339_utc, "2025-02-14T14:22:10.123Z");
        assert!(p.assumed_utc);
    }

    #[test]
    fn parses_iso_with_offset_and_converts_to_utc() {
        let p = parse_leading_timestamp("2025-03-01T00:30:00.500+02:00 | INFO | connected")
            .unwrap();
        assert_eq!(p.rfc3339_utc, "2025-02-28T22:30:00.500Z");
        assert!(!p.assumed_utc);
    }

    #[test]
    fn parses_proton_comma_millis_and_tailscale_slash() {
        let p1 = parse_leading_timestamp("2025-02-14 16:30:01,412 [INFO] Connected").unwrap();
        assert_eq!(p1.rfc3339_utc, "2025-02-14T16:30:01.412Z");

        let p2 = parse_leading_timestamp("2025/02/14 08:15:22 State: Running").unwrap();
        assert_eq!(p2.rfc3339_utc, "2025-02-14T08:15:22Z");
    }

    #[test]
    fn parses_openvpn_ctime_and_us_suffix() {
        let p1 =
            parse_leading_timestamp("Fri Feb  4 10:20:30 2025 Initialization Sequence Completed")
                .unwrap();
        assert_eq!(p1.rfc3339_utc, "2025-02-04T10:20:30Z");

        let p2 =
            parse_leading_timestamp("2025-02-14 10:20:30 us=450000 Peer Connection Initiated")
                .unwrap();
        assert_eq!(p2.rfc3339_utc, "2025-02-14T10:20:30.450000Z");
    }

    #[test]
    fn rejects_invalid_dates() {
        assert!(parse_leading_timestamp("2025-02-29T10:00:00Z bad").is_none());
        assert!(parse_leading_timestamp("2024-02-29T10:00:00Z leap").is_some());
        assert!(parse_leading_timestamp("2025-13-01T10:00:00Z bad").is_none());
    }
}
