//! Pure-Rust bounded timestamp parsing and normalization to RFC 3339 UTC.

/// Normalized timestamp parsed from the start of a log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTimestamp {
    /// Normalized RFC 3339 UTC timestamp (e.g. `2024-02-15T14:22:10Z` or with fractional seconds).
    pub rfc3339_utc: String,
    /// Original timestamp slice extracted from the input.
    pub raw: String,
    /// True if no timezone offset was present and UTC was assumed.
    pub assumed_utc: bool,
    /// Byte offset in the input immediately after the consumed timestamp (and closing bracket if any).
    pub rest_offset: usize,
}

/// Convert Unix epoch seconds to an RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
/// Returns `None` for zero, negative, or out-of-range timestamps (> year 9999).
pub fn unix_epoch_to_rfc3339(secs: i64) -> Option<String> {
    if secs <= 0 || secs > 253_402_300_799 {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    let second = sec_of_day % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Parse an ASCII decimal Unix epoch timestamp (seconds or milliseconds) to RFC 3339 UTC.
pub fn parse_unix_epoch_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val = trimmed.parse::<i64>().ok()?;
    if val <= 0 {
        return None;
    }
    // Heuristic: values >= 10^12 are milliseconds since epoch.
    if val >= 1_000_000_000_000 {
        let secs = val / 1000;
        let millis = (val % 1000) as u32;
        let base = unix_epoch_to_rfc3339(secs)?;
        if millis == 0 {
            Some(base)
        } else {
            let trimmed_base = base.strip_suffix('Z').unwrap_or(&base);
            Some(format!("{trimmed_base}.{millis:03}Z"))
        }
    } else {
        unix_epoch_to_rfc3339(val)
    }
}

/// Parse a standalone ISO/RFC3339 or Unreal/Epic timestamp string into `(rfc3339_utc, assumed_utc)`.
pub fn parse_iso_timestamp(raw: &str) -> Option<(String, bool)> {
    let s = raw.trim();
    if let Some(((ts, assumed), consumed)) = parse_iso_or_slash_prefix(s)
        && consumed == s.len()
    {
        return Some((ts, assumed));
    }
    if let Some((ts, consumed)) = parse_unreal_prefix(s)
        && consumed == s.len()
    {
        return Some((ts, true));
    }
    None
}

/// Parse a leading timestamp from a log line.
///
/// Supported forms:
/// - `[YYYY-MM-DD HH:MM:SS(.fff)?]` (Steam connection logs, ISO bracketed logs)
/// - `[YYYY.MM.DD-HH.MM.SS:fff]` (Unreal Engine / EpicGamesLauncher.log)
/// - `[DDMonYYYY HH:MM:SS(.fff)?]` (Modded Minecraft logs)
/// - `YYYY-MM-DD[T ]HH:MM:SS([.,]f+)?(Z|[+-]HH:?MM)?` (Roblox logs, ISO logs)
/// - `YYYY.MM.DD-HH.MM.SS:fff` (Unbracketed Unreal log timestamp)
pub fn parse_leading_timestamp(line: &str) -> Option<ParsedTimestamp> {
    let trimmed_start = line.len() - line.trim_start_matches([' ', '\t']).len();
    let s = &line[trimmed_start..];

    if let Some(inner) = s.strip_prefix('[')
        && let Some(close) = inner.find(']')
    {
        let raw = inner[..close].trim();
        if let Some((rfc3339_utc, assumed_utc)) = parse_iso_timestamp(raw) {
            return Some(ParsedTimestamp {
                rfc3339_utc,
                raw: raw.to_owned(),
                assumed_utc,
                rest_offset: trimmed_start + 1 + close + 1,
            });
        }
        if let Some(rfc3339_utc) = parse_dd_mon_yyyy(raw) {
            return Some(ParsedTimestamp {
                rfc3339_utc,
                raw: raw.to_owned(),
                assumed_utc: true,
                rest_offset: trimmed_start + 1 + close + 1,
            });
        }
    }

    if let Some(((rfc3339_utc, assumed_utc), consumed)) = parse_iso_or_slash_prefix(s) {
        return Some(ParsedTimestamp {
            rfc3339_utc,
            raw: s[..consumed].to_owned(),
            assumed_utc,
            rest_offset: trimmed_start + consumed,
        });
    }

    if let Some((rfc3339_utc, consumed)) = parse_unreal_prefix(s) {
        return Some(ParsedTimestamp {
            rfc3339_utc,
            raw: s[..consumed].to_owned(),
            assumed_utc: true,
            rest_offset: trimmed_start + consumed,
        });
    }

    None
}

/// Extract a leading `[HH:MM:SS]` or `[HH:MM:SS.fff]` time-only token (used by Minecraft `latest.log`).
pub fn parse_leading_time_only(line: &str) -> Option<(String, usize)> {
    let trimmed_start = line.len() - line.trim_start_matches([' ', '\t']).len();
    let s = &line[trimmed_start..];
    let inner = s.strip_prefix('[')?;
    let close = inner.find(']')?;
    let raw = inner[..close].trim();
    let b = raw.as_bytes();
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let hour = parse_u32_ascii(&b[0..2])?;
    let minute = parse_u32_ascii(&b[3..5])?;
    let second = parse_u32_ascii(&b[6..8])?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if b.len() > 8 {
        if b[8] != b'.' && b[8] != b',' {
            return None;
        }
        if b.len() == 9 || !b[9..].iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    Some((raw.to_owned(), trimmed_start + 1 + close + 1))
}

/// Parse Unreal Engine log format `YYYY.MM.DD-HH.MM.SS:fff` (or without `:fff`).
fn parse_unreal_prefix(s: &str) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    if b[4] != b'.' || b[7] != b'.' || b[10] != b'-' || b[13] != b'.' || b[16] != b'.' {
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
    if pos < b.len() && (b[pos] == b':' || b[pos] == b'.') {
        let start = pos + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end > start {
            let digits = &s[start..end];
            let capped = &digits[..digits.len().min(9)];
            frac.push('.');
            frac.push_str(capped);
            pos = end;
        }
    }

    Some((
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{frac}Z"),
        pos,
    ))
}

/// Parse `DDMonYYYY HH:MM:SS(.fff)?` (e.g. `15Feb2024 14:22:05.123`).
fn parse_dd_mon_yyyy(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    if b.len() < 18 || b[9] != b' ' || b[12] != b':' || b[15] != b':' {
        return None;
    }
    let day = parse_u32_ascii(&b[0..2])?;
    let month = parse_month_abbr(&raw[2..5])?;
    let year = parse_u32_ascii(&b[5..9])? as i32;
    let hour = parse_u32_ascii(&b[10..12])?;
    let minute = parse_u32_ascii(&b[13..15])?;
    let second = parse_u32_ascii(&b[16..18])?;
    validate_date_time(year, month, day, hour, minute, second)?;

    let mut frac = String::new();
    if b.len() > 18 {
        if b[18] != b'.' && b[18] != b',' {
            return None;
        }
        let digits = &raw[19..];
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let capped = &digits[..digits.len().min(9)];
        frac.push('.');
        frac.push_str(capped);
    }

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{frac}Z"
    ))
}

fn parse_month_abbr(m: &str) -> Option<u32> {
    match m.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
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

    let mut offset_secs: i64 = 0;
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
                    ) && oh <= 23
                        && om <= 59
                    {
                        offset_secs = sign * (oh as i64 * 3600 + om as i64 * 60);
                        assumed_utc = false;
                        pos += 6;
                    }
                } else if pos + 5 <= b.len()
                    && let (Some(oh), Some(om)) = (
                        parse_u32_ascii(&b[pos + 1..pos + 3]),
                        parse_u32_ascii(&b[pos + 3..pos + 5]),
                    )
                    && oh <= 23
                    && om <= 59
                {
                    offset_secs = sign * (oh as i64 * 3600 + om as i64 * 60);
                    assumed_utc = false;
                    pos += 5;
                }
            }
            _ => {}
        }
    }

    if offset_secs == 0 {
        let formatted =
            format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{frac}Z");
        return Some(((formatted, assumed_utc), pos));
    }

    let total_secs = days_from_civil(year, month, day) * 86_400
        + hour as i64 * 3600
        + minute as i64 * 60
        + second as i64
        - offset_secs;
    let base = unix_epoch_to_rfc3339(total_secs)?;
    let formatted = if frac.is_empty() {
        base
    } else {
        let stripped = base.strip_suffix('Z').unwrap_or(&base);
        format!("{stripped}{frac}Z")
    };
    Some(((formatted, assumed_utc), pos))
}

fn parse_u32_ascii(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

fn validate_date_time(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<()> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    Some(())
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

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Howard Hinnant's days-to-civil algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_unix_epoch_to_rfc3339() {
        assert_eq!(
            unix_epoch_to_rfc3339(1_708_000_000).as_deref(),
            Some("2024-02-15T12:26:40Z")
        );
        assert_eq!(unix_epoch_to_rfc3339(0), None);
        assert_eq!(unix_epoch_to_rfc3339(-5), None);
    }

    #[test]
    fn parses_unreal_steam_roblox_and_minecraft_timestamps() {
        let ue = parse_leading_timestamp("[2024.02.15-14.22.10:123][  0]LogOnline").unwrap();
        assert_eq!(ue.rfc3339_utc, "2024-02-15T14:22:10.123Z");
        assert!(ue.assumed_utc);

        let steam = parse_leading_timestamp("[2024-02-15 10:22:31] [0,0] SetSteamID").unwrap();
        assert_eq!(steam.rfc3339_utc, "2024-02-15T10:22:31Z");

        let rbx = parse_leading_timestamp("2024-02-15T18:45:12.345Z,12.345,1a2b").unwrap();
        assert_eq!(rbx.rfc3339_utc, "2024-02-15T18:45:12.345Z");
        assert!(!rbx.assumed_utc);

        let offset = parse_iso_timestamp("2024-02-15T14:00:00-05:00").unwrap();
        assert_eq!(offset.0, "2024-02-15T19:00:00Z");
        assert!(!offset.1);

        let mc_time = parse_leading_time_only("[14:22:05] [Render thread/INFO]: test").unwrap();
        assert_eq!(mc_time.0, "14:22:05");
    }
}
