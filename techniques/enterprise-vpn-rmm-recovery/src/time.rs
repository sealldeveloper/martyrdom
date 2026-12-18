//! Timestamp parsing and RFC 3339 UTC normalization helpers for enterprise VPN/RMM logs and configs.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTimestamp {
    pub rfc3339_utc: String,
    pub raw: String,
    pub assumed_utc: bool,
}

/// Convert Unix epoch milliseconds to RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn unix_millis_to_rfc3339(millis: i64) -> Option<String> {
    if !(0..=4_102_444_800_000).contains(&millis) {
        return None;
    }
    unix_secs_to_rfc3339(millis / 1000)
}

/// Convert Unix epoch seconds to RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn unix_secs_to_rfc3339(secs: i64) -> Option<String> {
    if !(0..=4_102_444_800).contains(&secs) {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3600) as u32;
    let minute = ((rem % 3600) / 60) as u32;
    let second = (rem % 60) as u32;
    let (year, month, day) = civil_from_days(days);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Parse common timestamp formats:
/// - `YYYY-MM-DDTHH:MM:SS[Z|±HH:MM]`
/// - `YYYY-MM-DD HH:MM:SS[.mmm]`
/// - `YYYY-MM-DD, HH:MM:SS` (AnyDesk `connection_trace.txt`)
/// - `YYYY/MM/DD HH:MM:SS[.mmm]` (TeamViewer log)
/// - `DD-MM-YYYY HH:MM:SS` (TeamViewer `Connections_incoming.txt`)
/// - `MM/DD/YYYY HH:MM:SS[:mmm|.mmm]` (GlobalProtect `PanGPS.log` / `PanGPA.log`)
/// - `MM/DD/YY HH:MM:SS[:mmm|.mmm]`
pub fn parse_timestamp_str(input: &str) -> Option<ParsedTimestamp> {
    let s = input.trim();
    if s.len() < 17 {
        return None;
    }
    let b = s.as_bytes();

    // 1. YYYY-MM-DD... or YYYY/MM/DD...
    if b.len() >= 19
        && is_digits(&b[0..4])
        && (b[4] == b'-' || b[4] == b'/')
        && is_digits(&b[5..7])
        && b[7] == b[4]
        && is_digits(&b[8..10])
    {
        let year = parse_u32(&s[0..4])?;
        let month = parse_u32(&s[5..7])?;
        let day = parse_u32(&s[8..10])?;
        let rest = &s[10..];
        let time_part = rest
            .strip_prefix('T')
            .or_else(|| rest.strip_prefix('t'))
            .or_else(|| rest.strip_prefix(", "))
            .or_else(|| rest.strip_prefix(','))
            .or_else(|| rest.strip_prefix(' '))?
            .trim_start();
        let (hour, min, sec, assumed_utc, raw_time_len) = parse_hms_and_tz(time_part)?;
        if !valid_ymdhms(year, month, day, hour, min, sec) {
            return None;
        }
        let used = s.len() - time_part.len() + raw_time_len;
        return Some(ParsedTimestamp {
            rfc3339_utc: format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"),
            raw: s[..used].trim().to_owned(),
            assumed_utc,
        });
    }

    // 2. DD-MM-YYYY HH:MM:SS (TeamViewer Connections_incoming.txt)
    if b.len() >= 19
        && is_digits(&b[0..2])
        && b[2] == b'-'
        && is_digits(&b[3..5])
        && b[5] == b'-'
        && is_digits(&b[6..10])
        && (b[10] == b' ' || b[10] == b'T')
    {
        let day = parse_u32(&s[0..2])?;
        let month = parse_u32(&s[3..5])?;
        let year = parse_u32(&s[6..10])?;
        let time_part = s[11..].trim_start();
        let (hour, min, sec, assumed_utc, raw_time_len) = parse_hms_and_tz(time_part)?;
        if !valid_ymdhms(year, month, day, hour, min, sec) {
            return None;
        }
        let used = s.len() - time_part.len() + raw_time_len;
        return Some(ParsedTimestamp {
            rfc3339_utc: format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"),
            raw: s[..used].trim().to_owned(),
            assumed_utc,
        });
    }

    // 3. MM/DD/YYYY HH:MM:SS[:mmm|.mmm] (GlobalProtect PanGPS.log)
    if b.len() >= 19
        && is_digits(&b[0..2])
        && b[2] == b'/'
        && is_digits(&b[3..5])
        && b[5] == b'/'
        && is_digits(&b[6..10])
        && b[10] == b' '
    {
        let month = parse_u32(&s[0..2])?;
        let day = parse_u32(&s[3..5])?;
        let year = parse_u32(&s[6..10])?;
        let time_part = s[11..].trim_start();
        let (hour, min, sec, assumed_utc, raw_time_len) = parse_hms_and_tz(time_part)?;
        if !valid_ymdhms(year, month, day, hour, min, sec) {
            return None;
        }
        let used = s.len() - time_part.len() + raw_time_len;
        return Some(ParsedTimestamp {
            rfc3339_utc: format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"),
            raw: s[..used].trim().to_owned(),
            assumed_utc,
        });
    }

    // 4. MM/DD/YY HH:MM:SS[:mmm|.mmm] (older GlobalProtect logs)
    if b.len() >= 17
        && is_digits(&b[0..2])
        && b[2] == b'/'
        && is_digits(&b[3..5])
        && b[5] == b'/'
        && is_digits(&b[6..8])
        && b[8] == b' '
    {
        let month = parse_u32(&s[0..2])?;
        let day = parse_u32(&s[3..5])?;
        let yy = parse_u32(&s[6..8])?;
        let year = 2000 + yy;
        let time_part = s[9..].trim_start();
        let (hour, min, sec, assumed_utc, raw_time_len) = parse_hms_and_tz(time_part)?;
        if !valid_ymdhms(year, month, day, hour, min, sec) {
            return None;
        }
        let used = s.len() - time_part.len() + raw_time_len;
        return Some(ParsedTimestamp {
            rfc3339_utc: format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"),
            raw: s[..used].trim().to_owned(),
            assumed_utc,
        });
    }

    None
}

/// Find the first embedded timestamp anywhere in a log line.
pub fn find_timestamp_in_line(line: &str) -> Option<ParsedTimestamp> {
    if let Some(ts) = parse_timestamp_str(line) {
        return Some(ts);
    }
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if !bytes[i].is_ascii_digit() {
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            continue;
        }
        if let Some(ts) = parse_timestamp_str(&line[i..]) {
            return Some(ts);
        }
    }
    None
}

fn parse_hms_and_tz(s: &str) -> Option<(u32, u32, u32, bool, usize)> {
    let b = s.as_bytes();
    if b.len() < 8
        || !is_digits(&b[0..2])
        || b[2] != b':'
        || !is_digits(&b[3..5])
        || b[5] != b':'
        || !is_digits(&b[6..8])
    {
        return None;
    }
    let hour = parse_u32(&s[0..2])?;
    let min = parse_u32(&s[3..5])?;
    let sec = parse_u32(&s[6..8])?;
    let mut pos = 8;

    // Optional fractional seconds (.123, ,123, or GlobalProtect :123)
    if pos < b.len() && (b[pos] == b'.' || b[pos] == b',' || b[pos] == b':') {
        let start = pos + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end > start {
            pos = end;
        }
    }

    // Optional timezone marker Z / UTC
    let mut assumed_utc = true;
    if pos < b.len() && (b[pos] == b'Z' || b[pos] == b'z') {
        assumed_utc = false;
        pos += 1;
    } else if s[pos..].starts_with(" UTC") {
        assumed_utc = false;
        pos += 4;
    }

    Some((hour, min, sec, assumed_utc, pos))
}

fn valid_ymdhms(y: u32, m: u32, d: u32, h: u32, min: u32, sec: u32) -> bool {
    (1970..=2100).contains(&y)
        && (1..=12).contains(&m)
        && (1..=31).contains(&d)
        && h <= 23
        && min <= 59
        && sec <= 60
}

fn is_digits(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(u8::is_ascii_digit)
}

fn parse_u32(s: &str) -> Option<u32> {
    s.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_enterprise_log_timestamp_formats() {
        let tv = parse_timestamp_str("12-04-2025 14:22:05").unwrap();
        assert_eq!(tv.rfc3339_utc, "2025-04-12T14:22:05Z");
        assert!(tv.assumed_utc);

        let tv_log = parse_timestamp_str("2025/04/12 14:22:05.456  1234").unwrap();
        assert_eq!(tv_log.rfc3339_utc, "2025-04-12T14:22:05Z");

        let ad = parse_timestamp_str("2025-04-12, 14:22:05").unwrap();
        assert_eq!(ad.rfc3339_utc, "2025-04-12T14:22:05Z");

        let gp = find_timestamp_in_line("P1234-T5678 04/12/2025 14:22:05:123 Info ( 100): Portal").unwrap();
        assert_eq!(gp.rfc3339_utc, "2025-04-12T14:22:05Z");

        let iso = parse_timestamp_str("2025-04-12T14:22:05Z").unwrap();
        assert_eq!(iso.rfc3339_utc, "2025-04-12T14:22:05Z");
        assert!(!iso.assumed_utc);

        let ms = unix_millis_to_rfc3339(1_744_467_725_000).unwrap();
        assert_eq!(ms, "2025-04-12T14:22:05Z");
    }
}
