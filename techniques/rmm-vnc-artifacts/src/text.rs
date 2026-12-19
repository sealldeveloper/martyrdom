//! Text decoding, timestamp normalization, and token extraction helpers.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_LINE_BYTES: usize = 32 * 1024;

/// Decode UTF-8, UTF-16LE, or UTF-16BE bytes into a Rust `String`.
pub fn decode_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    // Heuristic for BOM-less UTF-16LE
    if bytes.len() >= 4 && bytes.len() % 2 == 0 {
        let sample_len = bytes.len().min(64);
        let odd_zeros = bytes[..sample_len]
            .chunks_exact(2)
            .filter(|c| c[0] != 0 && c[1] == 0)
            .count();
        if odd_zeros * 4 >= sample_len {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return String::from_utf16_lossy(&units);
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Extract and normalize a timestamp from a log line into an ISO-8601 string when possible.
///
/// Recognizes:
/// - `YYYY-MM-DDTHH:MM:SS(.fff)?(Z|+HH:MM|-HH:MM)?`
/// - `YYYY-MM-DD HH:MM:SS(.fff)?`
/// - `YYYY/MM/DD HH:MM:SS(.fff)?`
/// - `MM/DD/YYYY HH:MM:SS (AM|PM)?`
/// - Bracketed variants like `[2026-01-15 14:22:01.123]`
pub fn extract_timestamp(line: &str) -> Option<String> {
    let trimmed = line.trim_start_matches(['\u{feff}', ' ', '\t']);

    // Check bracketed prefix first: `[...]`
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let inside = rest[..end].trim();
            if let Some(ts) = parse_timestamp_fragment(inside) {
                return Some(ts);
            }
        }
    }

    // Check first 1..3 whitespace-delimited tokens combined
    let tokens: Vec<&str> = trimmed.split_whitespace().take(4).collect();
    if tokens.is_empty() {
        return None;
    }

    // Single token ISO-8601
    let first_clean = tokens[0].trim_matches(['[', ']', '(', ')', ',', ';']);
    if let Some(ts) = parse_timestamp_fragment(first_clean) {
        return Some(ts);
    }

    // Two tokens: date + time
    if tokens.len() >= 2 {
        let two = format!(
            "{} {}",
            tokens[0].trim_matches(['[', ']', '(', ')']),
            tokens[1].trim_matches(['[', ']', '(', ')', ',', ';'])
        );
        if let Some(ts) = parse_timestamp_fragment(&two) {
            return Some(ts);
        }
    }

    // Three tokens: date + time + AM/PM
    if tokens.len() >= 3 {
        let three = format!(
            "{} {} {}",
            tokens[0].trim_matches(['[', ']', '(', ')']),
            tokens[1].trim_matches(['[', ']', '(', ')']),
            tokens[2].trim_matches(['[', ']', '(', ')', ',', ';'])
        );
        if let Some(ts) = parse_timestamp_fragment(&three) {
            return Some(ts);
        }
    }

    None
}

pub fn parse_timestamp_fragment(s: &str) -> Option<String> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }

    // YYYY-MM-DD[T ]HH:MM:SS... or YYYY/MM/DD[T ]HH:MM:SS...
    if b[0..4].iter().all(u8::is_ascii_digit)
        && (b[4] == b'-' || b[4] == b'/')
        && b[5..7].iter().all(u8::is_ascii_digit)
        && (b[7] == b'-' || b[7] == b'/')
        && b[8..10].iter().all(u8::is_ascii_digit)
        && (b[10] == b'T' || b[10] == b' ')
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
    {
        let year: u16 = s[0..4].parse().ok()?;
        let month: u8 = s[5..7].parse().ok()?;
        let day: u8 = s[8..10].parse().ok()?;
        let mut hour: u8 = s[11..13].parse().ok()?;
        let min: u8 = s[14..16].parse().ok()?;
        let sec: u8 = s[17..19].parse().ok()?;
        if !(1970..=2199).contains(&year)
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || min > 59
            || sec > 60
        {
            return None;
        }
        let tail = s[19..].trim();
        let (suffix, am_pm_adjusted) = parse_tail_and_ampm(tail, &mut hour);
        let _ = am_pm_adjusted;
        return Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}{suffix}"
        ));
    }

    // MM/DD/YYYY HH:MM:SS [AM|PM]
    if b[0..2].iter().all(u8::is_ascii_digit)
        && b[2] == b'/'
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[5] == b'/'
        && b[6..10].iter().all(u8::is_ascii_digit)
        && b[10] == b' '
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
    {
        let month: u8 = s[0..2].parse().ok()?;
        let day: u8 = s[3..5].parse().ok()?;
        let year: u16 = s[6..10].parse().ok()?;
        let mut hour: u8 = s[11..13].parse().ok()?;
        let min: u8 = s[14..16].parse().ok()?;
        let sec: u8 = s[17..19].parse().ok()?;
        if !(1970..=2199).contains(&year)
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || min > 59
            || sec > 60
        {
            return None;
        }
        let tail = s[19..].trim();
        let (suffix, _) = parse_tail_and_ampm(tail, &mut hour);
        return Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}{suffix}"
        ));
    }

    None
}

fn parse_tail_and_ampm(tail: &str, hour: &mut u8) -> (String, bool) {
    let mut rest = tail;
    let mut frac = String::new();
    if let Some(after_dot) = rest.strip_prefix('.').or_else(|| rest.strip_prefix(',')) {
        let digits: String = after_dot
            .chars()
            .take_while(char::is_ascii_digit)
            .take(6)
            .collect();
        if !digits.is_empty() {
            frac = format!(".{digits}");
            rest = &after_dot[digits.len()..];
        }
    }
    let rest_trim = rest.trim();
    if rest_trim.eq_ignore_ascii_case("am") {
        if *hour == 12 {
            *hour = 0;
        }
        return (frac, true);
    }
    if rest_trim.eq_ignore_ascii_case("pm") {
        if *hour >= 1 && *hour < 12 {
            *hour += 12;
        }
        return (frac, true);
    }
    if rest_trim == "Z" || rest_trim == "z" {
        return (format!("{frac}Z"), false);
    }
    if (rest_trim.starts_with('+') || rest_trim.starts_with('-'))
        && rest_trim.len() == 6
        && rest_trim.as_bytes()[3] == b':'
        && rest_trim.as_bytes()[1..3].iter().all(u8::is_ascii_digit)
        && rest_trim.as_bytes()[4..6].iter().all(u8::is_ascii_digit)
    {
        return (format!("{frac}{rest_trim}"), false);
    }
    (frac, false)
}

/// Extract unique IPv4 and bracketed/standalone IPv6 addresses from a line.
pub fn extract_ip_addresses(line: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for raw in line.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '"' | '\'' | '<' | '>' | '=')
    }) {
        if raw.is_empty() {
            continue;
        }
        let cleaned = raw.trim_matches(['[', ']', '.', ':']);
        if cleaned.is_empty() {
            continue;
        }

        // Check IPv4 or IPv4:port
        let host_part = if let Some((h, p)) = cleaned.rsplit_once(':') {
            if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() {
                h
            } else {
                cleaned
            }
        } else {
            cleaned
        };

        if let Ok(v4) = host_part.parse::<Ipv4Addr>() {
            let s = v4.to_string();
            if !ips.contains(&s) {
                ips.push(s);
            }
            continue;
        }

        // Check bracketed IPv6 like [2001:db8::1]:443 or bare IPv6 with at least two colons
        let v6_candidate = if let Some(inner) = raw.strip_prefix('[') {
            inner.split(']').next().unwrap_or("")
        } else {
            raw.trim_matches(['(', ')', ',', ';'])
        };
        if v6_candidate.matches(':').count() >= 2 {
            if let Ok(v6) = v6_candidate.parse::<Ipv6Addr>() {
                let s = v6.to_string();
                if !ips.contains(&s) {
                    ips.push(s);
                }
            }
        }
    }
    ips
}

/// Extract the first plausible email address from a line.
pub fn extract_email(line: &str) -> Option<String> {
    for raw in line.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | '='
            )
    }) {
        let token = raw.trim_matches(['.', ':', '/']);
        let Some((local, domain)) = token.split_once('@') else {
            continue;
        };
        if local.is_empty()
            || domain.len() < 3
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains('@')
        {
            continue;
        }
        if local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
            && domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        {
            return Some(token.to_owned());
        }
    }
    None
}

/// Extract a key=value or key:value parameter (case-insensitive) from a log line.
pub fn extract_kv_value(line: &str, keys: &[&str]) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for key in keys {
        let k = key.to_ascii_lowercase();
        for sep in ['=', ':'] {
            let needle = format!("{k}{sep}");
            let mut search_start = 0;
            while let Some(pos) = lower[search_start..].find(&needle) {
                let abs = search_start + pos;
                let boundary_ok = abs == 0
                    || !lower.as_bytes()[abs - 1].is_ascii_alphanumeric()
                        && lower.as_bytes()[abs - 1] != b'_';
                if boundary_ok {
                    let after = &line[abs + needle.len()..];
                    let val = extract_value_token(after);
                    if !val.is_empty() {
                        return Some(val);
                    }
                }
                search_start = abs + needle.len();
            }
        }
    }
    None
}

fn extract_value_token(after: &str) -> String {
    let trimmed = after.trim_start_matches([' ', '\t']);
    if let Some(rest) = trimmed.strip_prefix('"') {
        return rest.split('"').next().unwrap_or("").trim().to_owned();
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        return rest.split('\'').next().unwrap_or("").trim().to_owned();
    }
    trimmed
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}'))
        .next()
        .unwrap_or("")
        .trim_matches(['"', '\'', '.'])
        .to_owned()
}

/// Percent-decode a URL query component (`+` -> space, `%XX` -> byte).
pub fn percent_decode_query(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extract a UUID/GUID (`8-4-4-4-12` hex digits) from a string if present.
pub fn extract_guid(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.len() < 36 {
        return None;
    }
    for i in 0..=bytes.len() - 36 {
        let w = &bytes[i..i + 36];
        if w[8] == b'-'
            && w[13] == b'-'
            && w[18] == b'-'
            && w[23] == b'-'
            && w[0..8].iter().all(u8::is_ascii_hexdigit)
            && w[9..13].iter().all(u8::is_ascii_hexdigit)
            && w[14..18].iter().all(u8::is_ascii_hexdigit)
            && w[19..23].iter().all(u8::is_ascii_hexdigit)
            && w[24..36].iter().all(u8::is_ascii_hexdigit)
        {
            return std::str::from_utf8(w).ok().map(str::to_owned);
        }
    }
    None
}

/// Split a `host:port` or `host::port` string (including `[ipv6]:port`).
pub fn split_host_port(raw: &str) -> (Option<String>, Option<u16>) {
    let s = raw.trim();
    if s.is_empty() {
        return (None, None);
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .trim_start_matches(':')
                .parse::<u16>()
                .ok();
            return (Some(host.to_owned()), port);
        }
    }
    if let Some((host, port_s)) = s.rsplit_once("::") {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(port) = port_s.parse::<u16>() {
                return (Some(host.to_owned()), Some(port));
            }
        }
    }
    if let Some((host, port_s)) = s.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(port) = port_s.parse::<u16>() {
                return (Some(host.to_owned()), Some(port));
            }
        }
    }
    (Some(s.to_owned()), None)
}
