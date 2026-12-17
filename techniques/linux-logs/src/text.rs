use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicBool},
};

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde_json::{Map, Value, json};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError, source_name},
    parser::{
        BoundedLineReader, Emitter, LineRecord, artifact_for_file, artifact_for_line,
        base_attributes, capped, line_provenance,
    },
};

#[derive(Debug)]
struct Envelope {
    raw_timestamp: String,
    timestamp: Option<String>,
    timezone_basis: String,
    hostname: Option<String>,
    service: Option<String>,
    pid: Option<String>,
    message: String,
}
#[derive(Debug, Default)]
struct AuthDetails {
    event: String,
    outcome: String,
    username: Option<String>,
    source_address: Option<String>,
    source_port: Option<String>,
    authentication_method: Option<String>,
    target_user: Option<String>,
    command: Option<String>,
}

pub fn parse(
    input: &InputMessage,
    kind: &str,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let source = source_name(input);
    let mut failures: BTreeMap<String, Vec<(u64, Option<String>)>> = BTreeMap::new();
    let mut history = crate::packages::History::default();
    while let Some(line) = reader.next_line()? {
        emitter.seen_record(stats)?;
        if matches!(kind, "apt" | "dpkg" | "pacman" | "dnf" | "apk") {
            history.parse(input, &source, kind, &line, config, emitter, stats)?;
            continue;
        }
        if line.text.trim().is_empty() {
            continue;
        }
        match kind {
            "audit" => parse_audit(input, &source, &line, emitter, stats)?,
            "auth" => parse_auth(input, &source, &line, config, &mut failures, emitter, stats)?,
            _ => parse_system(input, &source, &line, config, emitter, stats)?,
        }
    }
    stats.bytes_read = reader.input_bytes();
    if kind == "auth" {
        emit_failure_findings(input, &source, failures, config, emitter, stats)?;
    }
    if reader.decoded_bytes() == 0 && stats.bytes_read > 0 {
        emitter.warning(
            input,
            "EMPTY_DECODED_LOG",
            "input produced no decoded bytes",
            stats,
        )?;
    }
    Ok(())
}

fn parse_auth(
    input: &InputMessage,
    source: &str,
    line: &LineRecord<'_>,
    c: ParseConfig,
    failures: &mut BTreeMap<String, Vec<(u64, Option<String>)>>,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let Some(e) = parse_envelope(line.text, c) else {
        return parse_unframed_system(input, source, line, "auth-log", emitter, stats);
    };
    let details = classify_auth(&e.message);
    if details.event.is_empty() {
        return emit_system(input, source, line, "auth-log", e, emitter, stats);
    }
    let mut a = envelope_attrs("os.authentication_event", source, &e, line);
    a.insert("event".into(), json!(details.event));
    a.insert("outcome".into(), json!(details.outcome));
    optional(&mut a, "username", details.username.clone());
    optional(&mut a, "target_user", details.target_user);
    optional(&mut a, "source_address", details.source_address.clone());
    optional(&mut a, "source_port", details.source_port);
    optional(
        &mut a,
        "authentication_method",
        details.authentication_method,
    );
    optional(&mut a, "command", details.command);
    if details.outcome == "failure" {
        if let Some(src) = details.source_address {
            failures
                .entry(src)
                .or_default()
                .push((line.number, details.username));
        }
    }
    emitter.artifact(
        input,
        artifact_for_line(
            input,
            source,
            "os.authentication_event",
            "linux authentication log",
            line,
            e.timestamp,
            a,
            "restricted",
        ),
        stats,
    )
}

fn classify_auth(message: &str) -> AuthDetails {
    let mut d = AuthDetails::default();
    if let Some(pos) = message.find("Accepted ") {
        let rest = &message[pos + 9..];
        if let Some((method, tail)) = rest.split_once(" for ") {
            d.event = "authentication".into();
            d.outcome = "success".into();
            d.authentication_method = Some(method.into());
            parse_user_from(tail, &mut d);
        }
        return d;
    }
    if let Some(pos) = message.find("Failed ") {
        let rest = &message[pos + 7..];
        if let Some((method, tail)) = rest.split_once(" for ") {
            d.event = "authentication".into();
            d.outcome = "failure".into();
            d.authentication_method = Some(method.into());
            parse_user_from(tail, &mut d);
        }
        return d;
    }
    if message.contains("authentication failure") {
        d.event = "authentication".into();
        d.outcome = "failure".into();
        d.username = kv(message, "user=");
        d.source_address = kv(message, "rhost=").filter(|v| !v.is_empty());
        return d;
    }
    if let Some(tail) = message.split("session opened for user ").nth(1) {
        d.event = "session_open".into();
        d.outcome = "success".into();
        d.username = Some(token(tail));
        return d;
    }
    if let Some(tail) = message.split("session closed for user ").nth(1) {
        d.event = "session_close".into();
        d.outcome = "success".into();
        d.username = Some(token(tail));
        return d;
    }
    if message.contains("Invalid user ") {
        d.event = "invalid_user".into();
        d.outcome = "failure".into();
        if let Some(t) = message.split("Invalid user ").nth(1) {
            d.username = Some(token(t));
            parse_from(t, &mut d);
        }
        return d;
    }
    if message.contains("sudo:") || message.contains("COMMAND=") {
        d.event = "privileged_command".into();
        d.outcome = "observed".into();
        d.username = message
            .split(':')
            .next()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        d.target_user = field_after(message, "USER=");
        d.command = message
            .split("COMMAND=")
            .nth(1)
            .map(str::trim)
            .map(str::to_owned);
        return d;
    }
    if contains_ascii_ignore_case(message, "failed su")
        || contains_ascii_ignore_case(message, "authentication failed")
    {
        d.event = "authentication".into();
        d.outcome = "failure".into();
    }
    d
}
fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    let first = n[0];
    let first_upper = first.to_ascii_uppercase();
    let mut i = 0;
    let limit = h.len() - n.len();
    while i <= limit {
        let b = h[i];
        if (b == first || b == first_upper) && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
        i += 1;
    }
    false
}
fn parse_user_from(tail: &str, d: &mut AuthDetails) {
    let tail = tail.strip_prefix("invalid user ").unwrap_or(tail);
    d.username = Some(token(tail));
    parse_from(tail, d)
}
fn parse_from(tail: &str, d: &mut AuthDetails) {
    if let Some(rest) = tail.split(" from ").nth(1) {
        d.source_address = Some(token(rest));
        if let Some(p) = rest.split(" port ").nth(1) {
            d.source_port = Some(token(p));
        }
    }
}
fn token(s: &str) -> String {
    s.split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(['\'', '"'])
        .to_owned()
}
fn kv(s: &str, needle: &str) -> Option<String> {
    let rest = s.split(needle).nth(1)?;
    Some(token(rest))
}
fn field_after(s: &str, key: &str) -> Option<String> {
    s.split(key)
        .nth(1)
        .map(|v| v.split([' ', ';']).next().unwrap_or("").trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_system(
    input: &InputMessage,
    source: &str,
    line: &LineRecord<'_>,
    c: ParseConfig,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if let Some(e) = parse_envelope(line.text, c) {
        emit_system(input, source, line, "syslog", e, emitter, stats)
    } else {
        parse_unframed_system(input, source, line, "system-log", emitter, stats)
    }
}
fn parse_unframed_system(
    input: &InputMessage,
    source: &str,
    line: &LineRecord<'_>,
    format: &str,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mut a = base_attributes("os.system_log_event", source);
    a.insert("message".into(), json!(capped(line.text, 256 * 1024)));
    a.insert("timestamp_status".into(), json!("unparsed"));
    a.insert(
        "field_provenance".into(),
        json!({"message":line_provenance(line,"message")}),
    );
    emitter.artifact(
        input,
        artifact_for_line(
            input,
            source,
            "os.system_log_event",
            format,
            line,
            None,
            a,
            "restricted",
        ),
        stats,
    )
}
fn emit_system(
    input: &InputMessage,
    source: &str,
    line: &LineRecord<'_>,
    format: &str,
    e: Envelope,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let a = envelope_attrs("os.system_log_event", source, &e, line);
    emitter.artifact(
        input,
        artifact_for_line(
            input,
            source,
            "os.system_log_event",
            format,
            line,
            e.timestamp,
            a,
            "restricted",
        ),
        stats,
    )
}
fn envelope_attrs(
    t: &str,
    source: &str,
    e: &Envelope,
    line: &LineRecord<'_>,
) -> Map<String, Value> {
    let mut a = base_attributes(t, source);
    a.insert("message".into(), json!(capped(&e.message, 256 * 1024)));
    a.insert("timestamp_raw".into(), json!(e.raw_timestamp));
    a.insert("timestamp_basis".into(), json!(e.timezone_basis));
    optional(&mut a, "hostname", e.hostname.clone());
    optional(&mut a, "service", e.service.clone());
    optional(&mut a, "pid", e.pid.clone());
    a.insert(
        "field_provenance".into(),
        json!({"record":line_provenance(line,"record")}),
    );
    a
}

fn parse_envelope(line: &str, c: ParseConfig) -> Option<Envelope> {
    let mut words = line.splitn(2, ' ');
    let first = words.next()?;
    if let Ok(parsed) = DateTime::parse_from_rfc3339(first) {
        let rest = words.next()?;
        let timestamp = Some(
            parsed
                .with_timezone(&Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        );
        return split_envelope(first, timestamp, "explicit-offset", rest);
    }
    if line.len() >= 16 && line.is_ascii() {
        let raw = &line[..15];
        if let Some((month, day, time)) = parse_bsd_syslog_parts(raw) {
            let timestamp = match (c.syslog_year, c.timezone_offset_minutes) {
                (Some(y), Some(o)) => normalize_bsd_parts(y, month, day, time, o),
                _ => None,
            };
            let basis = if timestamp.is_some() {
                "configured-year-and-offset"
            } else {
                "year-or-timezone-unknown"
            };
            return split_envelope(raw, timestamp, basis, line[16..].trim_start());
        }
    }
    None
}
fn parse_bsd_syslog_parts(raw: &str) -> Option<(u32, u32, NaiveTime)> {
    let b = raw.as_bytes();
    if b.len() != 15 || b[3] != b' ' || b[6] != b' ' || b[9] != b':' || b[12] != b':' {
        return None;
    }
    let month = match [
        b[0].to_ascii_lowercase(),
        b[1].to_ascii_lowercase(),
        b[2].to_ascii_lowercase(),
    ] {
        [b'j', b'a', b'n'] => 1,
        [b'f', b'e', b'b'] => 2,
        [b'm', b'a', b'r'] => 3,
        [b'a', b'p', b'r'] => 4,
        [b'm', b'a', b'y'] => 5,
        [b'j', b'u', b'n'] => 6,
        [b'j', b'u', b'l'] => 7,
        [b'a', b'u', b'g'] => 8,
        [b's', b'e', b'p'] => 9,
        [b'o', b'c', b't'] => 10,
        [b'n', b'o', b'v'] => 11,
        [b'd', b'e', b'c'] => 12,
        _ => return None,
    };
    let day = if b[4] == b' ' {
        digit(b[5])?
    } else {
        digit(b[4])? * 10 + digit(b[5])?
    };
    let hour = digit(b[7])? * 10 + digit(b[8])?;
    let minute = digit(b[10])? * 10 + digit(b[11])?;
    let second = digit(b[13])? * 10 + digit(b[14])?;
    NaiveDate::from_ymd_opt(2000, month, day)?;
    let time = NaiveTime::from_hms_opt(hour, minute, second)?;
    Some((month, day, time))
}
fn digit(b: u8) -> Option<u32> {
    b.is_ascii_digit().then(|| (b - b'0') as u32)
}
fn normalize_bsd_parts(
    year: i32,
    month: u32,
    day: u32,
    time: NaiveTime,
    offset_minutes: i32,
) -> Option<String> {
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let n = NaiveDateTime::new(date, time);
    let z = FixedOffset::east_opt(offset_minutes * 60)?;
    z.from_local_datetime(&n).single().map(|v| {
        v.with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    })
}
fn split_envelope(
    raw: &str,
    timestamp: Option<String>,
    basis: &str,
    rest: &str,
) -> Option<Envelope> {
    let (host, body) = rest.split_once(' ')?;
    let (tag, message) = body.split_once(": ").unwrap_or(("", body));
    let (service, pid) =
        if let Some((s, p)) = tag.strip_suffix(']').and_then(|v| v.rsplit_once('[')) {
            (Some(s.into()), Some(p.into()))
        } else if tag.is_empty() {
            (None, None)
        } else {
            (Some(tag.into()), None)
        };
    Some(Envelope {
        raw_timestamp: raw.into(),
        timestamp,
        timezone_basis: basis.into(),
        hostname: Some(host.into()),
        service,
        pid,
        message: message.into(),
    })
}

fn parse_audit(
    input: &InputMessage,
    source: &str,
    line: &LineRecord<'_>,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let fields = parse_key_values(line.text);
    let raw = audit_epoch(line.text);
    let timestamp = raw.as_deref().and_then(unix_fraction);
    let mut a = base_attributes("os.audit_event", source);
    if let Some(t) = fields.get("type") {
        a.insert("record_type".into(), json!(t));
    }
    if let Some(r) = &raw {
        a.insert("timestamp_raw_unix".into(), json!(r));
    }
    a.insert("fields".into(), Value::Object(fields));
    a.insert(
        "field_provenance".into(),
        json!({"record":line_provenance(line,"record")}),
    );
    emitter.artifact(
        input,
        artifact_for_line(
            input,
            source,
            "os.audit_event",
            "Linux audit log",
            line,
            timestamp,
            a,
            "restricted",
        ),
        stats,
    )
}
fn parse_key_values(s: &str) -> Map<String, Value> {
    let mut out = Map::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() && count < 512 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1
        }
        let ks = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1
            }
            continue;
        }
        let key = &s[ks..i];
        i += 1;
        let value;
        if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
            let quote = bytes[i];
            i += 1;
            let start = i;
            let mut escaped = false;
            while i < bytes.len() {
                if bytes[i] == quote && !escaped {
                    break;
                }
                escaped = bytes[i] == b'\\' && !escaped;
                if bytes[i] != b'\\' {
                    escaped = false
                }
                i += 1
            }
            value = s[start..i].replace("\\\"", "\"");
            i = (i + 1).min(bytes.len());
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1
            }
            value = s[start..i].to_owned();
        }
        let mut actual = key.to_owned();
        let mut duplicate = 2;
        while out.contains_key(&actual) {
            actual = format!("{key}_{duplicate}");
            duplicate += 1;
        }
        out.insert(actual, json!(value));
        count += 1
    }
    out
}

fn audit_epoch(line: &str) -> Option<String> {
    let rest = line.split("msg=audit(").nth(1)?;
    Some(rest.split([':', ')']).next()?.to_owned())
}

fn emit_failure_findings(
    input: &InputMessage,
    source_path: &str,
    failures: BTreeMap<String, Vec<(u64, Option<String>)>>,
    c: ParseConfig,
    emitter: &mut Emitter<'_>,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    for (source, events) in failures {
        if (events.len() as u64) < c.repeated_failure_threshold {
            continue;
        }
        let mut a = base_attributes("analysis.repeated_authentication_failures", source_path);
        a.insert(
            "finding_kind".into(),
            json!("repeated-authentication-failures"),
        );
        a.insert("confidence".into(), json!("high"));
        a.insert("source_address".into(), json!(source));
        a.insert("failure_count".into(), json!(events.len().to_string()));
        a.insert(
            "threshold".into(),
            json!(c.repeated_failure_threshold.to_string()),
        );
        a.insert("claim".into(),json!("The source generated repeated authentication failures; this does not by itself prove compromise or malicious intent."));
        a.insert(
            "line_numbers".into(),
            json!(
                events
                    .iter()
                    .take(128)
                    .map(|v| v.0.to_string())
                    .collect::<Vec<_>>()
            ),
        );
        let users = events
            .iter()
            .filter_map(|v| v.1.clone())
            .collect::<std::collections::BTreeSet<_>>();
        a.insert("usernames".into(), json!(users));
        emitter.artifact(
            input,
            artifact_for_file(
                input,
                source_path,
                "analysis.repeated_authentication_failures",
                "linux authentication correlation",
                format!("failed-auth-source:{source}"),
                None,
                a,
                "restricted",
            ),
            stats,
        )?;
    }
    Ok(())
}

fn unix_fraction(raw: &str) -> Option<String> {
    let (sec, frac) = raw.split_once('.').unwrap_or((raw, ""));
    let sec = sec.parse::<i64>().ok()?;
    let mut nanos = 0u32;
    let mut count = 0u32;
    for b in frac.bytes() {
        if b.is_ascii_digit() {
            nanos = nanos * 10 + (b - b'0') as u32;
            count += 1;
            if count == 9 {
                break;
            }
        }
    }
    while count < 9 {
        nanos *= 10;
        count += 1;
    }
    DateTime::<Utc>::from_timestamp(sec, nanos)
        .map(|v| v.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}
fn optional(a: &mut Map<String, Value>, key: &str, v: Option<String>) {
    if let Some(v) = v.filter(|v| !v.is_empty()) {
        a.insert(key.into(), json!(v));
    }
}
