//! Streaming forensic parser for Palo Alto GlobalProtect logs (`PanGPS.log`, `PanGPA.log`).
//!
//! Preserves parsed GlobalProtect log messages and embedded SAML/cookie/JWT/Bearer/password
//! values verbatim within bounded field lengths.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check,
    extract_ip_addresses, opt_str, read_bounded_line, sanitize_log_message,
    time::find_timestamp_in_line,
};
use serde_json::{Map, json};
use std::{fs::File, io::BufReader, path::Path, sync::atomic::AtomicBool};

/// Stream-parse a GlobalProtect `PanGPS.log` or `PanGPA.log` into `network.vpn_event` artifacts.
#[allow(clippy::too_many_arguments)]
pub fn parse_log_file(
    path: &Path,
    basename: &str,
    max_bytes: u64,
    max_records: usize,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut stats = ParseStats::default();
    let mut buf = Vec::with_capacity(1024);
    let mut line_num = 0u64;

    loop {
        check(cancelled)?;
        let Some(read_bytes) = read_bounded_line(&mut reader, &mut buf)? else {
            break;
        };
        stats.bytes_read = stats.bytes_read.saturating_add(read_bytes as u64);
        if stats.bytes_read > max_bytes {
            return Err(PluginError::InputLimit);
        }
        line_num += 1;

        let raw = String::from_utf8_lossy(&buf);
        let trimmed = raw.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(artifact) =
            parse_gp_line(trimmed, basename, line_num, source, input_id, sha256)
        {
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            if stats.artifacts % 256 == 0 {
                sink.progress(stats.bytes_read, None, "Parsing GlobalProtect log")?;
            }
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "GlobalProtect log parse complete",
    )?;
    Ok(stats)
}

fn parse_gp_line(
    line: &str,
    basename: &str,
    line_num: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Option<Artifact> {
    let lower = line.to_ascii_lowercase();
    let event_type = classify_gp_event(&lower)?;
    let ts = find_timestamp_in_line(line);

    let portal = extract_named_host(line, &["portal=", "portal:", "portal "]);
    let gateway = extract_named_host(line, &["gateway=", "gateway:", "gateway "]);
    let remote_host = gateway
        .clone()
        .or_else(|| portal.clone())
        .or_else(|| extract_named_host(line, &["server=", "host="]));
    let username = extract_username(line);
    let ips = extract_ip_addresses(line);
    let tunnel_ip = if event_type == "ip_assigned" {
        ips.first().cloned()
    } else {
        extract_labeled_ip(line, &["virtual ip", "assigned ip", "tunnel ip", "client ip"])
    };
    let remote_ip = ips.iter().find(|ip| Some(*ip) != tunnel_ip.as_ref()).cloned()
        .or_else(|| ips.first().cloned());

    let message = sanitize_log_message(line);

    let mut attrs = Map::new();
    attrs.insert("vpn_client".into(), json!("globalprotect"));
    attrs.insert("log_component".into(), json!(basename));
    attrs.insert("event_type".into(), json!(event_type));
    attrs.insert("portal".into(), opt_str(portal.as_deref()));
    attrs.insert("gateway".into(), opt_str(gateway.as_deref()));
    attrs.insert("remote_host".into(), opt_str(remote_host.as_deref()));
    attrs.insert("user_name".into(), opt_str(username.as_deref()));
    attrs.insert("tunnel_ip".into(), opt_str(tunnel_ip.as_deref()));
    attrs.insert("remote_ip".into(), opt_str(remote_ip.as_deref()));
    if !ips.is_empty() {
        attrs.insert("ip_addresses".into(), json!(ips));
    }
    attrs.insert("message".into(), json!(message));
    attrs.insert("line_number".into(), json!(line_num));
    if let Some(ref parsed_ts) = ts {
        attrs.insert("raw_timestamp".into(), json!(parsed_ts.raw));
        attrs.insert("timestamp_assumed_utc".into(), json!(parsed_ts.assumed_utc));
    }

    Some(Artifact {
        artifact_type: "network.vpn_event".into(),
        category: "network".into(),
        timestamp: ts.map(|t| t.rfc3339_utc),
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline GlobalProtect log event parse",
            sha256,
            Some(format!("line:{line_num}")),
        ),
        sensitivity: "private".into(),
    })
}

fn classify_gp_event(lower: &str) -> Option<&'static str> {
    if lower.contains("authentication failed")
        || lower.contains("auth failed")
        || lower.contains("login failed")
        || lower.contains("invalid username or password")
        || lower.contains("pre-login failed")
        || lower.contains("prelogin failed")
        || lower.contains("certificate verification failed")
        || lower.contains("saml auth failed")
    {
        return Some("auth_failed");
    }
    if lower.contains("assigned ip")
        || lower.contains("virtual ip")
        || lower.contains("tunnel ip")
        || lower.contains("setipaddress")
        || lower.contains("client ip:")
        || lower.contains("ip address is ")
    {
        return Some("ip_assigned");
    }
    if lower.contains("tunnel is up")
        || lower.contains("vpn connected")
        || lower.contains("connected to gateway")
        || lower.contains("ipsec tunnel established")
        || lower.contains("ssl tunnel established")
        || lower.contains("state changed to connected")
    {
        return Some("connected");
    }
    if lower.contains("tunnel is down")
        || lower.contains("disconnected")
        || lower.contains("disconnecting")
        || lower.contains("vpn disconnect")
        || lower.contains("logout succeeded")
        || lower.contains("user logged out")
        || lower.contains("session terminated")
    {
        return Some("disconnected");
    }
    if lower.contains("connecting to portal")
        || lower.contains("portal config")
        || lower.contains("portal=")
        || lower.contains("portal:")
    {
        return Some("portal_connect");
    }
    if lower.contains("connecting to gateway")
        || lower.contains("gateway=")
        || lower.contains("gateway:")
        || lower.contains("best gateway")
    {
        return Some("gateway_connect");
    }
    None
}

fn extract_named_host(line: &str, markers: &[&str]) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for marker in markers {
        let mut offset = 0usize;
        while let Some(rel) = lower[offset..].find(marker) {
            let pos = offset + rel;
            let val_start = pos + marker.len();
            offset = val_start;
            let rest = line[val_start..].trim_start();
            let tok = rest
                .split(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '"' | '\'' | '<' | '>')
                })
                .next()
                .unwrap_or("")
                .trim_matches(['.', ':', '/']);
            if is_plausible_host(tok) {
                return Some(tok.to_owned());
            }
        }
    }
    None
}

fn is_plausible_host(tok: &str) -> bool {
    if tok.len() < 4
        || tok.len() > 253
        || tok.eq_ignore_ascii_case("config")
        || tok.eq_ignore_ascii_case("status")
        || tok.eq_ignore_ascii_case("connected")
        || tok.eq_ignore_ascii_case("disconnected")
    {
        return false;
    }
    tok.contains('.')
        && tok
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}

fn extract_username(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for marker in ["username=", "username:", "user=", "user:", "user "] {
        if let Some(pos) = lower.find(marker) {
            let before_ok = pos == 0
                || !line.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && line.as_bytes()[pos - 1] != b'_';
            if !before_ok {
                continue;
            }
            let rest = line[pos + marker.len()..].trim_start();
            let tok = rest
                .split(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '"' | '\'' | '<' | '>')
                })
                .next()
                .unwrap_or("")
                .trim_matches(['.', ':']);
            if !tok.is_empty()
                && tok.len() <= 128
                && !tok.eq_ignore_ascii_case("logged")
                && !tok.eq_ignore_ascii_case("is")
                && !tok.eq_ignore_ascii_case("authentication")
            {
                return Some(tok.to_owned());
            }
        }
    }
    None
}

fn extract_labeled_ip(line: &str, labels: &[&str]) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for label in labels {
        if let Some(pos) = lower.find(label) {
            let after = &line[pos + label.len()..];
            let ips = extract_ip_addresses(after);
            if let Some(ip) = ips.into_iter().next() {
                return Some(ip);
            }
        }
    }
    None
}
