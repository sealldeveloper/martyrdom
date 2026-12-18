//! Streaming forensic parser for Palo Alto GlobalProtect logs (`PanGPS.log`, `PanGPA.log`).
//!
//! Security invariant: SAML assertions/responses, portal/prelogin auth cookies, bearer/session
//! tokens, and passwords are redacted BEFORE field extraction and message emission so zero
//! token material can leak into any emitted artifact.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check,
    extract_ip_addresses, opt_str, read_bounded_line,
    time::find_timestamp_in_line,
};
use serde_json::{Map, json};
use std::{fs::File, io::BufReader, path::Path, sync::atomic::AtomicBool};

const MAX_MESSAGE_CHARS: usize = 1024;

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

        // Redact sensitive tokens BEFORE classification, extraction, or emission.
        let redacted = redact_globalprotect_secrets(trimmed);
        if let Some(artifact) =
            parse_gp_line(&redacted, basename, line_num, source, input_id, sha256)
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
    redacted_line: &str,
    basename: &str,
    line_num: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Option<Artifact> {
    let lower = redacted_line.to_ascii_lowercase();
    let event_type = classify_gp_event(&lower)?;
    let ts = find_timestamp_in_line(redacted_line);

    let portal = extract_named_host(redacted_line, &["portal=", "portal:", "portal "]);
    let gateway = extract_named_host(redacted_line, &["gateway=", "gateway:", "gateway "]);
    let remote_host = gateway
        .clone()
        .or_else(|| portal.clone())
        .or_else(|| extract_named_host(redacted_line, &["server=", "host="]));
    let username = extract_username(redacted_line);
    let ips = extract_ip_addresses(redacted_line);
    let tunnel_ip = if event_type == "ip_assigned" {
        ips.first().cloned()
    } else {
        extract_labeled_ip(redacted_line, &["virtual ip", "assigned ip", "tunnel ip", "client ip"])
    };
    let remote_ip = ips.iter().find(|ip| Some(*ip) != tunnel_ip.as_ref()).cloned()
        .or_else(|| ips.first().cloned());

    let message = bound_message(redacted_line);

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

/// Redact all SAML assertions/responses, portal/prelogin/auth cookies, session/bearer tokens,
/// JWTs, and passwords from a GlobalProtect log line.
pub fn redact_globalprotect_secrets(input: &str) -> String {
    let mut s: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();

    // 1. Redact XML-tagged secret elements like `<portal-userauthcookie>...</portal-userauthcookie>`.
    const XML_TAGS: &[&str] = &[
        "portal-userauthcookie",
        "portal-prelogonuserauthcookie",
        "prelogin-cookie",
        "userauthcookie",
        "authcookie",
        "cookie",
        "saml-response",
        "saml-request",
        "samlresponse",
        "samlrequest",
        "passwd",
        "password",
        "session-token",
        "token",
    ];
    for tag in XML_TAGS {
        s = redact_xml_tag_case_insensitive(&s, tag);
    }

    // 2. Redact key=value / key: value tokens (case-insensitive).
    const KV_KEYS: &[&str] = &[
        "portal-userauthcookie",
        "portal-prelogonuserauthcookie",
        "prelogin-cookie",
        "saml-auth-cookie",
        "userauthcookie",
        "authcookie",
        "set-cookie",
        "cookie",
        "samlresponse",
        "samlrequest",
        "saml-response",
        "saml-request",
        "saml_response",
        "saml_token",
        "saml-token",
        "session-token",
        "session_token",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "password",
        "passwd",
        "authorization",
    ];
    for key in KV_KEYS {
        s = redact_kv_case_insensitive(&s, key);
    }

    // 3. Redact `Bearer <token>` patterns.
    s = redact_bearer_tokens(&s);

    // 4. Redact JWT-like `eyJ...` three-segment tokens.
    s = redact_jwt_tokens(&s);

    s
}

fn redact_xml_tag_case_insensitive(input: &str, tag: &str) -> String {
    let open_pat = format!("<{tag}>");
    let close_pat = format!("</{tag}>");
    let mut out = input.to_owned();
    let mut search_from = 0usize;

    loop {
        let lower = out.to_ascii_lowercase();
        let Some(rel_open) = lower[search_from..].find(&open_pat) else {
            break;
        };
        let open_start = search_from + rel_open;
        let val_start = open_start + open_pat.len();
        if let Some(rel_close) = lower[val_start..].find(&close_pat) {
            let val_end = val_start + rel_close;
            if &out[val_start..val_end] != "[REDACTED]" {
                out.replace_range(val_start..val_end, "[REDACTED]");
            }
            search_from = val_start + "[REDACTED]".len() + close_pat.len();
        } else {
            // Unclosed tag on truncated line: redact through end of line.
            out.replace_range(val_start..out.len(), "[REDACTED]");
            break;
        }
        if search_from >= out.len() {
            break;
        }
    }
    out
}

fn redact_kv_case_insensitive(input: &str, key: &str) -> String {
    let mut out = input.to_owned();
    let mut search_from = 0usize;

    while search_from < out.len() {
        let lower = out.to_ascii_lowercase();
        let Some(rel) = lower[search_from..].find(key) else {
            break;
        };
        let pos = search_from + rel;
        let before_ok = pos == 0
            || !out.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && out.as_bytes()[pos - 1] != b'-'
                && out.as_bytes()[pos - 1] != b'_';
        let after_key = pos + key.len();
        if !before_ok || after_key >= out.len() {
            search_from = after_key;
            continue;
        }

        // Check separator (`=` or `:`) possibly preceded by optional space.
        let mut sep_idx = after_key;
        while sep_idx < out.len() && out.as_bytes()[sep_idx] == b' ' {
            sep_idx += 1;
        }
        if sep_idx >= out.len()
            || (out.as_bytes()[sep_idx] != b'=' && out.as_bytes()[sep_idx] != b':')
        {
            search_from = after_key;
            continue;
        }

        let mut val_start = sep_idx + 1;
        while val_start < out.len() && out.as_bytes()[val_start] == b' ' {
            val_start += 1;
        }
        if val_start >= out.len() {
            break;
        }

        let val_end = if out.as_bytes()[val_start] == b'"' || out.as_bytes()[val_start] == b'\'' {
            let quote = out.as_bytes()[val_start];
            let inner = val_start + 1;
            out[inner..]
                .find(quote as char)
                .map_or(out.len(), |r| inner + r + 1)
        } else {
            out[val_start..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | '&' | ')' | ']' | '}' | '<' | '>')
                })
                .map_or(out.len(), |r| val_start + r)
        };

        if val_end > val_start && &out[val_start..val_end] != "[REDACTED]" {
            out.replace_range(val_start..val_end, "[REDACTED]");
            search_from = val_start + "[REDACTED]".len();
        } else {
            search_from = val_end.max(after_key);
        }
    }
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = input.to_owned();
    let mut search_from = 0usize;
    while search_from < out.len() {
        let lower = out.to_ascii_lowercase();
        let Some(rel) = lower[search_from..].find("bearer ") else {
            break;
        };
        let pos = search_from + rel;
        let val_start = pos + "bearer ".len();
        let val_end = out[val_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')'))
            .map_or(out.len(), |r| val_start + r);
        if val_end > val_start && &out[val_start..val_end] != "[REDACTED]" {
            out.replace_range(val_start..val_end, "[REDACTED]");
            search_from = val_start + "[REDACTED]".len();
        } else {
            search_from = val_end.max(val_start);
        }
    }
    out
}

fn redact_jwt_tokens(input: &str) -> String {
    let mut out = input.to_owned();
    let mut search_from = 0usize;
    while search_from < out.len() {
        let Some(rel) = out[search_from..].find("eyJ") else {
            break;
        };
        let pos = search_from + rel;
        let end = out[pos..]
            .find(|c: char| {
                !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '=')
            })
            .map_or(out.len(), |r| pos + r);
        let candidate = &out[pos..end];
        if candidate.len() >= 24 && candidate.matches('.').count() >= 2 {
            out.replace_range(pos..end, "[REDACTED]");
            search_from = pos + "[REDACTED]".len();
        } else {
            search_from = end.max(pos + 3);
        }
    }
    out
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
        || tok.contains("[REDACTED]")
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
                && !tok.contains("[REDACTED]")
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

fn bound_message(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() > MAX_MESSAGE_CHARS {
        let mut out: String = trimmed.chars().take(MAX_MESSAGE_CHARS).collect();
        out.push_str("...");
        out
    } else {
        trimmed.to_owned()
    }
}
