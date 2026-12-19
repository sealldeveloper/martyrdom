//! AnyDesk configuration (`service.conf`, `system.conf`, `user.conf`) and log
//! (`connection_trace.txt`, `ad.trace`) forensic parsers.
//!
//! Preserves `ad.security.pwd_hash` and `ad.security.pwd_salt` verbatim (within bounded
//! field lengths) along with presence booleans.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check,
    extract_ip_addresses, opt_str, push_unique, read_bounded_line, sanitize_log_message,
    time::find_timestamp_in_line,
};
use serde_json::{Map, json};
use std::{fs::File, io::BufReader, path::Path, sync::atomic::AtomicBool};

const MAX_CONF_LINES: usize = 32_768;
const MAX_LIST_ITEMS: usize = 512;

/// Parse AnyDesk `service.conf`, `system.conf`, or `user.conf` into `remote.saved_session`.
#[allow(clippy::too_many_arguments)]
pub fn parse_conf(
    bytes: &[u8],
    basename: &str,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let text = String::from_utf8_lossy(bytes);

    let mut client_id: Option<String> = None;
    let mut alias: Option<String> = None;
    let mut password_hash_present = false;
    let mut password_salt_present = false;
    let mut pwd_hash: Option<String> = None;
    let mut pwd_salt: Option<String> = None;
    let mut interactive_access: Option<String> = None;
    let mut acl_entries: Vec<String> = Vec::new();
    let mut recent_peers: Vec<String> = Vec::new();
    let mut saw_anydesk_key = false;

    for (idx, raw_line) in text.lines().enumerate() {
        if idx >= MAX_CONF_LINES {
            return Err(PluginError::Malformed);
        }
        if idx % 256 == 0 {
            check(cancelled)?;
        }
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let key_lower = key.to_ascii_lowercase();
        if key_lower.starts_with("ad.") {
            saw_anydesk_key = true;
        }

        match key_lower.as_str() {
            "ad.anynet.id" => {
                if !val.is_empty() {
                    client_id = Some(val.to_owned());
                }
            }
            "ad.anynet.alias" => {
                if !val.is_empty() {
                    alias = Some(val.to_owned());
                }
            }
            "ad.security.pwd_hash" => {
                if !val.is_empty() {
                    password_hash_present = true;
                    pwd_hash = Some(sanitize_log_message(val));
                }
            }
            "ad.security.pwd_salt" => {
                if !val.is_empty() {
                    password_salt_present = true;
                    pwd_salt = Some(sanitize_log_message(val));
                }
            }
            "ad.security.interactive_access" => {
                if !val.is_empty() {
                    interactive_access = Some(map_interactive_access(val));
                }
            }
            "ad.security.acl" => {
                for entry in val.split([';', ',']) {
                    let e = entry.trim();
                    if !e.is_empty() && acl_entries.len() < MAX_LIST_ITEMS {
                        push_unique(&mut acl_entries, e.to_owned());
                    }
                }
            }
            "ad.roster.items" | "ad.mru" | "ad.session.last_id" => {
                parse_roster_items(val, &mut recent_peers);
            }
            _ => {
                // Intentionally ignore unknown keys and any other hash/token values.
            }
        }
    }

    if !saw_anydesk_key {
        return Err(PluginError::Malformed);
    }

    let mut attrs = Map::new();
    attrs.insert("application".into(), json!("AnyDesk"));
    attrs.insert("storage_format".into(), json!(basename.to_ascii_lowercase()));
    attrs.insert("client_id".into(), opt_str(client_id.as_deref()));
    if let Some(ref a) = alias {
        attrs.insert("alias".into(), json!(a));
    }
    attrs.insert(
        "has_unattended_password".into(),
        json!(password_hash_present),
    );
    attrs.insert("password_hash_present".into(), json!(password_hash_present));
    attrs.insert("password_salt_present".into(), json!(password_salt_present));
    if let Some(ref h) = pwd_hash {
        attrs.insert("pwd_hash".into(), json!(h));
    }
    if let Some(ref s) = pwd_salt {
        attrs.insert("pwd_salt".into(), json!(s));
    }
    attrs.insert(
        "interactive_access".into(),
        opt_str(interactive_access.as_deref()),
    );
    attrs.insert("acl_entries".into(), json!(acl_entries));
    attrs.insert("recent_peers".into(), json!(recent_peers));
    attrs.insert("decryption_state".into(), json!("not_applicable_hash_only"));

    sink.artifact(Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp: None,
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline AnyDesk configuration parse",
            sha256,
            Some("file".to_owned()),
        ),
        sensitivity: "private".into(),
    })?;

    let bytes_read = bytes.len() as u64;
    sink.progress(bytes_read, Some(bytes_read), "AnyDesk config parse complete")?;
    Ok(ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_read,
        recovered: 0,
        cancelled: false,
    })
}

fn map_interactive_access(raw: &str) -> String {
    match raw.trim() {
        "0" => "never".to_owned(),
        "1" => "allow_always".to_owned(),
        "2" => "allow_when_window_open".to_owned(),
        other => other.to_owned(),
    }
}

fn parse_roster_items(val: &str, out: &mut Vec<String>) {
    for item in val.split(';') {
        if out.len() >= MAX_LIST_ITEMS {
            break;
        }
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        // AnyDesk roster items typically look like `123456789,alias@ad,hostname,...` or `123456789`.
        let mut fields = trimmed.split(',').map(str::trim);
        let id = fields.next().unwrap_or("");
        let alias = fields.next().unwrap_or("");
        let entry = if !id.is_empty() && !alias.is_empty() && alias != id {
            format!("{id} ({alias})")
        } else if !id.is_empty() {
            id.to_owned()
        } else {
            continue;
        };
        push_unique(out, entry);
    }
}

/// Stream-parse AnyDesk `connection_trace.txt` into `remote.rmm_event` artifacts.
#[allow(clippy::too_many_arguments)]
pub fn parse_connection_trace(
    path: &Path,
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
        let line = raw.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(artifact) =
            parse_connection_trace_line(line, line_num, source, input_id, sha256)
        {
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            if stats.artifacts % 256 == 0 {
                sink.progress(
                    stats.bytes_read,
                    None,
                    "Parsing AnyDesk connection_trace.txt",
                )?;
            }
        } else {
            stats.warnings += 1;
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "AnyDesk connection_trace.txt parse complete",
    )?;
    Ok(stats)
}

fn parse_connection_trace_line(
    line: &str,
    line_num: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Option<Artifact> {
    let ts = find_timestamp_in_line(line)?;
    let lower = line.to_ascii_lowercase();

    let (direction, event_type) = if lower.contains("rejected") || lower.contains("denied") {
        let dir = if lower.starts_with("outgoing") {
            "outgoing"
        } else {
            "incoming"
        };
        (dir, "connection_rejected")
    } else if lower.contains("password") || lower.contains("token") {
        let dir = if lower.starts_with("outgoing") {
            "outgoing"
        } else {
            "incoming"
        };
        (dir, "password_accepted")
    } else if lower.starts_with("outgoing") || lower.contains(" outgoing ") {
        ("outgoing", "outgoing_connection")
    } else if lower.starts_with("incoming") || lower.contains(" incoming ") {
        ("incoming", "incoming_connection")
    } else {
        ("unknown", "connection_event")
    };

    let (remote_id, remote_alias) = extract_anydesk_peer(line);
    let ips = extract_ip_addresses(line);

    let mut attrs = Map::new();
    attrs.insert("rmm_client".into(), json!("AnyDesk"));
    attrs.insert("direction".into(), json!(direction));
    attrs.insert("event_type".into(), json!(event_type));
    attrs.insert("remote_id".into(), opt_str(remote_id.as_deref()));
    attrs.insert("remote_alias".into(), opt_str(remote_alias.as_deref()));
    if !ips.is_empty() {
        attrs.insert("ip_addresses".into(), json!(ips));
    }
    attrs.insert("raw_timestamp".into(), json!(ts.raw));
    attrs.insert("timestamp_assumed_utc".into(), json!(ts.assumed_utc));
    attrs.insert("message".into(), json!(sanitize_log_message(line)));
    attrs.insert("line_number".into(), json!(line_num));

    Some(Artifact {
        artifact_type: "remote.rmm_event".into(),
        category: "remote-access".into(),
        timestamp: Some(ts.rfc3339_utc),
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline AnyDesk connection_trace.txt parse",
            sha256,
            Some(format!("line:{line_num}")),
        ),
        sensitivity: "private".into(),
    })
}

/// Stream-parse AnyDesk `ad.trace` into `remote.rmm_event` artifacts.
#[allow(clippy::too_many_arguments)]
pub fn parse_ad_trace(
    path: &Path,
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
        let line = raw.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }

        if let Some(artifact) = parse_ad_trace_line(line, line_num, source, input_id, sha256) {
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            if stats.artifacts % 256 == 0 {
                sink.progress(stats.bytes_read, None, "Parsing AnyDesk ad.trace")?;
            }
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "AnyDesk ad.trace parse complete",
    )?;
    Ok(stats)
}

fn parse_ad_trace_line(
    line: &str,
    line_num: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Option<Artifact> {
    let lower = line.to_ascii_lowercase();
    let event_type = classify_ad_trace_event(&lower)?;
    let ts = find_timestamp_in_line(line);
    let ips = extract_ip_addresses(line);
    let relay_endpoint = extract_relay_endpoint(line);
    let (remote_id, remote_alias) = extract_anydesk_peer(line);

    let mut attrs = Map::new();
    attrs.insert("rmm_client".into(), json!("AnyDesk"));
    attrs.insert("event_type".into(), json!(event_type));
    attrs.insert("remote_id".into(), opt_str(remote_id.as_deref()));
    if let Some(alias) = remote_alias {
        attrs.insert("remote_alias".into(), json!(alias));
    }
    if let Some(relay) = relay_endpoint {
        attrs.insert("relay_endpoint".into(), json!(relay));
    }
    if !ips.is_empty() {
        attrs.insert("ip_addresses".into(), json!(ips));
    }
    attrs.insert("message".into(), json!(sanitize_log_message(line)));
    attrs.insert("line_number".into(), json!(line_num));
    if let Some(ref parsed_ts) = ts {
        attrs.insert("raw_timestamp".into(), json!(parsed_ts.raw));
        attrs.insert("timestamp_assumed_utc".into(), json!(parsed_ts.assumed_utc));
    }

    Some(Artifact {
        artifact_type: "remote.rmm_event".into(),
        category: "remote-access".into(),
        timestamp: ts.map(|t| t.rfc3339_utc),
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline AnyDesk ad.trace parse",
            sha256,
            Some(format!("line:{line_num}")),
        ),
        sensitivity: "private".into(),
    })
}

fn classify_ad_trace_event(lower: &str) -> Option<&'static str> {
    if lower.contains("relay-") && lower.contains("anydesk.com") {
        return Some("relay_connection");
    }
    if lower.contains("incoming session request")
        || lower.contains("accepting from")
        || lower.contains("session started")
        || lower.contains("connection established")
        || lower.contains("logged in from")
    {
        return Some("session_start");
    }
    if lower.contains("session closed")
        || lower.contains("session stopped")
        || lower.contains("session terminated")
        || lower.contains("disconnected")
        || lower.contains("connection closed")
    {
        return Some("session_end");
    }
    if lower.contains("auth") && (lower.contains("failed") || lower.contains("rejected")) {
        return Some("auth_failed");
    }
    if lower.contains("external address") || lower.contains("local endpoint") {
        return Some("network_endpoint");
    }
    None
}

fn extract_relay_endpoint(line: &str) -> Option<String> {
    for tok in line.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '"' | '\'' | '<' | '>')
    }) {
        let lower = tok.to_ascii_lowercase();
        if lower.contains("relay-") && lower.contains("anydesk.com") {
            return Some(tok.trim_matches(['.', ':']).to_owned());
        }
    }
    None
}

fn extract_anydesk_peer(line: &str) -> (Option<String>, Option<String>) {
    let mut remote_id = None;
    let mut remote_alias = None;
    for raw_tok in line.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '"' | '\'' | '[' | ']')
    }) {
        let tok = raw_tok.trim_matches(['.', ':']);
        if tok.is_empty() {
            continue;
        }
        if remote_alias.is_none() && tok.contains("@ad") && tok.len() >= 4 {
            remote_alias = Some(tok.to_owned());
            continue;
        }
        if remote_id.is_none()
            && (9..=11).contains(&tok.len())
            && tok.bytes().all(|b| b.is_ascii_digit())
        {
            remote_id = Some(tok.to_owned());
        }
    }
    (remote_id, remote_alias)
}
