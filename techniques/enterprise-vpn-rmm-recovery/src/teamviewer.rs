//! TeamViewer Windows Registry credential recovery and log parsers
//! (`SOFTWARE`, `Connections_incoming.txt`, `TeamViewer*_Logfile.log`).

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check,
    crypto::decrypt_teamviewer_aes, extract_ip_addresses, opt_str, read_bounded_line,
    sanitize_log_message,
    registry::{HiveKind, RawTeamViewerRegistry},
    time::{find_timestamp_in_line, parse_timestamp_str},
};
use serde_json::{Map, json};
use std::{fs::File, io::BufReader, path::Path, sync::atomic::AtomicBool};

/// Build a `remote.saved_session` artifact from a parsed TeamViewer registry key.
pub fn build_registry_artifact(
    rec: &RawTeamViewerRegistry,
    hive_kind: HiveKind,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> (Artifact, bool) {
    let mut attrs = Map::new();
    attrs.insert("application".into(), json!("TeamViewer"));
    attrs.insert("storage_format".into(), json!(hive_kind.as_str()));
    attrs.insert("session_name".into(), json!(rec.key_name));
    attrs.insert("registry_key_path".into(), json!(rec.registry_key_path));
    attrs.insert("client_id".into(), opt_str(rec.client_id.as_deref()));
    attrs.insert("version".into(), opt_str(rec.version.as_deref()));
    if let Some(ref ip) = rec.proxy_ip {
        attrs.insert("proxy_host".into(), json!(ip));
    }
    if let Some(ref u) = rec.proxy_username {
        attrs.insert("proxy_username".into(), json!(u));
    }
    if let Some(ref u) = rec.meeting_username {
        attrs.insert("user_name".into(), json!(u));
    }

    let mut secret_fields: Vec<&'static str> = Vec::new();
    let mut saw_cipher_blob = false;
    let mut primary_set = false;
    let mut primary_source: Option<&'static str> = None;
    let mut used_aes = false;

    let candidates: [(&'static str, &'static str, Option<&[u8]>); 4] = [
        (
            "SecurityPasswordAES",
            "security_password",
            rec.security_password_aes.as_deref().map(Vec::as_slice),
        ),
        (
            "ServerPasswordAES",
            "server_password",
            rec.server_password_aes.as_deref().map(Vec::as_slice),
        ),
        (
            "OptionsPasswordAES",
            "options_password",
            rec.options_password_aes.as_deref().map(Vec::as_slice),
        ),
        (
            "ProxyPasswordAES",
            "proxy_password",
            rec.proxy_password_aes.as_deref().map(Vec::as_slice),
        ),
    ];

    for (reg_name, secondary_field, blob) in candidates {
        let Some(ct) = blob else {
            continue;
        };
        saw_cipher_blob = true;
        if let Ok(plain) = decrypt_teamviewer_aes(ct) {
            used_aes = true;
            if !primary_set && secondary_field != "proxy_password" {
                attrs.insert("password".into(), json!(plain.as_str()));
                secret_fields.push("password");
                primary_set = true;
                primary_source = Some(reg_name);
            } else {
                attrs.insert(secondary_field.into(), json!(plain.as_str()));
                secret_fields.push(secondary_field);
            }
        }
    }

    if let Some(ref perm_bin) = rec.permanent_password_bin {
        saw_cipher_blob = true;
        if let Ok(plain) = decrypt_teamviewer_aes(perm_bin.as_slice()) {
            used_aes = true;
            if !primary_set {
                attrs.insert("password".into(), json!(plain.as_str()));
                secret_fields.push("password");
                primary_source = Some("PermanentPassword");
            } else {
                attrs.insert("permanent_password".into(), json!(plain.as_str()));
                secret_fields.push("permanent_password");
            }
        }
    } else if let Some(ref perm_str) = rec.permanent_password_str {
        if !primary_set {
            attrs.insert("password".into(), json!(perm_str.as_str()));
            secret_fields.push("password");
            primary_source = Some("PermanentPassword");
        } else {
            attrs.insert("permanent_password".into(), json!(perm_str.as_str()));
            secret_fields.push("permanent_password");
        }
    }

    if let Some(src) = primary_source {
        attrs.insert("password_source_value".into(), json!(src));
    }

    let recovered = !secret_fields.is_empty();
    let sensitivity = if recovered {
        attrs.insert("decryption_state".into(), json!("recovered"));
        attrs.insert(
            "decryption_method".into(),
            json!(if used_aes {
                "teamviewer_static_aes128_cbc"
            } else {
                "plaintext"
            }),
        );
        attrs.insert("decryption_authenticated".into(), json!(false));
        attrs.insert("secret_fields".into(), json!(secret_fields));
        "secret"
    } else if saw_cipher_blob {
        attrs.insert("decryption_state".into(), json!("decryption_failed"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        "private"
    } else {
        attrs.insert("decryption_state".into(), json!("no_password"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        "private"
    };

    let artifact = Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp: rec.timestamp.clone(),
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline TeamViewer registry credential recovery",
            sha256,
            Some(rec.registry_key_path.clone()),
        ),
        sensitivity: sensitivity.into(),
    };
    (artifact, recovered)
}

/// Stream-parse `Connections_incoming.txt` into `remote.rmm_event` artifacts.
#[allow(clippy::too_many_arguments)]
pub fn parse_connections_incoming(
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

        let Some(artifact) =
            parse_incoming_line(line, line_num, source, input_id, sha256)
        else {
            stats.warnings += 1;
            continue;
        };

        if stats.artifacts as usize >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if stats.artifacts % 256 == 0 {
            sink.progress(
                stats.bytes_read,
                None,
                "Parsing TeamViewer Connections_incoming.txt",
            )?;
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "TeamViewer Connections_incoming.txt parse complete",
    )?;
    Ok(stats)
}

fn parse_incoming_line(
    line: &str,
    line_num: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Option<Artifact> {
    let cols: Vec<&str> = if line.contains('\t') {
        line.split('\t').map(str::trim).collect()
    } else {
        // Fallback for space-aligned exports (2+ spaces as separator)
        split_multi_space(line)
    };
    if cols.len() < 4 {
        return None;
    }

    let remote_id = cols[0];
    if remote_id.is_empty() || !remote_id.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let display_name = cols.get(1).copied().filter(|s| !s.is_empty());
    let start_raw = cols.get(2).copied().filter(|s| !s.is_empty());
    let end_raw = cols.get(3).copied().filter(|s| !s.is_empty());
    let windows_user = cols.get(4).copied().filter(|s| !s.is_empty());
    let action = cols.get(5).copied().filter(|s| !s.is_empty());
    let session_id = cols.get(6).copied().filter(|s| !s.is_empty());

    let start_ts = start_raw.and_then(parse_timestamp_str);
    let end_ts = end_raw.and_then(parse_timestamp_str);

    let event_type = match action.map(|a| a.to_ascii_lowercase()).as_deref() {
        Some(a) if a.contains("file") => "file_transfer",
        Some(a) if a.contains("vpn") => "vpn_session",
        Some(a) if a.contains("meeting") || a.contains("presentation") => "meeting",
        _ => "incoming_connection",
    };

    let mut attrs = Map::new();
    attrs.insert("rmm_client".into(), json!("TeamViewer"));
    attrs.insert("direction".into(), json!("incoming"));
    attrs.insert("event_type".into(), json!(event_type));
    attrs.insert("remote_id".into(), json!(remote_id));
    attrs.insert("display_name".into(), opt_str(display_name));
    attrs.insert(
        "start_time".into(),
        opt_str(start_ts.as_ref().map(|t| t.rfc3339_utc.as_str())),
    );
    attrs.insert(
        "end_time".into(),
        opt_str(end_ts.as_ref().map(|t| t.rfc3339_utc.as_str())),
    );
    attrs.insert("raw_start_time".into(), opt_str(start_raw));
    attrs.insert("raw_end_time".into(), opt_str(end_raw));
    attrs.insert("windows_user".into(), opt_str(windows_user));
    attrs.insert("action".into(), opt_str(action));
    attrs.insert("session_id".into(), opt_str(session_id));
    attrs.insert("line_number".into(), json!(line_num));
    if let Some(ref ts) = start_ts {
        attrs.insert("timestamp_assumed_utc".into(), json!(ts.assumed_utc));
    }

    Some(Artifact {
        artifact_type: "remote.rmm_event".into(),
        category: "remote-access".into(),
        timestamp: start_ts.map(|t| t.rfc3339_utc),
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline TeamViewer Connections_incoming.txt parse",
            sha256,
            Some(format!("line:{line_num}")),
        ),
        sensitivity: "private".into(),
    })
}

/// Stream-parse `TeamViewer*_Logfile.log` into `remote.rmm_event` artifacts.
#[allow(clippy::too_many_arguments)]
pub fn parse_logfile(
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

        if let Some(artifact) = parse_logfile_line(line, line_num, source, input_id, sha256) {
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            if stats.artifacts % 256 == 0 {
                sink.progress(stats.bytes_read, None, "Parsing TeamViewer logfile")?;
            }
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "TeamViewer logfile parse complete",
    )?;
    Ok(stats)
}

fn parse_logfile_line(
    line: &str,
    line_num: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Option<Artifact> {
    let lower = line.to_ascii_lowercase();
    let event_type = classify_tv_log_event(&lower)?;
    let ts = find_timestamp_in_line(line);
    let ips = extract_ip_addresses(line);
    let remote_id = extract_tv_remote_id(line);

    let mut attrs = Map::new();
    attrs.insert("rmm_client".into(), json!("TeamViewer"));
    attrs.insert("event_type".into(), json!(event_type));
    attrs.insert("remote_id".into(), opt_str(remote_id.as_deref()));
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
            "offline TeamViewer logfile parse",
            sha256,
            Some(format!("line:{line_num}")),
        ),
        sensitivity: "private".into(),
    })
}

fn classify_tv_log_event(lower: &str) -> Option<&'static str> {
    if lower.contains("filetransfer") || lower.contains("file transfer") {
        return Some("file_transfer");
    }
    if lower.contains("authentication failed")
        || lower.contains("login failed")
        || lower.contains("wrong password")
        || lower.contains("rejected")
    {
        return Some("auth_failed");
    }
    if lower.contains("authentication")
        || lower.contains("logged in")
        || lower.contains("login succeeded")
    {
        return Some("authentication");
    }
    if lower.contains("session started")
        || lower.contains("incoming connection")
        || lower.contains("accepting connection")
        || lower.contains("remote control")
        || lower.contains("remotecontrol")
        || lower.contains("connected to router")
    {
        return Some("session_start");
    }
    if lower.contains("session ended")
        || lower.contains("session closed")
        || lower.contains("disconnected")
        || lower.contains("connection closed")
    {
        return Some("session_end");
    }
    None
}

fn extract_tv_remote_id(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    for marker in [
        "remoteid=",
        "remote_id=",
        "partnerid=",
        "clientid=",
        "participant ",
        "id=",
        "id: ",
    ] {
        if let Some(pos) = lower.find(marker) {
            let after = &line[pos + marker.len()..];
            let token: String = after
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if token.len() >= 8 && token.len() <= 12 {
                return Some(token);
            }
        }
    }
    None
}

fn split_multi_space(line: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b' ' {
            let mut j = i;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if j - i >= 2 {
                let seg = line[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                start = j;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}


