//! Offline forensic parser for Splashtop logs (`SPLog.txt`, `SRFeature*.log`, `agent_log.txt`).

use crate::{
    Artifact, PLUGIN_ID, PLUGIN_VERSION, PluginError, Provenance, check,
    text::{
        MAX_LINE_BYTES, decode_text, extract_email, extract_guid, extract_ip_addresses,
        extract_kv_value, extract_timestamp,
    },
};
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;

/// Parse Splashtop log files into `remote.log_event` artifacts.
pub fn parse_log(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    max_artifacts: usize,
    cancelled: &AtomicBool,
) -> Result<(Vec<Artifact>, u64), PluginError> {
    check(cancelled)?;
    let text = decode_text(bytes);
    let mut artifacts = Vec::new();
    let mut warnings = 0u64;

    for (idx, raw_line) in text.lines().enumerate() {
        check(cancelled)?;
        if raw_line.len() > MAX_LINE_BYTES {
            warnings += 1;
            continue;
        }
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let Some(event_type) = classify_splashtop_event(&lower) else {
            continue;
        };

        if artifacts.len() >= max_artifacts {
            return Err(PluginError::ArtifactLimit(max_artifacts));
        }

        let timestamp = extract_timestamp(line);
        let remote_account = extract_kv_value(
            line,
            &["account", "email", "user", "splashtop_id", "client_account"],
        )
        .or_else(|| extract_email(line));
        let device_id = extract_kv_value(
            line,
            &["device_id", "deviceid", "client_id", "clientid", "uuid", "machine_name"],
        )
        .or_else(|| extract_guid(line));
        let session_id = extract_kv_value(line, &["session_id", "sessionid", "sid"]);
        let ips = extract_ip_addresses(line);
        let file_path = extract_file_transfer_path(line, event_type == "file_transfer");

        let mut attributes = Map::new();
        attributes.insert("client".into(), json!("Splashtop"));
        attributes.insert("application".into(), json!("Splashtop"));
        attributes.insert("event_type".into(), json!(event_type));
        attributes.insert("line_number".into(), json!(idx + 1));
        attributes.insert("line_text".into(), json!(line));

        if let Some(acct) = remote_account {
            attributes.insert("remote_account".into(), json!(acct));
        }
        if let Some(dev) = device_id {
            attributes.insert("device_id".into(), json!(dev));
        }
        if let Some(sid) = session_id {
            attributes.insert("session_id".into(), json!(sid));
        }
        if !ips.is_empty() {
            attributes.insert("ip_addresses".into(), json!(ips));
        }
        if let Some(fp) = file_path {
            attributes.insert("file_path".into(), json!(fp));
        }

        artifacts.push(Artifact {
            artifact_type: "remote.log_event".into(),
            category: "remote-access".into(),
            timestamp,
            attributes,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input_id.to_owned(),
                operation: "offline Splashtop log parsing".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256.to_owned(),
            },
            sensitivity: "private".into(),
        });
    }

    Ok((artifacts, warnings))
}

fn classify_splashtop_event(lower: &str) -> Option<&'static str> {
    if lower.contains("file transfer")
        || lower.contains("filetransfer")
        || lower.contains("transferfile")
        || lower.contains("sendfile")
        || lower.contains("recvfile")
        || lower.contains("upload")
        || lower.contains("download")
    {
        return Some("file_transfer");
    }
    if lower.contains("session end")
        || lower.contains("endsession")
        || lower.contains("onsessionend")
        || lower.contains("disconnected")
        || lower.contains("connection closed")
        || lower.contains("logout")
    {
        return Some("session_end");
    }
    if lower.contains("session start")
        || lower.contains("startsession")
        || lower.contains("onsessionstart")
        || lower.contains("client connected")
        || lower.contains("connection established")
        || lower.contains("incoming connection")
    {
        return Some("session_start");
    }
    if lower.contains("authenticate") || lower.contains("login") || lower.contains("auth ") {
        return Some("authentication");
    }
    if lower.contains("session") || lower.contains("connected") || lower.contains("remote ip") {
        return Some("connection_event");
    }
    None
}

fn extract_file_transfer_path(line: &str, is_transfer: bool) -> Option<String> {
    if let Some(v) = extract_kv_value(line, &["file", "filepath", "file_path", "path", "src", "dst"]) {
        if v.contains('\\') || v.contains('/') || v.contains('.') {
            return Some(v);
        }
    }
    if !is_transfer {
        return None;
    }
    // Look for quoted or unquoted Windows drive paths (e.g. C:\Users\...) or POSIX paths (/home/...)
    if let Some(pos) = find_windows_drive_path(line) {
        let rest = &line[pos..];
        let end = rest
            .find(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '\r' | '\n'))
            .unwrap_or(rest.len());
        let candidate = rest[..end].trim();
        if candidate.len() >= 4 {
            return Some(candidate.to_owned());
        }
    }
    for token in line.split_whitespace() {
        let cleaned = token.trim_matches(['"', '\'', ',', ';', '(', ')', '[', ']']);
        if cleaned.starts_with('/') && cleaned.len() > 2 && !cleaned.starts_with("//") {
            return Some(cleaned.to_owned());
        }
    }
    None
}

fn find_windows_drive_path(line: &str) -> Option<usize> {
    let b = line.as_bytes();
    if b.len() < 3 {
        return None;
    }
    for i in 0..b.len() - 2 {
        if b[i].is_ascii_alphabetic()
            && b[i + 1] == b':'
            && (b[i + 2] == b'\\' || b[i + 2] == b'/')
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
        {
            return Some(i);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_splashtop_splog_sessions_and_file_transfers() {
        let log = "\
[2026-01-21 09:15:00.250] INFO Session started account=tech@msp.test device_id=DEV-8899 remote_ip=198.51.100.12
[2026-01-21 09:16:30.000] INFO FileTransfer upload file=\"C:\\Users\\alice\\Documents\\report.pdf\" client_id=DEV-8899
[2026-01-21 09:20:45.100] INFO Session ended account=tech@msp.test device_id=DEV-8899
";
        let cancelled = AtomicBool::new(false);
        let (arts, warnings) = parse_log(
            log.as_bytes(),
            "C:/Program Files (x86)/Splashtop/Splashtop Remote/Server/log/SPLog.txt",
            "sp1",
            "hashsp",
            10_000,
            &cancelled,
        )
        .unwrap();
        assert_eq!(warnings, 0);
        assert_eq!(arts.len(), 3);
        assert_eq!(arts[0].timestamp.as_deref(), Some("2026-01-21T09:15:00.250"));
        assert_eq!(arts[0].attributes["event_type"], "session_start");
        assert_eq!(arts[0].attributes["remote_account"], "tech@msp.test");
        assert_eq!(arts[0].attributes["device_id"], "DEV-8899");
        assert_eq!(arts[0].attributes["ip_addresses"], json!(["198.51.100.12"]));

        assert_eq!(arts[1].attributes["event_type"], "file_transfer");
        assert_eq!(
            arts[1].attributes["file_path"],
            r"C:\Users\alice\Documents\report.pdf"
        );

        assert_eq!(arts[2].attributes["event_type"], "session_end");
    }
}
