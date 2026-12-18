//! Offline forensic parser for MeshCentral / MeshAgent artifacts:
//! - `meshagent.msh` configuration file
//! - `meshagent.log` connection and session log.

use crate::{
    Artifact, PLUGIN_ID, PLUGIN_VERSION, PluginError, Provenance, check,
    text::{
        MAX_LINE_BYTES, decode_text, extract_ip_addresses, extract_kv_value, extract_timestamp,
        split_host_port,
    },
};
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;

/// Parse a `meshagent.msh` key=value configuration file into a `remote.saved_session` artifact.
pub fn parse_msh(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
) -> Result<Vec<Artifact>, PluginError> {
    check(cancelled)?;
    let text = decode_text(bytes);

    let mut mesh_name: Option<String> = None;
    let mut mesh_type: Option<String> = None;
    let mut mesh_id: Option<String> = None;
    let mut server_id: Option<String> = None;
    let mut mesh_server: Option<String> = None;
    let mut node_id: Option<String> = None;
    let mut service_name: Option<String> = None;
    let mut install_flags: Option<String> = None;
    let mut web_proxy: Option<String> = None;

    for raw_line in text.lines() {
        check(cancelled)?;
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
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
        if key.is_empty() || val.is_empty() {
            continue;
        }

        if key.eq_ignore_ascii_case("MeshName") {
            mesh_name = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("MeshType") {
            mesh_type = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("MeshID") {
            mesh_id = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("ServerID") {
            server_id = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("MeshServer") {
            mesh_server = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("NodeID") {
            node_id = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("MeshServiceName") || key.eq_ignore_ascii_case("ServiceName")
        {
            service_name = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("InstallFlags") {
            install_flags = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("WebProxy") {
            web_proxy = Some(val.to_owned());
        }
    }

    if mesh_server.is_none() && mesh_id.is_none() && server_id.is_none() && mesh_name.is_none() {
        return Ok(Vec::new());
    }

    let mut attributes = Map::new();
    attributes.insert("client".into(), json!("MeshAgent"));
    attributes.insert("application".into(), json!("MeshCentral"));
    attributes.insert("storage_format".into(), json!("meshagent_msh"));

    if let Some(ref name) = mesh_name {
        attributes.insert("mesh_name".into(), json!(name));
        attributes.insert("session_name".into(), json!(name));
    }
    if let Some(ref mtype) = mesh_type {
        attributes.insert("mesh_type".into(), json!(mtype));
    }
    if let Some(ref mid) = mesh_id {
        attributes.insert("mesh_id".into(), json!(mid));
    }
    if let Some(ref sid) = server_id {
        attributes.insert("server_id".into(), json!(sid));
    }
    if let Some(ref nid) = node_id {
        attributes.insert("node_id".into(), json!(nid));
    }
    if let Some(ref svc) = service_name {
        attributes.insert("service_name".into(), json!(svc));
    }
    if let Some(ref flags) = install_flags {
        attributes.insert("install_flags".into(), json!(flags));
    }
    if let Some(ref proxy) = web_proxy {
        attributes.insert("web_proxy".into(), json!(proxy));
    }
    if let Some(ref url) = mesh_server {
        attributes.insert("mesh_server".into(), json!(url));
        if let Some((host, port)) = parse_url_host_port(url) {
            attributes.insert("host_name".into(), json!(host));
            if let Some(p) = port {
                attributes.insert("port_number".into(), json!(p));
            }
        }
    }

    Ok(vec![Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: "offline MeshAgent meshagent.msh configuration parsing".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "private".into(),
    }])
}

/// Parse `meshagent.log` into `remote.log_event` artifacts.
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
        let mesh_url = extract_mesh_url(line);
        let Some(event_type) = classify_mesh_event(&lower, mesh_url.is_some()) else {
            continue;
        };

        if artifacts.len() >= max_artifacts {
            return Err(PluginError::ArtifactLimit(max_artifacts));
        }

        let timestamp = extract_timestamp(line);
        let mesh_id = extract_kv_value(line, &["meshid", "mesh_id"]);
        let node_id = extract_kv_value(line, &["nodeid", "node_id"]);
        let server_id = extract_kv_value(line, &["serverid", "server_id"]);
        let ips = extract_ip_addresses(line);

        let mut attributes = Map::new();
        attributes.insert("client".into(), json!("MeshAgent"));
        attributes.insert("application".into(), json!("MeshCentral"));
        attributes.insert("event_type".into(), json!(event_type));
        attributes.insert("line_number".into(), json!(idx + 1));
        attributes.insert("line_text".into(), json!(line));

        if let Some(url) = mesh_url {
            if let Some((host, port)) = parse_url_host_port(&url) {
                attributes.insert("host_name".into(), json!(host));
                if let Some(p) = port {
                    attributes.insert("port_number".into(), json!(p));
                }
            }
            attributes.insert("mesh_server".into(), json!(url));
        }
        if let Some(mid) = mesh_id {
            attributes.insert("mesh_id".into(), json!(mid));
        }
        if let Some(nid) = node_id {
            attributes.insert("node_id".into(), json!(nid));
        }
        if let Some(sid) = server_id {
            attributes.insert("server_id".into(), json!(sid));
        }
        if !ips.is_empty() {
            attributes.insert("ip_addresses".into(), json!(ips));
        }

        artifacts.push(Artifact {
            artifact_type: "remote.log_event".into(),
            category: "remote-access".into(),
            timestamp,
            attributes,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input_id.to_owned(),
                operation: "offline MeshAgent log parsing".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256.to_owned(),
            },
            sensitivity: "private".into(),
        });
    }

    Ok((artifacts, warnings))
}

fn classify_mesh_event(lower: &str, has_url: bool) -> Option<&'static str> {
    if lower.contains("disconnect") || lower.contains("connection closed") {
        return Some("agent_disconnected");
    }
    if lower.contains("connected to") || lower.contains("connecting to") || lower.contains("websocket")
    {
        return Some("agent_connected");
    }
    if lower.contains("tunnel") || lower.contains("terminal") || lower.contains("remote desktop") {
        return Some("remote_session");
    }
    if lower.contains("file transfer") || lower.contains("upload") || lower.contains("download") {
        return Some("file_transfer");
    }
    if lower.contains("agent started") || lower.contains("starting meshagent") {
        return Some("agent_started");
    }
    if has_url
        || lower.contains("meshid")
        || lower.contains("nodeid")
        || lower.contains("serverid")
        || lower.contains("meshserver")
    {
        return Some("agent_event");
    }
    None
}

fn extract_mesh_url(line: &str) -> Option<String> {
    for scheme in ["wss://", "ws://", "https://", "http://"] {
        if let Some(pos) = line.to_ascii_lowercase().find(scheme) {
            let rest = &line[pos..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']'))
                .unwrap_or(rest.len());
            let candidate = &rest[..end];
            if candidate.len() > scheme.len() {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn parse_url_host_port(url: &str) -> Option<(String, Option<u16>)> {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = after_scheme.split('/').next().unwrap_or("");
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let (host, port) = split_host_port(authority);
    host.map(|h| (h, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meshagent_msh() {
        let msh = "\
MeshName=Corp Workstations
MeshType=2
MeshID=0xAABBCCDDEEFF00112233445566778899
ServerID=SERVER-99887766
MeshServer=wss://mesh.corp.test:443/agent.ashx
NodeID=NODE-11223344
";
        let cancelled = AtomicBool::new(false);
        let arts = parse_msh(
            msh.as_bytes(),
            "C:/Program Files/Mesh Agent/meshagent.msh",
            "ma1",
            "hashma",
            &cancelled,
        )
        .unwrap();
        assert_eq!(arts.len(), 1);
        let a = &arts[0];
        assert_eq!(a.artifact_type, "remote.saved_session");
        assert_eq!(a.attributes["client"], "MeshAgent");
        assert_eq!(a.attributes["mesh_name"], "Corp Workstations");
        assert_eq!(a.attributes["mesh_id"], "0xAABBCCDDEEFF00112233445566778899");
        assert_eq!(a.attributes["server_id"], "SERVER-99887766");
        assert_eq!(
            a.attributes["mesh_server"],
            "wss://mesh.corp.test:443/agent.ashx"
        );
        assert_eq!(a.attributes["host_name"], "mesh.corp.test");
        assert_eq!(a.attributes["port_number"], 443);
        assert_eq!(a.attributes["node_id"], "NODE-11223344");
    }

    #[test]
    fn parses_meshagent_log() {
        let log = "\
[2026-01-22 10:00:00 AM] Connecting to wss://mesh.corp.test:443/agent.ashx MeshID=0xAABB NodeID=NODE-11223344
[2026-01-22 10:00:02 AM] Connected to server 198.51.100.77
[2026-01-22 10:05:10 AM] Disconnected from server
";
        let cancelled = AtomicBool::new(false);
        let (arts, warnings) = parse_log(
            log.as_bytes(),
            "C:/Program Files/Mesh Agent/meshagent.log",
            "ma2",
            "hashmalog",
            10_000,
            &cancelled,
        )
        .unwrap();
        assert_eq!(warnings, 0);
        assert_eq!(arts.len(), 3);
        assert_eq!(arts[0].timestamp.as_deref(), Some("2026-01-22T10:00:00"));
        assert_eq!(arts[0].attributes["event_type"], "agent_connected");
        assert_eq!(
            arts[0].attributes["mesh_server"],
            "wss://mesh.corp.test:443/agent.ashx"
        );
        assert_eq!(arts[0].attributes["mesh_id"], "0xAABB");
        assert_eq!(arts[0].attributes["node_id"], "NODE-11223344");
        assert_eq!(arts[1].attributes["ip_addresses"], json!(["198.51.100.77"]));
        assert_eq!(arts[2].attributes["event_type"], "agent_disconnected");
    }
}
