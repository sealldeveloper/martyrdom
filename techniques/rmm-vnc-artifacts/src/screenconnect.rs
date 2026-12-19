//! Offline forensic parser for ScreenConnect / ConnectWise Control artifacts:
//! - `user.config` (XML via `roxmltree`)
//! - `Client*.log`, `ScreenConnect.ClientService*.log`, and other ScreenConnect logs.

use crate::{
    Artifact, PLUGIN_ID, PLUGIN_VERSION, PluginError, Provenance, check,
    text::{
        MAX_LINE_BYTES, decode_text, extract_guid, extract_ip_addresses, extract_kv_value,
        extract_timestamp, parse_timestamp_fragment, percent_decode_query,
    },
};
use serde_json::{Map, Value, json};
use std::sync::atomic::AtomicBool;

#[derive(Default, Debug)]
struct RelayParams {
    raw_query: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    session_id: Option<String>,
    instance_id: Option<String>,
    public_key: Option<String>,
    title: Option<String>,
    session_type: Option<String>,
    participant_type: Option<String>,
    custom_properties: Vec<String>,
}

impl RelayParams {
    fn is_empty(&self) -> bool {
        self.host.is_none()
            && self.port.is_none()
            && self.session_id.is_none()
            && self.instance_id.is_none()
            && self.title.is_none()
    }
}

/// Parse a ScreenConnect `user.config` XML file into `remote.saved_session` artifacts.
pub fn parse_user_config(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
) -> Result<Vec<Artifact>, PluginError> {
    check(cancelled)?;
    let text = decode_text(bytes);
    let doc = roxmltree::Document::parse(&text).map_err(|_| PluginError::Malformed)?;

    let mut relay = RelayParams::default();
    let mut relay_url: Option<String> = None;
    let mut instance_id: Option<String> = extract_instance_id_from_path(source);
    let mut session_id: Option<String> = None;
    let mut service_name: Option<String> = None;
    let mut user_name: Option<String> = None;
    let mut timestamp: Option<String> = None;
    let mut saw_screenconnect_marker = source.to_ascii_lowercase().contains("screenconnect");
    let mut extra_settings: Map<String, Value> = Map::new();

    for node in doc.descendants().filter(|n| n.is_element()) {
        check(cancelled)?;
        let tag = node.tag_name().name();
        if tag.to_ascii_lowercase().contains("screenconnect") {
            saw_screenconnect_marker = true;
        }

        if tag.eq_ignore_ascii_case("setting") {
            let Some(name) = node.attribute("name") else {
                continue;
            };
            let val_text = node
                .children()
                .find(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case("value"))
                .and_then(|v| v.text())
                .map(str::trim)
                .unwrap_or("");
            if val_text.is_empty() {
                continue;
            }
            ingest_config_setting(
                name,
                val_text,
                &mut relay,
                &mut relay_url,
                &mut instance_id,
                &mut session_id,
                &mut service_name,
                &mut user_name,
                &mut timestamp,
                &mut saw_screenconnect_marker,
                &mut extra_settings,
            );
        } else if tag.eq_ignore_ascii_case("add") {
            if let (Some(key), Some(val)) = (node.attribute("key"), node.attribute("value")) {
                let val_text = val.trim();
                if !val_text.is_empty() {
                    ingest_config_setting(
                        key,
                        val_text,
                        &mut relay,
                        &mut relay_url,
                        &mut instance_id,
                        &mut session_id,
                        &mut service_name,
                        &mut user_name,
                        &mut timestamp,
                        &mut saw_screenconnect_marker,
                        &mut extra_settings,
                    );
                }
            }
        }
    }

    if !saw_screenconnect_marker && relay.is_empty() && relay_url.is_none() {
        return Ok(Vec::new());
    }

    if relay.is_empty() && relay_url.is_none() && session_id.is_none() && extra_settings.is_empty() {
        return Ok(Vec::new());
    }

    let final_session_id = relay.session_id.or(session_id);
    let final_instance_id = relay.instance_id.or(instance_id);
    let constructed_relay_url = relay_url.or_else(|| {
        relay.host.as_ref().map(|h| match relay.port {
            Some(p) => format!("relay://{h}:{p}"),
            None => format!("relay://{h}"),
        })
    });

    let mut attributes = Map::new();
    attributes.insert("client".into(), json!("ScreenConnect"));
    attributes.insert("application".into(), json!("ScreenConnect"));
    attributes.insert("storage_format".into(), json!("screenconnect_user_config"));
    if let Some(url) = constructed_relay_url {
        attributes.insert("relay_url".into(), json!(url));
    }
    if let Some(host) = relay.host {
        attributes.insert("host_name".into(), json!(host));
        attributes.insert("relay_host".into(), json!(host));
    }
    if let Some(port) = relay.port {
        attributes.insert("port_number".into(), json!(port));
        attributes.insert("relay_port".into(), json!(port));
    }
    if let Some(sid) = final_session_id {
        attributes.insert("session_id".into(), json!(sid));
    }
    if let Some(iid) = final_instance_id {
        attributes.insert("instance_id".into(), json!(iid));
    }
    if let Some(title) = relay.title {
        attributes.insert("session_title".into(), json!(title));
    }
    if let Some(stype) = relay.session_type {
        attributes.insert("session_type".into(), json!(stype));
    }
    if let Some(ptype) = relay.participant_type {
        attributes.insert("participant_type".into(), json!(ptype));
    }
    if let Some(pk) = relay.public_key {
        attributes.insert("relay_public_key".into(), json!(pk));
    }
    if !relay.custom_properties.is_empty() {
        attributes.insert("custom_properties".into(), json!(relay.custom_properties));
    }
    if let Some(raw_q) = relay.raw_query {
        attributes.insert("launch_parameters".into(), json!(raw_q));
    }
    if let Some(svc) = service_name {
        attributes.insert("service_name".into(), json!(svc));
    }
    if let Some(user) = user_name {
        attributes.insert("user_name".into(), json!(user));
    }
    if !extra_settings.is_empty() {
        attributes.insert("settings".into(), Value::Object(extra_settings));
    }

    Ok(vec![Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: "offline ScreenConnect user.config session recovery".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "private".into(),
    }])
}

#[allow(clippy::too_many_arguments)]
fn ingest_config_setting(
    name: &str,
    val_text: &str,
    relay: &mut RelayParams,
    relay_url: &mut Option<String>,
    instance_id: &mut Option<String>,
    session_id: &mut Option<String>,
    service_name: &mut Option<String>,
    user_name: &mut Option<String>,
    timestamp: &mut Option<String>,
    saw_screenconnect_marker: &mut bool,
    extra_settings: &mut Map<String, Value>,
) {
    let lower = name.to_ascii_lowercase();
    if lower.contains("launchparameters")
        || lower.contains("connectionstring")
        || lower.contains("relayuri")
        || lower.contains("relayurl")
        || val_text.starts_with('?')
        || val_text.contains("?h=")
        || val_text.contains("&h=")
    {
        *saw_screenconnect_marker = true;
        if val_text.contains("://") {
            *relay_url = Some(val_text.to_owned());
        }
        if let Some(parsed) = parse_relay_query(val_text) {
            merge_relay_params(relay, parsed);
        }
    } else if lower == "host" || lower == "relayhost" {
        relay.host = Some(val_text.to_owned());
    } else if lower == "port" || lower == "relayport" {
        if let Ok(p) = val_text.parse::<u16>() {
            relay.port = Some(p);
        }
    } else if lower == "sessionid" || lower == "sessionguid" {
        *session_id = Some(val_text.to_owned());
    } else if lower == "instanceid" || lower == "instanceguid" || lower == "clientid" {
        *instance_id = Some(val_text.to_owned());
    } else if lower == "servicename" {
        *service_name = Some(val_text.to_owned());
    } else if lower == "username" || lower == "technician" || lower == "hostusername" {
        *user_name = Some(val_text.to_owned());
    } else if lower.contains("time") || lower.contains("date") || lower.contains("connected") {
        if timestamp.is_none() {
            if let Some(ts) = parse_timestamp_fragment(val_text) {
                *timestamp = Some(ts);
            }
        }
        extra_settings.insert(name.to_owned(), json!(val_text));
    } else if lower.contains("screenconnect")
        || lower.contains("host")
        || lower.contains("title")
        || lower.contains("client")
        || lower.contains("session")
    {
        extra_settings.insert(name.to_owned(), json!(val_text));
    }
}

/// Parse ScreenConnect log files (`Client*.log`, `ScreenConnect.ClientService*.log`, `*.log`).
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
    let path_instance_id = extract_instance_id_from_path(source);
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
        let relay = parse_relay_query(line);
        let event_type = classify_screenconnect_event(&lower, relay.is_some());
        let Some(event_type) = event_type else {
            continue;
        };

        if artifacts.len() >= max_artifacts {
            return Err(PluginError::ArtifactLimit(max_artifacts));
        }

        let timestamp = extract_timestamp(line);
        let ips = extract_ip_addresses(line);
        let session_id = relay
            .as_ref()
            .and_then(|r| r.session_id.clone())
            .or_else(|| extract_kv_value(line, &["sessionid", "session_id", "session"]))
            .or_else(|| extract_guid(line));
        let instance_id = relay
            .as_ref()
            .and_then(|r| r.instance_id.clone())
            .or_else(|| extract_kv_value(line, &["instanceid", "instance_id", "instance"]))
            .or_else(|| path_instance_id.clone());
        let technician = extract_kv_value(
            line,
            &["technician", "host", "user", "username", "participant"],
        );

        let mut attributes = Map::new();
        attributes.insert("client".into(), json!("ScreenConnect"));
        attributes.insert("application".into(), json!("ScreenConnect"));
        attributes.insert("event_type".into(), json!(event_type));
        attributes.insert("line_number".into(), json!(idx + 1));
        attributes.insert("line_text".into(), json!(line));

        if let Some(ref r) = relay {
            if let Some(ref h) = r.host {
                attributes.insert("relay_host".into(), json!(h));
            }
            if let Some(p) = r.port {
                attributes.insert("relay_port".into(), json!(p));
            }
            if let Some(ref t) = r.title {
                attributes.insert("session_title".into(), json!(t));
            }
            if let Some(ref st) = r.session_type {
                attributes.insert("session_type".into(), json!(st));
            }
            if let Some(ref pt) = r.participant_type {
                attributes.insert("participant_type".into(), json!(pt));
            }
            if let Some(ref q) = r.raw_query {
                attributes.insert("relay_parameters".into(), json!(q));
            }
        }
        if let Some(sid) = session_id {
            attributes.insert("session_id".into(), json!(sid));
        }
        if let Some(iid) = instance_id {
            attributes.insert("instance_id".into(), json!(iid));
        }
        if let Some(tech) = technician {
            attributes.insert("technician".into(), json!(tech));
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
                operation: "offline ScreenConnect log parsing".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256.to_owned(),
            },
            sensitivity: "private".into(),
        });
    }

    Ok((artifacts, warnings))
}

fn classify_screenconnect_event(lower: &str, has_relay: bool) -> Option<&'static str> {
    if lower.contains("disconnect") || lower.contains("session ended") || lower.contains("closed") {
        return Some("session_disconnected");
    }
    if lower.contains("file transfer")
        || lower.contains("transferring file")
        || lower.contains("uploaded")
        || lower.contains("downloaded")
    {
        return Some("file_transfer");
    }
    if lower.contains("run command") || lower.contains("command executed") || lower.contains("powershell")
    {
        return Some("command_executed");
    }
    if lower.contains("host connected")
        || lower.contains("technician")
        || lower.contains("joined session")
    {
        return Some("technician_joined");
    }
    if lower.contains("connected to")
        || lower.contains("session started")
        || lower.contains("guest connected")
        || lower.contains("connection established")
    {
        return Some("session_connected");
    }
    if has_relay || lower.contains("relay") {
        return Some("relay_connection");
    }
    if lower.contains("session") || lower.contains("clientservice") || lower.contains("started") {
        return Some("service_event");
    }
    None
}

fn parse_relay_query(text: &str) -> Option<RelayParams> {
    let q_start = text.find('?')?;
    let tail = &text[q_start + 1..];
    let query_end = tail
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
        .unwrap_or(tail.len());
    let query = &tail[..query_end];
    if !query.contains('=') {
        return None;
    }

    let mut params = RelayParams::default();
    let mut matched = false;

    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let decoded = percent_decode_query(v);
        if decoded.is_empty() {
            continue;
        }
        match k {
            "h" => {
                params.host = Some(decoded);
                matched = true;
            }
            "p" => {
                if let Ok(port) = decoded.parse::<u16>() {
                    params.port = Some(port);
                    matched = true;
                }
            }
            "s" => {
                params.session_id = Some(decoded);
                matched = true;
            }
            "i" => {
                params.instance_id = Some(decoded);
                matched = true;
            }
            "k" => {
                params.public_key = Some(decoded);
                matched = true;
            }
            "t" => {
                params.title = Some(decoded);
                matched = true;
            }
            "e" => {
                params.session_type = Some(decoded);
                matched = true;
            }
            "y" => {
                params.participant_type = Some(decoded);
                matched = true;
            }
            "c" => {
                params.custom_properties.push(decoded);
                matched = true;
            }
            _ => {}
        }
    }

    if matched && !params.is_empty() {
        params.raw_query = Some(format!("?{query}"));
        Some(params)
    } else {
        None
    }
}

fn merge_relay_params(dst: &mut RelayParams, src: RelayParams) {
    if dst.raw_query.is_none() {
        dst.raw_query = src.raw_query;
    }
    if dst.host.is_none() {
        dst.host = src.host;
    }
    if dst.port.is_none() {
        dst.port = src.port;
    }
    if dst.session_id.is_none() {
        dst.session_id = src.session_id;
    }
    if dst.instance_id.is_none() {
        dst.instance_id = src.instance_id;
    }
    if dst.public_key.is_none() {
        dst.public_key = src.public_key;
    }
    if dst.title.is_none() {
        dst.title = src.title;
    }
    if dst.session_type.is_none() {
        dst.session_type = src.session_type;
    }
    if dst.participant_type.is_none() {
        dst.participant_type = src.participant_type;
    }
    dst.custom_properties.extend(src.custom_properties);
}

fn extract_instance_id_from_path(source: &str) -> Option<String> {
    // e.g., `ScreenConnect Client (a1b2c3d4e5f60708)`
    let lower = source.to_ascii_lowercase();
    if let Some(pos) = lower.find("screenconnect client (") {
        let rest = &source[pos + "screenconnect client (".len()..];
        if let Some(end) = rest.find(')') {
            let candidate = rest[..end].trim();
            if !candidate.is_empty() && candidate.len() <= 64 {
                return Some(candidate.to_owned());
            }
        }
    }
    extract_guid(source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_screenconnect_user_config_xml() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <userSettings>
    <ScreenConnect.ClientServiceSettings>
      <setting name="ClientLaunchParameters" serializeAs="String">
        <value>?e=Access&amp;y=Guest&amp;h=relay.acme.test&amp;p=8041&amp;s=11111111-2222-3333-4444-555555555555&amp;k=BgIAAACkAABSU0Ex&amp;t=FINANCE-PC&amp;c=AcmeCorp</value>
      </setting>
      <setting name="LastConnectedTime" serializeAs="String">
        <value>2026-01-20T15:04:05Z</value>
      </setting>
    </ScreenConnect.ClientServiceSettings>
  </userSettings>
</configuration>"#;
        let cancelled = AtomicBool::new(false);
        let arts = parse_user_config(
            xml.as_bytes(),
            "C:/ProgramData/ScreenConnect Client (a1b2c3d4e5f60708)/user.config",
            "sc1",
            "hash1",
            &cancelled,
        )
        .unwrap();
        assert_eq!(arts.len(), 1);
        let a = &arts[0];
        assert_eq!(a.artifact_type, "remote.saved_session");
        assert_eq!(a.category, "remote-access");
        assert_eq!(a.timestamp.as_deref(), Some("2026-01-20T15:04:05Z"));
        assert_eq!(a.attributes["relay_host"], "relay.acme.test");
        assert_eq!(a.attributes["relay_port"], 8041);
        assert_eq!(
            a.attributes["session_id"],
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(a.attributes["instance_id"], "a1b2c3d4e5f60708");
        assert_eq!(a.attributes["session_title"], "FINANCE-PC");
        assert_eq!(a.attributes["session_type"], "Access");
    }

    #[test]
    fn parses_screenconnect_client_log() {
        let log = "\
2026-01-20T15:05:00Z INFO Connecting to relay ?h=relay.acme.test&p=8041&s=11111111-2222-3333-4444-555555555555&t=FINANCE-PC
2026-01-20T15:05:10Z INFO Host connected technician=alice@acme.test from 203.0.113.42
2026-01-20T15:08:00Z INFO Session ended session=11111111-2222-3333-4444-555555555555
";
        let cancelled = AtomicBool::new(false);
        let (arts, warnings) = parse_log(
            log.as_bytes(),
            "C:/ProgramData/ScreenConnect Client (a1b2c3d4e5f60708)/ScreenConnect.ClientService.log",
            "sc2",
            "hash2",
            10_000,
            &cancelled,
        )
        .unwrap();
        assert_eq!(warnings, 0);
        assert_eq!(arts.len(), 3);
        assert_eq!(arts[0].artifact_type, "remote.log_event");
        assert_eq!(arts[0].attributes["relay_host"], "relay.acme.test");
        assert_eq!(arts[1].attributes["event_type"], "technician_joined");
        assert_eq!(arts[1].attributes["technician"], "alice@acme.test");
        assert_eq!(arts[1].attributes["ip_addresses"], json!(["203.0.113.42"]));
        assert_eq!(arts[2].attributes["event_type"], "session_disconnected");
    }
}
