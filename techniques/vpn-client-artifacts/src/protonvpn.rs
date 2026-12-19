//! Offline ProtonVPN `app-logs.txt`, `service-logs.txt`, `*.log`, and `user.config` parser.
//!
//! Preserves authentication tokens, passwords, and private keys present in `user.config`
//! or logs verbatim within bounded field lengths.

use crate::{
    Artifact, ArtifactSink, MAX_SECRET_CHARS, ParseStats, PluginError, bound_text,
    build_event_artifact, build_provenance, check_cancelled, extract_first_ip_and_port, opt_str,
    push_unique, read_bounded_line, sanitize_log_message, sha256_hex,
    time::parse_leading_timestamp,
};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::BufReader,
    path::Path,
    sync::atomic::AtomicBool,
};

const MAX_XML_SETTINGS: usize = 2048;

/// Stream-parse ProtonVPN `app-logs.txt`, `service-logs.txt`, or `*.log` files.
#[allow(clippy::too_many_arguments)]
pub fn parse_log_file(
    path: &Path,
    max_bytes: u64,
    max_artifacts: usize,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut stats = ParseStats::default();
    let mut line_num: u64 = 0;
    let mut buf = Vec::with_capacity(1024);

    loop {
        check_cancelled(cancelled)?;
        let Some(read_bytes) = read_bounded_line(&mut reader, &mut buf)? else {
            break;
        };
        stats.bytes_read = stats.bytes_read.saturating_add(read_bytes as u64);
        if stats.bytes_read > max_bytes {
            return Err(PluginError::InputLimit);
        }
        line_num += 1;

        let raw_line = String::from_utf8_lossy(&buf);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(artifact) = parse_proton_log_line(trimmed, line_num, source, input_id, sha256)
        {
            if stats.artifacts as usize >= max_artifacts {
                return Err(PluginError::ArtifactLimit(max_artifacts));
            }
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            if stats.artifacts % 256 == 0 {
                sink.progress(stats.bytes_read, None, "Parsing ProtonVPN log events")?;
            }
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "ProtonVPN log parse complete",
    )?;
    Ok(stats)
}

/// Parse ProtonVPN Windows `.NET` `user.config` XML and emit `network.vpn_config`.
#[allow(clippy::too_many_arguments)]
pub fn parse_user_config(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let text = String::from_utf8_lossy(bytes);
    if !text.contains("<configuration") && !text.contains("<userSettings") {
        return Err(PluginError::Malformed);
    }

    let settings = extract_dotnet_settings(&text, cancelled)?;
    if settings.is_empty() {
        return Err(PluginError::Malformed);
    }

    let mut username: Option<String> = None;
    let mut protocol: Option<String> = None;
    let mut last_server: Option<String> = None;
    let mut quick_connect: Option<String> = None;
    let mut kill_switch: Option<String> = None;
    let mut netshield: Option<String> = None;
    let mut split_tunneling: Option<String> = None;
    let mut endpoints: Vec<String> = Vec::new();
    let mut ips: Vec<String> = Vec::new();
    let mut custom_dns: Vec<String> = Vec::new();
    let mut has_private_key = false;
    let mut has_secret_settings = false;
    let mut secret_settings: BTreeMap<String, String> = BTreeMap::new();
    let mut secret_fingerprints: BTreeMap<String, String> = BTreeMap::new();

    for (name, raw_val) in settings {
        check_cancelled(cancelled)?;
        let nl = name.to_ascii_lowercase();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }

        if is_sensitive_setting(&nl) {
            has_secret_settings = true;
            if nl.contains("private") && nl.contains("key") {
                has_private_key = true;
            }
            let base_key = sanitize_setting_key(&nl);
            secret_settings.insert(base_key.clone(), bound_text(val, MAX_SECRET_CHARS));
            secret_fingerprints.insert(
                format!("{base_key}_sha256"),
                sha256_hex(val.as_bytes()),
            );
            continue;
        }

        match nl.as_str() {
            "username" | "user" | "accountname" => username = Some(val.to_owned()),
            "ovpnprotocol" | "vpnprotocol" | "preferredprotocol" | "protocol" => {
                protocol = Some(normalize_proton_protocol(val).unwrap_or_else(|| val.to_owned()));
            }
            "lastconnectedserver" | "lastserver" | "server" => {
                last_server = Some(val.to_owned());
                push_unique(&mut endpoints, val.to_owned());
            }
            "lastserverip" | "serverip" => {
                if val.parse::<std::net::IpAddr>().is_ok() {
                    push_unique(&mut ips, val.to_owned());
                    push_unique(&mut endpoints, val.to_owned());
                }
            }
            "quickconnect" | "quickconnectprofile" => quick_connect = Some(val.to_owned()),
            "killswitchmode" | "killswitch" => kill_switch = Some(val.to_owned()),
            "netshieldmode" | "netshieldenabled" => netshield = Some(val.to_owned()),
            "splittunnelingmode" | "splittunneling" => split_tunneling = Some(val.to_owned()),
            "customdns" | "customdnsips" => {
                for part in val.split([',', ';', ' ']) {
                    let p = part.trim();
                    if p.parse::<std::net::IpAddr>().is_ok() {
                        push_unique(&mut custom_dns, p.to_owned());
                    }
                }
            }
            _ => {}
        }
    }

    let tunnel_name = last_server
        .clone()
        .or_else(|| quick_connect.clone())
        .unwrap_or_else(|| "protonvpn".to_owned());

    let sensitivity = if has_private_key || has_secret_settings {
        "restricted"
    } else {
        "private"
    };

    let mut attrs = Map::new();
    attrs.insert("vpn_client".into(), json!("protonvpn"));
    attrs.insert("tunnel_name".into(), json!(tunnel_name));
    attrs.insert("endpoints".into(), json!(endpoints));
    attrs.insert("ips".into(), json!(ips));
    attrs.insert("routes".into(), json!([]));
    attrs.insert("has_private_key".into(), json!(has_private_key));
    attrs.insert("protocol".into(), opt_str(protocol.as_deref()));
    attrs.insert("username".into(), opt_str(username.as_deref()));
    attrs.insert(
        "last_connected_server".into(),
        opt_str(last_server.as_deref()),
    );
    attrs.insert("quick_connect".into(), opt_str(quick_connect.as_deref()));
    if let Some(ref v) = kill_switch {
        attrs.insert("kill_switch_mode".into(), json!(v));
    }
    if let Some(ref v) = netshield {
        attrs.insert("netshield_mode".into(), json!(v));
    }
    if let Some(ref v) = split_tunneling {
        attrs.insert("split_tunneling_mode".into(), json!(v));
    }
    if !custom_dns.is_empty() {
        attrs.insert("custom_dns_servers".into(), json!(custom_dns));
    }
    attrs.insert("has_secret_settings".into(), json!(has_secret_settings));
    if !secret_settings.is_empty() {
        attrs.insert("secret_settings".into(), json!(secret_settings));
    }
    if !secret_fingerprints.is_empty() {
        attrs.insert(
            "secret_setting_fingerprints".into(),
            json!(secret_fingerprints),
        );
    }

    sink.artifact(Artifact {
        artifact_type: "network.vpn_config".into(),
        category: "network".into(),
        timestamp: None,
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline ProtonVPN user.config parse",
            sha256,
            Some("file".to_owned()),
        ),
        sensitivity: sensitivity.into(),
    })?;

    let bytes_read = bytes.len() as u64;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "ProtonVPN user.config parse complete",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_read,
        cancelled: false,
    })
}

fn parse_proton_log_line(
    line: &str,
    line_num: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Option<Artifact> {
    let (timestamp, raw_timestamp, assumed_utc, body) =
        if let Some(ts) = parse_leading_timestamp(line) {
            (
                Some(ts.rfc3339_utc),
                Some(ts.raw),
                ts.assumed_utc,
                line[ts.rest_offset..].trim(),
            )
        } else {
            (None, None, false, line)
        };

    let lower = body.to_ascii_lowercase();
    let event_type = classify_proton_event(&lower)?;

    // Parse optional trailing JSON metadata payload: `... | {"ServerIp":...}`
    let json_meta: Option<Map<String, Value>> = body
        .rfind('{')
        .and_then(|pos| serde_json::from_str::<Value>(&body[pos..]).ok())
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        });

    let (mut remote_ip, remote_port) = extract_first_ip_and_port(body);
    let mut remote_host = extract_proton_server_code(body);
    let mut country = extract_labeled_value(body, "Country:");
    let mut protocol = detect_proton_protocol(&lower);

    if let Some(ref meta) = json_meta {
        if remote_ip.is_none() {
            remote_ip = meta_str(meta, &["ServerIp", "server_ip", "EntryIp", "ExitIp", "Ip"]);
        }
        if remote_host.is_none() {
            remote_host = meta_str(meta, &["ServerName", "server_name", "Server", "Domain"]);
        }
        if country.is_none() {
            country = meta_str(meta, &["Country", "country", "ExitCountry", "EntryCountry"]);
        }
        if protocol.is_none() {
            if let Some(p) = meta_str(meta, &["VpnProtocol", "Protocol", "protocol"]) {
                protocol = normalize_proton_protocol(&p);
            }
        }
    }

    if country.is_none() {
        if let Some(ref host) = remote_host {
            country = infer_country_from_proton_server(host);
        }
    }

    let provenance = build_provenance(
        source,
        input_id,
        "offline ProtonVPN log event parse",
        sha256,
        Some(format!("line:{line_num}")),
    );

    Some(build_event_artifact(
        "protonvpn",
        event_type,
        timestamp,
        raw_timestamp,
        assumed_utc,
        remote_ip,
        remote_port,
        remote_host,
        country,
        None,
        protocol,
        sanitize_log_message(body),
        line_num,
        provenance,
    ))
}

fn classify_proton_event(lower: &str) -> Option<&'static str> {
    if lower.contains("conn:disconnect")
        || lower.contains("disconnected from")
        || lower.contains("state changed to disconnected")
        || lower.contains("state changed: disconnected")
        || lower.contains("state: disconnected")
    {
        return Some("disconnected");
    }
    if lower.contains("disconnecting") {
        return Some("disconnecting");
    }
    if lower.contains("reconnecting") {
        return Some("reconnecting");
    }
    if lower.contains("connected to ")
        || lower.contains("state changed to connected")
        || lower.contains("state changed: connected")
        || lower.contains("state: connected")
        || lower.contains("connection established")
    {
        return Some("connected");
    }
    if lower.contains("conn:connect")
        || lower.contains("connecting to ")
        || lower.contains("state changed to connecting")
        || lower.contains("state changed: connecting")
        || lower.contains("state: connecting")
    {
        return Some("connecting");
    }
    if lower.contains("conn:error")
        || lower.contains("connection failed")
        || lower.contains("vpn error")
        || lower.contains("auth_failed")
    {
        return Some("error");
    }
    if lower.contains("user logged in") || lower.contains("user logged out") {
        return Some("auth_event");
    }
    None
}

fn detect_proton_protocol(lower: &str) -> Option<String> {
    if lower.contains("wireguard") {
        return Some("wireguard".to_owned());
    }
    if lower.contains("openvpn") || lower.contains("ovpn") {
        return Some("openvpn".to_owned());
    }
    if lower.contains("ikev2") {
        return Some("ikev2".to_owned());
    }
    None
}

fn normalize_proton_protocol(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("wireguard") {
        Some("wireguard".to_owned())
    } else if lower.contains("openvpn") || lower.contains("ovpn") {
        Some("openvpn".to_owned())
    } else if lower.contains("ikev2") {
        Some("ikev2".to_owned())
    } else if lower.contains("smart") {
        Some("smart".to_owned())
    } else {
        None
    }
}

/// Match ProtonVPN server identifiers such as `CH#45`, `US-NY#12`, `NL-FREE#123`, `CH-SE#1`,
/// or FQDNs like `ch-45.protonvpn.net`.
fn extract_proton_server_code(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| {
            matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '{' | '}' | ':')
        });
        if cleaned.ends_with(".protonvpn.net") || cleaned.ends_with(".protonvpn.com") {
            return Some(cleaned.to_owned());
        }
        if let Some((prefix, num)) = cleaned.split_once('#') {
            if !num.is_empty()
                && num.chars().all(|c| c.is_ascii_digit())
                && prefix.len() >= 2
                && prefix.len() <= 16
                && prefix[..2].chars().all(|c| c.is_ascii_uppercase())
                && prefix
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
            {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

fn infer_country_from_proton_server(server: &str) -> Option<String> {
    let prefix = server.split(['#', '-', '.']).next()?;
    if prefix.len() == 2 && prefix.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(prefix.to_ascii_uppercase())
    } else {
        None
    }
}

fn extract_labeled_value(text: &str, label: &str) -> Option<String> {
    let idx = text.find(label)?;
    let after = text[idx + label.len()..].trim_start();
    let end = after
        .find([',', ';', '|', ')', '\r', '\n'])
        .unwrap_or(after.len());
    let val = after[..end].trim().trim_matches('"');
    if val.is_empty() {
        None
    } else {
        Some(val.to_owned())
    }
}

fn meta_str(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(s) = map.get(k).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Bounded extraction of `<setting name="..."><value>...</value></setting>` elements from .NET XML.
fn extract_dotnet_settings(
    xml: &str,
    cancelled: &AtomicBool,
) -> Result<Vec<(String, String)>, PluginError> {
    let mut results = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel) = xml[cursor..].find("<setting") {
        check_cancelled(cancelled)?;
        if results.len() >= MAX_XML_SETTINGS {
            break;
        }
        let start = cursor + rel;
        let Some(tag_end_rel) = xml[start..].find('>') else {
            break;
        };
        let tag_end = start + tag_end_rel;
        let open_tag = &xml[start..=tag_end];
        let name = extract_xml_attr(open_tag, "name");

        let Some(close_rel) = xml[tag_end + 1..].find("</setting>") else {
            break;
        };
        let inner = &xml[tag_end + 1..tag_end + 1 + close_rel];
        cursor = tag_end + 1 + close_rel + "</setting>".len();

        if let Some(setting_name) = name {
            if let Some(val) = extract_xml_tag_body(inner, "value") {
                results.push((setting_name, unescape_xml_entities(&val)));
            }
        }
    }

    Ok(results)
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle_dq = format!("{attr}=\"");
    if let Some(pos) = tag.find(&needle_dq) {
        let rest = &tag[pos + needle_dq.len()..];
        let end = rest.find('"')?;
        return Some(rest[..end].to_owned());
    }
    let needle_sq = format!("{attr}='");
    if let Some(pos) = tag.find(&needle_sq) {
        let rest = &tag[pos + needle_sq.len()..];
        let end = rest.find('\'')?;
        return Some(rest[..end].to_owned());
    }
    None
}

fn extract_xml_tag_body(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    if let Some(pos) = xml.find(&open) {
        let rest = &xml[pos + open.len()..];
        let end = rest.find(&close)?;
        return Some(rest[..end].to_owned());
    }
    // Also handle `<value ...>...</value>` with attributes.
    let open_prefix = format!("<{tag} ");
    let pos = xml.find(&open_prefix)?;
    let after_open = &xml[pos..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let end = body.find(&close)?;
    Some(body[..end].to_owned())
}

fn unescape_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn is_sensitive_setting(name_lower: &str) -> bool {
    name_lower.contains("token")
        || name_lower.contains("password")
        || name_lower.contains("secret")
        || name_lower.contains("privatekey")
        || name_lower.contains("private_key")
        || name_lower.contains("sessionid")
        || name_lower.contains("certificate")
        || name_lower.contains("clientkey")
}

fn sanitize_setting_key(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "secret".to_owned()
    } else {
        trimmed.to_owned()
    }
}
