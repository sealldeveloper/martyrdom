//! Offline Mullvad VPN `settings.json` and `daemon.log` parser.
//!
//! Preserves WireGuard/OpenVPN private keys, passwords, and Mullvad account numbers/tokens
//! verbatim (within bounded limits) along with presence booleans and SHA-256 fingerprints.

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

#[derive(Default)]
struct LocationConstraint {
    country: Option<String>,
    city: Option<String>,
    hostname: Option<String>,
}

/// Parse Mullvad VPN `settings.json` and emit a `network.vpn_config` artifact.
#[allow(clippy::too_many_arguments)]
pub fn parse_settings_file(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    // Validate it looks like a Mullvad settings JSON object.
    const KNOWN_ROOT: &[&str] = &[
        "relay_settings",
        "bridge_state",
        "allow_lan",
        "block_when_disconnected",
        "auto_connect",
        "tunnel_options",
        "settings_version",
        "account_number",
        "account_token",
    ];
    if !KNOWN_ROOT.iter().any(|k| obj.contains_key(*k)) {
        return Err(PluginError::Malformed);
    }

    let mut location = LocationConstraint::default();
    let mut entry_location = LocationConstraint::default();
    let mut tunnel_protocol: Option<String> = None;
    let mut use_multihop: Option<bool> = None;
    let mut endpoints: Vec<String> = Vec::new();
    let mut ips: Vec<String> = Vec::new();
    let mut routes: Vec<String> = Vec::new();
    let mut custom_dns: Vec<String> = Vec::new();
    let mut has_private_key = false;
    let mut private_keys: BTreeMap<String, String> = BTreeMap::new();
    let mut private_key_fingerprints: BTreeMap<String, String> = BTreeMap::new();
    let mut has_account_token = false;
    let mut account_token: Option<String> = None;
    let mut account_token_sha256: Option<String> = None;

    if let Some(rs) = obj.get("relay_settings").and_then(Value::as_object) {
        if let Some(normal) = rs.get("normal").and_then(Value::as_object) {
            if let Some(loc_val) = normal.get("location") {
                extract_location_constraint(loc_val, &mut location);
            }
            tunnel_protocol = extract_protocol_constraint(normal.get("tunnel_protocol"));
            if let Some(wg) = normal
                .get("wireguard_constraints")
                .and_then(Value::as_object)
            {
                if let Some(mh) = wg.get("use_multihop").and_then(Value::as_bool) {
                    use_multihop = Some(mh);
                }
                if let Some(el) = wg.get("entry_location") {
                    extract_location_constraint(el, &mut entry_location);
                }
            }
        }
        if let Some(custom) = rs
            .get("custom_tunnel_endpoint")
            .and_then(Value::as_object)
        {
            if let Some(host) = custom.get("host").and_then(Value::as_str) {
                let trimmed = host.trim();
                if !trimmed.is_empty() {
                    push_unique(&mut endpoints, trimmed.to_owned());
                    if trimmed.parse::<std::net::IpAddr>().is_ok() {
                        push_unique(&mut ips, trimmed.to_owned());
                    }
                }
            }
            if let Some(cfg) = custom.get("config").and_then(Value::as_object) {
                if let Some(wg) = cfg.get("wireguard").and_then(Value::as_object) {
                    if tunnel_protocol.is_none() {
                        tunnel_protocol = Some("wireguard".to_owned());
                    }
                    if let Some(tun) = wg.get("tunnel").and_then(Value::as_object) {
                        if let Some(pk) = tun.get("private_key").and_then(Value::as_str) {
                            let trimmed = pk.trim();
                            if !trimmed.is_empty() {
                                has_private_key = true;
                                private_keys.insert(
                                    "wireguard_private_key".to_owned(),
                                    bound_text(trimmed, MAX_SECRET_CHARS),
                                );
                                private_key_fingerprints.insert(
                                    "wireguard_private_key_sha256".to_owned(),
                                    sha256_hex(trimmed.as_bytes()),
                                );
                            }
                        }
                        if let Some(addrs) = tun.get("addresses").and_then(Value::as_array) {
                            for a in addrs {
                                if let Some(s) = a.as_str() {
                                    push_unique(&mut ips, s.trim().to_owned());
                                }
                            }
                        }
                    }
                    if let Some(peer) = wg.get("peer").and_then(Value::as_object) {
                        if let Some(ep) = peer.get("endpoint").and_then(Value::as_str) {
                            push_unique(&mut endpoints, ep.trim().to_owned());
                        }
                        if let Some(allowed) = peer.get("allowed_ips").and_then(Value::as_array) {
                            for r in allowed {
                                if let Some(s) = r.as_str() {
                                    push_unique(&mut routes, s.trim().to_owned());
                                }
                            }
                        }
                    }
                }
                if let Some(ovpn) = cfg.get("openvpn").and_then(Value::as_object) {
                    if tunnel_protocol.is_none() {
                        tunnel_protocol = Some("openvpn".to_owned());
                    }
                    if let Some(ep) = ovpn
                        .get("config")
                        .and_then(|c| c.get("endpoint"))
                        .and_then(Value::as_str)
                    {
                        push_unique(&mut endpoints, ep.trim().to_owned());
                    }
                    if let Some(pw) = ovpn.get("password").and_then(Value::as_str) {
                        let trimmed = pw.trim();
                        if !trimmed.is_empty() {
                            has_private_key = true;
                            private_keys.insert(
                                "openvpn_password".to_owned(),
                                bound_text(trimmed, MAX_SECRET_CHARS),
                            );
                            private_key_fingerprints.insert(
                                "openvpn_password_sha256".to_owned(),
                                sha256_hex(trimmed.as_bytes()),
                            );
                        }
                    }
                }
            }
        }
    }

    if let Some(ref host) = location.hostname {
        push_unique(&mut endpoints, host.clone());
    }

    let allow_lan = obj.get("allow_lan").and_then(Value::as_bool);
    let auto_connect = obj.get("auto_connect").and_then(Value::as_bool);
    let block_when_disconnected = obj.get("block_when_disconnected").and_then(Value::as_bool);
    let bridge_state = obj
        .get("bridge_state")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let settings_version = obj.get("settings_version").and_then(Value::as_u64);

    let mut enable_ipv6: Option<bool> = None;
    let mut quantum_resistant: Option<String> = None;
    let mut wireguard_mtu: Option<u64> = None;

    if let Some(opts) = obj.get("tunnel_options").and_then(Value::as_object) {
        enable_ipv6 = opts
            .get("generic")
            .and_then(|g| g.get("enable_ipv6"))
            .and_then(Value::as_bool);
        if let Some(wg) = opts.get("wireguard").and_then(Value::as_object) {
            wireguard_mtu = wg.get("mtu").and_then(Value::as_u64);
            quantum_resistant = wg
                .get("quantum_resistant")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        if let Some(dns) = opts.get("dns_options").and_then(Value::as_object) {
            if let Some(addrs) = dns
                .get("custom_options")
                .and_then(|c| c.get("addresses"))
                .and_then(Value::as_array)
            {
                for a in addrs {
                    if let Some(s) = a.as_str().map(str::trim) {
                        if !s.is_empty() {
                            push_unique(&mut custom_dns, s.to_owned());
                        }
                    }
                }
            }
        }
    }

    // Account / device metadata.
    for acct_key in ["account_token", "account_number"] {
        if let Some(tok) = obj.get(acct_key).and_then(Value::as_str) {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                has_account_token = true;
                account_token = Some(bound_text(trimmed, MAX_SECRET_CHARS));
                account_token_sha256 = Some(sha256_hex(trimmed.as_bytes()));
            }
        }
    }
    let device_name = obj
        .get("device")
        .and_then(|d| d.get("name"))
        .and_then(Value::as_str)
        .or_else(|| obj.get("device_name").and_then(Value::as_str))
        .map(str::to_owned);
    let device_id = obj
        .get("device")
        .and_then(|d| d.get("id"))
        .and_then(Value::as_str)
        .or_else(|| obj.get("device_id").and_then(Value::as_str))
        .map(str::to_owned);

    let tunnel_name = location
        .hostname
        .clone()
        .or_else(|| match (&location.country, &location.city) {
            (Some(c), Some(city)) => Some(format!("mullvad-{c}-{city}")),
            (Some(c), None) => Some(format!("mullvad-{c}")),
            _ => None,
        })
        .unwrap_or_else(|| "mullvad".to_owned());

    let sensitivity = if has_private_key || has_account_token {
        "restricted"
    } else {
        "private"
    };

    let mut attrs = Map::new();
    attrs.insert("vpn_client".into(), json!("mullvad"));
    attrs.insert("tunnel_name".into(), json!(tunnel_name));
    attrs.insert("endpoints".into(), json!(endpoints));
    attrs.insert("ips".into(), json!(ips));
    attrs.insert("routes".into(), json!(routes));
    attrs.insert("has_private_key".into(), json!(has_private_key));
    attrs.insert(
        "tunnel_protocol".into(),
        opt_str(tunnel_protocol.as_deref()),
    );
    attrs.insert("country".into(), opt_str(location.country.as_deref()));
    attrs.insert("city".into(), opt_str(location.city.as_deref()));
    attrs.insert(
        "relay_hostname".into(),
        opt_str(location.hostname.as_deref()),
    );
    if let Some(mh) = use_multihop {
        attrs.insert("use_multihop".into(), json!(mh));
    }
    if entry_location.country.is_some()
        || entry_location.city.is_some()
        || entry_location.hostname.is_some()
    {
        attrs.insert(
            "entry_country".into(),
            opt_str(entry_location.country.as_deref()),
        );
        attrs.insert("entry_city".into(), opt_str(entry_location.city.as_deref()));
        attrs.insert(
            "entry_hostname".into(),
            opt_str(entry_location.hostname.as_deref()),
        );
    }
    if let Some(v) = allow_lan {
        attrs.insert("allow_lan".into(), json!(v));
    }
    if let Some(v) = auto_connect {
        attrs.insert("auto_connect".into(), json!(v));
    }
    if let Some(v) = block_when_disconnected {
        attrs.insert("block_when_disconnected".into(), json!(v));
    }
    if let Some(ref v) = bridge_state {
        attrs.insert("bridge_state".into(), json!(v));
    }
    if let Some(v) = enable_ipv6 {
        attrs.insert("enable_ipv6".into(), json!(v));
    }
    if let Some(ref v) = quantum_resistant {
        attrs.insert("quantum_resistant".into(), json!(v));
    }
    if let Some(v) = wireguard_mtu {
        attrs.insert("wireguard_mtu".into(), json!(v));
    }
    if !custom_dns.is_empty() {
        attrs.insert("custom_dns_servers".into(), json!(custom_dns));
    }
    if let Some(v) = settings_version {
        attrs.insert("settings_version".into(), json!(v));
    }
    if let Some(ref v) = device_name {
        attrs.insert("device_name".into(), json!(v));
    }
    if let Some(ref v) = device_id {
        attrs.insert("device_id".into(), json!(v));
    }
    attrs.insert("has_account_token".into(), json!(has_account_token));
    if let Some(ref tok) = account_token {
        attrs.insert("account_token".into(), json!(tok));
    }
    if let Some(ref fp) = account_token_sha256 {
        attrs.insert("account_token_sha256".into(), json!(fp));
    }
    if !private_keys.is_empty() {
        attrs.insert("private_keys".into(), json!(private_keys));
    }
    if !private_key_fingerprints.is_empty() {
        attrs.insert(
            "private_key_fingerprints".into(),
            json!(private_key_fingerprints),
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
            "offline Mullvad VPN settings.json parse",
            sha256,
            Some("file".to_owned()),
        ),
        sensitivity: sensitivity.into(),
    })?;

    let bytes_read = bytes.len() as u64;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Mullvad settings parse complete",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_read,
        cancelled: false,
    })
}

/// Stream-parse Mullvad VPN `daemon.log` and emit `network.vpn_event` artifacts.
#[allow(clippy::too_many_arguments)]
pub fn parse_daemon_log(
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

        if let Some(artifact) =
            parse_mullvad_log_line(trimmed, line_num, source, input_id, sha256)
        {
            if stats.artifacts as usize >= max_artifacts {
                return Err(PluginError::ArtifactLimit(max_artifacts));
            }
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            if stats.artifacts % 256 == 0 {
                sink.progress(stats.bytes_read, None, "Parsing Mullvad daemon log events")?;
            }
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "Mullvad daemon log parse complete",
    )?;
    Ok(stats)
}

fn parse_mullvad_log_line(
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
    let event_type = classify_mullvad_event(&lower)?;

    let (remote_ip, remote_port) = extract_first_ip_and_port(body);
    let country = extract_rust_debug_string(body, "country:");
    let city = extract_rust_debug_string(body, "city:");
    let remote_host = extract_rust_debug_string(body, "hostname:")
        .or_else(|| extract_mullvad_relay_hostname(body));
    let protocol = detect_mullvad_protocol(&lower, remote_host.as_deref());

    let provenance = build_provenance(
        source,
        input_id,
        "offline Mullvad daemon.log event parse",
        sha256,
        Some(format!("line:{line_num}")),
    );

    Some(build_event_artifact(
        "mullvad",
        event_type,
        timestamp,
        raw_timestamp,
        assumed_utc,
        remote_ip,
        remote_port,
        remote_host,
        country,
        city,
        protocol,
        sanitize_log_message(body),
        line_num,
        provenance,
    ))
}

fn classify_mullvad_event(lower: &str) -> Option<&'static str> {
    if lower.contains("new tunnel state: connected")
        || lower.contains("tunnel state: connected")
    {
        return Some("connected");
    }
    if lower.contains("new tunnel state: connecting")
        || lower.contains("tunnel state: connecting")
    {
        return Some("connecting");
    }
    if lower.contains("new tunnel state: disconnecting")
        || lower.contains("tunnel state: disconnecting")
    {
        return Some("disconnecting");
    }
    if lower.contains("new tunnel state: disconnected")
        || lower.contains("tunnel state: disconnected")
    {
        return Some("disconnected");
    }
    if lower.contains("new tunnel state: error") || lower.contains("tunnel state: error") {
        return Some("error");
    }
    if lower.contains("device logged in") || lower.contains("logged in as") {
        return Some("device_login");
    }
    if lower.contains("device logged out") || lower.contains("logged out") {
        return Some("device_logout");
    }
    if lower.contains("opening wireguard tunnel")
        || lower.contains("opening openvpn tunnel")
        || lower.contains("selected relay")
    {
        return Some("connecting");
    }
    None
}

fn detect_mullvad_protocol(lower: &str, host: Option<&str>) -> Option<String> {
    if lower.contains("wireguard") || host.is_some_and(|h| h.contains("-wg-")) {
        return Some("wireguard".to_owned());
    }
    if lower.contains("openvpn") || host.is_some_and(|h| h.contains("-ovpn-")) {
        return Some("openvpn".to_owned());
    }
    if lower.contains("/udp") {
        return Some("udp".to_owned());
    }
    if lower.contains("/tcp") {
        return Some("tcp".to_owned());
    }
    None
}

/// Extract quoted value after Rust Debug field labels such as `country: "Sweden"` or
/// `city: Some("Gothenburg")`.
fn extract_rust_debug_string(text: &str, label: &str) -> Option<String> {
    let idx = text.find(label)?;
    let after = text[idx + label.len()..].trim_start();
    let after = after.strip_prefix("Some(").unwrap_or(after);
    let after = after.strip_prefix('"')?;
    let end = after.find('"')?;
    let val = after[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_owned())
    }
}

/// Match Mullvad relay hostname patterns such as `se-got-wg-001` or `us-nyc-ovpn-102`.
fn extract_mullvad_relay_hostname(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| {
            matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '{' | '}')
        });
        if cleaned.contains("-wg-") || cleaned.contains("-ovpn-") {
            let parts: Vec<&str> = cleaned.split('-').collect();
            if parts.len() >= 4
                && parts[0].len() == 2
                && parts[0].chars().all(|c| c.is_ascii_alphabetic())
            {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

fn extract_location_constraint(val: &Value, out: &mut LocationConstraint) {
    let Some(obj) = val.as_object() else {
        return;
    };
    let inner = obj.get("only").unwrap_or(val);
    let target = inner
        .as_object()
        .and_then(|o| o.get("location"))
        .unwrap_or(inner);

    if let Some(map) = target.as_object() {
        if let Some(c) = map.get("country").and_then(Value::as_str) {
            out.country = Some(c.to_owned());
        }
        if let Some(c) = map.get("city").and_then(Value::as_str) {
            out.city = Some(c.to_owned());
        } else if let Some(arr) = map.get("city").and_then(Value::as_array) {
            if let Some(c) = arr.first().and_then(Value::as_str) {
                out.country = Some(c.to_owned());
            }
            if let Some(city) = arr.get(1).and_then(Value::as_str) {
                out.city = Some(city.to_owned());
            }
        }
        if let Some(h) = map.get("hostname").and_then(Value::as_str) {
            out.hostname = Some(h.to_owned());
        } else if let Some(arr) = map.get("hostname").and_then(Value::as_array) {
            if let Some(c) = arr.first().and_then(Value::as_str) {
                out.country = Some(c.to_owned());
            }
            if let Some(city) = arr.get(1).and_then(Value::as_str) {
                out.city = Some(city.to_owned());
            }
            if let Some(h) = arr.get(2).and_then(Value::as_str) {
                out.hostname = Some(h.to_owned());
            }
        }
    }
}

fn extract_protocol_constraint(val: Option<&Value>) -> Option<String> {
    let v = val?;
    if let Some(s) = v.as_str() {
        return Some(s.to_ascii_lowercase());
    }
    if let Some(obj) = v.as_object() {
        if let Some(s) = obj.get("only").and_then(Value::as_str) {
            return Some(s.to_ascii_lowercase());
        }
    }
    None
}
