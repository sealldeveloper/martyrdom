//! Offline Tailscale `tailscaled.state`, `server-mode-state.json`, and `tailscaled*.log` parser.
//!
//! Preserves Tailscale private keys (`privkey:...`, `nlpriv:...`), auth keys (`tskey-...`),
//! presence booleans, and SHA-256 fingerprints verbatim within bounded field lengths.

use crate::{
    Artifact, ArtifactSink, MAX_SECRET_CHARS, ParseStats, PluginError, Provenance, bound_text,
    build_event_artifact, build_provenance, check_cancelled, extract_first_ip_and_port, opt_str,
    push_unique, read_bounded_line, sanitize_log_message, sha256_hex, time::parse_iso_timestamp,
    time::parse_leading_timestamp,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::BufReader,
    path::Path,
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

pub const MAX_TAILSCALE_DECODED_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROFILES: usize = 256;
const MAX_PEERS: usize = 4096;
const MAX_JSON_DEPTH: usize = 32;

#[derive(Default)]
struct TailscaleProfileData {
    profile_id: Option<String>,
    profile_key: Option<String>,
    is_current: bool,
    tailnet_name: Option<String>,
    login_name: Option<String>,
    display_name: Option<String>,
    node_id: Option<String>,
    hostname: Option<String>,
    tailscale_ips: Vec<String>,
    endpoints: Vec<String>,
    advertise_routes: Vec<String>,
    exit_node_id: Option<String>,
    exit_node_ip: Option<String>,
    control_url: Option<String>,
    want_running: Option<bool>,
    run_ssh: Option<bool>,
    corp_dns: Option<bool>,
    peers: Vec<Value>,
    has_private_key: bool,
    private_keys: BTreeMap<String, String>,
    private_key_fingerprints: BTreeMap<String, String>,
}

/// Parse a Tailscale `tailscaled.state` or `server-mode-state.json` file.
#[allow(clippy::too_many_arguments)]
pub fn parse_state_file(
    bytes: &[u8],
    is_server_mode: bool,
    source: &str,
    input_id: &str,
    sha256: &str,
    max_artifacts: usize,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let mut decoded_budget = MAX_TAILSCALE_DECODED_BYTES;
    let mut machine_key_fp: Option<String> = None;
    let mut machine_key_value: Option<String> = None;
    let mut current_profile_id: Option<String> = None;
    let mut profiles_by_key: BTreeMap<String, TailscaleProfileData> = BTreeMap::new();
    let mut top_level_direct = false;

    // Detect if this is a direct JSON Prefs/Persist document (sometimes seen in server-mode-state.json)
    // rather than a base64-encoded key/value state store map.
    if is_direct_prefs_object(obj) {
        top_level_direct = true;
        let mut prof = TailscaleProfileData {
            is_current: true,
            ..Default::default()
        };
        extract_prefs_json(&root, &mut prof, 0);
        profiles_by_key.insert("default".to_owned(), prof);
    } else {
        // First pass: decode `_machinekey`, `_current-profile`, and `_profiles`.
        if let Some(mk_val) = obj.get("_machinekey") {
            if let Some(raw_mk) = decode_state_value(mk_val, &mut decoded_budget)? {
                let trimmed = raw_mk.trim().trim_matches('"');
                if !trimmed.is_empty() {
                    machine_key_fp = Some(sha256_hex(trimmed.as_bytes()));
                    machine_key_value = Some(bound_text(trimmed, MAX_SECRET_CHARS));
                }
            }
        }

        if let Some(cur_val) = obj.get("_current-profile") {
            if let Some(raw_cur) = decode_state_value(cur_val, &mut decoded_budget)? {
                let id = raw_cur.trim().trim_matches('"').to_owned();
                if !id.is_empty() {
                    current_profile_id = Some(id);
                }
            }
        }

        if let Some(profs_val) = obj.get("_profiles") {
            if let Some(raw_profs) = decode_state_value(profs_val, &mut decoded_budget)? {
                match serde_json::from_str::<Value>(&raw_profs) {
                    Ok(Value::Array(arr)) => {
                        for item in arr.into_iter().take(MAX_PROFILES) {
                            check_cancelled(cancelled)?;
                            if let Some(p_obj) = item.as_object() {
                                let id = str_field(p_obj, &["ID", "id"]);
                                let key = str_field(p_obj, &["Key", "key"]).or_else(|| {
                                    id.as_ref().map(|i| format!("profile-{i}"))
                                });
                                let map_key = key
                                    .clone()
                                    .or_else(|| id.clone())
                                    .unwrap_or_else(|| format!("profile-{}", profiles_by_key.len()));
                                let entry = profiles_by_key.entry(map_key.clone()).or_default();
                                entry.profile_id = id.or_else(|| entry.profile_id.clone());
                                entry.profile_key = Some(map_key);
                                extract_login_profile_meta(p_obj, entry);
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(_) => stats.warnings += 1,
                }
            }
        }

        // Second pass: decode `profile-*`, `_global`, `default`, or any other profile/netmap blobs.
        for (k, v) in obj {
            check_cancelled(cancelled)?;
            if k == "_machinekey" || k == "_current-profile" || k == "_profiles" {
                continue;
            }
            if profiles_by_key.len() >= MAX_PROFILES && !profiles_by_key.contains_key(k) {
                stats.warnings += 1;
                continue;
            }

            let is_profile_key = k.starts_with("profile-")
                || k == "_global"
                || k == "default"
                || k.starts_with("user-")
                || k.contains("netmap");

            let decoded = match decode_state_value(v, &mut decoded_budget) {
                Ok(Some(d)) => d,
                Ok(None) => continue,
                Err(PluginError::InputLimit) => return Err(PluginError::InputLimit),
                Err(_) => {
                    stats.warnings += 1;
                    continue;
                }
            };

            let trimmed = decoded.trim();
            if trimmed.starts_with("privkey:") || trimmed.starts_with("nlpriv:") {
                let fp = sha256_hex(trimmed.as_bytes());
                let base_label = sanitize_key_label(k);
                let key_name = format!("{base_label}_sha256");
                let bounded_val = bound_text(trimmed, MAX_SECRET_CHARS);
                if let Some(first) = profiles_by_key.values_mut().next() {
                    first.has_private_key = true;
                    first.private_keys.insert(base_label, bounded_val);
                    first.private_key_fingerprints.insert(key_name, fp);
                } else {
                    let entry = profiles_by_key.entry("default".to_owned()).or_default();
                    entry.has_private_key = true;
                    entry.private_keys.insert(base_label, bounded_val);
                    entry.private_key_fingerprints.insert(key_name, fp);
                }
                continue;
            }

            if !trimmed.starts_with('{') {
                continue;
            }

            match serde_json::from_str::<Value>(trimmed) {
                Ok(val) => {
                    if !is_profile_key && !val.as_object().is_some_and(is_direct_prefs_object) {
                        continue;
                    }
                    let entry = profiles_by_key.entry(k.clone()).or_default();
                    entry.profile_key = Some(k.clone());
                    if entry.profile_id.is_none() {
                        if let Some(stripped) = k.strip_prefix("profile-") {
                            entry.profile_id = Some(stripped.to_owned());
                        }
                    }
                    extract_prefs_json(&val, entry, 0);
                }
                Err(_) => {
                    if is_profile_key {
                        stats.warnings += 1;
                    }
                }
            }
        }
    }

    // Attach machine key fingerprint & current profile marker.
    if profiles_by_key.is_empty() && machine_key_fp.is_some() {
        profiles_by_key.insert("default".to_owned(), TailscaleProfileData::default());
    }

    if profiles_by_key.is_empty() {
        return Err(PluginError::Malformed);
    }

    let config_format = if is_server_mode {
        "server_mode_state"
    } else {
        "tailscaled_state"
    };

    for (key, mut prof) in profiles_by_key {
        check_cancelled(cancelled)?;
        if stats.artifacts as usize >= max_artifacts {
            return Err(PluginError::ArtifactLimit(max_artifacts));
        }

        if let Some(ref cur) = current_profile_id {
            if prof.profile_id.as_deref() == Some(cur.as_str())
                || key == *cur
                || key == format!("profile-{cur}")
            {
                prof.is_current = true;
            }
        }

        if let Some(ref mk_fp) = machine_key_fp {
            prof.has_private_key = true;
            prof.private_key_fingerprints
                .entry("machine_key_sha256".to_owned())
                .or_insert_with(|| mk_fp.clone());
        }
        if let Some(ref mk_val) = machine_key_value {
            prof.has_private_key = true;
            prof.private_keys
                .entry("machine_key".to_owned())
                .or_insert_with(|| mk_val.clone());
        }

        if let Some(ref ctrl) = prof.control_url {
            push_unique(&mut prof.endpoints, ctrl.clone());
        }

        let tunnel_name = prof
            .hostname
            .clone()
            .or_else(|| prof.tailnet_name.clone())
            .or_else(|| prof.profile_id.clone())
            .unwrap_or_else(|| "tailscale".to_owned());

        let mut attrs = Map::new();
        attrs.insert("vpn_client".into(), json!("tailscale"));
        attrs.insert("config_format".into(), json!(config_format));
        attrs.insert("tunnel_name".into(), json!(tunnel_name));
        attrs.insert("profile_id".into(), opt_str(prof.profile_id.as_deref()));
        attrs.insert("is_current_profile".into(), json!(prof.is_current));
        attrs.insert(
            "tailnet_name".into(),
            opt_str(prof.tailnet_name.as_deref()),
        );
        attrs.insert("login_name".into(), opt_str(prof.login_name.as_deref()));
        attrs.insert(
            "display_name".into(),
            opt_str(prof.display_name.as_deref()),
        );
        attrs.insert("node_id".into(), opt_str(prof.node_id.as_deref()));
        attrs.insert("hostname".into(), opt_str(prof.hostname.as_deref()));
        attrs.insert("tailscale_ips".into(), json!(prof.tailscale_ips));
        attrs.insert("ips".into(), json!(prof.tailscale_ips));
        attrs.insert("endpoints".into(), json!(prof.endpoints));
        attrs.insert("advertise_routes".into(), json!(prof.advertise_routes));
        attrs.insert("routes".into(), json!(prof.advertise_routes));
        attrs.insert(
            "exit_node_id".into(),
            opt_str(prof.exit_node_id.as_deref()),
        );
        attrs.insert(
            "exit_node_ip".into(),
            opt_str(prof.exit_node_ip.as_deref()),
        );
        attrs.insert("control_url".into(), opt_str(prof.control_url.as_deref()));
        attrs.insert("peers".into(), json!(prof.peers));
        attrs.insert("has_private_key".into(), json!(prof.has_private_key));
        if !prof.private_keys.is_empty() {
            attrs.insert("private_keys".into(), json!(prof.private_keys));
        }
        attrs.insert(
            "private_key_fingerprints".into(),
            json!(prof.private_key_fingerprints),
        );
        if let Some(v) = prof.want_running {
            attrs.insert("want_running".into(), json!(v));
        }
        if let Some(v) = prof.run_ssh {
            attrs.insert("run_ssh".into(), json!(v));
        }
        if let Some(v) = prof.corp_dns {
            attrs.insert("corp_dns".into(), json!(v));
        }

        let location = if top_level_direct {
            Some("root".to_owned())
        } else {
            Some(format!("state_key:{key}"))
        };

        let operation = if is_server_mode {
            "offline Tailscale server-mode-state.json parse"
        } else {
            "offline Tailscale tailscaled.state parse"
        };

        sink.artifact(Artifact {
            artifact_type: "network.vpn_config".into(),
            category: "network".into(),
            timestamp: None,
            attributes: attrs,
            provenance: build_provenance(source, input_id, operation, sha256, location),
            sensitivity: "restricted".into(),
        })?;
        stats.artifacts += 1;
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "Tailscale state parse complete",
    )?;
    Ok(stats)
}

/// Stream-parse a Tailscale daemon log (`tailscaled*.log` or `*.log` under Tailscale).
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

        if let Some(artifact) =
            parse_tailscale_log_line(trimmed, line_num, source, input_id, sha256)
        {
            if stats.artifacts as usize >= max_artifacts {
                return Err(PluginError::ArtifactLimit(max_artifacts));
            }
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            if stats.artifacts % 256 == 0 {
                sink.progress(stats.bytes_read, None, "Parsing Tailscale log events")?;
            }
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "Tailscale log parse complete",
    )?;
    Ok(stats)
}

fn parse_tailscale_log_line(
    line: &str,
    line_num: u64,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Option<Artifact> {
    let mut timestamp: Option<String> = None;
    let mut raw_timestamp: Option<String> = None;
    let mut assumed_utc = false;
    let mut text = line.to_owned();

    // Handle Tailscale JSON logtail entries: `{"logtail":{"client_time":"..."},"text":"..."}`
    if line.starts_with('{') {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line) {
            if let Some(t) = map.get("text").and_then(Value::as_str) {
                text = t.trim().to_owned();
            }
            let ts_str = map
                .get("logtail")
                .and_then(|l| l.get("client_time"))
                .and_then(Value::as_str)
                .or_else(|| map.get("time").and_then(Value::as_str));
            if let Some(raw_ts) = ts_str {
                if let Some((norm, assumed)) = parse_iso_timestamp(raw_ts) {
                    timestamp = Some(norm);
                    raw_timestamp = Some(raw_ts.to_owned());
                    assumed_utc = assumed;
                }
            }
        }
    }

    if timestamp.is_none() {
        if let Some(ts) = parse_leading_timestamp(&text) {
            let rest = text[ts.rest_offset..].trim().to_owned();
            timestamp = Some(ts.rfc3339_utc);
            raw_timestamp = Some(ts.raw);
            assumed_utc = ts.assumed_utc;
            if !rest.is_empty() {
                text = rest;
            }
        }
    }

    let lower = text.to_ascii_lowercase();
    let event_type = classify_tailscale_event(&lower)?;

    let (remote_ip, remote_port) = extract_first_ip_and_port(&text);
    let remote_host = extract_tailscale_host(&text);
    let protocol = if lower.contains("derp") {
        Some("derp".to_owned())
    } else if lower.contains("wireguard") || lower.contains("wg:") || lower.contains("magicsock") {
        Some("wireguard".to_owned())
    } else if lower.contains("tcp") {
        Some("tcp".to_owned())
    } else if lower.contains("udp") {
        Some("udp".to_owned())
    } else {
        Some("wireguard".to_owned())
    };

    let sanitized_msg = sanitize_log_message(&text);
    let provenance: Provenance = build_provenance(
        source,
        input_id,
        "offline Tailscale log event parse",
        sha256,
        Some(format!("line:{line_num}")),
    );

    Some(build_event_artifact(
        "tailscale",
        event_type,
        timestamp,
        raw_timestamp,
        assumed_utc,
        remote_ip,
        remote_port,
        remote_host,
        None,
        None,
        protocol,
        sanitized_msg,
        line_num,
        provenance,
    ))
}

fn classify_tailscale_event(lower: &str) -> Option<&'static str> {
    if lower.contains("switching ipn state")
        || lower.contains("state: running")
        || lower.contains("state: stopped")
        || lower.contains("state: starting")
        || lower.contains("state: needslogin")
    {
        if lower.contains("-> running") || lower.contains("state: running") {
            return Some("connected");
        }
        if lower.contains("-> stopped") || lower.contains("state: stopped") {
            return Some("disconnected");
        }
        if lower.contains("-> starting") || lower.contains("state: starting") {
            return Some("connecting");
        }
        return Some("state_change");
    }
    if lower.contains("derp-") && (lower.contains("connected") || lower.contains("home is now")) {
        return Some("connected");
    }
    if lower.contains("control: netmap:") || lower.contains("tailscale ip") || lower.contains("setipv4")
    {
        return Some("ip_assigned");
    }
    if lower.contains("exit node") || lower.contains("exitnode") {
        return Some("state_change");
    }
    if lower.contains("magicsock: endpoints changed")
        || lower.contains("disco: node")
        || lower.contains("accept: tcp{")
        || lower.contains("accept: udp{")
    {
        return Some("peer_event");
    }
    if lower.contains("login") || lower.contains("logout") || lower.contains("authurl") {
        return Some("auth_event");
    }
    if lower.contains("shutting down") || lower.contains("disconnected") {
        return Some("disconnected");
    }
    None
}

fn extract_tailscale_host(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '{' | '}')
        });
        if cleaned.ends_with(".ts.net")
            || cleaned.starts_with("derp-")
            || cleaned.contains(".tailscale.com")
        {
            return Some(cleaned.to_owned());
        }
    }
    None
}

fn is_direct_prefs_object(obj: &Map<String, Value>) -> bool {
    const KEYS: &[&str] = &[
        "ControlURL",
        "ExitNodeID",
        "AdvertiseRoutes",
        "Hostname",
        "Config",
        "Prefs",
        "Persist",
        "SelfNode",
        "TailscaleIPs",
        "PrivateNodeKey",
    ];
    KEYS.iter().any(|k| obj.contains_key(*k))
}

fn decode_state_value(
    val: &Value,
    budget: &mut usize,
) -> Result<Option<Zeroizing<String>>, PluginError> {
    let Some(s) = val.as_str() else {
        return Ok(None);
    };
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Ok(None);
    }

    // Estimate decoded upper bound before allocating.
    let estimated = (compact.len() / 4).saturating_mul(3).saturating_add(3);
    if estimated > *budget {
        return Err(PluginError::InputLimit);
    }

    let decoded_bytes = STANDARD
        .decode(compact.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(compact.as_bytes()));

    let bytes = match decoded_bytes {
        Ok(b) => Zeroizing::new(b),
        Err(_) => {
            // Some server-mode-state.json variants store unencoded JSON/plain strings.
            if compact.len() > *budget {
                return Err(PluginError::InputLimit);
            }
            *budget = budget.saturating_sub(compact.len());
            return Ok(Some(Zeroizing::new(s.to_owned())));
        }
    };

    if bytes.len() > *budget {
        return Err(PluginError::InputLimit);
    }
    *budget = budget.saturating_sub(bytes.len());

    let text = String::from_utf8(bytes.to_vec()).map_err(|_| PluginError::Malformed)?;
    Ok(Some(Zeroizing::new(text)))
}

fn extract_login_profile_meta(obj: &Map<String, Value>, out: &mut TailscaleProfileData) {
    if let Some(ctrl) = str_field(obj, &["ControlURL", "controlURL", "control_url"]) {
        if out.control_url.is_none() {
            out.control_url = Some(ctrl);
        }
    }
    if let Some(node_id) = str_field(obj, &["NodeID", "nodeID", "node_id"]) {
        if out.node_id.is_none() {
            out.node_id = Some(node_id);
        }
    }
    if let Some(name) = str_field(obj, &["Name", "name"]) {
        if out.login_name.is_none() && name.contains('@') {
            out.login_name = Some(name);
        }
    }
    if let Some(net) = obj.get("NetworkProfile").and_then(Value::as_object) {
        if let Some(magic) = str_field(net, &["MagicDNSName", "DomainName", "DisplayName"]) {
            if out.tailnet_name.is_none() {
                out.tailnet_name = Some(magic);
            }
        }
    }
    if let Some(user) = obj.get("UserProfile").and_then(Value::as_object) {
        if let Some(login) = str_field(user, &["LoginName", "loginName"]) {
            out.login_name = Some(login);
        }
        if let Some(disp) = str_field(user, &["DisplayName", "displayName"]) {
            out.display_name = Some(disp);
        }
    }
}

fn extract_prefs_json(val: &Value, out: &mut TailscaleProfileData, depth: usize) {
    if depth > MAX_JSON_DEPTH {
        return;
    }

    match val {
        Value::Object(map) => {
            // Record private key values verbatim (bounded) along with SHA-256 fingerprints.
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if is_private_key_field(k, trimmed) {
                        let fp = sha256_hex(trimmed.as_bytes());
                        let base_label = sanitize_key_label(k);
                        let label = format!("{base_label}_sha256");
                        out.has_private_key = true;
                        out.private_keys
                            .insert(base_label, bound_text(trimmed, MAX_SECRET_CHARS));
                        out.private_key_fingerprints.insert(label, fp);
                    }
                }
            }

            if let Some(ctrl) = str_field(map, &["ControlURL", "control_url"]) {
                out.control_url = Some(ctrl);
            }
            if let Some(host) = str_field(map, &["Hostname", "HostName", "hostname"]) {
                out.hostname = Some(host);
            }
            if let Some(node_id) = str_field(map, &["NodeID", "StableID", "node_id"]) {
                out.node_id = Some(node_id);
            }
            if let Some(login) = str_field(map, &["LoginName", "login_name"]) {
                out.login_name = Some(login);
            }
            if let Some(disp) = str_field(map, &["DisplayName", "display_name"]) {
                out.display_name = Some(disp);
            }
            if let Some(tn) = str_field(
                map,
                &["TailnetName", "MagicDNSName", "DomainName", "Domain"],
            ) {
                out.tailnet_name = Some(tn);
            }
            if let Some(exit_id) = str_field(map, &["ExitNodeID", "exit_node_id"]) {
                out.exit_node_id = Some(exit_id);
            }
            if let Some(exit_ip) = str_field(map, &["ExitNodeIP", "exit_node_ip"]) {
                out.exit_node_ip = Some(exit_ip);
            }
            if let Some(b) = map.get("WantRunning").and_then(Value::as_bool) {
                out.want_running = Some(b);
            }
            if let Some(b) = map.get("RunSSH").and_then(Value::as_bool) {
                out.run_ssh = Some(b);
            }
            if let Some(b) = map.get("CorpDNS").and_then(Value::as_bool) {
                out.corp_dns = Some(b);
            }

            if let Some(routes) = map.get("AdvertiseRoutes").and_then(Value::as_array) {
                for r in routes {
                    if let Some(rs) = r.as_str().map(str::trim) {
                        if !rs.is_empty() {
                            push_unique(&mut out.advertise_routes, rs.to_owned());
                        }
                    }
                }
            }

            for ip_key in ["TailscaleIPs", "Addresses", "tailscale_ips"] {
                if let Some(arr) = map.get(ip_key).and_then(Value::as_array) {
                    for item in arr {
                        if let Some(s) = item.as_str().map(str::trim) {
                            if let Some(ip) = normalize_tailscale_ip(s) {
                                push_unique(&mut out.tailscale_ips, ip);
                            }
                        }
                    }
                }
            }

            if let Some(self_node) = map.get("SelfNode").and_then(Value::as_object) {
                if let Some(name) = str_field(self_node, &["Name", "ComputedName"]) {
                    if out.hostname.is_none() {
                        out.hostname = Some(name.trim_end_matches('.').to_owned());
                    }
                }
                if let Some(id) = str_field(self_node, &["StableID", "NodeID"]) {
                    if out.node_id.is_none() {
                        out.node_id = Some(id);
                    }
                }
                if let Some(addrs) = self_node.get("Addresses").and_then(Value::as_array) {
                    for a in addrs {
                        if let Some(s) = a.as_str().map(str::trim) {
                            if let Some(ip) = normalize_tailscale_ip(s) {
                                push_unique(&mut out.tailscale_ips, ip);
                            }
                        }
                    }
                }
            }

            if let Some(peers) = map.get("Peers").and_then(Value::as_array) {
                let mut seen_peers: BTreeSet<String> = BTreeSet::new();
                for peer in peers.iter().take(MAX_PEERS) {
                    if let Some(p_obj) = peer.as_object() {
                        if let Some(peer_json) = extract_peer_summary(p_obj, &mut out.endpoints) {
                            let dedup_key = peer_json.to_string();
                            if seen_peers.insert(dedup_key) {
                                out.peers.push(peer_json);
                            }
                        }
                    }
                }
            }

            // Recurse into known sub-objects (`Config`, `Persist`, `Prefs`, `UserProfile`, `NetworkProfile`, `NetMap`).
            for sub_key in [
                "Config",
                "Persist",
                "Prefs",
                "UserProfile",
                "NetworkProfile",
                "NetMap",
                "NetworkMap",
            ] {
                if let Some(sub) = map.get(sub_key) {
                    extract_prefs_json(sub, out, depth + 1);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter().take(MAX_PEERS) {
                extract_prefs_json(item, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn extract_peer_summary(
    peer: &Map<String, Value>,
    endpoints_out: &mut Vec<String>,
) -> Option<Value> {
    let dns_name = str_field(peer, &["Name", "DNSName", "dns_name"])
        .map(|s| s.trim_end_matches('.').to_owned());
    let hostname = str_field(peer, &["HostName", "Hostname", "hostname"]).or_else(|| {
        peer.get("Hostinfo")
            .and_then(Value::as_object)
            .and_then(|h| str_field(h, &["Hostname", "hostname"]))
    });
    let node_id = str_field(peer, &["StableID", "NodeID", "ID"]);

    let mut ips = Vec::new();
    for key in ["Addresses", "TailscaleIPs"] {
        if let Some(arr) = peer.get(key).and_then(Value::as_array) {
            for a in arr {
                if let Some(s) = a.as_str() {
                    if let Some(ip) = normalize_tailscale_ip(s) {
                        push_unique(&mut ips, ip);
                    }
                }
            }
        }
    }

    let mut peer_endpoints = Vec::new();
    if let Some(arr) = peer.get("Endpoints").and_then(Value::as_array) {
        for e in arr {
            if let Some(s) = e.as_str().map(str::trim) {
                if !s.is_empty() {
                    push_unique(&mut peer_endpoints, s.to_owned());
                    push_unique(endpoints_out, s.to_owned());
                }
            }
        }
    }

    if dns_name.is_none() && hostname.is_none() && ips.is_empty() && node_id.is_none() {
        return None;
    }

    Some(json!({
        "dns_name": dns_name,
        "hostname": hostname,
        "node_id": node_id,
        "tailscale_ips": ips,
        "endpoints": peer_endpoints,
    }))
}

fn is_private_key_field(key: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value.starts_with("privkey:") || value.starts_with("nlpriv:") {
        return true;
    }
    let kl = key.to_ascii_lowercase();
    (kl.contains("private") && kl.contains("key"))
        || kl == "nodekey"
        || kl == "machinekey"
        || kl == "networklockkey"
        || kl == "_machinekey"
}

fn sanitize_key_label(key: &str) -> String {
    let mut out = String::new();
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "private_key".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn str_field(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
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

fn normalize_tailscale_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ip_part = trimmed.split('/').next().unwrap_or(trimmed);
    if ip_part.parse::<std::net::IpAddr>().is_ok() {
        Some(ip_part.to_owned())
    } else {
        None
    }
}
