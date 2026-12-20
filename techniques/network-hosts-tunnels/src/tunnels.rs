//! Parsers for reverse tunnel and proxy configurations:
//! ngrok, cloudflared, frpc (INI/TOML), proxychains, torrc, and zerotier-one.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::PluginError;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TunnelRoute {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProxyHop {
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub has_credentials: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TorHiddenService {
    pub directory: String,
    pub ports: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TunnelConfigReport {
    pub tool: &'static str,
    pub format: &'static str,
    pub tunnel_id: Option<String>,
    pub server_endpoint: Option<String>,
    pub region: Option<String>,
    pub credentials_file: Option<String>,
    pub routes: Vec<TunnelRoute>,
    pub proxy_hops: Vec<ProxyHop>,
    pub chain_mode: Option<String>,
    pub proxy_dns: Option<bool>,
    pub tor_hidden_services: Vec<TorHiddenService>,
    pub tor_socks_ports: Vec<String>,
    pub tor_bridges: Vec<String>,
    pub tor_control_ports: Vec<String>,
    pub zerotier_network_id: Option<String>,
    pub settings: BTreeMap<String, String>,
    pub has_auth_token: bool,
    pub redacted_secret_fields: Vec<String>,
    pub warnings: u64,
}

fn record_secret(report: &mut TunnelConfigReport, field: &str) {
    report.has_auth_token = true;
    if !report.redacted_secret_fields.iter().any(|f| f == field) {
        report.redacted_secret_fields.push(field.to_owned());
    }
}

fn unquote(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => {
                if i == 0 || bytes[i - 1].is_ascii_whitespace() {
                    return &line[..i];
                }
            }
            _ => {}
        }
    }
    line
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .map(|b| if b == b'\t' { 2 } else { 1 })
        .sum()
}

/// Parse `ngrok.yml` / `ngrok.yaml`.
pub fn parse_ngrok_yaml(text: &str) -> Result<TunnelConfigReport, PluginError> {
    let mut report = TunnelConfigReport {
        tool: "ngrok",
        format: "yaml",
        ..Default::default()
    };

    let mut in_tunnels = false;
    let mut tunnels_indent: usize = 0;
    let mut current_tunnel_name: Option<String> = None;
    let mut current_tunnel_indent: usize = 0;
    let mut current_route: Option<TunnelRoute> = None;
    let mut saw_any_kv = false;

    for raw_line in text.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        let indent = leading_spaces(stripped);

        if in_tunnels && indent <= tunnels_indent {
            if let Some(r) = current_route.take() {
                report.routes.push(r);
            }
            in_tunnels = false;
            current_tunnel_name = None;
        }

        let Some((raw_k, raw_v)) = trimmed.split_once(':') else {
            continue;
        };
        saw_any_kv = true;
        let key = raw_k.trim();
        let val = unquote(raw_v);

        if !in_tunnels {
            match key.to_ascii_lowercase().as_str() {
                "authtoken" | "api_key" => {
                    if !val.is_empty() {
                        record_secret(&mut report, key);
                    }
                }
                "region" if !val.is_empty() => report.region = Some(val),
                "server_addr" if !val.is_empty() => report.server_endpoint = Some(val),
                "web_addr" if !val.is_empty() => {
                    report.settings.insert("web_addr".into(), val);
                }
                "version" if !val.is_empty() => {
                    report.settings.insert("version".into(), val);
                }
                "tunnels" => {
                    in_tunnels = true;
                    tunnels_indent = indent;
                }
                _ => {}
            }
        } else {
            if current_tunnel_name.is_none() || indent <= current_tunnel_indent {
                if let Some(r) = current_route.take() {
                    report.routes.push(r);
                }
                current_tunnel_name = Some(key.to_owned());
                current_tunnel_indent = indent;
                current_route = Some(TunnelRoute {
                    name: Some(key.to_owned()),
                    protocol: None,
                    local_target: None,
                    remote_target: None,
                    hostname: None,
                });
            } else if let Some(route) = current_route.as_mut() {
                match key.to_ascii_lowercase().as_str() {
                    "proto" if !val.is_empty() => route.protocol = Some(val),
                    "addr" if !val.is_empty() => route.local_target = Some(val),
                    "remote_addr" if !val.is_empty() => route.remote_target = Some(val),
                    "hostname" | "domain" | "subdomain" if !val.is_empty() => {
                        route.hostname = Some(val);
                    }
                    "basic_auth" | "auth" => {
                        record_secret(&mut report, key);
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(r) = current_route.take() {
        report.routes.push(r);
    }

    if !saw_any_kv {
        return Err(PluginError::Malformed(
            "ngrok configuration contains no YAML keys",
        ));
    }
    Ok(report)
}

/// Parse `cloudflared/*.yml` / `*.yaml`.
pub fn parse_cloudflared_yaml(text: &str) -> Result<TunnelConfigReport, PluginError> {
    let mut report = TunnelConfigReport {
        tool: "cloudflared",
        format: "yaml",
        ..Default::default()
    };

    let mut in_ingress = false;
    let mut ingress_indent: usize = 0;
    let mut current_route: Option<TunnelRoute> = None;
    let mut saw_any_kv = false;

    for raw_line in text.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        let indent = leading_spaces(stripped);

        if in_ingress && indent <= ingress_indent && !trimmed.starts_with('-') {
            if let Some(r) = current_route.take() {
                report.routes.push(r);
            }
            in_ingress = false;
        }

        if in_ingress {
            let (is_new_item, item_body) = if let Some(after_dash) = trimmed.strip_prefix('-') {
                (true, after_dash.trim())
            } else {
                (false, trimmed)
            };
            if is_new_item {
                if let Some(r) = current_route.take() {
                    report.routes.push(r);
                }
                current_route = Some(TunnelRoute {
                    name: None,
                    protocol: None,
                    local_target: None,
                    remote_target: None,
                    hostname: None,
                });
            }
            if let Some((raw_k, raw_v)) = item_body.split_once(':') {
                saw_any_kv = true;
                let key = raw_k.trim();
                let val = unquote(raw_v);
                if let Some(route) = current_route.as_mut() {
                    match key.to_ascii_lowercase().as_str() {
                        "hostname" if !val.is_empty() => route.hostname = Some(val),
                        "service" if !val.is_empty() => route.local_target = Some(val),
                        "path" if !val.is_empty() => route.remote_target = Some(val),
                        _ => {}
                    }
                }
            }
            continue;
        }

        let Some((raw_k, raw_v)) = trimmed.split_once(':') else {
            continue;
        };
        saw_any_kv = true;
        let key = raw_k.trim();
        let val = unquote(raw_v);

        match key.to_ascii_lowercase().as_str() {
            "tunnel" if !val.is_empty() => report.tunnel_id = Some(val),
            "credentials-file" if !val.is_empty() => report.credentials_file = Some(val),
            "url" if !val.is_empty() => {
                report.routes.push(TunnelRoute {
                    name: Some("default".into()),
                    protocol: None,
                    local_target: Some(val),
                    remote_target: None,
                    hostname: None,
                });
            }
            "token" | "tunnelsecret" | "accounttag" => {
                if !val.is_empty() {
                    record_secret(&mut report, key);
                }
            }
            "ingress" => {
                in_ingress = true;
                ingress_indent = indent;
            }
            _ => {}
        }
    }

    if let Some(r) = current_route.take() {
        if r.hostname.is_some() || r.local_target.is_some() {
            report.routes.push(r);
        }
    }

    if !saw_any_kv {
        return Err(PluginError::Malformed(
            "cloudflared YAML contains no recognized keys",
        ));
    }
    Ok(report)
}

/// Parse `cloudflared/*.json` credentials/config files without leaking `AccountTag` or `TunnelSecret`.
pub fn parse_cloudflared_json(text: &str) -> Result<TunnelConfigReport, PluginError> {
    let val: Value = serde_json::from_str(text)
        .map_err(|_| PluginError::Malformed("invalid cloudflared JSON file"))?;
    let Some(obj) = val.as_object() else {
        return Err(PluginError::Malformed(
            "cloudflared JSON root must be an object",
        ));
    };

    let mut report = TunnelConfigReport {
        tool: "cloudflared",
        format: "json",
        ..Default::default()
    };

    for (k, v) in obj {
        match k.to_ascii_lowercase().as_str() {
            "tunnelid" | "tunnel_id" => {
                if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                    report.tunnel_id = Some(s.to_owned());
                }
            }
            "tunnelname" | "tunnel_name" => {
                if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                    report.settings.insert("tunnel_name".into(), s.to_owned());
                }
            }
            "endpoint" => {
                if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                    report.server_endpoint = Some(s.to_owned());
                }
            }
            "accounttag" | "tunnelsecret" | "token" | "secret" => {
                if v.as_str().is_some_and(|s| !s.is_empty()) {
                    record_secret(&mut report, k);
                }
            }
            _ => {}
        }
    }

    Ok(report)
}

/// Parse `frpc.ini` (INI format).
pub fn parse_frpc_ini(text: &str) -> Result<TunnelConfigReport, PluginError> {
    let mut report = TunnelConfigReport {
        tool: "frpc",
        format: "ini",
        ..Default::default()
    };

    let mut section = String::new();
    let mut server_addr: Option<String> = None;
    let mut server_port: Option<String> = None;
    let mut routes: BTreeMap<String, TunnelRoute> = BTreeMap::new();
    let mut local_ips: BTreeMap<String, String> = BTreeMap::new();
    let mut local_ports: BTreeMap<String, String> = BTreeMap::new();
    let mut saw_any = false;

    for raw_line in text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_owned();
            saw_any = true;
            continue;
        }
        let Some((raw_k, raw_v)) = line.split_once('=') else {
            continue;
        };
        saw_any = true;
        let key = raw_k.trim().to_ascii_lowercase();
        let val = unquote(raw_v);

        if section.eq_ignore_ascii_case("common") || section.is_empty() {
            match key.as_str() {
                "server_addr" if !val.is_empty() => server_addr = Some(val),
                "server_port" if !val.is_empty() => server_port = Some(val),
                "token" | "auth_token" | "oidc_client_secret" | "admin_pwd" => {
                    if !val.is_empty() {
                        record_secret(&mut report, &key);
                    }
                }
                "user" | "protocol" | "tls_enable" if !val.is_empty() => {
                    report.settings.insert(key, val);
                }
                _ => {}
            }
        } else {
            let entry = routes.entry(section.clone()).or_insert_with(|| TunnelRoute {
                name: Some(section.clone()),
                protocol: None,
                local_target: None,
                remote_target: None,
                hostname: None,
            });
            match key.as_str() {
                "type" if !val.is_empty() => entry.protocol = Some(val),
                "local_ip" if !val.is_empty() => {
                    local_ips.insert(section.clone(), val);
                }
                "local_port" if !val.is_empty() => {
                    local_ports.insert(section.clone(), val);
                }
                "remote_port" if !val.is_empty() => entry.remote_target = Some(val),
                "custom_domains" | "subdomain" if !val.is_empty() => entry.hostname = Some(val),
                "sk" | "http_pwd" | "secret_key" => {
                    if !val.is_empty() {
                        record_secret(&mut report, &key);
                    }
                }
                _ => {}
            }
        }
    }

    report.server_endpoint = match (server_addr, server_port) {
        (Some(a), Some(p)) => Some(format!("{a}:{p}")),
        (Some(a), None) => Some(a),
        _ => None,
    };

    for (sec, mut route) in routes {
        let local_target = match (local_ips.get(&sec), local_ports.get(&sec)) {
            (Some(ip), Some(port)) => Some(format!("{ip}:{port}")),
            (None, Some(port)) => Some(format!("127.0.0.1:{port}")),
            (Some(ip), None) => Some(ip.clone()),
            (None, None) => None,
        };
        route.local_target = local_target;
        report.routes.push(route);
    }

    if !saw_any {
        return Err(PluginError::Malformed(
            "frpc.ini contains no sections or key=value pairs",
        ));
    }
    Ok(report)
}

/// Parse `frpc.toml` (TOML format).
pub fn parse_frpc_toml(text: &str) -> Result<TunnelConfigReport, PluginError> {
    let mut report = TunnelConfigReport {
        tool: "frpc",
        format: "toml",
        ..Default::default()
    };

    let mut in_proxy = false;
    let mut in_auth = false;
    let mut server_addr: Option<String> = None;
    let mut server_port: Option<String> = None;
    let mut cur_route: Option<TunnelRoute> = None;
    let mut cur_local_ip: Option<String> = None;
    let mut cur_local_port: Option<String> = None;
    let mut saw_any = false;

    let flush_proxy = |report: &mut TunnelConfigReport,
                       cur_route: &mut Option<TunnelRoute>,
                       ip: &mut Option<String>,
                       port: &mut Option<String>| {
        if let Some(mut r) = cur_route.take() {
            r.local_target = match (ip.take(), port.take()) {
                (Some(h), Some(p)) => Some(format!("{h}:{p}")),
                (None, Some(p)) => Some(format!("127.0.0.1:{p}")),
                (Some(h), None) => Some(h),
                (None, None) => None,
            };
            report.routes.push(r);
        }
    };

    for raw_line in text.lines() {
        let stripped = strip_yaml_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with("[[") && stripped.ends_with("]]") {
            saw_any = true;
            flush_proxy(&mut report, &mut cur_route, &mut cur_local_ip, &mut cur_local_port);
            let table = stripped[2..stripped.len() - 2].trim();
            in_auth = false;
            if table.eq_ignore_ascii_case("proxies") {
                in_proxy = true;
                cur_route = Some(TunnelRoute {
                    name: None,
                    protocol: None,
                    local_target: None,
                    remote_target: None,
                    hostname: None,
                });
            } else {
                in_proxy = false;
            }
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            saw_any = true;
            flush_proxy(&mut report, &mut cur_route, &mut cur_local_ip, &mut cur_local_port);
            let table = stripped[1..stripped.len() - 1].trim();
            in_proxy = false;
            in_auth = table.eq_ignore_ascii_case("auth");
            continue;
        }

        let Some((raw_k, raw_v)) = stripped.split_once('=') else {
            continue;
        };
        saw_any = true;
        let key = raw_k.trim();
        let val = unquote(raw_v);

        if in_proxy {
            if let Some(r) = cur_route.as_mut() {
                match key.to_ascii_lowercase().as_str() {
                    "name" if !val.is_empty() => r.name = Some(val),
                    "type" if !val.is_empty() => r.protocol = Some(val),
                    "localip" if !val.is_empty() => cur_local_ip = Some(val),
                    "localport" if !val.is_empty() => cur_local_port = Some(val),
                    "remoteport" if !val.is_empty() => r.remote_target = Some(val),
                    "customdomains" | "subdomain" if !val.is_empty() => {
                        let cleaned = val.trim_matches(['[', ']']).replace(['"', '\''], "");
                        r.hostname = Some(cleaned.trim().to_owned());
                    }
                    "secretkey" => {
                        if !val.is_empty() {
                            record_secret(&mut report, key);
                        }
                    }
                    _ => {}
                }
            }
        } else if in_auth {
            if key.eq_ignore_ascii_case("token") && !val.is_empty() {
                record_secret(&mut report, "auth.token");
            }
        } else {
            match key.to_ascii_lowercase().as_str() {
                "serveraddr" if !val.is_empty() => server_addr = Some(val),
                "serverport" if !val.is_empty() => server_port = Some(val),
                "auth.token" | "token" => {
                    if !val.is_empty() {
                        record_secret(&mut report, key);
                    }
                }
                "user" if !val.is_empty() => {
                    report.settings.insert("user".into(), val);
                }
                _ => {}
            }
        }
    }

    flush_proxy(&mut report, &mut cur_route, &mut cur_local_ip, &mut cur_local_port);

    report.server_endpoint = match (server_addr, server_port) {
        (Some(a), Some(p)) => Some(format!("{a}:{p}")),
        (Some(a), None) => Some(a),
        _ => None,
    };

    if !saw_any {
        return Err(PluginError::Malformed(
            "frpc.toml contains no recognized TOML entries",
        ));
    }
    Ok(report)
}

/// Parse `proxychains.conf` / `proxychains4.conf`.
pub fn parse_proxychains_conf(text: &str) -> Result<TunnelConfigReport, PluginError> {
    let mut report = TunnelConfigReport {
        tool: "proxychains",
        format: "conf",
        ..Default::default()
    };
    let mut in_proxy_list = false;
    let mut saw_any = false;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[ProxyList]") {
            in_proxy_list = true;
            saw_any = true;
            continue;
        }
        if in_proxy_list {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                let proto = parts[0].to_ascii_lowercase();
                if matches!(proto.as_str(), "socks4" | "socks5" | "http" | "raw") {
                    if let Ok(port) = parts[2].parse::<u16>() {
                        let has_creds = parts.len() >= 4;
                        if has_creds {
                            record_secret(&mut report, "proxy_credentials");
                        }
                        report.proxy_hops.push(ProxyHop {
                            protocol: proto,
                            host: parts[1].to_owned(),
                            port,
                            has_credentials: has_creds,
                        });
                        saw_any = true;
                    } else {
                        report.warnings += 1;
                    }
                }
            }
        } else {
            let lower = line.to_ascii_lowercase();
            match lower.as_str() {
                "strict_chain" | "dynamic_chain" | "random_chain" | "round_robin_chain" => {
                    report.chain_mode = Some(lower);
                    saw_any = true;
                }
                "proxy_dns" | "proxy_dns_old" => {
                    report.proxy_dns = Some(true);
                    saw_any = true;
                }
                _ => {}
            }
        }
    }

    if !saw_any {
        return Err(PluginError::Malformed(
            "proxychains config contains no chain directives or [ProxyList] entries",
        ));
    }
    Ok(report)
}

/// Parse Tor `torrc` configuration (`HiddenServiceDir`, `HiddenServicePort`, `SocksPort`, `Bridge`, etc.).
pub fn parse_torrc(text: &str) -> Result<TunnelConfigReport, PluginError> {
    let mut report = TunnelConfigReport {
        tool: "tor",
        format: "torrc",
        ..Default::default()
    };

    let mut current_hs: Option<TorHiddenService> = None;
    let mut saw_any = false;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(directive) = parts.next() else {
            continue;
        };
        let value = parts.next().unwrap_or("").trim();
        if value.is_empty() {
            continue;
        }
        saw_any = true;

        match directive.to_ascii_lowercase().as_str() {
            "hiddenservicedir" => {
                if let Some(hs) = current_hs.take() {
                    report.tor_hidden_services.push(hs);
                }
                current_hs = Some(TorHiddenService {
                    directory: value.to_owned(),
                    ports: Vec::new(),
                });
            }
            "hiddenserviceport" => {
                if let Some(hs) = current_hs.as_mut() {
                    hs.ports.push(value.to_owned());
                } else {
                    report.routes.push(TunnelRoute {
                        name: Some("hidden_service".into()),
                        protocol: Some("tor".into()),
                        local_target: Some(value.to_owned()),
                        remote_target: None,
                        hostname: None,
                    });
                }
            }
            "socksport" => report.tor_socks_ports.push(value.to_owned()),
            "controlport" => report.tor_control_ports.push(value.to_owned()),
            "bridge" => report.tor_bridges.push(value.to_owned()),
            "hashedcontrolpassword" => {
                record_secret(&mut report, "HashedControlPassword");
            }
            "usebridges" | "exitnodes" | "entrynodes" | "orport" | "clienttransportplugin" => {
                report
                    .settings
                    .insert(directive.to_owned(), value.to_owned());
            }
            _ => {}
        }
    }

    if let Some(hs) = current_hs.take() {
        report.tor_hidden_services.push(hs);
    }

    if !saw_any {
        return Err(PluginError::Malformed(
            "torrc contains no active directives",
        ));
    }
    Ok(report)
}

/// Parse `zerotier-one/*.conf` (either JSON `local.conf` or `key=value` `networks.d/<nwid>.conf`).
pub fn parse_zerotier_conf(
    source_path: &str,
    text: &str,
) -> Result<TunnelConfigReport, PluginError> {
    let mut report = TunnelConfigReport {
        tool: "zerotier",
        format: "conf",
        ..Default::default()
    };

    // Extract 16-hex-char ZeroTier network ID from filename if present (e.g., 8056c2e21c000001.conf).
    let basename = source_path
        .rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or("");
    if let Some(stem) = basename.strip_suffix(".conf") {
        if stem.len() == 16 && stem.bytes().all(|b| b.is_ascii_hexdigit()) {
            report.zerotier_network_id = Some(stem.to_owned());
            report.tunnel_id = Some(stem.to_owned());
        }
    }

    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        report.format = "json";
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|_| PluginError::Malformed("invalid ZeroTier JSON configuration"))?;
        if let Some(obj) = val.as_object() {
            if let Some(settings) = obj.get("settings").and_then(Value::as_object) {
                for (k, v) in settings {
                    match k.as_str() {
                        "primaryPort" | "softwareUpdate" | "portMappingEnabled"
                        | "allowTcpFallbackRelay" => {
                            report.settings.insert(k.clone(), v.to_string());
                        }
                        "authToken" | "token" => {
                            record_secret(&mut report, k);
                        }
                        _ => {}
                    }
                }
            }
            if let Some(phys) = obj.get("physical").and_then(Value::as_object) {
                for cidr in phys.keys() {
                    report.routes.push(TunnelRoute {
                        name: Some("physical".into()),
                        protocol: Some("zerotier".into()),
                        local_target: Some(cidr.clone()),
                        remote_target: None,
                        hostname: None,
                    });
                }
            }
        }
        return Ok(report);
    }

    let mut saw_any = false;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            saw_any = true;
            let key = k.trim();
            let val = unquote(v);
            if key.to_ascii_lowercase().contains("token")
                || key.to_ascii_lowercase().contains("secret")
            {
                if !val.is_empty() {
                    record_secret(&mut report, key);
                }
            } else {
                report.settings.insert(key.to_owned(), val);
            }
        }
    }

    if !saw_any && report.zerotier_network_id.is_none() {
        return Err(PluginError::Malformed(
            "ZeroTier .conf contains no recognized JSON or key=value entries",
        ));
    }
    Ok(report)
}
