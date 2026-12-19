//! Offline OpenVPN configuration (`*.ovpn`, `*.conf`) and connection log (`openvpn*.log`) parser.
//!
//! Preserves inline `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>`,
//! `<secret>`, and `<pkcs12>` block bodies verbatim (within bounded limits) along with
//! SHA-256 fingerprints.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, bound_text, build_event_artifact,
    build_provenance, check_cancelled, extract_first_ip_and_port, opt_str, push_unique,
    read_bounded_line, sanitize_log_message, sha256_hex, time::parse_leading_timestamp,
};
use serde_json::{Map, Value, json};
use std::{
    fs::File,
    io::BufReader,
    net::IpAddr,
    path::Path,
    sync::atomic::AtomicBool,
};

const MAX_CONFIG_LINES: usize = 32_768;
const MAX_INLINE_BLOCK_BYTES: usize = 2 * 1024 * 1024;
const MAX_INLINE_EMIT_CHARS: usize = 64 * 1024;
const MAX_REMOTES: usize = 256;
const MAX_ROUTES: usize = 512;

#[derive(Debug, Clone)]
struct OvpnRemote {
    host: String,
    port: Option<u16>,
    proto: Option<String>,
}

/// Parse an OpenVPN `.ovpn` or `.conf` file and emit a `network.vpn_config` artifact.
#[allow(clippy::too_many_arguments)]
pub fn parse_config_file(
    bytes: &[u8],
    basename: &str,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let text = String::from_utf8_lossy(bytes);

    let mut remotes: Vec<OvpnRemote> = Vec::new();
    let mut default_port: Option<u16> = None;
    let mut default_proto: Option<String> = None;
    let mut cipher: Option<String> = None;
    let mut data_ciphers: Vec<String> = Vec::new();
    let mut auth: Option<String> = None;
    let mut dev: Option<String> = None;
    let mut auth_user_pass_file: Option<String> = None;
    let mut auth_user_pass_prompt = false;
    let mut routes: Vec<String> = Vec::new();
    let mut ips: Vec<String> = Vec::new();
    let mut redirect_gateway = false;
    let mut http_proxy: Option<String> = None;
    let mut socks_proxy: Option<String> = None;
    let mut key_direction: Option<String> = None;
    let mut external_ca_file: Option<String> = None;
    let mut external_cert_file: Option<String> = None;
    let mut external_key_file: Option<String> = None;
    let mut external_tls_key_file: Option<String> = None;

    let mut has_inline_ca = false;
    let mut has_inline_cert = false;
    let mut has_inline_key = false;
    let mut has_inline_tls_key = false;
    let mut has_inline_pkcs12 = false;
    let mut inline_ca_sha256: Option<String> = None;
    let mut inline_cert_sha256: Option<String> = None;
    let mut inline_key_sha256: Option<String> = None;
    let mut inline_tls_key_sha256: Option<String> = None;
    let mut inline_ca: Option<String> = None;
    let mut inline_cert: Option<String> = None;
    let mut inline_key: Option<String> = None;
    let mut inline_tls_key: Option<String> = None;
    let mut inline_pkcs12: Option<String> = None;
    let mut inline_tls_key_types: Vec<String> = Vec::new();

    let mut active_tag: Option<String> = None;
    let mut block_buf = String::new();
    let mut directive_count: usize = 0;
    let mut warnings: u64 = 0;

    for (line_idx, raw_line) in text.lines().enumerate() {
        if line_idx >= MAX_CONFIG_LINES {
            return Err(PluginError::Malformed);
        }
        if line_idx % 256 == 0 {
            check_cancelled(cancelled)?;
        }
        let trimmed = raw_line.trim();

        if let Some(ref tag) = active_tag {
            let close_tag = format!("</{tag}>");
            if trimmed.eq_ignore_ascii_case(&close_tag) {
                let normalized = normalize_block_for_hash(&block_buf);
                let fp = if normalized.is_empty() {
                    None
                } else {
                    Some(sha256_hex(normalized.as_bytes()))
                };
                let body_val = if normalized.is_empty() {
                    None
                } else {
                    Some(bound_text(&normalized, MAX_INLINE_EMIT_CHARS))
                };
                match tag.as_str() {
                    "ca" => {
                        has_inline_ca = true;
                        inline_ca_sha256 = fp;
                        inline_ca = body_val;
                    }
                    "cert" => {
                        has_inline_cert = true;
                        inline_cert_sha256 = fp;
                        inline_cert = body_val;
                    }
                    "key" => {
                        has_inline_key = true;
                        inline_key_sha256 = fp;
                        inline_key = body_val;
                    }
                    "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "secret" => {
                        has_inline_tls_key = true;
                        if inline_tls_key_sha256.is_none() {
                            inline_tls_key_sha256 = fp;
                        }
                        if inline_tls_key.is_none() {
                            inline_tls_key = body_val;
                        }
                        push_unique(&mut inline_tls_key_types, tag.clone());
                    }
                    "pkcs12" => {
                        has_inline_pkcs12 = true;
                        if inline_key_sha256.is_none() {
                            inline_key_sha256 = fp;
                        }
                        if inline_pkcs12.is_none() {
                            inline_pkcs12 = body_val;
                        }
                    }
                    _ => {}
                }
                block_buf.clear();
                active_tag = None;
            } else {
                if block_buf.len().saturating_add(raw_line.len()).saturating_add(1)
                    > MAX_INLINE_BLOCK_BYTES
                {
                    return Err(PluginError::InputLimit);
                }
                block_buf.push_str(raw_line.trim_end_matches('\r'));
                block_buf.push('\n');
            }
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        // Check inline block opening tag: `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`, etc.
        if let Some(tag) = parse_open_inline_tag(trimmed) {
            active_tag = Some(tag);
            block_buf.clear();
            directive_count += 1;
            continue;
        }

        let tokens = split_ovpn_tokens(trimmed);
        if tokens.is_empty() {
            continue;
        }

        let directive = tokens[0].to_ascii_lowercase();
        match directive.as_str() {
            "remote" => {
                if let Some(host) = tokens.get(1) {
                    if remotes.len() < MAX_REMOTES {
                        let port = tokens.get(2).and_then(|p| p.parse::<u16>().ok());
                        let proto = tokens.get(3).map(|p| p.to_ascii_lowercase());
                        if host.parse::<IpAddr>().is_ok() {
                            push_unique(&mut ips, host.clone());
                        }
                        remotes.push(OvpnRemote {
                            host: host.clone(),
                            port,
                            proto,
                        });
                        directive_count += 1;
                    }
                }
            }
            "port" | "rport" => {
                if let Some(p) = tokens.get(1).and_then(|s| s.parse::<u16>().ok()) {
                    default_port = Some(p);
                    directive_count += 1;
                }
            }
            "proto" => {
                if let Some(p) = tokens.get(1) {
                    default_proto = Some(p.to_ascii_lowercase());
                    directive_count += 1;
                }
            }
            "cipher" => {
                if let Some(c) = tokens.get(1) {
                    cipher = Some(c.clone());
                    directive_count += 1;
                }
            }
            "data-ciphers" | "ncp-ciphers" => {
                if let Some(list) = tokens.get(1) {
                    for part in list.split(':') {
                        let p = part.trim();
                        if !p.is_empty() {
                            push_unique(&mut data_ciphers, p.to_owned());
                        }
                    }
                    if cipher.is_none() {
                        cipher = data_ciphers.first().cloned();
                    }
                    directive_count += 1;
                }
            }
            "auth" => {
                if let Some(a) = tokens.get(1) {
                    auth = Some(a.clone());
                    directive_count += 1;
                }
            }
            "dev" => {
                if let Some(d) = tokens.get(1) {
                    dev = Some(d.clone());
                    directive_count += 1;
                }
            }
            "auth-user-pass" => {
                directive_count += 1;
                if let Some(file_ref) = tokens.get(1) {
                    auth_user_pass_file = Some(file_ref.clone());
                } else {
                    auth_user_pass_prompt = true;
                }
            }
            "route" => {
                if let Some(net) = tokens.get(1) {
                    if routes.len() < MAX_ROUTES {
                        let entry = if let Some(mask) = tokens.get(2) {
                            format!("{net} {mask}")
                        } else {
                            net.clone()
                        };
                        push_unique(&mut routes, entry);
                        directive_count += 1;
                    }
                }
            }
            "ifconfig" => {
                directive_count += 1;
                for tok in tokens.iter().skip(1).take(2) {
                    if tok.parse::<IpAddr>().is_ok() {
                        push_unique(&mut ips, tok.clone());
                    }
                }
            }
            "redirect-gateway" => {
                redirect_gateway = true;
                directive_count += 1;
            }
            "http-proxy" => {
                if let Some(host) = tokens.get(1) {
                    let entry = if let Some(port) = tokens.get(2) {
                        format!("{host}:{port}")
                    } else {
                        host.clone()
                    };
                    http_proxy = Some(entry);
                    directive_count += 1;
                }
            }
            "socks-proxy" => {
                if let Some(host) = tokens.get(1) {
                    let entry = if let Some(port) = tokens.get(2) {
                        format!("{host}:{port}")
                    } else {
                        host.clone()
                    };
                    socks_proxy = Some(entry);
                    directive_count += 1;
                }
            }
            "key-direction" => {
                if let Some(d) = tokens.get(1) {
                    key_direction = Some(d.clone());
                    directive_count += 1;
                }
            }
            "ca" => {
                external_ca_file = tokens.get(1).cloned();
                directive_count += 1;
            }
            "cert" => {
                external_cert_file = tokens.get(1).cloned();
                directive_count += 1;
            }
            "key" => {
                external_key_file = tokens.get(1).cloned();
                directive_count += 1;
            }
            "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "secret" => {
                external_tls_key_file = tokens.get(1).cloned();
                directive_count += 1;
            }
            "client" | "tls-client" | "tls-server" | "nobind" | "persist-key" | "persist-tun"
            | "remote-cert-tls" | "verb" | "resolv-retry" => {
                directive_count += 1;
            }
            _ => {}
        }
    }

    if active_tag.is_some() {
        // Unclosed inline block is a partial/truncated config; zeroize buffer and warn.
        block_buf.clear();
        warnings += 1;
    }

    if directive_count == 0
        && remotes.is_empty()
        && !has_inline_ca
        && !has_inline_cert
        && !has_inline_key
        && !has_inline_tls_key
    {
        return Err(PluginError::Malformed);
    }

    // Resolve default port & proto onto remotes and build endpoint list.
    let mut endpoints: Vec<String> = Vec::new();
    let mut remotes_json: Vec<Value> = Vec::with_capacity(remotes.len());
    for r in &remotes {
        let port = r.port.or(default_port).unwrap_or(1194);
        let proto = r.proto.clone().or_else(|| default_proto.clone());
        let ep = if r.host.contains(':') && !r.host.starts_with('[') {
            format!("[{}]:{port}", r.host)
        } else {
            format!("{}:{port}", r.host)
        };
        push_unique(&mut endpoints, ep);
        remotes_json.push(json!({
            "host": r.host,
            "port": port,
            "proto": proto,
        }));
    }

    let has_private_key = has_inline_key || has_inline_tls_key || has_inline_pkcs12;
    let sensitivity = if has_private_key {
        "restricted"
    } else {
        "private"
    };

    let tunnel_name = Path::new(basename)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("openvpn")
        .to_owned();

    let mut attrs = Map::new();
    attrs.insert("vpn_client".into(), json!("openvpn"));
    attrs.insert("tunnel_name".into(), json!(tunnel_name));
    attrs.insert("remotes".into(), json!(remotes_json));
    attrs.insert("endpoints".into(), json!(endpoints));
    attrs.insert("ips".into(), json!(ips));
    attrs.insert("routes".into(), json!(routes));
    attrs.insert("proto".into(), opt_str(default_proto.as_deref()));
    attrs.insert("cipher".into(), opt_str(cipher.as_deref()));
    if !data_ciphers.is_empty() {
        attrs.insert("data_ciphers".into(), json!(data_ciphers));
    }
    attrs.insert("auth".into(), opt_str(auth.as_deref()));
    attrs.insert("dev".into(), opt_str(dev.as_deref()));
    attrs.insert(
        "auth_user_pass_file".into(),
        opt_str(auth_user_pass_file.as_deref()),
    );
    attrs.insert(
        "auth_user_pass_prompt".into(),
        json!(auth_user_pass_prompt),
    );
    attrs.insert("redirect_gateway".into(), json!(redirect_gateway));
    if let Some(ref p) = http_proxy {
        attrs.insert("http_proxy".into(), json!(p));
    }
    if let Some(ref p) = socks_proxy {
        attrs.insert("socks_proxy".into(), json!(p));
    }
    if let Some(ref d) = key_direction {
        attrs.insert("key_direction".into(), json!(d));
    }
    if let Some(ref f) = external_ca_file {
        attrs.insert("ca_file".into(), json!(f));
    }
    if let Some(ref f) = external_cert_file {
        attrs.insert("cert_file".into(), json!(f));
    }
    if let Some(ref f) = external_key_file {
        attrs.insert("key_file".into(), json!(f));
    }
    if let Some(ref f) = external_tls_key_file {
        attrs.insert("tls_key_file".into(), json!(f));
    }
    attrs.insert("has_inline_ca".into(), json!(has_inline_ca));
    attrs.insert("has_inline_cert".into(), json!(has_inline_cert));
    attrs.insert("has_inline_key".into(), json!(has_inline_key));
    attrs.insert("has_inline_tls_key".into(), json!(has_inline_tls_key));
    attrs.insert("has_private_key".into(), json!(has_private_key));
    attrs.insert(
        "inline_ca_sha256".into(),
        opt_str(inline_ca_sha256.as_deref()),
    );
    attrs.insert(
        "inline_cert_sha256".into(),
        opt_str(inline_cert_sha256.as_deref()),
    );
    attrs.insert(
        "inline_key_sha256".into(),
        opt_str(inline_key_sha256.as_deref()),
    );
    attrs.insert(
        "inline_tls_key_sha256".into(),
        opt_str(inline_tls_key_sha256.as_deref()),
    );
    if let Some(ref body) = inline_ca {
        attrs.insert("inline_ca".into(), json!(body));
    }
    if let Some(ref body) = inline_cert {
        attrs.insert("inline_cert".into(), json!(body));
    }
    if let Some(ref body) = inline_key {
        attrs.insert("inline_key".into(), json!(body));
    }
    if let Some(ref body) = inline_tls_key {
        attrs.insert("inline_tls_key".into(), json!(body));
    }
    if let Some(ref body) = inline_pkcs12 {
        attrs.insert("inline_pkcs12".into(), json!(body));
    }
    if !inline_tls_key_types.is_empty() {
        attrs.insert("inline_tls_key_types".into(), json!(inline_tls_key_types));
    }

    sink.artifact(Artifact {
        artifact_type: "network.vpn_config".into(),
        category: "network".into(),
        timestamp: None,
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "offline OpenVPN profile configuration parse",
            sha256,
            Some("file".to_owned()),
        ),
        sensitivity: sensitivity.into(),
    })?;

    let bytes_read = bytes.len() as u64;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "OpenVPN config parse complete",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        warnings,
        bytes_read,
        cancelled: false,
    })
}

/// Stream-parse an OpenVPN log file (`openvpn*.log` or `*.log` under OpenVPN).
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

        if let Some(artifact) = parse_openvpn_log_line(trimmed, line_num, source, input_id, sha256)
        {
            if stats.artifacts as usize >= max_artifacts {
                return Err(PluginError::ArtifactLimit(max_artifacts));
            }
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            if stats.artifacts % 256 == 0 {
                sink.progress(stats.bytes_read, None, "Parsing OpenVPN log events")?;
            }
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "OpenVPN log parse complete",
    )?;
    Ok(stats)
}

fn parse_openvpn_log_line(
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
    let event_type = classify_openvpn_event(&lower)?;
    let (remote_ip, remote_port) = extract_openvpn_af_inet(body)
        .unwrap_or_else(|| extract_first_ip_and_port(body));

    let protocol = if lower.contains("udpv4") || lower.contains("udpv6") || lower.contains(" udp") {
        Some("openvpn-udp".to_owned())
    } else if lower.contains("tcpv4") || lower.contains("tcpv6") || lower.contains(" tcp") {
        Some("openvpn-tcp".to_owned())
    } else {
        Some("openvpn".to_owned())
    };

    let provenance = build_provenance(
        source,
        input_id,
        "offline OpenVPN log event parse",
        sha256,
        Some(format!("line:{line_num}")),
    );

    Some(build_event_artifact(
        "openvpn",
        event_type,
        timestamp,
        raw_timestamp,
        assumed_utc,
        remote_ip,
        remote_port,
        None,
        None,
        None,
        protocol,
        sanitize_log_message(body),
        line_num,
        provenance,
    ))
}

fn classify_openvpn_event(lower: &str) -> Option<&'static str> {
    if lower.contains("initialization sequence completed")
        || lower.contains("peer connection initiated with")
    {
        return Some("connected");
    }
    if lower.contains("attempting to establish tcp connection")
        || lower.contains("tcp connection established with")
        || lower.contains("udpv4 link remote:")
        || lower.contains("udpv6 link remote:")
        || lower.contains("preserving recently used remote address:")
    {
        return Some("connecting");
    }
    if lower.contains("push_reply")
        || lower.contains("ifconfig ")
        || lower.contains("notified tap-windows driver")
        || lower.contains("net_addr_v4_add")
    {
        return Some("ip_assigned");
    }
    if lower.contains("auth_failed") || lower.contains("auth: received control message: auth_failed")
    {
        return Some("auth_failed");
    }
    if lower.contains("sigterm")
        || lower.contains("sigint")
        || lower.contains("sigusr1")
        || lower.contains("process exiting")
        || lower.contains("closing tun/tap")
        || lower.contains("inactivity timeout")
        || lower.contains("connection reset")
    {
        return Some("disconnected");
    }
    if lower.contains("tls error") || lower.contains("verify error") {
        return Some("error");
    }
    None
}

fn extract_openvpn_af_inet(text: &str) -> Option<(Option<String>, Option<u16>)> {
    for prefix in ["[AF_INET]", "[AF_INET6]"] {
        if let Some(pos) = text.find(prefix) {
            let after = &text[pos + prefix.len()..];
            let token = after
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '\'' | '"'));
            let (ip, port) = extract_first_ip_and_port(token);
            if ip.is_some() {
                return Some((ip, port));
            }
        }
    }
    None
}

fn parse_open_inline_tag(trimmed: &str) -> Option<String> {
    if !trimmed.starts_with('<') || !trimmed.ends_with('>') || trimmed.starts_with("</") {
        return None;
    }
    let name = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
    const KNOWN: &[&str] = &[
        "ca",
        "cert",
        "key",
        "tls-auth",
        "tls-crypt",
        "tls-crypt-v2",
        "secret",
        "pkcs12",
        "extra-certs",
        "dh",
        "crl-verify",
    ];
    if KNOWN.contains(&name.as_str()) {
        Some(name)
    } else {
        None
    }
}

fn normalize_block_for_hash(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n");
    normalized.trim().to_owned()
}

/// Split an OpenVPN directive line into tokens respecting single/double quotes and inline `#`/`;` comments.
/// Backslashes inside double-quoted strings are preserved verbatim (matching OpenVPN's Windows path handling)
/// except for `\"`.
fn split_ovpn_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' && q == '"' && chars.peek() == Some(&'"') {
                current.push('"');
                chars.next();
            } else if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '#' | ';' if current.is_empty() => break,
            c if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}
