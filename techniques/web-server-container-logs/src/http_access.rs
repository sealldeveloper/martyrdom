//! Web server and reverse proxy access log parsers emitting `server.http_access`.
//!
//! Supported formats:
//! - Apache / Nginx Common & Combined Log Format (with optional vhost prefix and trailing XFF)
//! - Caddy structured JSON access logs (preserving request/response headers verbatim)
//! - HAProxy HTTP and TCP syslog access logs (preserving captured cookie fields verbatim)
//! - Squid native `access.log`

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check_cancelled,
    opt_str, read_bounded_line, sanitize_bounded, time,
};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::BufReader,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::atomic::AtomicBool,
};

const MAX_URI_BYTES: usize = 4096;
const MAX_UA_BYTES: usize = 1024;
const MAX_REFERER_BYTES: usize = 2048;
const MAX_HEADER_VALUE_BYTES: usize = 2048;
const MAX_HEADER_NAMES: usize = 64;
const MAX_HEADER_VALUES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessLogFormat {
    ApacheNginx { server_hint: &'static str },
    CaddyJson,
    HaProxy,
    Squid,
}

#[derive(Debug, Default)]
pub(crate) struct HttpAccessRecord {
    server_type: String,
    timestamp: Option<String>,
    client_ip: Option<String>,
    client_port: Option<u16>,
    remote_user: Option<String>,
    vhost: Option<String>,
    method: Option<String>,
    uri: Option<String>,
    http_version: Option<String>,
    status_code: Option<u16>,
    response_bytes: Option<u64>,
    duration_ms: Option<f64>,
    referer: Option<String>,
    user_agent: Option<String>,
    backend: Option<String>,
    proxy_action: Option<String>,
    frontend: Option<String>,
    server: Option<String>,
    termination_state: Option<String>,
    forwarded_for: Option<String>,
    mime_type: Option<String>,
    header_names: Vec<String>,
    headers: BTreeMap<String, String>,
    response_headers: BTreeMap<String, Vec<String>>,
    request_cookie: Option<String>,
    response_cookie: Option<String>,
    line_number: u64,
}

impl HttpAccessRecord {
    fn into_artifact(self, source: &str, input_id: &str, sha256: &str) -> Artifact {
        let mut attrs = Map::new();
        attrs.insert("server_type".into(), json!(self.server_type));
        attrs.insert("timestamp".into(), opt_str(self.timestamp.as_deref()));
        attrs.insert("client_ip".into(), opt_str(self.client_ip.as_deref()));
        attrs.insert(
            "client_port".into(),
            self.client_port.map_or(Value::Null, |p| json!(p)),
        );
        attrs.insert("remote_user".into(), opt_str(self.remote_user.as_deref()));
        attrs.insert("vhost".into(), opt_str(self.vhost.as_deref()));
        attrs.insert("method".into(), opt_str(self.method.as_deref()));
        attrs.insert("uri".into(), opt_str(self.uri.as_deref()));
        attrs.insert("http_version".into(), opt_str(self.http_version.as_deref()));
        attrs.insert(
            "status_code".into(),
            self.status_code.map_or(Value::Null, |c| json!(c)),
        );
        attrs.insert(
            "response_bytes".into(),
            self.response_bytes.map_or(Value::Null, |b| json!(b)),
        );
        attrs.insert(
            "duration_ms".into(),
            self.duration_ms.map_or(Value::Null, |d| json!(d)),
        );
        attrs.insert("referer".into(), opt_str(self.referer.as_deref()));
        attrs.insert("user_agent".into(), opt_str(self.user_agent.as_deref()));
        attrs.insert("backend".into(), opt_str(self.backend.as_deref()));
        attrs.insert("proxy_action".into(), opt_str(self.proxy_action.as_deref()));
        attrs.insert("line_number".into(), json!(self.line_number));

        if let Some(fe) = self.frontend {
            attrs.insert("frontend".into(), json!(fe));
        }
        if let Some(srv) = self.server {
            attrs.insert("server".into(), json!(srv));
        }
        if let Some(ts) = self.termination_state {
            attrs.insert("termination_state".into(), json!(ts));
        }
        if let Some(xff) = self.forwarded_for {
            attrs.insert("forwarded_for".into(), json!(xff));
        }
        if let Some(mime) = self.mime_type {
            attrs.insert("mime_type".into(), json!(mime));
        }
        if !self.header_names.is_empty() {
            attrs.insert("header_names".into(), json!(self.header_names));
        }
        if !self.headers.is_empty() {
            attrs.insert("headers".into(), json!(self.headers));
        }
        if !self.response_headers.is_empty() {
            attrs.insert("response_headers".into(), json!(self.response_headers));
        }
        if let Some(cookie) = self.request_cookie {
            attrs.insert("request_cookie".into(), json!(cookie));
        }
        if let Some(cookie) = self.response_cookie {
            attrs.insert("response_cookie".into(), json!(cookie));
        }

        let provenance = build_provenance(
            source,
            input_id,
            &format!("parse_{}_access_log", self.server_type),
            sha256,
            Some(format!("line:{}", self.line_number)),
        );

        Artifact {
            artifact_type: "server.http_access".into(),
            category: "network".into(),
            timestamp: self.timestamp,
            attributes: attrs,
            provenance,
            sensitivity: "private".into(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn parse_access_log_file(
    path: &Path,
    format: AccessLogFormat,
    max_input_bytes: u64,
    max_line_bytes: usize,
    max_records: usize,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut raw_line = Vec::with_capacity(1024);
    let mut stats = ParseStats::default();
    let mut line_number: u64 = 0;

    while let Some(consumed) = read_bounded_line(&mut reader, &mut raw_line, max_line_bytes)? {
        if line_number.is_multiple_of(256) {
            check_cancelled(cancelled)?;
        }
        line_number += 1;
        stats.bytes_read = stats.bytes_read.saturating_add(consumed as u64);
        if stats.bytes_read > max_input_bytes {
            return Err(PluginError::InputLimit);
        }

        let line = String::from_utf8_lossy(&raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let parsed = match format {
            AccessLogFormat::ApacheNginx { server_hint } => {
                parse_apache_nginx_line(trimmed, server_hint, line_number)
            }
            AccessLogFormat::CaddyJson => parse_caddy_json_line(trimmed, line_number),
            AccessLogFormat::HaProxy => parse_haproxy_line(trimmed, line_number),
            AccessLogFormat::Squid => parse_squid_line(trimmed, line_number),
        };

        match parsed {
            Some(rec) => {
                if stats.artifacts as usize >= max_records {
                    return Err(PluginError::RecordLimit(max_records));
                }
                sink.artifact(rec.into_artifact(source, input_id, sha256))?;
                stats.artifacts += 1;
                stats.http_access += 1;
            }
            None => {
                stats.warnings += 1;
            }
        }
    }

    Ok(stats)
}

/// Parse an Apache or Nginx Common / Combined log line (with optional vhost prefix and trailing XFF).
pub(crate) fn parse_apache_nginx_line(
    line: &str,
    server_hint: &str,
    line_number: u64,
) -> Option<HttpAccessRecord> {
    // Find `[timestamp]` section first to cleanly split prefix and suffix.
    let bracket_open = line.find('[')?;
    let bracket_close_rel = line[bracket_open + 1..].find(']')?;
    let bracket_close = bracket_open + 1 + bracket_close_rel;
    let ts_raw = &line[bracket_open + 1..bracket_close];
    let timestamp = time::parse_clf_timestamp(ts_raw)?;

    let prefix_tokens: Vec<&str> = line[..bracket_open].split_whitespace().collect();
    if prefix_tokens.len() < 3 || prefix_tokens.len() > 4 {
        return None;
    }

    let (vhost, client_ip_raw, _ident, remote_user_raw) = if prefix_tokens.len() == 4 {
        (
            non_dash(prefix_tokens[0]),
            prefix_tokens[1],
            prefix_tokens[2],
            prefix_tokens[3],
        )
    } else {
        (
            None,
            prefix_tokens[0],
            prefix_tokens[1],
            prefix_tokens[2],
        )
    };

    let (client_ip, client_port) = parse_ip_and_optional_port(client_ip_raw);
    let client_ip = client_ip.or_else(|| non_dash(client_ip_raw))?;
    let remote_user = non_dash(remote_user_raw);

    let mut rest = line[bracket_close + 1..].trim_start();
    // Quoted request line: `"METHOD URI HTTP/x.y"`
    let (request_str, after_req) = take_quoted(rest)?;
    rest = after_req.trim_start();

    let (method, uri, http_version) = parse_request_line(&request_str);

    // Status code and response bytes
    let (status_tok, after_status) = take_token(rest)?;
    let status_code = status_tok.parse::<u16>().ok()?;
    rest = after_status.trim_start();

    let (bytes_tok, after_bytes) = take_token(rest)?;
    let response_bytes = if bytes_tok == "-" {
        None
    } else {
        Some(bytes_tok.parse::<u64>().ok()?)
    };
    rest = after_bytes.trim_start();

    // Optional Combined Log Format: `"referer"` `"user_agent"`
    let mut referer = None;
    let mut user_agent = None;
    let mut forwarded_for = None;

    if rest.starts_with('"') {
        if let Some((ref_val, next)) = take_quoted(rest) {
            referer = non_dash(&ref_val).map(|s| sanitize_bounded(&s, MAX_REFERER_BYTES));
            rest = next.trim_start();
        }
    }
    if rest.starts_with('"') {
        if let Some((ua_val, next)) = take_quoted(rest) {
            user_agent = non_dash(&ua_val).map(|s| sanitize_bounded(&s, MAX_UA_BYTES));
            rest = next.trim_start();
        }
    }
    // Optional trailing X-Forwarded-For (quoted or unquoted)
    if rest.starts_with('"') {
        if let Some((xff_val, _next)) = take_quoted(rest) {
            forwarded_for = non_dash(&xff_val).map(|s| sanitize_bounded(&s, 256));
        }
    } else if !rest.is_empty() {
        if let Some((tok, _)) = take_token(rest) {
            if tok != "-" && tok.parse::<IpAddr>().is_ok() {
                forwarded_for = Some(tok.to_owned());
            }
        }
    }

    Some(HttpAccessRecord {
        server_type: server_hint.to_owned(),
        timestamp: Some(timestamp),
        client_ip: Some(client_ip),
        client_port,
        remote_user,
        vhost,
        method,
        uri,
        http_version,
        status_code: Some(status_code),
        response_bytes,
        duration_ms: None,
        referer,
        user_agent,
        backend: None,
        proxy_action: None,
        frontend: None,
        server: None,
        termination_state: None,
        forwarded_for,
        mime_type: None,
        header_names: Vec::new(),
        headers: BTreeMap::new(),
        response_headers: BTreeMap::new(),
        request_cookie: None,
        response_cookie: None,
        line_number,
    })
}

/// Parse a Caddy structured JSON access log line, preserving request/response headers verbatim.
pub(crate) fn parse_caddy_json_line(line: &str, line_number: u64) -> Option<HttpAccessRecord> {
    if !line.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(line).ok()?;
    let obj = val.as_object()?;
    let req = obj.get("request")?.as_object()?;

    let timestamp = obj.get("ts").and_then(|t| match t {
        Value::Number(n) => n.as_f64().and_then(time::parse_epoch_f64),
        Value::String(s) => time::parse_rfc3339_utc(s).or_else(|| time::parse_epoch_decimal(s)),
        _ => None,
    });

    let raw_ip = req
        .get("client_ip")
        .or_else(|| req.get("remote_ip"))
        .or_else(|| req.get("remote_addr"))
        .and_then(Value::as_str);

    let (client_ip, addr_port) = raw_ip
        .map(parse_ip_and_optional_port)
        .unwrap_or((None, None));
    let client_ip = client_ip.or_else(|| raw_ip.and_then(non_dash));

    let client_port = req
        .get("remote_port")
        .and_then(|p| match p {
            Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
            Value::String(s) => s.parse::<u16>().ok(),
            _ => None,
        })
        .or(addr_port);

    let remote_user = obj
        .get("user_id")
        .and_then(Value::as_str)
        .and_then(non_dash);

    let method = req
        .get("method")
        .and_then(Value::as_str)
        .and_then(non_dash)
        .map(|s| sanitize_bounded(&s, 32));
    let vhost = req
        .get("host")
        .and_then(Value::as_str)
        .and_then(non_dash)
        .map(|s| sanitize_bounded(&s, 255));
    let uri = req
        .get("uri")
        .and_then(Value::as_str)
        .map(|s| sanitize_bounded(s, MAX_URI_BYTES));
    let http_version = req
        .get("proto")
        .and_then(Value::as_str)
        .and_then(non_dash)
        .map(|s| sanitize_bounded(&s, 32));

    let status_code = obj
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok());
    let response_bytes = obj.get("size").and_then(Value::as_u64);
    let duration_ms = obj
        .get("duration")
        .and_then(Value::as_f64)
        .filter(|d| d.is_finite() && *d >= 0.0)
        .map(|secs| ((secs * 1000.0) * 1000.0).round() / 1000.0);

    let mut user_agent = None;
    let mut referer = None;
    let mut header_names = Vec::new();
    let mut captured_headers = BTreeMap::new();
    let mut response_headers = BTreeMap::new();

    if let Some(headers) = req.get("headers").and_then(Value::as_object) {
        for (k, v) in headers {
            let clean_name = sanitize_bounded(k, 128);
            if clean_name.is_empty() {
                continue;
            }
            if header_names.len() < MAX_HEADER_NAMES {
                header_names.push(clean_name.clone());
            }
            let lower = k.to_ascii_lowercase();
            if captured_headers.len() < MAX_HEADER_NAMES {
                let sep = if lower == "cookie" { "; " } else { ", " };
                if let Some(val) = join_header_values(v, sep) {
                    captured_headers.insert(clean_name, val);
                }
            }
            if lower == "user-agent" && user_agent.is_none() {
                user_agent = first_header_string(v).map(|s| sanitize_bounded(&s, MAX_UA_BYTES));
            } else if lower == "referer" && referer.is_none() {
                referer = first_header_string(v).map(|s| sanitize_bounded(&s, MAX_REFERER_BYTES));
            }
        }
    }

    if let Some(resp_headers) = obj.get("resp_headers").and_then(Value::as_object) {
        for (k, v) in resp_headers.iter().take(MAX_HEADER_NAMES) {
            let clean_name = sanitize_bounded(k, 128);
            if clean_name.is_empty() {
                continue;
            }
            let vals = collect_header_values(v);
            if !vals.is_empty() {
                response_headers.insert(clean_name, vals);
            }
        }
    }

    Some(HttpAccessRecord {
        server_type: "caddy".into(),
        timestamp,
        client_ip,
        client_port,
        remote_user,
        vhost,
        method,
        uri,
        http_version,
        status_code,
        response_bytes,
        duration_ms,
        referer,
        user_agent,
        backend: None,
        proxy_action: None,
        frontend: None,
        server: None,
        termination_state: None,
        forwarded_for: None,
        mime_type: None,
        header_names,
        headers: captured_headers,
        response_headers,
        request_cookie: None,
        response_cookie: None,
        line_number,
    })
}

/// Parse a HAProxy HTTP or TCP syslog access log line.
///
/// HTTP format:
/// `<syslog> <client_ip>:<port> [<accept_date>] <frontend> <backend>/<server> <TR/Tw/Tc/Tr/Ta> <status> <bytes> <req_cookie> <resp_cookie> <term_state> <conns> <queues> [{headers}] "<METHOD> <URI> <HTTP/x.y>"`
///
/// TCP format:
/// `<syslog> <client_ip>:<port> [<accept_date>] <frontend> <backend>/<server> <Tw/Tc/Tt> <bytes> <term_state> <conns> <queues>`
pub(crate) fn parse_haproxy_line(line: &str, line_number: u64) -> Option<HttpAccessRecord> {
    // Strip optional syslog prefix up to `haproxy[pid]: ` or `haproxy: `
    let payload = if let Some(idx) = line.find("haproxy") {
        let after = &line[idx..];
        if let Some(colon) = after.find(": ") {
            after[colon + 2..].trim_start()
        } else {
            line
        }
    } else {
        line
    };

    // Locate `[accept_date]`
    let bracket_open = payload.find('[')?;
    let bracket_close_rel = payload[bracket_open + 1..].find(']')?;
    let bracket_close = bracket_open + 1 + bracket_close_rel;

    let client_tok = payload[..bracket_open].split_whitespace().last()?;
    let (client_ip, client_port) = parse_ip_and_optional_port(client_tok);
    let client_ip = client_ip?;

    let accept_raw = &payload[bracket_open + 1..bracket_close];
    let timestamp =
        time::parse_clf_timestamp(accept_raw).or_else(|| time::parse_rfc3339_utc(accept_raw))?;

    let rest = payload[bracket_close + 1..].trim_start();
    let (frontend_tok, rest) = take_token(rest)?;
    let frontend = non_dash(frontend_tok);
    let rest = rest.trim_start();

    let (be_srv_tok, rest) = take_token(rest)?;
    let (backend, server) = match be_srv_tok.split_once('/') {
        Some((b, s)) => (non_dash(b), non_dash(s)),
        None => (non_dash(be_srv_tok), None),
    };
    let rest = rest.trim_start();

    let (timers_tok, rest) = take_token(rest)?;
    let timer_parts: Vec<&str> = timers_tok.split('/').collect();
    let rest = rest.trim_start();

    if timer_parts.len() == 5 {
        // HAProxy HTTP log format: TR/Tw/Tc/Tr/Ta (or Tq/Tw/Tc/Tr/Ta)
        let duration_ms = timer_parts
            .last()
            .and_then(|t| t.parse::<i64>().ok())
            .filter(|&v| v >= 0)
            .map(|v| v as f64);

        let (status_tok, rest) = take_token(rest)?;
        let status_code = status_tok.parse::<u16>().ok();
        let rest = rest.trim_start();

        let (bytes_tok, rest) = take_token(rest)?;
        let response_bytes = bytes_tok.trim_start_matches('+').parse::<u64>().ok();
        let rest = rest.trim_start();

        // Preserve captured_request_cookie and captured_response_cookie verbatim (bounded).
        let (req_cookie_tok, rest) = take_token(rest)?;
        let request_cookie =
            non_dash(req_cookie_tok).map(|s| sanitize_bounded(&s, MAX_HEADER_VALUE_BYTES));
        let rest = rest.trim_start();
        let (resp_cookie_tok, rest) = take_token(rest)?;
        let response_cookie =
            non_dash(resp_cookie_tok).map(|s| sanitize_bounded(&s, MAX_HEADER_VALUE_BYTES));
        let rest = rest.trim_start();

        let (term_tok, rest) = take_token(rest)?;
        let termination_state = Some(sanitize_bounded(term_tok, 16));
        let rest = rest.trim_start();

        // Skip conns (a/b/c/d/e) and queues (x/y)
        let (_conns, rest) = take_token(rest)?;
        let rest = rest.trim_start();
        let (_queues, mut rest) = take_token(rest)?;
        rest = rest.trim_start();

        // Skip optional `{captured_request_headers}` and `{captured_response_headers}` blocks
        while rest.starts_with('{') {
            if let Some(close) = rest.find('}') {
                rest = rest[close + 1..].trim_start();
            } else {
                break;
            }
        }

        let (method, uri, http_version) = if rest.starts_with('"') {
            if let Some((req_line, _)) = take_quoted(rest) {
                parse_request_line(&req_line)
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

        Some(HttpAccessRecord {
            server_type: "haproxy".into(),
            timestamp: Some(timestamp),
            client_ip: Some(client_ip),
            client_port,
            remote_user: None,
            vhost: None,
            method,
            uri,
            http_version,
            status_code,
            response_bytes,
            duration_ms,
            referer: None,
            user_agent: None,
            backend,
            proxy_action: Some("http".into()),
            frontend,
            server,
            termination_state,
            forwarded_for: None,
            mime_type: None,
            header_names: Vec::new(),
            headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            request_cookie,
            response_cookie,
            line_number,
        })
    } else if timer_parts.len() == 3 {
        // HAProxy TCP log format: Tw/Tc/Tt
        let duration_ms = timer_parts
            .last()
            .and_then(|t| t.parse::<i64>().ok())
            .filter(|&v| v >= 0)
            .map(|v| v as f64);

        let (bytes_tok, rest) = take_token(rest)?;
        let response_bytes = bytes_tok.trim_start_matches('+').parse::<u64>().ok();
        let rest = rest.trim_start();

        let (term_tok, _rest) = take_token(rest)?;
        let termination_state = Some(sanitize_bounded(term_tok, 16));

        Some(HttpAccessRecord {
            server_type: "haproxy".into(),
            timestamp: Some(timestamp),
            client_ip: Some(client_ip),
            client_port,
            remote_user: None,
            vhost: None,
            method: None,
            uri: None,
            http_version: None,
            status_code: None,
            response_bytes,
            duration_ms,
            referer: None,
            user_agent: None,
            backend,
            proxy_action: Some("tcp".into()),
            frontend,
            server,
            termination_state,
            forwarded_for: None,
            mime_type: None,
            header_names: Vec::new(),
            headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            request_cookie: None,
            response_cookie: None,
            line_number,
        })
    } else {
        None
    }
}

/// Parse a Squid native `access.log` line:
/// `<epoch.ms> <duration_ms> <client_ip> <action>/<status> <bytes> <method> <url> <rfc931_user> <hierarchy>/<peer> <mime>`
pub(crate) fn parse_squid_line(line: &str, line_number: u64) -> Option<HttpAccessRecord> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 10 {
        return None;
    }

    let timestamp = time::parse_epoch_decimal(tokens[0])?;
    let duration_ms = tokens[1].parse::<u64>().ok().map(|v| v as f64)?;
    let (client_ip, client_port) = parse_ip_and_optional_port(tokens[2]);
    let client_ip = client_ip.or_else(|| non_dash(tokens[2]))?;

    let (action_raw, status_raw) = tokens[3].split_once('/')?;
    let proxy_action = non_dash(action_raw);
    let status_code = status_raw.parse::<u16>().ok()?;

    let response_bytes = tokens[4].parse::<u64>().ok();
    let method = non_dash(tokens[5]).map(|s| sanitize_bounded(&s, 32));
    let url_raw = tokens[6];
    let uri = non_dash(url_raw).map(|s| sanitize_bounded(&s, MAX_URI_BYTES));
    let vhost = extract_host_from_url(url_raw);
    let remote_user = non_dash(tokens[7]);
    let backend = non_dash(tokens[8]).map(|s| sanitize_bounded(&s, 256));
    let mime_type = non_dash(tokens[9]).map(|s| sanitize_bounded(&s, 128));

    Some(HttpAccessRecord {
        server_type: "squid".into(),
        timestamp: Some(timestamp),
        client_ip: Some(client_ip),
        client_port,
        remote_user,
        vhost,
        method,
        uri,
        http_version: None,
        status_code: Some(status_code),
        response_bytes,
        duration_ms: Some(duration_ms),
        referer: None,
        user_agent: None,
        backend,
        proxy_action,
        frontend: None,
        server: None,
        termination_state: None,
        forwarded_for: None,
        mime_type,
        header_names: Vec::new(),
        headers: BTreeMap::new(),
        response_headers: BTreeMap::new(),
        request_cookie: None,
        response_cookie: None,
        line_number,
    })
}

fn collect_header_values(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => non_dash(s)
            .map(|val| sanitize_bounded(&val, MAX_HEADER_VALUE_BYTES))
            .filter(|val| !val.is_empty())
            .into_iter()
            .collect(),
        Value::Array(arr) => arr
            .iter()
            .take(MAX_HEADER_VALUES)
            .filter_map(Value::as_str)
            .filter_map(non_dash)
            .map(|val| sanitize_bounded(&val, MAX_HEADER_VALUE_BYTES))
            .filter(|val| !val.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn join_header_values(v: &Value, sep: &str) -> Option<String> {
    let vals = collect_header_values(v);
    if vals.is_empty() {
        None
    } else {
        let joined = sanitize_bounded(&vals.join(sep), MAX_HEADER_VALUE_BYTES);
        if joined.is_empty() {
            None
        } else {
            Some(joined)
        }
    }
}

fn first_header_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => non_dash(s),
        Value::Array(arr) => arr.first().and_then(Value::as_str).and_then(non_dash),
        _ => None,
    }
}

fn non_dash(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t == "-" {
        None
    } else {
        Some(t.to_owned())
    }
}

fn parse_request_line(req: &str) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = req.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return (None, None, None);
    }
    let mut parts = trimmed.split_whitespace();
    let method = parts.next().map(|s| sanitize_bounded(s, 32));
    let uri = parts.next().map(|s| sanitize_bounded(s, MAX_URI_BYTES));
    let version = parts.next().map(|s| sanitize_bounded(s, 32));
    (method, uri, version)
}

fn take_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(char::is_whitespace) {
        Some(pos) => Some((&s[..pos], &s[pos..])),
        None => Some((s, "")),
    }
}

fn take_quoted(s: &str) -> Option<(String, &str)> {
    let rest = s.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some((_, esc)) = chars.next() {
                out.push(esc);
            }
        } else if ch == '"' {
            return Some((out, &rest[idx + 1..]));
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_ip_and_optional_port(raw: &str) -> (Option<String>, Option<u16>) {
    let s = raw.trim();
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return (Some(sock.ip().to_string()), Some(sock.port()));
    }
    let unbracketed = s
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(s);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return (Some(ip.to_string()), None);
    }
    // Handle HAProxy IPv6 `2001:db8::1:54321` (unbracketed IPv6 + `:port`)
    if let Some((ip_part, port_part)) = s.rsplit_once(':') {
        if let (Ok(ip), Ok(port)) = (ip_part.parse::<IpAddr>(), port_part.parse::<u16>()) {
            return (Some(ip.to_string()), Some(port));
        }
    }
    (None, None)
}

fn extract_host_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    let after_scheme = if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else {
        trimmed
    };
    let authority = after_scheme.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.is_empty() {
        return None;
    }
    Some(sanitize_bounded(host_port, 255))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apache_nginx_combined_with_vhost_and_xff() {
        let line = r#"app.example.com 198.51.100.12 - alice [18/Dec/2026:12:34:56 +0000] "GET /admin/login?next=/ HTTP/1.1" 200 4096 "https://app.example.com/" "Mozilla/5.0" "203.0.113.9""#;
        let rec = parse_apache_nginx_line(line, "nginx", 1).unwrap();
        assert_eq!(rec.server_type, "nginx");
        assert_eq!(rec.vhost.as_deref(), Some("app.example.com"));
        assert_eq!(rec.client_ip.as_deref(), Some("198.51.100.12"));
        assert_eq!(rec.remote_user.as_deref(), Some("alice"));
        assert_eq!(rec.timestamp.as_deref(), Some("2026-12-18T12:34:56Z"));
        assert_eq!(rec.method.as_deref(), Some("GET"));
        assert_eq!(rec.uri.as_deref(), Some("/admin/login?next=/"));
        assert_eq!(rec.http_version.as_deref(), Some("HTTP/1.1"));
        assert_eq!(rec.status_code, Some(200));
        assert_eq!(rec.response_bytes, Some(4096));
        assert_eq!(rec.referer.as_deref(), Some("https://app.example.com/"));
        assert_eq!(rec.user_agent.as_deref(), Some("Mozilla/5.0"));
        assert_eq!(rec.forwarded_for.as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn parses_caddy_json_and_preserves_headers_verbatim() {
        let line = r#"{"level":"info","ts":1797597296.5,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.5","remote_port":"54321","client_ip":"203.0.113.5","proto":"HTTP/2.0","method":"POST","host":"api.example.com","uri":"/v1/tokens","headers":{"User-Agent":["curl/8.5.0"],"Authorization":["Bearer SUPER_SECRET_JWT_TOKEN"],"Cookie":["session=TOP_SECRET_COOKIE_VAL"],"X-Api-Key":["API_KEY_SECRET_42"],"Referer":["https://api.example.com/docs"]}},"resp_headers":{"Set-Cookie":["sid=RESP_COOKIE_99"]},"duration":0.025,"size":512,"status":201}"#;
        let rec = parse_caddy_json_line(line, 1).unwrap();
        assert_eq!(rec.server_type, "caddy");
        assert_eq!(rec.timestamp.as_deref(), Some("2026-12-18T12:34:56.5Z"));
        assert_eq!(rec.client_ip.as_deref(), Some("203.0.113.5"));
        assert_eq!(rec.client_port, Some(54321));
        assert_eq!(rec.vhost.as_deref(), Some("api.example.com"));
        assert_eq!(rec.method.as_deref(), Some("POST"));
        assert_eq!(rec.uri.as_deref(), Some("/v1/tokens"));
        assert_eq!(rec.status_code, Some(201));
        assert_eq!(rec.response_bytes, Some(512));
        assert_eq!(rec.duration_ms, Some(25.0));
        assert_eq!(rec.user_agent.as_deref(), Some("curl/8.5.0"));
        assert_eq!(
            rec.headers.get("Authorization").map(String::as_str),
            Some("Bearer SUPER_SECRET_JWT_TOKEN")
        );
        assert_eq!(
            rec.headers.get("Cookie").map(String::as_str),
            Some("session=TOP_SECRET_COOKIE_VAL")
        );
        assert_eq!(
            rec.headers.get("X-Api-Key").map(String::as_str),
            Some("API_KEY_SECRET_42")
        );
        assert_eq!(
            rec.response_headers.get("Set-Cookie"),
            Some(&vec!["sid=RESP_COOKIE_99".to_owned()])
        );

        let art = rec.into_artifact("caddy.log", "in1", "00");
        assert_eq!(
            art.attributes["headers"]["Authorization"],
            "Bearer SUPER_SECRET_JWT_TOKEN"
        );
        assert_eq!(
            art.attributes["headers"]["Cookie"],
            "session=TOP_SECRET_COOKIE_VAL"
        );
        assert_eq!(
            art.attributes["headers"]["X-Api-Key"],
            "API_KEY_SECRET_42"
        );
        assert_eq!(
            art.attributes["response_headers"]["Set-Cookie"],
            json!(["sid=RESP_COOKIE_99"])
        );
    }

    #[test]
    fn parses_haproxy_http_and_tcp_lines() {
        let http_line = r#"Dec 18 12:34:56 lb-01 haproxy[12345]: 203.0.113.42:51234 [18/Dec/2026:12:34:56.789] https-in~ app_backend/web01 0/0/1/15/16 200 4521 SECRET_REQ_COOKIE SECRET_RESP_COOKIE ---- 12/12/3/1/0 0/0 "GET /api/health HTTP/1.1""#;
        let rec = parse_haproxy_line(http_line, 1).unwrap();
        assert_eq!(rec.server_type, "haproxy");
        assert_eq!(rec.client_ip.as_deref(), Some("203.0.113.42"));
        assert_eq!(rec.client_port, Some(51234));
        assert_eq!(rec.timestamp.as_deref(), Some("2026-12-18T12:34:56.789Z"));
        assert_eq!(rec.frontend.as_deref(), Some("https-in~"));
        assert_eq!(rec.backend.as_deref(), Some("app_backend"));
        assert_eq!(rec.server.as_deref(), Some("web01"));
        assert_eq!(rec.status_code, Some(200));
        assert_eq!(rec.response_bytes, Some(4521));
        assert_eq!(rec.termination_state.as_deref(), Some("----"));
        assert_eq!(rec.method.as_deref(), Some("GET"));
        assert_eq!(rec.uri.as_deref(), Some("/api/health"));
        assert_eq!(rec.request_cookie.as_deref(), Some("SECRET_REQ_COOKIE"));
        assert_eq!(rec.response_cookie.as_deref(), Some("SECRET_RESP_COOKIE"));
        let art = rec.into_artifact("haproxy.log", "in1", "00");
        assert_eq!(art.attributes["request_cookie"], "SECRET_REQ_COOKIE");
        assert_eq!(art.attributes["response_cookie"], "SECRET_RESP_COOKIE");

        let tcp_line = r#"Dec 18 12:34:56 lb-01 haproxy[12345]: 10.0.0.5:43210 [18/Dec/2026:12:34:56.100] tcp-pg db_backend/pg01 1/2/300 2048 -- 3/3/1/1/0 0/0"#;
        let rec_tcp = parse_haproxy_line(tcp_line, 2).unwrap();
        assert_eq!(rec_tcp.proxy_action.as_deref(), Some("tcp"));
        assert_eq!(rec_tcp.backend.as_deref(), Some("db_backend"));
        assert_eq!(rec_tcp.server.as_deref(), Some("pg01"));
        assert_eq!(rec_tcp.response_bytes, Some(2048));
        assert_eq!(rec_tcp.termination_state.as_deref(), Some("--"));
    }

    #[test]
    fn parses_squid_access_line() {
        let line = "1797597296.450    125 10.0.0.55 TCP_MISS/200 18432 GET https://example.com/pkg.tar.gz alice HIER_DIRECT/93.184.216.34 application/gzip";
        let rec = parse_squid_line(line, 1).unwrap();
        assert_eq!(rec.server_type, "squid");
        assert_eq!(rec.timestamp.as_deref(), Some("2026-12-18T12:34:56.45Z"));
        assert_eq!(rec.duration_ms, Some(125.0));
        assert_eq!(rec.client_ip.as_deref(), Some("10.0.0.55"));
        assert_eq!(rec.proxy_action.as_deref(), Some("TCP_MISS"));
        assert_eq!(rec.status_code, Some(200));
        assert_eq!(rec.response_bytes, Some(18432));
        assert_eq!(rec.method.as_deref(), Some("GET"));
        assert_eq!(rec.uri.as_deref(), Some("https://example.com/pkg.tar.gz"));
        assert_eq!(rec.vhost.as_deref(), Some("example.com"));
        assert_eq!(rec.remote_user.as_deref(), Some("alice"));
        assert_eq!(rec.backend.as_deref(), Some("HIER_DIRECT/93.184.216.34"));
        assert_eq!(rec.mime_type.as_deref(), Some("application/gzip"));
    }
}
