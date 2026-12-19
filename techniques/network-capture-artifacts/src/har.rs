//! Bounded HTTP Archive (`.har`) JSON parser preserving verbatim URLs and captured auth/cookie headers.

use std::{collections::BTreeMap, fs::File, io::Read};

use serde_json::{Value, json};

use crate::{
    ArtifactSink, ParseContext, ParseStats, PluginError, emit_artifact,
    protocols::{HttpSessionData, build_http_session_artifact},
    redact::{
        MAX_HEADER_VALUE_BYTES, extract_host_from_url, is_sensitive_auth_header, normalize_host,
        redact_url, sanitize_text,
    },
    time::sanitize_iso_timestamp,
};

const MAX_HAR_HEADERS_PER_ENTRY: usize = 256;
const MAX_SET_COOKIE_HEADERS: usize = 32;

/// Parse a `.har` JSON file and emit `network.http_session` artifacts.
pub(crate) fn parse_har(
    file: &mut File,
    ctx: &ParseContext<'_>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    ctx.check_cancelled()?;
    let mut raw = Vec::new();
    file.take(ctx.config.max_input_bytes + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > ctx.config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    let bytes = raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&raw);
    let root: Value =
        serde_json::from_slice(bytes).map_err(|_| PluginError::MalformedInput("invalid HAR JSON"))?;

    let entries = root
        .get("log")
        .and_then(|log| log.get("entries"))
        .and_then(Value::as_array)
        .ok_or(PluginError::MalformedInput("HAR missing log.entries array"))?;

    for (idx, entry) in entries.iter().enumerate() {
        ctx.check_cancelled()?;
        let Some(obj) = entry.as_object() else {
            stats.warnings = stats.warnings.saturating_add(1);
            continue;
        };

        let timestamp = obj
            .get("startedDateTime")
            .and_then(Value::as_str)
            .and_then(sanitize_iso_timestamp);

        let dst_ip = obj
            .get("serverIPAddress")
            .and_then(Value::as_str)
            .map(|ip| sanitize_text(ip.trim_matches(['[', ']']), 128))
            .filter(|s| !s.is_empty());

        let duration_ms = obj.get("time").and_then(Value::as_f64).filter(|t| t.is_finite() && *t >= 0.0);

        let req = obj.get("request").and_then(Value::as_object);
        let resp = obj.get("response").and_then(Value::as_object);

        let method = req
            .and_then(|r| r.get("method"))
            .and_then(Value::as_str)
            .map(|m| sanitize_text(m, 32).to_ascii_uppercase())
            .filter(|s| !s.is_empty());

        let raw_url = req.and_then(|r| r.get("url")).and_then(Value::as_str);
        let url = raw_url.map(redact_url).filter(|s| !s.is_empty());

        let http_version = req
            .and_then(|r| r.get("httpVersion"))
            .and_then(Value::as_str)
            .map(|v| sanitize_text(v, 32))
            .filter(|s| !s.is_empty());

        let mut host = raw_url.and_then(extract_host_from_url);
        let mut user_agent: Option<String> = None;
        let mut referer: Option<String> = None;
        let mut authorization: Option<String> = None;
        let mut proxy_authorization: Option<String> = None;
        let mut cookie: Option<String> = None;
        let mut set_cookie: Vec<String> = Vec::new();
        let mut auth_headers: BTreeMap<String, String> = BTreeMap::new();
        let mut has_auth_header = false;

        if let Some(req_headers) = req.and_then(|r| r.get("headers")).and_then(Value::as_array) {
            for h in req_headers.iter().take(MAX_HAR_HEADERS_PER_ENTRY) {
                let Some(name) = h.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let raw_val = h.get("value").and_then(Value::as_str).unwrap_or("");
                let val = sanitize_text(raw_val, MAX_HEADER_VALUE_BYTES);
                if is_sensitive_auth_header(name) {
                    has_auth_header = true;
                    if val.is_empty() {
                        continue;
                    }
                    if name.eq_ignore_ascii_case("authorization") && authorization.is_none() {
                        authorization = Some(val);
                    } else if name.eq_ignore_ascii_case("proxy-authorization")
                        && proxy_authorization.is_none()
                    {
                        proxy_authorization = Some(val);
                    } else if name.eq_ignore_ascii_case("cookie") {
                        match &mut cookie {
                            Some(existing) => {
                                let combined = format!("{existing}; {val}");
                                *existing = sanitize_text(&combined, MAX_HEADER_VALUE_BYTES);
                            }
                            None => cookie = Some(val),
                        }
                    } else if auth_headers.len() < 16 {
                        auth_headers
                            .entry(name.trim().to_ascii_lowercase())
                            .or_insert(val);
                    }
                    continue;
                }
                if val.is_empty() {
                    continue;
                }
                if name.eq_ignore_ascii_case("host") && host.is_none() {
                    host = normalize_host(&val);
                } else if name.eq_ignore_ascii_case("user-agent") && user_agent.is_none() {
                    user_agent = Some(val);
                } else if name.eq_ignore_ascii_case("referer") && referer.is_none() {
                    referer = Some(redact_url(&val));
                }
            }
        }

        if let Some(req_cookies) = req.and_then(|r| r.get("cookies")).and_then(Value::as_array) {
            if !req_cookies.is_empty() {
                has_auth_header = true;
                if cookie.is_none() {
                    let pairs: Vec<String> = req_cookies
                        .iter()
                        .take(MAX_SET_COOKIE_HEADERS)
                        .filter_map(|c| {
                            let cname = c.get("name").and_then(Value::as_str)?;
                            let cval = c.get("value").and_then(Value::as_str).unwrap_or("");
                            Some(format!("{cname}={cval}"))
                        })
                        .collect();
                    if !pairs.is_empty() {
                        let joined = sanitize_text(&pairs.join("; "), MAX_HEADER_VALUE_BYTES);
                        if !joined.is_empty() {
                            cookie = Some(joined);
                        }
                    }
                }
            }
        }

        let status_code = resp
            .and_then(|r| r.get("status"))
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .filter(|&s| (100..=599).contains(&s));

        let mut content_type = resp
            .and_then(|r| r.get("content"))
            .and_then(|c| c.get("mimeType"))
            .and_then(Value::as_str)
            .map(|m| sanitize_text(m, MAX_HEADER_VALUE_BYTES))
            .filter(|s| !s.is_empty());

        let response_bytes = resp
            .and_then(|r| {
                r.get("bodySize")
                    .and_then(Value::as_i64)
                    .filter(|&n| n >= 0)
                    .or_else(|| {
                        r.get("content")
                            .and_then(|c| c.get("size"))
                            .and_then(Value::as_i64)
                            .filter(|&n| n >= 0)
                    })
            })
            .map(|n| n as u64);

        if let Some(resp_headers) = resp
            .and_then(|r| r.get("headers"))
            .and_then(Value::as_array)
        {
            for h in resp_headers.iter().take(MAX_HAR_HEADERS_PER_ENTRY) {
                let Some(name) = h.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let raw_val = h.get("value").and_then(Value::as_str).unwrap_or("");
                let val = sanitize_text(raw_val, MAX_HEADER_VALUE_BYTES);
                if is_sensitive_auth_header(name) {
                    has_auth_header = true;
                    if val.is_empty() {
                        continue;
                    }
                    if name.eq_ignore_ascii_case("set-cookie") {
                        if set_cookie.len() < MAX_SET_COOKIE_HEADERS {
                            set_cookie.push(val);
                        }
                    } else if auth_headers.len() < 16 {
                        auth_headers
                            .entry(name.trim().to_ascii_lowercase())
                            .or_insert(val);
                    }
                    continue;
                }
                if name.eq_ignore_ascii_case("content-type") && content_type.is_none() {
                    if !val.is_empty() {
                        content_type = Some(val);
                    }
                }
            }
        }

        if let Some(resp_cookies) = resp.and_then(|r| r.get("cookies")).and_then(Value::as_array) {
            if !resp_cookies.is_empty() {
                has_auth_header = true;
                if set_cookie.is_empty() {
                    for c in resp_cookies.iter().take(MAX_SET_COOKIE_HEADERS) {
                        if let Some(cname) = c.get("name").and_then(Value::as_str) {
                            let cval = c.get("value").and_then(Value::as_str).unwrap_or("");
                            let pair = sanitize_text(&format!("{cname}={cval}"), MAX_HEADER_VALUE_BYTES);
                            if !pair.is_empty() {
                                set_cookie.push(pair);
                            }
                        }
                    }
                }
            }
        }

        let mut artifact = build_http_session_artifact(
            HttpSessionData {
                source_format: "har",
                timestamp,
                src_ip: None,
                dst_ip,
                host,
                method,
                url,
                status_code,
                content_type,
                response_bytes,
                user_agent,
                referer,
                authorization,
                proxy_authorization,
                cookie,
                set_cookie,
                auth_headers,
                client_process: None,
                has_auth_header,
                location: Some(format!("har:entry:{idx}")),
            },
            ctx,
        );
        if let Some(ver) = http_version {
            artifact.attributes.insert("http_version".into(), json!(ver));
        }
        if let Some(ms) = duration_ms {
            artifact.attributes.insert("duration_ms".into(), json!(ms));
        }

        emit_artifact(
            artifact,
            ctx.config.max_records,
            stats,
            sink,
            "parsing HAR sessions",
        )?;
    }

    Ok(())
}
