//! Bounded HTTP Archive (`.har`) JSON parser with strict header and query redaction.

use std::{fs::File, io::Read};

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
        let mut has_auth_header = false;

        if let Some(req_headers) = req.and_then(|r| r.get("headers")).and_then(Value::as_array) {
            for h in req_headers.iter().take(MAX_HAR_HEADERS_PER_ENTRY) {
                let Some(name) = h.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if is_sensitive_auth_header(name) {
                    has_auth_header = true;
                    continue;
                }
                let Some(raw_val) = h.get("value").and_then(Value::as_str) else {
                    continue;
                };
                let val = sanitize_text(raw_val, MAX_HEADER_VALUE_BYTES);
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

        if req
            .and_then(|r| r.get("cookies"))
            .and_then(Value::as_array)
            .is_some_and(|c| !c.is_empty())
        {
            has_auth_header = true;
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
                if is_sensitive_auth_header(name) {
                    has_auth_header = true;
                    continue;
                }
                if name.eq_ignore_ascii_case("content-type") && content_type.is_none() {
                    if let Some(raw_val) = h.get("value").and_then(Value::as_str) {
                        let val = sanitize_text(raw_val, MAX_HEADER_VALUE_BYTES);
                        if !val.is_empty() {
                            content_type = Some(val);
                        }
                    }
                }
            }
        }

        if resp
            .and_then(|r| r.get("cookies"))
            .and_then(Value::as_array)
            .is_some_and(|c| !c.is_empty())
        {
            has_auth_header = true;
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
