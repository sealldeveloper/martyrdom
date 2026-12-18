//! MCP server configuration forensic parser (`claude_desktop_config.json`, `mcp.json`).
//!
//! Extracts configured MCP servers (`command`, `args`, `url`, `transport`, `env_keys`,
//! `header_keys`) while classifying sensitive environment variables and HTTP headers so
//! credentials never leak into non-secret tables or default outputs.

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseStats, ParserConfig, PluginError, base_provenance,
    basename_lower, check_cancelled, read_bounded_and_hash, source_path_string,
};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, sync::atomic::AtomicBool};

const MAX_SERVERS: usize = 4_096;
const MAX_ARGS: usize = 256;
const MAX_ENV_KEYS: usize = 512;

/// Keywords that classify an environment variable name or HTTP header as secret.
const SECRET_KEY_PATTERNS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "AUTH",
    "CREDENTIAL",
    "PRIVATE",
    "BEARER",
    "COOKIE",
    "PWD",
    "APIKEY",
    "SESSION",
    "SIGNATURE",
    "CLIENT_SECRET",
    "ACCESS_KEY",
    "DATABASE_URL",
    "CONNECTION_STRING",
    "CONN_STR",
    "DSN",
    "CERT",
];

/// Value prefixes that indicate a credential/token even if the key name is generic.
const SECRET_VALUE_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "sk_test_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "AIza",
    "AKIA",
    "ASIA",
    "Bearer ",
    "Basic ",
    "glpat-",
    "npm_",
    "pypi-",
    "eyJ",
];

pub fn parse_mcp_config(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    sink.progress(0, None, "Reading MCP configuration JSON")?;

    let (bytes, sha256) = read_bounded_and_hash(&input.staged_path, config.max_config_bytes, cancelled)?;
    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let root: Value = serde_json::from_slice(&bytes).map_err(|_| PluginError::Malformed)?;
    let root_obj = root.as_object().ok_or(PluginError::Malformed)?;

    let source = source_path_string(input);
    let app = detect_config_app(&source, &input.staged_path.to_string_lossy());
    let config_file = basename_lower(&source);

    let servers_map = root_obj
        .get("mcpServers")
        .or_else(|| root_obj.get("servers"))
        .and_then(Value::as_object);

    let Some(servers_map) = servers_map else {
        // Valid JSON config (e.g., Claude Desktop config with only UI preferences and no MCP servers).
        sink.progress(0, Some(0), "No mcpServers entries present")?;
        return Ok(stats);
    };

    // Deterministic ordering by server name.
    let ordered: BTreeMap<&String, &Value> = servers_map.iter().collect();
    let total = ordered.len().min(MAX_SERVERS) as u64;

    for (idx, (server_name, server_val)) in ordered.into_iter().take(MAX_SERVERS).enumerate() {
        check_cancelled(cancelled)?;
        stats.rows_scanned += 1;

        let Some(server_obj) = server_val.as_object() else {
            stats.warnings += 1;
            continue;
        };

        let command = server_obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let raw_args: Vec<String> = server_obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .take(MAX_ARGS)
                    .filter_map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .or_else(|| v.as_i64().map(|n| n.to_string()))
                            .or_else(|| v.as_bool().map(|b| b.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let (sanitized_args, args_redacted) = sanitize_args(&raw_args);

        let raw_url = server_obj
            .get("url")
            .or_else(|| server_obj.get("serverUrl"))
            .and_then(Value::as_str);
        let (sanitized_url, url_redacted) = match raw_url {
            Some(u) => {
                let (clean, red) = redact_url_credentials(u);
                (Some(clean), red)
            }
            None => (None, false),
        };

        let explicit_transport = server_obj
            .get("type")
            .or_else(|| server_obj.get("transport"))
            .and_then(Value::as_str)
            .map(|s| s.to_ascii_lowercase());
        let transport = explicit_transport.unwrap_or_else(|| {
            if let Some(ref u) = sanitized_url {
                if u.to_ascii_lowercase().contains("sse") {
                    "sse".into()
                } else {
                    "http".into()
                }
            } else {
                "stdio".into()
            }
        });

        let mut env_keys: Vec<String> = Vec::new();
        let mut secret_env_keys: Vec<String> = Vec::new();
        let mut captured_secrets: Map<String, Value> = Map::new();

        if let Some(env_obj) = server_obj.get("env").and_then(Value::as_object) {
            let ordered_env: BTreeMap<&String, &Value> = env_obj.iter().collect();
            for (k, v) in ordered_env.into_iter().take(MAX_ENV_KEYS) {
                env_keys.push(k.clone());
                let val_str = value_as_env_string(v);
                if is_sensitive_key(k) || val_str.as_deref().is_some_and(looks_like_secret_value) {
                    secret_env_keys.push(k.clone());
                    if config.capture_secret_env
                        && let Some(s) = val_str
                        && !s.is_empty()
                    {
                        captured_secrets.insert(k.clone(), Value::String(s));
                    }
                }
            }
        }

        let mut header_keys: Vec<String> = Vec::new();
        let mut secret_header_keys: Vec<String> = Vec::new();
        if let Some(headers_obj) = server_obj.get("headers").and_then(Value::as_object) {
            let ordered_headers: BTreeMap<&String, &Value> = headers_obj.iter().collect();
            for (k, v) in ordered_headers.into_iter().take(MAX_ENV_KEYS) {
                header_keys.push(k.clone());
                let val_str = value_as_env_string(v);
                if is_sensitive_key(k) || val_str.as_deref().is_some_and(looks_like_secret_value) {
                    secret_header_keys.push(k.clone());
                    if config.capture_secret_env
                        && let Some(s) = val_str
                        && !s.is_empty()
                    {
                        captured_secrets.insert(format!("header:{k}"), Value::String(s));
                    }
                }
            }
        }

        let has_secret_env = !secret_env_keys.is_empty()
            || !secret_header_keys.is_empty()
            || args_redacted
            || url_redacted;

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!(app));
        attrs.insert("config_file".into(), json!(config_file));
        attrs.insert("server_name".into(), json!(server_name));
        attrs.insert("transport".into(), json!(transport));
        if let Some(cmd) = command {
            attrs.insert("command".into(), json!(cmd));
        }
        attrs.insert("args".into(), json!(sanitized_args));
        if let Some(url) = sanitized_url {
            attrs.insert("url".into(), json!(url));
        }
        attrs.insert("env_keys".into(), json!(env_keys));
        if !header_keys.is_empty() {
            attrs.insert("header_keys".into(), json!(header_keys));
        }
        attrs.insert("has_secret_env".into(), json!(has_secret_env));
        if !secret_env_keys.is_empty() {
            attrs.insert("secret_env_keys".into(), json!(secret_env_keys));
        }
        if !secret_header_keys.is_empty() {
            attrs.insert("secret_header_keys".into(), json!(secret_header_keys));
        }
        if args_redacted {
            attrs.insert("args_redacted".into(), json!(true));
        }
        if url_redacted {
            attrs.insert("url_redacted".into(), json!(true));
        }
        if let Some(disabled) = server_obj.get("disabled").and_then(Value::as_bool) {
            attrs.insert("disabled".into(), json!(disabled));
        }
        if let Some(auto_approve) = server_obj.get("autoApprove").and_then(Value::as_array) {
            let tools: Vec<String> = auto_approve
                .iter()
                .filter_map(Value::as_str)
                .take(128)
                .map(str::to_owned)
                .collect();
            if !tools.is_empty() {
                attrs.insert("auto_approve".into(), json!(tools));
            }
        }

        let sensitivity = if !captured_secrets.is_empty() {
            attrs.insert("secret_env".into(), Value::Object(captured_secrets));
            attrs.insert("secret_fields".into(), json!(["secret_env"]));
            attrs.insert("secret_env_redacted".into(), json!(false));
            "secret"
        } else {
            if has_secret_env {
                attrs.insert("secret_env_redacted".into(), json!(true));
            }
            "private"
        };

        let mut prov = base_provenance(
            input,
            &format!("offline {app} MCP configuration parsing"),
            &sha256,
        );
        prov.key = Some(format!("mcpServers.{server_name}"));

        sink.artifact(Artifact {
            artifact_type: "ai.mcp_config".into(),
            category: "ai".into(),
            timestamp: None,
            attributes: attrs,
            provenance: prov,
            sensitivity: sensitivity.into(),
        })?;
        stats.artifacts += 1;

        if idx > 0 && idx % 200 == 0 {
            sink.progress(idx as u64, Some(total), "Parsing MCP server entries")?;
        }
    }

    sink.progress(total, Some(total), "MCP configuration parsing complete")?;
    Ok(stats)
}

pub fn is_sensitive_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    for pat in SECRET_KEY_PATTERNS {
        if *pat == "AUTH" {
            // Avoid false-positives on non-secret metadata keys like GIT_AUTHOR_NAME.
            let matches_auth = upper
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|tok| {
                    tok.contains("AUTH")
                        && (!tok.contains("AUTHOR") || tok.contains("AUTHORIZ"))
                });
            if matches_auth {
                return true;
            }
        } else if upper.contains(pat) {
            return true;
        }
    }
    false
}

pub fn looks_like_secret_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return false;
    }
    if SECRET_VALUE_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    // Check for embedded credentials in URLs like postgres://user:pass@host
    if let Some(scheme_end) = trimmed.find("://") {
        let after_scheme = &trimmed[scheme_end + 3..];
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if let Some(userinfo) = authority.split('@').next()
            && authority.contains('@')
            && userinfo.contains(':')
        {
            return true;
        }
    }
    false
}

fn value_as_env_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn sanitize_args(args: &[String]) -> (Vec<String>, bool) {
    let mut out = Vec::with_capacity(args.len());
    let mut redacted_any = false;
    let mut redact_next = false;

    for arg in args {
        if redact_next {
            out.push("<REDACTED>".into());
            redacted_any = true;
            redact_next = false;
            continue;
        }

        if let Some((flag, val)) = arg.split_once('=')
            && flag.starts_with('-')
            && (is_sensitive_key(flag) || looks_like_secret_value(val))
        {
            out.push(format!("{flag}=<REDACTED>"));
            redacted_any = true;
            continue;
        }

        if arg.starts_with('-') && is_sensitive_key(arg) {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }

        if looks_like_secret_value(arg) {
            let (clean, was_url_redacted) = redact_url_credentials(arg);
            if was_url_redacted {
                out.push(clean);
            } else {
                out.push("<REDACTED>".into());
            }
            redacted_any = true;
            continue;
        }

        out.push(arg.clone());
    }

    (out, redacted_any)
}

fn redact_url_credentials(raw: &str) -> (String, bool) {
    let Some(scheme_end) = raw.find("://") else {
        return (raw.to_owned(), false);
    };
    let rest_start = scheme_end + 3;
    let rest = &raw[rest_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return (raw.to_owned(), false);
    };
    let userinfo = &authority[..at_pos];
    let host = &authority[at_pos + 1..];
    let sanitized_userinfo = match userinfo.split_once(':') {
        Some((user, _pass)) => format!("{user}:<REDACTED>"),
        None => "<REDACTED>".into(),
    };
    let mut rebuilt = String::with_capacity(raw.len() + 16);
    rebuilt.push_str(&raw[..rest_start]);
    rebuilt.push_str(&sanitized_userinfo);
    rebuilt.push('@');
    rebuilt.push_str(host);
    rebuilt.push_str(&rest[authority_end..]);
    (rebuilt, true)
}

fn detect_config_app(source: &str, staged: &str) -> &'static str {
    for p in [source, staged] {
        let lower = p.to_ascii_lowercase();
        if lower.contains("claude_desktop_config.json") || lower.contains("claude") {
            return "Claude Desktop";
        }
        if lower.contains("windsurf") || lower.contains("codeium") {
            return "Windsurf";
        }
        if lower.contains("cursor") {
            return "Cursor";
        }
    }
    "Unknown"
}
