//! Bruno offline artifact parser:
//! - `.bru` DSL files (requests, collection.bru, and environment `.bru` files)
//! - `bruno.json` collection manifests

use std::{
    collections::{BTreeMap, HashSet},
    sync::atomic::AtomicBool,
};

use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    ApiClient, ExtractedCredential, ExtractedRequest, ParsedOutput, PluginError, StorageFormat,
    check,
    classify::{
        classify_header, is_sensitive_key_name, is_sensitive_query_param, is_template_placeholder,
        looks_like_secret_value, normalize_timestamp_value, sanitize_url,
    },
};

const HTTP_METHOD_BLOCKS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "head", "options", "trace", "connect", "http",
];

#[derive(Debug)]
enum BruBlock {
    Dict(Vec<(String, String)>),
    List(Vec<String>),
}

/// Parse a Bruno `.bru` DSL file (request, `collection.bru`, or `environments/*.bru`).
pub fn parse_bru_file(
    bytes: &[u8],
    fallback_name: Option<&str>,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let text = std::str::from_utf8(bytes).map_err(|_| PluginError::Malformed)?;
    let blocks = parse_bru_blocks(text, cancelled)?;

    if blocks.is_empty() {
        // Empty or comments-only `.bru` file yields 0 artifacts without failing.
        if text
            .lines()
            .all(|l| l.trim().is_empty() || l.trim().starts_with('#') || l.trim().starts_with("//"))
        {
            return Ok(ParsedOutput::default());
        }
        return Err(PluginError::Malformed);
    }

    let mut out = ParsedOutput::default();
    out.check_limit(max_records)?;

    let meta = get_dict_map(&blocks, "meta");
    let meta_name = meta
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    // Find HTTP method block if present (`get`, `post`, `put`, `delete`, `patch`, ..., or `http`).
    let mut method: Option<String> = None;
    let mut method_block: BTreeMap<String, String> = BTreeMap::new();
    for &m in HTTP_METHOD_BLOCKS {
        if let Some(BruBlock::Dict(pairs)) = blocks.get(m) {
            for (k, v) in pairs {
                method_block.insert(k.to_ascii_lowercase(), v.clone());
            }
            if m == "http" {
                method = method_block
                    .get("method")
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty());
            } else {
                method = Some(m.to_ascii_uppercase());
            }
            break;
        }
    }

    let is_request = method.is_some() || method_block.contains_key("url");
    let item_name = meta_name.or_else(|| fallback_name.map(str::to_owned));

    let mut creds: Vec<ExtractedCredential> = Vec::new();
    let mut header_names: Vec<String> = Vec::new();
    let mut auth_type: Option<String> = method_block
        .get("auth")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "none" && s != "inherit");

    // URL + inline URL credentials/query secrets
    let (sanitized_url, url_host) = match method_block.get("url") {
        Some(raw) if !raw.trim().is_empty() => {
            let s = sanitize_url(raw);
            let target_url = (!s.sanitized_url.is_empty()).then_some(s.sanitized_url.clone());
            for c in s.credentials {
                creds.push(ExtractedCredential {
                    client: ApiClient::Bruno,
                    storage_format: StorageFormat::BrunoBru,
                    credential_kind: c.credential_kind,
                    target_url: target_url.clone(),
                    target_host: s.host.clone(),
                    key_name: c.key_name,
                    username: c.username,
                    secret: c.secret,
                    source_item_name: item_name.clone(),
                    environment_name: None,
                    timestamp: None,
                });
            }
            (target_url, s.host)
        }
        _ => (None, None),
    };

    // Query params blocks (`params:query`, `query`)
    for qblock in ["params:query", "query"] {
        if let Some(BruBlock::Dict(pairs)) = blocks.get(qblock) {
            for (k, v) in pairs {
                if k.starts_with('~') {
                    continue;
                }
                if (is_sensitive_query_param(k) || looks_like_secret_value(v))
                    && !is_template_placeholder(v)
                {
                    creds.push(ExtractedCredential {
                        client: ApiClient::Bruno,
                        storage_format: StorageFormat::BrunoBru,
                        credential_kind: "query_secret",
                        target_url: sanitized_url.clone(),
                        target_host: url_host.clone(),
                        key_name: Some(k.clone()),
                        username: None,
                        secret: Zeroizing::new(v.clone()),
                        source_item_name: item_name.clone(),
                        environment_name: None,
                        timestamp: None,
                    });
                }
            }
        }
    }

    // Headers block
    if let Some(BruBlock::Dict(pairs)) = blocks.get("headers") {
        for (k, v) in pairs {
            if k.starts_with('~') {
                continue;
            }
            if !header_names
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(k))
            {
                header_names.push(k.clone());
            }
            let (inferred_auth, cred) = classify_header(k, v);
            if auth_type.is_none()
                && let Some(a) = inferred_auth
            {
                auth_type = Some(a.to_owned());
            }
            if let Some(c) = cred {
                creds.push(ExtractedCredential {
                    client: ApiClient::Bruno,
                    storage_format: StorageFormat::BrunoBru,
                    credential_kind: c.credential_kind,
                    target_url: sanitized_url.clone(),
                    target_host: url_host.clone(),
                    key_name: c.key_name,
                    username: c.username,
                    secret: c.secret,
                    source_item_name: item_name.clone(),
                    environment_name: None,
                    timestamp: None,
                });
            }
        }
    }

    // Auth blocks (`auth:bearer`, `auth:basic`, `auth:apikey`, `auth:digest`, `auth:oauth2`, `auth:awsv4`)
    extract_bruno_auth_blocks(
        &blocks,
        sanitized_url.as_deref(),
        url_host.as_deref(),
        item_name.as_deref(),
        &mut auth_type,
        &mut creds,
    );

    // Variables (`vars`, `vars:pre-request`, `vars:post-response`, `vars:secret`)
    let mut secret_var_names: HashSet<String> = HashSet::new();
    if let Some(BruBlock::List(items)) = blocks.get("vars:secret") {
        for item in items {
            let trimmed = item.trim().trim_end_matches(',');
            if !trimmed.is_empty() && !trimmed.starts_with('~') {
                secret_var_names.insert(trimmed.to_ascii_lowercase());
            }
        }
    }

    let mut variable_keys: Vec<String> = Vec::new();
    let env_name_for_vars = if !is_request {
        item_name.clone()
    } else {
        None
    };

    for vblock in ["vars", "vars:pre-request", "vars:post-response"] {
        if let Some(BruBlock::Dict(pairs)) = blocks.get(vblock) {
            for (k, v) in pairs {
                if k.starts_with('~') {
                    continue;
                }
                if !variable_keys.iter().any(|existing| existing == k) {
                    variable_keys.push(k.clone());
                }
                let marked_secret = secret_var_names.contains(&k.to_ascii_lowercase());
                if !is_template_placeholder(v)
                    && (marked_secret || is_sensitive_key_name(k) || looks_like_secret_value(v))
                {
                    creds.push(ExtractedCredential {
                        client: ApiClient::Bruno,
                        storage_format: StorageFormat::BrunoBru,
                        credential_kind: if is_request {
                            "var_secret"
                        } else {
                            "env_secret"
                        },
                        target_url: sanitized_url.clone(),
                        target_host: url_host.clone(),
                        key_name: Some(k.clone()),
                        username: None,
                        secret: Zeroizing::new(v.clone()),
                        source_item_name: item_name.clone(),
                        environment_name: env_name_for_vars.clone(),
                        timestamp: None,
                    });
                }
            }
        }
    }

    let record_kind = if is_request {
        "request"
    } else if !variable_keys.is_empty() || !secret_var_names.is_empty() {
        "environment"
    } else {
        "collection"
    };

    let has_credentials = !creds.is_empty();
    out.requests.push(ExtractedRequest {
        client: ApiClient::Bruno,
        storage_format: StorageFormat::BrunoBru,
        record_kind,
        name: item_name,
        method,
        url: sanitized_url,
        url_host,
        header_names,
        auth_type,
        has_credentials,
        timestamp: None,
        created_at: None,
        updated_at: None,
        collection_name: None,
        folder_path: None,
        workspace_id: None,
        description: None,
        variable_keys,
        is_deleted: false,
    });

    for c in creds {
        out.check_limit(max_records)?;
        out.credentials.push(c);
    }

    Ok(out)
}

/// Parse a Bruno `bruno.json` collection manifest.
pub fn parse_bruno_json(
    bytes: &[u8],
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    let mut out = ParsedOutput::default();
    out.check_limit(max_records)?;

    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let timestamp = obj
        .get("updatedAt")
        .or_else(|| obj.get("createdAt"))
        .and_then(normalize_timestamp_value);

    let mut variable_keys = Vec::new();
    let mut creds = Vec::new();

    // Some bruno.json files may embed presets.request.url or variables.
    let (sanitized_url, url_host) = obj
        .get("presets")
        .and_then(|p| p.get("request"))
        .and_then(|r| r.get("url"))
        .and_then(Value::as_str)
        .map(|raw| {
            let s = sanitize_url(raw);
            let url = (!s.sanitized_url.is_empty()).then_some(s.sanitized_url.clone());
            for c in s.credentials {
                creds.push(ExtractedCredential {
                    client: ApiClient::Bruno,
                    storage_format: StorageFormat::BrunoCollectionJson,
                    credential_kind: c.credential_kind,
                    target_url: url.clone(),
                    target_host: s.host.clone(),
                    key_name: c.key_name,
                    username: c.username,
                    secret: c.secret,
                    source_item_name: name.clone(),
                    environment_name: None,
                    timestamp: timestamp.clone(),
                });
            }
            (url, s.host)
        })
        .unwrap_or((None, None));

    if let Some(vars) = obj.get("variables").and_then(Value::as_object) {
        for (k, v) in vars {
            variable_keys.push(k.clone());
            if let Some(s) = v.as_str()
                && !is_template_placeholder(s)
                && (is_sensitive_key_name(k) || looks_like_secret_value(s))
            {
                creds.push(ExtractedCredential {
                    client: ApiClient::Bruno,
                    storage_format: StorageFormat::BrunoCollectionJson,
                    credential_kind: "var_secret",
                    target_url: sanitized_url.clone(),
                    target_host: url_host.clone(),
                    key_name: Some(k.clone()),
                    username: None,
                    secret: Zeroizing::new(s.trim().to_owned()),
                    source_item_name: name.clone(),
                    environment_name: None,
                    timestamp: timestamp.clone(),
                });
            }
        }
    }

    let has_credentials = !creds.is_empty();
    out.requests.push(ExtractedRequest {
        client: ApiClient::Bruno,
        storage_format: StorageFormat::BrunoCollectionJson,
        record_kind: "collection",
        name,
        method: None,
        url: sanitized_url,
        url_host,
        header_names: Vec::new(),
        auth_type: None,
        has_credentials,
        timestamp,
        created_at: None,
        updated_at: None,
        collection_name: None,
        folder_path: None,
        workspace_id: None,
        description,
        variable_keys,
        is_deleted: false,
    });

    for c in creds {
        out.check_limit(max_records)?;
        out.credentials.push(c);
    }

    Ok(out)
}

fn extract_bruno_auth_blocks(
    blocks: &BTreeMap<String, BruBlock>,
    target_url: Option<&str>,
    target_host: Option<&str>,
    item_name: Option<&str>,
    auth_type: &mut Option<String>,
    creds: &mut Vec<ExtractedCredential>,
) {
    let mut push_cred = |kind: &'static str,
                         key_name: Option<String>,
                         username: Option<String>,
                         secret: &str| {
        if !is_template_placeholder(secret) {
            creds.push(ExtractedCredential {
                client: ApiClient::Bruno,
                storage_format: StorageFormat::BrunoBru,
                credential_kind: kind,
                target_url: target_url.map(str::to_owned),
                target_host: target_host.map(str::to_owned),
                key_name,
                username,
                secret: Zeroizing::new(secret.to_owned()),
                source_item_name: item_name.map(str::to_owned),
                environment_name: None,
                timestamp: None,
            });
        }
    };

    if let Some(BruBlock::Dict(pairs)) = blocks.get("auth:bearer") {
        if auth_type.is_none() {
            *auth_type = Some("bearer".to_owned());
        }
        let map = pairs_to_lower_map(pairs);
        if let Some(tok) = map.get("token") {
            push_cred("bearer_token", Some("Authorization".into()), None, tok);
        }
    }

    if let Some(BruBlock::Dict(pairs)) = blocks.get("auth:basic") {
        if auth_type.is_none() {
            *auth_type = Some("basic".to_owned());
        }
        let map = pairs_to_lower_map(pairs);
        let user = map
            .get("username")
            .filter(|s| !s.is_empty())
            .cloned();
        if let Some(pass) = map.get("password") {
            push_cred("basic_auth", Some("Authorization".into()), user, pass);
        }
    }

    if let Some(BruBlock::Dict(pairs)) = blocks.get("auth:apikey") {
        if auth_type.is_none() {
            *auth_type = Some("apikey".to_owned());
        }
        let map = pairs_to_lower_map(pairs);
        let key_name = map
            .get("key")
            .filter(|s| !s.is_empty())
            .cloned()
            .or_else(|| Some("apikey".into()));
        if let Some(val) = map.get("value") {
            push_cred("api_key", key_name, None, val);
        }
    }

    if let Some(BruBlock::Dict(pairs)) = blocks.get("auth:digest") {
        if auth_type.is_none() {
            *auth_type = Some("digest".to_owned());
        }
        let map = pairs_to_lower_map(pairs);
        let user = map.get("username").filter(|s| !s.is_empty()).cloned();
        if let Some(pass) = map.get("password") {
            push_cred("auth_header", Some("Authorization".into()), user, pass);
        }
    }

    if let Some(BruBlock::Dict(pairs)) = blocks.get("auth:oauth2") {
        if auth_type.is_none() {
            *auth_type = Some("oauth2".to_owned());
        }
        let map = pairs_to_lower_map(pairs);
        let user = map.get("username").filter(|s| !s.is_empty()).cloned();
        for field in ["token", "access_token", "client_secret", "password", "refresh_token"] {
            if let Some(val) = map.get(field) {
                push_cred("oauth2_token", Some(field.to_owned()), user.clone(), val);
            }
        }
    }

    if let Some(BruBlock::Dict(pairs)) = blocks.get("auth:awsv4") {
        if auth_type.is_none() {
            *auth_type = Some("awsv4".to_owned());
        }
        let map = pairs_to_lower_map(pairs);
        let access_key = map
            .get("accesskeyid")
            .or_else(|| map.get("access_key_id"))
            .cloned();
        if let Some(sec) = map
            .get("secretaccesskey")
            .or_else(|| map.get("secret_access_key"))
        {
            push_cred(
                "api_key",
                Some("aws_secret_access_key".into()),
                access_key.clone(),
                sec,
            );
        }
        if let Some(st) = map
            .get("sessiontoken")
            .or_else(|| map.get("session_token"))
        {
            push_cred(
                "bearer_token",
                Some("aws_session_token".into()),
                access_key,
                st,
            );
        }
    }
}

fn pairs_to_lower_map(pairs: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        if !k.starts_with('~') {
            map.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    map
}

fn get_dict_map(blocks: &BTreeMap<String, BruBlock>, name: &str) -> BTreeMap<String, String> {
    match blocks.get(name) {
        Some(BruBlock::Dict(pairs)) => pairs_to_lower_map(pairs),
        _ => BTreeMap::new(),
    }
}

/// Parse Bruno `.bru` DSL into top-level named blocks (`name { ... }` or `name [ ... ]`).
fn parse_bru_blocks(
    text: &str,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<String, BruBlock>, PluginError> {
    let lines: Vec<&str> = text.lines().collect();
    let mut blocks: BTreeMap<String, BruBlock> = BTreeMap::new();
    let mut idx = 0_usize;

    while idx < lines.len() {
        check(cancelled)?;
        let line = lines[idx].trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            idx += 1;
            continue;
        }

        // Array block: `vars:secret [`
        if let Some(header) = line.strip_suffix('[') {
            let block_name = header.trim().to_ascii_lowercase();
            idx += 1;
            let mut items = Vec::new();
            while idx < lines.len() {
                check(cancelled)?;
                let inner = lines[idx].trim();
                idx += 1;
                if inner == "]" {
                    break;
                }
                if !inner.is_empty() && !inner.starts_with('#') && !inner.starts_with("//") {
                    for part in inner.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            items.push(p.to_owned());
                        }
                    }
                }
            }
            if !block_name.is_empty() {
                blocks.insert(block_name, BruBlock::List(items));
            }
            continue;
        }

        // Brace block: `block_name {`
        if let Some(header) = line.strip_suffix('{') {
            let block_name = header.trim().to_ascii_lowercase();
            idx += 1;

            let is_raw_block = block_name.starts_with("body:")
                || block_name.starts_with("script:")
                || block_name == "tests"
                || block_name == "docs"
                || block_name == "assert";

            if is_raw_block {
                // Skip raw block content tracking brace depth (and triple-quote strings).
                let mut depth = 1_usize;
                let mut in_triple = false;
                while idx < lines.len() && depth > 0 {
                    check(cancelled)?;
                    let l = lines[idx];
                    idx += 1;
                    let trimmed = l.trim();
                    if trimmed.contains("'''") {
                        let count = trimmed.matches("'''").count();
                        if count % 2 == 1 {
                            in_triple = !in_triple;
                        }
                        continue;
                    }
                    if in_triple {
                        continue;
                    }
                    if trimmed == "}" && depth == 1 {
                        break;
                    }
                    for ch in l.chars() {
                        match ch {
                            '{' => depth += 1,
                            '}' => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                continue;
            }

            // Key-value dictionary block.
            let mut pairs: Vec<(String, String)> = Vec::new();
            while idx < lines.len() {
                check(cancelled)?;
                let raw_inner = lines[idx];
                let inner = raw_inner.trim();
                idx += 1;
                if inner == "}" {
                    break;
                }
                if inner.is_empty() || inner.starts_with('#') || inner.starts_with("//") {
                    continue;
                }
                if let Some((k, v)) = inner.split_once(':') {
                    let key = k.trim().to_owned();
                    let val_start = v.trim();
                    if let Some(after_open) = val_start.strip_prefix("'''") {
                        // Multiline triple-quote value
                        if let Some(single_line) = after_open.strip_suffix("'''") {
                            pairs.push((key, single_line.trim().to_owned()));
                        } else {
                            let mut buf = String::new();
                            if !after_open.is_empty() {
                                buf.push_str(after_open);
                                buf.push('\n');
                            }
                            while idx < lines.len() {
                                check(cancelled)?;
                                let ml = lines[idx];
                                idx += 1;
                                if let Some(before_close) = ml.trim_end().strip_suffix("'''") {
                                    buf.push_str(before_close.trim());
                                    break;
                                }
                                buf.push_str(ml);
                                buf.push('\n');
                            }
                            pairs.push((key, buf.trim().to_owned()));
                        }
                    } else if !key.is_empty() {
                        pairs.push((key, val_start.to_owned()));
                    }
                }
            }
            if !block_name.is_empty() {
                blocks.insert(block_name, BruBlock::Dict(pairs));
            }
            continue;
        }

        idx += 1;
    }

    Ok(blocks)
}
