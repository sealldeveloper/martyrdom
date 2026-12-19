//! Postman offline artifact parser:
//! - Local backups (`backup-*.json`)
//! - Exported collections (`*.postman_collection.json`, v1 & v2.x)
//! - Exported environments (`*.postman_environment.json`)
//! - Chromium IndexedDB LevelDB (`CURRENT` + `.ldb`/`.sst`/`.log`)

use std::sync::atomic::AtomicBool;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{
    ApiClient, ExtractedCredential, ExtractedRequest, InputMessage, ParseConfig, ParsedOutput,
    PluginError, StorageFormat, check,
    classify::{
        classify_header, is_sensitive_key_name, is_sensitive_query_param, is_template_placeholder,
        looks_like_secret_value, normalize_timestamp_value, sanitize_url,
    },
    leveldb::{collect_leveldb_members, parse_leveldb_members},
};

const MAX_RECURSION_DEPTH: usize = 64;
const MAX_EMBEDDED_JSON_PER_ENTRY: usize = 16;

/// Parse a Postman JSON file (backup, exported collection, exported environment, or single request).
pub fn parse_postman_json(
    bytes: &[u8],
    basename_lower: &str,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let format = detect_postman_format(&root, basename_lower);
    let mut out = ParsedOutput::default();
    extract_postman_value(&root, format, max_records, cancelled, &mut out)?;
    Ok(out)
}

/// Parse Postman Chromium IndexedDB LevelDB directory anchored at `CURRENT`.
pub fn parse_postman_indexeddb(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(ParsedOutput, u64), PluginError> {
    check(cancelled)?;
    let (members, _) = collect_leveldb_members(input, config, cancelled)?;
    let scan = parse_leveldb_members(&members, config.max_file_bytes, cancelled)?;
    let mut out = ParsedOutput {
        warnings: scan.warnings,
        ..Default::default()
    };

    for entry in &scan.entries {
        check(cancelled)?;
        if entry.deleted || entry.value.is_empty() {
            continue;
        }
        // 1. Try direct UTF-8 JSON parse first.
        if let Ok(val) = serde_json::from_slice::<Value>(&entry.value) {
            extract_postman_value(
                &val,
                StorageFormat::PostmanIndexedDbLevelDb,
                config.max_records,
                cancelled,
                &mut out,
            )?;
            continue;
        }
        // 2. Scan for embedded balanced UTF-8 JSON objects inside V8/IndexedDB binary framing.
        for slice in extract_embedded_json_objects(&entry.value, MAX_EMBEDDED_JSON_PER_ENTRY) {
            check(cancelled)?;
            if let Ok(val) = serde_json::from_slice::<Value>(slice) {
                extract_postman_value(
                    &val,
                    StorageFormat::PostmanIndexedDbLevelDb,
                    config.max_records,
                    cancelled,
                    &mut out,
                )?;
            }
        }
    }

    Ok((out, scan.bytes_read))
}

fn detect_postman_format(root: &Value, basename_lower: &str) -> StorageFormat {
    if basename_lower.starts_with("backup-") {
        return StorageFormat::PostmanBackup;
    }
    if basename_lower.ends_with(".postman_environment.json") {
        return StorageFormat::PostmanEnvironment;
    }
    if basename_lower.ends_with(".postman_collection.json") {
        return StorageFormat::PostmanCollection;
    }
    if let Some(obj) = root.as_object() {
        if obj.contains_key("collections")
            || obj.contains_key("environments")
            || obj.contains_key("headerPresets")
        {
            return StorageFormat::PostmanBackup;
        }
        if obj.get("_postman_variable_scope").is_some()
            || (obj.get("values").and_then(Value::as_array).is_some()
                && obj.get("item").is_none()
                && obj.get("requests").is_none())
        {
            return StorageFormat::PostmanEnvironment;
        }
        if obj.get("info").is_some() || obj.get("item").is_some() || obj.get("requests").is_some() {
            return StorageFormat::PostmanCollection;
        }
    }
    StorageFormat::PostmanBackup
}

fn extract_postman_value(
    val: &Value,
    format: StorageFormat,
    max_records: usize,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    match val {
        Value::Array(items) => {
            for item in items {
                extract_postman_value(item, format, max_records, cancelled, out)?;
            }
            Ok(())
        }
        Value::Object(obj) => extract_postman_object(obj, format, max_records, cancelled, out),
        _ => Ok(()),
    }
}

fn extract_postman_object(
    obj: &Map<String, Value>,
    format: StorageFormat,
    max_records: usize,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    let mut recognized = false;

    // 1. Postman local backup collections[]
    if let Some(collections) = obj.get("collections").and_then(Value::as_array) {
        recognized = true;
        for coll in collections {
            check(cancelled)?;
            if let Some(coll_obj) = coll.as_object() {
                extract_collection(coll_obj, format, max_records, cancelled, out)?;
            }
        }
    }

    // 2. Postman local backup environments[]
    if let Some(envs) = obj.get("environments").and_then(Value::as_array) {
        recognized = true;
        for env in envs {
            check(cancelled)?;
            if let Some(env_obj) = env.as_object() {
                extract_environment(env_obj, format, max_records, out)?;
            }
        }
    }

    // 3. Postman local backup globals (array or {values: [...]})
    if let Some(globals) = obj.get("globals") {
        recognized = true;
        match globals {
            Value::Array(vals) => {
                extract_variable_list(
                    "Globals",
                    vals,
                    None,
                    format,
                    "globals",
                    max_records,
                    out,
                )?;
            }
            Value::Object(gobj) => {
                extract_environment(gobj, format, max_records, out)?;
            }
            _ => {}
        }
    }

    // 4. Postman local backup headerPresets[]
    if let Some(presets) = obj.get("headerPresets").and_then(Value::as_array) {
        recognized = true;
        for preset in presets {
            check(cancelled)?;
            if let Some(pobj) = preset.as_object() {
                extract_header_preset(pobj, format, max_records, out)?;
            }
        }
    }

    // 5. Standalone history / requests array
    for key in ["history", "requests"] {
        if let Some(reqs) = obj.get(key).and_then(Value::as_array) {
            recognized = true;
            let coll_name = obj.get("name").and_then(Value::as_str);
            let coll_auth = obj.get("auth");
            for req in reqs {
                check(cancelled)?;
                if let Some(robj) = req.as_object() {
                    extract_request_v1_or_v2(
                        robj,
                        coll_name,
                        None,
                        coll_auth,
                        format,
                        max_records,
                        out,
                    )?;
                }
            }
        }
    }

    // 6. Exported Collection v2.x (`info` and/or `item`)
    if obj.get("item").and_then(Value::as_array).is_some() {
        recognized = true;
        extract_collection(obj, format, max_records, cancelled, out)?;
    }

    // 7. Exported Environment (`values` array with `{key, value}` entries)
    if !recognized && obj.get("values").and_then(Value::as_array).is_some() {
        recognized = true;
        extract_environment(obj, format, max_records, out)?;
    }

    // 8. Single Postman request object (e.g. from IndexedDB LevelDB record)
    if !recognized && looks_like_postman_request(obj) {
        extract_request_v1_or_v2(obj, None, None, None, format, max_records, out)?;
    }

    Ok(())
}

fn looks_like_postman_request(obj: &Map<String, Value>) -> bool {
    let has_url = obj.get("url").is_some();
    let has_request_obj = obj.get("request").and_then(Value::as_object).is_some();
    let has_http_signals = obj.get("method").is_some()
        || obj.get("headers").is_some()
        || obj.get("header").is_some()
        || obj.get("headerData").is_some()
        || obj.get("auth").is_some();
    (has_url && has_http_signals) || has_request_obj
}

fn extract_collection(
    coll: &Map<String, Value>,
    format: StorageFormat,
    max_records: usize,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let coll_name = coll
        .get("info")
        .and_then(|i| i.get("name"))
        .and_then(Value::as_str)
        .or_else(|| coll.get("name").and_then(Value::as_str))
        .map(str::to_owned);
    let coll_auth = coll.get("auth");
    let coll_ts = extract_best_timestamp(coll);

    // Collection-level variables (`variable` or `variables`)
    for vkey in ["variable", "variables"] {
        if let Some(vars) = coll.get(vkey).and_then(Value::as_array)
            && !vars.is_empty()
        {
            extract_variable_list(
                coll_name.as_deref().unwrap_or("Collection"),
                vars,
                coll_ts.clone(),
                format,
                "collection_variable",
                max_records,
                out,
            )?;
        }
    }

    // v1 style `requests`
    if let Some(reqs) = coll.get("requests").and_then(Value::as_array) {
        for req in reqs {
            check(cancelled)?;
            if let Some(robj) = req.as_object() {
                extract_request_v1_or_v2(
                    robj,
                    coll_name.as_deref(),
                    None,
                    coll_auth,
                    format,
                    max_records,
                    out,
                )?;
            }
        }
    }

    // v2 style recursive `item`
    if let Some(items) = coll.get("item").and_then(Value::as_array) {
        extract_v2_items(
            items,
            coll_name.as_deref(),
            &[],
            coll_auth,
            format,
            0,
            max_records,
            cancelled,
            out,
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_v2_items(
    items: &[Value],
    coll_name: Option<&str>,
    folder_stack: &[String],
    inherited_auth: Option<&Value>,
    format: StorageFormat,
    depth: usize,
    max_records: usize,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    if depth > MAX_RECURSION_DEPTH {
        out.warnings = out.warnings.saturating_add(1);
        return Ok(());
    }
    for item in items {
        check(cancelled)?;
        let Some(obj) = item.as_object() else {
            continue;
        };
        let item_name = obj.get("name").and_then(Value::as_str);
        let effective_auth = obj.get("auth").or(inherited_auth);

        // Folder node with nested `item` array
        if let Some(children) = obj.get("item").and_then(Value::as_array) {
            let mut next_stack = folder_stack.to_vec();
            if let Some(fname) = item_name {
                next_stack.push(fname.to_owned());
            }
            extract_v2_items(
                children,
                coll_name,
                &next_stack,
                effective_auth,
                format,
                depth + 1,
                max_records,
                cancelled,
                out,
            )?;
        }

        // Leaf request item
        if obj.get("request").is_some() {
            let folder_path = if folder_stack.is_empty() {
                None
            } else {
                Some(folder_stack.join("/"))
            };
            extract_request_v1_or_v2(
                obj,
                coll_name,
                folder_path.as_deref(),
                effective_auth,
                format,
                max_records,
                out,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_request_v1_or_v2(
    item: &Map<String, Value>,
    collection_name: Option<&str>,
    folder_path: Option<&str>,
    inherited_auth: Option<&Value>,
    format: StorageFormat,
    max_records: usize,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    out.check_limit(max_records)?;

    let item_name = item
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let (req_obj, raw_url_override): (&Map<String, Value>, Option<String>) =
        match item.get("request") {
            Some(Value::Object(r)) => (r, None),
            Some(Value::String(s)) => (item, Some(s.clone())),
            _ => (item, None),
        };

    let name = item_name.or_else(|| {
        req_obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });

    let method = req_obj
        .get("method")
        .and_then(Value::as_str)
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| !m.is_empty())
        .or_else(|| {
            if raw_url_override.is_some() {
                Some("GET".to_owned())
            } else {
                None
            }
        });

    let (created_at, updated_at, timestamp) = extract_timestamps(req_obj, item);

    // Build and sanitize URL (+ query array if present on v2 url object)
    let mut extracted_creds: Vec<ExtractedCredential> = Vec::new();
    let (sanitized_url, url_host, extra_query_creds) =
        extract_postman_url(req_obj, raw_url_override.as_deref());

    let target_url = sanitized_url.clone();

    for c in extra_query_creds {
        extracted_creds.push(ExtractedCredential {
            client: ApiClient::Postman,
            storage_format: format,
            credential_kind: c.credential_kind,
            target_url: target_url.clone(),
            target_host: url_host.clone(),
            key_name: c.key_name,
            username: c.username,
            secret: c.secret,
            source_item_name: name.clone(),
            environment_name: None,
            timestamp: timestamp.clone(),
        });
    }

    // Extract headers (v1 string `headers`, v1 `headerData`, v2 `header` / `headers` array)
    let raw_headers = collect_postman_headers(req_obj);
    let mut header_names = Vec::new();
    let mut auth_type: Option<String> = None;

    for (hname, hval) in raw_headers {
        if !header_names
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&hname))
        {
            header_names.push(hname.clone());
        }
        let (inferred_auth, cred) = classify_header(&hname, &hval);
        if auth_type.is_none()
            && let Some(a) = inferred_auth
        {
            auth_type = Some(a.to_owned());
        }
        if let Some(c) = cred {
            extracted_creds.push(ExtractedCredential {
                client: ApiClient::Postman,
                storage_format: format,
                credential_kind: c.credential_kind,
                target_url: target_url.clone(),
                target_host: url_host.clone(),
                key_name: c.key_name,
                username: c.username,
                secret: c.secret,
                source_item_name: name.clone(),
                environment_name: None,
                timestamp: timestamp.clone(),
            });
        }
    }

    // Extract structured `auth` block (request-level overrides inherited collection/folder auth)
    let auth_val = req_obj
        .get("auth")
        .or_else(|| item.get("auth"))
        .or(inherited_auth);
    if let Some(auth_obj) = auth_val.and_then(Value::as_object) {
        let (structured_auth_type, structured_creds) = extract_postman_auth(
            auth_obj,
            format,
            target_url.as_deref(),
            url_host.as_deref(),
            name.as_deref(),
            timestamp.as_deref(),
        );
        if let Some(st) = structured_auth_type {
            if st != "noauth" {
                auth_type = Some(st);
            } else if auth_type.is_none() {
                auth_type = Some("none".to_owned());
            }
        }
        extracted_creds.extend(structured_creds);
    }

    let has_credentials = !extracted_creds.is_empty();
    out.requests.push(ExtractedRequest {
        client: ApiClient::Postman,
        storage_format: format,
        record_kind: "request",
        name,
        method,
        url: sanitized_url,
        url_host,
        header_names,
        auth_type,
        has_credentials,
        timestamp,
        created_at,
        updated_at,
        collection_name: collection_name.map(str::to_owned),
        folder_path: folder_path.map(str::to_owned),
        workspace_id: None,
        description: req_obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_owned),
        variable_keys: Vec::new(),
        is_deleted: false,
    });

    for cred in extracted_creds {
        out.check_limit(max_records)?;
        out.credentials.push(cred);
    }

    Ok(())
}

fn extract_postman_url(
    req: &Map<String, Value>,
    raw_override: Option<&str>,
) -> (
    Option<String>,
    Option<String>,
    Vec<crate::classify::ClassifiedCredential>,
) {
    let mut creds = Vec::new();
    if let Some(raw) = raw_override {
        let s = sanitize_url(raw);
        creds.extend(s.credentials);
        return (
            (!s.sanitized_url.is_empty()).then_some(s.sanitized_url),
            s.host,
            creds,
        );
    }

    match req.get("url") {
        Some(Value::String(raw)) => {
            let s = sanitize_url(raw);
            creds.extend(s.credentials);
            (
                (!s.sanitized_url.is_empty()).then_some(s.sanitized_url),
                s.host,
                creds,
            )
        }
        Some(Value::Object(uobj)) => {
            let raw_str = uobj
                .get("raw")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| reconstruct_postman_url_object(uobj));

            let (sanitized, mut host) = if let Some(ref raw) = raw_str {
                let s = sanitize_url(raw);
                creds.extend(s.credentials);
                (
                    (!s.sanitized_url.is_empty()).then_some(s.sanitized_url),
                    s.host,
                )
            } else {
                (None, None)
            };

            if host.is_none() {
                host = extract_host_field(uobj);
            }

            // Inspect structured `query` array for any sensitive params not already extracted from `raw`.
            if let Some(queries) = uobj.get("query").and_then(Value::as_array) {
                for q in queries {
                    let Some(qobj) = q.as_object() else { continue };
                    if qobj.get("disabled").and_then(Value::as_bool) == Some(true) {
                        continue;
                    }
                    let Some(k) = qobj.get("key").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(v) = qobj.get("value").and_then(Value::as_str) else {
                        continue;
                    };
                    if (is_sensitive_query_param(k) || looks_like_secret_value(v))
                        && !is_template_placeholder(v)
                    {
                        let already = creds.iter().any(|c| {
                            c.credential_kind == "query_secret"
                                && c.key_name.as_deref() == Some(k)
                                && c.secret.as_str() == v
                        });
                        if !already {
                            creds.push(crate::classify::ClassifiedCredential {
                                credential_kind: "query_secret",
                                key_name: Some(k.to_owned()),
                                username: None,
                                secret: Zeroizing::new(v.to_owned()),
                            });
                        }
                    }
                }
            }

            (sanitized, host, creds)
        }
        _ => (None, None, creds),
    }
}

fn reconstruct_postman_url_object(uobj: &Map<String, Value>) -> Option<String> {
    let host = extract_host_field(uobj)?;
    let protocol = uobj
        .get("protocol")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("https");
    let mut url = format!("{protocol}://{host}");
    if let Some(port) = uobj.get("port").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        url.push(':');
        url.push_str(port);
    }
    if let Some(path) = uobj.get("path") {
        match path {
            Value::Array(segs) => {
                for seg in segs {
                    if let Some(s) = seg.as_str() {
                        url.push('/');
                        url.push_str(s.trim_start_matches('/'));
                    }
                }
            }
            Value::String(s) if !s.is_empty() => {
                if !s.starts_with('/') {
                    url.push('/');
                }
                url.push_str(s);
            }
            _ => {}
        }
    }
    if let Some(queries) = uobj.get("query").and_then(Value::as_array) {
        let mut pairs = Vec::new();
        for q in queries {
            if let Some(qobj) = q.as_object() {
                if qobj.get("disabled").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                if let Some(k) = qobj.get("key").and_then(Value::as_str) {
                    let v = qobj.get("value").and_then(Value::as_str).unwrap_or("");
                    pairs.push(format!("{k}={v}"));
                }
            }
        }
        if !pairs.is_empty() {
            url.push('?');
            url.push_str(&pairs.join("&"));
        }
    }
    Some(url)
}

fn extract_host_field(uobj: &Map<String, Value>) -> Option<String> {
    match uobj.get("host") {
        Some(Value::Array(parts)) => {
            let joined = parts
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(".");
            if joined.is_empty() || joined.contains("{{") {
                None
            } else {
                Some(joined.to_ascii_lowercase())
            }
        }
        Some(Value::String(s)) if !s.is_empty() && !s.contains("{{") => {
            Some(s.to_ascii_lowercase())
        }
        _ => None,
    }
}

fn collect_postman_headers(req: &Map<String, Value>) -> Vec<(String, String)> {
    let mut out = Vec::new();

    // v2 `header` / `headers` array OR v1 `headerData` array
    for key in ["header", "headers", "headerData"] {
        match req.get(key) {
            Some(Value::Array(arr)) => {
                for entry in arr {
                    let Some(hobj) = entry.as_object() else {
                        continue;
                    };
                    if hobj.get("disabled").and_then(Value::as_bool) == Some(true)
                        || hobj.get("enabled").and_then(Value::as_bool) == Some(false)
                    {
                        continue;
                    }
                    let name = hobj
                        .get("key")
                        .or_else(|| hobj.get("name"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let value = hobj
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if let Some(n) = name {
                        push_unique_header(&mut out, n, value);
                    }
                }
            }
            Some(Value::String(raw)) => {
                // Postman v1 newline-separated `"Key: Value\nKey2: Value2"`
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with("//") {
                        continue;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let k = k.trim();
                        let v = v.trim();
                        if !k.is_empty() {
                            push_unique_header(&mut out, k, v);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn push_unique_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if !headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case(name) && v == value)
    {
        headers.push((name.to_owned(), value.to_owned()));
    }
}

fn extract_postman_auth(
    auth: &Map<String, Value>,
    format: StorageFormat,
    target_url: Option<&str>,
    target_host: Option<&str>,
    item_name: Option<&str>,
    timestamp: Option<&str>,
) -> (Option<String>, Vec<ExtractedCredential>) {
    let mut creds = Vec::new();
    let Some(auth_type_raw) = auth.get("type").and_then(Value::as_str) else {
        return (None, creds);
    };
    let auth_type = auth_type_raw.trim().to_ascii_lowercase();
    if auth_type.is_empty() || auth_type == "noauth" {
        return (Some("noauth".to_owned()), creds);
    }

    let params = auth.get(auth_type_raw).or_else(|| auth.get(&auth_type));
    let kv = params.map(extract_postman_kv_map).unwrap_or_default();

    let push_cred = |creds: &mut Vec<ExtractedCredential>,
                     kind: &'static str,
                     key_name: Option<String>,
                     username: Option<String>,
                     secret: &str| {
        if !is_template_placeholder(secret) {
            creds.push(ExtractedCredential {
                client: ApiClient::Postman,
                storage_format: format,
                credential_kind: kind,
                target_url: target_url.map(str::to_owned),
                target_host: target_host.map(str::to_owned),
                key_name,
                username,
                secret: Zeroizing::new(secret.to_owned()),
                source_item_name: item_name.map(str::to_owned),
                environment_name: None,
                timestamp: timestamp.map(str::to_owned),
            });
        }
    };

    match auth_type.as_str() {
        "bearer" => {
            if let Some(tok) = kv.get("token") {
                push_cred(
                    &mut creds,
                    "bearer_token",
                    Some("Authorization".into()),
                    None,
                    tok,
                );
            }
        }
        "basic" => {
            let user = kv.get("username").filter(|s| !s.is_empty()).cloned();
            if let Some(pass) = kv.get("password") {
                push_cred(
                    &mut creds,
                    "basic_auth",
                    Some("Authorization".into()),
                    user,
                    pass,
                );
            }
        }
        "apikey" => {
            let key_name = kv
                .get("key")
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| Some("apikey".into()));
            if let Some(val) = kv.get("value") {
                push_cred(&mut creds, "api_key", key_name, None, val);
            }
        }
        "oauth2" => {
            for field in ["accessToken", "access_token", "clientSecret", "client_secret", "password", "refreshToken"] {
                if let Some(val) = kv.get(field) {
                    push_cred(
                        &mut creds,
                        "oauth2_token",
                        Some(field.to_owned()),
                        kv.get("username").cloned(),
                        val,
                    );
                }
            }
        }
        "awsv4" => {
            let access_id = kv.get("accessKey").cloned();
            if let Some(sec) = kv.get("secretKey") {
                push_cred(
                    &mut creds,
                    "api_key",
                    Some("aws_secret_key".into()),
                    access_id.clone(),
                    sec,
                );
            }
            if let Some(st) = kv.get("sessionToken") {
                push_cred(
                    &mut creds,
                    "bearer_token",
                    Some("aws_session_token".into()),
                    access_id,
                    st,
                );
            }
        }
        "digest" | "ntlm" | "hawk" => {
            let user = kv.get("username").filter(|s| !s.is_empty()).cloned();
            for field in ["password", "authKey", "key"] {
                if let Some(val) = kv.get(field) {
                    push_cred(
                        &mut creds,
                        "auth_header",
                        Some(field.to_owned()),
                        user.clone(),
                        val,
                    );
                }
            }
        }
        _ => {
            for (k, v) in &kv {
                if is_sensitive_key_name(k) || looks_like_secret_value(v) {
                    push_cred(&mut creds, "auth_header", Some(k.clone()), None, v);
                }
            }
        }
    }

    (Some(auth_type), creds)
}

fn extract_postman_kv_map(v: &Value) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    match v {
        Value::Array(items) => {
            for item in items {
                if let Some(obj) = item.as_object()
                    && let Some(k) = obj.get("key").and_then(Value::as_str)
                    && let Some(val) = obj.get("value").and_then(Value::as_str)
                {
                    map.insert(k.to_owned(), val.to_owned());
                }
            }
        }
        Value::Object(obj) => {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    map.insert(k.clone(), s.to_owned());
                }
            }
        }
        _ => {}
    }
    map
}

fn extract_environment(
    env: &Map<String, Value>,
    format: StorageFormat,
    max_records: usize,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let Some(values) = env.get("values").and_then(Value::as_array) else {
        return Ok(());
    };
    let env_name = env
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Unnamed Environment");
    let ts = extract_best_timestamp(env);
    extract_variable_list(env_name, values, ts, format, "environment", max_records, out)
}

fn extract_variable_list(
    env_name: &str,
    values: &[Value],
    timestamp: Option<String>,
    format: StorageFormat,
    record_kind: &'static str,
    max_records: usize,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    out.check_limit(max_records)?;
    let mut variable_keys = Vec::new();
    let mut creds = Vec::new();

    for entry in values {
        let Some(vobj) = entry.as_object() else {
            continue;
        };
        let Some(key) = vobj
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        variable_keys.push(key.to_owned());

        let is_secret_type = vobj
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("secret"));

        let value_str = vobj
            .get("value")
            .and_then(|v| match v {
                Value::String(s) => Some(s.as_str()),
                _ => None,
            })
            .unwrap_or("")
            .trim();

        if !is_template_placeholder(value_str)
            && (is_secret_type || is_sensitive_key_name(key) || looks_like_secret_value(value_str))
        {
            creds.push(ExtractedCredential {
                client: ApiClient::Postman,
                storage_format: format,
                credential_kind: "env_secret",
                target_url: None,
                target_host: None,
                key_name: Some(key.to_owned()),
                username: None,
                secret: Zeroizing::new(value_str.to_owned()),
                source_item_name: Some(env_name.to_owned()),
                environment_name: Some(env_name.to_owned()),
                timestamp: timestamp.clone(),
            });
        }
    }

    let has_credentials = !creds.is_empty();
    out.requests.push(ExtractedRequest {
        client: ApiClient::Postman,
        storage_format: format,
        record_kind,
        name: Some(env_name.to_owned()),
        method: None,
        url: None,
        url_host: None,
        header_names: Vec::new(),
        auth_type: None,
        has_credentials,
        timestamp,
        created_at: None,
        updated_at: None,
        collection_name: None,
        folder_path: None,
        workspace_id: None,
        description: None,
        variable_keys,
        is_deleted: false,
    });

    for cred in creds {
        out.check_limit(max_records)?;
        out.credentials.push(cred);
    }

    Ok(())
}

fn extract_header_preset(
    preset: &Map<String, Value>,
    format: StorageFormat,
    max_records: usize,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let preset_name = preset
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let ts = extract_best_timestamp(preset);
    let Some(headers) = preset.get("headers").and_then(Value::as_array) else {
        return Ok(());
    };
    for h in headers {
        let Some(hobj) = h.as_object() else { continue };
        let Some(k) = hobj.get("key").and_then(Value::as_str) else {
            continue;
        };
        let Some(v) = hobj.get("value").and_then(Value::as_str) else {
            continue;
        };
        let (_, cred) = classify_header(k, v);
        if let Some(c) = cred {
            out.check_limit(max_records)?;
            out.credentials.push(ExtractedCredential {
                client: ApiClient::Postman,
                storage_format: format,
                credential_kind: c.credential_kind,
                target_url: None,
                target_host: None,
                key_name: c.key_name,
                username: c.username,
                secret: c.secret,
                source_item_name: preset_name.clone(),
                environment_name: None,
                timestamp: ts.clone(),
            });
        }
    }
    Ok(())
}

fn extract_timestamps(
    primary: &Map<String, Value>,
    fallback: &Map<String, Value>,
) -> (Option<String>, Option<String>, Option<String>) {
    let created = get_ts(primary, &["createdAt", "created_at", "created"])
        .or_else(|| get_ts(fallback, &["createdAt", "created_at", "created"]));
    let updated = get_ts(primary, &["updatedAt", "updated_at", "updated", "time", "timestamp"])
        .or_else(|| {
            get_ts(
                fallback,
                &["updatedAt", "updated_at", "updated", "time", "timestamp"],
            )
        });
    let best = updated.clone().or_else(|| created.clone());
    (created, updated, best)
}

fn extract_best_timestamp(obj: &Map<String, Value>) -> Option<String> {
    get_ts(
        obj,
        &[
            "updatedAt",
            "updated_at",
            "_postman_exported_at",
            "timestamp",
            "time",
            "createdAt",
            "created_at",
        ],
    )
}

fn get_ts(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = obj.get(*k)
            && let Some(ts) = normalize_timestamp_value(v)
        {
            return Some(ts);
        }
    }
    None
}

/// Scan a binary/V8-framed IndexedDB value for top-level balanced UTF-8 JSON `{...}` objects.
fn extract_embedded_json_objects(data: &[u8], limit: usize) -> Vec<&[u8]> {
    let mut results = Vec::new();
    let mut i = 0_usize;
    while i < data.len() && results.len() < limit {
        if data[i] != b'{' {
            i += 1;
            continue;
        }
        // Quick heuristic: a JSON object begins with `{"` (possibly after whitespace).
        let mut peek = i + 1;
        while peek < data.len() && data[peek].is_ascii_whitespace() {
            peek += 1;
        }
        if data.get(peek) != Some(&b'"') {
            i += 1;
            continue;
        }
        if let Some(end) = find_balanced_json_object(data, i) {
            results.push(&data[i..=end]);
            i = end + 1;
        } else {
            i += 1;
        }
    }
    results
}

fn find_balanced_json_object(data: &[u8], start: usize) -> Option<usize> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escape = false;
    let max_end = data.len().min(start.saturating_add(4 * 1024 * 1024));
    for (idx, &b) in data[start..max_end].iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                depth += 1;
                if depth > MAX_RECURSION_DEPTH {
                    return None;
                }
            }
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(start + idx);
                }
            }
            0..=8 | 11 | 12 | 14..=31 => return None,
            _ => {}
        }
    }
    None
}
