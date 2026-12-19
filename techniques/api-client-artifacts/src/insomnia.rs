//! Insomnia NeDB JSON-lines parser:
//! - `insomnia.Request.db`
//! - `insomnia.Environment.db`
//! - `insomnia.Workspace.db`

use std::{collections::HashMap, sync::atomic::AtomicBool};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{
    ApiClient, ExtractedCredential, ExtractedRequest, ParsedOutput, PluginError, StorageFormat,
    check,
    classify::{
        classify_header, is_sensitive_key_name, is_sensitive_query_param, is_template_placeholder,
        looks_like_secret_value, normalize_timestamp_value, sanitize_url,
    },
};

const MAX_ENV_DEPTH: usize = 32;
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsomniaDbKind {
    Request,
    Environment,
    Workspace,
}

impl InsomniaDbKind {
    pub fn storage_format(self) -> StorageFormat {
        match self {
            Self::Request => StorageFormat::InsomniaRequestDb,
            Self::Environment => StorageFormat::InsomniaEnvironmentDb,
            Self::Workspace => StorageFormat::InsomniaWorkspaceDb,
        }
    }
}

struct NeDbRecord {
    obj: Map<String, Value>,
    deleted: bool,
}

pub fn parse_insomnia_db(
    bytes: &[u8],
    kind: InsomniaDbKind,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let text = std::str::from_utf8(bytes).map_err(|_| PluginError::Malformed)?;
    let mut records: Vec<NeDbRecord> = Vec::new();
    let mut id_to_idx: HashMap<String, usize> = HashMap::new();
    let mut out = ParsedOutput::default();
    let mut non_empty_lines = 0_usize;
    let mut parsed_lines = 0_usize;

    for raw_line in text.lines() {
        check(cancelled)?;
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(PluginError::Malformed);
        }
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        non_empty_lines += 1;
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
            out.warnings = out.warnings.saturating_add(1);
            continue;
        };
        parsed_lines += 1;

        // NeDB index metadata lines (e.g. `{"$$indexCreated": ...}`) are skipped.
        if obj.contains_key("$$indexCreated") || obj.contains_key("$$indexRemoved") {
            continue;
        }

        let is_delete_tombstone = obj.get("$$deleted").and_then(Value::as_bool) == Some(true);
        let rec_id = obj.get("_id").and_then(Value::as_str).map(str::to_owned);

        if is_delete_tombstone {
            if let Some(ref id) = rec_id
                && let Some(&idx) = id_to_idx.get(id)
            {
                records[idx].deleted = true;
            }
            continue;
        }

        if let Some(id) = rec_id {
            if let Some(&idx) = id_to_idx.get(&id) {
                records[idx] = NeDbRecord {
                    obj,
                    deleted: false,
                };
            } else {
                if records.len() >= max_records {
                    return Err(PluginError::RecordLimit(max_records));
                }
                let idx = records.len();
                id_to_idx.insert(id, idx);
                records.push(NeDbRecord {
                    obj,
                    deleted: false,
                });
            }
        } else {
            if records.len() >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            records.push(NeDbRecord {
                obj,
                deleted: false,
            });
        }
    }

    if non_empty_lines > 0 && parsed_lines == 0 {
        return Err(PluginError::Malformed);
    }

    let format = kind.storage_format();
    for rec in &records {
        check(cancelled)?;
        let rec_type = rec
            .obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match kind {
            InsomniaDbKind::Request => {
                if rec_type.is_empty()
                    || matches!(
                        rec_type,
                        "Request" | "GrpcRequest" | "WebSocketRequest" | "SocketIORequest"
                    )
                {
                    extract_insomnia_request(&rec.obj, rec.deleted, format, max_records, &mut out)?;
                }
            }
            InsomniaDbKind::Environment => {
                if rec_type.is_empty() || rec_type == "Environment" {
                    extract_insomnia_environment(
                        &rec.obj,
                        rec.deleted,
                        format,
                        max_records,
                        &mut out,
                    )?;
                }
            }
            InsomniaDbKind::Workspace => {
                if rec_type.is_empty() || rec_type == "Workspace" {
                    extract_insomnia_workspace(
                        &rec.obj,
                        rec.deleted,
                        format,
                        max_records,
                        &mut out,
                    )?;
                }
            }
        }
    }

    Ok(out)
}

fn extract_insomnia_request(
    obj: &Map<String, Value>,
    is_deleted: bool,
    format: StorageFormat,
    max_records: usize,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    out.check_limit(max_records)?;

    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| !m.is_empty());

    let created_at = obj.get("created").and_then(normalize_timestamp_value);
    let updated_at = obj.get("modified").and_then(normalize_timestamp_value);
    let timestamp = updated_at.clone().or_else(|| created_at.clone());
    let workspace_id = obj
        .get("parentId")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut creds: Vec<ExtractedCredential> = Vec::new();

    // URL + inline URL credentials/query secrets
    let (sanitized_url, url_host) = match obj.get("url").and_then(Value::as_str) {
        Some(raw) if !raw.trim().is_empty() => {
            let s = sanitize_url(raw);
            let target_url = (!s.sanitized_url.is_empty()).then_some(s.sanitized_url.clone());
            for c in s.credentials {
                creds.push(ExtractedCredential {
                    client: ApiClient::Insomnia,
                    storage_format: format,
                    credential_kind: c.credential_kind,
                    target_url: target_url.clone(),
                    target_host: s.host.clone(),
                    key_name: c.key_name,
                    username: c.username,
                    secret: c.secret,
                    source_item_name: name.clone(),
                    environment_name: None,
                    timestamp: timestamp.clone(),
                });
            }
            (target_url, s.host)
        }
        _ => (None, None),
    };

    // Structured `parameters` query params
    if let Some(params) = obj.get("parameters").and_then(Value::as_array) {
        for p in params {
            let Some(pobj) = p.as_object() else { continue };
            if pobj.get("disabled").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(k) = pobj.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(v) = pobj.get("value").and_then(Value::as_str) else {
                continue;
            };
            if (is_sensitive_query_param(k) || looks_like_secret_value(v))
                && !is_template_placeholder(v)
            {
                creds.push(ExtractedCredential {
                    client: ApiClient::Insomnia,
                    storage_format: format,
                    credential_kind: "query_secret",
                    target_url: sanitized_url.clone(),
                    target_host: url_host.clone(),
                    key_name: Some(k.to_owned()),
                    username: None,
                    secret: Zeroizing::new(v.to_owned()),
                    source_item_name: name.clone(),
                    environment_name: None,
                    timestamp: timestamp.clone(),
                });
            }
        }
    }

    // Headers
    let mut header_names = Vec::new();
    let mut auth_type: Option<String> = None;

    if let Some(headers) = obj.get("headers").and_then(Value::as_array) {
        for h in headers {
            let Some(hobj) = h.as_object() else { continue };
            if hobj.get("disabled").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(hname) = hobj
                .get("name")
                .or_else(|| hobj.get("key"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let hval = hobj
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();

            if !header_names
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(hname))
            {
                header_names.push(hname.to_owned());
            }

            let (inferred_auth, cred) = classify_header(hname, hval);
            if auth_type.is_none()
                && let Some(a) = inferred_auth
            {
                auth_type = Some(a.to_owned());
            }
            if let Some(c) = cred {
                creds.push(ExtractedCredential {
                    client: ApiClient::Insomnia,
                    storage_format: format,
                    credential_kind: c.credential_kind,
                    target_url: sanitized_url.clone(),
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
    }

    // Structured `authentication` object
    if let Some(auth_obj) = obj.get("authentication").and_then(Value::as_object)
        && auth_obj.get("disabled").and_then(Value::as_bool) != Some(true)
    {
        let (a_type, auth_creds) = extract_insomnia_auth(
            auth_obj,
            format,
            sanitized_url.as_deref(),
            url_host.as_deref(),
            name.as_deref(),
            timestamp.as_deref(),
        );
        if let Some(at) = a_type {
            auth_type = Some(at);
        }
        creds.extend(auth_creds);
    }

    let has_credentials = !creds.is_empty();
    out.requests.push(ExtractedRequest {
        client: ApiClient::Insomnia,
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
        collection_name: None,
        folder_path: None,
        workspace_id,
        description: obj
            .get("description")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        variable_keys: Vec::new(),
        is_deleted,
    });

    for c in creds {
        out.check_limit(max_records)?;
        out.credentials.push(c);
    }
    Ok(())
}

fn extract_insomnia_auth(
    auth: &Map<String, Value>,
    format: StorageFormat,
    target_url: Option<&str>,
    target_host: Option<&str>,
    item_name: Option<&str>,
    timestamp: Option<&str>,
) -> (Option<String>, Vec<ExtractedCredential>) {
    let mut creds = Vec::new();
    let Some(raw_type) = auth.get("type").and_then(Value::as_str) else {
        return (None, creds);
    };
    let auth_type = raw_type.trim().to_ascii_lowercase();
    if auth_type.is_empty() || auth_type == "none" {
        return (None, creds);
    }

    let push_cred = |creds: &mut Vec<ExtractedCredential>,
                     kind: &'static str,
                     key_name: Option<String>,
                     username: Option<String>,
                     secret: &str| {
        if !is_template_placeholder(secret) {
            creds.push(ExtractedCredential {
                client: ApiClient::Insomnia,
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
            if let Some(tok) = auth.get("token").and_then(Value::as_str) {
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
            let user = auth
                .get("username")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(pass) = auth.get("password").and_then(Value::as_str) {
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
            let key_name = auth
                .get("key")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| Some("apikey".into()));
            if let Some(val) = auth.get("value").and_then(Value::as_str) {
                push_cred(&mut creds, "api_key", key_name, None, val);
            }
        }
        "oauth2" => {
            let user = auth
                .get("username")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            for field in ["accessToken", "clientSecret", "password", "refreshToken"] {
                if let Some(val) = auth.get(field).and_then(Value::as_str) {
                    push_cred(
                        &mut creds,
                        "oauth2_token",
                        Some(field.to_owned()),
                        user.clone(),
                        val,
                    );
                }
            }
        }
        "iam" | "aws" => {
            let access_key_id = auth
                .get("accessKeyId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(sec) = auth.get("secretAccessKey").and_then(Value::as_str) {
                push_cred(
                    &mut creds,
                    "api_key",
                    Some("aws_secret_access_key".into()),
                    access_key_id.clone(),
                    sec,
                );
            }
            if let Some(st) = auth.get("sessionToken").and_then(Value::as_str) {
                push_cred(
                    &mut creds,
                    "bearer_token",
                    Some("aws_session_token".into()),
                    access_key_id,
                    st,
                );
            }
        }
        "digest" | "ntlm" | "hawk" | "asap" => {
            let user = auth
                .get("username")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            for field in ["password", "key", "privateKey"] {
                if let Some(val) = auth.get(field).and_then(Value::as_str) {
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
            for (k, v) in auth {
                if k == "type" {
                    continue;
                }
                if let Some(s) = v.as_str()
                    && (is_sensitive_key_name(k) || looks_like_secret_value(s))
                {
                    push_cred(&mut creds, "auth_header", Some(k.clone()), None, s);
                }
            }
        }
    }

    (Some(auth_type), creds)
}

fn extract_insomnia_environment(
    obj: &Map<String, Value>,
    is_deleted: bool,
    format: StorageFormat,
    max_records: usize,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    out.check_limit(max_records)?;

    let env_name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Base Environment")
        .to_owned();

    let created_at = obj.get("created").and_then(normalize_timestamp_value);
    let updated_at = obj.get("modified").and_then(normalize_timestamp_value);
    let timestamp = updated_at.clone().or_else(|| created_at.clone());
    let workspace_id = obj
        .get("parentId")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut variable_keys = Vec::new();
    let mut creds = Vec::new();

    if let Some(data) = obj.get("data").and_then(Value::as_object) {
        flatten_env_data(
            data,
            "",
            0,
            &env_name,
            format,
            timestamp.as_deref(),
            &mut variable_keys,
            &mut creds,
            &mut out.warnings,
        );
    }

    let has_credentials = !creds.is_empty();
    out.requests.push(ExtractedRequest {
        client: ApiClient::Insomnia,
        storage_format: format,
        record_kind: "environment",
        name: Some(env_name),
        method: None,
        url: None,
        url_host: None,
        header_names: Vec::new(),
        auth_type: None,
        has_credentials,
        timestamp,
        created_at,
        updated_at,
        collection_name: None,
        folder_path: None,
        workspace_id,
        description: None,
        variable_keys,
        is_deleted,
    });

    for c in creds {
        out.check_limit(max_records)?;
        out.credentials.push(c);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn flatten_env_data(
    map: &Map<String, Value>,
    prefix: &str,
    depth: usize,
    env_name: &str,
    format: StorageFormat,
    timestamp: Option<&str>,
    variable_keys: &mut Vec<String>,
    creds: &mut Vec<ExtractedCredential>,
    warnings: &mut u64,
) {
    if depth > MAX_ENV_DEPTH {
        *warnings = warnings.saturating_add(1);
        return;
    }
    for (k, v) in map {
        let full_key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            Value::Object(nested) => {
                flatten_env_data(
                    nested,
                    &full_key,
                    depth + 1,
                    env_name,
                    format,
                    timestamp,
                    variable_keys,
                    creds,
                    warnings,
                );
            }
            Value::String(s) => {
                variable_keys.push(full_key.clone());
                let trimmed = s.trim();
                if !is_template_placeholder(trimmed)
                    && (is_sensitive_key_name(k)
                        || is_sensitive_key_name(&full_key)
                        || looks_like_secret_value(trimmed))
                {
                    creds.push(ExtractedCredential {
                        client: ApiClient::Insomnia,
                        storage_format: format,
                        credential_kind: "env_secret",
                        target_url: None,
                        target_host: None,
                        key_name: Some(full_key),
                        username: None,
                        secret: Zeroizing::new(trimmed.to_owned()),
                        source_item_name: Some(env_name.to_owned()),
                        environment_name: Some(env_name.to_owned()),
                        timestamp: timestamp.map(str::to_owned),
                    });
                }
            }
            Value::Number(_) | Value::Bool(_) => {
                variable_keys.push(full_key);
            }
            _ => {}
        }
    }
}

fn extract_insomnia_workspace(
    obj: &Map<String, Value>,
    is_deleted: bool,
    format: StorageFormat,
    max_records: usize,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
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
    let workspace_id = obj.get("_id").and_then(Value::as_str).map(str::to_owned);
    let created_at = obj.get("created").and_then(normalize_timestamp_value);
    let updated_at = obj.get("modified").and_then(normalize_timestamp_value);
    let timestamp = updated_at.clone().or_else(|| created_at.clone());

    out.requests.push(ExtractedRequest {
        client: ApiClient::Insomnia,
        storage_format: format,
        record_kind: "workspace",
        name,
        method: None,
        url: None,
        url_host: None,
        header_names: Vec::new(),
        auth_type: None,
        has_credentials: false,
        timestamp,
        created_at,
        updated_at,
        collection_name: None,
        folder_path: None,
        workspace_id,
        description,
        variable_keys: Vec::new(),
        is_deleted,
    });
    Ok(())
}
