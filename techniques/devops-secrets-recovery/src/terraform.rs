//! Offline Terraform state (`terraform.tfstate` / `terraform.tfstate.backup`) secret extractor.
//!
//! Parses Terraform state JSON (`version`, `terraform_version`, `serial`, `lineage`, `outputs`,
//! `resources[]` / v3 `modules[]`) and extracts:
//! - Sensitive outputs (`sensitive: true`)
//! - Resource attributes matching sensitive keys (`password`, `secret_key`, `access_key`, `token`,
//!   `private_key`, `connection_string`, `master_password`, `client_secret`, `api_key`, `sas_token`,
//!   `kubeconfig`) or explicitly listed in Terraform's `sensitive_attributes`
//!
//! All extracted values are emitted as reveal-gated `app.credential` artifacts
//! (`sensitivity: "secret"`, `secret_fields: ["secret"]`, bounded `<= 16 KiB`).

use crate::{
    CredentialClient, CredentialRecord, DecryptionStatus, MAX_SECRET_OUTPUT_BYTES, PluginError,
    check, truncate_utf8_secret,
};
use serde_json::{Map, Value};
use std::{collections::HashSet, sync::atomic::AtomicBool};
use zeroize::Zeroizing;

const MAX_JSON_DEPTH: usize = 32;

const SENSITIVE_KEY_EXACT: &[&str] = &[
    "password",
    "secret_key",
    "access_key",
    "token",
    "private_key",
    "connection_string",
    "master_password",
    "client_secret",
    "api_key",
    "sas_token",
    "kubeconfig",
];

const SENSITIVE_KEY_PATTERNS: &[&str] = &[
    "password",
    "secret_key",
    "secret_access_key",
    "access_key",
    "private_key",
    "connection_string",
    "client_secret",
    "api_key",
    "sas_token",
    "kubeconfig",
    "auth_token",
    "api_token",
    "access_token",
    "refresh_token",
    "session_token",
    "bearer_token",
    "signing_key",
];

const NON_SECRET_SUFFIXES: &[&str] = &[
    "_id",
    "_arn",
    "_length",
    "_version",
    "_enabled",
    "_policy",
    "_type",
    "_name",
    "_path",
    "_file",
    "_hash",
    "_sha256",
    "_md5",
    "_fingerprint",
    "_expiry",
    "_expires",
    "_expires_at",
    "_expiration",
    "_created",
    "_created_at",
    "_updated",
    "_updated_at",
    "_count",
    "_wo",
    "_wo_version",
    "_rotation",
    "_rotation_days",
    "_algorithm",
    "_format",
    "_source",
    "_status",
    "_url",
    "_uri",
    "_endpoint",
    "_header",
    "_mode",
    "_days",
    "_seconds",
    "_hours",
    "_minutes",
    "_ttl",
];

const NON_SECRET_PREFIXES: &[&str] = &[
    "has_",
    "is_",
    "enable_",
    "require_",
    "manage_",
    "skip_",
    "allow_",
    "disable_",
    "use_",
    "rotation_",
    "min_",
    "max_",
    "num_",
];

#[derive(Default)]
pub struct TerraformParseResult {
    pub credentials: Vec<CredentialRecord>,
    pub warnings: u64,
}

struct StateMeta {
    terraform_version: Option<String>,
    serial: Option<u64>,
    lineage: Option<String>,
}

pub fn parse_terraform_state(
    bytes: &[u8],
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<TerraformParseResult, PluginError> {
    check(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    // Verify this looks like a Terraform state document.
    let version = obj.get("version").and_then(Value::as_u64);
    let has_tf_markers = obj.contains_key("terraform_version")
        || obj.contains_key("resources")
        || obj.contains_key("outputs")
        || obj.contains_key("modules")
        || obj.contains_key("lineage");
    if version.is_none() || !has_tf_markers {
        return Err(PluginError::Malformed);
    }

    let meta = StateMeta {
        terraform_version: obj
            .get("terraform_version")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        serial: obj.get("serial").and_then(Value::as_u64),
        lineage: obj
            .get("lineage")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    };

    let mut result = TerraformParseResult::default();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    // 1. Sensitive outputs (`outputs.<name>` with `sensitive: true`)
    if let Some(outputs) = obj.get("outputs").and_then(Value::as_object) {
        extract_outputs(outputs, &meta, max_records, cancelled, &mut seen, &mut result)?;
    }

    // 2. Terraform v4 `resources[]`
    if let Some(resources) = obj.get("resources").and_then(Value::as_array) {
        for resource in resources {
            check(cancelled)?;
            let Some(res_obj) = resource.as_object() else {
                continue;
            };
            extract_v4_resource(
                res_obj,
                &meta,
                max_records,
                cancelled,
                &mut seen,
                &mut result,
            )?;
        }
    }

    // 3. Legacy Terraform v3 `modules[]`
    if let Some(modules) = obj.get("modules").and_then(Value::as_array) {
        for module in modules {
            check(cancelled)?;
            let Some(mod_obj) = module.as_object() else {
                continue;
            };
            if let Some(outputs) = mod_obj.get("outputs").and_then(Value::as_object) {
                extract_outputs(outputs, &meta, max_records, cancelled, &mut seen, &mut result)?;
            }
            if let Some(resources) = mod_obj.get("resources").and_then(Value::as_object) {
                extract_v3_resources(
                    mod_obj,
                    resources,
                    &meta,
                    max_records,
                    cancelled,
                    &mut seen,
                    &mut result,
                )?;
            }
        }
    }

    Ok(result)
}

fn extract_outputs(
    outputs: &Map<String, Value>,
    meta: &StateMeta,
    max_records: usize,
    cancelled: &AtomicBool,
    seen: &mut HashSet<(String, String)>,
    result: &mut TerraformParseResult,
) -> Result<(), PluginError> {
    for (name, entry) in outputs {
        check(cancelled)?;
        let Some(entry_obj) = entry.as_object() else {
            continue;
        };
        let is_sensitive = entry_obj
            .get("sensitive")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !is_sensitive {
            continue;
        }
        let Some(val) = entry_obj.get("value") else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        let secret_raw = value_to_secret_string(val);
        if secret_raw.is_empty() {
            continue;
        }

        let resource_address = format!("output.{name}");
        let attribute_path = format!("outputs.{name}.value");
        if !seen.insert((resource_address.clone(), attribute_path.clone())) {
            continue;
        }
        if result.credentials.len() >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }

        let (bounded, truncated) =
            truncate_utf8_secret(secret_raw.as_str(), MAX_SECRET_OUTPUT_BYTES);
        result.credentials.push(CredentialRecord {
            client: CredentialClient::Terraform,
            decryption_status: DecryptionStatus::Plaintext,
            credential_kind: "terraform_sensitive_output",
            credential_id: None,
            description: None,
            username: None,
            key_name: Some(name.clone()),
            secret: Some(bounded),
            secret_truncated: truncated,
            vault_id: None,
            vault_version: None,
            resource_address: Some(resource_address),
            resource_type: Some("output".into()),
            resource_name: Some(name.clone()),
            provider: None,
            attribute_path: Some(attribute_path),
            terraform_version: meta.terraform_version.clone(),
            state_serial: meta.serial,
            state_lineage: meta.lineage.clone(),
            decryption_method: Some("plaintext"),
        });
    }
    Ok(())
}

struct ResourceContext<'a> {
    address: String,
    resource_type: Option<String>,
    resource_name: Option<String>,
    provider: Option<String>,
    meta: &'a StateMeta,
    explicit_sensitive: HashSet<String>,
}

fn extract_v4_resource(
    res_obj: &Map<String, Value>,
    meta: &StateMeta,
    max_records: usize,
    cancelled: &AtomicBool,
    seen: &mut HashSet<(String, String)>,
    result: &mut TerraformParseResult,
) -> Result<(), PluginError> {
    let module = res_obj.get("module").and_then(Value::as_str);
    let mode = res_obj
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("managed");
    let res_type = res_obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let res_name = res_obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let provider = res_obj
        .get("provider")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let Some(instances) = res_obj.get("instances").and_then(Value::as_array) else {
        return Ok(());
    };

    for instance in instances {
        check(cancelled)?;
        let Some(inst_obj) = instance.as_object() else {
            continue;
        };
        let address = format_resource_address(module, mode, res_type, res_name, inst_obj.get("index_key"));
        let explicit_sensitive = parse_sensitive_attribute_paths(inst_obj.get("sensitive_attributes"));

        let ctx = ResourceContext {
            address,
            resource_type: Some(res_type.to_owned()),
            resource_name: Some(res_name.to_owned()),
            provider: provider.clone(),
            meta,
            explicit_sensitive,
        };

        if let Some(attrs) = inst_obj.get("attributes").and_then(Value::as_object) {
            let username_hint = find_username_hint(attrs);
            walk_attributes_object(
                attrs,
                "",
                username_hint.as_deref(),
                false,
                0,
                &ctx,
                max_records,
                cancelled,
                seen,
                result,
            )?;
        }

        if let Some(flat) = inst_obj.get("attributes_flat").and_then(Value::as_object) {
            let username_hint = find_username_hint(flat);
            walk_attributes_object(
                flat,
                "",
                username_hint.as_deref(),
                false,
                0,
                &ctx,
                max_records,
                cancelled,
                seen,
                result,
            )?;
        }
    }

    Ok(())
}

fn extract_v3_resources(
    mod_obj: &Map<String, Value>,
    resources: &Map<String, Value>,
    meta: &StateMeta,
    max_records: usize,
    cancelled: &AtomicBool,
    seen: &mut HashSet<(String, String)>,
    result: &mut TerraformParseResult,
) -> Result<(), PluginError> {
    let mod_prefix = mod_obj
        .get("path")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| *s != "root")
                .map(|s| format!("module.{s}"))
                .collect::<Vec<_>>()
                .join(".")
        })
        .filter(|s| !s.is_empty());

    for (key, res_val) in resources {
        check(cancelled)?;
        let Some(res_obj) = res_val.as_object() else {
            continue;
        };
        let res_type = res_obj
            .get("type")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let provider = res_obj
            .get("provider")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let address = match &mod_prefix {
            Some(prefix) => format!("{prefix}.{key}"),
            None => key.clone(),
        };
        let res_name = key.split('.').nth(1).map(ToOwned::to_owned);

        let ctx = ResourceContext {
            address,
            resource_type: res_type,
            resource_name: res_name,
            provider,
            meta,
            explicit_sensitive: HashSet::new(),
        };

        if let Some(attrs) = res_obj
            .get("primary")
            .and_then(|p| p.get("attributes"))
            .and_then(Value::as_object)
        {
            let username_hint = find_username_hint(attrs);
            walk_attributes_object(
                attrs,
                "",
                username_hint.as_deref(),
                false,
                0,
                &ctx,
                max_records,
                cancelled,
                seen,
                result,
            )?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_attributes_object(
    obj: &Map<String, Value>,
    prefix: &str,
    parent_username: Option<&str>,
    parent_explicit_sensitive: bool,
    depth: usize,
    ctx: &ResourceContext<'_>,
    max_records: usize,
    cancelled: &AtomicBool,
    seen: &mut HashSet<(String, String)>,
    result: &mut TerraformParseResult,
) -> Result<(), PluginError> {
    if depth >= MAX_JSON_DEPTH {
        return Ok(());
    }
    let local_username = find_username_hint(obj);
    let username = local_username.as_deref().or(parent_username);

    for (key, value) in obj {
        check(cancelled)?;
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        let is_explicit =
            parent_explicit_sensitive || ctx.explicit_sensitive.contains(&path);
        let key_is_sensitive = is_sensitive_attribute_key(key);

        match value {
            Value::String(s) => {
                if !s.is_empty() && (key_is_sensitive || is_explicit) {
                    emit_resource_secret(ctx, &path, key, username, s, max_records, seen, result)?;
                }
            }
            Value::Object(child) => {
                // If an explicitly sensitive map (e.g. `kubernetes_secret.data`) or sensitive key
                // holds key/value pairs, recurse and mark leaves sensitive if explicitly flagged.
                walk_attributes_object(
                    child,
                    &path,
                    username,
                    is_explicit,
                    depth + 1,
                    ctx,
                    max_records,
                    cancelled,
                    seen,
                    result,
                )?;
            }
            Value::Array(arr) => {
                for (idx, item) in arr.iter().enumerate() {
                    check(cancelled)?;
                    let item_path = format!("{path}.{idx}");
                    let item_explicit =
                        is_explicit || ctx.explicit_sensitive.contains(&item_path);
                    match item {
                        Value::Object(child) => {
                            walk_attributes_object(
                                child,
                                &item_path,
                                username,
                                item_explicit,
                                depth + 1,
                                ctx,
                                max_records,
                                cancelled,
                                seen,
                                result,
                            )?;
                        }
                        Value::String(s) if !s.is_empty() && (key_is_sensitive || item_explicit) => {
                            emit_resource_secret(
                                ctx,
                                &item_path,
                                key,
                                username,
                                s,
                                max_records,
                                seen,
                                result,
                            )?;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_resource_secret(
    ctx: &ResourceContext<'_>,
    attribute_path: &str,
    key: &str,
    username: Option<&str>,
    raw_secret: &str,
    max_records: usize,
    seen: &mut HashSet<(String, String)>,
    result: &mut TerraformParseResult,
) -> Result<(), PluginError> {
    if !seen.insert((ctx.address.clone(), attribute_path.to_owned())) {
        return Ok(());
    }
    if result.credentials.len() >= max_records {
        return Err(PluginError::RecordLimit(max_records));
    }

    let (bounded, truncated) = truncate_utf8_secret(raw_secret, MAX_SECRET_OUTPUT_BYTES);
    result.credentials.push(CredentialRecord {
        client: CredentialClient::Terraform,
        decryption_status: DecryptionStatus::Plaintext,
        credential_kind: "terraform_resource_secret",
        credential_id: None,
        description: None,
        username: username.map(ToOwned::to_owned),
        key_name: Some(key.to_owned()),
        secret: Some(bounded),
        secret_truncated: truncated,
        vault_id: None,
        vault_version: None,
        resource_address: Some(ctx.address.clone()),
        resource_type: ctx.resource_type.clone(),
        resource_name: ctx.resource_name.clone(),
        provider: ctx.provider.clone(),
        attribute_path: Some(attribute_path.to_owned()),
        terraform_version: ctx.meta.terraform_version.clone(),
        state_serial: ctx.meta.serial,
        state_lineage: ctx.meta.lineage.clone(),
        decryption_method: Some("plaintext"),
    });
    Ok(())
}

fn find_username_hint(obj: &Map<String, Value>) -> Option<String> {
    for candidate in [
        "username",
        "user",
        "master_username",
        "admin_username",
        "administrator_login",
        "client_id",
        "access_key",
    ] {
        if let Some(s) = obj
            .get(candidate)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 256)
        {
            return Some(s.to_owned());
        }
    }
    None
}

pub fn is_sensitive_attribute_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if SENSITIVE_KEY_EXACT.contains(&lower.as_str()) {
        return true;
    }
    if NON_SECRET_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return false;
    }
    if NON_SECRET_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return false;
    }
    SENSITIVE_KEY_PATTERNS.iter().any(|p| lower.contains(p))
        || lower.ends_with("_token")
        || lower.ends_with("_secret")
}

fn parse_sensitive_attribute_paths(value: Option<&Value>) -> HashSet<String> {
    let mut out = HashSet::new();
    let Some(arr) = value.and_then(Value::as_array) else {
        return out;
    };
    for path_val in arr {
        let Some(steps) = path_val.as_array() else {
            continue;
        };
        let mut parts = Vec::new();
        for step in steps {
            let Some(step_obj) = step.as_object() else {
                continue;
            };
            let kind = step_obj.get("type").and_then(Value::as_str).unwrap_or("");
            match kind {
                "get_attr" => {
                    if let Some(v) = step_obj.get("value").and_then(Value::as_str) {
                        parts.push(v.to_owned());
                    }
                }
                "index" => {
                    if let Some(v) = step_obj.get("value") {
                        if let Some(s) = v.as_str() {
                            parts.push(s.to_owned());
                        } else if let Some(n) = v.as_u64() {
                            parts.push(n.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if !parts.is_empty() {
            out.insert(parts.join("."));
        }
    }
    out
}

fn format_resource_address(
    module: Option<&str>,
    mode: &str,
    res_type: &str,
    res_name: &str,
    index_key: Option<&Value>,
) -> String {
    let mut addr = String::new();
    if let Some(m) = module
        && !m.is_empty()
    {
        addr.push_str(m);
        addr.push('.');
    }
    if mode == "data" {
        addr.push_str("data.");
    }
    addr.push_str(res_type);
    addr.push('.');
    addr.push_str(res_name);
    if let Some(idx) = index_key {
        match idx {
            Value::Number(n) => addr.push_str(&format!("[{n}]")),
            Value::String(s) => addr.push_str(&format!("[\"{s}\"]")),
            _ => {}
        }
    }
    addr
}

fn value_to_secret_string(val: &Value) -> Zeroizing<String> {
    match val {
        Value::String(s) => Zeroizing::new(s.clone()),
        other => Zeroizing::new(serde_json::to_string(other).unwrap_or_default()),
    }
}
