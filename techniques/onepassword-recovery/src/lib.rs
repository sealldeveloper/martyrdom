//! Opt-in, bounded offline 1Password OPVault (`profile.js` + `band_*.js` + `folders.js`)
//! authenticated decryption and `.1pux` export parsing for Martyrdom.

pub mod crypto;
pub mod onepux;
pub mod opvault;

use crate::{
    crypto::{CryptoError, derive_profile_keys, unwrap_profile_key},
    onepux::{OnePuxError, parse_onepux_archive},
    opvault::{
        OpvaultError, ProfileJs, decrypt_band_item, parse_band_js, parse_folders_js,
        parse_profile_js,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const PLUGIN_ID: &str = "org.martyrdom.password.onepassword-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_OPVAULT_FILE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_1PUX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_TOTAL_OPVAULT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_COMPANIONS: usize = 64;
pub const MAX_FIELD_BYTES: usize = (isize::MAX - 1) as usize;
pub const MAX_TOTAL_FIELD_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_ENTRIES: u64 = (i64::MAX - 1) as u64;

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub recovered: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(a);
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub struct RecoveryConfig {
    password: Option<Zeroizing<String>>,
    pub max_input_bytes: u64,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            password: None,
            max_input_bytes: MAX_1PUX_INPUT_BYTES,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let obj = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["onepasswordPassword", "maxInputBytes"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let password = obj
            .get("onepasswordPassword")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let max_input_bytes = obj
            .get("maxInputBytes")
            .map_or(Ok(MAX_1PUX_INPUT_BYTES), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_1PUX_INPUT_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            password,
            max_input_bytes,
        })
    }

    pub fn password(&self) -> Option<&str> {
        self.password.as_deref().map(String::as_str)
    }
}

#[derive(Debug, Clone)]
pub struct ConcealedField {
    pub section: Option<String>,
    pub label: String,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub value: String,
}

impl Drop for ConcealedField {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Debug)]
pub struct RecoveredEntry {
    pub vault_format: &'static str,
    pub decryption_state: &'static str,
    pub authentication_verified: bool,
    pub profile_name: Option<String>,
    pub profile_uuid: Option<String>,
    pub iterations: Option<u64>,
    pub account_name: Option<String>,
    pub vault_name: Option<String>,
    pub vault_uuid: Option<String>,
    pub folder_name: Option<String>,
    pub folder_uuid: Option<String>,
    pub band_file: Option<String>,
    pub item_uuid: Option<String>,
    pub category_code: Option<String>,
    pub category_name: Option<String>,
    pub title: Option<String>,
    pub subtitle: Option<String>,
    pub url: Option<String>,
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
    pub totp: Option<String>,
    pub concealed_fields: Vec<ConcealedField>,
    pub tags: Vec<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub trashed: Option<bool>,
    pub item_state: Option<String>,
}

impl Drop for RecoveredEntry {
    fn drop(&mut self) {
        if let Some(pw) = self.password.as_mut() {
            pw.zeroize();
        }
        if let Some(notes) = self.notes.as_mut() {
            notes.zeroize();
        }
        if let Some(totp) = self.totp.as_mut() {
            totp.zeroize();
        }
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral 1Password recovery configuration")]
    InvalidConfig,
    #[error("invalid 1Password input or companion source context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular non-symlink file")]
    InputLimit,
    #[error("1Password vault or export is malformed or unsupported")]
    Malformed,
    #[error("OPVault PBKDF2 iteration count exceeds safe recovery bounds")]
    WorkFactorLimit,
    #[error("authenticated OPVault decryption failed")]
    DecryptionFailed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure")]
    Io(#[from] std::io::Error),
    #[error("JSON processing failed")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_VAULT",
            Self::WorkFactorLimit => "WORK_FACTOR_LIMIT",
            Self::DecryptionFailed => "DECRYPTION_FAILED",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    OpVault,
    OnePux,
}

/// Main entry point for recovering a staged OPVault `profile.js` or `.1pux` export.
pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let (source_display, normalized_source) = resolve_source_path(input)?;
    let kind = classify_input(&source_display, &input.staged_path)?;

    match kind {
        InputKind::OpVault => recover_opvault(
            input,
            config,
            &source_display,
            normalized_source.as_deref(),
            &cancelled,
            sink,
        ),
        InputKind::OnePux => {
            if !input.companions.is_empty() {
                return Err(PluginError::InvalidContext);
            }
            recover_onepux(input, config, &source_display, &cancelled, sink)
        }
    }
}

fn recover_opvault(
    input: &InputMessage,
    config: &RecoveryConfig,
    source_display: &str,
    normalized_source: Option<&str>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let file_limit = config.max_input_bytes.min(MAX_OPVAULT_FILE_BYTES);
    let profile_bytes = read_bounded_regular(&input.staged_path, file_limit)?;
    let mut total_bytes_read = profile_bytes.len() as u64;
    let profile_sha256 = sha256_hex(&profile_bytes);
    check(cancelled)?;

    let profile = parse_profile_js(&profile_bytes).map_err(map_opvault_error)?;

    let Some(password) = config.password() else {
        let artifact = build_opvault_state_artifact(
            &profile,
            "secret_required",
            source_display,
            &input.input_id,
            &profile_sha256,
            "offline 1Password OPVault inspection (password required)",
        );
        sink.artifact(artifact)?;
        sink.progress(
            total_bytes_read,
            Some(total_bytes_read),
            "1Password OPVault detected (password required)",
        )?;
        return Ok(ParseStats {
            artifacts: 1,
            warnings: 0,
            bytes_read: total_bytes_read,
            recovered: 0,
            cancelled: false,
        });
    };

    let salt = profile.decoded_salt().map_err(map_opvault_error)?;
    check(cancelled)?;
    let derived = derive_profile_keys(password, &salt, profile.iterations).map_err(|e| match e {
        CryptoError::WorkFactorLimit => PluginError::WorkFactorLimit,
        CryptoError::AuthenticationFailed => PluginError::DecryptionFailed,
        CryptoError::Malformed => PluginError::Malformed,
    })?;
    check(cancelled)?;

    let master_keys = match unwrap_profile_key(&profile.master_key, &derived) {
        Ok(k) => k,
        Err(CryptoError::AuthenticationFailed) => {
            emit_decryption_failed(
                &profile,
                source_display,
                &input.input_id,
                &profile_sha256,
                sink,
            )?;
            return Err(PluginError::DecryptionFailed);
        }
        Err(_) => return Err(PluginError::Malformed),
    };

    let overview_keys = match unwrap_profile_key(&profile.overview_key, &derived) {
        Ok(k) => k,
        Err(CryptoError::AuthenticationFailed) => {
            emit_decryption_failed(
                &profile,
                source_display,
                &input.input_id,
                &profile_sha256,
                sink,
            )?;
            return Err(PluginError::DecryptionFailed);
        }
        Err(_) => return Err(PluginError::Malformed),
    };

    check(cancelled)?;

    // Validate companion band_*.js and folders.js strictly before reading.
    let companions = validate_opvault_companions(
        input,
        normalized_source,
        file_limit,
        &mut total_bytes_read,
    )?;

    let mut folders = BTreeMap::new();
    if let Some(folders_path) = companions.folders_path.as_deref() {
        check(cancelled)?;
        let folders_bytes = read_bounded_regular(folders_path, file_limit)?;
        folders = parse_folders_js(&folders_bytes, &overview_keys).map_err(map_opvault_error)?;
    }

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    let mut total_field_bytes = 0u64;

    for (band_name, band_path) in &companions.band_files {
        check(cancelled)?;
        let band_bytes = read_bounded_regular(band_path, file_limit)?;
        let items = parse_band_js(&band_bytes).map_err(map_opvault_error)?;

        for (map_uuid, item) in &items {
            check(cancelled)?;
            if emitted >= MAX_ENTRIES {
                return Err(PluginError::OutputLimit(MAX_TOTAL_FIELD_BYTES));
            }
            let entry = decrypt_band_item(
                map_uuid,
                item,
                &master_keys,
                &overview_keys,
                &folders,
                &profile,
                band_name,
            )
            .map_err(map_opvault_error)?;

            let provenance = Provenance {
                source: source_display.to_owned(),
                input_id: input.input_id.clone(),
                operation: "authenticated offline 1Password OPVault decryption".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: profile_sha256.clone(),
            };
            let (artifact, has_secrets) =
                entry_into_artifact(entry, provenance, &mut total_field_bytes)?;
            if has_secrets {
                recovered += 1;
            }
            sink.artifact(artifact)?;
            emitted += 1;
        }
    }

    sink.progress(
        total_bytes_read,
        Some(total_bytes_read),
        "1Password OPVault decryption complete",
    )?;
    Ok(ParseStats {
        artifacts: emitted,
        warnings: 0,
        bytes_read: total_bytes_read,
        recovered,
        cancelled: false,
    })
}

fn emit_decryption_failed(
    profile: &ProfileJs,
    source_display: &str,
    input_id: &str,
    sha256: &str,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let artifact = build_opvault_state_artifact(
        profile,
        "decryption_failed",
        source_display,
        input_id,
        sha256,
        "offline 1Password OPVault decryption failed",
    );
    sink.artifact(artifact)
}

fn build_opvault_state_artifact(
    profile: &ProfileJs,
    decryption_state: &'static str,
    source: &str,
    input_id: &str,
    sha256: &str,
    operation: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("vault_format".into(), json!("opvault"));
    attributes.insert("decryption_state".into(), json!(decryption_state));
    attributes.insert("authentication_verified".into(), json!(false));
    if let Some(name) = profile.profile_name.as_deref().filter(|s| !s.is_empty()) {
        attributes.insert("profile_name".into(), json!(name));
    }
    if let Some(uuid) = profile.uuid.as_deref().filter(|s| !s.is_empty()) {
        attributes.insert("profile_uuid".into(), json!(uuid));
    }
    attributes.insert("iterations".into(), json!(profile.iterations));
    let created_at = profile.created_at.and_then(format_unix_rfc3339);
    let updated_at = profile.updated_at.and_then(format_unix_rfc3339);
    if let Some(ts) = created_at.as_ref() {
        attributes.insert("created_at".into(), json!(ts));
    }
    if let Some(ts) = updated_at.as_ref() {
        attributes.insert("updated_at".into(), json!(ts));
    }
    attributes.insert("secret_fields".into(), json!([]));

    Artifact {
        artifact_type: "vault.entry".into(),
        category: "credential-access".into(),
        timestamp: updated_at.or(created_at),
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "private".into(),
    }
}

fn recover_onepux(
    input: &InputMessage,
    config: &RecoveryConfig,
    source_display: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let mut file = open_regular(&input.staged_path, config.max_input_bytes)?;
    let (sha256, bytes_read) = hash_regular_file(&mut file, config.max_input_bytes, cancelled)?;
    file.seek(SeekFrom::Start(0))?;
    check(cancelled)?;

    let entries = parse_onepux_archive(file, cancelled).map_err(|e| match e {
        OnePuxError::Limit => PluginError::InputLimit,
        OnePuxError::UnsafePath => PluginError::InvalidContext,
        OnePuxError::Malformed => PluginError::Malformed,
        OnePuxError::Cancelled => PluginError::Cancelled,
    })?;

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    let mut total_field_bytes = 0u64;

    for entry in entries {
        check(cancelled)?;
        if emitted >= MAX_ENTRIES {
            return Err(PluginError::OutputLimit(MAX_TOTAL_FIELD_BYTES));
        }
        let provenance = Provenance {
            source: source_display.to_owned(),
            input_id: input.input_id.clone(),
            operation: "offline 1Password 1PUX export parsing".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.clone(),
        };
        let (artifact, has_secrets) =
            entry_into_artifact(entry, provenance, &mut total_field_bytes)?;
        if has_secrets {
            recovered += 1;
        }
        sink.artifact(artifact)?;
        emitted += 1;
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "1Password 1PUX export parsing complete",
    )?;
    Ok(ParseStats {
        artifacts: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

fn entry_into_artifact(
    entry: RecoveredEntry,
    provenance: Provenance,
    total_field_bytes: &mut u64,
) -> Result<(Artifact, bool), PluginError> {
    let mut attributes = Map::new();
    attributes.insert("vault_format".into(), json!(entry.vault_format));
    attributes.insert("decryption_state".into(), json!(entry.decryption_state));
    attributes.insert(
        "authentication_verified".into(),
        json!(entry.authentication_verified),
    );

    insert_bounded_opt(&mut attributes, "profile_name", entry.profile_name.as_deref(), 4096, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "profile_uuid", entry.profile_uuid.as_deref(), 256, total_field_bytes)?;
    if let Some(iters) = entry.iterations {
        attributes.insert("iterations".into(), json!(iters));
    }
    insert_bounded_opt(&mut attributes, "account_name", entry.account_name.as_deref(), 4096, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "vault_name", entry.vault_name.as_deref(), 4096, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "vault_uuid", entry.vault_uuid.as_deref(), 256, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "folder_name", entry.folder_name.as_deref(), 4096, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "folder_uuid", entry.folder_uuid.as_deref(), 256, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "band_file", entry.band_file.as_deref(), 256, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "item_uuid", entry.item_uuid.as_deref(), 256, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "category_code", entry.category_code.as_deref(), 64, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "category_name", entry.category_name.as_deref(), 128, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "title", entry.title.as_deref(), MAX_FIELD_BYTES, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "subtitle", entry.subtitle.as_deref(), MAX_FIELD_BYTES, total_field_bytes)?;
    insert_bounded_opt(&mut attributes, "url", entry.url.as_deref(), MAX_FIELD_BYTES, total_field_bytes)?;
    if !entry.urls.is_empty() {
        let mut bounded_urls = Vec::with_capacity(entry.urls.len().min(256));
        for u in entry.urls.iter().take(256) {
            account_field_bytes(u.len(), MAX_FIELD_BYTES, total_field_bytes)?;
            bounded_urls.push(Value::String(u.clone()));
        }
        attributes.insert("urls".into(), Value::Array(bounded_urls));
    }
    insert_bounded_opt(&mut attributes, "username", entry.username.as_deref(), MAX_FIELD_BYTES, total_field_bytes)?;

    let mut secret_fields: Vec<&'static str> = Vec::new();
    if let Some(pw) = entry.password.as_deref() {
        account_field_bytes(pw.len(), MAX_FIELD_BYTES, total_field_bytes)?;
        attributes.insert("password".into(), Value::String(pw.to_owned()));
        secret_fields.push("password");
    }
    if let Some(notes) = entry.notes.as_deref() {
        account_field_bytes(notes.len(), MAX_FIELD_BYTES, total_field_bytes)?;
        attributes.insert("notes".into(), Value::String(notes.to_owned()));
        secret_fields.push("notes");
    }
    if let Some(totp) = entry.totp.as_deref() {
        account_field_bytes(totp.len(), MAX_FIELD_BYTES, total_field_bytes)?;
        attributes.insert("totp".into(), Value::String(totp.to_owned()));
        secret_fields.push("totp");
    }
    if !entry.concealed_fields.is_empty() {
        let mut concealed_arr = Vec::with_capacity(entry.concealed_fields.len().min(512));
        for cf in entry.concealed_fields.iter().take(512) {
            account_field_bytes(cf.value.len(), MAX_FIELD_BYTES, total_field_bytes)?;
            let mut obj = Map::new();
            if let Some(sec) = cf.section.as_deref() {
                account_field_bytes(sec.len(), 4096, total_field_bytes)?;
                obj.insert("section".into(), Value::String(sec.to_owned()));
            }
            account_field_bytes(cf.label.len(), 4096, total_field_bytes)?;
            obj.insert("label".into(), Value::String(cf.label.clone()));
            if let Some(name) = cf.name.as_deref() {
                account_field_bytes(name.len(), 4096, total_field_bytes)?;
                obj.insert("name".into(), Value::String(name.to_owned()));
            }
            if let Some(kind) = cf.kind.as_deref() {
                account_field_bytes(kind.len(), 128, total_field_bytes)?;
                obj.insert("kind".into(), Value::String(kind.to_owned()));
            }
            obj.insert("value".into(), Value::String(cf.value.clone()));
            concealed_arr.push(Value::Object(obj));
        }
        attributes.insert("concealed_fields".into(), Value::Array(concealed_arr));
        secret_fields.push("concealed_fields");
    }

    if !entry.tags.is_empty() {
        let mut bounded_tags = Vec::with_capacity(entry.tags.len().min(1024));
        for t in entry.tags.iter().take(1024) {
            account_field_bytes(t.len(), 4096, total_field_bytes)?;
            bounded_tags.push(Value::String(t.clone()));
        }
        attributes.insert("tags".into(), Value::Array(bounded_tags));
    }
    if let Some(ts) = entry.created_at.as_ref() {
        attributes.insert("created_at".into(), Value::String(ts.clone()));
    }
    if let Some(ts) = entry.updated_at.as_ref() {
        attributes.insert("updated_at".into(), Value::String(ts.clone()));
    }
    if let Some(trashed) = entry.trashed {
        attributes.insert("trashed".into(), Value::Bool(trashed));
    }
    if let Some(state) = entry.item_state.as_deref() {
        attributes.insert("item_state".into(), Value::String(state.to_owned()));
    }

    let has_secrets = !secret_fields.is_empty();
    let sensitivity = if has_secrets { "secret" } else { "private" };
    attributes.insert("secret_fields".into(), json!(secret_fields));

    let timestamp = entry.updated_at.clone().or_else(|| entry.created_at.clone());
    Ok((
        Artifact {
            artifact_type: "vault.entry".into(),
            category: "credential-access".into(),
            timestamp,
            attributes,
            provenance,
            sensitivity: sensitivity.into(),
        },
        has_secrets,
    ))
}

fn account_field_bytes(
    len: usize,
    max_single: usize,
    total_field_bytes: &mut u64,
) -> Result<(), PluginError> {
    if len > max_single {
        return Err(PluginError::OutputLimit(MAX_TOTAL_FIELD_BYTES));
    }
    *total_field_bytes = total_field_bytes
        .checked_add(len as u64)
        .ok_or(PluginError::OutputLimit(MAX_TOTAL_FIELD_BYTES))?;
    if *total_field_bytes > MAX_TOTAL_FIELD_BYTES {
        return Err(PluginError::OutputLimit(MAX_TOTAL_FIELD_BYTES));
    }
    Ok(())
}

fn insert_bounded_opt(
    map: &mut Map<String, Value>,
    key: &str,
    value: Option<&str>,
    max_single: usize,
    total_field_bytes: &mut u64,
) -> Result<(), PluginError> {
    let Some(val) = value else {
        return Ok(());
    };
    account_field_bytes(val.len(), max_single, total_field_bytes)?;
    map.insert(key.into(), Value::String(val.to_owned()));
    Ok(())
}

struct ValidatedOpvaultCompanions {
    folders_path: Option<PathBuf>,
    band_files: Vec<(String, PathBuf)>,
}

fn validate_opvault_companions(
    input: &InputMessage,
    normalized_source: Option<&str>,
    file_limit: u64,
    total_bytes: &mut u64,
) -> Result<ValidatedOpvaultCompanions, PluginError> {
    if input.companions.len() > MAX_COMPANIONS {
        return Err(PluginError::InputLimit);
    }

    let staged_dir = input
        .staged_path
        .parent()
        .ok_or(PluginError::InvalidContext)?;
    let companion_sources = input.metadata.get("companion_source_paths");

    if input.companions.is_empty() {
        if let Some(val) = companion_sources {
            let empty = val.as_object().is_some_and(Map::is_empty)
                || val.as_array().is_some_and(Vec::is_empty);
            if !empty {
                return Err(PluginError::InvalidContext);
            }
        }
        return Ok(ValidatedOpvaultCompanions {
            folders_path: None,
            band_files: Vec::new(),
        });
    }

    let primary_parent = normalized_source.and_then(parent_dir_normalized);

    let mut seen_names = BTreeSet::new();
    let mut folders_path = None;
    let mut band_files = Vec::new();

    for (index, comp_path) in input.companions.iter().enumerate() {
        // Companion must be in the exact same staging directory as profile.js.
        if comp_path.parent() != Some(staged_dir) {
            return Err(PluginError::InvalidContext);
        }
        let name = comp_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(PluginError::InvalidContext)?;
        let lower = name.to_ascii_lowercase();
        if lower == "profile.js" || !seen_names.insert(lower.clone()) {
            return Err(PluginError::InvalidContext);
        }

        // Verify companion is a regular non-symlink file within size bounds.
        let file = open_regular(comp_path, file_limit)?;
        let comp_len = file.metadata()?.len();
        drop(file);

        *total_bytes = total_bytes
            .checked_add(comp_len)
            .ok_or(PluginError::InputLimit)?;
        if *total_bytes > MAX_TOTAL_OPVAULT_BYTES {
            return Err(PluginError::InputLimit);
        }

        // If companion_source_paths metadata is present, enforce same-directory provenance.
        if let Some(sources) = companion_sources {
            let raw_source = lookup_companion_source(sources, comp_path, name, index)
                .ok_or(PluginError::InvalidContext)?;
            let norm_comp = normalize_safe_source_path(raw_source)?;
            let comp_basename = norm_comp.rsplit('/').next().unwrap_or("");
            if !comp_basename.eq_ignore_ascii_case(name) {
                return Err(PluginError::InvalidContext);
            }
            if let Some(expected_parent) = primary_parent {
                let comp_parent =
                    parent_dir_normalized(&norm_comp).ok_or(PluginError::InvalidContext)?;
                if !comp_parent.eq_ignore_ascii_case(expected_parent) {
                    return Err(PluginError::InvalidContext);
                }
            }
        }

        if lower == "folders.js" {
            folders_path = Some(comp_path.clone());
        } else if is_band_filename(&lower) {
            band_files.push((name.to_owned(), comp_path.clone()));
        }
    }

    band_files.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));

    Ok(ValidatedOpvaultCompanions {
        folders_path,
        band_files,
    })
}

fn is_band_filename(lower: &str) -> bool {
    let Some(rest) = lower.strip_prefix("band_") else {
        return false;
    };
    let Some(hex_part) = rest.strip_suffix(".js") else {
        return false;
    };
    (1..=4).contains(&hex_part.len()) && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn lookup_companion_source<'a>(
    sources: &'a Value,
    comp_path: &Path,
    filename: &str,
    index: usize,
) -> Option<&'a str> {
    if let Some(arr) = sources.as_array() {
        return arr.get(index).and_then(Value::as_str);
    }
    if let Some(obj) = sources.as_object() {
        if let Some(v) = obj.get(filename).and_then(Value::as_str) {
            return Some(v);
        }
        if let Some(full) = comp_path.to_str()
            && let Some(v) = obj.get(full).and_then(Value::as_str)
        {
            return Some(v);
        }
        // Case-insensitive filename match
        for (k, v) in obj {
            if k.eq_ignore_ascii_case(filename) {
                return v.as_str();
            }
        }
    }
    None
}

fn resolve_source_path(input: &InputMessage) -> Result<(String, Option<String>), PluginError> {
    if let Some(val) = input.metadata.get("source_path") {
        let raw = val.as_str().ok_or(PluginError::InvalidContext)?;
        let normalized = normalize_safe_source_path(raw)?;
        return Ok((raw.to_owned(), Some(normalized)));
    }
    let fallback = input
        .staged_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && s.len() <= 255 && !s.chars().any(char::is_control))
        .ok_or(PluginError::InvalidContext)?;
    Ok((fallback.to_owned(), None))
}

fn normalize_safe_source_path(raw: &str) -> Result<String, PluginError> {
    if raw.is_empty() || raw.len() > 4096 || raw.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let replaced = raw.replace('\\', "/");
    for seg in replaced.split('/') {
        if seg == ".." {
            return Err(PluginError::InvalidContext);
        }
    }
    Ok(replaced)
}

fn parent_dir_normalized(normalized: &str) -> Option<&str> {
    let trimmed = normalized.trim_end_matches('/');
    let (parent, _) = trimmed.rsplit_once('/')?;
    Some(parent)
}

fn classify_input(source_display: &str, staged_path: &Path) -> Result<InputKind, PluginError> {
    let source_basename = source_display
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let staged_basename = staged_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if source_basename == "profile.js" || staged_basename == "profile.js" {
        return Ok(InputKind::OpVault);
    }
    if source_basename.ends_with(".1pux") || staged_basename.ends_with(".1pux") {
        return Ok(InputKind::OnePux);
    }
    Err(PluginError::InvalidContext)
}

fn map_opvault_error(err: OpvaultError) -> PluginError {
    match err {
        OpvaultError::WorkFactorLimit => PluginError::WorkFactorLimit,
        OpvaultError::AuthenticationFailed => PluginError::DecryptionFailed,
        OpvaultError::Malformed => PluginError::Malformed,
        OpvaultError::OutputLimit => PluginError::OutputLimit(MAX_TOTAL_FIELD_BYTES),
    }
}

fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hash_regular_file(
    file: &mut File,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(String, u64), PluginError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > max_bytes {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok((out, total))
}

fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let mut file = open_regular(path, max_bytes)?;
    let mut buf = Zeroizing::new(Vec::new());
    let mut limited = (&mut file).take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

#[cfg(unix)]
pub fn open_regular(path: &Path, max_bytes: u64) -> Result<File, PluginError> {
    use std::os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    };
    let before = std::fs::symlink_metadata(path).map_err(|_| PluginError::InputLimit)?;
    if before.file_type().is_symlink() || !before.is_file() || before.len() == 0 {
        return Err(PluginError::InputLimit);
    }
    if before.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| PluginError::InputLimit)?;
    let after = file.metadata()?;
    if !after.is_file()
        || after.len() != before.len()
        || after.dev() != before.dev()
        || after.ino() != before.ino()
    {
        return Err(PluginError::InputLimit);
    }
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(file)
}

#[cfg(not(unix))]
pub fn open_regular(path: &Path, max_bytes: u64) -> Result<File, PluginError> {
    let before = std::fs::symlink_metadata(path).map_err(|_| PluginError::InputLimit)?;
    if before.file_type().is_symlink() || !before.is_file() || before.len() == 0 {
        return Err(PluginError::InputLimit);
    }
    if before.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let after = file.metadata()?;
    if !after.is_file() || after.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    Ok(file)
}

/// Format Unix epoch seconds into RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_rfc3339(epoch_secs: i64) -> Option<String> {
    const MIN_EPOCH: i64 = -62_135_596_800; // 0001-01-01T00:00:00Z
    const MAX_EPOCH: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    if !(MIN_EPOCH..=MAX_EPOCH).contains(&epoch_secs) {
        return None;
    }
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    Some(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Map 1Password 3-digit category codes to human-readable names.
pub fn map_category_code(code: &str) -> &'static str {
    match code {
        "001" => "login",
        "002" => "credit_card",
        "003" => "secure_note",
        "004" => "identity",
        "005" => "password",
        "006" => "document",
        "100" => "software_license",
        "101" => "bank_account",
        "102" => "database",
        "103" => "driver_license",
        "104" => "outdoor_license",
        "105" => "membership",
        "106" => "passport",
        "107" => "reward_program",
        "108" => "social_security_number",
        "109" => "wireless_router",
        "110" => "server",
        "111" => "email_account",
        "112" => "api_credential",
        "113" => "medical_record",
        "114" => "ssh_key",
        "115" => "crypto_wallet",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc3339_timestamps_accurately() {
        assert_eq!(
            format_unix_rfc3339(0).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(
            format_unix_rfc3339(1_614_298_956).as_deref(),
            Some("2021-02-26T00:22:36Z")
        );
        assert_eq!(
            format_unix_rfc3339(1_709_164_800).as_deref(),
            Some("2024-02-29T00:00:00Z")
        );
        assert_eq!(format_unix_rfc3339(i64::MAX), None);
    }

    #[test]
    fn config_rejects_invalid_and_unknown_fields() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({"onepasswordPassword": "valid-pass"})).is_ok()
        );
        assert!(RecoveryConfig::from_json(&json!({"onepasswordPassword": ""})).is_err());
        assert!(RecoveryConfig::from_json(&json!({"onepasswordPassword": "a\0b"})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({"onepasswordPassword": "x".repeat(1025)})).is_err()
        );
        assert!(RecoveryConfig::from_json(&json!({"unknownKey": true})).is_err());
        assert!(RecoveryConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({"maxInputBytes": MAX_1PUX_INPUT_BYTES + 1})).is_err()
        );
    }

    #[test]
    fn band_filename_classifier() {
        assert!(is_band_filename("band_0.js"));
        assert!(is_band_filename("band_f.js"));
        assert!(is_band_filename("band_1a.js"));
        assert!(!is_band_filename("band_.js"));
        assert!(!is_band_filename("band_z.js"));
        assert!(!is_band_filename("band_../0.js"));
        assert!(!is_band_filename("profile.js"));
    }
}
