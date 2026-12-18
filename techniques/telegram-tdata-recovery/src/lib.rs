//! Opt-in, bounded, offline Telegram Desktop `tdata` decryption and forensic recovery.
//!
//! Decrypts and parses `key_datas` alongside validated same-`tdata` companion TDF files:
//! - Account key files (`D877F783D5D3EF8Cs`, `A7FDF864FBC10B77s`, ...)
//! - Account map files (`<16hex>/map0`, `map1`, `maps`)
//! - Application settings files (`settings0`, `settings1`, `settingss`)

pub mod crypto;
pub mod parsers;

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::Read,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    crypto::{CryptoError, KdfVariant, LOCAL_KEY_LEN, decrypt_local, derive_passcode_key, is_hex16},
    parsers::{
        ParseError, ParsedAccountKey, ParsedMapFile, ParsedSettingsFile, parse_account_key_file,
        parse_key_datas_info, parse_key_datas_tdf, parse_map_file, parse_settings_file,
    },
};

pub const PLUGIN_ID: &str = "org.martyrdom.chat.telegram-tdata-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_TOTAL_STAGED_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_COMPANIONS: usize = 256;
pub const MAX_PASSCODE_BYTES: usize = 1024;
const MAX_SOURCE_PATH_CHARS: usize = 4096;
const MAX_ROOT_RELATIVE_DEPTH: usize = 3;

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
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
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str)
    -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

/// Ephemeral worker configuration. Passcode is zeroized on drop and never reflected in errors.
pub struct RecoveryConfig {
    passcode: Option<Zeroizing<String>>,
    pub recover_auth_keys: bool,
    pub max_input_bytes: u64,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            passcode: None,
            recover_auth_keys: false,
            max_input_bytes: MAX_INPUT_BYTES,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "telegramPasscode",
            "telegramRecoverAuthKeys",
            "maxInputBytes",
        ];
        if obj.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let passcode = match obj.get("telegramPasscode") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                if s.len() > MAX_PASSCODE_BYTES || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                if s.is_empty() {
                    None
                } else {
                    Some(Zeroizing::new(s.to_owned()))
                }
            }
            Some(_) => return Err(PluginError::InvalidConfig),
        };

        let recover_auth_keys = match obj.get("telegramRecoverAuthKeys") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(PluginError::InvalidConfig),
        };

        let max_input_bytes = match obj.get("maxInputBytes") {
            None | Some(Value::Null) => MAX_INPUT_BYTES,
            Some(v) => v
                .as_u64()
                .filter(|&n| n > 0 && n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)?,
        };

        Ok(Self {
            passcode,
            recover_auth_keys,
            max_input_bytes,
        })
    }

    pub fn passcode(&self) -> Option<&str> {
        self.passcode.as_deref().map(String::as_str)
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral Telegram tdata recovery configuration")]
    InvalidConfig,
    #[error("invalid Telegram tdata path or companion context")]
    InvalidContext,
    #[error("input or companion set exceeds bounded limits")]
    InputLimit,
    #[error("TDF container is malformed or failed MD5 integrity verification")]
    MalformedTdf,
    #[error("decrypted key_datas payload is malformed")]
    MalformedKeyDatas,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::MalformedTdf => "MALFORMED_TDF",
            Self::MalformedKeyDatas => "MALFORMED_KEY_DATAS",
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompanionKind {
    AccountKey { data_name: String, rel_path: String },
    AccountMap { data_name: String, rel_path: String },
    Settings { rel_path: String, priority: u8 },
}

#[derive(Debug, Clone)]
struct ValidatedCompanion {
    staged_path: PathBuf,
    kind: CompanionKind,
}

struct ValidatedContext {
    source_path: String,
    tdata_root: String,
    companions: Vec<ValidatedCompanion>,
}

/// Processes a single staged `key_datas` input and its validated same-`tdata` companions.
pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;

    let ctx = validate_context_and_companions(input, config)?;
    let key_datas_bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let mut bytes_read = key_datas_bytes.len() as u64;
    let key_datas_sha256 = hex::encode(Sha256::digest(&key_datas_bytes));

    let parts = parse_key_datas_tdf(&key_datas_bytes).map_err(map_key_datas_error)?;

    let supplied_passcode = config.passcode();
    let candidate_bytes = supplied_passcode.unwrap_or("").as_bytes();

    let mut unlocked: Option<(Zeroizing<[u8; LOCAL_KEY_LEN]>, KdfVariant)> = None;
    for variant in KdfVariant::ALL {
        check_cancelled(&cancelled)?;
        let passcode_key =
            derive_passcode_key(candidate_bytes, parts.salt, variant).map_err(map_crypto_error)?;
        match decrypt_local(parts.key_encrypted, &passcode_key) {
            Ok(local_key_vec) => {
                if local_key_vec.len() != LOCAL_KEY_LEN {
                    return Err(PluginError::MalformedKeyDatas);
                }
                let mut local_key = Zeroizing::new([0u8; LOCAL_KEY_LEN]);
                local_key.copy_from_slice(&local_key_vec);
                unlocked = Some((local_key, variant));
                break;
            }
            Err(CryptoError::AuthenticationFailed) => continue,
            Err(_) => return Err(PluginError::MalformedKeyDatas),
        }
    }

    let Some((local_key, kdf_variant)) = unlocked else {
        let decryption_state = if supplied_passcode.is_some() {
            "decryption_failed"
        } else {
            "secret_required"
        };
        let mut attributes = Map::new();
        attributes.insert("decryption_state".into(), json!(decryption_state));
        attributes.insert("tdf_version".into(), json!(parts.tdf_version));
        attributes.insert("tdata_root".into(), json!(ctx.tdata_root));
        attributes.insert("passcode_required".into(), json!(true));
        attributes.insert("auth_keys_recovered".into(), json!(false));

        sink.artifact(Artifact {
            artifact_type: "chat.telegram_tdata".into(),
            category: "communication".into(),
            timestamp: None,
            attributes,
            provenance: build_provenance(&ctx.source_path, &input.input_id, &key_datas_sha256),
            sensitivity: "private".into(),
        })?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "Telegram tdata key_datas requires valid passcode",
        )?;
        return Ok(ParseStats {
            artifacts: 1,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    };

    check_cancelled(&cancelled)?;
    let info_plain =
        decrypt_local(parts.info_encrypted, &local_key).map_err(|_| PluginError::MalformedKeyDatas)?;
    let info = parse_key_datas_info(&info_plain).map_err(|_| PluginError::MalformedKeyDatas)?;

    let mut account_records: Vec<(String, String, ParsedAccountKey)> = Vec::new();
    let mut map_records: Vec<ParsedMapFile> = Vec::new();
    let mut settings_candidates: Vec<(u8, String, PathBuf)> = Vec::new();
    let mut companion_warnings: Vec<String> = Vec::new();
    let mut warning_count = 0u64;

    for companion in &ctx.companions {
        check_cancelled(&cancelled)?;
        match &companion.kind {
            CompanionKind::AccountKey {
                data_name,
                rel_path,
            } => {
                let raw = read_bounded(&companion.staged_path, config.max_input_bytes)?;
                bytes_read = bytes_read.saturating_add(raw.len() as u64);
                match parse_account_key_file(&raw, &local_key) {
                    Ok(parsed) => {
                        account_records.push((data_name.clone(), rel_path.clone(), parsed));
                    }
                    Err(_) => {
                        let msg = format!("failed to verify or parse account key file {rel_path}");
                        sink.warning(Warning {
                            code: "COMPANION_PARSE_FAILED".into(),
                            message: msg.clone(),
                        })?;
                        companion_warnings.push(msg);
                        warning_count += 1;
                    }
                }
            }
            CompanionKind::AccountMap {
                data_name,
                rel_path,
            } => {
                let raw = read_bounded(&companion.staged_path, config.max_input_bytes)?;
                bytes_read = bytes_read.saturating_add(raw.len() as u64);
                match parse_map_file(&raw, &local_key, supplied_passcode, data_name, rel_path) {
                    Ok(parsed) => map_records.push(parsed),
                    Err(_) => {
                        let msg = format!("failed to verify or parse map file {rel_path}");
                        sink.warning(Warning {
                            code: "COMPANION_PARSE_FAILED".into(),
                            message: msg.clone(),
                        })?;
                        companion_warnings.push(msg);
                        warning_count += 1;
                    }
                }
            }
            CompanionKind::Settings { rel_path, priority } => {
                settings_candidates.push((*priority, rel_path.clone(), companion.staged_path.clone()));
            }
        }
    }

    settings_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut parsed_settings: Option<ParsedSettingsFile> = None;
    for (_, rel_path, staged_path) in settings_candidates {
        check_cancelled(&cancelled)?;
        let raw = read_bounded(&staged_path, config.max_input_bytes)?;
        bytes_read = bytes_read.saturating_add(raw.len() as u64);
        if parsed_settings.is_some() {
            continue;
        }
        match parse_settings_file(&raw, Some(&local_key), &rel_path) {
            Ok(parsed) => parsed_settings = Some(parsed),
            Err(_) => {
                let msg = format!("failed to verify or parse settings file {rel_path}");
                sink.warning(Warning {
                    code: "COMPANION_PARSE_FAILED".into(),
                    message: msg.clone(),
                })?;
                companion_warnings.push(msg);
                warning_count += 1;
            }
        }
    }

    let mut accounts_json = Vec::with_capacity(account_records.len());
    let mut secret_auth_keys_json: Vec<Value> = Vec::new();
    for (data_name, rel_path, acc) in &account_records {
        let dc_ids: Vec<i32> = acc.dc_keys.iter().map(|k| k.dc_id).collect();
        let fingerprints: Vec<Value> = acc
            .dc_keys
            .iter()
            .map(|k| {
                json!({
                    "dc_id": k.dc_id,
                    "key_sha256": k.key_sha256,
                })
            })
            .collect();
        accounts_json.push(json!({
            "data_name": data_name,
            "source_file": rel_path,
            "tdf_version": acc.tdf_version,
            "block_id": format!("0x{:02x}", acc.block_id),
            "user_id": acc.user_id,
            "main_dc_id": acc.main_dc_id,
            "dc_ids": dc_ids,
            "dc_key_fingerprints": fingerprints,
            "keys_to_destroy_count": acc.keys_to_destroy_count,
        }));

        if config.recover_auth_keys {
            for dc_key in &acc.dc_keys {
                let hex_key = Zeroizing::new(hex::encode(&dc_key.auth_key[..]));
                secret_auth_keys_json.push(json!({
                    "account_data_name": data_name,
                    "user_id": acc.user_id,
                    "dc_id": dc_key.dc_id,
                    "key_sha256": dc_key.key_sha256,
                    "auth_key_hex": hex_key.as_str(),
                }));
            }
        }
    }

    let emit_secrets = config.recover_auth_keys && !secret_auth_keys_json.is_empty();
    let sensitivity = if emit_secrets { "secret" } else { "private" };

    let mut attributes = Map::new();
    attributes.insert("decryption_state".into(), json!("decrypted"));
    attributes.insert("tdf_version".into(), json!(parts.tdf_version));
    attributes.insert("tdata_root".into(), json!(ctx.tdata_root));
    attributes.insert("passcode_required".into(), json!(supplied_passcode.is_some()));
    attributes.insert("auth_keys_recovered".into(), json!(emit_secrets));
    attributes.insert("kdf_method".into(), json!(kdf_variant.as_str()));
    attributes.insert("account_count".into(), json!(info.account_count));
    attributes.insert("account_indices".into(), json!(info.account_indices));
    attributes.insert("account_data_names".into(), json!(info.account_data_names));
    attributes.insert("main_account_index".into(), json!(info.main_account_index));
    attributes.insert("accounts".into(), Value::Array(accounts_json));
    attributes.insert(
        "maps".into(),
        serde_json::to_value(&map_records)?,
    );
    attributes.insert(
        "settings".into(),
        match &parsed_settings {
            Some(s) => serde_json::to_value(s)?,
            None => Value::Null,
        },
    );
    if !companion_warnings.is_empty() {
        attributes.insert("companion_warnings".into(), json!(companion_warnings));
    }
    if emit_secrets {
        attributes.insert("auth_keys".into(), Value::Array(secret_auth_keys_json));
        attributes.insert("secret_fields".into(), json!(["auth_keys"]));
    }

    sink.artifact(Artifact {
        artifact_type: "chat.telegram_tdata".into(),
        category: "communication".into(),
        timestamp: None,
        attributes,
        provenance: build_provenance(&ctx.source_path, &input.input_id, &key_datas_sha256),
        sensitivity: sensitivity.into(),
    })?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Telegram Desktop tdata recovery complete",
    )?;

    Ok(ParseStats {
        artifacts: 1,
        warnings: warning_count,
        bytes_read,
        recovered: 1,
        cancelled: false,
    })
}

fn build_provenance(source: &str, input_id: &str, sha256: &str) -> Provenance {
    Provenance {
        source: source.to_owned(),
        input_id: input_id.to_owned(),
        operation: "offline Telegram Desktop tdata recovery".into(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256: sha256.to_owned(),
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::InvalidContext);
    }
    if meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

fn validate_context_and_companions(
    input: &InputMessage,
    config: &RecoveryConfig,
) -> Result<ValidatedContext, PluginError> {
    let raw_source = extract_source_path(input)?;
    let normalized_source = normalize_path(&raw_source)?;

    let (source_parent, source_basename) = split_parent_basename(&normalized_source);
    if !source_basename.eq_ignore_ascii_case("key_datas") {
        return Err(PluginError::InvalidContext);
    }

    let in_tdata = path_contains_ci(&normalized_source, "/tdata/")
        || normalized_source
            .to_ascii_lowercase()
            .starts_with("tdata/");
    let depth = normalized_source
        .split('/')
        .filter(|segment| !segment.is_empty())
        .count();
    if !in_tdata && depth > MAX_ROOT_RELATIVE_DEPTH {
        return Err(PluginError::InvalidContext);
    }

    let primary_meta = fs::symlink_metadata(&input.staged_path)?;
    if primary_meta.file_type().is_symlink() || !primary_meta.is_file() {
        return Err(PluginError::InvalidContext);
    }
    if primary_meta.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    let staging_dir = input
        .staged_path
        .parent()
        .ok_or(PluginError::InvalidContext)?;

    if input.companions.len() > MAX_COMPANIONS {
        return Err(PluginError::InputLimit);
    }

    let mut total_bytes = primary_meta.len();
    let mut validated_companions = Vec::new();
    let mut seen_rel_paths = BTreeSet::new();

    if !input.companions.is_empty() {
        let companion_sources = input
            .metadata
            .get("companion_source_paths")
            .ok_or(PluginError::InvalidContext)?;

        for (index, companion_path) in input.companions.iter().enumerate() {
            let staged_rel = validate_staged_companion_path(staging_dir, companion_path)?;
            let meta = fs::symlink_metadata(companion_path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PluginError::InvalidContext);
            }
            if meta.len() > config.max_input_bytes {
                return Err(PluginError::InputLimit);
            }
            total_bytes = total_bytes
                .checked_add(meta.len())
                .ok_or(PluginError::InputLimit)?;
            if total_bytes > MAX_TOTAL_STAGED_BYTES {
                return Err(PluginError::InputLimit);
            }

            let raw_companion_source =
                companion_source_path(companion_sources, companion_path, &staged_rel, index)
                    .ok_or(PluginError::InvalidContext)?;
            let norm_companion_source = normalize_path(raw_companion_source)?;
            let rel_inside_tdata =
                relative_to_tdata_root(&norm_companion_source, source_parent)
                    .ok_or(PluginError::InvalidContext)?;

            let dedup_key = rel_inside_tdata.to_ascii_lowercase();
            if !seen_rel_paths.insert(dedup_key) {
                return Err(PluginError::InvalidContext);
            }

            if let Some(kind) = classify_tdata_companion(&rel_inside_tdata) {
                validated_companions.push(ValidatedCompanion {
                    staged_path: companion_path.clone(),
                    kind,
                });
            }
        }
    }

    validated_companions.sort_by(|a, b| companion_sort_key(&a.kind).cmp(companion_sort_key(&b.kind)));

    let tdata_root = source_parent.to_owned();
    Ok(ValidatedContext {
        source_path: normalized_source,
        tdata_root,
        companions: validated_companions,
    })
}

fn companion_sort_key(kind: &CompanionKind) -> &str {
    match kind {
        CompanionKind::AccountKey { rel_path, .. }
        | CompanionKind::AccountMap { rel_path, .. }
        | CompanionKind::Settings { rel_path, .. } => rel_path,
    }
}

fn validate_staged_companion_path(
    staging_dir: &Path,
    companion: &Path,
) -> Result<String, PluginError> {
    let rel = companion
        .strip_prefix(staging_dir)
        .map_err(|_| PluginError::InvalidContext)?;
    let mut parts = Vec::new();
    let mut current = staging_dir.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or(PluginError::InvalidContext)?;
                parts.push(s.to_owned());
                current.push(os);
            }
            _ => return Err(PluginError::InvalidContext),
        }
    }
    if parts.is_empty() || parts.len() > 2 {
        return Err(PluginError::InvalidContext);
    }
    if parts.len() == 2 {
        // Verify intermediate account directory is a real directory, not a symlink.
        let sub_dir = staging_dir.join(&parts[0]);
        let sub_meta = fs::symlink_metadata(&sub_dir)?;
        if sub_meta.file_type().is_symlink() || !sub_meta.is_dir() {
            return Err(PluginError::InvalidContext);
        }
    }
    Ok(parts.join("/"))
}

fn extract_source_path(input: &InputMessage) -> Result<String, PluginError> {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_SOURCE_PATH_CHARS
                && !s.chars().any(char::is_control)
        })
        .map(str::to_owned)
        .ok_or(PluginError::InvalidContext)
}

fn normalize_path(raw: &str) -> Result<String, PluginError> {
    if raw.is_empty()
        || raw.len() > MAX_SOURCE_PATH_CHARS
        || raw.chars().any(char::is_control)
    {
        return Err(PluginError::InvalidContext);
    }
    let replaced = raw.replace('\\', "/");
    if replaced
        .split('/')
        .any(|part| part == "." || part == "..")
    {
        return Err(PluginError::InvalidContext);
    }
    Ok(replaced)
}

fn split_parent_basename(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((parent, base)) => (parent, base),
        None => ("", path),
    }
}

fn relative_to_tdata_root<'a>(companion_source: &'a str, tdata_root: &str) -> Option<&'a str> {
    if tdata_root.is_empty() {
        let trimmed = companion_source.trim_start_matches('/');
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    } else {
        let root_lower = tdata_root.trim_end_matches('/').to_ascii_lowercase();
        let src_lower = companion_source.to_ascii_lowercase();
        let prefix = format!("{root_lower}/");
        if !src_lower.starts_with(&prefix) {
            return None;
        }
        let rel = &companion_source[prefix.len()..];
        if rel.is_empty() || rel.starts_with('/') {
            None
        } else {
            Some(rel)
        }
    }
}

fn companion_source_path<'a>(
    value: &'a Value,
    staged: &Path,
    staged_rel: &str,
    index: usize,
) -> Option<&'a str> {
    if let Some(map) = value.as_object() {
        if let Some(found) = map.iter().find_map(|(k, v)| {
            k.replace('\\', "/")
                .eq_ignore_ascii_case(staged_rel)
                .then(|| v.as_str())
                .flatten()
        }) {
            return Some(found);
        }
        let basename = staged.file_name()?.to_str()?;
        return map.iter().find_map(|(k, v)| {
            k.eq_ignore_ascii_case(basename)
                .then(|| v.as_str())
                .flatten()
        });
    }
    value.as_array()?.get(index)?.as_str()
}

fn classify_tdata_companion(rel_path: &str) -> Option<CompanionKind> {
    let mut parts = rel_path.split('/');
    let first = parts.next()?;
    match parts.next() {
        None => {
            let lower = first.to_ascii_lowercase();
            match lower.as_str() {
                "settingss" => Some(CompanionKind::Settings {
                    rel_path: rel_path.to_owned(),
                    priority: 0,
                }),
                "settings1" => Some(CompanionKind::Settings {
                    rel_path: rel_path.to_owned(),
                    priority: 1,
                }),
                "settings0" => Some(CompanionKind::Settings {
                    rel_path: rel_path.to_owned(),
                    priority: 2,
                }),
                "settings" => Some(CompanionKind::Settings {
                    rel_path: rel_path.to_owned(),
                    priority: 3,
                }),
                _ => {
                    if first.len() == 17 {
                        let (hex_part, suffix) = first.split_at(16);
                        if is_hex16(hex_part)
                            && matches!(suffix.to_ascii_lowercase().as_str(), "s" | "0" | "1")
                        {
                            return Some(CompanionKind::AccountKey {
                                data_name: hex_part.to_ascii_uppercase(),
                                rel_path: rel_path.to_owned(),
                            });
                        }
                    }
                    None
                }
            }
        }
        Some(second) if parts.next().is_none() => {
            if is_hex16(first)
                && matches!(
                    second.to_ascii_lowercase().as_str(),
                    "map0" | "map1" | "maps"
                )
            {
                Some(CompanionKind::AccountMap {
                    data_name: first.to_ascii_uppercase(),
                    rel_path: rel_path.to_owned(),
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn path_contains_ci(path: &str, needle_lower: &str) -> bool {
    let hay = path.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|window| {
        window.iter().zip(needle.iter()).all(|(&h, &n)| {
            let norm = if h == b'\\' {
                b'/'
            } else {
                h.to_ascii_lowercase()
            };
            norm == n
        })
    })
}

fn map_key_datas_error(err: ParseError) -> PluginError {
    match err {
        ParseError::Crypto(CryptoError::MalformedTdf | CryptoError::TdfIntegrityFailed) => {
            PluginError::MalformedTdf
        }
        _ => PluginError::MalformedKeyDatas,
    }
}

fn map_crypto_error(err: CryptoError) -> PluginError {
    match err {
        CryptoError::MalformedTdf | CryptoError::TdfIntegrityFailed => PluginError::MalformedTdf,
        _ => PluginError::MalformedKeyDatas,
    }
}
