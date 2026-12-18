//! Opt-in, bounded offline browser cryptocurrency wallet extension forensics and WebCrypto
//! vault decryption for MetaMask, Phantom, Rabby, and Coinbase Wallet.

pub mod crypto;
pub mod leveldb;
pub mod wallet;

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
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
    crypto::{CryptoError, decrypt_phantom_vault, decrypt_webcrypto_vault},
    leveldb::{LevelDbConfig, parse_leveldb_members},
    wallet::{
        DiscoveredVault, decode_leveldb_json_entries, extract_wallet_store,
        parse_decrypted_keyrings,
    },
};

pub const PLUGIN_ID: &str = "org.martyrdom.crypto.wallet-vault-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_JSON_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
const MAX_LEVELDB_MEMBERS: usize = (isize::MAX - 1) as usize;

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
    pub records_seen: u64,
    pub recovered: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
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

pub struct RecoveryConfig {
    wallet_password: Option<Zeroizing<String>>,
    pub max_input_bytes: u64,
    pub max_total_bytes: u64,
    pub max_records: u64,
    pub max_artifacts: u64,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            wallet_password: None,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_total_bytes: HARD_MAX_TOTAL_BYTES,
            max_records: (i64::MAX - 1) as u64,
            max_artifacts: HARD_MAX_ARTIFACTS,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "walletPassword",
            "maxInputBytes",
            "maxTotalBytes",
            "maxRecords",
            "maxArtifacts",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let wallet_password = obj
            .get("walletPassword")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(HARD_MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n >= 1 && *n <= HARD_MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_total_bytes = obj.get("maxTotalBytes").map_or(Ok(HARD_MAX_TOTAL_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n >= 1 && *n <= HARD_MAX_TOTAL_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj.get("maxRecords").map_or(Ok(250_000), |v| {
            v.as_u64()
                .filter(|n| *n >= 1 && *n <= HARD_MAX_RECORDS)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_artifacts = obj.get("maxArtifacts").map_or(Ok(HARD_MAX_ARTIFACTS), |v| {
            v.as_u64()
                .filter(|n| *n >= 1 && *n <= HARD_MAX_ARTIFACTS)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            wallet_password,
            max_input_bytes,
            max_total_bytes,
            max_records,
            max_artifacts,
        })
    }

    pub fn wallet_password(&self) -> Option<&str> {
        self.wallet_password.as_deref().map(String::as_str)
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral wallet vault recovery configuration")]
    InvalidConfig,
    #[error("invalid wallet vault source context")]
    InvalidContext,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("unsafe companion set: {0}")]
    UnsafeCompanions(String),
    #[error("input exceeds configured byte limit or is not a regular file")]
    InputLimit,
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("corrupt or unsupported LevelDB input: {0}")]
    CorruptLevelDb(String),
    #[error("wallet JSON input was malformed")]
    MalformedJson,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization failure")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::UnsafeCompanions(_) => "UNSAFE_COMPANIONS",
            Self::InputLimit => "INPUT_LIMIT",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::CorruptLevelDb(_) => "CORRUPT_LEVELDB",
            Self::MalformedJson => "MALFORMED_JSON",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_))
    }
}

enum StagedKind {
    LevelDb {
        members: Vec<PathBuf>,
        warnings: Vec<Warning>,
        total_bytes: u64,
        primary_sha256: String,
    },
    Json {
        bytes: Zeroizing<Vec<u8>>,
        sha256: String,
    },
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;
    let staged = validate_and_load_input(input, config, &cancelled)?;
    check_cancelled(&cancelled)?;

    let mut warnings_emitted = 0u64;
    let (source_format, bytes_read, records_seen, sha256, items) = match staged {
        StagedKind::LevelDb {
            members,
            warnings,
            total_bytes,
            primary_sha256,
        } => {
            for w in warnings {
                sink.warning(w)?;
                warnings_emitted += 1;
            }
            let ldb_config = LevelDbConfig {
                max_records: config.max_records,
                ..LevelDbConfig::default()
            };
            let parsed = parse_leveldb_members(&members, ldb_config, &cancelled)?;
            for w in parsed.warnings {
                sink.warning(w)?;
                warnings_emitted += 1;
            }
            let items = decode_leveldb_json_entries(&parsed.entries);
            (
                "leveldb",
                total_bytes,
                parsed.records_scanned,
                primary_sha256,
                items,
            )
        }
        StagedKind::Json { bytes, sha256 } => {
            let bytes_len = bytes.len() as u64;
            let val: Value =
                serde_json::from_slice(&bytes).map_err(|_| PluginError::MalformedJson)?;
            let key = input
                .staged_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("vault.json")
                .to_owned();
            ("json", bytes_len, 1u64, sha256, vec![(key, val)])
        }
    };

    check_cancelled(&cancelled)?;
    let extracted = extract_wallet_store(&source, &items);

    let mut attributes = Map::new();
    attributes.insert("wallet_app".into(), json!(extracted.wallet_app.as_str()));
    attributes.insert("extension_id".into(), json!(extracted.extension_id));
    attributes.insert("source_format".into(), json!(source_format));
    attributes.insert("vault_present".into(), json!(extracted.vault.is_some()));

    attributes.insert(
        "public_addresses".into(),
        json!(extracted.metadata.public_addresses),
    );
    attributes.insert("networks".into(), json!(extracted.metadata.networks));
    attributes.insert("contacts".into(), json!(extracted.metadata.contacts));
    attributes.insert(
        "connected_origins".into(),
        json!(extracted.metadata.connected_origins),
    );
    attributes.insert("transactions".into(), json!(extracted.metadata.transactions));

    let mut recovered_count = 0u64;
    let sensitivity: &'static str;
    let operation: &'static str;

    match extracted.vault {
        None => {
            attributes.insert("vault_format".into(), Value::Null);
            attributes.insert("kdf".into(), Value::Null);
            attributes.insert("kdf_iterations".into(), Value::Null);
            attributes.insert("scrypt_params".into(), Value::Null);
            attributes.insert("cipher".into(), Value::Null);
            attributes.insert("iv_bytes".into(), Value::Null);
            attributes.insert("decryption_state".into(), json!("metadata_only"));
            attributes.insert("decryption_authenticated".into(), json!(false));
            attributes.insert("vault_error".into(), Value::Null);
            attributes.insert("secret_fields".into(), json!([]));
            sensitivity = "private";
            operation = "offline browser crypto wallet metadata extraction";
        }
        Some(DiscoveredVault::Unsupported {
            vault_format,
            kdf_name,
            iterations,
            scrypt_params,
            cipher_name,
            iv_bytes,
            error,
        }) => {
            let summary = error.safe_summary();
            sink.warning(Warning {
                code: error.warning_code().to_owned(),
                message: summary.clone(),
            })?;
            warnings_emitted += 1;

            attributes.insert("vault_format".into(), json!(vault_format));
            attributes.insert("kdf".into(), json!(kdf_name));
            attributes.insert("kdf_iterations".into(), json!(iterations));
            attributes.insert(
                "scrypt_params".into(),
                scrypt_params
                    .map(|(n, r, p)| json!({"n": n, "r": r, "p": p}))
                    .unwrap_or(Value::Null),
            );
            attributes.insert("cipher".into(), json!(cipher_name));
            attributes.insert("iv_bytes".into(), json!(iv_bytes));
            attributes.insert("decryption_state".into(), json!("decryption_failed"));
            attributes.insert("decryption_authenticated".into(), json!(false));
            attributes.insert("vault_error".into(), json!(summary));
            attributes.insert("secret_fields".into(), json!([]));
            sensitivity = "private";
            operation = "offline browser crypto wallet inspection (vault parameters rejected)";
        }
        Some(DiscoveredVault::WebCrypto {
            vault,
            vault_format,
            kdf_name,
            iterations,
            iv_bytes,
        }) => {
            attributes.insert("vault_format".into(), json!(vault_format));
            attributes.insert("kdf".into(), json!(kdf_name));
            attributes.insert("kdf_iterations".into(), json!(iterations));
            attributes.insert("scrypt_params".into(), Value::Null);
            attributes.insert("cipher".into(), json!("AES-256-GCM"));
            attributes.insert("iv_bytes".into(), json!(iv_bytes));

            if let Some(password) = config.wallet_password() {
                match decrypt_webcrypto_vault(&vault, password, Some(&cancelled)) {
                    Ok(plaintext) => {
                        let keyring = parse_decrypted_keyrings(&[plaintext]);
                        apply_recovered_keyring(&mut attributes, keyring);
                        recovered_count = 1;
                        sensitivity = "secret";
                        operation = "authenticated offline browser crypto wallet vault decryption";
                    }
                    Err(CryptoError::Cancelled) => return Err(PluginError::Cancelled),
                    Err(err) => {
                        let summary = err.safe_summary();
                        sink.warning(Warning {
                            code: err.warning_code().to_owned(),
                            message: summary.clone(),
                        })?;
                        warnings_emitted += 1;
                        attributes.insert("decryption_state".into(), json!("decryption_failed"));
                        attributes.insert("decryption_authenticated".into(), json!(false));
                        attributes.insert("vault_error".into(), json!(summary));
                        attributes.insert("secret_fields".into(), json!([]));
                        sensitivity = "private";
                        operation =
                            "offline browser crypto wallet metadata extraction (vault authentication failed)";
                    }
                }
            } else {
                attributes.insert("decryption_state".into(), json!("secret_required"));
                attributes.insert("decryption_authenticated".into(), json!(false));
                attributes.insert("vault_error".into(), Value::Null);
                attributes.insert("secret_fields".into(), json!([]));
                sensitivity = "private";
                operation =
                    "offline browser crypto wallet metadata extraction (vault password required)";
            }
        }
        Some(DiscoveredVault::Phantom {
            vault,
            vault_format,
            kdf_name,
            iterations,
            scrypt_params,
            cipher_name,
            iv_bytes,
        }) => {
            attributes.insert("vault_format".into(), json!(vault_format));
            attributes.insert("kdf".into(), json!(kdf_name));
            attributes.insert("kdf_iterations".into(), json!(iterations));
            attributes.insert(
                "scrypt_params".into(),
                scrypt_params
                    .map(|(n, r, p)| json!({"n": n, "r": r, "p": p}))
                    .unwrap_or(Value::Null),
            );
            attributes.insert("cipher".into(), json!(cipher_name));
            attributes.insert("iv_bytes".into(), json!(iv_bytes));

            if let Some(password) = config.wallet_password() {
                match decrypt_phantom_vault(&vault, password, Some(&cancelled)) {
                    Ok(plaintexts) => {
                        let keyring = parse_decrypted_keyrings(&plaintexts);
                        apply_recovered_keyring(&mut attributes, keyring);
                        recovered_count = 1;
                        sensitivity = "secret";
                        operation = "authenticated offline browser crypto wallet vault decryption";
                    }
                    Err(CryptoError::Cancelled) => return Err(PluginError::Cancelled),
                    Err(err) => {
                        let summary = err.safe_summary();
                        sink.warning(Warning {
                            code: err.warning_code().to_owned(),
                            message: summary.clone(),
                        })?;
                        warnings_emitted += 1;
                        attributes.insert("decryption_state".into(), json!("decryption_failed"));
                        attributes.insert("decryption_authenticated".into(), json!(false));
                        attributes.insert("vault_error".into(), json!(summary));
                        attributes.insert("secret_fields".into(), json!([]));
                        sensitivity = "private";
                        operation =
                            "offline browser crypto wallet metadata extraction (vault authentication failed)";
                    }
                }
            } else {
                attributes.insert("decryption_state".into(), json!("secret_required"));
                attributes.insert("decryption_authenticated".into(), json!(false));
                attributes.insert("vault_error".into(), Value::Null);
                attributes.insert("secret_fields".into(), json!([]));
                sensitivity = "private";
                operation =
                    "offline browser crypto wallet metadata extraction (vault password required)";
            }
        }
    }

    let artifact = Artifact {
        artifact_type: "crypto.wallet_vault".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source,
            input_id: input.input_id.clone(),
            operation: operation.into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256,
        },
        sensitivity: sensitivity.into(),
    };

    sink.artifact(artifact)?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Browser crypto wallet vault analysis complete",
    )?;

    Ok(ParseStats {
        artifacts: 1,
        warnings: warnings_emitted,
        bytes_read,
        records_seen,
        recovered: recovered_count,
        cancelled: false,
    })
}

fn apply_recovered_keyring(
    attributes: &mut Map<String, Value>,
    keyring: crate::wallet::RecoveredKeyring,
) {
    attributes.insert("decryption_state".into(), json!("recovered"));
    attributes.insert("decryption_authenticated".into(), json!(true));
    attributes.insert("vault_error".into(), Value::Null);
    attributes.insert("hd_keyring_types".into(), json!(keyring.hd_keyring_types));
    attributes.insert("account_count".into(), json!(keyring.account_count));

    let mut secret_fields: Vec<&'static str> = Vec::new();
    if !keyring.mnemonics.is_empty() {
        attributes.insert("mnemonics".into(), json!(keyring.mnemonics));
        secret_fields.push("mnemonics");
    }
    if !keyring.private_keys.is_empty() {
        attributes.insert("private_keys".into(), json!(keyring.private_keys));
        secret_fields.push("private_keys");
    }
    attributes.insert("secret_fields".into(), json!(secret_fields));
}

fn validate_and_load_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
) -> Result<StagedKind, PluginError> {
    check_cancelled(cancelled)?;

    let primary_meta = fs::symlink_metadata(&input.staged_path)?;
    if primary_meta.file_type().is_symlink() || !primary_meta.file_type().is_file() {
        return Err(PluginError::InputLimit);
    }
    if primary_meta.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    let primary_name = input
        .staged_path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(|| PluginError::UnsupportedInput("primary filename is not UTF-8".into()))?;
    let primary_lower = primary_name.to_ascii_lowercase();
    let parent = input
        .staged_path
        .parent()
        .ok_or_else(|| PluginError::UnsafeCompanions("primary has no staging directory".into()))?;

    let is_json = primary_lower.ends_with(".json");
    let is_current = primary_lower == "current";
    let is_leveldb_member = primary_lower.ends_with(".ldb")
        || primary_lower.ends_with(".sst")
        || primary_lower.ends_with(".log");

    if !is_json && !is_current && !is_leveldb_member {
        return Err(PluginError::UnsupportedInput(
            "expected a LevelDB CURRENT/.ldb/.sst/.log or wallet JSON file".into(),
        ));
    }

    if is_json {
        if !input.companions.is_empty() {
            return Err(PluginError::UnsafeCompanions(
                "unexpected companions supplied for standalone wallet JSON".into(),
            ));
        }
        let limit = config.max_input_bytes.min(MAX_JSON_INPUT_BYTES);
        let bytes = read_bounded(&input.staged_path, limit)?;
        let sha256 = sha256_hex(&bytes);
        return Ok(StagedKind::Json { bytes, sha256 });
    }

    // Validate companions for LevelDB inputs
    let mut total_bytes = primary_meta.len();
    let mut companion_map = BTreeMap::<String, PathBuf>::new();
    for companion in &input.companions {
        check_cancelled(cancelled)?;
        let meta = fs::symlink_metadata(companion)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PluginError::UnsafeCompanions(
                "companions must be regular files (symlinks rejected)".into(),
            ));
        }
        if companion.parent() != Some(parent) {
            return Err(PluginError::UnsafeCompanions(
                "all companions must share the primary staging directory".into(),
            ));
        }
        if meta.len() > config.max_input_bytes {
            return Err(PluginError::InputLimit);
        }
        total_bytes = total_bytes
            .checked_add(meta.len())
            .ok_or(PluginError::InputLimit)?;
        if total_bytes > config.max_total_bytes {
            return Err(PluginError::InputLimit);
        }
        let name = companion
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| PluginError::UnsafeCompanions("companion filename is not UTF-8".into()))?;
        let key = name.to_ascii_lowercase();
        if companion_map.insert(key, companion.clone()).is_some() {
            return Err(PluginError::UnsafeCompanions(
                "duplicate or case-colliding companion basename".into(),
            ));
        }
    }

    let mut warnings = Vec::new();
    let mut members = Vec::new();
    let primary_sha256;

    if is_current {
        let current_bytes = read_bounded(&input.staged_path, 4096.min(config.max_input_bytes))?;
        primary_sha256 = sha256_hex(&current_bytes);
        let manifest = std::str::from_utf8(&current_bytes)
            .map_err(|_| PluginError::UnsafeCompanions("LevelDB CURRENT is not UTF-8".into()))?
            .trim();
        if !manifest.starts_with("MANIFEST-")
            || manifest.len() > 64
            || manifest.len() <= 9
            || !manifest[9..].bytes().all(|b| b.is_ascii_digit())
        {
            return Err(PluginError::UnsafeCompanions(
                "LevelDB CURRENT did not name a bounded MANIFEST-N file".into(),
            ));
        }
        let manifest_key = manifest.to_ascii_lowercase();
        if companion_map.remove(&manifest_key).is_none() {
            warnings.push(Warning {
                code: "LEVELDB_MANIFEST_MISSING".into(),
                message: format!("referenced LevelDB manifest {manifest} was not staged"),
            });
        }
    } else {
        primary_sha256 = hash_file_bounded(&input.staged_path, config.max_input_bytes)?;
        members.push(input.staged_path.clone());
    }

    // Consume known optional LevelDB bookkeeping companions
    for opt in ["current", "log", "log.old", "lock"] {
        companion_map.remove(opt);
    }
    let manifest_keys: Vec<String> = companion_map
        .keys()
        .filter(|k| k.starts_with("manifest-") && k[9..].bytes().all(|b| b.is_ascii_digit()))
        .cloned()
        .collect();
    for mk in manifest_keys {
        companion_map.remove(&mk);
    }

    let member_keys: Vec<String> = companion_map
        .keys()
        .filter(|k| k.ends_with(".ldb") || k.ends_with(".sst") || k.ends_with(".log"))
        .cloned()
        .collect();
    for k in member_keys {
        if let Some(path) = companion_map.remove(&k) {
            members.push(path);
        }
    }

    if !companion_map.is_empty() {
        return Err(PluginError::UnsafeCompanions(
            "unknown companion in LevelDB input group".into(),
        ));
    }

    if members.is_empty() {
        return Err(PluginError::UnsupportedInput(
            "LevelDB group contained no .ldb/.sst/.log data members".into(),
        ));
    }
    if members.len() > MAX_LEVELDB_MEMBERS {
        return Err(PluginError::UnsafeCompanions(
            "LevelDB group exceeded the file-count limit".into(),
        ));
    }
    members.sort();

    Ok(StagedKind::LevelDb {
        members,
        warnings,
        total_bytes,
        primary_sha256,
    })
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = raw.as_str().ok_or(PluginError::InvalidContext)?;
        if s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return Err(PluginError::InvalidContext);
        }
        return Ok(s.replace('\\', "/"));
    }
    let fallback = input.staged_path.display().to_string();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback.replace('\\', "/"))
}

fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

fn hash_file_bounded(path: &Path, limit: u64) -> Result<String, PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut read_total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        read_total = read_total.saturating_add(n as u64);
        if read_total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_unknown_fields_and_redacts_secrets() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(RecoveryConfig::from_json(&json!({"walletPassword": "valid-pw"})).is_ok());

        let err = RecoveryConfig::from_json(&json!({"walletPassword": ""}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let sentinel = "SecretWalletPass!\0nul";
        let err = RecoveryConfig::from_json(&json!({"walletPassword": sentinel}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("SecretWalletPass"));

        let err = RecoveryConfig::from_json(&json!({"unknownOption": "LeakedSecret"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("LeakedSecret"));
    }
}
