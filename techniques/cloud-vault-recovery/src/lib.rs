#![forbid(unsafe_code)]
//! Opt-in, bounded offline forensic recovery for encrypted cloud vaults:
//! - Cryptomator Format 6, 7, and 8 (`vault.cryptomator`, `masterkey.cryptomator`, `.c9r`)
//! - EncFS v6 (`.encfs6.xml`, `encfs6.xml`)

pub mod crypto;
pub mod cryptomator;
pub mod encfs;

use crate::{
    cryptomator::{
        CipherCombo, CryptomatorError, ParsedMasterkey, ParsedVaultJwt, UnlockedMasterKeys,
        is_safe_filename,
    },
    encfs::{EncfsError, ParsedEncfsConfig},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashSet, VecDeque},
    fmt,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.cloud.vault-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default and maximum single input file size (64 MiB).
pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Default and maximum metadata file size for `vault.cryptomator` / `masterkey.cryptomator` / `.encfs6.xml` (1 MiB).
pub const MAX_METADATA_BYTES: u64 = 1024 * 1024;
/// Default and maximum derived decrypted `.c9r` files per input.
pub const MAX_DERIVED_FILES: u64 = 64;
/// Default and maximum total derived decrypted bytes per input (64 MiB).
pub const MAX_DERIVED_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum decrypted filenames recorded in `crypto.cloud_vault` attributes.
pub const MAX_REPORTED_FILENAMES: usize = 256;

const MAX_WALK_DEPTH: usize = 32;
const MAX_WALK_DIRS: usize = 256;
const MAX_WALK_ENTRIES: usize = 1024;
const MAX_DIR_ID_BYTES: u64 = 4096;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub sensitivity: String,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub derived_bytes: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str)
    -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub derived_files: Vec<DerivedFile>,
    pub warnings: Vec<Warning>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(file);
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

/// Ephemeral recovery configuration parsed strictly from `start.config`.
pub struct RecoveryConfig {
    vault_password: Option<Zeroizing<String>>,
    pub output_directory: Option<PathBuf>,
    pub max_input_bytes: u64,
    pub max_derived_files: u64,
    pub max_derived_bytes: u64,
}

impl fmt::Debug for RecoveryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryConfig")
            .field(
                "vault_password",
                &self.vault_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("output_directory", &self.output_directory)
            .field("max_input_bytes", &self.max_input_bytes)
            .field("max_derived_files", &self.max_derived_files)
            .field("max_derived_bytes", &self.max_derived_bytes)
            .finish()
    }
}

impl RecoveryConfig {
    /// Validate and parse `start.config` against the strict configuration allowlist.
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let obj = match value {
            Value::Null => return Ok(Self::default_empty()),
            Value::Object(map) => map,
            _ => return Err(PluginError::InvalidConfig),
        };

        const ALLOWED: &[&str] = &[
            "vaultPassword",
            "outputDirectory",
            "maxInputBytes",
            "maxDerivedFiles",
            "maxDerivedBytes",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let vault_password = obj
            .get("vaultPassword")
            .filter(|v| !v.is_null())
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let output_directory = obj
            .get("outputDirectory")
            .filter(|v| !v.is_null())
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 4096 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                let path = PathBuf::from(s);
                if !path.is_absolute() {
                    return Err(PluginError::InvalidConfig);
                }
                let meta = fs::symlink_metadata(&path).map_err(|_| PluginError::InvalidConfig)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(path)
            })
            .transpose()?;

        let max_input_bytes = obj
            .get("maxInputBytes")
            .filter(|v| !v.is_null())
            .map_or(Ok(MAX_INPUT_BYTES), |v| {
                v.as_u64()
                    .filter(|&n| n > 0 && n <= MAX_INPUT_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        let max_derived_files = obj
            .get("maxDerivedFiles")
            .filter(|v| !v.is_null())
            .map_or(Ok(MAX_DERIVED_FILES), |v| {
                v.as_u64()
                    .filter(|&n| n > 0 && n <= MAX_DERIVED_FILES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        let max_derived_bytes = obj
            .get("maxDerivedBytes")
            .filter(|v| !v.is_null())
            .map_or(Ok(MAX_DERIVED_BYTES), |v| {
                v.as_u64()
                    .filter(|&n| n > 0 && n <= MAX_DERIVED_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            vault_password,
            output_directory,
            max_input_bytes,
            max_derived_files,
            max_derived_bytes,
        })
    }

    fn default_empty() -> Self {
        Self {
            vault_password: None,
            output_directory: None,
            max_input_bytes: MAX_INPUT_BYTES,
            max_derived_files: MAX_DERIVED_FILES,
            max_derived_bytes: MAX_DERIVED_BYTES,
        }
    }

    pub fn password_bytes(&self) -> Option<&[u8]> {
        self.vault_password.as_ref().map(|p| p.as_bytes())
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral cloud vault recovery configuration")]
    InvalidConfig,
    #[error("input file is not a supported Cryptomator or EncFS vault artifact")]
    InvalidContext,
    #[error("input exceeds bounded size limit or is not a regular non-symlink file")]
    InputLimit,
    #[error("malformed or unsupported cloud vault file: {0}")]
    Malformed(&'static str),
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
            Self::Malformed(_) => "MALFORMED_VAULT",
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
    CryptomatorVaultJwt,
    CryptomatorMasterkey,
    CryptomatorC9r,
    EncfsXml,
}

/// Process a single staged vault input (`vault.cryptomator`, `masterkey.cryptomator`, `*.c9r`, or `.encfs6.xml`).
pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = source_path(input)?;
    let kind = classify_input_path(&source).ok_or(PluginError::InvalidContext)?;

    match kind {
        InputKind::EncfsXml => recover_encfs(input, &source, config, &cancelled, sink),
        InputKind::CryptomatorVaultJwt => {
            recover_cryptomator_vault_jwt(input, &source, config, &cancelled, sink)
        }
        InputKind::CryptomatorMasterkey => {
            recover_cryptomator_masterkey(input, &source, config, &cancelled, sink)
        }
        InputKind::CryptomatorC9r => {
            recover_cryptomator_c9r(input, &source, config, &cancelled, sink)
        }
    }
}

fn recover_encfs(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let limit = config.max_input_bytes.min(MAX_METADATA_BYTES);
    let bytes = read_bounded_regular_file(&input.staged_path, limit)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = sha256_hex(&bytes);
    check_cancelled(cancelled)?;

    let parsed = ParsedEncfsConfig::parse(&bytes).map_err(|err| match err {
        EncfsError::DtdDisallowed => {
            PluginError::Malformed("EncFS XML contains a disallowed DTD declaration")
        }
        _ => PluginError::Malformed("EncFS .encfs6.xml is malformed"),
    })?;

    let (decryption_status, checksum_verified, operation) = match config.password_bytes() {
        None => (
            "locked",
            None,
            "offline EncFS vault metadata inspection (locked)",
        ),
        Some(password) => match parsed.verify_password(password, Some(cancelled)) {
            Ok(()) => (
                "decrypted",
                Some(true),
                "offline EncFS volume key verification (decrypted)",
            ),
            Err(EncfsError::WrongPassword) => (
                "wrong_password",
                Some(false),
                "offline EncFS volume key verification (wrong password)",
            ),
            Err(EncfsError::Cancelled) => return Err(PluginError::Cancelled),
            Err(EncfsError::InvalidKdfParameters) => {
                return Err(PluginError::Malformed(
                    "EncFS PBKDF2 iteration count exceeds safety bounds",
                ));
            }
            Err(_) => {
                return Err(PluginError::Malformed(
                    "EncFS cipher or key configuration is unsupported",
                ));
            }
        },
    };

    let mut attrs = Map::new();
    attrs.insert("vault_type".into(), json!("EncFS"));
    attrs.insert("decryption_status".into(), json!(decryption_status));
    attrs.insert("vault_id".into(), Value::Null);
    attrs.insert(
        "format_version".into(),
        parsed
            .version
            .as_deref()
            .map_or(json!("6"), |v| json!(v)),
    );
    attrs.insert("cipher_combo".into(), json!(parsed.cipher_combo_label()));
    attrs.insert("cipher".into(), json!(parsed.cipher));
    attrs.insert("key_size".into(), json!(parsed.key_size));
    attrs.insert("block_size".into(), json!(parsed.block_size));
    attrs.insert("kdf_iterations".into(), json!(parsed.kdf_iterations));
    attrs.insert("block_mac_bytes".into(), json!(parsed.block_mac_bytes));
    attrs.insert("chained_name_iv".into(), json!(parsed.chained_name_iv));
    attrs.insert(
        "external_iv_chaining".into(),
        json!(parsed.external_iv_chaining),
    );
    attrs.insert("unique_iv".into(), json!(parsed.unique_iv));
    if let Some(ref creator) = parsed.creator {
        attrs.insert("creator".into(), json!(creator));
    }
    if let Some(ref name_alg) = parsed.name_alg {
        attrs.insert("name_alg".into(), json!(name_alg));
    }
    if let Some(verified) = checksum_verified {
        attrs.insert("checksum_verified".into(), json!(verified));
    }
    attrs.insert(
        "kdf_summary".into(),
        json!({
            "algorithm": "PBKDF2-HMAC-SHA1",
            "iterations": parsed.kdf_iterations,
            "salt_len": parsed.salt_data.len(),
        }),
    );
    attrs.insert("decrypted_file_names".into(), json!([]));
    attrs.insert("decrypted_file_count".into(), json!(0u64));

    sink.artifact(build_vault_artifact(
        source,
        &input.input_id,
        operation,
        &sha256,
        attrs,
    ))?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Completed EncFS vault analysis",
    )?;

    Ok(ParseStats {
        artifacts: 1,
        derived_files: 0,
        warnings: 0,
        bytes_read,
        derived_bytes: 0,
        cancelled: false,
    })
}

fn recover_cryptomator_vault_jwt(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let limit = config.max_input_bytes.min(MAX_METADATA_BYTES);
    let bytes = read_bounded_regular_file(&input.staged_path, limit)?;
    let mut bytes_read = bytes.len() as u64;
    let sha256 = sha256_hex(&bytes);
    check_cancelled(cancelled)?;

    let jwt_text = std::str::from_utf8(&bytes)
        .map_err(|_| PluginError::Malformed("vault.cryptomator is not valid UTF-8"))?;
    let jwt = ParsedVaultJwt::parse(jwt_text).map_err(|_| {
        PluginError::Malformed("vault.cryptomator JWT is malformed or uses unsupported algorithm")
    })?;

    let mk_name = jwt.masterkey_filename().unwrap_or("masterkey.cryptomator");
    let masterkey_path = find_companion_or_sibling(input, mk_name);
    let parsed_mk = if let Some(ref mk_path) = masterkey_path {
        let mk_bytes = read_bounded_regular_file(mk_path, limit)?;
        bytes_read = bytes_read.saturating_add(mk_bytes.len() as u64);
        Some(ParsedMasterkey::parse(&mk_bytes).map_err(|_| {
            PluginError::Malformed("companion masterkey.cryptomator is malformed")
        })?)
    } else {
        None
    };

    let vault_root = input.staged_path.parent();
    process_cryptomator_vault(
        input,
        source,
        &sha256,
        bytes_read,
        Some(&jwt),
        parsed_mk.as_ref(),
        vault_root,
        config,
        cancelled,
        sink,
    )
}

fn recover_cryptomator_masterkey(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let limit = config.max_input_bytes.min(MAX_METADATA_BYTES);
    let bytes = read_bounded_regular_file(&input.staged_path, limit)?;
    let mut bytes_read = bytes.len() as u64;
    let sha256 = sha256_hex(&bytes);
    check_cancelled(cancelled)?;

    let parsed_mk = ParsedMasterkey::parse(&bytes)
        .map_err(|_| PluginError::Malformed("masterkey.cryptomator JSON is malformed"))?;

    let jwt = if let Some(vault_path) = find_companion_or_sibling(input, "vault.cryptomator") {
        let jwt_bytes = read_bounded_regular_file(&vault_path, limit)?;
        bytes_read = bytes_read.saturating_add(jwt_bytes.len() as u64);
        let text = std::str::from_utf8(&jwt_bytes)
            .map_err(|_| PluginError::Malformed("companion vault.cryptomator is not UTF-8"))?;
        Some(ParsedVaultJwt::parse(text).map_err(|_| {
            PluginError::Malformed("companion vault.cryptomator JWT is malformed")
        })?)
    } else {
        None
    };

    let vault_root = input.staged_path.parent();
    process_cryptomator_vault(
        input,
        source,
        &sha256,
        bytes_read,
        jwt.as_ref(),
        Some(&parsed_mk),
        vault_root,
        config,
        cancelled,
        sink,
    )
}

fn recover_cryptomator_c9r(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes = read_bounded_regular_file(&input.staged_path, config.max_input_bytes)?;
    let mut bytes_read = bytes.len() as u64;
    let sha256 = sha256_hex(&bytes);
    check_cancelled(cancelled)?;

    let meta_limit = config.max_input_bytes.min(MAX_METADATA_BYTES);
    let mk_path = find_cryptomator_metadata_for_c9r(input, "masterkey.cryptomator");
    let jwt_path = find_cryptomator_metadata_for_c9r(input, "vault.cryptomator");

    let jwt = if let Some(ref p) = jwt_path {
        if let Ok(raw) = read_bounded_regular_file(p, meta_limit) {
            bytes_read = bytes_read.saturating_add(raw.len() as u64);
            std::str::from_utf8(&raw)
                .ok()
                .and_then(|s| ParsedVaultJwt::parse(s).ok())
        } else {
            None
        }
    } else {
        None
    };

    let mk = if let Some(ref p) = mk_path {
        if let Ok(raw) = read_bounded_regular_file(p, meta_limit) {
            bytes_read = bytes_read.saturating_add(raw.len() as u64);
            ParsedMasterkey::parse(&raw).ok()
        } else {
            None
        }
    } else {
        None
    };

    let cipher_combo = jwt
        .as_ref()
        .map(|j| j.cipher_combo)
        .unwrap_or(CipherCombo::SivGcm);
    let format_version = jwt
        .as_ref()
        .map(|j| j.payload.format)
        .or_else(|| mk.as_ref().map(|m| m.version));

    let mut decrypted_names: Vec<String> = Vec::new();
    let mut derived_count = 0u64;
    let mut derived_bytes = 0u64;
    let mut warnings_count = 0u64;
    let mut jwt_verified: Option<bool> = None;
    let mut version_mac_verified: Option<bool> = None;

    let decryption_status = match (config.password_bytes(), mk.as_ref()) {
        (Some(password), Some(masterkey)) => match masterkey.unlock(password, Some(cancelled)) {
            Ok(keys) => {
                version_mac_verified = Some(true);
                if let Some(ref parsed_jwt) = jwt {
                    match parsed_jwt.verify_hs256(&keys) {
                        Ok(()) => jwt_verified = Some(true),
                        Err(_) => {
                            jwt_verified = Some(false);
                            return emit_c9r_status(
                                input,
                                source,
                                &sha256,
                                bytes_read,
                                format_version,
                                cipher_combo,
                                jwt.as_ref(),
                                mk.as_ref(),
                                "wrong_password",
                                jwt_verified,
                                version_mac_verified,
                                decrypted_names,
                                derived_count,
                                derived_bytes,
                                warnings_count,
                                sink,
                            );
                        }
                    }
                }

                let c9r_basename = input
                    .staged_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                let decrypted_name = keys.decrypt_filename(c9r_basename, "").ok();
                let safe_name = match decrypted_name {
                    Some(name) if is_safe_filename(&name) => Some(name),
                    Some(_) => {
                        sink.warning(Warning {
                            code: "UNSAFE_FILENAME_REJECTED".into(),
                            message: "Rejected decrypted .c9r filename containing path traversal or control characters".into(),
                        })?;
                        warnings_count += 1;
                        None
                    }
                    None => None,
                };

                if let Some(ref name) = safe_name {
                    decrypted_names.push(name.clone());
                }

                match keys.decrypt_file(
                    cipher_combo,
                    &bytes,
                    config.max_derived_bytes as usize,
                    Some(cancelled),
                ) {
                    Ok(plaintext) => {
                        if let Some(out_dir) = config.output_directory.as_ref() {
                            let target_name = safe_name
                                .clone()
                                .unwrap_or_else(|| format!("decrypted_{}.bin", &sha256[..12]));
                            if is_safe_filename(&target_name)
                                && derived_count < config.max_derived_files
                                && (plaintext.len() as u64) <= config.max_derived_bytes
                            {
                                let derived = write_derived_file(
                                    out_dir,
                                    &input.input_id,
                                    0,
                                    &target_name,
                                    source,
                                    &plaintext,
                                )?;
                                derived_bytes = derived_bytes.saturating_add(derived.size);
                                derived_count += 1;
                                sink.derived_file(derived)?;
                            }
                        }
                        "decrypted"
                    }
                    Err(CryptomatorError::Cancelled) => return Err(PluginError::Cancelled),
                    Err(_) => {
                        sink.warning(Warning {
                            code: "C9R_DECRYPTION_FAILED".into(),
                            message: "Encrypted .c9r file failed authenticated content decryption"
                                .into(),
                        })?;
                        warnings_count += 1;
                        "locked"
                    }
                }
            }
            Err(CryptomatorError::Cancelled) => return Err(PluginError::Cancelled),
            Err(CryptomatorError::WrongPassword) => {
                version_mac_verified = Some(false);
                "wrong_password"
            }
            Err(_) => {
                return Err(PluginError::Malformed(
                    "Cryptomator scrypt parameters exceed safety bounds",
                ));
            }
        },
        _ => "locked",
    };

    emit_c9r_status(
        input,
        source,
        &sha256,
        bytes_read,
        format_version,
        cipher_combo,
        jwt.as_ref(),
        mk.as_ref(),
        decryption_status,
        jwt_verified,
        version_mac_verified,
        decrypted_names,
        derived_count,
        derived_bytes,
        warnings_count,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_c9r_status(
    input: &InputMessage,
    source: &str,
    sha256: &str,
    bytes_read: u64,
    format_version: Option<u32>,
    cipher_combo: CipherCombo,
    jwt: Option<&ParsedVaultJwt>,
    mk: Option<&ParsedMasterkey>,
    decryption_status: &str,
    jwt_verified: Option<bool>,
    version_mac_verified: Option<bool>,
    decrypted_names: Vec<String>,
    derived_count: u64,
    derived_bytes: u64,
    warnings_count: u64,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let attrs = build_cryptomator_attributes(
        jwt,
        mk,
        format_version,
        cipher_combo,
        decryption_status,
        jwt_verified,
        version_mac_verified,
        &decrypted_names,
        decrypted_names.len() as u64,
    );
    sink.artifact(build_vault_artifact(
        source,
        &input.input_id,
        "offline Cryptomator .c9r encrypted file recovery",
        sha256,
        attrs,
    ))?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Completed Cryptomator .c9r analysis",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        derived_files: derived_count,
        warnings: warnings_count,
        bytes_read,
        derived_bytes,
        cancelled: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_cryptomator_vault(
    input: &InputMessage,
    source: &str,
    sha256: &str,
    mut bytes_read: u64,
    jwt: Option<&ParsedVaultJwt>,
    mk: Option<&ParsedMasterkey>,
    vault_root: Option<&Path>,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let format_version = jwt
        .as_ref()
        .map(|j| j.payload.format)
        .or_else(|| mk.as_ref().map(|m| m.version));
    let cipher_combo = jwt.map(|j| j.cipher_combo).unwrap_or_else(|| {
        if format_version.is_some_and(|v| v >= 8) {
            CipherCombo::SivGcm
        } else {
            CipherCombo::SivCtrMac
        }
    });

    let mut decrypted_names: Vec<String> = Vec::new();
    let mut decrypted_file_count = 0u64;
    let mut derived_files = 0u64;
    let mut derived_bytes = 0u64;
    let mut warnings = 0u64;
    let mut jwt_verified: Option<bool> = None;
    let mut version_mac_verified: Option<bool> = None;

    let (decryption_status, operation) = match (config.password_bytes(), mk) {
        (None, _) => (
            "locked",
            "offline Cryptomator vault metadata inspection (locked)",
        ),
        (Some(_), None) => {
            sink.warning(Warning {
                code: "MASTERKEY_MISSING".into(),
                message: "vault.cryptomator companion masterkey.cryptomator was not found".into(),
            })?;
            warnings += 1;
            (
                "locked",
                "offline Cryptomator vault inspection (masterkey missing)",
            )
        }
        (Some(password), Some(masterkey)) => match masterkey.unlock(password, Some(cancelled)) {
            Ok(keys) => {
                version_mac_verified = Some(true);
                let jwt_ok = if let Some(parsed_jwt) = jwt {
                    match parsed_jwt.verify_hs256(&keys) {
                        Ok(()) => {
                            jwt_verified = Some(true);
                            true
                        }
                        Err(_) => {
                            jwt_verified = Some(false);
                            false
                        }
                    }
                } else {
                    true
                };

                if !jwt_ok {
                    (
                        "wrong_password",
                        "offline Cryptomator vault JWT signature verification failed",
                    )
                } else {
                    let mut ctx = VaultWalkContext {
                        input_id: &input.input_id,
                        parent_container: source,
                        cipher_combo,
                        config,
                        cancelled,
                        sink,
                        decrypted_names: &mut decrypted_names,
                        decrypted_file_count: &mut decrypted_file_count,
                        bytes_read: &mut bytes_read,
                        derived_files: &mut derived_files,
                        derived_bytes: &mut derived_bytes,
                        warnings: &mut warnings,
                        seen_c9r_paths: HashSet::new(),
                    };

                    if let Some(root) = vault_root {
                        walk_cryptomator_data_dir(root, &keys, &mut ctx)?;
                    }
                    // Also inspect any .c9r files explicitly supplied as companions.
                    for companion in &input.companions {
                        check_cancelled(cancelled)?;
                        let is_c9r = companion
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("c9r"));
                        if !is_c9r || ctx.seen_c9r_paths.contains(companion) {
                            continue;
                        }
                        let meta = match fs::symlink_metadata(companion) {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        if meta.file_type().is_symlink() || !meta.is_file() {
                            ctx.sink.warning(Warning {
                                code: "SYMLINK_REJECTED".into(),
                                message: "Skipped symlink or non-regular companion .c9r file"
                                    .into(),
                            })?;
                            *ctx.warnings += 1;
                            continue;
                        }
                        let name = companion
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("");
                        if let Ok(decrypted_name) = keys.decrypt_filename(name, "") {
                            handle_decrypted_c9r_file(
                                companion,
                                &decrypted_name,
                                "",
                                &keys,
                                &mut ctx,
                            )?;
                        }
                    }

                    (
                        "decrypted",
                        "offline Cryptomator vault authenticated unlock and recovery",
                    )
                }
            }
            Err(CryptomatorError::Cancelled) => return Err(PluginError::Cancelled),
            Err(CryptomatorError::WrongPassword) => {
                version_mac_verified = Some(false);
                (
                    "wrong_password",
                    "offline Cryptomator vault unlock failed (wrong password)",
                )
            }
            Err(_) => {
                return Err(PluginError::Malformed(
                    "Cryptomator scrypt parameters exceed safety bounds",
                ));
            }
        },
    };

    let attrs = build_cryptomator_attributes(
        jwt,
        mk,
        format_version,
        cipher_combo,
        decryption_status,
        jwt_verified,
        version_mac_verified,
        &decrypted_names,
        decrypted_file_count,
    );

    sink.artifact(build_vault_artifact(
        source,
        &input.input_id,
        operation,
        sha256,
        attrs,
    ))?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Completed Cryptomator vault analysis",
    )?;

    Ok(ParseStats {
        artifacts: 1,
        derived_files,
        warnings,
        bytes_read,
        derived_bytes,
        cancelled: false,
    })
}

struct VaultWalkContext<'a> {
    input_id: &'a str,
    parent_container: &'a str,
    cipher_combo: CipherCombo,
    config: &'a RecoveryConfig,
    cancelled: &'a AtomicBool,
    sink: &'a mut dyn ArtifactSink,
    decrypted_names: &'a mut Vec<String>,
    decrypted_file_count: &'a mut u64,
    bytes_read: &'a mut u64,
    derived_files: &'a mut u64,
    derived_bytes: &'a mut u64,
    warnings: &'a mut u64,
    seen_c9r_paths: HashSet<PathBuf>,
}

fn walk_cryptomator_data_dir(
    vault_root: &Path,
    keys: &UnlockedMasterKeys,
    ctx: &mut VaultWalkContext<'_>,
) -> Result<(), PluginError> {
    let data_dir = vault_root.join("d");
    let d_meta = match fs::symlink_metadata(&data_dir) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if d_meta.file_type().is_symlink() || !d_meta.is_dir() {
        ctx.sink.warning(Warning {
            code: "SYMLINK_REJECTED".into(),
            message: "Rejected Cryptomator data directory 'd' because it is a symlink or not a directory".into(),
        })?;
        *ctx.warnings += 1;
        return Ok(());
    }

    let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
    let mut visited_dir_ids: HashSet<String> = HashSet::new();
    queue.push_back((String::new(), String::new(), 0));
    visited_dir_ids.insert(String::new());

    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;

    while let Some((dir_id, virtual_prefix, depth)) = queue.pop_front() {
        check_cancelled(ctx.cancelled)?;
        if dirs_visited >= MAX_WALK_DIRS {
            break;
        }
        dirs_visited += 1;

        let Ok((p2, p30)) = keys.hash_directory_id(&dir_id) else {
            continue;
        };
        let level1 = data_dir.join(&p2);
        let Ok(l1_meta) = fs::symlink_metadata(&level1) else {
            continue;
        };
        if l1_meta.file_type().is_symlink() || !l1_meta.is_dir() {
            ctx.sink.warning(Warning {
                code: "SYMLINK_REJECTED".into(),
                message: "Skipped symlink in Cryptomator directory shard".into(),
            })?;
            *ctx.warnings += 1;
            continue;
        }

        let dir_path = level1.join(&p30);
        let Ok(dir_meta) = fs::symlink_metadata(&dir_path) else {
            continue;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            ctx.sink.warning(Warning {
                code: "SYMLINK_REJECTED".into(),
                message: "Skipped symlink in Cryptomator directory bucket".into(),
            })?;
            *ctx.warnings += 1;
            continue;
        }

        let Ok(read_dir) = fs::read_dir(&dir_path) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = read_dir
            .filter_map(|res| res.ok().map(|e| e.path()))
            .collect();
        entries.sort();

        for entry_path in entries {
            check_cancelled(ctx.cancelled)?;
            if entries_visited >= MAX_WALK_ENTRIES {
                break;
            }
            entries_visited += 1;

            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                ctx.sink.warning(Warning {
                    code: "SYMLINK_REJECTED".into(),
                    message: "Skipped symlink encountered inside Cryptomator vault".into(),
                })?;
                *ctx.warnings += 1;
                continue;
            }

            let Some(file_name) = entry_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if file_name.len() > 4 && file_name[file_name.len() - 4..].eq_ignore_ascii_case(".c9r")
            {
                let decrypted_name = match keys.decrypt_filename(file_name, &dir_id) {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                if meta.is_file() {
                    handle_decrypted_c9r_file(
                        &entry_path,
                        &decrypted_name,
                        &virtual_prefix,
                        keys,
                        ctx,
                    )?;
                } else if meta.is_dir() {
                    if !is_safe_filename(&decrypted_name) {
                        ctx.sink.warning(Warning {
                            code: "UNSAFE_FILENAME_REJECTED".into(),
                            message: "Rejected decrypted subdirectory name containing path traversal or control characters".into(),
                        })?;
                        *ctx.warnings += 1;
                        continue;
                    }
                    let dir_id_file = entry_path.join("dir.c9r");
                    if let Ok(raw_id) = read_bounded_regular_file(&dir_id_file, MAX_DIR_ID_BYTES)
                        && let Ok(child_id) = std::str::from_utf8(&raw_id)
                    {
                        let child_id = child_id.trim_end_matches(['\r', '\n']).to_owned();
                        if depth + 1 <= MAX_WALK_DEPTH && visited_dir_ids.insert(child_id.clone()) {
                            let next_prefix = if virtual_prefix.is_empty() {
                                decrypted_name
                            } else {
                                format!("{virtual_prefix}/{decrypted_name}")
                            };
                            queue.push_back((child_id, next_prefix, depth + 1));
                        }
                    }
                }
            } else if file_name.len() > 4
                && file_name[file_name.len() - 4..].eq_ignore_ascii_case(".c9s")
                && meta.is_dir()
            {
                // Cryptomator shortened-name directory: name.c9s + (contents.c9r | dir.c9r).
                let name_file = entry_path.join("name.c9s");
                let Ok(raw_name) = read_bounded_regular_file(&name_file, MAX_DIR_ID_BYTES) else {
                    continue;
                };
                let Ok(full_c9r_name) = std::str::from_utf8(&raw_name) else {
                    continue;
                };
                let Ok(decrypted_name) = keys.decrypt_filename(full_c9r_name.trim(), &dir_id) else {
                    continue;
                };
                let contents_path = entry_path.join("contents.c9r");
                let dir_id_file = entry_path.join("dir.c9r");
                if fs::symlink_metadata(&contents_path)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                {
                    handle_decrypted_c9r_file(
                        &contents_path,
                        &decrypted_name,
                        &virtual_prefix,
                        keys,
                        ctx,
                    )?;
                } else if let Ok(raw_id) = read_bounded_regular_file(&dir_id_file, MAX_DIR_ID_BYTES)
                    && let Ok(child_id) = std::str::from_utf8(&raw_id)
                {
                    if !is_safe_filename(&decrypted_name) {
                        ctx.sink.warning(Warning {
                            code: "UNSAFE_FILENAME_REJECTED".into(),
                            message: "Rejected decrypted shortened directory name containing path traversal or control characters".into(),
                        })?;
                        *ctx.warnings += 1;
                        continue;
                    }
                    let child_id = child_id.trim_end_matches(['\r', '\n']).to_owned();
                    if depth + 1 <= MAX_WALK_DEPTH && visited_dir_ids.insert(child_id.clone()) {
                        let next_prefix = if virtual_prefix.is_empty() {
                            decrypted_name
                        } else {
                            format!("{virtual_prefix}/{decrypted_name}")
                        };
                        queue.push_back((child_id, next_prefix, depth + 1));
                    }
                }
            }
        }
    }

    Ok(())
}

fn handle_decrypted_c9r_file(
    c9r_path: &Path,
    decrypted_name: &str,
    virtual_prefix: &str,
    keys: &UnlockedMasterKeys,
    ctx: &mut VaultWalkContext<'_>,
) -> Result<(), PluginError> {
    if !is_safe_filename(decrypted_name) {
        ctx.sink.warning(Warning {
            code: "UNSAFE_FILENAME_REJECTED".into(),
            message:
                "Rejected decrypted .c9r filename containing path traversal or control characters"
                    .into(),
        })?;
        *ctx.warnings += 1;
        return Ok(());
    }

    ctx.seen_c9r_paths.insert(c9r_path.to_path_buf());
    let virtual_path = if virtual_prefix.is_empty() {
        decrypted_name.to_owned()
    } else {
        format!("{virtual_prefix}/{decrypted_name}")
    };
    *ctx.decrypted_file_count = ctx.decrypted_file_count.saturating_add(1);
    if ctx.decrypted_names.len() < MAX_REPORTED_FILENAMES {
        ctx.decrypted_names.push(virtual_path);
    }

    let Some(out_dir) = ctx.config.output_directory.as_ref() else {
        return Ok(());
    };
    if *ctx.derived_files >= ctx.config.max_derived_files {
        return Ok(());
    }
    let remaining_bytes = ctx
        .config
        .max_derived_bytes
        .saturating_sub(*ctx.derived_bytes);
    if remaining_bytes == 0 {
        return Ok(());
    }

    let ciphertext = match read_bounded_regular_file(c9r_path, ctx.config.max_input_bytes) {
        Ok(b) => b,
        Err(PluginError::InputLimit) => {
            ctx.sink.warning(Warning {
                code: "C9R_SKIPPED_LIMIT".into(),
                message: "Skipped .c9r file exceeding bounded input limit or not a regular file"
                    .into(),
            })?;
            *ctx.warnings += 1;
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    *ctx.bytes_read = ctx.bytes_read.saturating_add(ciphertext.len() as u64);

    match keys.decrypt_file(
        ctx.cipher_combo,
        &ciphertext,
        remaining_bytes as usize,
        Some(ctx.cancelled),
    ) {
        Ok(plaintext) => {
            let seq = *ctx.derived_files;
            let derived = write_derived_file(
                out_dir,
                ctx.input_id,
                seq,
                decrypted_name,
                ctx.parent_container,
                &plaintext,
            )?;
            *ctx.derived_bytes = ctx.derived_bytes.saturating_add(derived.size);
            *ctx.derived_files += 1;
            ctx.sink.derived_file(derived)?;
        }
        Err(CryptomatorError::Cancelled) => return Err(PluginError::Cancelled),
        Err(CryptomatorError::OutputLimitExceeded) => {
            ctx.sink.warning(Warning {
                code: "DERIVED_OUTPUT_LIMIT".into(),
                message: "Skipped .c9r payload exceeding remaining derived output byte budget"
                    .into(),
            })?;
            *ctx.warnings += 1;
        }
        Err(_) => {
            ctx.sink.warning(Warning {
                code: "C9R_DECRYPTION_FAILED".into(),
                message: "Skipped .c9r file that failed authenticated decryption".into(),
            })?;
            *ctx.warnings += 1;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_cryptomator_attributes(
    jwt: Option<&ParsedVaultJwt>,
    mk: Option<&ParsedMasterkey>,
    format_version: Option<u32>,
    cipher_combo: CipherCombo,
    decryption_status: &str,
    jwt_verified: Option<bool>,
    version_mac_verified: Option<bool>,
    decrypted_names: &[String],
    decrypted_file_count: u64,
) -> Map<String, Value> {
    let mut attrs = Map::new();
    attrs.insert("vault_type".into(), json!("Cryptomator"));
    attrs.insert("decryption_status".into(), json!(decryption_status));
    attrs.insert(
        "vault_id".into(),
        jwt.and_then(|j| j.payload.jti.as_deref())
            .map_or(Value::Null, |id| json!(id)),
    );
    attrs.insert(
        "format_version".into(),
        format_version.map_or(Value::Null, |v| json!(v)),
    );
    attrs.insert(
        "vault_format".into(),
        format_version.map_or(Value::Null, |v| json!(v)),
    );
    attrs.insert("cipher_combo".into(), json!(cipher_combo.as_str()));
    if let Some(threshold) = jwt.and_then(|j| j.payload.shortening_threshold) {
        attrs.insert("shortening_threshold".into(), json!(threshold));
    }
    if let Some(kid) = jwt.and_then(|j| j.header.kid.as_deref()) {
        attrs.insert("key_id".into(), json!(kid));
    }
    if let Some(verified) = jwt_verified {
        attrs.insert("jwt_verified".into(), json!(verified));
    }
    if let Some(verified) = version_mac_verified {
        attrs.insert("version_mac_verified".into(), json!(verified));
    }
    if let Some(masterkey) = mk {
        let scrypt_params = json!({
            "cost_param": masterkey.scrypt_cost_param,
            "block_size": masterkey.scrypt_block_size,
            "parallelization": 1,
            "salt_len": masterkey.scrypt_salt.len(),
        });
        attrs.insert("scrypt_params".into(), scrypt_params);
        attrs.insert(
            "kdf_summary".into(),
            json!({
                "algorithm": "scrypt",
                "n": masterkey.scrypt_cost_param,
                "r": masterkey.scrypt_block_size,
                "p": 1,
                "salt_len": masterkey.scrypt_salt.len(),
            }),
        );
    } else {
        attrs.insert("scrypt_params".into(), Value::Null);
        attrs.insert("kdf_summary".into(), Value::Null);
    }
    attrs.insert("decrypted_file_names".into(), json!(decrypted_names));
    attrs.insert("decrypted_file_count".into(), json!(decrypted_file_count));
    attrs
}

fn build_vault_artifact(
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
    attributes: Map<String, Value>,
) -> Artifact {
    Artifact {
        artifact_type: "crypto.cloud_vault".into(),
        category: "encryption".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.to_owned(),
            parser_version: PLUGIN_VERSION.to_owned(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "private".into(),
    }
}

fn write_derived_file(
    output_dir: &Path,
    input_id: &str,
    seq: u64,
    sanitized_name: &str,
    parent_container: &str,
    plaintext: &[u8],
) -> Result<DerivedFile, PluginError> {
    if !is_safe_filename(sanitized_name) {
        return Err(PluginError::Malformed("unsafe derived filename"));
    }
    let dir_meta = fs::symlink_metadata(output_dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(PluginError::InvalidConfig);
    }

    let safe_bucket = sanitize_bucket_component(input_id);
    let bucket_dir = output_dir.join(&safe_bucket);
    if !bucket_dir.exists() {
        fs::create_dir(&bucket_dir)?;
    }
    let bucket_meta = fs::symlink_metadata(&bucket_dir)?;
    if bucket_meta.file_type().is_symlink() || !bucket_meta.is_dir() {
        return Err(PluginError::InputLimit);
    }

    let disk_name = format!("{seq:04}_{sanitized_name}");
    if !is_safe_filename(&disk_name) {
        return Err(PluginError::Malformed("unsafe derived disk filename"));
    }
    let dest_path = bucket_dir.join(&disk_name);
    let relative_path = format!("{safe_bucket}/{disk_name}");

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest_path)?;
    file.write_all(plaintext)?;
    file.flush()?;

    let canonical = dest_path.canonicalize()?;
    let canonical_root = output_dir.canonicalize()?;
    if !canonical.starts_with(&canonical_root) || canonical == canonical_root {
        let _ = fs::remove_file(&dest_path);
        return Err(PluginError::InputLimit);
    }

    Ok(DerivedFile {
        path: canonical,
        relative_path,
        name: sanitized_name.to_owned(),
        relationship: "decrypted_copy".into(),
        sensitivity: "restricted".into(),
        parent_container: parent_container.to_owned(),
        size: plaintext.len() as u64,
        sha256: sha256_hex(plaintext),
    })
}

fn sanitize_bucket_component(input_id: &str) -> String {
    let mut cleaned: String = input_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    if cleaned.is_empty() {
        cleaned.push_str("vault");
    }
    cleaned
}

fn find_companion_or_sibling(input: &InputMessage, basename: &str) -> Option<PathBuf> {
    if !is_safe_filename(basename) {
        return None;
    }
    for companion in &input.companions {
        let matches = companion
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(basename));
        if matches
            && fs::symlink_metadata(companion)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            return Some(companion.clone());
        }
    }
    let sibling = input.staged_path.parent()?.join(basename);
    if fs::symlink_metadata(&sibling).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
        return Some(sibling);
    }
    None
}

fn find_cryptomator_metadata_for_c9r(input: &InputMessage, basename: &str) -> Option<PathBuf> {
    if let Some(found) = find_companion_or_sibling(input, basename) {
        return Some(found);
    }
    let mut current = input.staged_path.parent();
    for _ in 0..4 {
        let dir = current?;
        let meta = fs::symlink_metadata(dir).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
        let candidate = dir.join(basename);
        if fs::symlink_metadata(&candidate)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            return Some(candidate);
        }
        current = dir.parent();
    }
    None
}

fn classify_input_path(path: &str) -> Option<InputKind> {
    let basename = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let lower = basename.to_ascii_lowercase();
    if lower == "vault.cryptomator" {
        Some(InputKind::CryptomatorVaultJwt)
    } else if lower == "masterkey.cryptomator" {
        Some(InputKind::CryptomatorMasterkey)
    } else if lower.ends_with(".c9r") && lower.len() > 4 {
        Some(InputKind::CryptomatorC9r)
    } else if lower == ".encfs6.xml" || lower == "encfs6.xml" {
        Some(InputKind::EncfsXml)
    } else {
        None
    }
}

fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    for key in ["source_path", "sourcePath", "path", "original_path"] {
        if let Some(s) = input.metadata.get(key).and_then(Value::as_str)
            && !s.is_empty()
            && !s.contains('\0')
        {
            return Ok(s.to_owned());
        }
    }
    input
        .staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or(PluginError::InvalidContext)
}

/// Read a regular, non-symlink file bounded strictly by `max_bytes`.
pub fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, PluginError> {
    let meta = fs::symlink_metadata(path).map_err(|_| PluginError::InputLimit)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let mut out = Vec::with_capacity(meta.len().min(64 * 1024) as usize);
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(PluginError::InputLimit);
    }
    Ok(out)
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
