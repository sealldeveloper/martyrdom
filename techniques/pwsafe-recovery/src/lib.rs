//! Opt-in, bounded offline Password Safe V3 (`.psafe3`) vault decryption and
//! authenticated entry recovery for Martyrdom.

pub mod crypto;
pub mod parser;

use crate::{
    crypto::{CryptoError, decrypt_body, parse_envelope},
    parser::{ParseError, parse_and_authenticate},
};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.password.pwsafe-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_PASSWORD_BYTES: usize = 1024;

const VAULT_FORMAT: &str = "pwsafe_v3";
const DECRYPTION_METHOD: &str = "pwsafe_v3_sha256_twofish_cbc_hmac_sha256";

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

/// Zeroized UTF-8 secret text that never reveals itself in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(pub Zeroizing<String>);

impl SecretText {
    pub fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for SecretText {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: &'static str,
    pub category: &'static str,
    pub timestamp: Option<String>,
    pub attributes: VaultEntryAttributes,
    pub provenance: Provenance,
    pub sensitivity: &'static str,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct VaultEntryAttributes {
    pub vault_format: &'static str,
    pub decryption_state: &'static str,
    pub decryption_method: &'static str,
    pub decryption_authenticated: bool,
    pub iterations: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_saved_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_saved_by_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pmtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub atime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rmtime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protected_entry: Option<bool>,
    pub secret_fields: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: &'static str,
    pub parser_version: &'static str,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub entries: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub recovered: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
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
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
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
            max_input_bytes: HARD_MAX_INPUT_BYTES,
        }
    }
}

impl fmt::Debug for RecoveryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryConfig")
            .field(
                "password",
                &self.password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_input_bytes", &self.max_input_bytes)
            .finish()
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["pwsafePassword", "maxInputBytes"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let password = obj
            .get("pwsafePassword")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > MAX_PASSWORD_BYTES || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;
        let max_input_bytes = obj
            .get("maxInputBytes")
            .map_or(Ok(HARD_MAX_INPUT_BYTES), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_INPUT_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;
        Ok(Self {
            password,
            max_input_bytes,
        })
    }

    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral Password Safe recovery configuration")]
    InvalidConfig,
    #[error("invalid input metadata context")]
    InvalidContext,
    #[error("input must be a regular non-symlink .psafe3 file")]
    UnsupportedInput,
    #[error("input exceeds the configured size limit")]
    InputLimit,
    #[error("Password Safe V3 vault file is malformed or unsupported")]
    Malformed,
    #[error("Password Safe V3 key stretching work factor exceeds safety limit")]
    WorkFactor,
    #[error("Password Safe V3 authentication or HMAC verification failed")]
    AuthenticationFailed,
    #[error("recovered entry or protocol output limit exceeded")]
    OutputLimit,
    #[error("operation cancelled")]
    Cancelled,
    #[error("input/output operation failed")]
    Io(#[from] std::io::Error),
    #[error("JSON processing failed")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_PSAFE3",
            Self::WorkFactor => "WORK_FACTOR_LIMIT",
            Self::AuthenticationFailed => "AUTHENTICATION_FAILED",
            Self::OutputLimit => "OUTPUT_LIMIT",
            Self::Cancelled => "CANCELLED",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit | Self::Cancelled | Self::Json(_)
        )
    }
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    let raw = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = raw.len() as u64;
    let sha256 = hex::encode(Sha256::digest(&*raw));
    check(&cancelled)?;

    let envelope = parse_envelope(&raw).map_err(map_crypto_error)?;

    let Some(password) = config.password.as_ref() else {
        sink.artifact(build_secret_required_artifact(
            &source,
            &input.input_id,
            &sha256,
            envelope.iterations,
        ))?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "Password Safe V3 vault detected (passphrase required)",
        )?;
        return Ok(ParseStats {
            artifacts: 1,
            entries: 0,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    };

    let decrypted =
        decrypt_body(&envelope, password.as_str(), Some(&cancelled)).map_err(map_crypto_error)?;
    let parsed = parse_and_authenticate(&decrypted, Some(&cancelled)).map_err(map_parse_error)?;
    drop(decrypted);
    check(&cancelled)?;

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    for entry in parsed.entries {
        check(&cancelled)?;
        let mut secret_fields = Vec::new();
        if entry.password.is_some() {
            secret_fields.push("password");
        }
        if entry.notes.is_some() {
            secret_fields.push("notes");
        }
        let has_secret = !secret_fields.is_empty();
        let sensitivity = if has_secret { "secret" } else { "private" };
        if has_secret {
            recovered += 1;
        }
        let timestamp = entry
            .rmtime
            .clone()
            .or_else(|| entry.pmtime.clone())
            .or_else(|| entry.ctime.clone());

        let artifact = Artifact {
            artifact_type: "vault.entry",
            category: "credential-access",
            timestamp,
            attributes: VaultEntryAttributes {
                vault_format: VAULT_FORMAT,
                decryption_state: "decrypted",
                decryption_method: DECRYPTION_METHOD,
                decryption_authenticated: true,
                iterations: envelope.iterations,
                database_version: parsed.header.database_version.clone(),
                database_uuid: parsed.header.database_uuid.clone(),
                database_name: parsed.header.database_name.clone(),
                last_saved_at: parsed.header.last_saved_at.clone(),
                last_saved_by_app: parsed.header.last_saved_by_app.clone(),
                uuid: entry.uuid,
                group: entry.group,
                title: entry.title,
                username: entry.username,
                url: entry.url,
                email: entry.email,
                notes: entry.notes.map(SecretText::new),
                password: entry.password.map(SecretText::new),
                ctime: entry.ctime,
                pmtime: entry.pmtime,
                atime: entry.atime,
                xtime: entry.xtime,
                rmtime: entry.rmtime,
                protected_entry: entry.protected_entry,
                secret_fields,
            },
            provenance: Provenance {
                source: source.clone(),
                input_id: input.input_id.clone(),
                operation: "authenticated offline Password Safe V3 vault decryption".into(),
                parser: PLUGIN_ID,
                parser_version: PLUGIN_VERSION,
                sha256: sha256.clone(),
            },
            sensitivity,
        };
        sink.artifact(artifact)?;
        emitted += 1;
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Password Safe V3 vault decryption complete",
    )?;
    Ok(ParseStats {
        artifacts: emitted,
        entries: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

fn build_secret_required_artifact(
    source: &str,
    input_id: &str,
    sha256: &str,
    iterations: u32,
) -> Artifact {
    Artifact {
        artifact_type: "vault.entry",
        category: "credential-access",
        timestamp: None,
        attributes: VaultEntryAttributes {
            vault_format: VAULT_FORMAT,
            decryption_state: "secret_required",
            decryption_method: DECRYPTION_METHOD,
            decryption_authenticated: false,
            iterations,
            database_version: None,
            database_uuid: None,
            database_name: None,
            last_saved_at: None,
            last_saved_by_app: None,
            uuid: None,
            group: None,
            title: None,
            username: None,
            url: None,
            email: None,
            notes: None,
            password: None,
            ctime: None,
            pmtime: None,
            atime: None,
            xtime: None,
            rmtime: None,
            protected_entry: None,
            secret_fields: Vec::new(),
        },
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: "offline Password Safe V3 vault inspection (passphrase required)".into(),
            parser: PLUGIN_ID,
            parser_version: PLUGIN_VERSION,
            sha256: sha256.to_owned(),
        },
        sensitivity: "restricted",
    }
}

fn map_crypto_error(err: CryptoError) -> PluginError {
    match err {
        CryptoError::Malformed => PluginError::Malformed,
        CryptoError::WorkFactorLimit => PluginError::WorkFactor,
        CryptoError::AuthenticationFailed => PluginError::AuthenticationFailed,
        CryptoError::Cancelled => PluginError::Cancelled,
    }
}

fn map_parse_error(err: ParseError) -> PluginError {
    match err {
        ParseError::AuthenticationFailed => PluginError::AuthenticationFailed,
        ParseError::OutputLimit => PluginError::OutputLimit,
        ParseError::Cancelled => PluginError::Cancelled,
    }
}

fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > 16 * 1024 {
        return Err(PluginError::UnsupportedInput);
    }
    let before = std::fs::symlink_metadata(path)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if before.len() == 0 {
        return Err(PluginError::Malformed);
    }
    if before.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let after = file.metadata()?;
    if !after.is_file() || after.len() != before.len() {
        return Err(PluginError::UnsupportedInput);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if after.dev() != before.dev() || after.ino() != before.ino() {
            return Err(PluginError::UnsupportedInput);
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(before.len() as usize));
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
}

fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    let raw = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"));
    match raw {
        None => Ok("staged Password Safe V3 vault".into()),
        Some(value) => value
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
            .map(str::to_owned)
            .ok_or(PluginError::InvalidContext),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_validation_is_strict_and_redacted() {
        let default_cfg = RecoveryConfig::from_json(&json!({})).unwrap();
        assert!(!default_cfg.has_password());
        assert_eq!(default_cfg.max_input_bytes, HARD_MAX_INPUT_BYTES);

        let valid_cfg = RecoveryConfig::from_json(&json!({
            "pwsafePassword": "correct-horse-battery-staple",
            "maxInputBytes": 1024
        }))
        .unwrap();
        assert!(valid_cfg.has_password());
        assert!(!format!("{valid_cfg:?}").contains("correct-horse-battery-staple"));

        let err = RecoveryConfig::from_json(&json!({"pwsafePassword": ""}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let nul_sentinel = "secret-sentinel-value\0nul";
        let err = RecoveryConfig::from_json(&json!({"pwsafePassword": nul_sentinel}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secret-sentinel-value"));

        let long_pw = "a".repeat(MAX_PASSWORD_BYTES + 1);
        let err = RecoveryConfig::from_json(&json!({"pwsafePassword": long_pw}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let err = RecoveryConfig::from_json(&json!({"unknownField": "leaked-val"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("leaked-val"));

        let err = RecoveryConfig::from_json(&json!({"maxInputBytes": HARD_MAX_INPUT_BYTES + 1}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
    }
}
