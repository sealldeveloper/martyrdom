//! Opt-in, bounded offline authenticator backup decryption and TOTP/HOTP recovery
//! supporting Aegis, 2FAS, andOTP, Ente Auth, and Google Authenticator exports.

pub mod crypto;
pub mod parser;

use crate::parser::{
    AppKind, DecryptionStatus, ParseError, RecoveryOutcome, TotpEntry, process_backup,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const PLUGIN_ID: &str = "org.martyrdom.auth.backup-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 10_000;
pub const MAX_RECORDS_LIMIT: usize = 50_000;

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

impl Drop for Artifact {
    fn drop(&mut self) {
        if let Some(Value::String(secret)) = self.attributes.get_mut("secret") {
            secret.zeroize();
        }
    }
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
    pub max_records: usize,
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let obj = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["authenticatorPassword", "maxInputBytes", "maxRecords"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let password = obj
            .get("authenticatorPassword")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj
            .get("maxRecords")
            .map_or(Ok(DEFAULT_MAX_RECORDS), |val| {
                val.as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n > 0 && *n <= MAX_RECORDS_LIMIT)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            password,
            max_input_bytes,
            max_records,
        })
    }

    pub fn password_str(&self) -> Option<&str> {
        self.password.as_deref().map(String::as_str)
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral authenticator recovery configuration")]
    InvalidConfig,
    #[error("invalid authenticator backup source context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("authenticator backup file is malformed or unsupported")]
    Malformed,
    #[error("KDF work factor exceeds bounded safety limits")]
    WorkFactorLimit,
    #[error("supplied password failed authenticated authenticator backup decryption")]
    DecryptionFailed,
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
            Self::Malformed => "MALFORMED_AUTHENTICATOR_BACKUP",
            Self::WorkFactorLimit => "KDF_WORK_FACTOR_LIMIT",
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

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = format!("{:x}", Sha256::digest(&*bytes));
    check(&cancelled)?;

    let outcome = process_backup(
        &bytes,
        &source,
        config.password_str(),
        config.max_records,
        Some(&cancelled),
    )
    .map_err(map_parse_error)?;

    match outcome {
        RecoveryOutcome::Locked {
            app,
            kdf_summary,
            operation,
        } => {
            sink.artifact(build_status_artifact(
                app,
                DecryptionStatus::Locked,
                &kdf_summary,
                &source,
                &input.input_id,
                operation,
                &sha256,
            ))?;
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Encrypted authenticator backup detected (password required)",
            )?;
            Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                recovered: 0,
                cancelled: false,
            })
        }
        RecoveryOutcome::WrongPassword {
            app,
            kdf_summary,
            operation,
        } => {
            sink.artifact(build_status_artifact(
                app,
                DecryptionStatus::WrongPassword,
                &kdf_summary,
                &source,
                &input.input_id,
                operation,
                &sha256,
            ))?;
            Err(PluginError::DecryptionFailed)
        }
        RecoveryOutcome::Entries {
            entries, operation, ..
        } => {
            let mut emitted = 0u64;
            for entry in entries {
                check(&cancelled)?;
                sink.artifact(build_entry_artifact(
                    entry,
                    &source,
                    &input.input_id,
                    operation,
                    &sha256,
                ))?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Authenticator backup recovery complete",
            )?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: 0,
                bytes_read,
                recovered: emitted,
                cancelled: false,
            })
        }
    }
}

fn build_entry_artifact(
    entry: TotpEntry,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("app".into(), json!(entry.app.as_str()));
    attributes.insert(
        "decryption_status".into(),
        json!(entry.decryption_status.as_str()),
    );
    attributes.insert("otp_type".into(), json!(entry.otp_type));
    attributes.insert("issuer".into(), json!(entry.issuer));
    attributes.insert("account_name".into(), json!(entry.account_name));
    attributes.insert("secret".into(), json!(entry.secret.as_str()));
    attributes.insert("algorithm".into(), json!(entry.algorithm));
    attributes.insert("digits".into(), json!(entry.digits));
    attributes.insert("period".into(), json!(entry.period));
    attributes.insert("counter".into(), json!(entry.counter));
    attributes.insert("note".into(), json!(entry.note));
    attributes.insert("kdf_summary".into(), json!(entry.kdf_summary));
    attributes.insert("secret_fields".into(), json!(["secret"]));

    Artifact {
        artifact_type: "auth.totp_entry".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "secret".into(),
    }
}

fn build_status_artifact(
    app: AppKind,
    status: DecryptionStatus,
    kdf_summary: &str,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("app".into(), json!(app.as_str()));
    attributes.insert("decryption_status".into(), json!(status.as_str()));
    attributes.insert("otp_type".into(), Value::Null);
    attributes.insert("issuer".into(), Value::Null);
    attributes.insert("account_name".into(), Value::Null);
    attributes.insert("algorithm".into(), Value::Null);
    attributes.insert("digits".into(), Value::Null);
    attributes.insert("period".into(), Value::Null);
    attributes.insert("counter".into(), Value::Null);
    attributes.insert("note".into(), Value::Null);
    attributes.insert("kdf_summary".into(), json!(kdf_summary));
    attributes.insert("secret_fields".into(), json!([]));

    Artifact {
        artifact_type: "auth.totp_entry".into(),
        category: "credential-access".into(),
        timestamp: None,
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

fn check(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() || open_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(open_meta.len() as usize));
    file.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or(PluginError::InvalidContext)
}

fn map_parse_error(err: ParseError) -> PluginError {
    match err {
        ParseError::Malformed => PluginError::Malformed,
        ParseError::WorkFactorLimit => PluginError::WorkFactorLimit,
        ParseError::RecordLimit => PluginError::InputLimit,
        ParseError::Cancelled => PluginError::Cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_allowlist_and_password_redaction() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({
                "authenticatorPassword": "valid-password",
                "maxInputBytes": 1024,
                "maxRecords": 50
            }))
            .is_ok()
        );

        let err = RecoveryConfig::from_json(&json!({"authenticatorPassword": ""}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let sentinel = "SecretVaultPassword\0WithNull";
        let err = RecoveryConfig::from_json(&json!({"authenticatorPassword": sentinel}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("SecretVaultPassword"));

        let err = RecoveryConfig::from_json(&json!({"unexpectedKey": "LeakMeNot"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("LeakMeNot"));

        assert!(RecoveryConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({"maxInputBytes": MAX_INPUT_BYTES + 1})).is_err()
        );
        assert!(RecoveryConfig::from_json(&json!({"maxRecords": 0})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({"maxRecords": MAX_RECORDS_LIMIT + 1})).is_err()
        );
    }
}
