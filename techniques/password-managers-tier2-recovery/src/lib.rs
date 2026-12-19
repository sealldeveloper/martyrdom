//! Opt-in, bounded offline tier-2 password manager vault decryption and credential recovery
//! for Martyrdom: KeePass 1.x (`.kdb`), LastPass (`LPAV`), Dashlane (`.dash` / JSON),
//! and Enpass (`vault.json` + SQLCipher `vault.enpassdb`).

pub mod dashlane;
pub mod enpass;
pub mod keepass1;
pub mod lastpass;

use crate::{
    dashlane::{DashlaneDocument, DashlaneError},
    enpass::EnpassError,
    keepass1::KdbError,
    lastpass::LastPassError,
};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::OpenOptions,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.password.managers-tier2-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 10_000;
pub const HARD_MAX_RECORDS: usize = 100_000;
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const MAX_EMAIL_BYTES: usize = 512;
pub const MAX_KEYFILE_BYTES: usize = 65_536;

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
    pub vault_type: &'static str,
    pub decryption_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_or_folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub kdf_summary: String,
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
    vault_password: Option<Zeroizing<String>>,
    vault_email: Option<Zeroizing<String>>,
    keyfile_bytes: Option<Zeroizing<Vec<u8>>>,
    pub lastpass_iterations: Option<u32>,
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            vault_password: None,
            vault_email: None,
            keyfile_bytes: None,
            lastpass_iterations: None,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl fmt::Debug for RecoveryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryConfig")
            .field(
                "vault_password",
                &self.vault_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "vault_email",
                &self.vault_email.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "keyfile_bytes",
                &self.keyfile_bytes.as_ref().map(|_| "[REDACTED]"),
            )
            .field("lastpass_iterations", &self.lastpass_iterations)
            .field("max_input_bytes", &self.max_input_bytes)
            .field("max_records", &self.max_records)
            .finish()
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "vaultPassword",
            "vaultEmail",
            "lastpassIterations",
            "keyfileHex",
            "maxInputBytes",
            "maxRecords",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let vault_password = obj
            .get("vaultPassword")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > MAX_PASSWORD_BYTES || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let vault_email = obj
            .get("vaultEmail")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?.trim();
                if s.is_empty() || s.len() > MAX_EMAIL_BYTES || s.chars().any(char::is_control) {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let lastpass_iterations = obj
            .get("lastpassIterations")
            .map(|val| {
                let n = val.as_u64().ok_or(PluginError::InvalidConfig)?;
                let iters = u32::try_from(n).map_err(|_| PluginError::InvalidConfig)?;
                if iters == 0 || iters > lastpass::MAX_LASTPASS_ITERATIONS {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(iters)
            })
            .transpose()?;

        let keyfile_bytes = obj
            .get("keyfileHex")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?.trim();
                if s.is_empty()
                    || !s.len().is_multiple_of(2)
                    || s.len() / 2 > MAX_KEYFILE_BYTES
                    || !s.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(PluginError::InvalidConfig);
                }
                let decoded = hex::decode(s).map_err(|_| PluginError::InvalidConfig)?;
                Ok(Zeroizing::new(decoded))
            })
            .transpose()?;

        let max_input_bytes = obj
            .get("maxInputBytes")
            .map_or(Ok(HARD_MAX_INPUT_BYTES), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_INPUT_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        let max_records = obj
            .get("maxRecords")
            .map_or(Ok(DEFAULT_MAX_RECORDS), |val| {
                val.as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n > 0 && *n <= HARD_MAX_RECORDS)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            vault_password,
            vault_email,
            keyfile_bytes,
            lastpass_iterations,
            max_input_bytes,
            max_records,
        })
    }

    pub fn has_password(&self) -> bool {
        self.vault_password.is_some()
    }

    pub fn has_keyfile(&self) -> bool {
        self.keyfile_bytes.is_some()
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral password manager recovery configuration")]
    InvalidConfig,
    #[error("invalid input metadata context")]
    InvalidContext,
    #[error("input must be a regular non-symlink vault file")]
    UnsupportedInput,
    #[error("input exceeds the configured size limit")]
    InputLimit,
    #[error("password manager vault file is malformed or unsupported")]
    Malformed,
    #[error("vault key derivation work factor exceeds safety limit")]
    WorkFactor,
    #[error("vault authentication or decryption failed")]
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
            Self::Malformed => "MALFORMED_VAULT",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultKind {
    KeePassKdb1,
    LastPass,
    Dashlane,
    EnpassJson,
    EnpassDb,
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

    let kind = detect_format(&raw, &source, &input.staged_path)?;

    match kind {
        VaultKind::KeePassKdb1 => recover_keepass1(
            &raw,
            config,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        ),
        VaultKind::LastPass => recover_lastpass(
            &raw,
            config,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        ),
        VaultKind::Dashlane => recover_dashlane(
            &raw,
            config,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        ),
        VaultKind::EnpassJson => recover_enpass_json(
            &raw,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        ),
        VaultKind::EnpassDb => recover_enpass_db(
            &raw,
            &input.companions,
            config,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn recover_keepass1(
    raw: &[u8],
    config: &RecoveryConfig,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (header, ciphertext) = keepass1::parse_header(raw).map_err(map_kdb_error)?;
    let kdf_summary = header.kdf_summary();

    if config.vault_password.is_none() && config.keyfile_bytes.is_none() {
        sink.artifact(build_status_artifact(
            "keepass_kdb1",
            "locked",
            Some("KeePass 1.x vault (passphrase required)".into()),
            kdf_summary,
            source,
            input_id,
            "offline KeePass 1.x header inspection (passphrase required)",
            sha256,
        ))?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "KeePass 1.x vault detected (passphrase required)",
        )?;
        return Ok(ParseStats {
            artifacts: 1,
            entries: 0,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    }

    let entries = match keepass1::decrypt_and_parse(
        &header,
        ciphertext,
        config.vault_password.as_deref().map(String::as_str),
        config.keyfile_bytes.as_deref().map(Vec::as_slice),
        config.max_records,
        Some(cancelled),
    ) {
        Ok(entries) => entries,
        Err(KdbError::AuthenticationFailed) => {
            sink.artifact(build_status_artifact(
                "keepass_kdb1",
                "wrong_password",
                Some("KeePass 1.x vault (authentication failed)".into()),
                kdf_summary,
                source,
                input_id,
                "offline KeePass 1.x decryption failed (contents_hash verification failed)",
                sha256,
            ))?;
            return Err(PluginError::AuthenticationFailed);
        }
        Err(err) => return Err(map_kdb_error(err)),
    };

    if entries.is_empty() {
        sink.artifact(build_status_artifact(
            "keepass_kdb1",
            "decrypted",
            Some("KeePass 1.x vault (0 entries)".into()),
            kdf_summary,
            source,
            input_id,
            "offline KeePass 1.x authenticated decryption (empty vault)",
            sha256,
        ))?;
        sink.progress(bytes_read, Some(bytes_read), "KeePass 1.x vault decrypted")?;
        return Ok(ParseStats {
            artifacts: 1,
            entries: 0,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    }

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    for entry in entries {
        check(cancelled)?;
        let (secret_fields, sensitivity) = compute_secret_classification(
            entry.password.is_some(),
            false,
            entry.notes.is_some(),
        );
        if !secret_fields.is_empty() {
            recovered += 1;
        }
        let timestamp = entry.modified_at.clone().or_else(|| entry.created_at.clone());
        sink.artifact(Artifact {
            artifact_type: "vault.entry",
            category: "credential-access",
            timestamp,
            attributes: VaultEntryAttributes {
                vault_type: "keepass_kdb1",
                decryption_status: "decrypted",
                title: entry.title,
                username: entry.username,
                email: None,
                url: entry.url,
                group_or_folder: entry.group_or_folder,
                password: entry.password.map(SecretText::new),
                totp_secret: None,
                notes: entry.notes.map(SecretText::new),
                created_at: entry.created_at,
                modified_at: entry.modified_at,
                expires_at: entry.expires_at,
                kdf_summary: kdf_summary.clone(),
                secret_fields,
            },
            provenance: build_provenance(
                source,
                input_id,
                "offline KeePass 1.x authenticated vault decryption",
                sha256,
            ),
            sensitivity,
        })?;
        emitted += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "KeePass 1.x vault decrypted")?;
    Ok(ParseStats {
        artifacts: emitted,
        entries: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_lastpass(
    raw: &[u8],
    config: &RecoveryConfig,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let vault = lastpass::parse_vault(raw).map_err(map_lastpass_error)?;
    let iterations = vault
        .effective_iterations(config.lastpass_iterations)
        .map_err(map_lastpass_error)?;
    let kdf_summary = vault.kdf_summary(iterations);

    let Some(password) = config.vault_password.as_ref() else {
        sink.artifact(build_status_artifact(
            "lastpass",
            "locked",
            Some("LastPass local vault (passphrase required)".into()),
            kdf_summary,
            source,
            input_id,
            "offline LastPass LPAV vault inspection (passphrase required)",
            sha256,
        ))?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "LastPass local vault detected (passphrase required)",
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

    let effective_email = config
        .vault_email
        .as_deref()
        .map(String::as_str)
        .or(vault.stored_email.as_deref());
    let Some(email) = effective_email else {
        sink.artifact(build_status_artifact(
            "lastpass",
            "wrong_password",
            Some("LastPass local vault (account email required for KDF salt)".into()),
            kdf_summary,
            source,
            input_id,
            "offline LastPass decryption failed (missing vaultEmail salt)",
            sha256,
        ))?;
        return Err(PluginError::AuthenticationFailed);
    };

    let entries = match lastpass::decrypt_accounts(
        &vault,
        password.as_str(),
        email,
        iterations,
        config.max_records,
        Some(cancelled),
    ) {
        Ok(entries) => entries,
        Err(LastPassError::AuthenticationFailed) => {
            sink.artifact(build_status_artifact(
                "lastpass",
                "wrong_password",
                Some("LastPass local vault (decryption failed)".into()),
                kdf_summary,
                source,
                input_id,
                "offline LastPass decryption failed (PKCS#7/UTF-8 validation failed)",
                sha256,
            ))?;
            return Err(PluginError::AuthenticationFailed);
        }
        Err(err) => return Err(map_lastpass_error(err)),
    };

    if entries.is_empty() {
        sink.artifact(build_status_artifact(
            "lastpass",
            "decrypted",
            Some("LastPass local vault (0 accounts)".into()),
            kdf_summary,
            source,
            input_id,
            "offline LastPass vault decryption (empty vault)",
            sha256,
        ))?;
        sink.progress(bytes_read, Some(bytes_read), "LastPass vault decrypted")?;
        return Ok(ParseStats {
            artifacts: 1,
            entries: 0,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    }

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    for entry in entries {
        check(cancelled)?;
        let (secret_fields, sensitivity) = compute_secret_classification(
            entry.password.is_some(),
            entry.totp_secret.is_some(),
            entry.notes.is_some(),
        );
        if !secret_fields.is_empty() {
            recovered += 1;
        }
        let timestamp = entry.modified_at.clone().or_else(|| entry.created_at.clone());
        sink.artifact(Artifact {
            artifact_type: "vault.entry",
            category: "credential-access",
            timestamp,
            attributes: VaultEntryAttributes {
                vault_type: "lastpass",
                decryption_status: "decrypted",
                title: entry.title,
                username: entry.username,
                email: Some(email.to_owned()),
                url: entry.url,
                group_or_folder: entry.group_or_folder,
                password: entry.password.map(SecretText::new),
                totp_secret: entry.totp_secret.map(SecretText::new),
                notes: entry.notes.map(SecretText::new),
                created_at: entry.created_at,
                modified_at: entry.modified_at,
                expires_at: None,
                kdf_summary: kdf_summary.clone(),
                secret_fields,
            },
            provenance: build_provenance(
                source,
                input_id,
                "offline LastPass LPAV vault decryption",
                sha256,
            ),
            sensitivity,
        })?;
        emitted += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "LastPass vault decrypted")?;
    Ok(ParseStats {
        artifacts: emitted,
        entries: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_dashlane(
    raw: &[u8],
    config: &RecoveryConfig,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let document = dashlane::parse_document(raw).map_err(map_dashlane_error)?;
    let (entries, kdf_summary, operation) = match document {
        DashlaneDocument::Encrypted(container) => {
            let summary = container.kdf.summary();
            let Some(password) = config.vault_password.as_ref() else {
                sink.artifact(build_status_artifact(
                    "dashlane",
                    "locked",
                    Some("Dashlane encrypted vault (passphrase required)".into()),
                    summary,
                    source,
                    input_id,
                    "offline Dashlane container inspection (passphrase required)",
                    sha256,
                ))?;
                sink.progress(
                    bytes_read,
                    Some(bytes_read),
                    "Dashlane encrypted vault detected (passphrase required)",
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

            let entries = match dashlane::decrypt_and_parse(
                &container,
                password.as_str(),
                config.max_records,
                Some(cancelled),
            ) {
                Ok(entries) => entries,
                Err(DashlaneError::AuthenticationFailed) => {
                    sink.artifact(build_status_artifact(
                        "dashlane",
                        "wrong_password",
                        Some("Dashlane encrypted vault (HMAC verification failed)".into()),
                        summary,
                        source,
                        input_id,
                        "offline Dashlane decryption failed (HMAC-SHA256 verification failed)",
                        sha256,
                    ))?;
                    return Err(PluginError::AuthenticationFailed);
                }
                Err(err) => return Err(map_dashlane_error(err)),
            };
            (
                entries,
                summary,
                "offline Dashlane HMAC-authenticated vault decryption",
            )
        }
        DashlaneDocument::Plaintext(payload) => {
            let entries =
                dashlane::parse_entries_from_json(&payload, config.max_records, Some(cancelled))
                    .map_err(map_dashlane_error)?;
            (
                entries,
                "dashlane_plaintext_json".to_owned(),
                "offline Dashlane plaintext JSON export parsing",
            )
        }
    };

    if entries.is_empty() {
        sink.artifact(build_status_artifact(
            "dashlane",
            "decrypted",
            Some("Dashlane vault (0 entries)".into()),
            kdf_summary,
            source,
            input_id,
            operation,
            sha256,
        ))?;
        sink.progress(bytes_read, Some(bytes_read), "Dashlane vault decrypted")?;
        return Ok(ParseStats {
            artifacts: 1,
            entries: 0,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    }

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    for entry in entries {
        check(cancelled)?;
        let (secret_fields, sensitivity) = compute_secret_classification(
            entry.password.is_some(),
            entry.totp_secret.is_some(),
            entry.notes.is_some(),
        );
        if !secret_fields.is_empty() {
            recovered += 1;
        }
        let timestamp = entry.modified_at.clone().or_else(|| entry.created_at.clone());
        sink.artifact(Artifact {
            artifact_type: "vault.entry",
            category: "credential-access",
            timestamp,
            attributes: VaultEntryAttributes {
                vault_type: "dashlane",
                decryption_status: "decrypted",
                title: entry.title,
                username: entry.username,
                email: entry.email,
                url: entry.url,
                group_or_folder: entry.group_or_folder,
                password: entry.password.map(SecretText::new),
                totp_secret: entry.totp_secret.map(SecretText::new),
                notes: entry.notes.map(SecretText::new),
                created_at: entry.created_at,
                modified_at: entry.modified_at,
                expires_at: None,
                kdf_summary: kdf_summary.clone(),
                secret_fields,
            },
            provenance: build_provenance(source, input_id, operation, sha256),
            sensitivity,
        })?;
        emitted += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "Dashlane vault decrypted")?;
    Ok(ParseStats {
        artifacts: emitted,
        entries: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

fn recover_enpass_json(
    raw: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let meta = enpass::parse_vault_json(raw).map_err(map_enpass_error)?;
    let title = meta
        .vault_name
        .clone()
        .unwrap_or_else(|| "Enpass vault metadata".to_owned());
    let summary = meta.kdf_summary();
    let timestamp = meta.last_sync.clone();

    sink.artifact(Artifact {
        artifact_type: "vault.entry",
        category: "credential-access",
        timestamp,
        attributes: VaultEntryAttributes {
            vault_type: "enpass",
            decryption_status: "locked",
            title: Some(title),
            username: None,
            email: None,
            url: None,
            group_or_folder: meta.sync_provider,
            password: None,
            totp_secret: None,
            notes: None,
            created_at: None,
            modified_at: meta.last_sync,
            expires_at: None,
            kdf_summary: summary,
            secret_fields: Vec::new(),
        },
        provenance: build_provenance(
            source,
            input_id,
            "offline Enpass vault.json metadata inspection",
            sha256,
        ),
        sensitivity: "private",
    })?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Enpass vault.json metadata parsed",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        entries: 0,
        warnings: 0,
        bytes_read,
        recovered: 0,
        cancelled: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_enpass_db(
    raw: &[u8],
    companions: &[PathBuf],
    config: &RecoveryConfig,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let companion_meta = load_enpass_companion_metadata(companions)?;
    let companion_iters = companion_meta.as_ref().and_then(|m| m.kdf_iterations);
    let inv = enpass::inspect_enpassdb(raw, companion_iters).map_err(map_enpass_error)?;

    let Some(password) = config.vault_password.as_ref() else {
        let title = companion_meta
            .as_ref()
            .and_then(|m| m.vault_name.clone())
            .unwrap_or_else(|| "Enpass SQLCipher database (passphrase required)".to_owned());
        sink.artifact(build_status_artifact(
            "enpass",
            "locked",
            Some(title),
            inv.kdf_summary(),
            source,
            input_id,
            "offline Enpass SQLCipher database inspection (passphrase required)",
            sha256,
        ))?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "Enpass SQLCipher database detected (passphrase required)",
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

    let verified = match enpass::verify_and_decrypt_enpassdb(
        raw,
        password.as_str(),
        companion_iters,
        Some(cancelled),
    ) {
        Ok(v) => v,
        Err(EnpassError::AuthenticationFailed) => {
            sink.artifact(build_status_artifact(
                "enpass",
                "wrong_password",
                Some("Enpass SQLCipher database (HMAC verification failed)".into()),
                inv.kdf_summary(),
                source,
                input_id,
                "offline Enpass SQLCipher Page-1 HMAC verification failed",
                sha256,
            ))?;
            return Err(PluginError::AuthenticationFailed);
        }
        Err(err) => return Err(map_enpass_error(err)),
    };

    let title = companion_meta
        .as_ref()
        .and_then(|m| m.vault_name.clone())
        .unwrap_or_else(|| "Enpass SQLCipher database (HMAC and SQLite header verified)".to_owned());
    let sync_group = companion_meta.as_ref().and_then(|m| m.sync_provider.clone());
    let modified = companion_meta.as_ref().and_then(|m| m.last_sync.clone());

    sink.artifact(Artifact {
        artifact_type: "vault.entry",
        category: "credential-access",
        timestamp: modified.clone(),
        attributes: VaultEntryAttributes {
            vault_type: "enpass",
            decryption_status: "decrypted",
            title: Some(title),
            username: None,
            email: None,
            url: None,
            group_or_folder: sync_group,
            password: None,
            totp_secret: None,
            notes: None,
            created_at: None,
            modified_at: modified,
            expires_at: None,
            kdf_summary: verified.kdf_summary(),
            secret_fields: Vec::new(),
        },
        provenance: build_provenance(
            source,
            input_id,
            "offline Enpass SQLCipher per-page HMAC and SQLite header verification",
            sha256,
        ),
        sensitivity: "private",
    })?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Enpass SQLCipher database verified",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        entries: 1,
        warnings: 0,
        bytes_read,
        recovered: 1,
        cancelled: false,
    })
}

fn load_enpass_companion_metadata(
    companions: &[PathBuf],
) -> Result<Option<enpass::EnpassVaultMetadata>, PluginError> {
    for path in companions {
        let is_vault_json = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("vault.json"));
        if !is_vault_json {
            continue;
        }
        let bytes = read_bounded(path, 16 * 1024 * 1024)?;
        let meta = enpass::parse_vault_json(&bytes).map_err(map_enpass_error)?;
        return Ok(Some(meta));
    }
    Ok(None)
}

fn detect_format(raw: &[u8], source: &str, staged_path: &Path) -> Result<VaultKind, PluginError> {
    // 1. High-confidence magic bytes.
    if keepass1::has_kdb_magic(raw) {
        return Ok(VaultKind::KeePassKdb1);
    }
    if lastpass::has_lpav_magic(raw) {
        return Ok(VaultKind::LastPass);
    }
    if dashlane::has_kwc3_magic(raw) {
        return Ok(VaultKind::Dashlane);
    }

    // 2. Path/filename hints (check source_path and staged_path).
    let candidates = [
        extract_lowercase_filename(source),
        staged_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase),
    ];
    for name in candidates.iter().flatten() {
        if name.ends_with(".kdb") {
            return Ok(VaultKind::KeePassKdb1);
        }
        if name == "vault.enpassdb" || name.ends_with(".enpassdb") {
            return Ok(VaultKind::EnpassDb);
        }
        if name.ends_with(".dash") {
            return Ok(VaultKind::Dashlane);
        }
        if name == "vault.json" {
            return Ok(VaultKind::EnpassJson);
        }
        if name.starts_with("dashlane") && name.ends_with(".json") {
            return Ok(VaultKind::Dashlane);
        }
        if (name.starts_with("lastpass") && name.ends_with(".dat"))
            || name.starts_with("lpsession")
            || (name.contains("_lp") && name.ends_with(".bin"))
        {
            return Ok(VaultKind::LastPass);
        }
    }

    // 3. Content inspection fallback.
    if let Ok(val) = serde_json::from_slice::<Value>(raw) {
        if dashlane::is_dashlane_json(&val) {
            return Ok(VaultKind::Dashlane);
        }
        if enpass::is_enpass_vault_json(&val) {
            return Ok(VaultKind::EnpassJson);
        }
        if let Some(obj) = val.as_object() {
            if obj.contains_key("blob") || obj.contains_key("vault_blob") || obj.contains_key("vault")
            {
                return Ok(VaultKind::LastPass);
            }
        }
    }

    if lastpass::parse_vault(raw).is_ok() {
        return Ok(VaultKind::LastPass);
    }

    Err(PluginError::Malformed)
}

fn extract_lowercase_filename(path_str: &str) -> Option<String> {
    let normalized = path_str.replace('\\', "/");
    let last = normalized.rsplit('/').next()?;
    if last.is_empty() {
        None
    } else {
        Some(last.to_ascii_lowercase())
    }
}

fn compute_secret_classification(
    has_password: bool,
    has_totp: bool,
    has_notes: bool,
) -> (Vec<&'static str>, &'static str) {
    let mut secret_fields = Vec::new();
    if has_password {
        secret_fields.push("password");
    }
    if has_totp {
        secret_fields.push("totp_secret");
    }
    if has_notes {
        secret_fields.push("notes");
    }
    let sensitivity = if secret_fields.is_empty() {
        "private"
    } else {
        "secret"
    };
    (secret_fields, sensitivity)
}

#[allow(clippy::too_many_arguments)]
fn build_status_artifact(
    vault_type: &'static str,
    decryption_status: &'static str,
    title: Option<String>,
    kdf_summary: String,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    Artifact {
        artifact_type: "vault.entry",
        category: "credential-access",
        timestamp: None,
        attributes: VaultEntryAttributes {
            vault_type,
            decryption_status,
            title,
            username: None,
            email: None,
            url: None,
            group_or_folder: None,
            password: None,
            totp_secret: None,
            notes: None,
            created_at: None,
            modified_at: None,
            expires_at: None,
            kdf_summary,
            secret_fields: Vec::new(),
        },
        provenance: build_provenance(source, input_id, operation, sha256),
        sensitivity: "private",
    }
}

fn build_provenance(source: &str, input_id: &str, operation: &str, sha256: &str) -> Provenance {
    Provenance {
        source: source.to_owned(),
        input_id: input_id.to_owned(),
        operation: operation.to_owned(),
        parser: PLUGIN_ID,
        parser_version: PLUGIN_VERSION,
        sha256: sha256.to_owned(),
    }
}

fn map_kdb_error(err: KdbError) -> PluginError {
    match err {
        KdbError::Malformed => PluginError::Malformed,
        KdbError::WorkFactorLimit => PluginError::WorkFactor,
        KdbError::AuthenticationFailed => PluginError::AuthenticationFailed,
        KdbError::Cancelled => PluginError::Cancelled,
    }
}

fn map_lastpass_error(err: LastPassError) -> PluginError {
    match err {
        LastPassError::Malformed => PluginError::Malformed,
        LastPassError::WorkFactorLimit => PluginError::WorkFactor,
        LastPassError::AuthenticationFailed => PluginError::AuthenticationFailed,
        LastPassError::Cancelled => PluginError::Cancelled,
    }
}

fn map_dashlane_error(err: DashlaneError) -> PluginError {
    match err {
        DashlaneError::Malformed => PluginError::Malformed,
        DashlaneError::WorkFactorLimit => PluginError::WorkFactor,
        DashlaneError::AuthenticationFailed => PluginError::AuthenticationFailed,
        DashlaneError::Cancelled => PluginError::Cancelled,
    }
}

fn map_enpass_error(err: EnpassError) -> PluginError {
    match err {
        EnpassError::Malformed => PluginError::Malformed,
        EnpassError::WorkFactorLimit => PluginError::WorkFactor,
        EnpassError::AuthenticationFailed => PluginError::AuthenticationFailed,
        EnpassError::Cancelled => PluginError::Cancelled,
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

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return PluginError::UnsupportedInput;
        }
        PluginError::Io(err)
    })?;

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
        None => Ok("staged password manager vault".into()),
        Some(value) => value
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
            .map(str::to_owned)
            .ok_or(PluginError::InvalidContext),
    }
}

/// Convert Unix epoch seconds to an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_unix_timestamp(secs: i64) -> Option<String> {
    if !(0..=253_402_300_799).contains(&secs) {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    Some(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_allowlist_and_secret_redaction() {
        let default_cfg = RecoveryConfig::from_json(&json!({})).unwrap();
        assert!(!default_cfg.has_password());
        assert!(!default_cfg.has_keyfile());
        assert_eq!(default_cfg.max_input_bytes, HARD_MAX_INPUT_BYTES);
        assert_eq!(default_cfg.max_records, DEFAULT_MAX_RECORDS);

        let valid_cfg = RecoveryConfig::from_json(&json!({
            "vaultPassword": "sentinel-master-password-xyz",
            "vaultEmail": "alice@example.com",
            "lastpassIterations": 100100,
            "keyfileHex": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "maxInputBytes": 2048,
            "maxRecords": 500
        }))
        .unwrap();
        assert!(valid_cfg.has_password());
        assert!(valid_cfg.has_keyfile());
        let debug_str = format!("{valid_cfg:?}");
        assert!(!debug_str.contains("sentinel-master-password-xyz"));
        assert!(!debug_str.contains("alice@example.com"));
        assert!(!debug_str.contains("00112233"));

        // Unknown field rejected without reflecting value.
        let err = RecoveryConfig::from_json(&json!({"unknownSecret": "leaked-value-123"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("leaked-value-123"));

        // Empty / NUL / oversized password rejected without leak.
        let err = RecoveryConfig::from_json(&json!({"vaultPassword": "pw\0sentinel"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("sentinel"));

        // Bounds on iterations, maxInputBytes, maxRecords.
        assert_eq!(
            RecoveryConfig::from_json(&json!({"lastpassIterations": 2_000_001}))
                .err()
                .unwrap()
                .code(),
            "INVALID_CONFIG"
        );
        assert_eq!(
            RecoveryConfig::from_json(&json!({"maxInputBytes": HARD_MAX_INPUT_BYTES + 1}))
                .err()
                .unwrap()
                .code(),
            "INVALID_CONFIG"
        );
        assert_eq!(
            RecoveryConfig::from_json(&json!({"maxRecords": HARD_MAX_RECORDS + 1}))
                .err()
                .unwrap()
                .code(),
            "INVALID_CONFIG"
        );
    }

    #[test]
    fn unix_timestamp_formatting_matches_known_dates() {
        assert_eq!(
            format_unix_timestamp(0).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        assert_eq!(
            format_unix_timestamp(1_700_000_000).as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
    }
}
