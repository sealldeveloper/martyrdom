//! Opt-in, bounded offline Bitwarden local vault (`data.json`) and encrypted JSON export
//! (`bitwarden_encrypted_export_*.json`) decryption and credential recovery.

pub mod crypto;
pub mod parser;

use crate::{
    crypto::{
        CryptoError, KdfParams, decrypt_enc_string, decrypt_enc_string_utf8, derive_master_key,
        stretch_master_key, unwrap_symmetric_key,
    },
    parser::{
        CipherDecryptError, EntryContext, ParseError, VaultDocument, build_cipher_entry,
        decrypt_folders, parse_decrypted_export_payload, parse_vault_document,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.password.bitwarden-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;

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
    email: Option<String>,
    pub max_input_bytes: u64,
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["bitwardenPassword", "bitwardenEmail", "maxInputBytes"];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let password = o
            .get("bitwardenPassword")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let email = o
            .get("bitwardenEmail")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?.trim();
                if s.is_empty() || s.len() > 512 || s.chars().any(char::is_control) {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(s.to_owned())
            })
            .transpose()?;

        let max_input_bytes = o.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            password,
            email,
            max_input_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral Bitwarden recovery configuration")]
    InvalidConfig,
    #[error("invalid Bitwarden vault source context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("Bitwarden vault file is malformed")]
    Malformed,
    #[error("Bitwarden vault format or KDF type is unsupported")]
    UnsupportedVault,
    #[error("Bitwarden KDF work factor exceeds safety limits")]
    WorkFactorLimit,
    #[error("supplied credential failed authenticated Bitwarden vault decryption")]
    DecryptionFailed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure")]
    Io(#[from] std::io::Error),
    #[error("JSON failure")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_BITWARDEN_VAULT",
            Self::UnsupportedVault => "UNSUPPORTED_BITWARDEN_VAULT",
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

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    if !is_bitwarden_path(&source) {
        return Err(PluginError::InvalidContext);
    }

    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = format!("{:x}", Sha256::digest(&*bytes));
    check(&cancelled)?;

    let document = parse_vault_document(&bytes).map_err(map_parse_error)?;
    check(&cancelled)?;

    match document {
        VaultDocument::DesktopDataJson { accounts } => recover_desktop_accounts(
            &accounts,
            config,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        ),
        VaultDocument::EncryptedExport(export) => recover_encrypted_export(
            &export,
            config,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        ),
        VaultDocument::PlaintextExport(payload) => recover_plaintext_export(
            &payload,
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
fn recover_desktop_accounts(
    accounts: &[parser::DesktopAccount],
    config: &RecoveryConfig,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let Some(password) = config.password.as_ref() else {
        let mut emitted = 0u64;
        for account in accounts {
            check(cancelled)?;
            let effective_email = if accounts.len() == 1 {
                config.email.as_deref().or(account.email.as_deref())
            } else {
                account.email.as_deref().or(config.email.as_deref())
            };
            sink.artifact(build_status_artifact(
                StatusArtifactParams {
                    source,
                    input_id,
                    sha256,
                    vault_format: "bitwarden_desktop_data_json",
                    decryption_state: "secret_required",
                    operation: "offline Bitwarden desktop vault inspection (password required)",
                    kdf: &account.kdf,
                    account_id: Some(&account.account_id),
                    account_email: effective_email,
                    cipher_count: Some(account.ciphers.len() as u64),
                },
            ))?;
            emitted += 1;
        }
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "Encrypted Bitwarden desktop vault detected (password required)",
        )?;
        return Ok(ParseStats {
            artifacts: emitted,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    };

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    let mut warnings = 0u64;
    let mut unlocked_accounts = 0u64;

    for account in accounts {
        check(cancelled)?;
        let effective_email = if accounts.len() == 1 {
            config.email.as_deref().or(account.email.as_deref())
        } else {
            account.email.as_deref().or(config.email.as_deref())
        };

        let Some(email) = effective_email else {
            sink.artifact(build_status_artifact(StatusArtifactParams {
                source,
                input_id,
                sha256,
                vault_format: "bitwarden_desktop_data_json",
                decryption_state: "decryption_failed",
                operation: "offline Bitwarden desktop vault decryption failed (missing account email)",
                kdf: &account.kdf,
                account_id: Some(&account.account_id),
                account_email: None,
                cipher_count: Some(account.ciphers.len() as u64),
            }))?;
            emitted += 1;
            warnings += 1;
            if accounts.len() == 1 {
                return Err(PluginError::DecryptionFailed);
            }
            continue;
        };

        let salt_email = Zeroizing::new(email.trim().to_ascii_lowercase());
        let master_key = derive_master_key(password.as_bytes(), salt_email.as_bytes(), &account.kdf)
            .map_err(map_crypto_error)?;
        check(cancelled)?;

        let stretched = stretch_master_key(&master_key);
        let user_key = match unwrap_symmetric_key(&account.encrypted_user_key, &stretched) {
            Ok(key) => key,
            Err(_) => {
                sink.artifact(build_status_artifact(StatusArtifactParams {
                    source,
                    input_id,
                    sha256,
                    vault_format: "bitwarden_desktop_data_json",
                    decryption_state: "decryption_failed",
                    operation: "offline Bitwarden desktop vault key unwrap failed",
                    kdf: &account.kdf,
                    account_id: Some(&account.account_id),
                    account_email: Some(email),
                    cipher_count: Some(account.ciphers.len() as u64),
                }))?;
                emitted += 1;
                warnings += 1;
                if accounts.len() == 1 {
                    return Err(PluginError::DecryptionFailed);
                }
                continue;
            }
        };

        unlocked_accounts += 1;

        let decrypted_folders = match decrypt_folders(&account.folders, &user_key) {
            Ok(f) => f,
            Err(_) => {
                sink.artifact(build_status_artifact(StatusArtifactParams {
                    source,
                    input_id,
                    sha256,
                    vault_format: "bitwarden_desktop_data_json",
                    decryption_state: "decryption_failed",
                    operation: "offline Bitwarden desktop folder authentication failed",
                    kdf: &account.kdf,
                    account_id: Some(&account.account_id),
                    account_email: Some(email),
                    cipher_count: Some(account.ciphers.len() as u64),
                }))?;
                return Err(PluginError::DecryptionFailed);
            }
        };

        let ctx = EntryContext {
            vault_format: "bitwarden_desktop_data_json",
            vault_encrypted: true,
            decryption_state: "decrypted",
            kdf: Some(&account.kdf),
            account_id: Some(&account.account_id),
            account_email: Some(email),
            base_authenticated: user_key.authenticated,
        };

        for cipher in &account.ciphers {
            check(cancelled)?;

            // Organization ciphers are encrypted with an organization key rather than
            // the user symmetric key; emit an inventory-only entry without failing personal
            // cipher recovery.
            if let Some(org_id) = cipher.get("organizationId").and_then(Value::as_str) {
                sink.artifact(build_org_cipher_status_artifact(
                    source,
                    input_id,
                    sha256,
                    &account.kdf,
                    &account.account_id,
                    email,
                    cipher,
                    org_id,
                ))?;
                emitted += 1;
                continue;
            }

            let entry = match build_cipher_entry(cipher, &decrypted_folders, Some(&user_key), &ctx)
            {
                Ok(entry) => entry,
                Err(CipherDecryptError::Crypto(_)) => {
                    sink.artifact(build_status_artifact(StatusArtifactParams {
                        source,
                        input_id,
                        sha256,
                        vault_format: "bitwarden_desktop_data_json",
                        decryption_state: "decryption_failed",
                        operation: "offline Bitwarden desktop cipher authentication failed",
                        kdf: &account.kdf,
                        account_id: Some(&account.account_id),
                        account_email: Some(email),
                        cipher_count: Some(account.ciphers.len() as u64),
                    }))?;
                    return Err(PluginError::DecryptionFailed);
                }
                Err(CipherDecryptError::Malformed) => return Err(PluginError::Malformed),
            };

            let sensitivity = if entry.has_secrets {
                "secret"
            } else {
                "private"
            };
            if entry.has_secrets {
                recovered += 1;
            }

            sink.artifact(Artifact {
                artifact_type: "vault.entry".into(),
                category: "credential-access".into(),
                timestamp: entry.timestamp,
                attributes: entry.attributes,
                provenance: Provenance {
                    source: source.to_owned(),
                    input_id: input_id.to_owned(),
                    operation: if entry.decryption_authenticated {
                        "authenticated offline Bitwarden desktop vault decryption and entry recovery"
                            .into()
                    } else {
                        "offline Bitwarden desktop vault decryption (legacy unauthenticated EncString)"
                            .into()
                    },
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256: sha256.to_owned(),
                },
                sensitivity: sensitivity.into(),
            })?;
            emitted += 1;
        }
    }

    if unlocked_accounts == 0 {
        return Err(PluginError::DecryptionFailed);
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Bitwarden desktop vault decryption complete",
    )?;
    Ok(ParseStats {
        artifacts: emitted,
        warnings,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_encrypted_export(
    export: &parser::EncryptedExportVault,
    config: &RecoveryConfig,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let Some(password) = config.password.as_ref() else {
        sink.artifact(build_status_artifact(StatusArtifactParams {
            source,
            input_id,
            sha256,
            vault_format: "bitwarden_encrypted_export",
            decryption_state: "secret_required",
            operation: "offline Bitwarden encrypted export inspection (password required)",
            kdf: &export.kdf,
            account_id: None,
            account_email: None,
            cipher_count: None,
        }))?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "Encrypted Bitwarden JSON export detected (password required)",
        )?;
        return Ok(ParseStats {
            artifacts: 1,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    };

    check(cancelled)?;
    let master_key = derive_master_key(password.as_bytes(), export.salt.as_bytes(), &export.kdf)
        .map_err(map_crypto_error)?;
    check(cancelled)?;

    let stretched = stretch_master_key(&master_key);
    let mut export_authenticated = true;

    if let Some(ref validation) = export.key_validation {
        match decrypt_enc_string_utf8(validation, &stretched) {
            Ok(dec) => {
                export_authenticated &= dec.authenticated;
            }
            Err(_) => {
                sink.artifact(build_status_artifact(StatusArtifactParams {
                    source,
                    input_id,
                    sha256,
                    vault_format: "bitwarden_encrypted_export",
                    decryption_state: "decryption_failed",
                    operation: "offline Bitwarden encrypted export key validation failed",
                    kdf: &export.kdf,
                    account_id: None,
                    account_email: None,
                    cipher_count: None,
                }))?;
                return Err(PluginError::DecryptionFailed);
            }
        }
    }

    let decrypted_data = match decrypt_enc_string(&export.data, &stretched) {
        Ok(dec) => {
            export_authenticated &= dec.authenticated;
            dec
        }
        Err(_) => {
            sink.artifact(build_status_artifact(StatusArtifactParams {
                source,
                input_id,
                sha256,
                vault_format: "bitwarden_encrypted_export",
                decryption_state: "decryption_failed",
                operation: "offline Bitwarden encrypted export payload decryption failed",
                kdf: &export.kdf,
                account_id: None,
                account_email: None,
                cipher_count: None,
            }))?;
            return Err(PluginError::DecryptionFailed);
        }
    };

    check(cancelled)?;
    let payload = parse_decrypted_export_payload(&decrypted_data.plaintext)
        .map_err(map_parse_error)?;

    let ctx = EntryContext {
        vault_format: "bitwarden_encrypted_export",
        vault_encrypted: true,
        decryption_state: "decrypted",
        kdf: Some(&export.kdf),
        account_id: None,
        account_email: None,
        base_authenticated: export_authenticated,
    };

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    for item in &payload.items {
        check(cancelled)?;
        let entry = build_cipher_entry(item, &payload.folders, None, &ctx)
            .map_err(|_| PluginError::Malformed)?;
        let sensitivity = if entry.has_secrets {
            "secret"
        } else {
            "private"
        };
        if entry.has_secrets {
            recovered += 1;
        }
        sink.artifact(Artifact {
            artifact_type: "vault.entry".into(),
            category: "credential-access".into(),
            timestamp: entry.timestamp,
            attributes: entry.attributes,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input_id.to_owned(),
                operation: if export_authenticated {
                    "authenticated offline Bitwarden encrypted JSON export decryption and entry recovery"
                        .into()
                } else {
                    "offline Bitwarden encrypted JSON export decryption (legacy unauthenticated EncString)"
                        .into()
                },
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256.to_owned(),
            },
            sensitivity: sensitivity.into(),
        })?;
        emitted += 1;
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Bitwarden encrypted JSON export decryption complete",
    )?;
    Ok(ParseStats {
        artifacts: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

fn recover_plaintext_export(
    payload: &parser::PlaintextExportVault,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let ctx = EntryContext {
        vault_format: "bitwarden_plaintext_export",
        vault_encrypted: false,
        decryption_state: "plaintext",
        kdf: None,
        account_id: None,
        account_email: None,
        base_authenticated: false,
    };

    let mut emitted = 0u64;
    let mut recovered = 0u64;
    for item in &payload.items {
        check(cancelled)?;
        let entry = build_cipher_entry(item, &payload.folders, None, &ctx)
            .map_err(|_| PluginError::Malformed)?;
        let sensitivity = if entry.has_secrets {
            "secret"
        } else {
            "private"
        };
        if entry.has_secrets {
            recovered += 1;
        }
        sink.artifact(Artifact {
            artifact_type: "vault.entry".into(),
            category: "credential-access".into(),
            timestamp: entry.timestamp,
            attributes: entry.attributes,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input_id.to_owned(),
                operation: "offline Bitwarden plaintext JSON export parsing".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256.to_owned(),
            },
            sensitivity: sensitivity.into(),
        })?;
        emitted += 1;
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Bitwarden plaintext JSON export parsing complete",
    )?;
    Ok(ParseStats {
        artifacts: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

struct StatusArtifactParams<'a> {
    source: &'a str,
    input_id: &'a str,
    sha256: &'a str,
    vault_format: &'static str,
    decryption_state: &'static str,
    operation: &'a str,
    kdf: &'a KdfParams,
    account_id: Option<&'a str>,
    account_email: Option<&'a str>,
    cipher_count: Option<u64>,
}

fn build_status_artifact(p: StatusArtifactParams<'_>) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("vault_format".into(), json!(p.vault_format));
    attributes.insert("vault_encrypted".into(), json!(true));
    attributes.insert("decryption_state".into(), json!(p.decryption_state));
    attributes.insert(
        "decryption_method".into(),
        json!(p.kdf.decryption_method(true)),
    );
    attributes.insert("decryption_authenticated".into(), json!(false));
    attributes.insert("kdf_type".into(), json!(p.kdf.kdf_type_name()));
    attributes.insert("kdf_iterations".into(), json!(p.kdf.iterations()));
    if let Some(mem) = p.kdf.memory_mib() {
        attributes.insert("kdf_memory_mib".into(), json!(mem));
    }
    if let Some(par) = p.kdf.parallelism() {
        attributes.insert("kdf_parallelism".into(), json!(par));
    }
    if let Some(account_id) = p.account_id {
        attributes.insert("account_id".into(), json!(account_id));
    }
    if let Some(account_email) = p.account_email {
        attributes.insert("account_email".into(), json!(account_email));
    }
    attributes.insert(
        "cipher_count".into(),
        match p.cipher_count {
            Some(c) => json!(c),
            None => Value::Null,
        },
    );
    attributes.insert("secret_fields".into(), json!([]));

    Artifact {
        artifact_type: "vault.entry".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: p.source.to_owned(),
            input_id: p.input_id.to_owned(),
            operation: p.operation.to_owned(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: p.sha256.to_owned(),
        },
        sensitivity: "restricted".into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_org_cipher_status_artifact(
    source: &str,
    input_id: &str,
    sha256: &str,
    kdf: &KdfParams,
    account_id: &str,
    account_email: &str,
    cipher: &Value,
    org_id: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("vault_format".into(), json!("bitwarden_desktop_data_json"));
    attributes.insert("vault_encrypted".into(), json!(true));
    attributes.insert("decryption_state".into(), json!("secret_required"));
    attributes.insert(
        "decryption_method".into(),
        json!(kdf.decryption_method(true)),
    );
    attributes.insert("decryption_authenticated".into(), json!(false));
    attributes.insert("kdf_type".into(), json!(kdf.kdf_type_name()));
    attributes.insert("kdf_iterations".into(), json!(kdf.iterations()));
    if let Some(mem) = kdf.memory_mib() {
        attributes.insert("kdf_memory_mib".into(), json!(mem));
    }
    if let Some(par) = kdf.parallelism() {
        attributes.insert("kdf_parallelism".into(), json!(par));
    }
    attributes.insert("account_id".into(), json!(account_id));
    attributes.insert("account_email".into(), json!(account_email));
    attributes.insert("organization_id".into(), json!(org_id));
    if let Some(id) = cipher.get("id").and_then(Value::as_str) {
        attributes.insert("entry_id".into(), json!(id));
    }
    let entry_type = match cipher.get("type").and_then(Value::as_u64) {
        Some(1) => "login",
        Some(2) => "secure_note",
        Some(3) => "card",
        Some(4) => "identity",
        Some(5) => "ssh_key",
        _ => "unknown",
    };
    attributes.insert("entry_type".into(), json!(entry_type));
    attributes.insert("secret_fields".into(), json!([]));

    let timestamp = cipher
        .get("revisionDate")
        .or_else(|| cipher.get("creationDate"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    Artifact {
        artifact_type: "vault.entry".into(),
        category: "credential-access".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: "offline Bitwarden desktop organization cipher inventory (organization key required)".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "restricted".into(),
    }
}

fn check(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let before = std::fs::symlink_metadata(path)?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() == 0
        || before.len() > limit
    {
        return Err(PluginError::InputLimit);
    }

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;

    let after = file.metadata()?;
    if !after.is_file()
        || after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.len() > limit
    {
        return Err(PluginError::InputLimit);
    }

    let mut buf = Zeroizing::new(Vec::with_capacity(after.len() as usize));
    file.take(limit + 1).read_to_end(&mut buf)?;
    if buf.is_empty() || buf.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

#[cfg(not(unix))]
fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() == 0 || m.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let f = std::fs::File::open(path)?;
    let mut b = Zeroizing::new(Vec::with_capacity(m.len() as usize));
    f.take(limit + 1).read_to_end(&mut b)?;
    if b.is_empty() || b.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(b)
}

fn source_path(i: &InputMessage) -> Result<String, PluginError> {
    i.metadata
        .get("source_path")
        .or_else(|| i.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or(PluginError::InvalidContext)
}

pub fn is_bitwarden_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or("");

    // Selector 2: extension "json" + basenamePrefix "bitwarden"
    if basename.starts_with("bitwarden") && basename.ends_with(".json") {
        return true;
    }

    // Selector 1 & 3: basename "data.json" with "bitwarden" in path OR near source root (depth <= 3)
    if basename == "data.json" {
        if lower.contains("bitwarden") {
            return true;
        }
        // Strip optional Windows drive prefix like "c:/" and leading slashes.
        let trimmed = lower.trim_start_matches('/');
        let without_drive = if trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
        {
            trimmed[2..].trim_start_matches('/')
        } else {
            trimmed
        };
        let depth = without_drive.split('/').filter(|s| !s.is_empty()).count();
        if depth > 0 && depth <= 3 {
            return true;
        }
    }

    false
}

fn map_parse_error(err: ParseError) -> PluginError {
    match err {
        ParseError::Malformed => PluginError::Malformed,
        ParseError::UnsupportedFormat => PluginError::UnsupportedVault,
        ParseError::WorkFactorLimit => PluginError::WorkFactorLimit,
        ParseError::LimitExceeded => PluginError::InputLimit,
    }
}

fn map_crypto_error(err: CryptoError) -> PluginError {
    match err {
        CryptoError::WorkFactorLimit => PluginError::WorkFactorLimit,
        CryptoError::UnsupportedEncType => PluginError::UnsupportedVault,
        _ => PluginError::DecryptionFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_strict_and_never_reflects_secrets() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({
                "bitwardenPassword": "valid-password",
                "bitwardenEmail": "alice@example.test",
                "maxInputBytes": 1024
            }))
            .is_ok()
        );

        let err = RecoveryConfig::from_json(&json!({"bitwardenPassword": ""}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let sentinel = "ultra-secret-master-pw\0nul";
        let err = RecoveryConfig::from_json(&json!({"bitwardenPassword": sentinel}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("ultra-secret-master-pw"));

        let oversized = "a".repeat(1025);
        let err = RecoveryConfig::from_json(&json!({"bitwardenPassword": oversized}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let err = RecoveryConfig::from_json(&json!({"unknownField": "secret-val"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secret-val"));

        let err = RecoveryConfig::from_json(&json!({"maxInputBytes": MAX_INPUT_BYTES + 1}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
    }

    #[test]
    fn bitwarden_path_matching() {
        assert!(is_bitwarden_path(
            "C:\\Users\\alice\\AppData\\Roaming\\Bitwarden\\data.json"
        ));
        assert!(is_bitwarden_path(
            "/home/alice/.config/Bitwarden/data.json"
        ));
        assert!(is_bitwarden_path(
            "/Users/alice/Downloads/bitwarden_encrypted_export_20260101.json"
        ));
        assert!(is_bitwarden_path("Bitwarden_Export_2026.JSON"));
        assert!(is_bitwarden_path("data.json"));
        assert!(is_bitwarden_path("vault/data.json"));
        assert!(is_bitwarden_path("a/b/data.json"));
        assert!(!is_bitwarden_path("/a/b/c/d/data.json"));
        assert!(!is_bitwarden_path("/home/alice/.config/otherapp/sub/data.json"));
        assert!(!is_bitwarden_path("/home/alice/notes.txt"));
    }
}
