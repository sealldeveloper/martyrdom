//! Opt-in, bounded, offline mRemoteNG `confCons.xml` connection and credential recovery.

pub mod crypto;
pub mod parser;

use crypto::{
    CipherSuite, CryptoError, DEFAULT_MASTER_PASSWORD, MAX_FULL_FILE_B64_BYTES,
    MAX_PASSWORD_B64_BYTES, decode_password_utf8, decrypt_blob, verify_canary,
};
use parser::{
    ConnectionNode, ConnectionsHeader, ParseError, ParsedBody, parse_conf_cons,
    parse_decrypted_inner_nodes,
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
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.remote.mremoteng-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024;
const OPERATION_LABEL: &str = "offline mRemoteNG connection and credential recovery";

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

#[derive(Clone, Copy, Default, Serialize, PartialEq, Eq, Debug)]
pub struct ParseStats {
    pub artifacts: u64,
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
    master_password: Option<Zeroizing<String>>,
    pub max_input_bytes: u64,
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["mremotengMasterPassword", "maxInputBytes"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let master_password = obj
            .get("mremotengMasterPassword")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > MAX_MASTER_PASSWORD_BYTES || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            master_password,
            max_input_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral mRemoteNG recovery configuration")]
    InvalidConfig,
    #[error("invalid mRemoteNG input context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("mRemoteNG XML configuration is malformed or disallowed")]
    Malformed,
    #[error("mRemoteNG KDF iteration count exceeds safe limits")]
    KdfLimit,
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
            Self::Malformed => "MALFORMED_MREMOTENG_XML",
            Self::KdfLimit => "KDF_LIMIT",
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

enum DecryptionPlan<'a> {
    Active {
        password: &'a str,
        password_source: &'static str,
        canary_verified: bool,
        fail_as_secret_required: bool,
    },
    SecretRequired,
    DecryptionFailed,
    UnsupportedCipher,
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
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    check(&cancelled)?;

    let parsed = parse_conf_cons(&bytes).map_err(map_parse_error)?;
    let header = &parsed.header;

    let mut plan = build_decryption_plan(header, config, &cancelled)?;
    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let provenance = Provenance {
        source,
        input_id: input.input_id.clone(),
        operation: OPERATION_LABEL.into(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256,
    };

    let nodes = match parsed.body {
        ParsedBody::Nodes(nodes) => nodes,
        ParsedBody::EncryptedFullFile(full_b64) => match plan {
            DecryptionPlan::SecretRequired => {
                emit_full_file_container(header, "secret_required", false, &provenance, sink)?;
                stats.artifacts += 1;
                sink.progress(
                    stats.bytes_read,
                    Some(stats.bytes_read),
                    "mRemoteNG full-file encryption requires master password",
                )?;
                return Ok(stats);
            }
            DecryptionPlan::DecryptionFailed => {
                emit_full_file_container(header, "decryption_failed", false, &provenance, sink)?;
                stats.artifacts += 1;
                stats.warnings += 1;
                sink.progress(
                    stats.bytes_read,
                    Some(stats.bytes_read),
                    "mRemoteNG full-file decryption failed",
                )?;
                return Ok(stats);
            }
            DecryptionPlan::UnsupportedCipher => {
                emit_full_file_container(header, "unsupported_cipher", false, &provenance, sink)?;
                stats.artifacts += 1;
                stats.warnings += 1;
                sink.progress(
                    stats.bytes_read,
                    Some(stats.bytes_read),
                    "mRemoteNG cipher mode unsupported",
                )?;
                return Ok(stats);
            }
            DecryptionPlan::Active {
                password,
                password_source,
                canary_verified,
                fail_as_secret_required,
            } => {
                check(&cancelled)?;
                match decrypt_blob(
                    header.cipher_suite,
                    &full_b64,
                    password,
                    MAX_FULL_FILE_B64_BYTES,
                ) {
                    Ok(decrypted) => {
                        if decrypted.plaintext.len() as u64 > MAX_INPUT_BYTES {
                            return Err(PluginError::InputLimit);
                        }
                        check(&cancelled)?;
                        match parse_decrypted_inner_nodes(&decrypted.plaintext) {
                            Ok(inner_nodes) => {
                                // Full-file AEAD authentication proves the key matches this file.
                                if decrypted.authenticated {
                                    plan = DecryptionPlan::Active {
                                        password,
                                        password_source,
                                        canary_verified,
                                        fail_as_secret_required: false,
                                    };
                                }
                                inner_nodes
                            }
                            Err(_) if !decrypted.authenticated => {
                                let state = if fail_as_secret_required {
                                    "secret_required"
                                } else {
                                    stats.warnings += 1;
                                    "decryption_failed"
                                };
                                emit_full_file_container(
                                    header,
                                    state,
                                    canary_verified,
                                    &provenance,
                                    sink,
                                )?;
                                stats.artifacts += 1;
                                return Ok(stats);
                            }
                            Err(err) => return Err(map_parse_error(err)),
                        }
                    }
                    Err(_) => {
                        let state = if fail_as_secret_required {
                            "secret_required"
                        } else {
                            stats.warnings += 1;
                            "decryption_failed"
                        };
                        emit_full_file_container(
                            header,
                            state,
                            canary_verified,
                            &provenance,
                            sink,
                        )?;
                        stats.artifacts += 1;
                        sink.progress(
                            stats.bytes_read,
                            Some(stats.bytes_read),
                            "mRemoteNG full-file decryption did not succeed",
                        )?;
                        return Ok(stats);
                    }
                }
            }
        },
    };

    for node in &nodes {
        check(&cancelled)?;
        let artifact = build_connection_artifact(node, header, &plan, &provenance, &mut stats);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "mRemoteNG recovery complete",
    )?;
    Ok(stats)
}

fn build_decryption_plan<'a>(
    header: &ConnectionsHeader,
    config: &'a RecoveryConfig,
    cancelled: &AtomicBool,
) -> Result<DecryptionPlan<'a>, PluginError> {
    if header.cipher_suite == CipherSuite::Unsupported {
        return Ok(DecryptionPlan::UnsupportedCipher);
    }

    if let Some(supplied) = config.master_password.as_deref() {
        if let Some(canary) = header.protected_canary.as_deref() {
            check(cancelled)?;
            match verify_canary(header.cipher_suite, canary, supplied) {
                Ok(true) => Ok(DecryptionPlan::Active {
                    password: supplied,
                    password_source: "supplied_master_password",
                    canary_verified: true,
                    fail_as_secret_required: false,
                }),
                Ok(false) | Err(_) => Ok(DecryptionPlan::DecryptionFailed),
            }
        } else {
            Ok(DecryptionPlan::Active {
                password: supplied,
                password_source: "supplied_master_password",
                canary_verified: false,
                fail_as_secret_required: false,
            })
        }
    } else if let Some(canary) = header.protected_canary.as_deref() {
        check(cancelled)?;
        match verify_canary(header.cipher_suite, canary, DEFAULT_MASTER_PASSWORD) {
            Ok(true) => Ok(DecryptionPlan::Active {
                password: DEFAULT_MASTER_PASSWORD,
                password_source: "default_static_key",
                canary_verified: true,
                fail_as_secret_required: false,
            }),
            Ok(false) => Ok(DecryptionPlan::SecretRequired),
            Err(CryptoError::UnsupportedCipher) => Ok(DecryptionPlan::UnsupportedCipher),
            Err(_) => Ok(DecryptionPlan::DecryptionFailed),
        }
    } else {
        Ok(DecryptionPlan::Active {
            password: DEFAULT_MASTER_PASSWORD,
            password_source: "default_static_key",
            canary_verified: false,
            fail_as_secret_required: true,
        })
    }
}

fn build_connection_artifact(
    node: &ConnectionNode,
    header: &ConnectionsHeader,
    plan: &DecryptionPlan<'_>,
    provenance: &Provenance,
    stats: &mut ParseStats,
) -> Artifact {
    let mut attributes = Map::new();
    insert_base_attributes(&mut attributes, Some(node), header);

    let canary_verified = matches!(
        plan,
        DecryptionPlan::Active {
            canary_verified: true,
            ..
        }
    );
    attributes.insert("canary_verified".into(), Value::Bool(canary_verified));

    let Some(enc_pw) = node.encrypted_password.as_deref() else {
        attributes.insert("has_encrypted_password".into(), Value::Bool(false));
        attributes.insert(
            "decryption_state".into(),
            Value::String("no_password".into()),
        );
        return Artifact {
            artifact_type: "remote.saved_session".into(),
            category: "remote-access".into(),
            timestamp: None,
            attributes,
            provenance: provenance.clone(),
            sensitivity: "private".into(),
        };
    };

    attributes.insert("has_encrypted_password".into(), Value::Bool(true));

    let sensitivity = match plan {
        DecryptionPlan::SecretRequired => {
            attributes.insert(
                "decryption_state".into(),
                Value::String("secret_required".into()),
            );
            "private"
        }
        DecryptionPlan::DecryptionFailed => {
            attributes.insert(
                "decryption_state".into(),
                Value::String("decryption_failed".into()),
            );
            stats.warnings += 1;
            "private"
        }
        DecryptionPlan::UnsupportedCipher => {
            attributes.insert(
                "decryption_state".into(),
                Value::String("unsupported_cipher".into()),
            );
            stats.warnings += 1;
            "private"
        }
        DecryptionPlan::Active {
            password,
            password_source,
            fail_as_secret_required,
            ..
        } => match decrypt_blob(header.cipher_suite, enc_pw, password, MAX_PASSWORD_B64_BYTES) {
            Ok(decrypted) => {
                let method = decrypted.method;
                let authenticated = decrypted.authenticated;
                match decode_password_utf8(decrypted.plaintext) {
                    Ok(plain) if plain.is_empty() => {
                        attributes.insert(
                            "decryption_state".into(),
                            Value::String("no_password".into()),
                        );
                        "private"
                    }
                    Ok(plain) => {
                        attributes.insert(
                            "decryption_state".into(),
                            Value::String("decrypted".into()),
                        );
                        attributes.insert("password".into(), Value::String(plain.as_str().into()));
                        attributes.insert("secret_fields".into(), json!(["password"]));
                        attributes.insert("decryption_method".into(), Value::String(method.into()));
                        attributes.insert(
                            "decryption_authenticated".into(),
                            Value::Bool(authenticated),
                        );
                        attributes.insert(
                            "password_source".into(),
                            Value::String((*password_source).into()),
                        );
                        stats.recovered += 1;
                        "secret"
                    }
                    Err(_) => {
                        if *fail_as_secret_required {
                            attributes.insert(
                                "decryption_state".into(),
                                Value::String("secret_required".into()),
                            );
                        } else {
                            attributes.insert(
                                "decryption_state".into(),
                                Value::String("decryption_failed".into()),
                            );
                            stats.warnings += 1;
                        }
                        "private"
                    }
                }
            }
            Err(_) => {
                if *fail_as_secret_required {
                    attributes.insert(
                        "decryption_state".into(),
                        Value::String("secret_required".into()),
                    );
                } else {
                    attributes.insert(
                        "decryption_state".into(),
                        Value::String("decryption_failed".into()),
                    );
                    stats.warnings += 1;
                }
                "private"
            }
        },
    };

    Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: sensitivity.into(),
    }
}

fn emit_full_file_container(
    header: &ConnectionsHeader,
    decryption_state: &str,
    canary_verified: bool,
    provenance: &Provenance,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    insert_base_attributes(&mut attributes, None, header);
    attributes.insert("has_encrypted_password".into(), Value::Bool(true));
    attributes.insert(
        "decryption_state".into(),
        Value::String(decryption_state.into()),
    );
    attributes.insert("canary_verified".into(), Value::Bool(canary_verified));

    sink.artifact(Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: "private".into(),
    })
}

fn insert_base_attributes(
    attributes: &mut Map<String, Value>,
    node: Option<&ConnectionNode>,
    header: &ConnectionsHeader,
) {
    attributes.insert("client".into(), Value::String("mRemoteNG".into()));
    if let Some(node) = node {
        attributes.insert("name".into(), opt_str(node.name.as_deref()));
        attributes.insert("hostname".into(), opt_str(node.hostname.as_deref()));
        attributes.insert(
            "port".into(),
            node.port.map(Value::from).unwrap_or(Value::Null),
        );
        attributes.insert("protocol".into(), opt_str(node.protocol.as_deref()));
        attributes.insert("username".into(), opt_str(node.username.as_deref()));
        attributes.insert("domain".into(), opt_str(node.domain.as_deref()));
        attributes.insert("description".into(), opt_str(node.description.as_deref()));
        attributes.insert(
            "putty_session".into(),
            opt_str(node.putty_session.as_deref()),
        );
        attributes.insert(
            "rd_gateway_hostname".into(),
            opt_str(node.rd_gateway_hostname.as_deref()),
        );
        attributes.insert("folder_path".into(), opt_str(node.folder_path.as_deref()));
    } else {
        attributes.insert("name".into(), opt_str(header.root_name.as_deref()));
        for key in [
            "hostname",
            "port",
            "protocol",
            "username",
            "domain",
            "description",
            "putty_session",
            "rd_gateway_hostname",
            "folder_path",
        ] {
            attributes.insert(key.into(), Value::Null);
        }
    }

    attributes.insert("conf_version".into(), opt_str(header.conf_version.as_deref()));
    attributes.insert(
        "encryption_engine".into(),
        Value::String(header.encryption_engine.clone()),
    );
    attributes.insert(
        "block_cipher_mode".into(),
        Value::String(header.block_cipher_mode.clone()),
    );
    attributes.insert(
        "kdf_iterations".into(),
        header
            .kdf_iterations
            .map(Value::from)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "full_file_encryption".into(),
        Value::Bool(header.full_file_encryption),
    );
}

fn opt_str(value: Option<&str>) -> Value {
    value
        .map(|s| Value::String(s.to_owned()))
        .unwrap_or(Value::Null)
}

fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = raw
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
            .ok_or(PluginError::InvalidContext)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.display().to_string();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn map_parse_error(error: ParseError) -> PluginError {
    match error {
        ParseError::Malformed => PluginError::Malformed,
        ParseError::KdfLimit => PluginError::KdfLimit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_strict_and_never_reflects_secret() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({
                "mremotengMasterPassword": "valid-password",
                "maxInputBytes": 1024
            }))
            .is_ok()
        );

        let sentinel = "super-secret-do-not-leak";
        let err = RecoveryConfig::from_json(&json!({
            "mremotengMasterPassword": format!("{sentinel}\0")
        }))
        .err()
        .unwrap();
        assert!(!err.to_string().contains(sentinel));

        let err2 = RecoveryConfig::from_json(&json!({
            "unknownKey": sentinel
        }))
        .err()
        .unwrap();
        assert!(!err2.to_string().contains(sentinel));

        assert!(RecoveryConfig::from_json(&json!({"mremotengMasterPassword": ""})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({
                "mremotengMasterPassword": "a".repeat(1025)
            }))
            .is_err()
        );
        assert!(
            RecoveryConfig::from_json(&json!({"maxInputBytes": MAX_INPUT_BYTES + 1})).is_err()
        );
        assert!(RecoveryConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
    }
}
