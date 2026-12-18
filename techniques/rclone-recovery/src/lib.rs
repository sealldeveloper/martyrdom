//! Opt-in, bounded offline Rclone encrypted configuration decryption (`RCLONE_ENCRYPT_V0:`),
//! `rclone obscure` password de-obscuration, and remote credential recovery.

pub mod crypto;
pub mod parser;

use crate::{
    crypto::{CryptoError, decrypt_rclone_conf, parse_encrypted_rclone_conf},
    parser::{ParseError, build_remote_attributes, parse_rclone_ini},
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

pub const PLUGIN_ID: &str = "org.martyrdom.cloud.rclone-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_CONFIG_BYTES: u64 = (i64::MAX - 1) as u64;
const ENCRYPT_V0_METHOD: &str = "rclone_encrypt_v0_scrypt_nacl_secretbox";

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
    pub deobscure: bool,
    pub max_input_bytes: u64,
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["rcloneConfigPassword", "rcloneDeobscure", "maxInputBytes"];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let password = o
            .get("rcloneConfigPassword")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;
        let deobscure = o.get("rcloneDeobscure").map_or(Ok(true), |v| {
            v.as_bool().ok_or(PluginError::InvalidConfig)
        })?;
        let max_input_bytes = o.get("maxInputBytes").map_or(Ok(MAX_CONFIG_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_CONFIG_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        Ok(Self {
            password,
            deobscure,
            max_input_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral Rclone recovery configuration")]
    InvalidConfig,
    #[error("invalid Rclone configuration source context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("Rclone configuration file is malformed or unsupported")]
    Malformed,
    #[error("supplied password failed authenticated Rclone configuration decryption")]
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
            Self::Malformed => "MALFORMED_RCLONE_CONFIG",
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
    if !is_rclone_config_path(&source) {
        return Err(PluginError::InvalidContext);
    }

    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = format!("{:x}", Sha256::digest(&*bytes));
    check(&cancelled)?;

    let envelope = parse_encrypted_rclone_conf(&bytes).map_err(|_| PluginError::Malformed)?;

    if let Some(envelope) = envelope {
        let Some(password) = config.password.as_ref() else {
            sink.artifact(build_encrypted_status_artifact(
                &source,
                &input.input_id,
                &sha256,
                "secret_required",
                "offline Rclone configuration inspection (encrypted, password required)",
                config.deobscure,
            ))?;
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Encrypted Rclone configuration detected (password required)",
            )?;
            return Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                recovered: 0,
                cancelled: false,
            });
        };

        let plaintext = match decrypt_rclone_conf(&envelope, password.as_str(), Some(&cancelled)) {
            Ok(pt) => pt,
            Err(CryptoError::Cancelled) => return Err(PluginError::Cancelled),
            Err(_) => {
                sink.artifact(build_encrypted_status_artifact(
                    &source,
                    &input.input_id,
                    &sha256,
                    "decryption_failed",
                    "offline Rclone configuration decryption failed",
                    config.deobscure,
                ))?;
                return Err(PluginError::DecryptionFailed);
            }
        };

        check(&cancelled)?;
        let sections = parse_rclone_ini(&plaintext).map_err(map_parse_error)?;
        let mut emitted = 0u64;
        let mut recovered = 0u64;
        for section in &sections {
            check(&cancelled)?;
            let remote = build_remote_attributes(
                section,
                true,
                "decrypted",
                Some(ENCRYPT_V0_METHOD),
                true,
                config.deobscure,
            );
            let sensitivity = if remote.has_secrets {
                "secret"
            } else {
                "private"
            };
            if remote.has_secrets {
                recovered += 1;
            }
            sink.artifact(Artifact {
                artifact_type: "cloud.rclone_remote".into(),
                category: "credential-access".into(),
                timestamp: None,
                attributes: remote.attributes,
                provenance: Provenance {
                    source: source.clone(),
                    input_id: input.input_id.clone(),
                    operation: "authenticated offline Rclone config decryption and remote recovery"
                        .into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256: sha256.clone(),
                },
                sensitivity: sensitivity.into(),
            })?;
            emitted += 1;
        }
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "Encrypted Rclone configuration decryption complete",
        )?;
        return Ok(ParseStats {
            artifacts: emitted,
            warnings: 0,
            bytes_read,
            recovered,
            cancelled: false,
        });
    }

    // Plaintext Rclone INI configuration
    let sections = parse_rclone_ini(&bytes).map_err(map_parse_error)?;
    let mut emitted = 0u64;
    let mut recovered = 0u64;
    for section in &sections {
        check(&cancelled)?;
        let remote = build_remote_attributes(
            section,
            false,
            "plaintext",
            None,
            false,
            config.deobscure,
        );
        let sensitivity = if remote.has_secrets {
            "secret"
        } else {
            "private"
        };
        if remote.has_secrets || remote.deobscured_count > 0 {
            recovered += 1;
        }
        sink.artifact(Artifact {
            artifact_type: "cloud.rclone_remote".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: remote.attributes,
            provenance: Provenance {
                source: source.clone(),
                input_id: input.input_id.clone(),
                operation: "offline Rclone configuration parsing and credential recovery".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256.clone(),
            },
            sensitivity: sensitivity.into(),
        })?;
        emitted += 1;
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Rclone configuration parsing complete",
    )?;
    Ok(ParseStats {
        artifacts: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

fn build_encrypted_status_artifact(
    source: &str,
    input_id: &str,
    sha256: &str,
    decryption_state: &str,
    operation: &str,
    deobscure_enabled: bool,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("remote_name".into(), Value::Null);
    attributes.insert("remote_type".into(), Value::Null);
    attributes.insert("config_encrypted".into(), json!(true));
    attributes.insert("decryption_state".into(), json!(decryption_state));
    attributes.insert("decryption_method".into(), json!(ENCRYPT_V0_METHOD));
    attributes.insert("decryption_authenticated".into(), json!(false));
    attributes.insert("deobscure_enabled".into(), json!(deobscure_enabled));
    attributes.insert("deobscured_fields".into(), json!([]));
    attributes.insert("secret_fields".into(), json!([]));
    Artifact {
        artifact_type: "cloud.rclone_remote".into(),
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

fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let f = File::open(path)?;
    let mut b = Zeroizing::new(Vec::with_capacity(m.len() as usize));
    f.take(limit + 1).read_to_end(&mut b)?;
    if b.len() as u64 > limit {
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

fn is_rclone_config_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or("");
    if basename == "rclone.conf" {
        return true;
    }
    basename.ends_with(".conf") && lower.contains("rclone")
}

fn map_parse_error(err: ParseError) -> PluginError {
    match err {
        ParseError::Malformed => PluginError::Malformed,
        ParseError::LimitExceeded => PluginError::InputLimit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_strict_and_redacted() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(RecoveryConfig::from_json(&json!({"rcloneDeobscure": false})).is_ok());
        let err = RecoveryConfig::from_json(&json!({"rcloneConfigPassword": ""}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let sentinel = "super-secret-sentinel\0null";
        let err = RecoveryConfig::from_json(&json!({"rcloneConfigPassword": sentinel}))
            .err()
            .unwrap();
        assert!(!err.to_string().contains("super-secret-sentinel"));

        let err = RecoveryConfig::from_json(&json!({"unknownField": "secret-val"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secret-val"));
    }

    #[test]
    fn path_selector_matching() {
        assert!(is_rclone_config_path(
            "C:\\Users\\alice\\AppData\\Roaming\\rclone\\rclone.conf"
        ));
        assert!(is_rclone_config_path("/home/alice/.config/rclone/rclone.conf"));
        assert!(is_rclone_config_path("/home/alice/.config/rclone/work.conf"));
        assert!(is_rclone_config_path("Users/bob/RCLONE.CONF"));
        assert!(!is_rclone_config_path("/etc/nginx/nginx.conf"));
        assert!(!is_rclone_config_path("/home/alice/.config/rclone/notes.txt"));
    }
}
