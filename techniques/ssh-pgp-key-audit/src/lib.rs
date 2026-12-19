//! Opt-in, bounded offline SSH private key (`openssh-key-v1`, PEM PKCS#1/PKCS#8,
//! PuTTY `.ppk` v2/v3) and OpenPGP secret keyring (`secring.gpg`, `*.gpg`, `*.asc`)
//! forensic inventory and optional examiner passphrase verification for Martyrdom.
//!
//! Security invariant: raw private key material and examiner-supplied passphrases are
//! held in `Zeroizing` memory only and are NEVER emitted in artifacts, errors, or logs.

pub mod openssh;
pub mod pem;
pub mod pgp;
pub mod putty;

use crate::{
    openssh::{OpenSshError, OpenSshKeyRecord, PassphraseStatus, looks_like_openssh, parse_openssh_private_key},
    pem::{PemError, PemKeyRecord, looks_like_pem_private_key, parse_pem_private_key},
    pgp::{PgpError, PgpKeyRecord, looks_like_pgp_armor, looks_like_pgp_binary, parse_pgp_secret_keyring},
    putty::{PuttyError, PuttyKeyRecord, looks_like_putty, parse_putty_private_key},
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

pub const PLUGIN_ID: &str = "org.martyrdom.crypto.ssh-pgp-keys";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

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
    pub verified: u64,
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

pub struct AuditConfig {
    key_passphrase: Option<Zeroizing<String>>,
    pub max_input_bytes: u64,
}

impl AuditConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let obj = match v {
            Value::Null => {
                return Ok(Self {
                    key_passphrase: None,
                    max_input_bytes: MAX_INPUT_BYTES,
                });
            }
            Value::Object(map) => map,
            _ => return Err(PluginError::InvalidConfig),
        };

        const ALLOWED: &[&str] = &["keyPassphrase", "maxInputBytes"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let key_passphrase = obj
            .get("keyPassphrase")
            .filter(|v| !v.is_null())
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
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
            key_passphrase,
            max_input_bytes,
        })
    }

    pub fn passphrase_bytes(&self) -> Option<&[u8]> {
        self.key_passphrase.as_deref().map(String::as_bytes)
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral SSH/PGP key audit configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("input exceeds bounded limit, is empty, or is not a regular file")]
    InputLimit,
    #[error("key or keyring file is malformed")]
    Malformed,
    #[error("key or keyring format, cipher, or KDF is unsupported")]
    UnsupportedFormat,
    #[error("KDF work factor exceeds safety limits")]
    WorkFactorLimit,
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
            Self::Malformed => "MALFORMED_KEY_FILE",
            Self::UnsupportedFormat => "UNSUPPORTED_KEY_FORMAT",
            Self::WorkFactorLimit => "WORK_FACTOR_LIMIT",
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

/// Inspect a staged SSH private key or OpenPGP secret keyring and emit `crypto.private_key` artifacts.
pub fn audit_input(
    input: &InputMessage,
    config: &AuditConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = hex::encode(Sha256::digest(&*bytes));
    check_cancelled(&cancelled)?;

    let passphrase = config.passphrase_bytes();

    if looks_like_openssh(&bytes) {
        let records = parse_openssh_private_key(&bytes, passphrase, &cancelled)
            .map_err(map_openssh_error)?;
        return emit_openssh_records(
            &records,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        );
    }

    if looks_like_putty(&bytes) {
        let record = parse_putty_private_key(&bytes, passphrase, &cancelled)
            .map_err(map_putty_error)?;
        return emit_putty_record(
            &record,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        );
    }

    if looks_like_pem_private_key(&bytes) {
        let record = parse_pem_private_key(&bytes).map_err(map_pem_error)?;
        return emit_pem_record(
            &record,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        );
    }

    if looks_like_pgp_armor(&bytes) || looks_like_pgp_binary(&bytes) {
        let records = parse_pgp_secret_keyring(&bytes, &cancelled).map_err(map_pgp_error)?;
        return emit_pgp_records(
            &records,
            &source,
            &input.input_id,
            &sha256,
            bytes_read,
            &cancelled,
            sink,
        );
    }

    Err(PluginError::UnsupportedFormat)
}

fn emit_openssh_records(
    records: &[OpenSshKeyRecord],
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    for rec in records {
        check_cancelled(cancelled)?;
        let mut attrs = Map::new();
        attrs.insert("key_format".into(), json!("openssh-key-v1"));
        attrs.insert("key_type".into(), json!(rec.key_type));
        attrs.insert("fingerprint_sha256".into(), json!(rec.fingerprint_sha256));
        attrs.insert("comment".into(), opt_str_json(rec.comment.as_deref()));
        attrs.insert("user_ids".into(), json!([]));
        attrs.insert("encrypted".into(), json!(rec.encrypted));
        attrs.insert("cipher".into(), opt_str_json(rec.cipher.as_deref()));
        attrs.insert("kdf".into(), opt_str_json(rec.kdf.as_deref()));
        if let Some(rounds) = rec.kdf_rounds {
            attrs.insert("kdf_rounds".into(), json!(rounds));
        }
        attrs.insert(
            "passphrase_status".into(),
            json!(rec.passphrase_status.as_str()),
        );
        attrs.insert("created_at".into(), Value::Null);

        let operation = match rec.passphrase_status {
            PassphraseStatus::Unencrypted => "offline OpenSSH private key inventory (unencrypted)",
            PassphraseStatus::SecretRequired => {
                "offline OpenSSH private key inventory (passphrase required)"
            }
            PassphraseStatus::Verified => {
                stats.verified += 1;
                "offline OpenSSH private key inventory and bcrypt passphrase verification"
            }
            PassphraseStatus::VerificationFailed => {
                stats.warnings += 1;
                "offline OpenSSH private key inventory (supplied passphrase verification failed)"
            }
        };

        sink.artifact(Artifact {
            artifact_type: "crypto.private_key".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: build_provenance(source, input_id, operation, sha256),
            sensitivity: "restricted".into(),
        })?;
        stats.artifacts += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "OpenSSH private key audit complete")?;
    Ok(stats)
}

fn emit_putty_record(
    rec: &PuttyKeyRecord,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    let mut attrs = Map::new();
    attrs.insert("key_format".into(), json!(rec.version.key_format_name()));
    attrs.insert("key_type".into(), json!(rec.key_type));
    attrs.insert("fingerprint_sha256".into(), json!(rec.fingerprint_sha256));
    attrs.insert("comment".into(), opt_str_json(rec.comment.as_deref()));
    attrs.insert("user_ids".into(), json!([]));
    attrs.insert("encrypted".into(), json!(rec.encrypted));
    attrs.insert("cipher".into(), opt_str_json(rec.cipher.as_deref()));
    attrs.insert("kdf".into(), opt_str_json(rec.kdf.as_deref()));
    if let Some(passes) = rec.kdf_passes {
        attrs.insert("kdf_rounds".into(), json!(passes));
    }
    if let Some(mem) = rec.kdf_memory_kib {
        attrs.insert("kdf_memory_kib".into(), json!(mem));
    }
    if let Some(par) = rec.kdf_parallelism {
        attrs.insert("kdf_parallelism".into(), json!(par));
    }
    if let Some(mac_ok) = rec.mac_verified {
        attrs.insert("mac_verified".into(), json!(mac_ok));
        if !mac_ok && !rec.encrypted {
            stats.warnings += 1;
        }
    }
    attrs.insert(
        "passphrase_status".into(),
        json!(rec.passphrase_status.as_str()),
    );
    attrs.insert("created_at".into(), Value::Null);

    let operation = match rec.passphrase_status {
        PassphraseStatus::Unencrypted => {
            if rec.mac_verified == Some(true) {
                "offline PuTTY PPK inventory and unencrypted Private-MAC verification"
            } else {
                "offline PuTTY PPK inventory (unencrypted Private-MAC mismatch)"
            }
        }
        PassphraseStatus::SecretRequired => "offline PuTTY PPK inventory (passphrase required)",
        PassphraseStatus::Verified => {
            stats.verified += 1;
            "offline PuTTY PPK inventory and authenticated Private-MAC passphrase verification"
        }
        PassphraseStatus::VerificationFailed => {
            stats.warnings += 1;
            "offline PuTTY PPK inventory (supplied passphrase Private-MAC verification failed)"
        }
    };

    sink.artifact(Artifact {
        artifact_type: "crypto.private_key".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes: attrs,
        provenance: build_provenance(source, input_id, operation, sha256),
        sensitivity: "restricted".into(),
    })?;
    stats.artifacts = 1;

    sink.progress(bytes_read, Some(bytes_read), "PuTTY PPK private key audit complete")?;
    Ok(stats)
}

fn emit_pem_record(
    rec: &PemKeyRecord,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let mut attrs = Map::new();
    attrs.insert("key_format".into(), json!(rec.key_format));
    attrs.insert("key_type".into(), json!(rec.key_type));
    attrs.insert("fingerprint_sha256".into(), json!(rec.fingerprint_sha256));
    attrs.insert("comment".into(), Value::Null);
    attrs.insert("user_ids".into(), json!([]));
    attrs.insert("encrypted".into(), json!(rec.encrypted));
    attrs.insert("cipher".into(), opt_str_json(rec.cipher.as_deref()));
    attrs.insert("kdf".into(), opt_str_json(rec.kdf.as_deref()));
    attrs.insert(
        "passphrase_status".into(),
        json!(rec.passphrase_status.as_str()),
    );
    attrs.insert("created_at".into(), Value::Null);

    let operation = if rec.encrypted {
        "offline PEM PKCS#1/PKCS#8 encrypted private key inventory"
    } else {
        "offline PEM PKCS#1/PKCS#8 unencrypted private key inventory"
    };

    sink.artifact(Artifact {
        artifact_type: "crypto.private_key".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes: attrs,
        provenance: build_provenance(source, input_id, operation, sha256),
        sensitivity: "restricted".into(),
    })?;

    sink.progress(bytes_read, Some(bytes_read), "PEM private key audit complete")?;
    Ok(ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_read,
        verified: 0,
        cancelled: false,
    })
}

fn emit_pgp_records(
    records: &[PgpKeyRecord],
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    for rec in records {
        check_cancelled(cancelled)?;
        let mut attrs = Map::new();
        attrs.insert(
            "key_format".into(),
            json!(if rec.is_subkey {
                "openpgp-secret-subkey"
            } else {
                "openpgp-secret-key"
            }),
        );
        attrs.insert("key_type".into(), json!(rec.key_type));
        attrs.insert("fingerprint_sha256".into(), json!(rec.fingerprint_sha256));
        attrs.insert("pgp_version".into(), json!(rec.pgp_version));
        attrs.insert("pgp_fingerprint".into(), json!(rec.pgp_fingerprint));
        attrs.insert("pgp_key_id".into(), json!(rec.pgp_key_id));
        attrs.insert("is_subkey".into(), json!(rec.is_subkey));
        if let Some(ref primary) = rec.primary_fingerprint {
            attrs.insert("primary_fingerprint".into(), json!(primary));
        }
        attrs.insert("comment".into(), Value::Null);
        attrs.insert("user_ids".into(), json!(rec.user_ids));
        attrs.insert("encrypted".into(), json!(rec.encrypted));
        attrs.insert("cipher".into(), opt_str_json(rec.cipher.as_deref()));
        attrs.insert("kdf".into(), opt_str_json(rec.kdf.as_deref()));
        attrs.insert(
            "passphrase_status".into(),
            json!(rec.passphrase_status.as_str()),
        );
        attrs.insert("created_at".into(), json!(rec.created_at));

        let operation = if rec.is_subkey {
            "offline OpenPGP RFC 4880 secret subkey inventory"
        } else {
            "offline OpenPGP RFC 4880 secret keyring inventory"
        };

        sink.artifact(Artifact {
            artifact_type: "crypto.private_key".into(),
            category: "credential-access".into(),
            timestamp: Some(rec.created_at.clone()),
            attributes: attrs,
            provenance: build_provenance(source, input_id, operation, sha256),
            sensitivity: "restricted".into(),
        })?;
        stats.artifacts += 1;
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "OpenPGP secret keyring audit complete",
    )?;
    Ok(stats)
}

fn build_provenance(source: &str, input_id: &str, operation: &str, sha256: &str) -> Provenance {
    Provenance {
        source: source.to_owned(),
        input_id: input_id.to_owned(),
        operation: operation.to_owned(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256: sha256.to_owned(),
    }
}

fn opt_str_json(v: Option<&str>) -> Value {
    match v {
        Some(s) => Value::String(s.to_owned()),
        None => Value::Null,
    }
}

fn check_cancelled(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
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

fn map_openssh_error(err: OpenSshError) -> PluginError {
    match err {
        OpenSshError::Malformed => PluginError::Malformed,
        OpenSshError::UnsupportedFormat => PluginError::UnsupportedFormat,
        OpenSshError::WorkFactorLimit => PluginError::WorkFactorLimit,
        OpenSshError::Cancelled => PluginError::Cancelled,
    }
}

fn map_putty_error(err: PuttyError) -> PluginError {
    match err {
        PuttyError::Malformed => PluginError::Malformed,
        PuttyError::UnsupportedFormat => PluginError::UnsupportedFormat,
        PuttyError::WorkFactorLimit => PluginError::WorkFactorLimit,
        PuttyError::Cancelled => PluginError::Cancelled,
    }
}

fn map_pem_error(err: PemError) -> PluginError {
    match err {
        PemError::Malformed => PluginError::Malformed,
        PemError::UnsupportedFormat => PluginError::UnsupportedFormat,
    }
}

fn map_pgp_error(err: PgpError) -> PluginError {
    match err {
        PgpError::Malformed | PgpError::NoSecretKeys => PluginError::Malformed,
        PgpError::UnsupportedFormat => PluginError::UnsupportedFormat,
        PgpError::Cancelled => PluginError::Cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_strict_and_never_reflects_passphrase() {
        assert!(AuditConfig::from_json(&json!({})).is_ok());
        assert!(AuditConfig::from_json(&Value::Null).is_ok());
        assert!(
            AuditConfig::from_json(&json!({
                "keyPassphrase": "valid-passphrase",
                "maxInputBytes": 65536
            }))
            .is_ok()
        );

        let err = AuditConfig::from_json(&json!({"keyPassphrase": ""}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let sentinel = "super-secret-passphrase\0with-nul";
        let err = AuditConfig::from_json(&json!({"keyPassphrase": sentinel}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("super-secret-passphrase"));

        let err = AuditConfig::from_json(&json!({"unknownOption": "leaked-secret"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("leaked-secret"));

        let err = AuditConfig::from_json(&json!({"maxInputBytes": MAX_INPUT_BYTES + 1}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
    }
}
