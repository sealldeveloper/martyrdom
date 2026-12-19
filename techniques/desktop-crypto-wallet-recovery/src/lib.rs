#![forbid(unsafe_code)]
//! Opt-in offline desktop cryptocurrency wallet forensics and authenticated decryption
//! for Ethereum Keystore V3, Electrum, Exodus SECO, and Bitcoin Core / Litecoin wallets.

pub mod bitcoin_core;
pub mod crypto;
pub mod electrum;
pub mod ethereum;
pub mod exodus;
pub mod model;

use std::{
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

pub use crate::model::{WalletRecoveryOutcome, Warning};
use crate::{
    bitcoin_core::{
        BitcoinParseError, is_bdb_btree_bytes, is_sqlite_header, recover_bitcoin_bdb,
        recover_bitcoin_sqlite,
    },
    crypto::CryptoError,
    electrum::{
        ElectrumParseError, is_electrum_bie1_bytes, is_electrum_json, recover_electrum_bie1,
        recover_electrum_json,
    },
    ethereum::{EthParseError, is_ethereum_keystore_v3, recover_ethereum_keystore},
    exodus::{SecoParseError, is_seco_bytes, recover_exodus_seco},
};

pub const PLUGIN_ID: &str = "org.martyrdom.crypto.desktop-wallets";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HARD_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const HARD_MAX_RECORDS: u64 = 500_000;
pub const DEFAULT_MAX_RECORDS: u64 = 250_000;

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

/// Ephemeral configuration parsed from `start.config`.
///
/// Intentionally does not implement `Debug` to prevent accidental secret leakage.
pub struct RecoveryConfig {
    wallet_password: Option<Zeroizing<String>>,
    pub max_input_bytes: u64,
    pub max_records: u64,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            wallet_password: None,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["walletPassword", "maxInputBytes", "maxRecords"];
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

        let max_records = obj.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
            v.as_u64()
                .filter(|n| *n >= 1 && *n <= HARD_MAX_RECORDS)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            wallet_password,
            max_input_bytes,
            max_records,
        })
    }

    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.wallet_password = Some(Zeroizing::new(password.into()));
        self
    }

    pub fn wallet_password(&self) -> Option<&str> {
        self.wallet_password.as_deref().map(String::as_str)
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral desktop wallet recovery configuration")]
    InvalidConfig,
    #[error("invalid desktop wallet source context")]
    InvalidContext,
    #[error("unsupported staged wallet input: {0}")]
    UnsupportedInput(String),
    #[error("unsafe companion set: {0}")]
    UnsafeCompanions(String),
    #[error("input exceeds configured byte limit or is not a regular file")]
    InputLimit,
    #[error("malformed wallet container: {0}")]
    MalformedWallet(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure")]
    Io,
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
            Self::MalformedWallet(_) => "MALFORMED_WALLET",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_))
    }
}

impl From<std::io::Error> for PluginError {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

/// Analyze and optionally decrypt a single staged desktop wallet file.
pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;

    let primary_meta = fs::symlink_metadata(&input.staged_path)?;
    if primary_meta.file_type().is_symlink() || !primary_meta.file_type().is_file() {
        return Err(PluginError::InputLimit);
    }
    if primary_meta.len() == 0 || primary_meta.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    let header = peek_header(&input.staged_path)?;
    check_cancelled(&cancelled)?;

    let (outcome, sha256, bytes_read) = if is_sqlite_header(&header) {
        let (wal, shm) = validate_sqlite_companions(input, config.max_input_bytes)?;
        recover_bitcoin_sqlite(
            &input.staged_path,
            wal.as_deref(),
            shm.as_deref(),
            config.max_input_bytes,
            config.max_records,
            config.wallet_password(),
            &cancelled,
        )
        .map_err(map_bitcoin_err)?
    } else {
        if !input.companions.is_empty() {
            return Err(PluginError::UnsafeCompanions(
                "unexpected companions supplied for standalone desktop wallet file".into(),
            ));
        }
        let bytes = read_bounded(&input.staged_path, config.max_input_bytes, &cancelled)?;
        let bytes_read = bytes.len() as u64;
        let sha256 = sha256_hex(&bytes);
        check_cancelled(&cancelled)?;

        let outcome = dispatch_in_memory_wallet(&bytes, config, &cancelled)?;
        (outcome, sha256, bytes_read)
    };

    check_cancelled(&cancelled)?;

    let mut warnings_emitted = 0u64;
    for warning in &outcome.warnings {
        sink.warning(warning.clone())?;
        warnings_emitted += 1;
    }

    let recovered_count = if outcome.has_recovered_secret() { 1 } else { 0 };
    let records_seen = outcome.records_seen;
    let artifact = build_artifact(outcome, source, &input.input_id, sha256);

    sink.artifact(artifact)?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Desktop crypto wallet analysis complete",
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

fn dispatch_in_memory_wallet(
    bytes: &[u8],
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
) -> Result<WalletRecoveryOutcome, PluginError> {
    if is_seco_bytes(bytes) {
        return recover_exodus_seco(bytes, config.wallet_password(), cancelled).map_err(|err| {
            match err {
                SecoParseError::NotSeco => {
                    PluginError::UnsupportedInput("not a valid Exodus SECO container".into())
                }
                SecoParseError::Malformed(msg) => PluginError::MalformedWallet(msg.into()),
                SecoParseError::Cancelled => PluginError::Cancelled,
            }
        });
    }

    if is_bdb_btree_bytes(bytes) {
        return recover_bitcoin_bdb(
            bytes,
            config.max_records,
            config.wallet_password(),
            cancelled,
        )
        .map_err(map_bitcoin_err);
    }

    if is_electrum_bie1_bytes(bytes) {
        return recover_electrum_bie1(bytes, config.wallet_password(), cancelled).map_err(|err| {
            match err {
                ElectrumParseError::NotElectrum => {
                    PluginError::UnsupportedInput("not a valid Electrum BIE1 wallet".into())
                }
                ElectrumParseError::Malformed(msg) => PluginError::MalformedWallet(msg.into()),
                ElectrumParseError::Cancelled => PluginError::Cancelled,
            }
        });
    }

    if let Ok(json_val) = serde_json::from_slice::<Value>(bytes) {
        if is_ethereum_keystore_v3(&json_val) {
            return recover_ethereum_keystore(&json_val, config.wallet_password(), cancelled)
                .map_err(|err| match err {
                    Ok(EthParseError::NotKeystoreV3) => {
                        PluginError::UnsupportedInput("not an Ethereum Keystore V3 file".into())
                    }
                    Ok(EthParseError::Malformed(msg)) => PluginError::MalformedWallet(msg.into()),
                    Err(CryptoError::Cancelled) => PluginError::Cancelled,
                    Err(ce) => PluginError::MalformedWallet(ce.safe_summary().into()),
                });
        }
        if is_electrum_json(&json_val) {
            return recover_electrum_json(&json_val, config.wallet_password(), cancelled).map_err(
                |err| match err {
                    ElectrumParseError::NotElectrum => {
                        PluginError::UnsupportedInput("not an Electrum wallet JSON file".into())
                    }
                    ElectrumParseError::Malformed(msg) => PluginError::MalformedWallet(msg.into()),
                    ElectrumParseError::Cancelled => PluginError::Cancelled,
                },
            );
        }
    }

    Err(PluginError::UnsupportedInput(
        "unrecognized desktop wallet format (expected Ethereum Keystore V3, Electrum, Exodus SECO, or Bitcoin Core wallet.dat)".into(),
    ))
}

fn map_bitcoin_err(err: BitcoinParseError) -> PluginError {
    match err {
        BitcoinParseError::NotBitcoinWallet => {
            PluginError::UnsupportedInput("SQLite/BDB file is not a Bitcoin Core wallet.dat".into())
        }
        BitcoinParseError::Malformed(msg) => PluginError::MalformedWallet(msg.into()),
        BitcoinParseError::InputLimit => PluginError::InputLimit,
        BitcoinParseError::Cancelled => PluginError::Cancelled,
        BitcoinParseError::Io => PluginError::Io,
    }
}

fn build_artifact(
    outcome: WalletRecoveryOutcome,
    source: String,
    input_id: &str,
    sha256: String,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("wallet_app".into(), json!(outcome.wallet_app));
    attributes.insert("decryption_status".into(), json!(outcome.decryption_status));
    attributes.insert(
        "wallet_id".into(),
        outcome.wallet_id.as_ref().map_or(Value::Null, |v| json!(v)),
    );
    attributes.insert("addresses".into(), json!(outcome.addresses));
    attributes.insert("xpubs".into(), json!(outcome.xpubs));
    attributes.insert(
        "encrypted_key_count".into(),
        json!(outcome.encrypted_key_count),
    );
    attributes.insert(
        "kdf_summary".into(),
        outcome
            .kdf_summary
            .as_ref()
            .map_or(Value::Null, |v| json!(v)),
    );

    for (k, v) in outcome.extra_metadata {
        attributes.entry(k).or_insert(v);
    }

    let mut secret_fields: Vec<&'static str> = Vec::new();
    if let Some(seed) = outcome.seed_phrase.as_deref() {
        attributes.insert("seed_phrase".into(), json!(seed.as_str()));
        secret_fields.push("seed_phrase");
    }
    if let Some(pk) = outcome.private_key.as_deref() {
        attributes.insert("private_key".into(), json!(pk.as_str()));
        secret_fields.push("private_key");
    }
    if let Some(mk) = outcome.master_key_hex.as_deref() {
        attributes.insert("master_key_hex".into(), json!(mk.as_str()));
        secret_fields.push("master_key_hex");
    }
    if let Some(ent) = outcome.entropy_hex.as_deref() {
        attributes.insert("entropy".into(), json!(ent.as_str()));
        secret_fields.push("entropy");
    }

    let sensitivity = if secret_fields.is_empty() {
        "private"
    } else {
        "secret"
    };
    attributes.insert("secret_fields".into(), json!(secret_fields));

    Artifact {
        artifact_type: "crypto.wallet_vault".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source,
            input_id: input_id.to_owned(),
            operation: outcome.operation.into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256,
        },
        sensitivity: sensitivity.into(),
    }
}

fn validate_sqlite_companions(
    input: &InputMessage,
    max_input_bytes: u64,
) -> Result<(Option<PathBuf>, Option<PathBuf>), PluginError> {
    if input.companions.is_empty() {
        return Ok((None, None));
    }
    let parent = input
        .staged_path
        .parent()
        .ok_or_else(|| PluginError::UnsafeCompanions("primary has no staging directory".into()))?;
    let primary_name = input
        .staged_path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(|| PluginError::UnsafeCompanions("primary filename is not UTF-8".into()))?;
    let primary_lower = primary_name.to_ascii_lowercase();
    let expected_wal = format!("{primary_lower}-wal");
    let expected_shm = format!("{primary_lower}-shm");
    let expected_journal = format!("{primary_lower}-journal");

    let mut wal: Option<PathBuf> = None;
    let mut shm: Option<PathBuf> = None;

    for comp in &input.companions {
        let meta = fs::symlink_metadata(comp)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PluginError::UnsafeCompanions(
                "companions must be regular files (symlinks rejected)".into(),
            ));
        }
        if comp.parent() != Some(parent) {
            return Err(PluginError::UnsafeCompanions(
                "companions must share the primary staging directory".into(),
            ));
        }
        if meta.len() > max_input_bytes {
            return Err(PluginError::InputLimit);
        }
        let cname = comp
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| PluginError::UnsafeCompanions("companion filename is not UTF-8".into()))?
            .to_ascii_lowercase();
        if cname == expected_wal {
            if wal.replace(comp.clone()).is_some() {
                return Err(PluginError::UnsafeCompanions("duplicate WAL companion".into()));
            }
        } else if cname == expected_shm {
            if shm.replace(comp.clone()).is_some() {
                return Err(PluginError::UnsafeCompanions("duplicate SHM companion".into()));
            }
        } else if cname == expected_journal {
            // Accepted SQLite rollback journal companion
        } else {
            return Err(PluginError::UnsafeCompanions(
                "unexpected companion for SQLite wallet.dat".into(),
            ));
        }
    }

    Ok((wal, shm))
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

fn peek_header(path: &Path) -> Result<[u8; 32], PluginError> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 32];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(buf)
}

fn read_bounded(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let mut out = Zeroizing::new(Vec::with_capacity((meta.len() as usize).min(1024 * 1024)));
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let next_len = (out.len() as u64)
            .checked_add(n as u64)
            .ok_or(PluginError::InputLimit)?;
        if next_len > limit {
            return Err(PluginError::InputLimit);
        }
        out.extend_from_slice(&chunk[..n]);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_allowlist_and_secret_redaction() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({
                "walletPassword": "valid-password",
                "maxInputBytes": 1024,
                "maxRecords": 500
            }))
            .is_ok()
        );

        let err = RecoveryConfig::from_json(&json!({"walletPassword": ""}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let err = RecoveryConfig::from_json(&json!({"walletPassword": "TopSecret\0Pass"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("TopSecret"));

        let err = RecoveryConfig::from_json(&json!({"unknownField": "LeakedSecretVal"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("LeakedSecretVal"));
    }
}
