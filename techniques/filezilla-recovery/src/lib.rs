//! Opt-in, bounded, offline FileZilla Client credential and transfer queue recovery.
//!
//! Parses `sitemanager.xml`, `recentservers.xml`, `filezilla.xml`, and `queue.sqlite3`
//! (KAPE `Targets/Apps/FileZillaClient.tkape`).

pub mod crypto;
pub mod queue;
pub mod xml;

use crypto::{
    METHOD_BASE64, METHOD_CRYPT, METHOD_PLAINTEXT, MasterKeyCache, decode_base64_password,
    decrypt_crypt_password, validate_plaintext_password,
};
use queue::{MAX_QUEUE_ROWS, QueueTransfer, parse_queue_sqlite};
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
use xml::{PassEncoding, ParsedFileZillaXml, ServerEntry, XmlParseError, parse_filezilla_xml};
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.remote.filezilla-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_XML_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_SQLITE_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const OPERATION_LABEL: &str = "offline FileZilla credential and transfer queue recovery";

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
    pub max_xml_bytes: u64,
    pub max_sqlite_bytes: u64,
    pub max_queue_rows: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            master_password: None,
            max_xml_bytes: MAX_XML_BYTES,
            max_sqlite_bytes: MAX_SQLITE_BYTES,
            max_queue_rows: MAX_QUEUE_ROWS,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "filezillaMasterPassword",
            "maxXmlBytes",
            "maxSqliteBytes",
            "maxInputBytes",
            "maxQueueRows",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let master_password = obj
            .get("filezillaMasterPassword")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > MAX_MASTER_PASSWORD_BYTES || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let global_cap = obj
            .get("maxInputBytes")
            .map(|v| {
                v.as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_SQLITE_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })
            .transpose()?;

        let mut max_xml_bytes = obj.get("maxXmlBytes").map_or(Ok(MAX_XML_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_XML_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let mut max_sqlite_bytes = obj
            .get("maxSqliteBytes")
            .map_or(Ok(MAX_SQLITE_BYTES), |v| {
                v.as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_SQLITE_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        if let Some(cap) = global_cap {
            max_xml_bytes = max_xml_bytes.min(cap);
            max_sqlite_bytes = max_sqlite_bytes.min(cap);
        }

        let max_queue_rows = obj.get("maxQueueRows").map_or(Ok(MAX_QUEUE_ROWS), |v| {
            v.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n > 0 && *n <= MAX_QUEUE_ROWS)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            master_password,
            max_xml_bytes,
            max_sqlite_bytes,
            max_queue_rows,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral FileZilla recovery configuration")]
    InvalidConfig,
    #[error("invalid FileZilla input context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("FileZilla XML configuration is malformed or disallowed")]
    MalformedXml,
    #[error("FileZilla SQLite queue database is malformed or unsupported")]
    MalformedSqlite,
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
            Self::MalformedXml => "MALFORMED_FILEZILLA_XML",
            Self::MalformedSqlite => "MALFORMED_FILEZILLA_SQLITE",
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
    Xml,
    QueueSqlite,
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    let kind = classify_input(&source, &input.staged_path)?;

    match kind {
        InputKind::Xml => recover_xml_input(input, &source, config, &cancelled, sink),
        InputKind::QueueSqlite => recover_queue_input(input, &source, config, &cancelled, sink),
    }
}

fn classify_input(source: &str, staged_path: &Path) -> Result<InputKind, PluginError> {
    let meta = std::fs::symlink_metadata(staged_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::InputLimit);
    }

    let basename = source
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut header = [0u8; 16];
    let n = {
        let mut f = File::open(staged_path)?;
        f.read(&mut header)?
    };
    let is_sqlite_magic = n >= SQLITE_MAGIC.len() && &header == SQLITE_MAGIC;

    if basename == "queue.sqlite3" || basename.ends_with(".sqlite3") || basename.ends_with(".sqlite") {
        if !is_sqlite_magic {
            return Err(PluginError::MalformedSqlite);
        }
        return Ok(InputKind::QueueSqlite);
    }

    if matches!(
        basename.as_str(),
        "sitemanager.xml" | "recentservers.xml" | "filezilla.xml"
    ) || basename.ends_with(".xml")
    {
        if is_sqlite_magic {
            return Err(PluginError::MalformedXml);
        }
        return Ok(InputKind::Xml);
    }

    if is_sqlite_magic {
        Ok(InputKind::QueueSqlite)
    } else {
        Ok(InputKind::Xml)
    }
}

fn recover_xml_input(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let bytes = read_bounded(&input.staged_path, config.max_xml_bytes)?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    check(cancelled)?;

    let parsed = parse_filezilla_xml(&bytes).map_err(map_xml_error)?;

    let provenance = Provenance {
        source: source.to_owned(),
        input_id: input.input_id.clone(),
        operation: OPERATION_LABEL.into(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256,
    };

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };
    let mut cache = MasterKeyCache::default();

    for entry in &parsed.servers {
        check(cancelled)?;
        let artifact = build_session_artifact(
            entry,
            &parsed,
            config,
            &mut cache,
            &provenance,
            &mut stats,
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "FileZilla XML recovery complete",
    )?;
    Ok(stats)
}

fn recover_queue_input(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let parsed = parse_queue_sqlite(
        input,
        config.max_sqlite_bytes,
        config.max_queue_rows,
        cancelled,
    )?;

    let provenance = Provenance {
        source: source.to_owned(),
        input_id: input.input_id.clone(),
        operation: OPERATION_LABEL.into(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256: parsed.sha256,
    };

    let mut stats = ParseStats {
        bytes_read: parsed.bytes_read,
        warnings: u64::from(parsed.truncated),
        ..Default::default()
    };

    for transfer in &parsed.transfers {
        check(cancelled)?;
        let artifact = build_transfer_artifact(transfer, &provenance);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "FileZilla transfer queue recovery complete",
    )?;
    Ok(stats)
}

fn build_session_artifact(
    entry: &ServerEntry,
    parsed: &ParsedFileZillaXml,
    config: &RecoveryConfig,
    cache: &mut MasterKeyCache,
    provenance: &Provenance,
    stats: &mut ParseStats,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String("FileZilla".into()));
    attributes.insert(
        "source_kind".into(),
        Value::String(entry.source_kind.as_str().into()),
    );
    attributes.insert("name".into(), opt_str(entry.name.as_deref()));
    attributes.insert("host".into(), opt_str(entry.host.as_deref()));
    attributes.insert(
        "port".into(),
        entry.port.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("protocol".into(), opt_str(entry.protocol.as_deref()));
    attributes.insert("user".into(), opt_str(entry.user.as_deref()));
    attributes.insert("account".into(), opt_str(entry.account.as_deref()));
    attributes.insert("logon_type".into(), opt_str(entry.logon_type.as_deref()));
    attributes.insert("keyfile".into(), opt_str(entry.keyfile.as_deref()));
    attributes.insert("remote_dir".into(), opt_str(entry.remote_dir.as_deref()));
    attributes.insert("local_dir".into(), opt_str(entry.local_dir.as_deref()));
    attributes.insert("comments".into(), opt_str(entry.comments.as_deref()));
    attributes.insert("folder_path".into(), opt_str(entry.folder_path.as_deref()));
    attributes.insert(
        "filezilla_version".into(),
        opt_str(parsed.version.as_deref()),
    );
    attributes.insert(
        "filezilla_platform".into(),
        opt_str(parsed.platform.as_deref()),
    );

    let Some(pass) = entry.password.as_ref() else {
        attributes.insert("password_encoding".into(), Value::String("none".into()));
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

    attributes.insert(
        "password_encoding".into(),
        Value::String(pass.encoding.as_str().to_owned()),
    );

    let sensitivity = match &pass.encoding {
        PassEncoding::Plain => match validate_plaintext_password(pass.value.as_str()) {
            Ok(plain) if plain.is_empty() => {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("no_password".into()),
                );
                "private"
            }
            Ok(plain) => {
                insert_recovered_secret(
                    &mut attributes,
                    plain.as_str(),
                    METHOD_PLAINTEXT,
                    false,
                );
                stats.recovered += 1;
                "secret"
            }
            Err(_) => {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("decryption_failed".into()),
                );
                stats.warnings += 1;
                "private"
            }
        },
        PassEncoding::Base64 => match decode_base64_password(pass.value.as_str()) {
            Ok(plain) if plain.is_empty() => {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("no_password".into()),
                );
                "private"
            }
            Ok(plain) => {
                insert_recovered_secret(
                    &mut attributes,
                    plain.as_str(),
                    METHOD_BASE64,
                    false,
                );
                stats.recovered += 1;
                "secret"
            }
            Err(_) => {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("decryption_failed".into()),
                );
                stats.warnings += 1;
                "private"
            }
        },
        PassEncoding::Crypt => {
            let effective_pubkey = pass
                .pubkey
                .as_deref()
                .or(parsed.master_password_encryptor_raw.as_deref());
            attributes.insert("pubkey".into(), opt_str(effective_pubkey));

            if let Some(master_password) = config.master_password.as_deref() {
                match decrypt_crypt_password(
                    pass.value.as_str(),
                    pass.pubkey.as_deref(),
                    parsed.master_password_encryptor.as_ref(),
                    master_password,
                    cache,
                ) {
                    Ok(plain) if plain.is_empty() => {
                        attributes.insert(
                            "decryption_state".into(),
                            Value::String("no_password".into()),
                        );
                        "private"
                    }
                    Ok(plain) => {
                        insert_recovered_secret(
                            &mut attributes,
                            plain.as_str(),
                            METHOD_CRYPT,
                            true,
                        );
                        stats.recovered += 1;
                        "secret"
                    }
                    Err(_) => {
                        attributes.insert(
                            "decryption_state".into(),
                            Value::String("decryption_failed".into()),
                        );
                        stats.warnings += 1;
                        "private"
                    }
                }
            } else {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("secret_required".into()),
                );
                "private"
            }
        }
        PassEncoding::Unknown(_) => {
            attributes.insert(
                "decryption_state".into(),
                Value::String("unsupported_encoding".into()),
            );
            stats.warnings += 1;
            "private"
        }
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

fn insert_recovered_secret(
    attributes: &mut Map<String, Value>,
    password: &str,
    method: &str,
    authenticated: bool,
) {
    attributes.insert(
        "decryption_state".into(),
        Value::String("decrypted".into()),
    );
    attributes.insert("password".into(), Value::String(password.to_owned()));
    attributes.insert("secret_fields".into(), json!(["password"]));
    attributes.insert("decryption_method".into(), Value::String(method.to_owned()));
    attributes.insert(
        "decryption_authenticated".into(),
        Value::Bool(authenticated),
    );
}

fn build_transfer_artifact(transfer: &QueueTransfer, provenance: &Provenance) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String("FileZilla".into()));
    attributes.insert("host".into(), opt_str(transfer.host.as_deref()));
    attributes.insert(
        "port".into(),
        transfer.port.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("protocol".into(), opt_str(transfer.protocol.as_deref()));
    attributes.insert("user".into(), opt_str(transfer.user.as_deref()));
    attributes.insert(
        "direction".into(),
        Value::String(transfer.direction.to_owned()),
    );
    attributes.insert(
        "local_file".into(),
        opt_str(transfer.local_file.as_deref()),
    );
    attributes.insert(
        "remote_file".into(),
        opt_str(transfer.remote_file.as_deref()),
    );
    attributes.insert(
        "remote_path".into(),
        opt_str(transfer.remote_path.as_deref()),
    );
    attributes.insert(
        "size".into(),
        transfer.size.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("priority".into(), opt_str(transfer.priority.as_deref()));
    attributes.insert(
        "transfer_mode".into(),
        opt_str(transfer.transfer_mode.as_deref()),
    );
    attributes.insert(
        "sqlite_rowid".into(),
        Value::Number(transfer.sqlite_rowid.into()),
    );

    Artifact {
        artifact_type: "remote.file_transfer".into(),
        category: "remote-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: "private".into(),
    }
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

fn map_xml_error(error: XmlParseError) -> PluginError {
    match error {
        XmlParseError::Malformed => PluginError::MalformedXml,
        XmlParseError::LimitExceeded => PluginError::InputLimit,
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
                "filezillaMasterPassword": "valid-master-password",
                "maxXmlBytes": 1024,
                "maxSqliteBytes": 4096,
                "maxQueueRows": 100
            }))
            .is_ok()
        );

        let sentinel = "super-secret-fz-password-do-not-leak";
        let err = RecoveryConfig::from_json(&json!({
            "filezillaMasterPassword": format!("{sentinel}\0")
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

        assert!(RecoveryConfig::from_json(&json!({"filezillaMasterPassword": ""})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({
                "filezillaMasterPassword": "a".repeat(1025)
            }))
            .is_err()
        );
        assert!(
            RecoveryConfig::from_json(&json!({"maxXmlBytes": MAX_XML_BYTES + 1})).is_err()
        );
        assert!(
            RecoveryConfig::from_json(&json!({"maxSqliteBytes": MAX_SQLITE_BYTES + 1})).is_err()
        );
        assert!(
            RecoveryConfig::from_json(&json!({"maxQueueRows": MAX_QUEUE_ROWS + 1})).is_err()
        );
        assert!(RecoveryConfig::from_json(&json!({"maxQueueRows": 0})).is_err());
    }
}
