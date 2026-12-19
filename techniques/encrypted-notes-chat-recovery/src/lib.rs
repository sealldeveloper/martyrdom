//! Opt-in, bounded offline forensic decryption and recovery for:
//! - Standard Notes encrypted backups (Protocol `004` Argon2id + XChaCha20-Poly1305 and
//!   Protocol `003` PBKDF2-HMAC-SHA512 + HMAC-SHA256 + AES-256-CBC)
//! - Joplin E2EE databases (`database.sqlite` `master_keys` + `notes.encryption_cipher_text`)
//! - Session Desktop (`Session/config.json` + SQLCipher 4 Page-1 verification on `sql/db.sqlite`)
//! - Outlook `.pst` / `.ost` stores (Permutable `0x01` and Cyclic `0x02` de-obfuscation + MAPI PC/TC)

pub mod crypto;
pub mod joplin;
pub mod pst;
pub mod session;
pub mod standard_notes;

use crate::{
    joplin::{JoplinNoteEntry, JoplinOutcome, process_joplin_database},
    pst::{PstMailMessage, looks_like_pst, parse_pst_messages},
    session::{
        SessionRecoveryResult, looks_like_session_config, process_session_config,
        process_session_db,
    },
    standard_notes::{
        DecryptedNoteEntry, StandardNotesError, StandardNotesOutcome,
        looks_like_standard_notes_backup, process_standard_notes_backup,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const PLUGIN_ID: &str = "org.martyrdom.notes.encrypted-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 10_000;
pub const MAX_RECORDS_LIMIT: usize = 50_000;
const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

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
        if let Some(Value::String(body)) = self.attributes.get_mut("body_text") {
            body.zeroize();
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
    notes_password: Option<Zeroizing<String>>,
    session_db_key: Option<Zeroizing<[u8; 32]>>,
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            notes_password: None,
            session_db_key: None,
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let obj = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "notesPassword",
            "sessionDbKeyHex",
            "maxInputBytes",
            "maxRecords",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let notes_password = obj
            .get("notesPassword")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let session_db_key = obj
            .get("sessionDbKeyHex")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(PluginError::InvalidConfig);
                }
                let decoded = Zeroizing::new(
                    hex::decode(s).map_err(|_| PluginError::InvalidConfig)?,
                );
                if decoded.len() != 32 {
                    return Err(PluginError::InvalidConfig);
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&decoded);
                Ok(key)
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
            notes_password,
            session_db_key,
            max_input_bytes,
            max_records,
        })
    }

    pub fn notes_password_str(&self) -> Option<&str> {
        self.notes_password.as_deref().map(String::as_str)
    }

    pub fn session_db_key(&self) -> Option<&[u8; 32]> {
        self.session_db_key.as_deref()
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral encrypted notes/chat recovery configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular non-symlink file")]
    InputLimit,
    #[error("input file is malformed or unsupported")]
    Malformed,
    #[error("KDF work factor exceeds bounded safety limits")]
    WorkFactorLimit,
    #[error("supplied password failed authenticated decryption")]
    DecryptionFailed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure")]
    Io(#[from] std::io::Error),
    #[error("SQLite query failure")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON serialization failure")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_INPUT",
            Self::WorkFactorLimit => "KDF_WORK_FACTOR_LIMIT",
            Self::DecryptionFailed => "DECRYPTION_FAILED",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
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

pub fn check_cancelled(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

/// Dispatch and recover artifacts from a single staged input file.
pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = source_path(input)?;
    let (magic, file_len) = probe_regular_file(&input.staged_path, config.max_input_bytes)?;
    check_cancelled(&cancelled)?;

    // 1. Outlook PST / OST (`!BDN` magic)
    if magic.len() >= 4 && &magic[..4] == b"!BDN" {
        let bytes = read_bounded(&input.staged_path, config.max_input_bytes, &cancelled)?;
        let bytes_read = bytes.len() as u64;
        let sha256 = hex::encode(Sha256::digest(&*bytes));
        if !looks_like_pst(&bytes) {
            return Err(PluginError::Malformed);
        }
        let (messages, _store_format, crypt_method) =
            parse_pst_messages(&bytes, &source, config.max_records, &cancelled)?;
        let operation = match crypt_method {
            pst::CryptMethod::None => "pst_parse_unencoded",
            pst::CryptMethod::Permutable => "pst_deobfuscate_permutable",
            pst::CryptMethod::Cyclic => "pst_deobfuscate_cyclic",
        };
        let mut emitted = 0u64;
        for msg in messages {
            check_cancelled(&cancelled)?;
            sink.artifact(build_pst_mail_artifact(
                msg,
                &source,
                &input.input_id,
                operation,
                &sha256,
            ))?;
            emitted += 1;
        }
        sink.progress(bytes_read, Some(bytes_read), "Outlook PST/OST recovery complete")?;
        return Ok(ParseStats {
            artifacts: emitted,
            warnings: 0,
            bytes_read,
            recovered: emitted,
            cancelled: false,
        });
    }

    // 2. Joplin E2EE SQLite database (`SQLite format 3\0` header)
    if magic.len() >= 16 && &magic[..16] == SQLITE_HEADER {
        let outcome = process_joplin_database(
            input,
            config.notes_password_str(),
            config.max_input_bytes,
            config.max_records,
            &cancelled,
        )?;
        return emit_joplin_outcome(outcome, &source, &input.input_id, &cancelled, sink);
    }

    // 3. Session Desktop SQLCipher `db.sqlite` (encrypted SQLite without plaintext header)
    let lower_source = source.to_ascii_lowercase();
    let lower_name = input
        .staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if (lower_name == "db.sqlite" || lower_source.ends_with("/sql/db.sqlite") || lower_source.ends_with("\\sql\\db.sqlite"))
        && file_len >= session::SQLCIPHER4_PAGE_SIZE as u64
    {
        let res = process_session_db(
            input,
            config.session_db_key(),
            config.max_input_bytes,
            &cancelled,
        )?;
        return emit_session_result(res, &source, &input.input_id, sink);
    }

    // 4. JSON / text inputs: Standard Notes backup or Session Desktop `config.json`
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes, &cancelled)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = hex::encode(Sha256::digest(&*bytes));
    check_cancelled(&cancelled)?;

    if looks_like_standard_notes_backup(&bytes) {
        let outcome = process_standard_notes_backup(
            &bytes,
            config.notes_password_str(),
            config.max_records,
            Some(&cancelled),
        )
        .map_err(map_sn_err)?;
        return emit_standard_notes_outcome(
            outcome,
            bytes_read,
            &sha256,
            &source,
            &input.input_id,
            &cancelled,
            sink,
        );
    }

    if looks_like_session_config(&bytes, &source) {
        let res = process_session_config(
            &bytes,
            sha256,
            input,
            config.session_db_key(),
            config.max_input_bytes,
            &cancelled,
        )?;
        return emit_session_result(res, &source, &input.input_id, sink);
    }

    Err(PluginError::Malformed)
}

fn emit_standard_notes_outcome(
    outcome: StandardNotesOutcome,
    bytes_read: u64,
    sha256: &str,
    source: &str,
    input_id: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    match outcome {
        StandardNotesOutcome::WrongPassword {
            protocol_version,
            item_count,
            operation,
        } => {
            sink.artifact(build_note_status_artifact(
                "Standard Notes",
                "wrong_password",
                Some(&protocol_version),
                Some(item_count),
                source,
                input_id,
                operation,
                sha256,
            ))?;
            Err(PluginError::DecryptionFailed)
        }
        StandardNotesOutcome::Entries {
            entries, operation, ..
        } => {
            let mut emitted = 0u64;
            let mut recovered = 0u64;
            for entry in entries {
                check_cancelled(cancelled)?;
                if entry.decryption_status == "decrypted" || entry.decryption_status == "unencrypted"
                {
                    recovered += 1;
                }
                sink.artifact(build_standard_notes_artifact(
                    entry, source, input_id, operation, sha256,
                ))?;
                emitted += 1;
            }
            sink.progress(bytes_read, Some(bytes_read), "Standard Notes recovery complete")?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: 0,
                bytes_read,
                recovered,
                cancelled: false,
            })
        }
    }
}

fn emit_joplin_outcome(
    outcome: JoplinOutcome,
    source: &str,
    input_id: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    match outcome {
        JoplinOutcome::WrongPassword {
            sha256,
            master_key_count,
            operation,
            ..
        } => {
            sink.artifact(build_note_status_artifact(
                "Joplin E2EE",
                "wrong_password",
                Some("JED01"),
                Some(master_key_count),
                source,
                input_id,
                operation,
                &sha256,
            ))?;
            Err(PluginError::DecryptionFailed)
        }
        JoplinOutcome::Entries {
            entries,
            bytes_read,
            sha256,
            operation,
        } => {
            let mut emitted = 0u64;
            let mut recovered = 0u64;
            for entry in entries {
                check_cancelled(cancelled)?;
                if entry.decryption_status == "decrypted" || entry.decryption_status == "unencrypted"
                {
                    recovered += 1;
                }
                sink.artifact(build_joplin_artifact(
                    entry, source, input_id, operation, &sha256,
                ))?;
                emitted += 1;
            }
            sink.progress(bytes_read, Some(bytes_read), "Joplin E2EE recovery complete")?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: 0,
                bytes_read,
                recovered,
                cancelled: false,
            })
        }
    }
}

fn emit_session_result(
    res: SessionRecoveryResult,
    source: &str,
    input_id: &str,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let bytes_read = res.bytes_read;
    let recovered = u64::from(res.sqlcipher_verified);
    let mut attributes = Map::new();
    attributes.insert("app".into(), json!("Session Desktop"));
    attributes.insert("decryption_status".into(), json!(res.decryption_status));
    attributes.insert("has_plaintext_key".into(), json!(res.has_plaintext_key));
    attributes.insert("has_encrypted_key".into(), json!(res.has_encrypted_key));
    attributes.insert("sqlcipher_verified".into(), json!(res.sqlcipher_verified));
    if let Some(dev_tools) = res.open_dev_tools {
        attributes.insert("open_dev_tools".into(), json!(dev_tools));
    }
    if !res.user_metadata.is_empty() {
        attributes.insert("user_metadata".into(), Value::Object(res.user_metadata));
    }
    attributes.insert("secret_fields".into(), json!([]));

    let artifact = Artifact {
        artifact_type: "chat.account".into(),
        category: "communications".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: res.operation.to_owned(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: res.sha256,
        },
        sensitivity: "private".into(),
    };

    sink.artifact(artifact)?;
    sink.progress(bytes_read, Some(bytes_read), "Session Desktop analysis complete")?;
    Ok(ParseStats {
        artifacts: 1,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

fn build_standard_notes_artifact(
    entry: DecryptedNoteEntry,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let primary_ts = entry.modified_at.clone().or_else(|| entry.created_at.clone());
    let is_secret = entry.is_encrypted && entry.decryption_status == "decrypted";

    let mut attributes = Map::new();
    attributes.insert("app".into(), json!("Standard Notes"));
    attributes.insert("decryption_status".into(), json!(entry.decryption_status));
    attributes.insert("note_id".into(), json!(entry.note_id));
    attributes.insert("content_type".into(), json!(entry.content_type));
    attributes.insert("protocol_version".into(), json!(entry.protocol_version));
    attributes.insert("item_count".into(), json!(entry.item_count));
    attributes.insert("title".into(), json!(entry.title));
    attributes.insert(
        "body_text".into(),
        match entry.body_text.as_deref() {
            Some(s) => Value::String(s.to_owned()),
            None => Value::Null,
        },
    );
    attributes.insert("is_encrypted".into(), json!(entry.is_encrypted));
    attributes.insert("created_at".into(), json!(entry.created_at));
    attributes.insert("modified_at".into(), json!(entry.modified_at));
    attributes.insert("timestamp".into(), json!(primary_ts));
    attributes.insert(
        "secret_fields".into(),
        if is_secret {
            json!(["body_text"])
        } else {
            json!([])
        },
    );

    Artifact {
        artifact_type: "office.note_entry".into(),
        category: "documents".into(),
        timestamp: primary_ts,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: if is_secret {
            "secret".into()
        } else {
            "private".into()
        },
    }
}

fn build_joplin_artifact(
    entry: JoplinNoteEntry,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let primary_ts = entry.modified_at.clone().or_else(|| entry.created_at.clone());
    let is_secret = entry.is_encrypted && entry.decryption_status == "decrypted";

    let mut attributes = Map::new();
    attributes.insert("app".into(), json!("Joplin E2EE"));
    attributes.insert("decryption_status".into(), json!(entry.decryption_status));
    attributes.insert("note_id".into(), json!(entry.note_id));
    attributes.insert("title".into(), json!(entry.title));
    attributes.insert(
        "body_text".into(),
        match entry.body_text.as_deref() {
            Some(s) => Value::String(s.to_owned()),
            None => Value::Null,
        },
    );
    attributes.insert("is_encrypted".into(), json!(entry.is_encrypted));
    if let Some(method) = entry.encryption_method {
        attributes.insert("encryption_method".into(), json!(method));
    }
    if entry.wal_staged {
        attributes.insert("wal_companion_applied".into(), json!(true));
    }
    attributes.insert("created_at".into(), json!(entry.created_at));
    attributes.insert("modified_at".into(), json!(entry.modified_at));
    attributes.insert("timestamp".into(), json!(primary_ts));
    attributes.insert(
        "secret_fields".into(),
        if is_secret {
            json!(["body_text"])
        } else {
            json!([])
        },
    );

    Artifact {
        artifact_type: "office.note_entry".into(),
        category: "documents".into(),
        timestamp: primary_ts,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: if is_secret {
            "secret".into()
        } else {
            "private".into()
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn build_note_status_artifact(
    app: &str,
    status: &str,
    protocol_version: Option<&str>,
    item_count: Option<usize>,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("app".into(), json!(app));
    attributes.insert("decryption_status".into(), json!(status));
    attributes.insert("note_id".into(), Value::Null);
    attributes.insert("title".into(), Value::Null);
    attributes.insert("body_text".into(), Value::Null);
    attributes.insert("is_encrypted".into(), json!(true));
    if let Some(pv) = protocol_version {
        attributes.insert("protocol_version".into(), json!(pv));
    }
    if let Some(cnt) = item_count {
        attributes.insert("item_count".into(), json!(cnt));
    }
    attributes.insert("created_at".into(), Value::Null);
    attributes.insert("modified_at".into(), Value::Null);
    attributes.insert("timestamp".into(), Value::Null);
    attributes.insert("secret_fields".into(), json!([]));

    Artifact {
        artifact_type: "office.note_entry".into(),
        category: "documents".into(),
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

fn build_pst_mail_artifact(
    msg: PstMailMessage,
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("client".into(), json!("Outlook PST/OST"));
    attributes.insert("store_format".into(), json!(msg.store_format));
    attributes.insert("crypt_method".into(), json!(msg.crypt_method.as_str()));
    attributes.insert("subject".into(), json!(msg.subject));
    attributes.insert("sender_name".into(), json!(msg.sender_name));
    attributes.insert("sender_email".into(), json!(msg.sender_email));
    attributes.insert("recipients".into(), json!(msg.recipients));
    attributes.insert("body_preview".into(), json!(msg.body_preview));
    attributes.insert("timestamp".into(), json!(msg.timestamp));
    attributes.insert("nid".into(), json!(msg.nid));
    attributes.insert("secret_fields".into(), json!([]));

    Artifact {
        artifact_type: "mail.message".into(),
        category: "communications".into(),
        timestamp: msg.timestamp,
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

fn probe_regular_file(path: &Path, limit: u64) -> Result<(Vec<u8>, u64), PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() || open_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let to_read = (open_meta.len() as usize).min(16);
    let mut magic = vec![0u8; to_read];
    if to_read > 0 {
        file.read_exact(&mut magic)?;
    }
    Ok((magic, open_meta.len()))
}

fn read_bounded(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() || open_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(open_meta.len() as usize));
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if (out.len() as u64).saturating_add(n as u64) > limit {
            return Err(PluginError::InputLimit);
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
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

fn map_sn_err(e: StandardNotesError) -> PluginError {
    match e {
        StandardNotesError::Malformed => PluginError::Malformed,
        StandardNotesError::WorkFactorLimit => PluginError::WorkFactorLimit,
        StandardNotesError::RecordLimit => PluginError::InputLimit,
        StandardNotesError::Cancelled => PluginError::Cancelled,
    }
}

/// Convert Windows FILETIME (100ns intervals since 1601-01-01T00:00:00Z) to RFC 3339 UTC.
pub fn filetime_to_rfc3339(ft: u64) -> Option<String> {
    const UNIX_EPOCH_FT: u64 = 116_444_736_000_000_000;
    if ft < UNIX_EPOCH_FT {
        return None;
    }
    let unix_secs = (ft - UNIX_EPOCH_FT) / 10_000_000;
    let unix_secs_i64 = i64::try_from(unix_secs).ok()?;
    unix_secs_to_rfc3339(unix_secs_i64, 0)
}

/// Convert Unix epoch milliseconds to RFC 3339 UTC.
pub fn millis_to_rfc3339(ms: i64) -> Option<String> {
    if ms <= 0 {
        return None;
    }
    let secs = ms.div_euclid(1000);
    let rem_ms = ms.rem_euclid(1000) as u32;
    unix_secs_to_rfc3339(secs, rem_ms)
}

fn unix_secs_to_rfc3339(secs: i64, millis: u32) -> Option<String> {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    if !(1970..=9999).contains(&y) {
        return None;
    }
    if millis == 0 {
        Some(format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z"))
    } else {
        Some(format!(
            "{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_allowlist_and_secret_redaction() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(RecoveryConfig::from_json(&Value::Null).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({
                "notesPassword": "valid-password",
                "sessionDbKeyHex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "maxInputBytes": 4096,
                "maxRecords": 100
            }))
            .is_ok()
        );

        let sentinel_pw = "SuperSecretNotePassword\0Null";
        let err = RecoveryConfig::from_json(&json!({"notesPassword": sentinel_pw}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("SuperSecretNotePassword"));

        let bad_hex = "deadbeef";
        let err = RecoveryConfig::from_json(&json!({"sessionDbKeyHex": bad_hex}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains(bad_hex));

        let err = RecoveryConfig::from_json(&json!({"unknownOption": "LeakValue"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("LeakValue"));
    }

    #[test]
    fn timestamp_conversions() {
        // 2024-06-15T12:30:45Z -> Unix 1718454645 -> FILETIME = (1718454645 * 10_000_000) + 116_444_736_000_000_000
        let ft = 1_718_454_645u64 * 10_000_000 + 116_444_736_000_000_000;
        assert_eq!(
            filetime_to_rfc3339(ft).as_deref(),
            Some("2024-06-15T12:30:45Z")
        );
        assert_eq!(
            millis_to_rfc3339(1_718_454_645_250).as_deref(),
            Some("2024-06-15T12:30:45.250Z")
        );
    }
}
