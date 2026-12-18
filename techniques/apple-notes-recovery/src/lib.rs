//! Opt-in, bounded offline Apple Notes (`NoteStore.sqlite`) forensic parser and
//! password-locked note decryptor.

pub mod crypto;
pub mod protobuf;
pub mod timestamp;

use crate::{
    crypto::{CryptoError, LockedNoteCrypto, MAX_PBKDF2_ITERATIONS, unlock_and_decrypt_note},
    protobuf::{DecodedNoteBody, ZDataError, decode_zdata},
    timestamp::core_data_to_rfc3339,
};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tempfile::TempDir;
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.apple.notes-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_NOTES: usize = 50_000;
pub const MAX_ALLOWED_NOTES: usize = 100_000;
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

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub table: String,
    pub row_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_data_pk: Option<i64>,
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
    pub max_notes: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            password: None,
            max_input_bytes: MAX_INPUT_BYTES,
            max_notes: DEFAULT_MAX_NOTES,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["appleNotesPassword", "maxInputBytes", "maxNotes"];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let password = o
            .get("appleNotesPassword")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let max_input_bytes = o.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_notes = o.get("maxNotes").map_or(Ok(DEFAULT_MAX_NOTES), |val| {
            val.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n > 0 && *n <= MAX_ALLOWED_NOTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            password,
            max_input_bytes,
            max_notes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral Apple Notes recovery configuration")]
    InvalidConfig,
    #[error("invalid Apple Notes source context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular non-symlink file")]
    InputLimit,
    #[error("NoteStore.sqlite database is malformed or missing Apple Notes tables")]
    Malformed,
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
            Self::Malformed => "MALFORMED_NOTESTORE",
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

struct StagedStore {
    _temp_dir: TempDir,
    connection: Connection,
    bytes_read: u64,
    sha256: String,
    wal_staged: bool,
}

#[derive(Debug, Clone)]
struct FolderInfo {
    title: Option<String>,
    parent_pk: Option<i64>,
    account_pk: Option<i64>,
    identifier: Option<String>,
}

#[derive(Debug, Clone)]
struct AccountInfo {
    name: Option<String>,
    identifier: Option<String>,
    crypto_salt: Option<Vec<u8>>,
    crypto_iterations: Option<u32>,
}

#[derive(Debug, Clone)]
struct NoteDataRow {
    pk: i64,
    note_pk: Option<i64>,
    data: Option<Vec<u8>>,
    crypto_salt: Option<Vec<u8>>,
    crypto_iterations: Option<u32>,
    crypto_wrapped_key: Option<Vec<u8>>,
    crypto_iv: Option<Vec<u8>>,
    crypto_tag: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct RawNoteRow {
    pk: i64,
    identifier: Option<String>,
    title: Option<String>,
    snippet: Option<String>,
    note_data_pk: Option<i64>,
    folder_pk: Option<i64>,
    account_pk: Option<i64>,
    is_deleted: bool,
    is_pinned: Option<bool>,
    is_persistent: Option<bool>,
    is_locked: bool,
    created_raw: Option<f64>,
    modified_raw: Option<f64>,
    password_hint: Option<String>,
    crypto_salt: Option<Vec<u8>>,
    crypto_iterations: Option<u32>,
    crypto_wrapped_key: Option<Vec<u8>>,
    crypto_iv: Option<Vec<u8>>,
    crypto_tag: Option<Vec<u8>>,
    mergeable_data: Option<Vec<u8>>,
}

/// Parse an Apple Notes `NoteStore.sqlite` database and emit normalized `apple.note` artifacts.
pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;
    let staged = stage_and_open_store(input, config, &cancelled)?;
    check_cancelled(&cancelled)?;

    let tables = list_tables(&staged.connection)?;
    if !tables.contains("ZICCLOUDSYNCINGOBJECT") {
        return Err(PluginError::Malformed);
    }

    let sync_cols = table_columns(&staged.connection, "ZICCLOUDSYNCINGOBJECT")?;
    if !sync_cols.contains("Z_PK") {
        return Err(PluginError::Malformed);
    }
    let note_data_cols = if tables.contains("ZICNOTEDATA") {
        table_columns(&staged.connection, "ZICNOTEDATA")?
    } else {
        HashSet::new()
    };

    let entities = if tables.contains("Z_PRIMARYKEY") {
        load_primary_key_entities(&staged.connection)?
    } else {
        HashMap::new()
    };

    check_cancelled(&cancelled)?;
    let (note_data_by_pk, note_data_by_note) = if tables.contains("ZICNOTEDATA") {
        load_note_data(&staged.connection, &note_data_cols, &cancelled)?
    } else {
        (HashMap::new(), HashMap::new())
    };

    check_cancelled(&cancelled)?;
    let folders = load_folders(&staged.connection, &sync_cols, &entities, &cancelled)?;
    let accounts = load_accounts(&staged.connection, &sync_cols, &entities, &cancelled)?;
    let sqlite_attachment_utis =
        load_attachment_utis(&staged.connection, &sync_cols, &entities, &cancelled)?;
    let notes = load_notes(
        &staged.connection,
        &sync_cols,
        &entities,
        &note_data_by_note,
        config.max_notes,
        &cancelled,
    )?;

    let mut stats = ParseStats {
        bytes_read: staged.bytes_read,
        ..ParseStats::default()
    };

    let total_notes = notes.len() as u64;
    for (idx, note) in notes.iter().enumerate() {
        check_cancelled(&cancelled)?;

        let folder_info = note.folder_pk.and_then(|pk| folders.get(&pk));
        let folder_name = folder_info.and_then(|f| f.title.clone());
        let folder_path = note
            .folder_pk
            .and_then(|pk| build_folder_path(pk, &folders));
        let effective_account_pk = note
            .account_pk
            .or_else(|| folder_info.and_then(|f| f.account_pk));
        let account_info = effective_account_pk.and_then(|pk| accounts.get(&pk));

        let note_data = note
            .note_data_pk
            .and_then(|pk| note_data_by_pk.get(&pk))
            .or_else(|| note_data_by_note.get(&note.pk));

        let created_at = note.created_raw.and_then(core_data_to_rfc3339);
        let modified_at = note.modified_raw.and_then(core_data_to_rfc3339);
        let primary_timestamp = modified_at.clone().or_else(|| created_at.clone());

        let mut attributes = Map::new();
        attributes.insert("note_pk".into(), json!(note.pk));
        if let Some(ref id) = note.identifier {
            attributes.insert("identifier".into(), json!(id));
        }
        if let Some(ref title) = note.title {
            attributes.insert("title".into(), json!(title));
        }
        if !note.is_locked
            && let Some(ref snippet) = note.snippet
        {
            attributes.insert("snippet".into(), json!(snippet));
        }
        if let Some(ref folder) = folder_name {
            attributes.insert("folder".into(), json!(folder));
        }
        if let Some(ref fpath) = folder_path {
            attributes.insert("folder_path".into(), json!(fpath));
        }
        if let Some(acc) = account_info {
            if let Some(ref name) = acc.name {
                attributes.insert("account".into(), json!(name));
            }
            if let Some(ref aid) = acc.identifier {
                attributes.insert("account_identifier".into(), json!(aid));
            }
        }
        attributes.insert("is_locked".into(), json!(note.is_locked));
        attributes.insert("is_deleted".into(), json!(note.is_deleted));
        if let Some(pinned) = note.is_pinned {
            attributes.insert("is_pinned".into(), json!(pinned));
        }
        if let Some(persistent) = note.is_persistent {
            attributes.insert("is_persistent".into(), json!(persistent));
        }
        if let Some(ref ts) = created_at {
            attributes.insert("created_at".into(), json!(ts));
        }
        if let Some(raw) = note.created_raw {
            attributes.insert("created_at_raw".into(), json!(raw));
        }
        if let Some(ref ts) = modified_at {
            attributes.insert("modified_at".into(), json!(ts));
        }
        if let Some(raw) = note.modified_raw {
            attributes.insert("modified_at_raw".into(), json!(raw));
        }
        if staged.wal_staged {
            attributes.insert("wal_companion_applied".into(), json!(true));
        }

        let extra_utis = sqlite_attachment_utis.get(&note.pk);

        let (sensitivity, operation) = if note.is_locked {
            if let Some(ref hint) = note.password_hint {
                attributes.insert("password_hint".into(), json!(hint));
            }
            let iterations = note
                .crypto_iterations
                .or_else(|| note_data.and_then(|nd| nd.crypto_iterations))
                .or_else(|| account_info.and_then(|a| a.crypto_iterations));
            if let Some(iters) = iterations {
                attributes.insert("kdf_iterations".into(), json!(iters));
            }

            if let Some(password) = config.password.as_ref() {
                match decrypt_locked_note(password.as_bytes(), note, note_data, account_info) {
                    Ok(decoded) => {
                        insert_decoded_body(&mut attributes, &decoded, extra_utis);
                        attributes.insert("decryption_state".into(), json!("decrypted"));
                        attributes.insert("decryption_authenticated".into(), json!(true));
                        attributes.insert(
                            "decryption_method".into(),
                            json!("pbkdf2-hmac-sha256+aes-128-kw-rfc3394+aes-128-gcm"),
                        );
                        attributes.insert("secret_fields".into(), json!(["body_text"]));
                        stats.recovered += 1;
                        (
                            "secret",
                            "authenticated offline Apple Notes locked-note decryption and parsing",
                        )
                    }
                    Err(failure) => {
                        attributes.insert("decryption_state".into(), json!("decryption_failed"));
                        attributes.insert("decryption_authenticated".into(), json!(false));
                        attributes.insert("decryption_failure_reason".into(), json!(failure));
                        attributes.insert("secret_fields".into(), json!([]));
                        stats.warnings += 1;
                        (
                            "private",
                            "offline Apple Notes locked-note decryption failed",
                        )
                    }
                }
            } else {
                attributes.insert("decryption_state".into(), json!("secret_required"));
                attributes.insert("decryption_authenticated".into(), json!(false));
                attributes.insert("secret_fields".into(), json!([]));
                (
                    "private",
                    "offline Apple Notes locked-note metadata inspection (password required)",
                )
            }
        } else {
            attributes.insert("decryption_state".into(), json!("plaintext"));
            attributes.insert("decryption_authenticated".into(), json!(false));
            attributes.insert("secret_fields".into(), json!([]));

            let raw_zdata = note_data
                .and_then(|nd| nd.data.as_deref())
                .or(note.mergeable_data.as_deref());

            if let Some(blob) = raw_zdata {
                match decode_zdata(blob) {
                    Ok(decoded) => {
                        insert_decoded_body(&mut attributes, &decoded, extra_utis);
                    }
                    Err(err) => {
                        attributes.insert(
                            "parse_warning".into(),
                            json!(zdata_error_label(err)),
                        );
                        insert_extra_utis_only(&mut attributes, extra_utis);
                        stats.warnings += 1;
                    }
                }
            } else {
                insert_extra_utis_only(&mut attributes, extra_utis);
            }

            ("private", "offline Apple Notes NoteStore.sqlite parsing")
        };

        sink.artifact(Artifact {
            artifact_type: "apple.note".into(),
            category: "documents".into(),
            timestamp: primary_timestamp,
            attributes,
            provenance: Provenance {
                source: source.clone(),
                input_id: input.input_id.clone(),
                table: "ZICCLOUDSYNCINGOBJECT".into(),
                row_id: note.pk,
                note_data_pk: note_data.map(|nd| nd.pk).or(note.note_data_pk),
                operation: operation.into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: staged.sha256.clone(),
            },
            sensitivity: sensitivity.into(),
        })?;
        stats.artifacts += 1;

        if (idx + 1) % 250 == 0 {
            sink.progress(
                (idx + 1) as u64,
                Some(total_notes),
                "Parsing Apple Notes records",
            )?;
        }
    }

    sink.progress(
        total_notes,
        Some(total_notes),
        "Apple Notes NoteStore.sqlite parsing complete",
    )?;

    Ok(stats)
}

fn decrypt_locked_note(
    password: &[u8],
    note: &RawNoteRow,
    note_data: Option<&NoteDataRow>,
    account_info: Option<&AccountInfo>,
) -> Result<DecodedNoteBody, &'static str> {
    let salt = note
        .crypto_salt
        .as_deref()
        .or_else(|| note_data.and_then(|nd| nd.crypto_salt.as_deref()))
        .or_else(|| account_info.and_then(|a| a.crypto_salt.as_deref()))
        .ok_or("missing_crypto_salt")?;

    let iterations = note
        .crypto_iterations
        .or_else(|| note_data.and_then(|nd| nd.crypto_iterations))
        .or_else(|| account_info.and_then(|a| a.crypto_iterations))
        .ok_or("missing_crypto_iterations")?;

    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err("work_factor_limit");
    }

    let wrapped_key = note
        .crypto_wrapped_key
        .as_deref()
        .or_else(|| note_data.and_then(|nd| nd.crypto_wrapped_key.as_deref()))
        .ok_or("missing_wrapped_key")?;

    let iv = note
        .crypto_iv
        .as_deref()
        .or_else(|| note_data.and_then(|nd| nd.crypto_iv.as_deref()))
        .ok_or("missing_iv")?;

    let tag = note
        .crypto_tag
        .as_deref()
        .or_else(|| note_data.and_then(|nd| nd.crypto_tag.as_deref()))
        .ok_or("missing_gcm_tag")?;

    let ciphertext = note_data
        .and_then(|nd| nd.data.as_deref())
        .or(note.mergeable_data.as_deref())
        .ok_or("missing_ciphertext")?;

    let params = LockedNoteCrypto {
        salt,
        iterations,
        wrapped_key,
        iv,
        tag,
        ciphertext,
    };

    let plaintext = unlock_and_decrypt_note(password, &params).map_err(|err| match err {
        CryptoError::WorkFactorLimit => "work_factor_limit",
        CryptoError::InvalidParameters => "invalid_crypto_parameters",
        CryptoError::KeyUnwrapFailed => "key_unwrap_failed",
        CryptoError::GcmAuthenticationFailed => "gcm_authentication_failed",
    })?;

    decode_zdata(&plaintext).map_err(zdata_error_label)
}

fn zdata_error_label(err: ZDataError) -> &'static str {
    match err {
        ZDataError::NotGzip => "zdata_not_gzip",
        ZDataError::DecompressionLimit => "zdata_decompression_limit",
        ZDataError::CorruptGzip => "zdata_corrupt_gzip",
        ZDataError::MalformedProtobuf => "zdata_malformed_protobuf",
    }
}

fn insert_decoded_body(
    attributes: &mut Map<String, Value>,
    decoded: &DecodedNoteBody,
    extra_utis: Option<&Vec<String>>,
) {
    attributes.insert("body_text".into(), json!(decoded.text));
    attributes.insert("checklists".into(), json!(decoded.checklists));
    attributes.insert("links".into(), json!(decoded.links));

    let mut utis = decoded.attachment_utis.clone();
    if let Some(extra) = extra_utis {
        for uti in extra {
            if !utis.iter().any(|existing| existing == uti) {
                utis.push(uti.clone());
            }
        }
    }
    attributes.insert("attachment_utis".into(), json!(utis));
    if !decoded.attachments.is_empty() {
        attributes.insert("attachments".into(), json!(decoded.attachments));
    }
}

fn insert_extra_utis_only(attributes: &mut Map<String, Value>, extra_utis: Option<&Vec<String>>) {
    if let Some(extra) = extra_utis
        && !extra.is_empty()
    {
        attributes.insert("attachment_utis".into(), json!(extra));
    }
}

fn stage_and_open_store(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
) -> Result<StagedStore, PluginError> {
    check_cancelled(cancelled)?;
    let main_meta = fs::symlink_metadata(&input.staged_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PluginError::InputLimit
        } else {
            PluginError::Io(err)
        }
    })?;
    if main_meta.file_type().is_symlink()
        || !main_meta.is_file()
        || main_meta.len() < SQLITE_HEADER.len() as u64
        || main_meta.len() > config.max_input_bytes
    {
        return Err(PluginError::InputLimit);
    }

    validate_sqlite_header(&input.staged_path)?;

    let temp_dir = tempfile::Builder::new()
        .prefix("martyrdom-apple-notes-")
        .tempdir()?;
    let target_db = temp_dir.path().join("NoteStore.sqlite");

    let (main_bytes, sha256) = copy_bounded_and_hash(
        &input.staged_path,
        &target_db,
        config.max_input_bytes,
        cancelled,
    )?;
    let mut total_bytes = main_bytes;

    let companions = discover_same_dir_companions(input, cancelled)?;
    let mut wal_staged = false;
    for (source_path, target_name) in companions {
        check_cancelled(cancelled)?;
        let remaining = config
            .max_input_bytes
            .checked_sub(total_bytes)
            .ok_or(PluginError::InputLimit)?;
        let (copied, _) = copy_bounded_and_hash(
            &source_path,
            &temp_dir.path().join(target_name),
            remaining,
            cancelled,
        )?;
        total_bytes = total_bytes
            .checked_add(copied)
            .ok_or(PluginError::InputLimit)?;
        if target_name.ends_with("-wal") {
            wal_staged = true;
        }
    }

    let connection = open_readonly_connection(&target_db, wal_staged)?;
    Ok(StagedStore {
        _temp_dir: temp_dir,
        connection,
        bytes_read: total_bytes,
        sha256,
        wal_staged,
    })
}

fn open_readonly_connection(path: &Path, wal_staged: bool) -> Result<Connection, PluginError> {
    let ro_attempt = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    );
    if let Ok(conn) = ro_attempt {
        let setup = conn
            .execute_batch(
                "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
            )
            .and_then(|_| {
                conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|_| ())
            });
        if setup.is_ok() {
            return Ok(conn);
        }
        if !wal_staged {
            return Err(PluginError::Malformed);
        }
    } else if !wal_staged {
        return Err(PluginError::Malformed);
    }

    // When a `-wal` companion was staged without a pre-existing `-shm` index, SQLite requires
    // write permission on our private TempDir copy solely to build the WAL index before switching
    // to strict read-only query mode. Original evidence is never touched.
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PluginError::Malformed)?;
    conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;")
        .map_err(|_| PluginError::Malformed)?;
    let _ = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    });
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
    )
    .map_err(|_| PluginError::Malformed)?;
    Ok(conn)
}

fn validate_sqlite_header(path: &Path) -> Result<(), PluginError> {
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    file.read_exact(&mut header)
        .map_err(|_| PluginError::Malformed)?;
    if &header != SQLITE_HEADER {
        return Err(PluginError::Malformed);
    }
    Ok(())
}

fn parent_dir_canonical(path: &Path) -> Option<PathBuf> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    parent.canonicalize().ok()
}

fn discover_same_dir_companions(
    input: &InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(PathBuf, &'static str)>, PluginError> {
    let staged_parent = parent_dir_canonical(&input.staged_path);
    let mut candidates = Vec::new();
    for suffix in ["-wal", "-shm"] {
        let mut p: OsString = input.staged_path.as_os_str().to_owned();
        p.push(suffix);
        candidates.push(PathBuf::from(p));
    }
    for comp in &input.companions {
        candidates.push(comp.clone());
    }

    let mut seen_targets = HashSet::new();
    let mut result = Vec::new();
    for candidate in candidates {
        check_cancelled(cancelled)?;
        let meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(PluginError::Io(err)),
        };

        // Explicitly reject symlink or non-regular companion files.
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::InputLimit);
        }

        // Enforce same-directory companion boundary.
        let cand_parent = parent_dir_canonical(&candidate);
        if staged_parent.is_some() && cand_parent != staged_parent {
            return Err(PluginError::InputLimit);
        }

        let name = candidate
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let target_name = if name.ends_with("-wal") {
            "NoteStore.sqlite-wal"
        } else if name.ends_with("-shm") {
            "NoteStore.sqlite-shm"
        } else {
            continue;
        };

        if seen_targets.insert(target_name) {
            result.push((candidate, target_name));
        }
    }
    Ok(result)
}

fn copy_bounded_and_hash(
    source: &Path,
    target: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(u64, String), PluginError> {
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }

    let mut reader = fs::File::open(source)?;
    let mut writer = fs::File::create(target)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut copied: u64 = 0;

    loop {
        check_cancelled(cancelled)?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        copied = copied.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if copied > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok((copied, hex::encode(hasher.finalize())))
}

fn list_tables(conn: &Connection) -> Result<HashSet<String>, PluginError> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let mut rows = stmt.query([])?;
    let mut tables = HashSet::new();
    while let Some(row) = rows.next()? {
        if let Ok(name) = row.get::<_, String>(0) {
            tables.insert(name.to_ascii_uppercase());
        }
    }
    Ok(tables)
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, PluginError> {
    let sql = format!("SELECT name FROM pragma_table_info('{table}')");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut cols = HashSet::new();
    while let Some(row) = rows.next()? {
        if let Ok(name) = row.get::<_, String>(0) {
            cols.insert(name.to_ascii_uppercase());
        }
    }
    Ok(cols)
}

fn load_primary_key_entities(conn: &Connection) -> Result<HashMap<String, i64>, PluginError> {
    let cols = table_columns(conn, "Z_PRIMARYKEY")?;
    if !cols.contains("Z_ENT") || !cols.contains("Z_NAME") {
        return Ok(HashMap::new());
    }
    let mut stmt = conn.prepare("SELECT Z_ENT, Z_NAME FROM Z_PRIMARYKEY")?;
    let mut rows = stmt.query([])?;
    let mut map = HashMap::new();
    while let Some(row) = rows.next()? {
        if let (Ok(ent), Ok(name)) = (row.get::<_, i64>(0), row.get::<_, String>(1)) {
            map.insert(name, ent);
        }
    }
    Ok(map)
}

fn load_note_data(
    conn: &Connection,
    cols: &HashSet<String>,
    cancelled: &AtomicBool,
) -> Result<(HashMap<i64, NoteDataRow>, HashMap<i64, NoteDataRow>), PluginError> {
    if !cols.contains("Z_PK") {
        return Ok((HashMap::new(), HashMap::new()));
    }
    let wanted = [
        "Z_PK",
        "ZNOTE",
        "ZDATA",
        "ZCRYPTOSALT",
        "ZCRYPTOITERATIONCOUNT",
        "ZCRYPTOWRAPPEDKEY",
        "ZCRYPTOINITIALIZATIONVECTOR",
        "ZCRYPTOTAG",
    ];
    let selected = select_existing(cols, &wanted);
    let sql = format!("SELECT {} FROM ZICNOTEDATA", selected.join(", "));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut by_pk = HashMap::new();
    let mut by_note = HashMap::new();

    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let Some(pk) = get_i64(row, &selected, "Z_PK") else {
            continue;
        };
        let nd = NoteDataRow {
            pk,
            note_pk: get_i64(row, &selected, "ZNOTE"),
            data: get_blob(row, &selected, "ZDATA"),
            crypto_salt: get_blob(row, &selected, "ZCRYPTOSALT"),
            crypto_iterations: get_u32(row, &selected, "ZCRYPTOITERATIONCOUNT"),
            crypto_wrapped_key: get_blob(row, &selected, "ZCRYPTOWRAPPEDKEY"),
            crypto_iv: get_blob(row, &selected, "ZCRYPTOINITIALIZATIONVECTOR"),
            crypto_tag: get_blob(row, &selected, "ZCRYPTOTAG"),
        };
        if let Some(npk) = nd.note_pk {
            by_note.insert(npk, nd.clone());
        }
        by_pk.insert(pk, nd);
    }

    Ok((by_pk, by_note))
}

fn load_folders(
    conn: &Connection,
    cols: &HashSet<String>,
    entities: &HashMap<String, i64>,
    cancelled: &AtomicBool,
) -> Result<HashMap<i64, FolderInfo>, PluginError> {
    let wanted = [
        "Z_PK",
        "Z_ENT",
        "ZTITLE2",
        "ZTITLE",
        "ZPARENT",
        "ZACCOUNT",
        "ZACCOUNT2",
        "ZACCOUNT3",
        "ZACCOUNT4",
        "ZACCOUNT7",
        "ZIDENTIFIER",
        "ZNOTEDATA",
    ];
    let selected = select_existing(cols, &wanted);
    let sql = format!("SELECT {} FROM ZICCLOUDSYNCINGOBJECT", selected.join(", "));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let folder_ent = entities.get("ICFolder").copied();
    let mut folders = HashMap::new();

    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let Some(pk) = get_i64(row, &selected, "Z_PK") else {
            continue;
        };
        let ent = get_i64(row, &selected, "Z_ENT");
        let title2 = get_text(row, &selected, "ZTITLE2");
        let has_note_data = get_i64(row, &selected, "ZNOTEDATA").is_some_and(|v| v > 0);

        let is_folder = match folder_ent {
            Some(expected) => ent == Some(expected),
            None => title2.is_some() && !has_note_data,
        };
        if !is_folder {
            continue;
        }

        let title = title2.or_else(|| get_text(row, &selected, "ZTITLE"));
        let account_pk = first_i64(
            row,
            &selected,
            &["ZACCOUNT4", "ZACCOUNT3", "ZACCOUNT2", "ZACCOUNT7", "ZACCOUNT"],
        );
        folders.insert(
            pk,
            FolderInfo {
                title,
                parent_pk: get_i64(row, &selected, "ZPARENT"),
                account_pk,
                identifier: get_text(row, &selected, "ZIDENTIFIER"),
            },
        );
    }

    Ok(folders)
}

fn load_accounts(
    conn: &Connection,
    cols: &HashSet<String>,
    entities: &HashMap<String, i64>,
    cancelled: &AtomicBool,
) -> Result<HashMap<i64, AccountInfo>, PluginError> {
    let wanted = [
        "Z_PK",
        "Z_ENT",
        "ZNAME",
        "ZIDENTIFIER",
        "ZACCOUNTIDENTIFIER",
        "ZUSERRECORDNAME",
        "ZCRYPTOSALT",
        "ZCRYPTOITERATIONCOUNT",
        "ZNOTEDATA",
        "ZTITLE1",
        "ZTITLE2",
    ];
    let selected = select_existing(cols, &wanted);
    let sql = format!("SELECT {} FROM ZICCLOUDSYNCINGOBJECT", selected.join(", "));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let account_ent = entities.get("ICAccount").copied();
    let mut accounts = HashMap::new();

    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let Some(pk) = get_i64(row, &selected, "Z_PK") else {
            continue;
        };
        let ent = get_i64(row, &selected, "Z_ENT");
        let name = get_text(row, &selected, "ZNAME");
        let identifier = first_text(
            row,
            &selected,
            &["ZACCOUNTIDENTIFIER", "ZIDENTIFIER", "ZUSERRECORDNAME"],
        );
        let has_note_data = get_i64(row, &selected, "ZNOTEDATA").is_some_and(|v| v > 0);
        let has_note_or_folder_title = get_text(row, &selected, "ZTITLE1").is_some()
            || get_text(row, &selected, "ZTITLE2").is_some();

        let is_account = match account_ent {
            Some(expected) => ent == Some(expected),
            None => (name.is_some() || identifier.is_some())
                && !has_note_data
                && !has_note_or_folder_title,
        };
        if !is_account {
            continue;
        }

        accounts.insert(
            pk,
            AccountInfo {
                name,
                identifier,
                crypto_salt: get_blob(row, &selected, "ZCRYPTOSALT"),
                crypto_iterations: get_u32(row, &selected, "ZCRYPTOITERATIONCOUNT"),
            },
        );
    }

    Ok(accounts)
}

fn load_attachment_utis(
    conn: &Connection,
    cols: &HashSet<String>,
    entities: &HashMap<String, i64>,
    cancelled: &AtomicBool,
) -> Result<HashMap<i64, Vec<String>>, PluginError> {
    if !cols.contains("ZNOTE") || !cols.contains("ZTYPEUTI") {
        return Ok(HashMap::new());
    }
    let wanted = ["Z_ENT", "ZNOTE", "ZTYPEUTI"];
    let selected = select_existing(cols, &wanted);
    let sql = format!(
        "SELECT {} FROM ZICCLOUDSYNCINGOBJECT WHERE ZNOTE IS NOT NULL AND ZTYPEUTI IS NOT NULL",
        selected.join(", ")
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let att_ent = entities.get("ICAttachment").copied();
    let mut map: HashMap<i64, Vec<String>> = HashMap::new();

    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if let Some(expected) = att_ent
            && let Some(actual) = get_i64(row, &selected, "Z_ENT")
            && actual != expected
        {
            continue;
        }
        let (Some(note_pk), Some(uti)) = (
            get_i64(row, &selected, "ZNOTE"),
            get_text(row, &selected, "ZTYPEUTI"),
        ) else {
            continue;
        };
        let entry = map.entry(note_pk).or_default();
        if !entry.iter().any(|existing| existing == &uti) {
            entry.push(uti);
        }
    }

    Ok(map)
}

fn load_notes(
    conn: &Connection,
    cols: &HashSet<String>,
    entities: &HashMap<String, i64>,
    note_data_by_note: &HashMap<i64, NoteDataRow>,
    max_notes: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<RawNoteRow>, PluginError> {
    let wanted = [
        "Z_PK",
        "Z_ENT",
        "ZIDENTIFIER",
        "ZTITLE1",
        "ZTITLE2",
        "ZTITLE",
        "ZSNIPPET",
        "ZNOTEDATA",
        "ZFOLDER",
        "ZACCOUNT",
        "ZACCOUNT2",
        "ZACCOUNT3",
        "ZACCOUNT4",
        "ZACCOUNT7",
        "ZMARKEDFORDELETION",
        "ZISPINNED",
        "ZISPERSISTENT",
        "ZISPASSWORDPROTECTED",
        "ZISLOCKED",
        "ZCREATIONDATE3",
        "ZCREATIONDATE2",
        "ZCREATIONDATE1",
        "ZCREATIONDATE",
        "ZMODIFICATIONDATE1",
        "ZMODIFICATIONDATE",
        "ZPASSWORDHINT",
        "ZCRYPTOSALT",
        "ZCRYPTOITERATIONCOUNT",
        "ZCRYPTOWRAPPEDKEY",
        "ZCRYPTOINITIALIZATIONVECTOR",
        "ZCRYPTOTAG",
        "ZMERGEABLEDATA",
        "ZMERGEABLEDATA1",
    ];
    let selected = select_existing(cols, &wanted);
    let sql = format!(
        "SELECT {} FROM ZICCLOUDSYNCINGOBJECT ORDER BY Z_PK ASC",
        selected.join(", ")
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let note_ent = entities.get("ICNote").copied();
    let mut notes = Vec::new();

    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let Some(pk) = get_i64(row, &selected, "Z_PK") else {
            continue;
        };
        let ent = get_i64(row, &selected, "Z_ENT");
        let note_data_pk = get_i64(row, &selected, "ZNOTEDATA").filter(|v| *v > 0);
        let is_locked = get_bool(row, &selected, "ZISPASSWORDPROTECTED").unwrap_or(false)
            || get_bool(row, &selected, "ZISLOCKED").unwrap_or(false);
        let title = first_text(row, &selected, &["ZTITLE1", "ZTITLE"]);
        let has_note_data = note_data_pk.is_some() || note_data_by_note.contains_key(&pk);

        let is_note = match note_ent {
            Some(expected) => ent == Some(expected),
            None => {
                (has_note_data || is_locked || title.is_some())
                    && get_text(row, &selected, "ZTITLE2").is_none()
            }
        };
        if !is_note {
            continue;
        }
        if notes.len() >= max_notes {
            break;
        }

        let account_pk = first_i64(
            row,
            &selected,
            &["ZACCOUNT7", "ZACCOUNT4", "ZACCOUNT3", "ZACCOUNT2", "ZACCOUNT"],
        );
        let created_raw = first_f64(
            row,
            &selected,
            &[
                "ZCREATIONDATE3",
                "ZCREATIONDATE2",
                "ZCREATIONDATE1",
                "ZCREATIONDATE",
            ],
        );
        let modified_raw = first_f64(row, &selected, &["ZMODIFICATIONDATE1", "ZMODIFICATIONDATE"]);
        let mergeable_data = get_blob(row, &selected, "ZMERGEABLEDATA")
            .or_else(|| get_blob(row, &selected, "ZMERGEABLEDATA1"));

        notes.push(RawNoteRow {
            pk,
            identifier: get_text(row, &selected, "ZIDENTIFIER"),
            title,
            snippet: get_text(row, &selected, "ZSNIPPET"),
            note_data_pk,
            folder_pk: get_i64(row, &selected, "ZFOLDER"),
            account_pk,
            is_deleted: get_bool(row, &selected, "ZMARKEDFORDELETION").unwrap_or(false),
            is_pinned: get_bool(row, &selected, "ZISPINNED"),
            is_persistent: get_bool(row, &selected, "ZISPERSISTENT"),
            is_locked,
            created_raw,
            modified_raw,
            password_hint: get_text(row, &selected, "ZPASSWORDHINT"),
            crypto_salt: get_blob(row, &selected, "ZCRYPTOSALT"),
            crypto_iterations: get_u32(row, &selected, "ZCRYPTOITERATIONCOUNT"),
            crypto_wrapped_key: get_blob(row, &selected, "ZCRYPTOWRAPPEDKEY"),
            crypto_iv: get_blob(row, &selected, "ZCRYPTOINITIALIZATIONVECTOR"),
            crypto_tag: get_blob(row, &selected, "ZCRYPTOTAG"),
            mergeable_data,
        });
    }

    Ok(notes)
}

fn build_folder_path(folder_pk: i64, folders: &HashMap<i64, FolderInfo>) -> Option<String> {
    let mut segments = Vec::new();
    let mut visited = HashSet::new();
    let mut current = Some(folder_pk);
    while let Some(pk) = current {
        if segments.len() >= 32 || !visited.insert(pk) {
            break;
        }
        let Some(info) = folders.get(&pk) else {
            break;
        };
        if let Some(ref title) = info.title {
            segments.push(title.as_str());
        } else if let Some(ref id) = info.identifier {
            segments.push(id.as_str());
        }
        current = info.parent_pk;
    }
    if segments.is_empty() {
        return None;
    }
    segments.reverse();
    Some(segments.join(" / "))
}

fn select_existing<'a>(available: &HashSet<String>, wanted: &[&'a str]) -> Vec<&'a str> {
    wanted
        .iter()
        .copied()
        .filter(|col| available.contains(*col))
        .collect()
}

fn col_index(selected: &[&str], name: &str) -> Option<usize> {
    selected.iter().position(|c| *c == name)
}

fn get_i64(row: &rusqlite::Row<'_>, selected: &[&str], name: &str) -> Option<i64> {
    let idx = col_index(selected, name)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Integer(v) => Some(v),
        ValueRef::Real(v) if v.is_finite() => Some(v as i64),
        _ => None,
    }
}

fn get_u32(row: &rusqlite::Row<'_>, selected: &[&str], name: &str) -> Option<u32> {
    let v = get_i64(row, selected, name)?;
    u32::try_from(v).ok()
}

fn get_bool(row: &rusqlite::Row<'_>, selected: &[&str], name: &str) -> Option<bool> {
    get_i64(row, selected, name).map(|v| v != 0)
}

fn get_f64(row: &rusqlite::Row<'_>, selected: &[&str], name: &str) -> Option<f64> {
    let idx = col_index(selected, name)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Real(v) if v.is_finite() => Some(v),
        ValueRef::Integer(v) => Some(v as f64),
        _ => None,
    }
}

fn get_text(row: &rusqlite::Row<'_>, selected: &[&str], name: &str) -> Option<String> {
    let idx = col_index(selected, name)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        _ => None,
    }
}

fn get_blob(row: &rusqlite::Row<'_>, selected: &[&str], name: &str) -> Option<Vec<u8>> {
    let idx = col_index(selected, name)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Blob(bytes) if !bytes.is_empty() => Some(bytes.to_vec()),
        _ => None,
    }
}

fn first_i64(row: &rusqlite::Row<'_>, selected: &[&str], names: &[&str]) -> Option<i64> {
    names.iter().find_map(|name| get_i64(row, selected, name))
}

fn first_f64(row: &rusqlite::Row<'_>, selected: &[&str], names: &[&str]) -> Option<f64> {
    names.iter().find_map(|name| get_f64(row, selected, name))
}

fn first_text(row: &rusqlite::Row<'_>, selected: &[&str], names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| get_text(row, selected, name))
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
        return Ok(s.to_owned());
    }
    let fallback = input
        .staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .unwrap_or("NoteStore.sqlite");
    Ok(fallback.to_owned())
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
    fn config_validation_is_strict_and_never_reflects_password() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(RecoveryConfig::from_json(&Value::Null).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({
                "appleNotesPassword": "correct-horse-battery",
                "maxInputBytes": 1024 * 1024,
                "maxNotes": 100
            }))
            .is_ok()
        );

        let err = RecoveryConfig::from_json(&json!({"appleNotesPassword": ""}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");

        let sentinel = "super-secret-apple-notes-pw\0bad";
        let err = RecoveryConfig::from_json(&json!({"appleNotesPassword": sentinel}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("super-secret-apple-notes-pw"));

        let err = RecoveryConfig::from_json(&json!({"unknownOption": "secret-leak"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secret-leak"));

        let err = RecoveryConfig::from_json(&json!({"maxInputBytes": MAX_INPUT_BYTES + 1}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
    }
}
