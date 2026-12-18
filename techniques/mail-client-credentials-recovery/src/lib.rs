//! Opt-in offline forensic recovery of mail client credentials and account inventories.
//!
//! Supported clients and stores:
//! - Thunderbird / SeaMonkey (`logins.json` + companion `key4.db`, `prefs.js`, `openpgp.sqlite`)
//! - Microsoft Outlook Windows Registry (`NTUSER.DAT` + same-user DPAPI master-key companion)
//! - eM Client (`accounts.dat` SQLite + DPAPI master-key companion)

pub mod dpapi;
pub mod emclient;
pub mod nss;
pub mod outlook;
pub mod thunderbird;

use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.mail.credentials-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 10_000;
const HARD_MAX_RECORDS: usize = 100_000;
const MAX_WAL_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Serialize)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Serialize)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Default, Serialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailClient {
    Thunderbird,
    SeaMonkey,
    Outlook,
    EmClient,
}

impl MailClient {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Thunderbird => "Thunderbird",
            Self::SeaMonkey => "SeaMonkey",
            Self::Outlook => "Outlook",
            Self::EmClient => "eM Client",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptionStatus {
    Decrypted,
    Locked,
    WrongPassword,
    MetadataOnly,
}

impl DecryptionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decrypted => "decrypted",
            Self::Locked => "locked",
            Self::WrongPassword => "wrong_password",
            Self::MetadataOnly => "metadata_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailProtocol {
    Imap,
    Smtp,
    Pop3,
    OAuth2,
    OpenPgp,
    Http,
}

impl MailProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Smtp => "smtp",
            Self::Pop3 => "pop3",
            Self::OAuth2 => "oauth2",
            Self::OpenPgp => "openpgp",
            Self::Http => "http",
        }
    }
}

pub struct MailCredentialRecord {
    pub client: MailClient,
    pub decryption_status: DecryptionStatus,
    pub protocol: MailProtocol,
    pub server_host: Option<String>,
    pub server_port: Option<u16>,
    pub email: Option<String>,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub profile_name: Option<String>,
    pub has_saved_password: bool,
    pub master_key_guid: Option<String>,
    pub created_at: Option<String>,
    pub last_used_at: Option<String>,
    pub timestamp: Option<String>,
    pub auth_method: Option<String>,
    pub socket_type: Option<String>,
    pub openpgp_fingerprint: Option<String>,
    pub openpgp_decision: Option<String>,
    pub account_name: Option<String>,
    pub operation: String,
}

pub struct RecoveryConfig {
    primary_password: Option<Zeroizing<String>>,
    dpapi_password: Option<Zeroizing<String>>,
    dpapi_nt_hash: Option<Zeroizing<[u8; 16]>>,
    dpapi_prekey: Option<Zeroizing<[u8; 20]>>,
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            primary_password: None,
            dpapi_password: None,
            dpapi_nt_hash: None,
            dpapi_prekey: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED_KEYS: &[&str] = &[
            "primaryPassword",
            "dpapiPassword",
            "dpapiNtHashHex",
            "dpapiPrekeyHex",
            "maxInputBytes",
            "maxRecords",
        ];
        if obj.keys().any(|k| !ALLOWED_KEYS.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let primary_password = match obj.get("primaryPassword") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Some(Zeroizing::new(s.to_owned()))
            }
        };

        let dpapi_password = match obj.get("dpapiPassword") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Some(Zeroizing::new(s.to_owned()))
            }
        };

        let dpapi_nt_hash = parse_fixed_hex::<16>(obj.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let dpapi_prekey = parse_fixed_hex::<20>(obj.get("dpapiPrekeyHex"))?.map(Zeroizing::new);

        let max_input_bytes = match obj.get("maxInputBytes") {
            None | Some(Value::Null) => DEFAULT_MAX_INPUT_BYTES,
            Some(v) => v
                .as_u64()
                .filter(|&n| n > 0 && n <= DEFAULT_MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)?,
        };

        let max_records = match obj.get("maxRecords") {
            None | Some(Value::Null) => DEFAULT_MAX_RECORDS,
            Some(v) => v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n > 0 && n <= HARD_MAX_RECORDS)
                .ok_or(PluginError::InvalidConfig)?,
        };

        Ok(Self {
            primary_password,
            dpapi_password,
            dpapi_nt_hash,
            dpapi_prekey,
            max_input_bytes,
            max_records,
        })
    }

    pub fn primary_password(&self) -> Option<&str> {
        self.primary_password.as_deref().map(String::as_str)
    }

    pub fn dpapi_password(&self) -> Option<&str> {
        self.dpapi_password.as_deref().map(String::as_str)
    }

    pub fn dpapi_nt_hash(&self) -> Option<&[u8; 16]> {
        self.dpapi_nt_hash.as_deref()
    }

    pub fn dpapi_prekey(&self) -> Option<&[u8; 20]> {
        self.dpapi_prekey.as_deref()
    }

    pub fn has_dpapi_material(&self) -> bool {
        self.dpapi_password.is_some()
            || self.dpapi_nt_hash.is_some()
            || self.dpapi_prekey.is_some()
    }
}

fn parse_fixed_hex<const N: usize>(value: Option<&Value>) -> Result<Option<[u8; N]>, PluginError> {
    let Some(val) = value else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig);
    }
    let bytes = hex::decode(s).map_err(|_| PluginError::InvalidConfig)?;
    let arr: [u8; N] = bytes.try_into().map_err(|_| PluginError::InvalidConfig)?;
    Ok(Some(arr))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid mail client credential recovery configuration")]
    InvalidConfig,
    #[error("untrusted or cross-user companion context")]
    InvalidContext,
    #[error("input or companion exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("unsupported mail client input file")]
    UnsupportedInput,
    #[error("malformed or corrupted mail client artifact")]
    Malformed,
    #[error("record count exceeded configured limit ({0})")]
    RecordLimit(usize),
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded 32 MiB limit")]
    OutputLimit,
    #[error("I/O error")]
    Io(#[from] io::Error),
    #[error("JSON serialization error")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::Malformed => "MALFORMED_INPUT",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit | Self::Json(_)
        )
    }
}

pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn verify_regular_non_symlink(path: &Path) -> Result<u64, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::InputLimit);
    }
    Ok(meta.len())
}

pub fn read_bounded_regular_file(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let size = verify_regular_non_symlink(path)?;
    if size > limit {
        return Err(PluginError::InputLimit);
    }
    let mut bytes = Vec::with_capacity(size.min(1024 * 1024) as usize);
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
}

fn sha256_regular_file(path: &Path, limit: u64) -> Result<(String, u64), PluginError> {
    let size = verify_regular_non_symlink(path)?;
    if size > limit {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

/// Copy a SQLite file and any matching `-wal` / `-shm` companions into a private `TempDir`
/// so read-only queries never modify the staged evidence directory.
pub fn stage_sqlite_readonly_copy(
    primary_db: &Path,
    companions: &[PathBuf],
    max_db_bytes: u64,
) -> Result<(TempDir, PathBuf), PluginError> {
    let db_len = verify_regular_non_symlink(primary_db)?;
    if db_len > max_db_bytes {
        return Err(PluginError::InputLimit);
    }

    let db_name = primary_db
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(PluginError::InvalidContext)?;

    let temp_dir = TempDir::new()?;
    let dest_db = temp_dir.path().join(db_name);
    copy_bounded_file(primary_db, &dest_db, max_db_bytes)?;

    let wal_name = format!("{db_name}-wal");
    let shm_name = format!("{db_name}-shm");

    for companion in companions {
        let Some(cname) = companion.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if cname.eq_ignore_ascii_case(&wal_name) {
            let dest = temp_dir.path().join(&wal_name);
            copy_bounded_file(companion, &dest, MAX_WAL_BYTES.min(max_db_bytes))?;
        } else if cname.eq_ignore_ascii_case(&shm_name) {
            let dest = temp_dir.path().join(&shm_name);
            copy_bounded_file(companion, &dest, MAX_WAL_BYTES.min(max_db_bytes))?;
        }
    }

    Ok((temp_dir, dest_db))
}

fn copy_bounded_file(src: &Path, dst: &Path, limit: u64) -> Result<(), PluginError> {
    let size = verify_regular_non_symlink(src)?;
    if size > limit {
        return Err(PluginError::InputLimit);
    }
    let mut reader = File::open(src)?.take(limit + 1);
    let mut writer = File::create(dst)?;
    let copied = io::copy(&mut reader, &mut writer)?;
    if copied > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(())
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;

    // Reject symlinks or non-regular files on primary and ALL companions up front.
    verify_regular_non_symlink(&input.staged_path)?;
    for companion in &input.companions {
        verify_regular_non_symlink(companion)?;
    }

    let source_path = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.to_string_lossy().into_owned());

    let basename = input
        .staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .or_else(|| Path::new(&source_path).file_name().and_then(|n| n.to_str()))
        .ok_or(PluginError::UnsupportedInput)?
        .to_ascii_lowercase();

    let (records, sha256, bytes_read) = match basename.as_str() {
        "logins.json" => {
            let (recs, raw) =
                thunderbird::parse_logins_json(input, &source_path, config, cancelled)?;
            let digest = format!("{:x}", Sha256::digest(&raw));
            let len = raw.len() as u64;
            (recs, digest, len)
        }
        "prefs.js" => {
            let (recs, raw) = thunderbird::parse_prefs_js(input, &source_path, config, cancelled)?;
            let digest = format!("{:x}", Sha256::digest(&raw));
            let len = raw.len() as u64;
            (recs, digest, len)
        }
        "openpgp.sqlite" => {
            let (recs, raw) =
                thunderbird::parse_openpgp_sqlite(input, &source_path, config, cancelled)?;
            let digest = format!("{:x}", Sha256::digest(&raw));
            let len = raw.len() as u64;
            (recs, digest, len)
        }
        "ntuser.dat" => {
            let (recs, _hive_len) = outlook::parse_outlook_ntuser(input, config, cancelled)?;
            let (digest, len) = sha256_regular_file(&input.staged_path, config.max_input_bytes)?;
            (recs, digest, len)
        }
        "accounts.dat" => {
            let (recs, raw) =
                emclient::parse_emclient_accounts(input, &source_path, config, cancelled)?;
            let digest = format!("{:x}", Sha256::digest(&raw));
            let len = raw.len() as u64;
            (recs, digest, len)
        }
        _ => return Err(PluginError::UnsupportedInput),
    };

    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    for record in records {
        check_cancelled(cancelled)?;
        let is_decrypted = record.decryption_status == DecryptionStatus::Decrypted
            && record.password.as_ref().is_some_and(|p| !p.is_empty());
        let artifact = build_artifact(record, &source_path, &input.input_id, &sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if is_decrypted {
            stats.recovered += 1;
        }
    }

    check_cancelled(cancelled)?;
    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Mail client credential recovery complete",
    )?;

    Ok(stats)
}

fn build_artifact(
    record: MailCredentialRecord,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("client".into(), json!(record.client.as_str()));
    attributes.insert(
        "decryption_status".into(),
        json!(record.decryption_status.as_str()),
    );
    attributes.insert("protocol".into(), json!(record.protocol.as_str()));
    attributes.insert("has_saved_password".into(), json!(record.has_saved_password));

    if let Some(host) = record.server_host {
        attributes.insert("server_host".into(), json!(host));
    }
    if let Some(port) = record.server_port {
        attributes.insert("server_port".into(), json!(port));
    }
    if let Some(email) = record.email {
        attributes.insert("email".into(), json!(email));
    }
    if let Some(username) = record.username {
        attributes.insert("username".into(), json!(username));
    }
    if let Some(profile_name) = record.profile_name {
        attributes.insert("profile_name".into(), json!(profile_name));
    }
    if let Some(guid) = record.master_key_guid {
        attributes.insert("master_key_guid".into(), json!(guid));
    }
    if let Some(created_at) = record.created_at {
        attributes.insert("created_at".into(), json!(created_at));
    }
    if let Some(last_used_at) = record.last_used_at {
        attributes.insert("last_used_at".into(), json!(last_used_at));
    }
    if let Some(ref ts) = record.timestamp {
        attributes.insert("timestamp".into(), json!(ts));
    }
    if let Some(auth_method) = record.auth_method {
        attributes.insert("auth_method".into(), json!(auth_method));
    }
    if let Some(socket_type) = record.socket_type {
        attributes.insert("socket_type".into(), json!(socket_type));
    }
    if let Some(fpr) = record.openpgp_fingerprint {
        attributes.insert("openpgp_fingerprint".into(), json!(fpr));
    }
    if let Some(decision) = record.openpgp_decision {
        attributes.insert("openpgp_decision".into(), json!(decision));
    }
    if let Some(account_name) = record.account_name {
        attributes.insert("account_name".into(), json!(account_name));
    }

    let sensitivity = match record.password {
        Some(pw) if !pw.is_empty() => {
            attributes.insert("password".into(), json!(pw.as_str()));
            attributes.insert("secret_fields".into(), json!(["password"]));
            "secret"
        }
        _ => "private",
    };

    Artifact {
        artifact_type: "mail.credential".into(),
        category: "credential-access".into(),
        timestamp: record.timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: record.operation,
            parser: PLUGIN_ID.to_owned(),
            parser_version: PLUGIN_VERSION.to_owned(),
            sha256: sha256.to_owned(),
        },
        sensitivity: sensitivity.to_owned(),
    }
}

/// Convert Unix epoch milliseconds to RFC3339 UTC string without external date crates.
pub fn format_epoch_ms_utc(ms: i64) -> Option<String> {
    if ms <= 0 {
        return None;
    }
    let secs = ms.div_euclid(1000);
    let rem_ms = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    if !(1970..=9999).contains(&year) {
        return None;
    }
    if rem_ms == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{rem_ms:03}Z"
        ))
    }
}
