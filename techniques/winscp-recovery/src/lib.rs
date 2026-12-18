//! Opt-in offline WinSCP saved session and credential recovery for Martyrdom.
//!
//! Parses `WinSCP.ini` (UTF-8 / UTF-16LE / UTF-16BE) and Windows `NTUSER.DAT`
//! (`Software\Martin Prikryl\WinSCP 2\Sessions` and `Configuration\Security`).

pub mod crypto;
pub mod ini;
pub mod registry;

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

pub const PLUGIN_ID: &str = "org.martyrdom.remote.winscp-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INI_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_HIVE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_SESSIONS: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_SESSIONS: usize = (isize::MAX - 1) as usize;
pub const MAX_MASTER_PASSWORD_BYTES: usize = 1024;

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
    master_password: Option<Zeroizing<String>>,
    pub max_ini_bytes: u64,
    pub max_hive_bytes: u64,
    pub max_sessions: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            master_password: None,
            max_ini_bytes: MAX_INI_BYTES,
            max_hive_bytes: MAX_HIVE_BYTES,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "winscpMasterPassword",
            "maxIniBytes",
            "maxHiveBytes",
            "maxSessions",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let master_password = o
            .get("winscpMasterPassword")
            .map(|val| {
                let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > MAX_MASTER_PASSWORD_BYTES || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;
        let max_ini_bytes = o.get("maxIniBytes").map_or(Ok(MAX_INI_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INI_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_hive_bytes = o.get("maxHiveBytes").map_or(Ok(MAX_HIVE_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_HIVE_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_sessions = o
            .get("maxSessions")
            .map_or(Ok(DEFAULT_MAX_SESSIONS), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_SESSIONS as u64)
                    .map(|n| n as usize)
                    .ok_or(PluginError::InvalidConfig)
            })?;
        Ok(Self {
            master_password,
            max_ini_bytes,
            max_hive_bytes,
            max_sessions,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral WinSCP recovery configuration")]
    InvalidConfig,
    #[error("invalid input metadata or companion context")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit")]
    InputLimit,
    #[error("session count exceeds bounded limit ({0})")]
    SessionLimit(usize),
    #[error("WinSCP input is malformed or unsupported")]
    Malformed,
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
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::SessionLimit(_) => "SESSION_LIMIT",
            Self::Malformed => "MALFORMED_INPUT",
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageFormat {
    WinscpIni,
    WindowsRegistryNtuser,
}

impl StorageFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::WinscpIni => "winscp_ini",
            Self::WindowsRegistryNtuser => "windows_registry_ntuser",
        }
    }

    fn operation(self) -> &'static str {
        match self {
            Self::WinscpIni => "offline WinSCP.ini session and credential recovery",
            Self::WindowsRegistryNtuser => "offline NTUSER.DAT WinSCP session and credential recovery",
        }
    }
}

#[derive(Default)]
pub struct SecurityConfig {
    pub use_master_password: bool,
    pub master_password_verifier: Option<String>,
}

#[derive(Default)]
pub struct RawSession {
    pub session_name: String,
    pub host_name: Option<String>,
    pub port_number: Option<u16>,
    pub user_name: Option<String>,
    pub fs_protocol_raw: Option<String>,
    pub public_key_file: Option<String>,
    pub proxy_host: Option<String>,
    pub proxy_port: Option<u16>,
    pub proxy_username: Option<String>,
    pub proxy_password: Option<Zeroizing<String>>,
    pub tunnel_host_name: Option<String>,
    pub tunnel_port_number: Option<u16>,
    pub tunnel_user_name: Option<String>,
    pub tunnel_password: Option<Zeroizing<String>>,
    pub last_use_timestamp: Option<String>,
    pub update_timestamp: Option<String>,
    pub registry_key_path: Option<String>,
    pub registry_last_written: Option<String>,
    pub password_encrypted: Option<Zeroizing<String>>,
    pub password_simple: Option<Zeroizing<String>>,
    pub password_plain: Option<Zeroizing<String>>,
}

impl RawSession {
    pub fn is_empty_default_settings(&self) -> bool {
        self.session_name.eq_ignore_ascii_case("Default Settings")
            && self.host_name.is_none()
            && self.password_encrypted.is_none()
            && self.password_simple.is_none()
            && self.password_plain.is_none()
    }
}

pub struct ParsedWinscpStore {
    pub storage_format: StorageFormat,
    pub security: SecurityConfig,
    pub sessions: Vec<RawSession>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MasterPasswordStatus {
    NotEnabled,
    SecretRequired,
    Verified,
    UnverifiedProvided,
    VerificationFailed,
}

enum DecryptedPasswordOutcome {
    NoPassword,
    SecretRequired,
    DecryptionFailed,
    Recovered {
        plaintext: Zeroizing<String>,
        method: &'static str,
        authenticated: bool,
    },
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = resolve_source_path(input)?;
    let meta = std::fs::symlink_metadata(&input.staged_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }

    let is_regf = peek_is_regf(&input.staged_path)?;
    let basename = extract_basename(&source, &input.staged_path);

    let (store, bytes_read, precomputed_sha256) = if is_regf {
        let (store, hive_bytes) = registry::parse_ntuser_hive(
            &input.staged_path,
            &input.companions,
            config.max_hive_bytes,
            config.max_sessions,
            &cancelled,
        )?;
        (store, hive_bytes, None)
    } else if basename.eq_ignore_ascii_case("ntuser.dat") {
        return Err(PluginError::Malformed);
    } else if basename.to_ascii_lowercase().ends_with(".ini") {
        let bytes = read_bounded(&input.staged_path, config.max_ini_bytes)?;
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let store = ini::parse_winscp_ini(&bytes, config.max_sessions, &cancelled)?;
        (store, len, Some(sha256))
    } else {
        return Err(PluginError::UnsupportedInput);
    };

    check(&cancelled)?;
    if store.sessions.is_empty() {
        sink.progress(bytes_read, Some(bytes_read), "No WinSCP sessions found")?;
        return Ok(ParseStats {
            artifacts: 0,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    }

    let sha256 = match precomputed_sha256 {
        Some(digest) => digest,
        None => hash_file_streaming(&input.staged_path, config.max_hive_bytes, &cancelled)?,
    };

    let supplied_mp = config.master_password.as_deref().map(String::as_str);
    let mp_status = evaluate_master_password(&store.security, supplied_mp);
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    let total_sessions = store.sessions.len() as u64;
    for (idx, session) in store.sessions.iter().enumerate() {
        check(&cancelled)?;
        let (artifact, recovered_secret) = build_session_artifact(
            session,
            store.storage_format,
            store.security.use_master_password,
            mp_status,
            supplied_mp,
            &source,
            &input.input_id,
            &sha256,
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if recovered_secret {
            stats.recovered += 1;
        }
        if (idx + 1) % 64 == 0 {
            sink.progress((idx + 1) as u64, Some(total_sessions), "Recovering WinSCP sessions")?;
        }
    }

    sink.progress(total_sessions, Some(total_sessions), "WinSCP recovery complete")?;
    Ok(stats)
}

fn evaluate_master_password(
    security: &SecurityConfig,
    supplied: Option<&str>,
) -> MasterPasswordStatus {
    if !security.use_master_password {
        return MasterPasswordStatus::NotEnabled;
    }
    let Some(mp) = supplied else {
        return MasterPasswordStatus::SecretRequired;
    };
    if let Some(verifier) = security.master_password_verifier.as_deref() {
        if crypto::verify_master_password(mp, verifier).is_ok() {
            MasterPasswordStatus::Verified
        } else {
            MasterPasswordStatus::VerificationFailed
        }
    } else {
        MasterPasswordStatus::UnverifiedProvided
    }
}

#[allow(clippy::too_many_arguments)]
fn build_session_artifact(
    session: &RawSession,
    storage_format: StorageFormat,
    master_password_enabled: bool,
    mp_status: MasterPasswordStatus,
    supplied_master_password: Option<&str>,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> (Artifact, bool) {
    let user = session.user_name.as_deref().unwrap_or("");
    let host = session.host_name.as_deref().unwrap_or("");

    let outcome = resolve_primary_password(
        session,
        master_password_enabled,
        mp_status,
        supplied_master_password,
        user,
        host,
    );

    let mut attributes = Map::new();
    attributes.insert("application".into(), json!("WinSCP"));
    attributes.insert("storage_format".into(), json!(storage_format.as_str()));
    attributes.insert("session_name".into(), json!(session.session_name));
    attributes.insert("host_name".into(), opt_str(&session.host_name));
    attributes.insert(
        "port_number".into(),
        session.port_number.map(|p| json!(p)).unwrap_or(Value::Null),
    );
    attributes.insert("user_name".into(), opt_str(&session.user_name));
    attributes.insert(
        "fs_protocol".into(),
        json!(map_fs_protocol(session.fs_protocol_raw.as_deref())),
    );
    attributes.insert("public_key_file".into(), opt_str(&session.public_key_file));
    attributes.insert("proxy_host".into(), opt_str(&session.proxy_host));
    if let Some(port) = session.proxy_port {
        attributes.insert("proxy_port".into(), json!(port));
    }
    if let Some(ref pu) = session.proxy_username {
        attributes.insert("proxy_username".into(), json!(pu));
    }
    attributes.insert("tunnel_host_name".into(), opt_str(&session.tunnel_host_name));
    if let Some(port) = session.tunnel_port_number {
        attributes.insert("tunnel_port_number".into(), json!(port));
    }
    if let Some(ref tu) = session.tunnel_user_name {
        attributes.insert("tunnel_user_name".into(), json!(tu));
    }
    if let Some(ref ts) = session.last_use_timestamp {
        attributes.insert("last_use_timestamp".into(), json!(ts));
    }
    if let Some(ref ts) = session.update_timestamp {
        attributes.insert("update_timestamp".into(), json!(ts));
    }
    if let Some(ref kp) = session.registry_key_path {
        attributes.insert("registry_key_path".into(), json!(kp));
    }
    attributes.insert(
        "master_password_enabled".into(),
        json!(master_password_enabled),
    );

    let mut secret_fields: Vec<&'static str> = Vec::new();
    let mut recovered_any = false;

    match outcome {
        DecryptedPasswordOutcome::NoPassword => {
            attributes.insert("decryption_state".into(), json!("no_password"));
            attributes.insert("decryption_authenticated".into(), json!(false));
        }
        DecryptedPasswordOutcome::SecretRequired => {
            attributes.insert("decryption_state".into(), json!("secret_required"));
            attributes.insert("decryption_authenticated".into(), json!(false));
        }
        DecryptedPasswordOutcome::DecryptionFailed => {
            attributes.insert("decryption_state".into(), json!("decryption_failed"));
            attributes.insert("decryption_authenticated".into(), json!(false));
        }
        DecryptedPasswordOutcome::Recovered {
            plaintext,
            method,
            authenticated,
        } => {
            attributes.insert("decryption_state".into(), json!("recovered"));
            attributes.insert("decryption_method".into(), json!(method));
            attributes.insert("decryption_authenticated".into(), json!(authenticated));
            attributes.insert("password".into(), json!(plaintext.as_str()));
            secret_fields.push("password");
            recovered_any = true;
            drop(plaintext);
        }
    }

    if let Some(ref proxy_pw) = session.proxy_password {
        let pu = session.proxy_username.as_deref().unwrap_or("");
        let ph = session.proxy_host.as_deref().unwrap_or("");
        if let Some(plain) = resolve_auxiliary_password(
            proxy_pw.as_str(),
            master_password_enabled,
            mp_status,
            supplied_master_password,
            pu,
            ph,
        ) {
            attributes.insert("proxy_password".into(), json!(plain.as_str()));
            secret_fields.push("proxy_password");
            recovered_any = true;
            drop(plain);
        }
    }

    if let Some(ref tunnel_pw) = session.tunnel_password {
        let tu = session.tunnel_user_name.as_deref().unwrap_or("");
        let th = session.tunnel_host_name.as_deref().unwrap_or("");
        if let Some(plain) = resolve_auxiliary_password(
            tunnel_pw.as_str(),
            master_password_enabled,
            mp_status,
            supplied_master_password,
            tu,
            th,
        ) {
            attributes.insert("tunnel_password".into(), json!(plain.as_str()));
            secret_fields.push("tunnel_password");
            recovered_any = true;
            drop(plain);
        }
    }

    let sensitivity = if secret_fields.is_empty() {
        "private"
    } else {
        attributes.insert("secret_fields".into(), json!(secret_fields));
        "secret"
    };

    let timestamp = select_artifact_timestamp(session);

    let artifact = Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: storage_format.operation().into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: sensitivity.into(),
    };
    (artifact, recovered_any)
}

fn resolve_primary_password(
    session: &RawSession,
    master_password_enabled: bool,
    mp_status: MasterPasswordStatus,
    supplied_master_password: Option<&str>,
    user: &str,
    host: &str,
) -> DecryptedPasswordOutcome {
    if let Some(ref encrypted) = session.password_encrypted {
        return decrypt_stored_password(
            encrypted.as_str(),
            master_password_enabled,
            mp_status,
            supplied_master_password,
            user,
            host,
            false,
        );
    }
    if let Some(ref simple) = session.password_simple {
        return decrypt_stored_password(
            simple.as_str(),
            master_password_enabled,
            mp_status,
            supplied_master_password,
            user,
            host,
            true,
        );
    }
    if let Some(ref plain) = session.password_plain {
        return DecryptedPasswordOutcome::Recovered {
            plaintext: Zeroizing::new(plain.as_str().to_owned()),
            method: "plaintext",
            authenticated: false,
        };
    }
    DecryptedPasswordOutcome::NoPassword
}

fn decrypt_stored_password(
    raw_hex: &str,
    master_password_enabled: bool,
    mp_status: MasterPasswordStatus,
    supplied_master_password: Option<&str>,
    user: &str,
    host: &str,
    allow_classic_fallback_after_verify: bool,
) -> DecryptedPasswordOutcome {
    if master_password_enabled {
        match mp_status {
            MasterPasswordStatus::SecretRequired => {
                return DecryptedPasswordOutcome::SecretRequired;
            }
            MasterPasswordStatus::VerificationFailed => {
                return DecryptedPasswordOutcome::DecryptionFailed;
            }
            MasterPasswordStatus::Verified | MasterPasswordStatus::UnverifiedProvided => {
                let Some(mp) = supplied_master_password else {
                    return DecryptedPasswordOutcome::SecretRequired;
                };
                if let Ok(plaintext) = crypto::decrypt_master_password_blob(mp, raw_hex, user, host)
                {
                    return DecryptedPasswordOutcome::Recovered {
                        plaintext,
                        method: "winscp_master_password_aes256_cbc",
                        authenticated: true,
                    };
                }
                if allow_classic_fallback_after_verify
                    && mp_status == MasterPasswordStatus::Verified
                {
                    if let Ok(plaintext) = crypto::decrypt_classic_password(raw_hex, user, host) {
                        return DecryptedPasswordOutcome::Recovered {
                            plaintext,
                            method: "winscp_classic_obfuscation",
                            authenticated: false,
                        };
                    }
                }
                return DecryptedPasswordOutcome::DecryptionFailed;
            }
            MasterPasswordStatus::NotEnabled => {}
        }
    }

    match crypto::decrypt_classic_password(raw_hex, user, host) {
        Ok(plaintext) => DecryptedPasswordOutcome::Recovered {
            plaintext,
            method: "winscp_classic_obfuscation",
            authenticated: false,
        },
        Err(_) => DecryptedPasswordOutcome::DecryptionFailed,
    }
}

fn resolve_auxiliary_password(
    raw_hex: &str,
    master_password_enabled: bool,
    mp_status: MasterPasswordStatus,
    supplied_master_password: Option<&str>,
    user: &str,
    host: &str,
) -> Option<Zeroizing<String>> {
    match decrypt_stored_password(
        raw_hex,
        master_password_enabled,
        mp_status,
        supplied_master_password,
        user,
        host,
        false,
    ) {
        DecryptedPasswordOutcome::Recovered { plaintext, .. } => Some(plaintext),
        _ => None,
    }
}

pub fn map_fs_protocol(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        // WinSCP omits FSProtocol when using the default protocol (SFTP).
        return "SFTP".to_owned();
    };
    let trimmed = raw.trim();
    match trimmed {
        "0" => "SCP".to_owned(),
        "1" | "2" => "SFTP".to_owned(),
        "5" => "FTP".to_owned(),
        "6" => "WebDAV".to_owned(),
        "7" => "S3".to_owned(),
        _ if trimmed.eq_ignore_ascii_case("sftp") => "SFTP".to_owned(),
        _ if trimmed.eq_ignore_ascii_case("scp") => "SCP".to_owned(),
        _ if trimmed.eq_ignore_ascii_case("ftp") => "FTP".to_owned(),
        _ if trimmed.eq_ignore_ascii_case("webdav") => "WebDAV".to_owned(),
        _ if trimmed.eq_ignore_ascii_case("s3") => "S3".to_owned(),
        other => format!("unknown({other})"),
    }
}

fn select_artifact_timestamp(session: &RawSession) -> Option<String> {
    for candidate in [
        session.last_use_timestamp.as_deref(),
        session.update_timestamp.as_deref(),
        session.registry_last_written.as_deref(),
    ] {
        if let Some(ts) = candidate {
            if looks_like_iso8601(ts) {
                return Some(ts.to_owned());
            }
        }
    }
    None
}

fn looks_like_iso8601(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 19
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && (b[10] == b'T' || b[10] == b' ')
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
}

fn opt_str(v: &Option<String>) -> Value {
    v.as_deref()
        .map(|s| Value::String(s.to_owned()))
        .unwrap_or(Value::Null)
}

pub(crate) fn check(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(val) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = val.as_str().ok_or(PluginError::InvalidContext)?;
        if s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return Err(PluginError::InvalidContext);
        }
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn extract_basename<'a>(source: &'a str, staged_path: &'a Path) -> String {
    if let Some(name) = source
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
    {
        return name.to_owned();
    }
    staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_owned()
}

fn peek_is_regf(path: &Path) -> Result<bool, PluginError> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = f.read(&mut magic[read..])?;
        if n == 0 {
            return Ok(false);
        }
        read += n;
    }
    Ok(&magic == b"regf")
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if m.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let f = File::open(path)?;
    let mut buf = Vec::with_capacity(m.len() as usize);
    f.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

fn hash_file_streaming(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check(cancelled)?;
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::test_helpers::{
        create_master_verifier, encrypt_classic_legacy, encrypt_classic_v2, encrypt_master_blob,
    };
    use crate::registry::test_hive::{KeySpec, RegVal, build_hive};
    use tempfile::tempdir;

    #[test]
    fn config_validation_is_strict_and_redacted() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(RecoveryConfig::from_json(&Value::Null).is_ok());
        assert!(RecoveryConfig::from_json(&json!({"winscpMasterPassword": "valid-pass"})).is_ok());

        let sentinel = "super-secret-sentinel-value";
        let err = RecoveryConfig::from_json(&json!({"unknownKey": sentinel}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains(sentinel));

        assert!(RecoveryConfig::from_json(&json!({"winscpMasterPassword": ""})).is_err());
        assert!(RecoveryConfig::from_json(&json!({"winscpMasterPassword": "bad\0pass"})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({"winscpMasterPassword": "a".repeat(1025)})).is_err()
        );
    }

    #[test]
    fn classic_and_plaintext_and_legacy_sessions_recover_from_ini() {
        let v2_pw = encrypt_classic_v2("alice", "sftp.example.com", "ClassicV2!", 0x00, &[1, 2], &[9]);
        let legacy_pw = encrypt_classic_legacy("bob", "ftp.example.com", "LegacyPw!", &[3]);
        let bad_prefix_pw = encrypt_classic_v2("wronguser", "sftp.example.com", "Hidden!", 0x00, &[1], &[]);

        let ini = format!(
            "[Configuration\\Security]\nUseMasterPassword=0\n\n\
             [Sessions\\Work%2FSFTP%20Prod]\nHostName=sftp.example.com\nPortNumber=22\nUserName=alice\nFSProtocol=2\nPassword={v2_pw}\n\n\
             [Sessions\\Legacy%20FTP]\nHostName=ftp.example.com\nPortNumber=21\nUserName=bob\nFSProtocol=5\nPassword={legacy_pw}\n\n\
             [Sessions\\Plain%20Dev]\nHostName=dev.example.com\nUserName=dev\nFSProtocol=6\nPasswordPlain=Dev%20Plain%21\n\n\
             [Sessions\\Tampered]\nHostName=sftp.example.com\nUserName=charlie\nPassword={bad_prefix_pw}\n\n\
             [Sessions\\KeyOnly]\nHostName=key.example.com\nUserName=ops\nFSProtocol=0\nPublicKeyFile=C:%5Ckeys%5Cops.ppk\n"
        );

        let dir = tempdir().unwrap();
        let ini_path = dir.path().join("WinSCP.ini");
        std::fs::write(&ini_path, ini).unwrap();

        let input = InputMessage {
            input_id: "in-1".into(),
            object_id: None,
            staged_path: ini_path,
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), json!("C:/Users/alice/WinSCP.ini"))]),
        };
        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &input,
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 5);
        assert_eq!(stats.recovered, 3);

        // 1. Classic v2
        let a0 = &sink.artifacts[0];
        assert_eq!(a0.artifact_type, "remote.saved_session");
        assert_eq!(a0.category, "remote-access");
        assert_eq!(a0.sensitivity, "secret");
        assert_eq!(a0.attributes["session_name"], "Work/SFTP Prod");
        assert_eq!(a0.attributes["fs_protocol"], "SFTP");
        assert_eq!(a0.attributes["password"], "ClassicV2!");
        assert_eq!(a0.attributes["decryption_state"], "recovered");
        assert_eq!(a0.attributes["decryption_method"], "winscp_classic_obfuscation");
        assert_eq!(a0.attributes["decryption_authenticated"], false);
        assert_eq!(a0.attributes["secret_fields"], json!(["password"]));

        // 2. Legacy classic
        let a1 = &sink.artifacts[1];
        assert_eq!(a1.sensitivity, "secret");
        assert_eq!(a1.attributes["fs_protocol"], "FTP");
        assert_eq!(a1.attributes["password"], "LegacyPw!");
        assert_eq!(a1.attributes["decryption_method"], "winscp_classic_obfuscation");

        // 3. Plaintext
        let a2 = &sink.artifacts[2];
        assert_eq!(a2.sensitivity, "secret");
        assert_eq!(a2.attributes["fs_protocol"], "WebDAV");
        assert_eq!(a2.attributes["password"], "Dev Plain!");
        assert_eq!(a2.attributes["decryption_method"], "plaintext");

        // 4. Prefix mismatch fails closed
        let a3 = &sink.artifacts[3];
        assert_eq!(a3.sensitivity, "private");
        assert_eq!(a3.attributes["decryption_state"], "decryption_failed");
        assert!(a3.attributes.get("password").is_none());
        assert!(a3.attributes.get("secret_fields").is_none());

        // 5. Key-only metadata session
        let a4 = &sink.artifacts[4];
        assert_eq!(a4.sensitivity, "private");
        assert_eq!(a4.attributes["fs_protocol"], "SCP");
        assert_eq!(a4.attributes["decryption_state"], "no_password");
        assert_eq!(a4.attributes["public_key_file"], r"C:\keys\ops.ppk");
        assert!(a4.attributes.get("password").is_none());
    }

    #[test]
    fn master_password_ini_handles_missing_wrong_and_correct_password() {
        let master = "CorrectMaster#2026";
        let verifier = create_master_verifier(master, [0xAA; 32], [0xBB; 32]);
        let enc_pw = encrypt_master_blob(master, [0xCC; 32], b"deployvault.corpVaultPass!77", false);

        let ini = format!(
            "[Configuration\\Security]\nUseMasterPassword=1\nMasterPasswordVerifier={verifier}\n\n\
             [Sessions\\Vault%20S3]\nHostName=vault.corp\nPortNumber=443\nUserName=deploy\nFSProtocol=7\nPassword={enc_pw}\n"
        );
        let dir = tempdir().unwrap();
        let ini_path = dir.path().join("WinSCP.ini");
        std::fs::write(&ini_path, ini).unwrap();

        let input = InputMessage {
            input_id: "mp-1".into(),
            object_id: None,
            staged_path: ini_path,
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), json!("WinSCP.ini"))]),
        };

        // Missing master password -> secret_required, private, no plaintext
        let mut sink_missing = CollectingSink::default();
        let stats_missing = recover_input(
            &input,
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink_missing,
        )
        .unwrap();
        assert_eq!(stats_missing.artifacts, 1);
        assert_eq!(stats_missing.recovered, 0);
        assert_eq!(sink_missing.artifacts[0].sensitivity, "private");
        assert_eq!(
            sink_missing.artifacts[0].attributes["decryption_state"],
            "secret_required"
        );
        assert!(sink_missing.artifacts[0].attributes.get("password").is_none());

        // Wrong master password -> decryption_failed, private, no plaintext
        let wrong_cfg = RecoveryConfig::from_json(&json!({"winscpMasterPassword": "WrongMaster"})).unwrap();
        let mut sink_wrong = CollectingSink::default();
        let stats_wrong = recover_input(
            &input,
            &wrong_cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink_wrong,
        )
        .unwrap();
        assert_eq!(stats_wrong.artifacts, 1);
        assert_eq!(stats_wrong.recovered, 0);
        assert_eq!(sink_wrong.artifacts[0].sensitivity, "private");
        assert_eq!(
            sink_wrong.artifacts[0].attributes["decryption_state"],
            "decryption_failed"
        );
        assert!(sink_wrong.artifacts[0].attributes.get("password").is_none());

        // Correct master password -> recovered, authenticated, secret
        let ok_cfg = RecoveryConfig::from_json(&json!({"winscpMasterPassword": master})).unwrap();
        let mut sink_ok = CollectingSink::default();
        let stats_ok = recover_input(
            &input,
            &ok_cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink_ok,
        )
        .unwrap();
        assert_eq!(stats_ok.artifacts, 1);
        assert_eq!(stats_ok.recovered, 1);
        let art = &sink_ok.artifacts[0];
        assert_eq!(art.sensitivity, "secret");
        assert_eq!(art.attributes["fs_protocol"], "S3");
        assert_eq!(art.attributes["decryption_state"], "recovered");
        assert_eq!(
            art.attributes["decryption_method"],
            "winscp_master_password_aes256_cbc"
        );
        assert_eq!(art.attributes["decryption_authenticated"], true);
        assert_eq!(art.attributes["password"], "VaultPass!77");
        assert_eq!(art.attributes["secret_fields"], json!(["password"]));
    }

    #[test]
    fn ntuser_hive_without_winscp_completes_with_zero_artifacts() {
        let mut root = KeySpec::new("ROOT");
        root.subkeys.push(KeySpec::new("Software"));
        let dir = tempdir().unwrap();
        let hive_path = dir.path().join("NTUSER.DAT");
        std::fs::write(&hive_path, build_hive(&root)).unwrap();

        let input = InputMessage {
            input_id: "hive-empty".into(),
            object_id: None,
            staged_path: hive_path,
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), json!("C:/Users/alice/NTUSER.DAT"))]),
        };
        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &input,
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 0);
        assert_eq!(stats.recovered, 0);
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn ntuser_hive_with_winscp_recovers_session_and_password() {
        let pw_hex = encrypt_classic_v2("bob", "db.internal", "HivePass#42", 0x00, &[4, 5], &[]);
        let mut session = KeySpec::new("DB%20Backup%3A22");
        session.values.push(("HostName".into(), RegVal::Sz("db.internal".into())));
        session.values.push(("PortNumber".into(), RegVal::Dword(2222)));
        session.values.push(("UserName".into(), RegVal::Sz("bob".into())));
        session.values.push(("FSProtocol".into(), RegVal::Dword(2)));
        session.values.push(("Password".into(), RegVal::Sz(pw_hex)));

        let mut sessions = KeySpec::new("Sessions");
        sessions.subkeys.push(session);
        let mut winscp = KeySpec::new("WinSCP 2");
        winscp.subkeys.push(sessions);
        let mut martin = KeySpec::new("Martin Prikryl");
        martin.subkeys.push(winscp);
        let mut software = KeySpec::new("Software");
        software.subkeys.push(martin);
        let mut root = KeySpec::new("ROOT");
        root.subkeys.push(software);

        let dir = tempdir().unwrap();
        let hive_path = dir.path().join("NTUSER.DAT");
        std::fs::write(&hive_path, build_hive(&root)).unwrap();

        let input = InputMessage {
            input_id: "hive-winscp".into(),
            object_id: None,
            staged_path: hive_path,
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), json!("C:/Users/bob/NTUSER.DAT"))]),
        };
        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &input,
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 1);
        assert_eq!(stats.recovered, 1);
        let art = &sink.artifacts[0];
        assert_eq!(art.sensitivity, "secret");
        assert_eq!(art.attributes["storage_format"], "windows_registry_ntuser");
        assert_eq!(art.attributes["session_name"], "DB Backup:22");
        assert_eq!(art.attributes["host_name"], "db.internal");
        assert_eq!(art.attributes["port_number"], 2222);
        assert_eq!(art.attributes["user_name"], "bob");
        assert_eq!(art.attributes["password"], "HivePass#42");
        assert_eq!(art.attributes["secret_fields"], json!(["password"]));
        assert!(art.timestamp.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_input_is_rejected() {
        use std::os::unix::fs::symlink;
        let dir = tempdir().unwrap();
        let real = dir.path().join("real.ini");
        std::fs::write(&real, "[Sessions\\S]\nHostName=a.example\n").unwrap();
        let link = dir.path().join("WinSCP.ini");
        symlink(&real, &link).unwrap();

        let input = InputMessage {
            input_id: "sym".into(),
            object_id: None,
            staged_path: link,
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), json!("WinSCP.ini"))]),
        };
        let mut sink = CollectingSink::default();
        let err = recover_input(
            &input,
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(err.code(), "UNSUPPORTED_INPUT");
    }

    #[test]
    fn pre_cancelled_input_stops_immediately() {
        let dir = tempdir().unwrap();
        let ini_path = dir.path().join("WinSCP.ini");
        std::fs::write(&ini_path, "[Sessions\\S]\nHostName=a.example\n").unwrap();
        let input = InputMessage {
            input_id: "cancel".into(),
            object_id: None,
            staged_path: ini_path,
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), json!("WinSCP.ini"))]),
        };
        let mut sink = CollectingSink::default();
        let err = recover_input(
            &input,
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(true)),
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(err.code(), "CANCELLED");
    }
}
