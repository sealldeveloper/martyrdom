//! Opt-in, bounded, offline forensic credential recovery for terminal, SFTP, and Subversion clients:
//! SecureCRT, Xshell, Xftp, Royal TS, CoreFTP, FlashFXP, SmartFTP, and TortoiseSVN/Subversion.

pub mod ftp;
pub mod royalts;
pub mod securecrt;
pub mod subversion;
pub mod xshell;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ftp::{
    FtpParseError, FtpPasswordField, FtpSiteEntry, decrypt_coreftp_pw, decrypt_flashfxp_pass,
    looks_like_coreftp, looks_like_flashfxp, looks_like_smartftp_xml, parse_coreftp_sites,
    parse_flashfxp_sites, parse_smartftp_xml,
};
use martyrdom_windows_dpapi::{
    DpapiCryptoError, decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file,
    derive_dpapi_prekeys_from_nt_hash, derive_dpapi_prekeys_from_password,
    parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file,
};
use royalts::{
    RoyalEntry, RoyalPasswordOutcome, RoyalTsError, looks_like_royalts_xml, parse_royalts_xml,
    recover_entry_password,
};
use securecrt::{
    PasswordOutcome as SecureCrtOutcome, SecureCrtError, looks_like_securecrt_ini,
    parse_session_ini, recover_session_password,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use subversion::{SvnParseError, looks_like_svn_simple, parse_svn_simple};
use thiserror::Error;
use xshell::{
    XshellError, XshellPasswordOutcome, looks_like_xshell_ini, parse_xshell_ini,
    recover_xshell_password,
};
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.remote.terminal-sftp-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;
pub const MAX_RECORDS: usize = 10_000;
const MAX_PASSWORD_CONFIG_BYTES: usize = 1024;
const MAX_DPAPI_B64_BYTES: usize = 256 * 1024;
const MAX_SECRET_CHARS: usize = 4096;
const OPERATION_LABEL: &str = "offline terminal, SFTP, and Subversion credential recovery";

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
    securecrt_passphrase: Option<Zeroizing<String>>,
    windows_username: Option<Zeroizing<String>>,
    windows_user_sid: Option<Zeroizing<String>>,
    royalts_password: Option<Zeroizing<String>>,
    dpapi_password: Option<Zeroizing<String>>,
    dpapi_nt_hash: Option<Zeroizing<[u8; 16]>>,
    dpapi_prekey: Option<Zeroizing<[u8; 20]>>,
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            securecrt_passphrase: None,
            windows_username: None,
            windows_user_sid: None,
            royalts_password: None,
            dpapi_password: None,
            dpapi_nt_hash: None,
            dpapi_prekey: None,
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: MAX_RECORDS,
        }
    }
}

impl fmt::Debug for RecoveryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryConfig")
            .field("has_securecrt_passphrase", &self.securecrt_passphrase.is_some())
            .field("has_windows_username", &self.windows_username.is_some())
            .field("has_windows_user_sid", &self.windows_user_sid.is_some())
            .field("has_royalts_password", &self.royalts_password.is_some())
            .field("has_dpapi_password", &self.dpapi_password.is_some())
            .field("has_dpapi_nt_hash", &self.dpapi_nt_hash.is_some())
            .field("has_dpapi_prekey", &self.dpapi_prekey.is_some())
            .field("max_input_bytes", &self.max_input_bytes)
            .field("max_records", &self.max_records)
            .finish()
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "securecrtPassphrase",
            "windowsUsername",
            "windowsUserSid",
            "royaltsPassword",
            "dpapiPassword",
            "dpapiNtHashHex",
            "dpapiPrekeyHex",
            "maxInputBytes",
            "maxRecords",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let securecrt_passphrase = parse_secret_str(obj.get("securecrtPassphrase"))?;
        let royalts_password = parse_secret_str(obj.get("royaltsPassword"))?;
        let dpapi_password = parse_secret_str(obj.get("dpapiPassword"))?;

        let windows_username = obj
            .get("windowsUsername")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 256 || s.chars().any(char::is_control) {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let windows_user_sid = obj
            .get("windowsUserSid")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.len() > 128 || !valid_sid(s) {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let dpapi_nt_hash = decode_fixed::<16>(obj.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let dpapi_prekey = decode_fixed::<20>(obj.get("dpapiPrekeyHex"))?.map(Zeroizing::new);

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj.get("maxRecords").map_or(Ok(MAX_RECORDS), |v| {
            v.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n > 0 && *n <= MAX_RECORDS)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            securecrt_passphrase,
            windows_username,
            windows_user_sid,
            royalts_password,
            dpapi_password,
            dpapi_nt_hash,
            dpapi_prekey,
            max_input_bytes,
            max_records,
        })
    }

    pub fn has_dpapi_unlock_material(&self) -> bool {
        self.dpapi_password.is_some()
            || self.dpapi_nt_hash.is_some()
            || self.dpapi_prekey.is_some()
    }
}

fn parse_secret_str(value: Option<&Value>) -> Result<Option<Zeroizing<String>>, PluginError> {
    value
        .map(|v| {
            let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
            if s.is_empty() || s.len() > MAX_PASSWORD_CONFIG_BYTES || s.contains('\0') {
                return Err(PluginError::InvalidConfig);
            }
            Ok(Zeroizing::new(s.to_owned()))
        })
        .transpose()
}

fn decode_fixed<const N: usize>(value: Option<&Value>) -> Result<Option<[u8; N]>, PluginError> {
    let Some(v) = value else {
        return Ok(None);
    };
    let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig);
    }
    let decoded = Zeroizing::new(hex::decode(s).map_err(|_| PluginError::InvalidConfig)?);
    let arr: [u8; N] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| PluginError::InvalidConfig)?;
    Ok(Some(arr))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral terminal/SFTP recovery configuration")]
    InvalidConfig,
    #[error("invalid input or DPAPI companion context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("input file is malformed or unsupported")]
    Malformed,
    #[error("KDF iteration count exceeds safe limits")]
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
            Self::Malformed => "MALFORMED_INPUT",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    SecureCrt,
    Xshell,
    Xftp,
    RoyalTs,
    CoreFtp,
    FlashFxp,
    SmartFtp,
    Subversion,
}

struct StagedMasterKey {
    staged_path: PathBuf,
    sid: String,
    guid: String,
}

enum MasterKeyResolution {
    Missing,
    Locked,
    Decrypted {
        key: Zeroizing<[u8; 64]>,
    },
}

struct MasterKeyStore {
    companions_by_guid: HashMap<String, StagedMasterKey>,
    cache: HashMap<String, MasterKeyResolution>,
}

impl MasterKeyStore {
    fn from_input(input: &InputMessage, source: &str) -> Result<Self, PluginError> {
        let owner_user = extract_windows_user(source)?;
        let mut companions_by_guid = HashMap::new();

        if !input.companions.is_empty() {
            let companion_sources = input
                .metadata
                .get("companion_source_paths")
                .ok_or(PluginError::InvalidContext)?;

            for (index, staged_path) in input.companions.iter().enumerate() {
                let comp_source = companion_source_path(companion_sources, staged_path, index)?;
                validate_path_no_traversal(comp_source)?;

                let Some(ctx) = masterkey_context(comp_source)? else {
                    continue;
                };

                if let Some(ref owner) = owner_user
                    && ctx.user.as_deref() != Some(owner.as_str())
                {
                    continue;
                }

                if companions_by_guid.contains_key(&ctx.guid) {
                    return Err(PluginError::InvalidContext);
                }

                companions_by_guid.insert(
                    ctx.guid.clone(),
                    StagedMasterKey {
                        staged_path: staged_path.clone(),
                        sid: ctx.sid,
                        guid: ctx.guid,
                    },
                );
            }
        }

        Ok(Self {
            companions_by_guid,
            cache: HashMap::new(),
        })
    }

    fn resolve(
        &mut self,
        guid: &str,
        config: &RecoveryConfig,
        cancelled: &AtomicBool,
    ) -> Result<&MasterKeyResolution, PluginError> {
        if !self.cache.contains_key(guid) {
            let resolution = self.decrypt_uncached(guid, config, cancelled)?;
            self.cache.insert(guid.to_owned(), resolution);
        }
        Ok(self
            .cache
            .get(guid)
            .expect("cached masterkey entry must exist"))
    }

    fn decrypt_uncached(
        &self,
        guid: &str,
        config: &RecoveryConfig,
        cancelled: &AtomicBool,
    ) -> Result<MasterKeyResolution, PluginError> {
        let Some(staged) = self.companions_by_guid.get(guid) else {
            return Ok(MasterKeyResolution::Missing);
        };

        check(cancelled)?;
        let master_bytes = Zeroizing::new(read_bounded(&staged.staged_path, MAX_MASTERKEY_BYTES)?);
        let parsed =
            parse_dpapi_masterkey_file(&master_bytes).map_err(|_| PluginError::InvalidContext)?;
        if normalize_guid(&parsed.guid).as_deref() != Some(staged.guid.as_str()) {
            return Err(PluginError::InvalidContext);
        }

        let candidates = build_prekey_candidates(config, &staged.sid)?;
        let mut recovered: Option<Zeroizing<[u8; 64]>> = None;

        for candidate in candidates {
            check(cancelled)?;
            match decrypt_dpapi_masterkey_file(&master_bytes, &candidate) {
                Ok(mk) => {
                    if let Some(existing) = &recovered {
                        if existing.as_ref() != mk.key.as_ref() {
                            return Err(PluginError::InvalidContext);
                        }
                    } else {
                        recovered = Some(mk.key);
                    }
                }
                Err(DpapiCryptoError::Integrity | DpapiCryptoError::Decryption) => {}
                Err(_) => return Err(PluginError::InvalidContext),
            }
        }

        match recovered {
            Some(key) => Ok(MasterKeyResolution::Decrypted { key }),
            None => Ok(MasterKeyResolution::Locked),
        }
    }
}

fn build_prekey_candidates(
    config: &RecoveryConfig,
    sid: &str,
) -> Result<Vec<Zeroizing<[u8; 20]>>, PluginError> {
    let mut candidates = Vec::new();
    if let Some(v) = &config.dpapi_prekey {
        candidates.push(Zeroizing::new(**v));
    }
    if let Some(v) = &config.dpapi_password {
        let derived = derive_dpapi_prekeys_from_password(v.as_str(), sid)
            .map_err(|_| PluginError::InvalidConfig)?;
        candidates.push(derived.local);
        candidates.push(derived.domain);
        candidates.push(derived.protected_user);
    }
    if let Some(v) = &config.dpapi_nt_hash {
        let derived =
            derive_dpapi_prekeys_from_nt_hash(v, sid).map_err(|_| PluginError::InvalidConfig)?;
        candidates.push(derived.domain);
        candidates.push(derived.protected_user);
    }
    Ok(candidates)
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    let mut masterkeys = MasterKeyStore::from_input(input, &source)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    check(&cancelled)?;

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let provenance = Provenance {
        source: source.clone(),
        input_id: input.input_id.clone(),
        operation: OPERATION_LABEL.into(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256,
    };

    let kind = classify_input(&source, &bytes)?;

    match kind {
        InputKind::SecureCrt => {
            let text = decode_text(&bytes)?;
            let session =
                parse_session_ini(&text).map_err(|SecureCrtError::Malformed| PluginError::Malformed)?;
            let session_name = file_stem_from_source(&source);
            let (pw, outcome) =
                recover_session_password(&session, config.securecrt_passphrase.as_deref().map(String::as_str));
            let artifact = build_securecrt_artifact(
                &session,
                session_name,
                pw,
                outcome,
                &provenance,
                &mut stats,
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
        InputKind::Xshell | InputKind::Xftp => {
            let text = decode_text(&bytes)?;
            let session =
                parse_xshell_ini(&text).map_err(|XshellError::Malformed| PluginError::Malformed)?;
            let client = if kind == InputKind::Xftp {
                "Xftp"
            } else {
                "Xshell"
            };
            let session_name = file_stem_from_source(&source);
            let (pw, outcome) = recover_xshell_password(
                &session,
                config.windows_username.as_deref().map(String::as_str),
                config.windows_user_sid.as_deref().map(String::as_str),
            );
            let artifact = build_xshell_artifact(
                client,
                &session,
                session_name,
                pw,
                outcome,
                &provenance,
                &mut stats,
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
        InputKind::RoyalTs => {
            let text = decode_text(&bytes)?;
            let entries = parse_royalts_xml(
                &text,
                config.royalts_password.as_deref().map(String::as_str),
                config.max_records,
                &cancelled,
            )
            .map_err(map_royalts_error)?;
            for entry in &entries {
                check(&cancelled)?;
                let (pw, outcome) = recover_entry_password(
                    entry,
                    config.royalts_password.as_deref().map(String::as_str),
                    &cancelled,
                )
                .map_err(map_royalts_error)?;
                let artifact =
                    build_royalts_artifact(entry, pw, outcome, &provenance, &mut stats);
                sink.artifact(artifact)?;
                stats.artifacts += 1;
            }
        }
        InputKind::CoreFtp => {
            let text = decode_text(&bytes)?;
            let entries = parse_coreftp_sites(&text, config.max_records)
                .map_err(|FtpParseError::Malformed| PluginError::Malformed)?;
            emit_ftp_entries(
                &entries,
                config,
                &mut masterkeys,
                &provenance,
                &cancelled,
                sink,
                &mut stats,
            )?;
        }
        InputKind::FlashFxp => {
            let text = decode_text(&bytes)?;
            let entries = parse_flashfxp_sites(&text, config.max_records)
                .map_err(|FtpParseError::Malformed| PluginError::Malformed)?;
            emit_ftp_entries(
                &entries,
                config,
                &mut masterkeys,
                &provenance,
                &cancelled,
                sink,
                &mut stats,
            )?;
        }
        InputKind::SmartFtp => {
            let text = decode_text(&bytes)?;
            let entries = parse_smartftp_xml(&text, config.max_records)
                .map_err(|FtpParseError::Malformed| PluginError::Malformed)?;
            emit_ftp_entries(
                &entries,
                config,
                &mut masterkeys,
                &provenance,
                &cancelled,
                sink,
                &mut stats,
            )?;
        }
        InputKind::Subversion => {
            let auth = parse_svn_simple(&bytes)
                .map_err(|SvnParseError::Malformed| PluginError::Malformed)?;
            let artifact = build_subversion_artifact(
                &auth,
                config,
                &mut masterkeys,
                &provenance,
                &cancelled,
                &mut stats,
            )?;
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "terminal/SFTP/Subversion recovery complete",
    )?;
    Ok(stats)
}

fn classify_input(source: &str, bytes: &[u8]) -> Result<InputKind, PluginError> {
    let norm = source.replace('\\', "/").to_ascii_lowercase();
    let basename = norm.rsplit('/').next().unwrap_or("");
    let ext = basename.rsplit_once('.').map(|(_, e)| e).unwrap_or("");

    if norm.contains("/svn.simple/") || norm.starts_with("svn.simple/") {
        return Ok(InputKind::Subversion);
    }
    if ext == "xsh" {
        return Ok(InputKind::Xshell);
    }
    if ext == "xfp" {
        return Ok(InputKind::Xftp);
    }
    if ext == "rtsz" || ext == "rtsx" {
        return Ok(InputKind::RoyalTs);
    }
    if basename == "sites.dat" {
        return Ok(InputKind::FlashFxp);
    }
    if basename == "sites.idx" {
        return Ok(InputKind::CoreFtp);
    }
    if ext == "xml" {
        if norm.contains("smartftp") {
            return Ok(InputKind::SmartFtp);
        }
        if let Ok(text) = decode_text(bytes) {
            if looks_like_smartftp_xml(&text) {
                return Ok(InputKind::SmartFtp);
            }
            if looks_like_royalts_xml(&text) {
                return Ok(InputKind::RoyalTs);
            }
        }
        return Ok(InputKind::RoyalTs);
    }
    if ext == "ini" {
        if norm.contains("securecrt/config/sessions/") || norm.contains("vandyke/config/sessions/") {
            return Ok(InputKind::SecureCrt);
        }
        if norm.contains("coreftp") {
            return Ok(InputKind::CoreFtp);
        }
        let text = decode_text(bytes)?;
        if looks_like_securecrt_ini(&text) {
            return Ok(InputKind::SecureCrt);
        }
        if looks_like_xshell_ini(&text) {
            return Ok(InputKind::Xshell);
        }
        if looks_like_coreftp(&text) {
            return Ok(InputKind::CoreFtp);
        }
        if looks_like_flashfxp(&text) {
            return Ok(InputKind::FlashFxp);
        }
        return Err(PluginError::Malformed);
    }

    if looks_like_svn_simple(bytes) {
        return Ok(InputKind::Subversion);
    }

    Err(PluginError::Malformed)
}

fn build_securecrt_artifact(
    session: &securecrt::SecureCrtSession,
    session_name: Option<String>,
    password: Option<Zeroizing<String>>,
    outcome: SecureCrtOutcome,
    provenance: &Provenance,
    stats: &mut ParseStats,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String("SecureCRT".into()));
    attributes.insert("session_name".into(), opt_str(session_name.as_deref()));
    attributes.insert("protocol".into(), opt_str(session.protocol.as_deref()));
    attributes.insert("host".into(), opt_str(session.hostname.as_deref()));
    attributes.insert(
        "port".into(),
        session.port.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("username".into(), opt_str(session.username.as_deref()));
    if let Some(id_file) = &session.identity_file {
        attributes.insert("user_key".into(), Value::String(id_file.clone()));
    }

    let sensitivity = match outcome {
        SecureCrtOutcome::NoPassword => {
            attributes.insert("has_saved_password".into(), Value::Bool(false));
            attributes.insert(
                "decryption_status".into(),
                Value::String("no_password".into()),
            );
            "private"
        }
        SecureCrtOutcome::Decrypted {
            method,
            authenticated,
        } => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert("decryption_status".into(), Value::String("decrypted".into()));
            attributes.insert("decryption_method".into(), Value::String(method.into()));
            attributes.insert(
                "decryption_authenticated".into(),
                Value::Bool(authenticated),
            );
            if let Some(pw) = password {
                attributes.insert("password".into(), Value::String(pw.as_str().to_owned()));
                attributes.insert("secret_fields".into(), json!(["password"]));
                stats.recovered += 1;
                "secret"
            } else {
                stats.warnings += 1;
                "private"
            }
        }
        SecureCrtOutcome::Locked { method } => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert("decryption_status".into(), Value::String("locked".into()));
            attributes.insert("decryption_method".into(), Value::String(method.into()));
            "private"
        }
        SecureCrtOutcome::Failed { method } => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert(
                "decryption_status".into(),
                Value::String("decryption_failed".into()),
            );
            attributes.insert("decryption_method".into(), Value::String(method.into()));
            stats.warnings += 1;
            "private"
        }
    };

    Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: sensitivity.into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_xshell_artifact(
    client: &'static str,
    session: &xshell::XshellSession,
    session_name: Option<String>,
    password: Option<Zeroizing<String>>,
    outcome: XshellPasswordOutcome,
    provenance: &Provenance,
    stats: &mut ParseStats,
) -> Artifact {
    let default_protocol = if client == "Xftp" { "SFTP" } else { "SSH" };
    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String(client.into()));
    attributes.insert("session_name".into(), opt_str(session_name.as_deref()));
    attributes.insert(
        "protocol".into(),
        Value::String(
            session
                .protocol
                .clone()
                .unwrap_or_else(|| default_protocol.into()),
        ),
    );
    attributes.insert("host".into(), opt_str(session.host.as_deref()));
    attributes.insert(
        "port".into(),
        session.port.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("username".into(), opt_str(session.username.as_deref()));
    if let Some(ver) = &session.version {
        attributes.insert("client_version".into(), Value::String(ver.clone()));
    }
    if let Some(uk) = &session.user_key {
        attributes.insert("user_key".into(), Value::String(uk.clone()));
    }

    let sensitivity = match outcome {
        XshellPasswordOutcome::NoPassword => {
            attributes.insert("has_saved_password".into(), Value::Bool(false));
            attributes.insert(
                "decryption_status".into(),
                Value::String("no_password".into()),
            );
            "private"
        }
        XshellPasswordOutcome::Decrypted { method } => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert("decryption_status".into(), Value::String("decrypted".into()));
            attributes.insert("decryption_method".into(), Value::String(method.into()));
            attributes.insert("decryption_authenticated".into(), Value::Bool(true));
            if let Some(pw) = password {
                attributes.insert("password".into(), Value::String(pw.as_str().to_owned()));
                attributes.insert("secret_fields".into(), json!(["password"]));
                stats.recovered += 1;
                "secret"
            } else {
                stats.warnings += 1;
                "private"
            }
        }
        XshellPasswordOutcome::Locked => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert("decryption_status".into(), Value::String("locked".into()));
            "private"
        }
        XshellPasswordOutcome::Failed => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert(
                "decryption_status".into(),
                Value::String("decryption_failed".into()),
            );
            stats.warnings += 1;
            "private"
        }
    };

    Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: sensitivity.into(),
    }
}

fn build_royalts_artifact(
    entry: &RoyalEntry,
    password: Option<Zeroizing<String>>,
    outcome: RoyalPasswordOutcome,
    provenance: &Provenance,
    stats: &mut ParseStats,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String("Royal TS".into()));
    attributes.insert(
        "session_name".into(),
        opt_str(entry.session_name.as_deref()),
    );
    attributes.insert("protocol".into(), opt_str(entry.protocol.as_deref()));
    attributes.insert("host".into(), opt_str(entry.host.as_deref()));
    attributes.insert(
        "port".into(),
        entry.port.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("username".into(), opt_str(entry.username.as_deref()));
    if let Some(fp) = &entry.folder_path {
        attributes.insert("folder_path".into(), Value::String(fp.clone()));
    }

    let sensitivity = match outcome {
        RoyalPasswordOutcome::NoPassword => {
            attributes.insert("has_saved_password".into(), Value::Bool(false));
            attributes.insert(
                "decryption_status".into(),
                Value::String("no_password".into()),
            );
            "private"
        }
        RoyalPasswordOutcome::Plaintext => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert("decryption_status".into(), Value::String("plaintext".into()));
            attributes.insert("decryption_method".into(), Value::String("plaintext".into()));
            attributes.insert("decryption_authenticated".into(), Value::Bool(false));
            if let Some(pw) = password {
                attributes.insert("password".into(), Value::String(pw.as_str().to_owned()));
                attributes.insert("secret_fields".into(), json!(["password"]));
                stats.recovered += 1;
                "secret"
            } else {
                stats.warnings += 1;
                "private"
            }
        }
        RoyalPasswordOutcome::Decrypted {
            method,
            authenticated,
        } => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert("decryption_status".into(), Value::String("decrypted".into()));
            attributes.insert("decryption_method".into(), Value::String(method.into()));
            attributes.insert(
                "decryption_authenticated".into(),
                Value::Bool(authenticated),
            );
            if let Some(pw) = password {
                attributes.insert("password".into(), Value::String(pw.as_str().to_owned()));
                attributes.insert("secret_fields".into(), json!(["password"]));
                stats.recovered += 1;
                "secret"
            } else {
                stats.warnings += 1;
                "private"
            }
        }
        RoyalPasswordOutcome::Locked => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert("decryption_status".into(), Value::String("locked".into()));
            "private"
        }
        RoyalPasswordOutcome::Failed => {
            attributes.insert("has_saved_password".into(), Value::Bool(true));
            attributes.insert(
                "decryption_status".into(),
                Value::String("decryption_failed".into()),
            );
            stats.warnings += 1;
            "private"
        }
    };

    Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: sensitivity.into(),
    }
}

fn emit_ftp_entries(
    entries: &[FtpSiteEntry],
    config: &RecoveryConfig,
    masterkeys: &mut MasterKeyStore,
    provenance: &Provenance,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    for entry in entries {
        check(cancelled)?;
        let mut attributes = Map::new();
        attributes.insert("client".into(), Value::String(entry.client.into()));
        attributes.insert(
            "session_name".into(),
            opt_str(entry.session_name.as_deref()),
        );
        attributes.insert("protocol".into(), opt_str(entry.protocol.as_deref()));
        attributes.insert("host".into(), opt_str(entry.host.as_deref()));
        attributes.insert(
            "port".into(),
            entry.port.map(Value::from).unwrap_or(Value::Null),
        );
        attributes.insert("username".into(), opt_str(entry.username.as_deref()));
        if let Some(fp) = &entry.folder_path {
            attributes.insert("folder_path".into(), Value::String(fp.clone()));
        }

        let sensitivity = match &entry.password {
            FtpPasswordField::None => {
                attributes.insert("has_saved_password".into(), Value::Bool(false));
                attributes.insert(
                    "decryption_status".into(),
                    Value::String("no_password".into()),
                );
                "private"
            }
            FtpPasswordField::CoreFtpHex(hex_pw) => {
                attributes.insert("has_saved_password".into(), Value::Bool(true));
                attributes.insert(
                    "decryption_method".into(),
                    Value::String("coreftp_aes128_ecb".into()),
                );
                attributes.insert("decryption_authenticated".into(), Value::Bool(false));
                match decrypt_coreftp_pw(hex_pw.as_str()) {
                    Ok(plain) => {
                        attributes
                            .insert("decryption_status".into(), Value::String("decrypted".into()));
                        attributes.insert(
                            "password".into(),
                            Value::String(plain.as_str().to_owned()),
                        );
                        attributes.insert("secret_fields".into(), json!(["password"]));
                        stats.recovered += 1;
                        "secret"
                    }
                    Err(()) => {
                        attributes.insert(
                            "decryption_status".into(),
                            Value::String("decryption_failed".into()),
                        );
                        stats.warnings += 1;
                        "private"
                    }
                }
            }
            FtpPasswordField::FlashFxpHex(hex_pw) => {
                attributes.insert("has_saved_password".into(), Value::Bool(true));
                attributes.insert(
                    "decryption_method".into(),
                    Value::String("flashfxp_xor_rolling".into()),
                );
                attributes.insert("decryption_authenticated".into(), Value::Bool(false));
                match decrypt_flashfxp_pass(hex_pw.as_str()) {
                    Ok(plain) => {
                        attributes
                            .insert("decryption_status".into(), Value::String("decrypted".into()));
                        attributes.insert(
                            "password".into(),
                            Value::String(plain.as_str().to_owned()),
                        );
                        attributes.insert("secret_fields".into(), json!(["password"]));
                        stats.recovered += 1;
                        "secret"
                    }
                    Err(()) => {
                        attributes.insert(
                            "decryption_status".into(),
                            Value::String("decryption_failed".into()),
                        );
                        stats.warnings += 1;
                        "private"
                    }
                }
            }
            FtpPasswordField::Plaintext(plain) => {
                attributes.insert("has_saved_password".into(), Value::Bool(true));
                if plain.chars().count() > MAX_SECRET_CHARS
                    || plain.chars().any(char::is_control)
                {
                    attributes.insert(
                        "decryption_status".into(),
                        Value::String("decryption_failed".into()),
                    );
                    stats.warnings += 1;
                    "private"
                } else {
                    attributes
                        .insert("decryption_status".into(), Value::String("plaintext".into()));
                    attributes.insert("decryption_method".into(), Value::String("plaintext".into()));
                    attributes.insert("decryption_authenticated".into(), Value::Bool(false));
                    attributes.insert("password".into(), Value::String(plain.as_str().to_owned()));
                    attributes.insert("secret_fields".into(), json!(["password"]));
                    stats.recovered += 1;
                    "secret"
                }
            }
            FtpPasswordField::SmartFtpDpapiHex(hex_blob) => {
                attributes.insert("has_saved_password".into(), Value::Bool(true));
                let Ok(blob) = hex::decode(hex_blob.as_str()).map(Zeroizing::new) else {
                    attributes.insert(
                        "decryption_status".into(),
                        Value::String("decryption_failed".into()),
                    );
                    stats.warnings += 1;
                    return emit_one_session(attributes, provenance, "private", sink, stats);
                };
                match decrypt_dpapi_secret(&blob, config, masterkeys, cancelled, true)? {
                    DpapiSecretOutcome::Decrypted { guid, secret } => {
                        attributes.insert("master_key_guid".into(), Value::String(guid));
                        attributes
                            .insert("decryption_status".into(), Value::String("decrypted".into()));
                        attributes.insert(
                            "decryption_method".into(),
                            Value::String("windows_dpapi".into()),
                        );
                        attributes.insert("decryption_authenticated".into(), Value::Bool(true));
                        attributes
                            .insert("password".into(), Value::String(secret.as_str().to_owned()));
                        attributes.insert("secret_fields".into(), json!(["password"]));
                        stats.recovered += 1;
                        "secret"
                    }
                    DpapiSecretOutcome::Locked { guid } => {
                        attributes.insert("master_key_guid".into(), Value::String(guid));
                        attributes.insert("decryption_status".into(), Value::String("locked".into()));
                        "private"
                    }
                    DpapiSecretOutcome::Failed { guid } => {
                        attributes.insert("master_key_guid".into(), opt_str(guid.as_deref()));
                        attributes.insert(
                            "decryption_status".into(),
                            Value::String("decryption_failed".into()),
                        );
                        stats.warnings += 1;
                        "private"
                    }
                }
            }
        };

        emit_one_session(attributes, provenance, sensitivity, sink, stats)?;
    }
    Ok(())
}

fn emit_one_session(
    attributes: Map<String, Value>,
    provenance: &Provenance,
    sensitivity: &str,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    sink.artifact(Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: sensitivity.into(),
    })?;
    stats.artifacts += 1;
    Ok(())
}

enum DpapiSecretOutcome {
    Decrypted {
        guid: String,
        secret: Zeroizing<String>,
    },
    Locked {
        guid: String,
    },
    Failed {
        guid: Option<String>,
    },
}

fn decrypt_dpapi_secret(
    blob: &[u8],
    config: &RecoveryConfig,
    masterkeys: &mut MasterKeyStore,
    cancelled: &AtomicBool,
    allow_utf16le: bool,
) -> Result<DpapiSecretOutcome, PluginError> {
    let Ok(blob_meta) = parse_classic_dpapi_blob_metadata(blob) else {
        return Ok(DpapiSecretOutcome::Failed { guid: None });
    };
    let guid = blob_meta.masterkey_guid;

    if !config.has_dpapi_unlock_material() {
        return Ok(DpapiSecretOutcome::Locked { guid });
    }

    match masterkeys.resolve(&guid, config, cancelled)? {
        MasterKeyResolution::Missing => Ok(DpapiSecretOutcome::Locked { guid }),
        MasterKeyResolution::Locked => Ok(DpapiSecretOutcome::Failed { guid: Some(guid) }),
        MasterKeyResolution::Decrypted { key } => match decrypt_classic_dpapi_blob(blob, key, None) {
            Ok(raw_plaintext) => {
                if let Some(secret) = decode_dpapi_plaintext(&raw_plaintext, allow_utf16le) {
                    Ok(DpapiSecretOutcome::Decrypted { guid, secret })
                } else {
                    Ok(DpapiSecretOutcome::Failed { guid: Some(guid) })
                }
            }
            Err(_) => Ok(DpapiSecretOutcome::Failed { guid: Some(guid) }),
        },
    }
}

fn decode_dpapi_plaintext(bytes: &[u8], allow_utf16le: bool) -> Option<Zeroizing<String>> {
    // Subversion wincrypt stores UTF-8 bytes (with optional trailing NUL).
    let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if !trimmed.contains(&0)
        && let Ok(s) = std::str::from_utf8(trimmed)
        && s.chars().count() <= MAX_SECRET_CHARS
        && !s.chars().any(char::is_control)
    {
        return Some(Zeroizing::new(s.to_owned()));
    }

    // Optional UTF-16LE fallback for Windows clients like SmartFTP.
    if allow_utf16le && bytes.len().is_multiple_of(2) && bytes.len() <= MAX_SECRET_CHARS * 4 + 2 {
        let mut units = Zeroizing::new(
            bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<u16>>(),
        );
        if units.last() == Some(&0) {
            units.pop();
        }
        if let Ok(s) = String::from_utf16(&units)
            && s.chars().count() <= MAX_SECRET_CHARS
            && !s.chars().any(char::is_control)
        {
            return Some(Zeroizing::new(s));
        }
    }

    None
}

fn build_subversion_artifact(
    auth: &subversion::SvnSimpleAuth,
    config: &RecoveryConfig,
    masterkeys: &mut MasterKeyStore,
    provenance: &Provenance,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
) -> Result<Artifact, PluginError> {
    let passtype_lower = auth
        .passtype
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let credential_kind = match passtype_lower.as_str() {
        "simple" => "svn_simple_plaintext",
        "wincrypt" => "svn_simple_wincrypt",
        "" => "svn_simple",
        _ => "svn_simple_external",
    };

    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String("Subversion".into()));
    attributes.insert(
        "credential_kind".into(),
        Value::String(credential_kind.into()),
    );
    attributes.insert("target_url".into(), opt_str(auth.realmstring.as_deref()));
    attributes.insert("username".into(), opt_str(auth.username.as_deref()));
    attributes.insert("passtype".into(), opt_str(auth.passtype.as_deref()));

    let sensitivity = match (&auth.password, passtype_lower.as_str()) {
        (None, _) => {
            attributes.insert("master_key_guid".into(), Value::Null);
            attributes.insert(
                "decryption_status".into(),
                Value::String("no_password".into()),
            );
            "private"
        }
        (Some(pw), "simple" | "") => {
            attributes.insert("master_key_guid".into(), Value::Null);
            if pw.chars().count() > MAX_SECRET_CHARS || pw.chars().any(char::is_control) {
                attributes.insert(
                    "decryption_status".into(),
                    Value::String("decryption_failed".into()),
                );
                stats.warnings += 1;
                "private"
            } else {
                attributes.insert("decryption_status".into(), Value::String("plaintext".into()));
                attributes.insert("decryption_method".into(), Value::String("plaintext".into()));
                attributes.insert("decryption_authenticated".into(), Value::Bool(false));
                attributes.insert("secret".into(), Value::String(pw.as_str().to_owned()));
                attributes.insert("secret_fields".into(), json!(["secret"]));
                stats.recovered += 1;
                "secret"
            }
        }
        (Some(b64_blob), "wincrypt") => {
            let Some(blob) = decode_dpapi_base64(b64_blob.as_str()) else {
                attributes.insert("master_key_guid".into(), Value::Null);
                attributes.insert(
                    "decryption_status".into(),
                    Value::String("decryption_failed".into()),
                );
                stats.warnings += 1;
                return Ok(Artifact {
                    artifact_type: "app.credential".into(),
                    category: "credential-access".into(),
                    timestamp: None,
                    attributes,
                    provenance: provenance.clone(),
                    sensitivity: "private".into(),
                });
            };
            match decrypt_dpapi_secret(&blob, config, masterkeys, cancelled, false)? {
                DpapiSecretOutcome::Decrypted { guid, secret } => {
                    attributes.insert("master_key_guid".into(), Value::String(guid));
                    attributes.insert("decryption_status".into(), Value::String("decrypted".into()));
                    attributes.insert(
                        "decryption_method".into(),
                        Value::String("windows_dpapi".into()),
                    );
                    attributes.insert("decryption_authenticated".into(), Value::Bool(true));
                    attributes.insert("secret".into(), Value::String(secret.as_str().to_owned()));
                    attributes.insert("secret_fields".into(), json!(["secret"]));
                    stats.recovered += 1;
                    "secret"
                }
                DpapiSecretOutcome::Locked { guid } => {
                    attributes.insert("master_key_guid".into(), Value::String(guid));
                    attributes.insert("decryption_status".into(), Value::String("locked".into()));
                    "private"
                }
                DpapiSecretOutcome::Failed { guid } => {
                    attributes.insert("master_key_guid".into(), opt_str(guid.as_deref()));
                    attributes.insert(
                        "decryption_status".into(),
                        Value::String("decryption_failed".into()),
                    );
                    stats.warnings += 1;
                    "private"
                }
            }
        }
        (Some(_), _) => {
            attributes.insert("master_key_guid".into(), Value::Null);
            attributes.insert("decryption_status".into(), Value::String("locked".into()));
            "private"
        }
    };

    Ok(Artifact {
        artifact_type: "app.credential".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: sensitivity.into(),
    })
}

fn decode_dpapi_base64(encoded: &str) -> Option<Zeroizing<Vec<u8>>> {
    if encoded.len() > MAX_DPAPI_B64_BYTES {
        return None;
    }
    let cleaned = Zeroizing::new(
        encoded
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    if cleaned.is_empty() {
        return None;
    }
    BASE64.decode(cleaned.as_bytes()).ok().map(Zeroizing::new)
}

fn decode_text(bytes: &[u8]) -> Result<Zeroizing<String>, PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if !rest.len().is_multiple_of(2) {
            return Err(PluginError::Malformed);
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16(&units).map_err(|_| PluginError::Malformed)?;
        return Ok(Zeroizing::new(s));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        if !rest.len().is_multiple_of(2) {
            return Err(PluginError::Malformed);
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16(&units).map_err(|_| PluginError::Malformed)?;
        return Ok(Zeroizing::new(s));
    }
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let s = std::str::from_utf8(stripped)
        .map_err(|_| PluginError::Malformed)?
        .to_owned();
    Ok(Zeroizing::new(s))
}

fn file_stem_from_source(source: &str) -> Option<String> {
    let basename = source.rsplit(['/', '\\']).next()?;
    let stem = basename
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(basename)
        .trim();
    (!stem.is_empty()).then(|| stem.to_owned())
}

fn map_royalts_error(err: RoyalTsError) -> PluginError {
    match err {
        RoyalTsError::Malformed => PluginError::Malformed,
        RoyalTsError::KdfLimit => PluginError::KdfLimit,
        RoyalTsError::Cancelled => PluginError::Cancelled,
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
        validate_path_no_traversal(s)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.display().to_string();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    validate_path_no_traversal(&fallback)?;
    Ok(fallback)
}

fn validate_path_no_traversal(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    if path
        .split(['/', '\\'])
        .any(|part| part == "." || part == "..")
    {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

fn split_normalized_parts(path: &str) -> Result<Vec<&str>, PluginError> {
    validate_path_no_traversal(path)?;
    Ok(path.split(['/', '\\']).filter(|p| !p.is_empty()).collect())
}

fn extract_windows_user(path: &str) -> Result<Option<String>, PluginError> {
    let parts = split_normalized_parts(path)?;
    let Some(idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Users")) else {
        return Ok(None);
    };
    let Some(user) = parts.get(idx + 1) else {
        return Err(PluginError::InvalidContext);
    };
    if user.is_empty() || user.len() > 256 {
        return Err(PluginError::InvalidContext);
    }
    Ok(Some(user.to_ascii_lowercase()))
}

struct MasterKeyPathContext {
    user: Option<String>,
    sid: String,
    guid: String,
}

fn masterkey_context(path: &str) -> Result<Option<MasterKeyPathContext>, PluginError> {
    let parts = split_normalized_parts(path)?;
    let Some(protect_idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Protect")) else {
        return Ok(None);
    };
    if protect_idx == 0 || !parts[protect_idx - 1].eq_ignore_ascii_case("Microsoft") {
        return Ok(None);
    }
    let Some(sid) = parts.get(protect_idx + 1) else {
        return Ok(None);
    };
    if !valid_sid(sid) {
        return Ok(None);
    }
    let Some(first_after_sid) = parts.get(protect_idx + 2) else {
        return Ok(None);
    };
    let guid_segment = match parts.get(protect_idx + 3) {
        None => *first_after_sid,
        Some(second) => {
            if !first_after_sid.eq_ignore_ascii_case("User") || parts.len() != protect_idx + 4 {
                return Ok(None);
            }
            *second
        }
    };
    let Some(guid) = normalize_guid(guid_segment) else {
        return Ok(None);
    };

    let user = if let Some(users_idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Users")) {
        let Some(u) = parts.get(users_idx + 1) else {
            return Err(PluginError::InvalidContext);
        };
        if u.is_empty() || u.len() > 256 {
            return Err(PluginError::InvalidContext);
        }
        if protect_idx != users_idx + 5
            || !parts[users_idx + 2].eq_ignore_ascii_case("AppData")
            || !parts[users_idx + 3].eq_ignore_ascii_case("Roaming")
            || !parts[users_idx + 4].eq_ignore_ascii_case("Microsoft")
        {
            return Ok(None);
        }
        Some(u.to_ascii_lowercase())
    } else {
        None
    };

    Ok(Some(MasterKeyPathContext {
        user,
        sid: (*sid).to_owned(),
        guid,
    }))
}

fn companion_source_path<'a>(
    value: &'a Value,
    staged: &Path,
    index: usize,
) -> Result<&'a str, PluginError> {
    match value {
        Value::Object(map) => {
            let basename = staged
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(PluginError::InvalidContext)?;
            let mut matches = map
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(basename));
            let path = matches
                .next()
                .and_then(|(_, v)| v.as_str())
                .ok_or(PluginError::InvalidContext)?;
            if matches.next().is_some() {
                return Err(PluginError::InvalidContext);
            }
            Ok(path)
        }
        Value::Array(arr) => arr
            .get(index)
            .and_then(Value::as_str)
            .ok_or(PluginError::InvalidContext),
        _ => Err(PluginError::InvalidContext),
    }
}

fn valid_sid(s: &str) -> bool {
    let mut parts = s.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let mut count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 3
}

fn normalize_guid(v: &str) -> Option<String> {
    let v = v.trim_matches(['{', '}']);
    let mut groups = v.split('-');
    for expected_len in [8usize, 4, 4, 4, 12] {
        let group = groups.next()?;
        if group.len() != expected_len || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    groups.next().is_none().then(|| v.to_ascii_lowercase())
}
