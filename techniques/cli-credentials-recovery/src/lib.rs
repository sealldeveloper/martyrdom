//! Opt-in offline recovery of cloud, developer CLI, and MobaXterm credentials and sessions.
//!
//! Supported formats:
//! - Azure CLI / MSAL token caches (`msal_token_cache.bin` DPAPI or plaintext JSON, `msal_token_cache.json`)
//! - AWS CLI (`~/.aws/credentials`, `~/.aws/config`)
//! - Kubernetes (`~/.kube/config`)
//! - Git credential store (`~/.git-credentials`)
//! - MobaXterm (`MobaXterm.ini` and `NTUSER.DAT\Software\Mobatek\MobaXterm`)

pub mod aws;
pub mod git;
pub mod kube;
pub mod mobaxterm;
pub mod msal;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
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

pub const PLUGIN_ID: &str = "org.martyrdom.cloud.cli-credentials";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const MAX_MSAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_AWS_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_KUBE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_GIT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_MOBAXTERM_INI_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_HIVE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;
pub const MAX_SECRET_CONFIG_BYTES: usize = 1024;
pub const MAX_ENTRIES_PER_FILE: usize = (isize::MAX - 1) as usize;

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

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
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
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str)
    -> Result<(), PluginError>;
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

#[derive(Default)]
pub struct RecoveryConfig {
    dpapi_password: Option<Zeroizing<String>>,
    dpapi_nt_hash: Option<Zeroizing<[u8; 16]>>,
    dpapi_prekey: Option<Zeroizing<[u8; 20]>>,
    dpapi_system_machine: Option<Zeroizing<[u8; 20]>>,
    dpapi_system_user: Option<Zeroizing<[u8; 20]>>,
    mobaxterm_master_password: Option<Zeroizing<String>>,
    mobaxterm_session_p: Option<Zeroizing<String>>,
    max_input_bytes: Option<u64>,
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "dpapiPassword",
            "dpapiNtHashHex",
            "dpapiPrekeyHex",
            "dpapiSystemMachineKeyHex",
            "dpapiSystemUserKeyHex",
            "mobaxtermMasterPassword",
            "mobaxtermSessionP",
            "maxInputBytes",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let dpapi_password = parse_secret_string(obj.get("dpapiPassword"))?;
        let dpapi_nt_hash = parse_fixed_hex::<16>(obj.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let dpapi_prekey = parse_fixed_hex::<20>(obj.get("dpapiPrekeyHex"))?.map(Zeroizing::new);
        let dpapi_system_machine =
            parse_fixed_hex::<20>(obj.get("dpapiSystemMachineKeyHex"))?.map(Zeroizing::new);
        let dpapi_system_user =
            parse_fixed_hex::<20>(obj.get("dpapiSystemUserKeyHex"))?.map(Zeroizing::new);
        let mobaxterm_master_password = parse_secret_string(obj.get("mobaxtermMasterPassword"))?;
        let mobaxterm_session_p = parse_secret_string(obj.get("mobaxtermSessionP"))?;
        let max_input_bytes = match obj.get("maxInputBytes") {
            None => None,
            Some(v) => {
                let n = v
                    .as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_HIVE_BYTES)
                    .ok_or(PluginError::InvalidConfig)?;
                Some(n)
            }
        };

        Ok(Self {
            dpapi_password,
            dpapi_nt_hash,
            dpapi_prekey,
            dpapi_system_machine,
            dpapi_system_user,
            mobaxterm_master_password,
            mobaxterm_session_p,
            max_input_bytes,
        })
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

    pub fn dpapi_system_machine(&self) -> Option<&[u8; 20]> {
        self.dpapi_system_machine.as_deref()
    }

    pub fn dpapi_system_user(&self) -> Option<&[u8; 20]> {
        self.dpapi_system_user.as_deref()
    }

    pub fn has_any_dpapi_material(&self) -> bool {
        self.dpapi_password.is_some()
            || self.dpapi_nt_hash.is_some()
            || self.dpapi_prekey.is_some()
            || self.dpapi_system_machine.is_some()
            || self.dpapi_system_user.is_some()
    }

    pub fn mobaxterm_master_password(&self) -> Option<&str> {
        self.mobaxterm_master_password
            .as_deref()
            .map(String::as_str)
    }

    pub fn mobaxterm_session_p(&self) -> Option<&str> {
        self.mobaxterm_session_p.as_deref().map(String::as_str)
    }

    pub fn effective_file_limit(&self, format_default: u64) -> u64 {
        match self.max_input_bytes {
            Some(override_limit) => override_limit.min(format_default),
            None => format_default,
        }
    }

    pub fn effective_hive_limit(&self) -> u64 {
        match self.max_input_bytes {
            Some(override_limit) => override_limit.min(MAX_HIVE_BYTES),
            None => MAX_HIVE_BYTES,
        }
    }
}

fn parse_secret_string(val: Option<&Value>) -> Result<Option<Zeroizing<String>>, PluginError> {
    let Some(val) = val else {
        return Ok(None);
    };
    let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
    if s.is_empty() || s.len() > MAX_SECRET_CONFIG_BYTES || s.contains('\0') {
        return Err(PluginError::InvalidConfig);
    }
    Ok(Some(Zeroizing::new(s.to_owned())))
}

fn parse_fixed_hex<const N: usize>(val: Option<&Value>) -> Result<Option<[u8; N]>, PluginError> {
    let Some(val) = val else {
        return Ok(None);
    };
    let s = val.as_str().ok_or(PluginError::InvalidConfig)?;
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
    #[error("invalid ephemeral CLI credential recovery configuration")]
    InvalidConfig,
    #[error("untrusted or invalid input/companion context")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds bounded size limit")]
    InputLimit,
    #[error("entry count exceeds bounded limit")]
    EntryLimit,
    #[error("input is malformed or unsupported")]
    Malformed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded limit")]
    OutputLimit,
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
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::EntryLimit => "ENTRY_LIMIT",
            Self::Malformed => "MALFORMED_INPUT",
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputKind {
    MsalTokenCache,
    AwsCredentials,
    AwsConfig,
    KubeConfig,
    GitCredentials,
    MobaXtermIni,
    NtuserHive,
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
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }

    let kind = classify_input(&source, &input.staged_path)?;
    match kind {
        InputKind::MsalTokenCache => {
            msal::recover_msal_cache(input, &source, config, &cancelled, sink)
        }
        InputKind::AwsCredentials => {
            aws::recover_aws_file(input, &source, aws::AwsFileKind::Credentials, config, &cancelled, sink)
        }
        InputKind::AwsConfig => {
            aws::recover_aws_file(input, &source, aws::AwsFileKind::Config, config, &cancelled, sink)
        }
        InputKind::KubeConfig => {
            kube::recover_kubeconfig(input, &source, config, &cancelled, sink)
        }
        InputKind::GitCredentials => {
            git::recover_git_credentials(input, &source, config, &cancelled, sink)
        }
        InputKind::MobaXtermIni => {
            mobaxterm::recover_mobaxterm_ini(input, &source, config, &cancelled, sink)
        }
        InputKind::NtuserHive => {
            mobaxterm::recover_ntuser_hive(input, &source, config, &cancelled, sink)
        }
    }
}

fn classify_input(source: &str, staged_path: &Path) -> Result<InputKind, PluginError> {
    let is_regf = peek_is_regf(staged_path)?;
    let basename = extract_basename(source, staged_path);
    let lower_base = basename.to_ascii_lowercase();
    let lower_path = format!("/{}/", source.replace('\\', "/").to_ascii_lowercase());

    if is_regf {
        return Ok(InputKind::NtuserHive);
    }
    if lower_base == "ntuser.dat" {
        return Err(PluginError::Malformed);
    }
    if lower_base == "msal_token_cache.bin" || lower_base == "msal_token_cache.json" {
        return Ok(InputKind::MsalTokenCache);
    }
    if lower_base == "credentials" && lower_path.contains("/.aws/") {
        return Ok(InputKind::AwsCredentials);
    }
    if lower_base == "config" && lower_path.contains("/.aws/") {
        return Ok(InputKind::AwsConfig);
    }
    if lower_base == "config" && lower_path.contains("/.kube/") {
        return Ok(InputKind::KubeConfig);
    }
    if lower_base == ".git-credentials" {
        return Ok(InputKind::GitCredentials);
    }
    if lower_base == "mobaxterm.ini" {
        return Ok(InputKind::MobaXtermIni);
    }
    Err(PluginError::UnsupportedInput)
}

pub(crate) fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    File::open(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
}

pub(crate) fn decode_text(bytes: &[u8]) -> Result<Zeroizing<String>, PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if !rest.len().is_multiple_of(2) {
            return Err(PluginError::Malformed);
        }
        let units = Zeroizing::new(
            rest.chunks_exact(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect::<Vec<_>>(),
        );
        return Ok(Zeroizing::new(
            String::from_utf16(&units).map_err(|_| PluginError::Malformed)?,
        ));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        if !rest.len().is_multiple_of(2) {
            return Err(PluginError::Malformed);
        }
        let units = Zeroizing::new(
            rest.chunks_exact(2)
                .map(|p| u16::from_be_bytes([p[0], p[1]]))
                .collect::<Vec<_>>(),
        );
        return Ok(Zeroizing::new(
            String::from_utf16(&units).map_err(|_| PluginError::Malformed)?,
        ));
    }
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    Ok(Zeroizing::new(
        std::str::from_utf8(trimmed)
            .map_err(|_| PluginError::Malformed)?
            .to_owned(),
    ))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn hash_file_streaming(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(crate) fn make_provenance(
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
) -> Provenance {
    Provenance {
        source: source.to_owned(),
        input_id: input_id.to_owned(),
        operation: operation.to_owned(),
        parser: PLUGIN_ID.to_owned(),
        parser_version: PLUGIN_VERSION.to_owned(),
        sha256: sha256.to_owned(),
    }
}

pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

pub(crate) fn percent_decode_zeroizing(input: &str) -> Zeroizing<String> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out.to_vec()) {
        Ok(s) => Zeroizing::new(s),
        Err(_) => Zeroizing::new(input.to_owned()),
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Converts a Unix timestamp (seconds since 1970-01-01T00:00:00Z) to ISO-8601 UTC.
pub(crate) fn epoch_to_iso8601(secs: i64) -> Option<String> {
    if !(0..=4_102_444_800).contains(&secs) {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    Some(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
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

fn extract_basename(source: &str, staged_path: &Path) -> String {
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
