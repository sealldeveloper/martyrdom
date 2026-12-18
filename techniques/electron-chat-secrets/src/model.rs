use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.chat.electron-secrets";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_SECRET_BYTES: usize = 1024 * 1024;
pub const MAX_CONFIG_BYTES: u64 = (i64::MAX - 1) as u64;

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Value,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub bytes_read: u64,
    pub records_seen: u64,
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ElectronPlatform {
    #[default]
    Auto,
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_total_bytes: u64,
    pub max_artifacts: u64,
    pub max_records: u64,
    pub max_secret_bytes: usize,
    pub max_value_bytes: usize,
    pub max_collected_bytes: usize,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_total_bytes: HARD_MAX_TOTAL_BYTES,
            max_artifacts: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_secret_bytes: HARD_MAX_SECRET_BYTES,
            max_value_bytes: HARD_MAX_SECRET_BYTES,
            max_collected_bytes: (isize::MAX - 1) as usize,
            progress_interval: 1_000,
        }
    }
}

#[derive(Default)]
pub struct RunSecrets {
    pub decrypt: bool,
    pub platform: ElectronPlatform,
    pub safe_storage_password: Zeroizing<String>,
    pub linux_keyring_password: Zeroizing<String>,
    pub master_key: Zeroizing<Vec<u8>>,
    pub dpapi_password: Zeroizing<String>,
    pub dpapi_nt_hash: Zeroizing<Vec<u8>>,
    pub dpapi_prekey: Zeroizing<Vec<u8>>,
    pub dpapi_system_machine_key: Zeroizing<Vec<u8>>,
    pub dpapi_system_user_key: Zeroizing<Vec<u8>>,
    pub output_directory: Option<PathBuf>,
}

impl RunSecrets {
    pub fn safe_storage_password(&self) -> Option<&str> {
        (!self.safe_storage_password.is_empty()).then_some(self.safe_storage_password.as_str())
    }

    pub(crate) fn linux_keyring(&self) -> crate::linux_keyring::ElectronLinuxKeyringConfig<'_> {
        crate::linux_keyring::ElectronLinuxKeyringConfig {
            password: (!self.linux_keyring_password.is_empty())
                .then_some(self.linux_keyring_password.as_str()),
        }
    }

    pub fn master_key(&self) -> Option<&[u8]> {
        (!self.master_key.is_empty()).then_some(self.master_key.as_slice())
    }

    pub(crate) fn dpapi(&self) -> crate::dpapi::ElectronDpapiConfig<'_> {
        crate::dpapi::ElectronDpapiConfig {
            password: (!self.dpapi_password.is_empty()).then_some(self.dpapi_password.as_str()),
            nt_hash: fixed_slice(&self.dpapi_nt_hash),
            prekey: fixed_slice(&self.dpapi_prekey),
            system_machine_key: fixed_slice(&self.dpapi_system_machine_key),
            system_user_key: fixed_slice(&self.dpapi_system_user_key),
        }
    }
}

fn fixed_slice<const N: usize>(value: &[u8]) -> Option<&[u8; N]> {
    (!value.is_empty()).then(|| value.try_into().expect("validated fixed-length secret"))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("invalid worker configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("input set exceeds configured byte limit ({actual} > {limit})")]
    InputSetTooLarge { actual: u64, limit: u64 },
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("unsafe companion set: {0}")]
    UnsafeCompanions(String),
    #[error("corrupt or unsupported SQLite database")]
    CorruptDatabase,
    #[error("corrupt or unsupported LevelDB input: {0}")]
    CorruptLevelDb(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite operation failed")]
    Sqlite,
    #[error("JSON input was malformed")]
    Json,
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::InputSetTooLarge { .. } => "INPUT_SET_TOO_LARGE",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::UnsafeCompanions(_) => "UNSAFE_COMPANIONS",
            Self::CorruptDatabase => "CORRUPT_DATABASE",
            Self::CorruptLevelDb(_) => "CORRUPT_LEVELDB",
            Self::Io(_) => "IO_ERROR",
            Self::Sqlite => "SQLITE_ERROR",
            Self::Json => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}

pub trait ArtifactSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, input_id: &str, file: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _input_id: &str,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<(String, Artifact)>,
    pub derived_files: Vec<(String, DerivedFile)>,
    pub warnings: Vec<(String, Warning)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push((input_id.to_owned(), artifact));
        Ok(())
    }

    fn derived_file(&mut self, input_id: &str, file: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push((input_id.to_owned(), file));
        Ok(())
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push((input_id.to_owned(), warning));
        Ok(())
    }
}
