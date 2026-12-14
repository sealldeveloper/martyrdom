use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.android.adb-backup-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub const HARD_MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024 * 1024;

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
    #[serde(skip_serializing_if = "Option::is_none")]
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
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

pub struct RecoveryConfig {
    pub(crate) password: Option<Zeroizing<String>>,
    pub output_directory: PathBuf,
    pub output_name: Option<String>,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub max_pbkdf_rounds: u32,
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let object = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "password",
            "outputDirectory",
            "outputName",
            "maxInputBytes",
            "maxOutputBytes",
            "maxPbkdfRounds",
        ];
        if object.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let password = object
            .get("password")
            .map(|value| {
                value
                    .as_str()
                    .filter(|text| !text.is_empty() && text.len() <= 1024 && !text.contains('\0'))
                    .map(|text| Zeroizing::new(text.to_owned()))
                    .ok_or(PluginError::InvalidConfig)
            })
            .transpose()?;
        let output_directory = object
            .get("outputDirectory")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(PathBuf::from)
            .ok_or(PluginError::InvalidConfig)?;
        let output_name = object
            .get("outputName")
            .map(|value| {
                value
                    .as_str()
                    .filter(|text| !text.is_empty() && text.len() <= 255)
                    .map(str::to_owned)
                    .ok_or(PluginError::InvalidConfig)
            })
            .transpose()?;
        Ok(Self {
            password,
            output_directory,
            output_name,
            max_input_bytes: numeric_limit(
                object.get("maxInputBytes"),
                8,
                HARD_MAX_INPUT_BYTES,
                4 * 1024 * 1024 * 1024,
            )?,
            max_output_bytes: numeric_limit(
                object.get("maxOutputBytes"),
                512,
                HARD_MAX_OUTPUT_BYTES,
                8 * 1024 * 1024 * 1024,
            )?,
            max_pbkdf_rounds: numeric_limit(object.get("maxPbkdfRounds"), 1, 10_000_000, 1_000_000)?
                as u32,
        })
    }
}

fn numeric_limit(
    value: Option<&Value>,
    minimum: u64,
    maximum: u64,
    default: u64,
) -> Result<u64, PluginError> {
    let number = match value {
        Some(value) => value.as_u64().ok_or(PluginError::InvalidConfig)?,
        None => default,
    };
    if !(minimum..=maximum).contains(&number) {
        return Err(PluginError::InvalidConfig);
    }
    Ok(number)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct RecoveryStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral Android backup recovery configuration")]
    InvalidConfig,
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("Android backup is locked; supply the backup password for this run")]
    BackupLocked,
    #[error("Android backup password or integrity check is incorrect")]
    AuthenticationFailed,
    #[error("Android backup container is malformed or unsupported")]
    InvalidBackup,
    #[error("input exceeds configured byte limit")]
    InputTooLarge,
    #[error("recovered TAR exceeds configured byte limit")]
    OutputTooLarge,
    #[error("controlled output directory is invalid: {0}")]
    InvalidOutputDirectory(String),
    #[error("protocol output byte limit reached")]
    ProtocolOutputLimit,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::BackupLocked => "BACKUP_LOCKED",
            Self::AuthenticationFailed => "AUTHENTICATION_FAILED",
            Self::InvalidBackup => "INVALID_BACKUP",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::OutputTooLarge => "OUTPUT_TOO_LARGE",
            Self::InvalidOutputDirectory(_) => "INVALID_OUTPUT_DIRECTORY",
            Self::ProtocolOutputLimit => "PROTOCOL_OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool {
        matches!(self, Self::BackupLocked | Self::AuthenticationFailed)
    }
}
