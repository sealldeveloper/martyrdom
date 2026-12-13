use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::database::SignatureCatalog;

pub const PLUGIN_ID: &str = "org.postmortem.file.type";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_MAX_READ_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_READ_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_READ_CHUNK_BYTES: usize = 64 * 1024;
pub const HARD_MAX_READ_CHUNK_BYTES: usize = 256 * 1024;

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
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    pub parser: String,
    pub parser_version: String,
    pub signature_database: String,
    pub signature_database_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub byte_ranges: Vec<ByteRange>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ByteRange {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ParseConfig {
    pub max_read_bytes: usize,
    pub read_chunk_bytes: usize,
    pub progress_interval_bytes: usize,
    pub signatures: SignatureCatalog,
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let max_read_bytes = bounded_usize(
            value.get("maxReadBytes"),
            DEFAULT_MAX_READ_BYTES,
            512,
            HARD_MAX_READ_BYTES,
            "maxReadBytes",
        )?;
        let read_chunk_bytes = bounded_usize(
            value.get("readChunkBytes"),
            DEFAULT_READ_CHUNK_BYTES,
            512,
            HARD_MAX_READ_CHUNK_BYTES.min(max_read_bytes),
            "readChunkBytes",
        )?;
        let progress_interval_bytes = bounded_usize(
            value.get("progressIntervalBytes"),
            256 * 1024,
            512,
            HARD_MAX_READ_BYTES,
            "progressIntervalBytes",
        )?;
        let signatures = SignatureCatalog::built_in()?.with_custom_from_config(value)?;
        let custom_required = signatures.custom_required_prefix_bytes();
        if custom_required > max_read_bytes {
            return Err(PluginError::InvalidConfig(format!(
                "custom signature requires {custom_required} prefix bytes but maxReadBytes is {max_read_bytes}"
            )));
        }
        Ok(Self {
            max_read_bytes,
            read_chunk_bytes,
            progress_interval_bytes,
            signatures,
        })
    }
}

fn bounded_usize(
    value: Option<&Value>,
    default: usize,
    minimum: usize,
    maximum: usize,
    name: &str,
) -> Result<usize, PluginError> {
    let Some(value) = value else {
        return Ok(default.clamp(minimum, maximum));
    };
    let number = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    let number = usize::try_from(number)
        .map_err(|_| PluginError::InvalidConfig(format!("{name} is too large")))?;
    if !(minimum..=maximum).contains(&number) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(number)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub detected_types: BTreeMap<String, u64>,
}

impl ParseStats {
    pub(crate) fn record_type(&mut self, mime_type: &str) {
        self.artifacts += 1;
        *self.detected_types.entry(mime_type.to_owned()).or_insert(0) += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid embedded signature database: {0}")]
    SignatureDatabase(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::SignatureDatabase(_) => "SIGNATURE_DATABASE_ERROR",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::Protocol(_) | Self::InvalidConfig(_) | Self::SignatureDatabase(_)
        )
    }
}
