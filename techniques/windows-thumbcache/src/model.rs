use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.postmortem.windows.thumbcache";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const HARD_MAX_ENTRIES: u64 = 4_000_000;
pub const HARD_MAX_IDENTIFIER_BYTES: u64 = 1024 * 1024;
pub const HARD_MAX_THUMBNAIL_BYTES: u64 = 256 * 1024 * 1024;
pub const HARD_MAX_DIMENSION: u32 = 1_000_000;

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
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_object_id: Option<Value>,
    pub parser: String,
    pub parser_version: String,
    pub format: String,
    pub schema_version: String,
    pub locator: String,
    pub byte_offset: u64,
    pub byte_length: u64,
    pub identifier_byte_offset: u64,
    pub identifier_byte_length: u64,
    pub data_byte_offset: u64,
    pub data_byte_length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_entries: u64,
    pub max_identifier_bytes: u64,
    pub max_thumbnail_bytes: u64,
    pub max_dimension: u32,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: 1024 * 1024 * 1024,
            max_entries: 1_000_000,
            max_identifier_bytes: 64 * 1024,
            max_thumbnail_bytes: 64 * 1024 * 1024,
            max_dimension: 65_535,
            progress_interval: 1_000,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded_u64(value, 24, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(value) = value.get("maxEntries") {
            config.max_entries = bounded_u64(value, 1, HARD_MAX_ENTRIES, "maxEntries")?;
        }
        if let Some(value) = value.get("maxIdentifierBytes") {
            config.max_identifier_bytes = bounded_u64(
                value,
                2,
                HARD_MAX_IDENTIFIER_BYTES,
                "maxIdentifierBytes",
            )?;
        }
        if let Some(value) = value.get("maxThumbnailBytes") {
            config.max_thumbnail_bytes = bounded_u64(
                value,
                64,
                HARD_MAX_THUMBNAIL_BYTES,
                "maxThumbnailBytes",
            )?;
        }
        if let Some(value) = value.get("maxDimension") {
            config.max_dimension =
                bounded_u64(value, 1, HARD_MAX_DIMENSION as u64, "maxDimension")? as u32;
        }
        if let Some(value) = value.get("progressInterval") {
            config.progress_interval =
                bounded_u64(value, 1, 100_000, "progressInterval")?;
        }
        Ok(config)
    }
}

fn bounded_u64(value: &Value, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
    let value = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(minimum..=maximum).contains(&value) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(value)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub bytes_read: u64,
    pub thumbnail_bytes_hashed: u64,
    pub valid_rasters: u64,
    pub empty_entries: u64,
    pub artifact_types: BTreeMap<String, u64>,
    pub media_types: BTreeMap<String, u64>,
    pub cancelled: bool,
}

impl ParseStats {
    pub fn record_artifact(&mut self, artifact_type: &str) {
        self.artifacts += 1;
        *self
            .artifact_types
            .entry(artifact_type.to_owned())
            .or_default() += 1;
    }

    pub fn record_media(&mut self, media_type: &str) {
        *self.media_types.entry(media_type.to_owned()).or_default() += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("thumbnail-cache entry count exceeds configured limit ({0})")]
    EntryLimit(u64),
    #[error("malformed Windows thumbnail cache: {0}")]
    Malformed(String),
    #[error("unsupported Windows thumbnail-cache format: {0}")]
    UnsupportedFormat(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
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
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::EntryLimit(_) => "ENTRY_LIMIT",
            Self::Malformed(_) => "MALFORMED_THUMBCACHE",
            Self::UnsupportedFormat(_) => "UNSUPPORTED_THUMBCACHE_FORMAT",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}

pub fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}
