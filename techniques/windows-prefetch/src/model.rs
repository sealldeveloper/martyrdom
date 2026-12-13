use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.postmortem.windows.prefetch";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const HARD_MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
pub const HARD_MAX_REFERENCED_PATHS: usize = 250_000;
pub const HARD_MAX_VOLUMES: usize = 1_024;
pub const HARD_MAX_DIRECTORY_STRINGS: usize = 250_000;
pub const HARD_MAX_STRING_BYTES: usize = 1024 * 1024;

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
    pub locator: String,
    pub schema_version: String,
    pub byte_offset: u64,
    pub byte_length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_decompressed_bytes: u64,
    pub max_referenced_paths: usize,
    pub max_volumes: usize,
    pub max_directory_strings: usize,
    pub max_string_bytes: usize,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_decompressed_bytes: 64 * 1024 * 1024,
            max_referenced_paths: 50_000,
            max_volumes: 128,
            max_directory_strings: 50_000,
            max_string_bytes: 64 * 1024,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded_u64(value, 84, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(value) = value.get("maxDecompressedBytes") {
            config.max_decompressed_bytes = bounded_u64(
                value,
                84,
                HARD_MAX_DECOMPRESSED_BYTES,
                "maxDecompressedBytes",
            )?;
        }
        if let Some(value) = value.get("maxReferencedPaths") {
            config.max_referenced_paths = bounded_u64(
                value,
                1,
                HARD_MAX_REFERENCED_PATHS as u64,
                "maxReferencedPaths",
            )? as usize;
        }
        if let Some(value) = value.get("maxVolumes") {
            config.max_volumes =
                bounded_u64(value, 1, HARD_MAX_VOLUMES as u64, "maxVolumes")? as usize;
        }
        if let Some(value) = value.get("maxDirectoryStrings") {
            config.max_directory_strings = bounded_u64(
                value,
                1,
                HARD_MAX_DIRECTORY_STRINGS as u64,
                "maxDirectoryStrings",
            )? as usize;
        }
        if let Some(value) = value.get("maxStringBytes") {
            config.max_string_bytes = bounded_u64(
                value,
                2,
                HARD_MAX_STRING_BYTES as u64,
                "maxStringBytes",
            )? as usize;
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
    pub artifact_types: BTreeMap<String, u64>,
    pub cancelled: bool,
}

impl ParseStats {
    pub fn record(&mut self, artifact_type: &str) {
        self.artifacts += 1;
        *self
            .artifact_types
            .entry(artifact_type.to_owned())
            .or_default() += 1;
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
    #[error("decompressed input exceeds configured byte limit ({actual} > {limit})")]
    DecompressedTooLarge { actual: u64, limit: u64 },
    #[error("malformed Prefetch evidence: {0}")]
    Malformed(String),
    #[error("unsupported Prefetch format: {0}")]
    UnsupportedFormat(String),
    #[error("MAM decompression failed: {0}")]
    Compression(String),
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
            Self::DecompressedTooLarge { .. } => "DECOMPRESSED_INPUT_TOO_LARGE",
            Self::Malformed(_) => "MALFORMED_PREFETCH",
            Self::UnsupportedFormat(_) => "UNSUPPORTED_PREFETCH_FORMAT",
            Self::Compression(_) => "MAM_DECOMPRESSION_FAILED",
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
