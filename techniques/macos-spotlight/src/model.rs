use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.macos.spotlight";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HEADER_SIZE: usize = 4096;
pub const BLOCK_HEADER_SIZE: usize = 32;

pub const DEFAULT_MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
pub const HARD_MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSED_BLOCK_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_DECOMPRESSED_BLOCK_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 100_000;
pub const HARD_MAX_RECORDS: usize = 100_000;
pub const DEFAULT_MAX_EXTRA_PROPERTIES: usize = 64;
pub const HARD_MAX_EXTRA_PROPERTIES: usize = 128;
pub const MAX_PATH_DEPTH: usize = 128;
pub const MAX_STRING_BYTES: usize = 4096;
pub const MAX_ARRAY_ITEMS: usize = 64;
pub const MAX_PROTOCOL_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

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
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    pub block_offset: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct SpotlightConfig {
    pub max_input_bytes: u64,
    pub max_decompressed_block_bytes: usize,
    pub max_records: usize,
    pub max_extra_properties: usize,
}

impl Default for SpotlightConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_decompressed_block_bytes: DEFAULT_MAX_DECOMPRESSED_BLOCK_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
            max_extra_properties: DEFAULT_MAX_EXTRA_PROPERTIES,
        }
    }
}

impl SpotlightConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if value.is_null() {
            return Ok(config);
        }
        let object = value
            .as_object()
            .ok_or_else(|| PluginError::InvalidConfig("config must be a JSON object".into()))?;
        const ALLOWED: &[&str] = &[
            "maxInputBytes",
            "maxDecompressedBlockBytes",
            "maxRecords",
            "maxExtraProperties",
        ];
        for key in object.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(PluginError::InvalidConfig(
                    "unsupported config key in start.config".into(),
                ));
            }
        }
        if let Some(v) = object.get("maxInputBytes") {
            config.max_input_bytes =
                bounded_u64(v, HEADER_SIZE as u64, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = object.get("maxDecompressedBlockBytes") {
            config.max_decompressed_block_bytes = bounded_u64(
                v,
                4096,
                HARD_MAX_DECOMPRESSED_BLOCK_BYTES as u64,
                "maxDecompressedBlockBytes",
            )? as usize;
        }
        if let Some(v) = object.get("maxRecords") {
            config.max_records =
                bounded_u64(v, 1, HARD_MAX_RECORDS as u64, "maxRecords")? as usize;
        }
        if let Some(v) = object.get("maxExtraProperties") {
            config.max_extra_properties = bounded_u64(
                v,
                0,
                HARD_MAX_EXTRA_PROPERTIES as u64,
                "maxExtraProperties",
            )? as usize;
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        if !(HEADER_SIZE as u64..=HARD_MAX_INPUT_BYTES).contains(&self.max_input_bytes) {
            return Err(PluginError::InvalidConfig(format!(
                "maxInputBytes must be between {HEADER_SIZE} and {HARD_MAX_INPUT_BYTES}"
            )));
        }
        if !(4096..=HARD_MAX_DECOMPRESSED_BLOCK_BYTES).contains(&self.max_decompressed_block_bytes)
        {
            return Err(PluginError::InvalidConfig(format!(
                "maxDecompressedBlockBytes must be between 4096 and {HARD_MAX_DECOMPRESSED_BLOCK_BYTES}"
            )));
        }
        if !(1..=HARD_MAX_RECORDS).contains(&self.max_records) {
            return Err(PluginError::InvalidConfig(format!(
                "maxRecords must be between 1 and {HARD_MAX_RECORDS}"
            )));
        }
        if self.max_extra_properties > HARD_MAX_EXTRA_PROPERTIES {
            return Err(PluginError::InvalidConfig(format!(
                "maxExtraProperties must be <= {HARD_MAX_EXTRA_PROPERTIES}"
            )));
        }
        Ok(())
    }
}

fn bounded_u64(value: &Value, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
    let parsed = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(minimum..=maximum).contains(&parsed) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(parsed)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub blocks_parsed: u64,
    pub metadata_blocks: u64,
    pub skipped_blocks: u64,
    pub records_decoded: u64,
    pub properties_defined: u64,
    pub bytes_read: u64,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("malformed macOS Spotlight store.db: {0}")]
    Malformed(String),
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
            Self::Malformed(_) => "MALFORMED_SPOTLIGHT_STORE",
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
        .map(|s| s.replace('\\', "/"))
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

/// Truncate a UTF-8 string cleanly at a valid scalar boundary without panicking.
pub fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}
