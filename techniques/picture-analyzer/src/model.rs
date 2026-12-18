use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.picture.analyzer";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_XMP_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_XMP_BYTES: usize = (isize::MAX - 1) as usize;
pub const DEFAULT_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;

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
    pub parser: String,
    pub parser_version: String,
    pub container_format: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub metadata_blocks: Vec<MetadataBlock>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct MetadataBlock {
    pub kind: String,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_xmp_bytes: usize,
    pub max_text_bytes: usize,
    pub progress_interval_bytes: usize,
    pub default_timezone_offset_minutes: Option<i32>,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_xmp_bytes: DEFAULT_MAX_XMP_BYTES,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            progress_interval_bytes: 4 * 1024 * 1024,
            default_timezone_offset_minutes: None,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes") {
            config.max_input_bytes =
                bounded_u64(value, 1024, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(value) = value.get("maxXmpBytes") {
            config.max_xmp_bytes = bounded_usize(value, 1024, HARD_MAX_XMP_BYTES, "maxXmpBytes")?;
        }
        if let Some(value) = value.get("maxTextBytes") {
            config.max_text_bytes = bounded_usize(value, 64, HARD_MAX_TEXT_BYTES, "maxTextBytes")?;
        }
        if let Some(value) = value.get("progressIntervalBytes") {
            config.progress_interval_bytes =
                bounded_usize(value, 64 * 1024, 64 * 1024 * 1024, "progressIntervalBytes")?;
        }
        if let Some(value) = value.get("defaultTimezoneOffsetMinutes") {
            let offset = value.as_i64().ok_or_else(|| {
                PluginError::InvalidConfig("defaultTimezoneOffsetMinutes must be an integer".into())
            })?;
            if !(-23 * 60 - 59..=23 * 60 + 59).contains(&offset) {
                return Err(PluginError::InvalidConfig(
                    "defaultTimezoneOffsetMinutes must be between -1439 and 1439".into(),
                ));
            }
            config.default_timezone_offset_minutes = Some(offset as i32);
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

fn bounded_usize(
    value: &Value,
    minimum: usize,
    maximum: usize,
    name: &str,
) -> Result<usize, PluginError> {
    let value = bounded_u64(value, minimum as u64, maximum as u64, name)?;
    usize::try_from(value)
        .map_err(|_| PluginError::InvalidConfig(format!("{name} exceeds platform limits")))
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub formats: BTreeMap<String, u64>,
    pub metadata_sources: BTreeMap<String, u64>,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("malformed image metadata: {0}")]
    MalformedMetadata(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("XML error: {0}")]
    Xml(#[from] quick_xml::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::MalformedMetadata(_) => "MALFORMED_METADATA",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Xml(_) => "XML_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}
