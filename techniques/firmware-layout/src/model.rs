use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.firmware.layout";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_SCAN_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_SCAN_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_SCAN_CHUNK_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_SCAN_CHUNK_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_ARTIFACTS: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_ARTIFACTS: usize = (isize::MAX - 1) as usize;
pub const DEFAULT_MAX_MATCHES_PER_FORMAT: usize = 128;
pub const HARD_MAX_MATCHES_PER_FORMAT: usize = 1024;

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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    pub parser: String,
    pub parser_version: String,
    pub detection_method: String,
    pub bytes_examined: u64,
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
    pub max_input_bytes: u64,
    pub max_scan_bytes: u64,
    pub scan_chunk_bytes: usize,
    pub max_artifacts: usize,
    pub max_matches_per_format: usize,
    pub progress_interval_bytes: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
            scan_chunk_bytes: DEFAULT_SCAN_CHUNK_BYTES,
            max_artifacts: DEFAULT_MAX_ARTIFACTS,
            max_matches_per_format: DEFAULT_MAX_MATCHES_PER_FORMAT,
            progress_interval_bytes: 16 * 1024 * 1024,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let defaults = Self::default();
        Ok(Self {
            max_input_bytes: bounded_u64(
                value,
                "maxInputBytes",
                defaults.max_input_bytes,
                1,
                HARD_MAX_INPUT_BYTES,
            )?,
            max_scan_bytes: bounded_u64(
                value,
                "maxScanBytes",
                defaults.max_scan_bytes,
                4096,
                HARD_MAX_SCAN_BYTES,
            )?,
            scan_chunk_bytes: bounded_u64(
                value,
                "scanChunkBytes",
                defaults.scan_chunk_bytes as u64,
                4096,
                HARD_MAX_SCAN_CHUNK_BYTES as u64,
            )? as usize,
            max_artifacts: bounded_u64(
                value,
                "maxArtifacts",
                defaults.max_artifacts as u64,
                1,
                HARD_MAX_ARTIFACTS as u64,
            )? as usize,
            max_matches_per_format: bounded_u64(
                value,
                "maxMatchesPerFormat",
                defaults.max_matches_per_format as u64,
                1,
                HARD_MAX_MATCHES_PER_FORMAT as u64,
            )? as usize,
            progress_interval_bytes: bounded_u64(
                value,
                "progressIntervalBytes",
                defaults.progress_interval_bytes,
                4096,
                HARD_MAX_SCAN_BYTES,
            )?,
        })
    }
}

fn bounded_u64(
    value: &Value,
    name: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, PluginError> {
    let Some(candidate) = value.get(name) else {
        return Ok(default);
    };
    let number = candidate
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(min..=max).contains(&number) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(number)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_scanned: u64,
    pub detections: BTreeMap<String, u64>,
    pub scan_complete: bool,
    pub cancelled: bool,
}

impl ParseStats {
    pub(crate) fn record(&mut self, kind: &str) {
        self.artifacts += 1;
        *self.detections.entry(kind.to_owned()).or_insert(0) += 1;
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
