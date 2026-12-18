use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.linux.journal";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const JOURNALCTL: &str = "/usr/bin/journalctl";
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORD_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_FIELD_BYTES: usize = (isize::MAX - 1) as usize;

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
    pub adapter: String,
    pub adapter_version: String,
    pub format: String,
    pub locator: String,
    pub schema_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_records: u64,
    pub max_artifacts: u64,
    pub max_record_bytes: usize,
    pub max_field_bytes: usize,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_artifacts: (i64::MAX - 1) as u64,
            max_record_bytes: (isize::MAX - 1) as usize,
            max_field_bytes: (isize::MAX - 1) as usize,
            progress_interval: 1000,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(v) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded(v, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = value.get("maxRecords") {
            config.max_records = bounded(v, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(v) = value.get("maxArtifacts") {
            config.max_artifacts = bounded(v, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(v) = value.get("maxRecordBytes") {
            config.max_record_bytes =
                bounded(v, 1024, HARD_MAX_RECORD_BYTES as u64, "maxRecordBytes")? as usize;
        }
        if let Some(v) = value.get("maxFieldBytes") {
            config.max_field_bytes =
                bounded(v, 64, HARD_MAX_FIELD_BYTES as u64, "maxFieldBytes")? as usize;
        }
        if let Some(v) = value.get("progressInterval") {
            config.progress_interval = bounded(v, 1, 100_000, "progressInterval")?;
        }
        Ok(config)
    }
}

fn bounded(value: &Value, min: u64, max: u64, name: &str) -> Result<u64, PluginError> {
    let value = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(min..=max).contains(&value) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {min} and {max}"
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
}

impl ParseStats {
    pub fn record(&mut self, artifact_type: &str) {
        self.artifacts = self.artifacts.saturating_add(1);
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
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("journalctl adapter unavailable or incompatible: {0}")]
    AdapterUnavailable(String),
    #[error("journalctl failed: {0}")]
    AdapterFailed(String),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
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
            Self::AdapterUnavailable(_) => "ADAPTER_UNAVAILABLE",
            Self::AdapterFailed(_) => "ADAPTER_FAILED",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::UnsupportedInput(_) | Self::InputTooLarge { .. } | Self::AdapterFailed(_)
        )
    }
}
