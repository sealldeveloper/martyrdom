use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.bits";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_LEGACY_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_BLOB_BYTES: usize = (isize::MAX - 1) as usize;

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
    pub input_id: String,
    pub parser: String,
    pub parser_version: String,
    pub format: String,
    pub locator: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_artifacts: u64,
    pub max_records: u64,
    pub max_text_bytes: usize,
    pub max_blob_bytes: usize,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_artifacts: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_text_bytes: (isize::MAX - 1) as usize,
            max_blob_bytes: 4 * 1024 * 1024,
            progress_interval: 250,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if value.is_null() {
            return Ok(config);
        }
        let object = value.as_object().ok_or_else(|| {
            PluginError::InvalidConfig("configuration must be a JSON object".into())
        })?;
        const ALLOWED: &[&str] = &[
            "maxInputBytes",
            "maxArtifacts",
            "maxRecords",
            "maxTextBytes",
            "maxBlobBytes",
            "progressInterval",
        ];
        for key in object.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(PluginError::InvalidConfig(format!(
                    "unknown configuration key {key:?}"
                )));
            }
        }
        if let Some(v) = object.get("maxInputBytes") {
            config.max_input_bytes = bounded(v, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = object.get("maxArtifacts") {
            config.max_artifacts = bounded(v, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(v) = object.get("maxRecords") {
            config.max_records = bounded(v, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(v) = object.get("maxTextBytes") {
            config.max_text_bytes =
                bounded(v, 256, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(v) = object.get("maxBlobBytes") {
            config.max_blob_bytes =
                bounded(v, 1024, HARD_MAX_BLOB_BYTES as u64, "maxBlobBytes")? as usize;
        }
        if let Some(v) = object.get("progressInterval") {
            config.progress_interval = bounded(v, 1, 100_000, "progressInterval")?;
        }
        Ok(config)
    }
}

fn bounded(value: &Value, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
    let n = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(minimum..=maximum).contains(&n) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(n)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub bytes_read: u64,
    pub persistence_jobs: u64,
    pub artifact_types: BTreeMap<String, u64>,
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

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.into()));
        Ok(())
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
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("malformed BITS database: {0}")]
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
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::Protocol(_) | Self::InvalidConfig(_) | Self::OutputLimit(_)
        )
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

pub fn input_basename(input: &InputMessage) -> String {
    if let Some(value) = input.metadata.get("basename").and_then(Value::as_str) {
        return value.to_owned();
    }
    if let Some(path) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        && let Some(value) = path.replace('\\', "/").rsplit('/').next()
    {
        return value.to_owned();
    }
    input
        .staged_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_owned()
}
