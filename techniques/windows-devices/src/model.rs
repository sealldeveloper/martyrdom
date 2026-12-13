use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.postmortem.windows.devices";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 1024 * 1024 * 1024;
pub const HARD_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const HARD_MAX_ARTIFACTS: u64 = 500_000;
pub const HARD_MAX_RECORDS: u64 = 5_000_000;
pub const HARD_MAX_TEXT_BYTES: usize = 1024 * 1024;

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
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

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_total_bytes: u64,
    pub max_artifacts: u64,
    pub max_records: u64,
    pub max_text_bytes: usize,
    pub progress_interval: u64,
    pub include_backup_hives: bool,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: 512 * 1024 * 1024,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            max_artifacts: 100_000,
            max_records: 1_000_000,
            max_text_bytes: 256 * 1024,
            progress_interval: 500,
            include_backup_hives: false,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded(value, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(value) = value.get("maxTotalBytes") {
            config.max_total_bytes = bounded(value, 1, HARD_MAX_TOTAL_BYTES, "maxTotalBytes")?;
        }
        if let Some(value) = value.get("maxArtifacts") {
            config.max_artifacts = bounded(value, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(value) = value.get("maxRecords") {
            config.max_records = bounded(value, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(value) = value.get("maxTextBytes") {
            config.max_text_bytes = bounded(
                value,
                256,
                HARD_MAX_TEXT_BYTES as u64,
                "maxTextBytes",
            )? as usize;
        }
        if let Some(value) = value.get("progressInterval") {
            config.progress_interval = bounded(value, 1, 100_000, "progressInterval")?;
        }
        if let Some(value) = value.get("includeBackupHives") {
            config.include_backup_hives = value.as_bool().ok_or_else(|| {
                PluginError::InvalidConfig("includeBackupHives must be boolean".into())
            })?;
        }
        Ok(config)
    }
}

fn bounded(value: &Value, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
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
    #[error("run exceeds configured byte limit ({actual} > {limit})")]
    RunTooLarge { actual: u64, limit: u64 },
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("registry parser error: {0}")]
    Registry(String),
    #[error("XML parser error: {0}")]
    Xml(String),
    #[error("malformed evidence: {0}")]
    Malformed(String),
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
            Self::RunTooLarge { .. } => "RUN_TOO_LARGE",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::Registry(_) => "REGISTRY_ERROR",
            Self::Xml(_) => "XML_ERROR",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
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

pub fn input_basename(input: &InputMessage) -> String {
    if let Some(value) = input.metadata.get("basename").and_then(Value::as_str) {
        return value.to_owned();
    }
    if let Some(path) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
    {
        if let Some(value) = path.replace('\\', "/").rsplit('/').next() {
            return value.to_owned();
        }
    }
    input
        .staged_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_owned()
}

pub fn provenance(
    input: &InputMessage,
    format: &str,
    locator: impl Into<String>,
    schema_version: Option<&str>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        source_object_id: input.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: format.into(),
        locator: locator.into(),
        schema_version: schema_version.map(ToOwned::to_owned),
        byte_offset: None,
        byte_length: None,
    }
}

pub fn is_backup_path(source: &str) -> bool {
    let source = source.replace('\\', "/").to_ascii_lowercase();
    source.contains("/regback/")
        || source.contains("/repair/")
        || source.contains("/system volume information/")
        || source.contains("/windows.old/")
        || source.contains("/vss/")
}
