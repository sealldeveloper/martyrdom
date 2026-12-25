use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.linux.system";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_PATHS: usize = 100_000;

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
    pub max_total_input_bytes: u64,
    pub max_artifacts: u64,
    pub max_records: u64,
    pub max_text_bytes: usize,
    pub max_paths_per_artifact: usize,
    pub progress_interval: u64,
    pub include_shell_commands: bool,
    pub include_machine_id: bool,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_total_input_bytes: HARD_MAX_TOTAL_INPUT_BYTES,
            max_artifacts: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_text_bytes: (isize::MAX - 1) as usize,
            max_paths_per_artifact: 4096,
            progress_interval: 500,
            include_shell_commands: true,
            include_machine_id: true,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded_u64(value, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(value) = value.get("maxTotalInputBytes") {
            config.max_total_input_bytes =
                bounded_u64(value, 1, HARD_MAX_TOTAL_INPUT_BYTES, "maxTotalInputBytes")?;
        }
        if let Some(value) = value.get("maxArtifacts") {
            config.max_artifacts = bounded_u64(value, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(value) = value.get("maxRecords") {
            config.max_records = bounded_u64(value, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(value) = value.get("maxTextBytes") {
            config.max_text_bytes =
                bounded_u64(value, 256, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(value) = value.get("maxPathsPerArtifact") {
            config.max_paths_per_artifact =
                bounded_u64(value, 1, HARD_MAX_PATHS as u64, "maxPathsPerArtifact")? as usize;
        }
        if let Some(value) = value.get("progressInterval") {
            config.progress_interval = bounded_u64(value, 1, 100_000, "progressInterval")?;
        }
        if let Some(value) = value.get("includeShellCommands") {
            config.include_shell_commands = value.as_bool().ok_or_else(|| {
                PluginError::InvalidConfig("includeShellCommands must be boolean".into())
            })?;
        }
        if let Some(value) = value.get("includeMachineId") {
            config.include_machine_id = value.as_bool().ok_or_else(|| {
                PluginError::InvalidConfig("includeMachineId must be boolean".into())
            })?;
        }
        if config.max_input_bytes > config.max_total_input_bytes {
            return Err(PluginError::InvalidConfig(
                "maxInputBytes cannot exceed maxTotalInputBytes".into(),
            ));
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
}

impl ParseStats {
    pub fn record(&mut self, artifact_type: &str) {
        self.artifacts = self.artifacts.saturating_add(1);
        *self
            .artifact_types
            .entry(artifact_type.to_owned())
            .or_default() += 1;
    }

    pub fn merge(&mut self, other: &Self) {
        self.artifacts = self.artifacts.saturating_add(other.artifacts);
        self.warnings = self.warnings.saturating_add(other.warnings);
        self.records_seen = self.records_seen.saturating_add(other.records_seen);
        self.bytes_read = self.bytes_read.saturating_add(other.bytes_read);
        for (kind, count) in &other.artifact_types {
            *self.artifact_types.entry(kind.clone()).or_default() += count;
        }
    }
}

#[derive(Debug, Clone)]
pub struct ErrorSummary {
    pub code: &'static str,
    pub message: String,
    pub recoverable: bool,
}

impl From<&PluginError> for ErrorSummary {
    fn from(error: &PluginError) -> Self {
        Self {
            code: error.code(),
            message: error.to_string(),
            recoverable: error.recoverable(),
        }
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
    #[error("run exceeds configured aggregate byte limit ({actual} > {limit})")]
    TotalInputTooLarge { actual: u64, limit: u64 },
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("malformed evidence: {0}")]
    Malformed(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("SQLite parser error: {0}")]
    Sqlite(String),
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
            Self::TotalInputTooLarge { .. } => "TOTAL_INPUT_TOO_LARGE",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::Sqlite(_) => "SQLITE_ERROR",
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
        .map(normalize_source_path)
        .unwrap_or_else(|| normalize_source_path(&input.staged_path.to_string_lossy()))
}

pub fn normalize_source_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    if replaced.starts_with('/') {
        replaced
    } else {
        format!("/{replaced}")
    }
}

pub fn input_basename(input: &InputMessage) -> String {
    input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| source_name(input).rsplit('/').next().map(ToOwned::to_owned))
        .unwrap_or_default()
}

pub fn provenance(
    input: &InputMessage,
    format: &str,
    locator: impl Into<String>,
    byte_offset: Option<u64>,
    byte_length: Option<u64>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        source_object_id: input.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: format.into(),
        locator: locator.into(),
        schema_version: "1".into(),
        byte_offset,
        byte_length,
    }
}
