use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.postmortem.windows.event-logs";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const HARD_MAX_RECORDS: u64 = 10_000_000;
pub const HARD_MAX_ARTIFACTS: u64 = 10_000_000;
pub const HARD_MAX_EVENT_FIELDS: usize = 4096;
pub const HARD_MAX_FIELD_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_PARSE_ERRORS: u64 = 100_000;
pub const HARD_MAX_OUTPUT_BYTES: u64 = 60 * 1024 * 1024;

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
    pub record_id: String,
    pub fields: BTreeMap<String, Value>,
    pub recovered: bool,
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
    pub max_event_fields: usize,
    pub max_field_bytes: usize,
    pub max_parse_errors: u64,
    pub progress_interval: u64,
    pub max_output_bytes: u64,
    pub include_base_event_for_specialized: bool,
    pub recover_records: bool,
    pub validate_checksums: bool,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: 2 * 1024 * 1024 * 1024,
            max_records: 1_000_000,
            max_artifacts: 1_000_000,
            max_event_fields: 512,
            max_field_bytes: 64 * 1024,
            max_parse_errors: 1000,
            progress_interval: 1000,
            max_output_bytes: 56 * 1024 * 1024,
            include_base_event_for_specialized: false,
            recover_records: false,
            validate_checksums: false,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded_u64(value, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(value) = value.get("maxRecords") {
            config.max_records = bounded_u64(value, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(value) = value.get("maxArtifacts") {
            config.max_artifacts = bounded_u64(value, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(value) = value.get("maxEventFields") {
            config.max_event_fields = bounded_u64(
                value,
                1,
                HARD_MAX_EVENT_FIELDS as u64,
                "maxEventFields",
            )? as usize;
        }
        if let Some(value) = value.get("maxFieldBytes") {
            config.max_field_bytes = bounded_u64(
                value,
                1,
                HARD_MAX_FIELD_BYTES as u64,
                "maxFieldBytes",
            )? as usize;
        }
        if let Some(value) = value.get("maxParseErrors") {
            config.max_parse_errors =
                bounded_u64(value, 1, HARD_MAX_PARSE_ERRORS, "maxParseErrors")?;
        }
        if let Some(value) = value.get("progressInterval") {
            config.progress_interval = bounded_u64(value, 1, 100_000, "progressInterval")?;
        }
        if let Some(value) = value.get("maxOutputBytes") {
            config.max_output_bytes =
                bounded_u64(value, 1024, HARD_MAX_OUTPUT_BYTES, "maxOutputBytes")?;
        }
        if let Some(value) = value.get("includeBaseEventForSpecialized") {
            config.include_base_event_for_specialized = bool_value(value, "includeBaseEventForSpecialized")?;
        }
        if let Some(value) = value.get("recoverRecords") {
            config.recover_records = bool_value(value, "recoverRecords")?;
        }
        if let Some(value) = value.get("validateChecksums") {
            config.validate_checksums = bool_value(value, "validateChecksums")?;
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

fn bool_value(value: &Value, name: &str) -> Result<bool, PluginError> {
    value
        .as_bool()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be boolean")))
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub parse_errors: u64,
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
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("EVTX parse error limit reached ({0})")]
    ParseErrorLimit(u64),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("malformed EVTX evidence: {0}")]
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
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::ParseErrorLimit(_) => "PARSE_ERROR_LIMIT",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::Malformed(_) => "MALFORMED_EVTX",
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

pub fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}
