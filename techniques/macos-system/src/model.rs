use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.macos.system";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "1";
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_PLIST_DEPTH: usize = 128;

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
    pub max_artifacts: u64,
    pub max_records: u64,
    pub max_text_bytes: usize,
    pub max_plist_depth: usize,
    pub progress_interval: u64,
    pub include_shell_commands: bool,
    pub include_recent_targets: bool,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: (i64::MAX - 1) as u64,
            max_artifacts: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_text_bytes: (isize::MAX - 1) as usize,
            max_plist_depth: 64,
            progress_interval: 500,
            include_shell_commands: true,
            include_recent_targets: true,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded(value, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(value) = value.get("maxArtifacts") {
            config.max_artifacts = bounded(value, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(value) = value.get("maxRecords") {
            config.max_records = bounded(value, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(value) = value.get("maxTextBytes") {
            config.max_text_bytes =
                bounded(value, 256, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(value) = value.get("maxPlistDepth") {
            config.max_plist_depth =
                bounded(value, 4, HARD_MAX_PLIST_DEPTH as u64, "maxPlistDepth")? as usize;
        }
        if let Some(value) = value.get("progressInterval") {
            config.progress_interval = bounded(value, 1, 100_000, "progressInterval")?;
        }
        if let Some(value) = value.get("includeShellCommands") {
            config.include_shell_commands = value.as_bool().ok_or_else(|| {
                PluginError::InvalidConfig("includeShellCommands must be boolean".into())
            })?;
        }
        if let Some(value) = value.get("includeRecentTargets") {
            config.include_recent_targets = value.as_bool().ok_or_else(|| {
                PluginError::InvalidConfig("includeRecentTargets must be boolean".into())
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
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("text record exceeds configured byte limit ({0})")]
    TextLimit(usize),
    #[error("property-list depth limit reached ({0})")]
    PlistDepthLimit(usize),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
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
    #[error("property-list error: {0}")]
    Plist(#[from] plist::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::TextLimit(_) => "TEXT_LIMIT",
            Self::PlistDepthLimit(_) => "PLIST_DEPTH_LIMIT",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Plist(_) => "PLIST_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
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
        .map(normalize_path)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

pub fn input_basename(input: &InputMessage) -> String {
    input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| source_name(input).rsplit('/').next().map(ToOwned::to_owned))
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|v| v.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_default()
}

pub fn normalize_path(value: &str) -> String {
    let replaced = value.replace('\\', "/");
    if replaced.starts_with('/') {
        replaced
    } else {
        format!("/{replaced}")
    }
}

pub fn provenance(
    input: &InputMessage,
    format: &str,
    locator: impl Into<String>,
    byte_range: Option<(u64, u64)>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        source_object_id: input.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: format.into(),
        locator: locator.into(),
        schema_version: SCHEMA_VERSION.into(),
        byte_offset: byte_range.map(|v| v.0),
        byte_length: byte_range.map(|v| v.1),
    }
}
