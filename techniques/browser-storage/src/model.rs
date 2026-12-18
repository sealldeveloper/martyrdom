use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_VALUE_BYTES: usize = 64 * 1024;
pub const HARD_MAX_LEVELDB_RECORD_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_LEVELDB_BLOCK_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_LEVELDB_FILES: usize = 4096;
pub const HARD_MAX_COLLECTED_BYTES: usize = (isize::MAX - 1) as usize;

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
pub struct Provenance {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rowid: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leveldb_key_hex: Option<String>,
    pub parser: String,
    pub parser_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_artifacts: u64,
    pub max_input_bytes: u64,
    pub max_total_input_bytes: u64,
    pub max_value_bytes: usize,
    pub max_collected_bytes: usize,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_artifacts: (i64::MAX - 1) as u64,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_total_input_bytes: HARD_MAX_TOTAL_INPUT_BYTES,
            max_value_bytes: 8 * 1024,
            max_collected_bytes: (isize::MAX - 1) as usize,
            progress_interval: 1_000,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Self {
        let mut config = Self::default();
        if let Some(value) = value.get("maxArtifacts").and_then(Value::as_u64) {
            config.max_artifacts = value.clamp(1, HARD_MAX_ARTIFACTS);
        }
        if let Some(value) = value.get("maxInputBytes").and_then(Value::as_u64) {
            config.max_input_bytes = value.clamp(1, HARD_MAX_INPUT_BYTES);
        }
        if let Some(value) = value.get("maxTotalInputBytes").and_then(Value::as_u64) {
            config.max_total_input_bytes = value.clamp(1, HARD_MAX_TOTAL_INPUT_BYTES);
        }
        if let Some(value) = value.get("maxValueBytes").and_then(Value::as_u64) {
            config.max_value_bytes = (value as usize).clamp(1, HARD_MAX_VALUE_BYTES);
        }
        if let Some(value) = value.get("maxCollectedBytes").and_then(Value::as_u64) {
            config.max_collected_bytes =
                (value as usize).clamp(1024 * 1024, HARD_MAX_COLLECTED_BYTES);
        }
        if let Some(value) = value.get("progressInterval").and_then(Value::as_u64) {
            config.progress_interval = value.clamp(1, 100_000);
        }
        config
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub inputs: u64,
    pub records_scanned: u64,
    pub tables: BTreeMap<String, u64>,
}

impl ParseStats {
    pub fn record(&mut self, source: &str) {
        self.artifacts += 1;
        *self.tables.entry(source.to_owned()).or_default() += 1;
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
    #[error("staged input set exceeds configured byte limit ({actual} > {limit})")]
    InputSetTooLarge { actual: u64, limit: u64 },
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("corrupt or unsupported SQLite database: {0}")]
    CorruptDatabase(String),
    #[error("corrupt or unsupported LevelDB data: {0}")]
    CorruptLevelDb(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::InputSetTooLarge { .. } => "INPUT_SET_TOO_LARGE",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::CorruptDatabase(_) => "CORRUPT_DATABASE",
            Self::CorruptLevelDb(_) => "CORRUPT_LEVELDB",
            Self::Io(_) => "IO_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_))
    }
}
