use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_DIRECTORY_FILES: usize = 16_384;
pub const HARD_MAX_TEXT_BYTES: u64 = (i64::MAX - 1) as u64;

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_pointer: Option<String>,
    pub parser: String,
    pub parser_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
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
    pub max_directory_files: usize,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_artifacts: (i64::MAX - 1) as u64,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_directory_files: 4_096,
            progress_interval: 500,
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
        if let Some(value) = value.get("maxDirectoryFiles").and_then(Value::as_u64) {
            config.max_directory_files = (value as usize).clamp(1, HARD_MAX_DIRECTORY_FILES);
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
    pub records: BTreeMap<String, u64>,
}

impl ParseStats {
    pub fn record(&mut self, kind: &str) {
        self.artifacts += 1;
        *self.records.entry(kind.to_owned()).or_default() += 1;
    }

    pub fn merge(&mut self, other: Self) {
        self.artifacts += other.artifacts;
        self.warnings += other.warnings;
        self.inputs += other.inputs;
        for (kind, count) in other.records {
            *self.records.entry(kind).or_default() += count;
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
    #[error("directory contains more than the configured file limit ({0})")]
    DirectoryFileLimit(usize),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("corrupt or unsupported SQLite database: {0}")]
    CorruptDatabase(String),
    #[error("malformed Android XML: {0}")]
    MalformedXml(String),
    #[error("malformed Android ABX: {0}")]
    MalformedAbx(String),
    #[error("malformed Android location cache: {0}")]
    MalformedCache(String),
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
            Self::DirectoryFileLimit(_) => "DIRECTORY_FILE_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::CorruptDatabase(_) => "CORRUPT_DATABASE",
            Self::MalformedXml(_) => "MALFORMED_XML",
            Self::MalformedAbx(_) => "MALFORMED_ABX",
            Self::MalformedCache(_) => "MALFORMED_CACHE",
            Self::Io(_) => "IO_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    /// An error is fatal to the input/run. Recoverable row observations use
    /// `Warning`, never this error enum; hosts may ignore partial-stat flags.
    pub fn recoverable(&self) -> bool {
        false
    }
}

pub fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

pub fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

pub fn base_context(input: &InputMessage) -> Map<String, Value> {
    let mut context = Map::new();
    context.insert("platform".into(), Value::String("android".into()));
    context.insert("source_path".into(), Value::String(source_name(input)));
    context.insert(
        "staged_companion_count".into(),
        Value::from(input.companions.len() as u64),
    );
    if let Some(value) = &input.object_id {
        context.insert("source_object_id".into(), value.clone());
    }
    for key in ["android_user_id", "androidUserId", "device_id", "deviceId"] {
        if let Some(value) = input.metadata.get(key) {
            context.insert(key.to_owned(), value.clone());
        }
    }
    context
}

pub fn extend_context(attributes: &mut Map<String, Value>, input: &InputMessage) {
    for (key, value) in base_context(input) {
        attributes.entry(key).or_insert(value);
    }
}

pub fn provenance(
    input: &InputMessage,
    table: Option<&str>,
    rowid: Option<Value>,
    schema_version: Option<i64>,
    json_pointer: Option<String>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        table: table.map(ToOwned::to_owned),
        rowid,
        schema_version,
        json_pointer,
        parser: "org.martyrdom.android.core".into(),
        parser_version: PLUGIN_VERSION.into(),
        format: None,
        byte_offset: None,
        byte_length: None,
        source_sha256: None,
    }
}
