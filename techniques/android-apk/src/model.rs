use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;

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
    pub max_entries: usize,
    pub max_manifest_bytes: u64,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_artifacts: (i64::MAX - 1) as u64,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_entries: (isize::MAX - 1) as usize,
            max_manifest_bytes: 16 * 1024 * 1024,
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
        if let Some(value) = value.get("maxEntries").and_then(Value::as_u64) {
            config.max_entries = (value as usize).clamp(1, 250_000);
        }
        if let Some(value) = value.get("maxManifestBytes").and_then(Value::as_u64) {
            config.max_manifest_bytes = value.clamp(1, 64 * 1024 * 1024);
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
    #[error("archive contains more than the configured entry limit ({0})")]
    EntryLimit(usize),
    #[error("archive entry exceeds configured byte limit ({actual} > {limit})")]
    EntryTooLarge { actual: u64, limit: u64 },
    #[error("malformed APK or ZIP archive: {0}")]
    MalformedArchive(String),
    #[error("malformed binary Android manifest: {0}")]
    MalformedManifest(String),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::EntryLimit(_) => "ENTRY_LIMIT",
            Self::EntryTooLarge { .. } => "ENTRY_TOO_LARGE",
            Self::MalformedArchive(_) => "MALFORMED_ARCHIVE",
            Self::MalformedManifest(_) => "MALFORMED_MANIFEST",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Zip(_) => "ZIP_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_))
    }
}
