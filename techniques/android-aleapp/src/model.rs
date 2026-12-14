use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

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
    pub parser: String,
    pub parser_version: String,
    pub backend: String,
    pub backend_version: String,
    pub backend_sha256: String,
    pub report_relative_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rowid: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_number: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct RunStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub tsv_rows: u64,
    pub timeline_rows: u64,
    pub report_bytes: u64,
    pub report_files: u64,
    pub backend_exit_code: i32,
    pub cancelled: bool,
    pub records: BTreeMap<String, u64>,
}

impl RunStats {
    pub fn record(&mut self, artifact_type: &str) {
        self.artifacts += 1;
        *self.records.entry(artifact_type.to_owned()).or_default() += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("ALEAPP backend is unavailable: {0}")]
    BackendUnavailable(String),
    #[error("ALEAPP capability probe failed: {0}")]
    BackendProbe(String),
    #[error("unsupported staged Android input: {0}")]
    UnsupportedInput(String),
    #[error("staged input contains a symbolic link and is not safe to pass to ALEAPP: {0}")]
    SymlinkInput(String),
    #[error("staged input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("staged input contains more than the configured file limit ({0})")]
    InputFileLimit(u64),
    #[error("ALEAPP exceeded the {0} second timeout")]
    Timeout(u64),
    #[error("ALEAPP output exceeded the configured byte limit ({actual} > {limit})")]
    OutputLimit { actual: u64, limit: u64 },
    #[error("ALEAPP output contains more than the configured file limit ({0})")]
    OutputFileLimit(u64),
    #[error("normalized artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("protocol output byte limit reached ({0})")]
    ProtocolOutputLimit(u64),
    #[error("ALEAPP exited unsuccessfully with status {0}")]
    BackendExit(i32),
    #[error("ALEAPP produced no HTML report entry point")]
    MissingReport,
    #[error("input was cancelled")]
    Cancelled,
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TSV error: {0}")]
    Csv(#[from] csv::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "INVALID_CONFIG",
            Self::BackendUnavailable(_) => "BACKEND_UNAVAILABLE",
            Self::BackendProbe(_) => "BACKEND_PROBE_FAILED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::SymlinkInput(_) => "SYMLINK_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::InputFileLimit(_) => "INPUT_FILE_LIMIT",
            Self::Timeout(_) => "TIMEOUT",
            Self::OutputLimit { .. } => "OUTPUT_LIMIT",
            Self::OutputFileLimit(_) => "OUTPUT_FILE_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::ProtocolOutputLimit(_) => "PROTOCOL_OUTPUT_LIMIT",
            Self::BackendExit(_) => "BACKEND_EXIT_FAILED",
            Self::MissingReport => "MISSING_REPORT",
            Self::Cancelled => "CANCELLED",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Csv(_) => "TSV_ERROR",
            Self::Sqlite(_) => "TIMELINE_DATABASE_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Config(_) | Self::Protocol(_))
    }
}
