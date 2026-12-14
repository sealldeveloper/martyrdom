use std::{collections::BTreeMap, io, path::PathBuf};

use serde::Serialize;
use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct InputMessage {
    pub input_id: String,
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    pub companions: Vec<PathBuf>,
    pub metadata: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ByteRun {
    pub file_offset: u64,
    pub source_offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Provenance {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_object_id: Option<Value>,
    pub allocation_status: &'static str,
    pub source_range_offset: u64,
    pub source_range_length: u64,
    pub backend: &'static str,
    pub backend_version: String,
    pub backend_sha256: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub byte_runs: Vec<ByteRun>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_relative_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: &'static str,
    pub category: &'static str,
    pub attributes: BTreeMap<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: &'static str,
    pub size: u64,
    pub sha256: String,
    pub source_offset: Option<u64>,
    pub source_length: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Warning {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct CarveStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub recovered_bytes: u64,
    pub backend_exit_code: i32,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("invalid unallocated-range input: {0}")]
    InvalidInput(String),
    #[error("PhotoRec backend unavailable: {0}")]
    BackendUnavailable(String),
    #[error("PhotoRec backend failed with exit status {status}: {detail}")]
    BackendFailed { status: i32, detail: String },
    #[error("operation was cancelled")]
    Cancelled,
    #[error("PhotoRec exceeded the {0} second timeout")]
    Timeout(u64),
    #[error("recovered output exceeded the {0} byte limit")]
    RecoveredLimit(u64),
    #[error("recovered file count exceeded the {0} file limit")]
    FileCountLimit(u64),
    #[error("free disk space fell below the {0} byte reserve")]
    DiskReserve(u64),
    #[error("PhotoRec report is invalid: {0}")]
    Report(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol output exceeded the {0} byte limit")]
    OutputLimit(u64),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "IO_ERROR",
            Self::Config(_) => "CONFIG_ERROR",
            Self::InvalidInput(_) => "INVALID_UNALLOCATED_RANGE",
            Self::BackendUnavailable(_) => "BACKEND_UNAVAILABLE",
            Self::BackendFailed { .. } => "BACKEND_FAILED",
            Self::Cancelled => "CANCELLED",
            Self::Timeout(_) => "TIMEOUT",
            Self::RecoveredLimit(_) => "RECOVERED_OUTPUT_LIMIT",
            Self::FileCountLimit(_) => "RECOVERED_FILE_LIMIT",
            Self::DiskReserve(_) => "DISK_RESERVE",
            Self::Report(_) => "REPORT_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Io(_)
                | Self::InvalidInput(_)
                | Self::BackendFailed { .. }
                | Self::Timeout(_)
                | Self::RecoveredLimit(_)
                | Self::FileCountLimit(_)
                | Self::DiskReserve(_)
                | Self::Report(_)
        )
    }
}
