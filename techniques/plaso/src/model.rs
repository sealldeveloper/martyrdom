use std::{io, path::PathBuf};

use serde::{Deserialize, Serialize};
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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Map<String, Value>,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub skipped: u64,
    pub cancelled: bool,
    pub backend: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Capability {
    pub backend: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log2timeline_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psort_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaso_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("Plaso dependency unavailable: {0}")]
    DependencyUnavailable(String),
    #[error("unsupported input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured limit ({actual} > {limit} bytes)")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("external process failed: {0}")]
    ExternalProcess(String),
    #[error("operation timed out")]
    Timeout,
    #[error("working output exceeded the {0} byte disk limit")]
    DiskLimit(u64),
    #[error("export exceeded the {0} byte limit")]
    ExportLimit(u64),
    #[error("event count exceeded the configured limit of {0}")]
    EventLimit(u64),
    #[error("one exported event exceeded the configured {0} byte line limit")]
    EventTooLarge(usize),
    #[error("protocol output exceeded the {0} byte limit")]
    OutputLimit(u64),
    #[error("operation cancelled")]
    Cancelled,
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "INVALID_JSON",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::DependencyUnavailable(_) => "DEPENDENCY_UNAVAILABLE",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::ExternalProcess(_) => "EXTERNAL_PROCESS_FAILED",
            Self::Timeout => "TIMEOUT",
            Self::DiskLimit(_) => "DISK_LIMIT",
            Self::ExportLimit(_) => "EXPORT_LIMIT",
            Self::EventLimit(_) => "EVENT_LIMIT",
            Self::EventTooLarge(_) => "EVENT_TOO_LARGE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Io(_)
                | Self::Json(_)
                | Self::UnsupportedInput(_)
                | Self::InputTooLarge { .. }
                | Self::ExternalProcess(_)
                | Self::Timeout
                | Self::DiskLimit(_)
                | Self::ExportLimit(_)
                | Self::EventLimit(_)
                | Self::EventTooLarge(_)
                | Self::Cancelled
        )
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct RawConfig {
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default, rename = "allowTestBackend")]
    pub allow_test_backend: bool,
    #[serde(default, rename = "log2timelinePath")]
    pub log2timeline_path: Option<PathBuf>,
    #[serde(default, rename = "psortPath")]
    pub psort_path: Option<PathBuf>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default, rename = "outputTimezone")]
    pub output_timezone: Option<String>,
    #[serde(default, rename = "parserExpression")]
    pub parser_expression: Option<String>,
    #[serde(default, rename = "enableSlowParsers")]
    pub enable_slow_parsers: Vec<String>,
    #[serde(default, rename = "fileFilterYaml")]
    pub file_filter_yaml: Option<String>,
    #[serde(default)]
    pub workers: Option<u8>,
    #[serde(default, rename = "timeoutSeconds")]
    pub timeout_seconds: Option<u64>,
    #[serde(default, rename = "maxInputBytes")]
    pub max_input_bytes: Option<u64>,
    #[serde(default, rename = "maxDiskBytes")]
    pub max_disk_bytes: Option<u64>,
    #[serde(default, rename = "maxExportBytes")]
    pub max_export_bytes: Option<u64>,
    #[serde(default, rename = "maxEvents")]
    pub max_events: Option<u64>,
    #[serde(default, rename = "maxEventBytes")]
    pub max_event_bytes: Option<usize>,
    #[serde(default, rename = "tempDirectory")]
    pub temp_directory: Option<PathBuf>,
    #[serde(default, rename = "excludedEventSources")]
    pub excluded_event_sources: Option<Vec<String>>,
    #[serde(default, rename = "excludedTimestampDescriptions")]
    pub excluded_timestamp_descriptions: Option<Vec<String>>,
}
