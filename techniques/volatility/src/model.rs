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
    pub plugins_requested: u64,
    pub plugins_succeeded: u64,
    pub plugins_failed: u64,
    pub cancelled: bool,
    pub backend: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Capability {
    pub backend: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invocation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volatility_version: Option<String>,
    pub offline_enforced: bool,
    pub selected_plugins: Vec<String>,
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
    #[error("Volatility dependency unavailable: {0}")]
    DependencyUnavailable(String),
    #[error("unsupported input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured limit ({actual} > {limit} bytes)")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("Volatility plugin failed: {0}")]
    ExternalProcess(String),
    #[error("operation timed out")]
    Timeout,
    #[error("working output exceeded the {0} byte disk limit")]
    DiskLimit(u64),
    #[error("plugin output exceeded the {0} byte limit")]
    ExportLimit(u64),
    #[error("row count exceeded the configured limit of {0}")]
    RowLimit(u64),
    #[error("one Volatility row exceeded the configured {0} byte line limit")]
    RowTooLarge(usize),
    #[error("Volatility output tree exceeded the configured depth limit of {0}")]
    TreeDepthLimit(usize),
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
            Self::ExternalProcess(_) => "VOLATILITY_PLUGIN_FAILED",
            Self::Timeout => "TIMEOUT",
            Self::DiskLimit(_) => "DISK_LIMIT",
            Self::ExportLimit(_) => "EXPORT_LIMIT",
            Self::RowLimit(_) => "ROW_LIMIT",
            Self::RowTooLarge(_) => "ROW_TOO_LARGE",
            Self::TreeDepthLimit(_) => "TREE_DEPTH_LIMIT",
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
                | Self::RowLimit(_)
                | Self::RowTooLarge(_)
                | Self::TreeDepthLimit(_)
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
    #[serde(default, rename = "volatilityPath")]
    pub volatility_path: Option<PathBuf>,
    #[serde(default, rename = "pythonPath")]
    pub python_path: Option<PathBuf>,
    #[serde(default, rename = "volatilityModule")]
    pub volatility_module: Option<String>,
    #[serde(default)]
    pub plugins: Vec<RawPlugin>,
    #[serde(default, rename = "symbolDirectories")]
    pub symbol_directories: Vec<PathBuf>,
    #[serde(default, rename = "timeoutSeconds")]
    pub timeout_seconds: Option<u64>,
    #[serde(default, rename = "probeTimeoutSeconds")]
    pub probe_timeout_seconds: Option<u64>,
    #[serde(default, rename = "maxInputBytes")]
    pub max_input_bytes: Option<u64>,
    #[serde(default, rename = "maxDiskBytes")]
    pub max_disk_bytes: Option<u64>,
    #[serde(default, rename = "maxPluginOutputBytes")]
    pub max_plugin_output_bytes: Option<u64>,
    #[serde(default, rename = "maxRows")]
    pub max_rows: Option<u64>,
    #[serde(default, rename = "maxRowBytes")]
    pub max_row_bytes: Option<usize>,
    #[serde(default, rename = "maxTreeDepth")]
    pub max_tree_depth: Option<usize>,
    #[serde(default, rename = "tempDirectory")]
    pub temp_directory: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum RawPlugin {
    Name(String),
    Detailed {
        name: String,
        #[serde(default)]
        arguments: Vec<String>,
    },
}
