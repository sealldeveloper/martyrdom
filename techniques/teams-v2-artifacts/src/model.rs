use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.chat.teams-v2";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
pub const APP_NAME: &str = "Microsoft Teams v2 (MSIX WebView2)";

pub const HARD_MAX_CURRENT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_LEVELDB_FILES: usize = 4_096;
pub const HARD_MAX_LEVELDB_BLOCK_BYTES: usize = 8 * 1024 * 1024;
pub const HARD_MAX_LEVELDB_RECORD_BYTES: usize = 8 * 1024 * 1024;
pub const HARD_MAX_VALUE_BYTES: usize = 2 * 1024 * 1024;
pub const HARD_MAX_COLLECTED_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_BODY_TEXT_BYTES: usize = 64 * 1024;
pub const HARD_MAX_BODY_HTML_BYTES: usize = 16 * 1024;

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
    pub sensitivity: String,
    pub attributes: Map<String, Value>,
    pub provenance: Value,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub bytes_read: u64,
    pub files_scanned: u64,
    pub records_seen: u64,
    pub artifacts: u64,
    pub messages: u64,
    pub conversations: u64,
    pub contacts: u64,
    pub calls: u64,
    pub attachments: u64,
    pub warnings: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_total_bytes: u64,
    pub max_records: u64,
    pub max_artifacts: u64,
    pub max_value_bytes: usize,
    pub max_collected_bytes: usize,
    pub max_output_bytes: u64,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_total_bytes: HARD_MAX_TOTAL_BYTES,
            max_records: HARD_MAX_RECORDS,
            max_artifacts: HARD_MAX_ARTIFACTS,
            max_value_bytes: HARD_MAX_VALUE_BYTES,
            max_collected_bytes: HARD_MAX_COLLECTED_BYTES,
            max_output_bytes: HARD_MAX_OUTPUT_BYTES,
            progress_interval: 1_000,
        }
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("invalid worker configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("unsafe staged input: {0}")]
    UnsafeInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("input set exceeds configured byte limit ({actual} > {limit})")]
    InputSetTooLarge { actual: u64, limit: u64 },
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("corrupt or unsupported LevelDB input: {0}")]
    CorruptLevelDb(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::UnsafeInput(_) => "UNSAFE_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::InputSetTooLarge { .. } => "INPUT_SET_TOO_LARGE",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::CorruptLevelDb(_) => "CORRUPT_LEVELDB",
            Self::Io(_) => "IO_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}

pub trait ArtifactSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _input_id: &str,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<(String, Artifact)>,
    pub warnings: Vec<(String, Warning)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push((input_id.to_owned(), artifact));
        Ok(())
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push((input_id.to_owned(), warning));
        Ok(())
    }
}
