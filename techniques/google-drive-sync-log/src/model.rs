use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.cloud.google-drive-sync-log";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
pub const MAX_PHYSICAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_LINE_BYTES: usize = (isize::MAX - 1) as usize;
pub const MAX_RECORDS: usize = (isize::MAX - 1) as usize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)] pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)] pub companions: Vec<PathBuf>,
    #[serde(default)] pub metadata: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ParseConfig {
    #[serde(default = "default_max_input")] pub max_input_bytes: u64,
}
const fn default_max_input() -> u64 { MAX_PHYSICAL_BYTES }
impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let parsed: Self = serde_json::from_value(value.clone()).map_err(|_| PluginError::InvalidConfig)?;
        if parsed.max_input_bytes == 0 || parsed.max_input_bytes > MAX_PHYSICAL_BYTES {
            return Err(PluginError::InvalidConfig);
        }
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Attributes {
    pub level: &'static str,
    pub code_filename: String,
    pub code_line: u32,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    // The input_id in the enclosing JSONL frame already links the evidence.
    // Do not expose the Windows username in source_path or the private staged path.
    pub source: &'static str,
    pub line_number: usize,
    pub parser: &'static str,
    pub parser_version: &'static str,
}
#[derive(Debug, Clone, Serialize)]
pub struct Artifact {
    #[serde(rename = "type")] pub artifact_type: &'static str,
    pub category: &'static str,
    pub attributes: Attributes,
    pub timestamp: String,
    pub provenance: Provenance,
    pub sensitivity: &'static str,
}
#[derive(Debug, Default, Clone, Serialize)]
pub struct ParseStats {
    pub artifacts: u64,
    pub bytes_read: u64,
    pub warnings: u64,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")] Cancelled,
    #[error("secure regular-file input checks failed")] UnsupportedInput,
    #[error("staged file changed during inspection")] InputChanged,
    #[error("invalid configuration; maxInputBytes must be 1..=4194304")] InvalidConfig,
    #[error("input exceeds the hard byte limit")] InputLimit,
    #[error("legacy Google Drive sync log is malformed or unsupported")] Malformed,
    #[error("record or line count exceeds the hard limit")] RecordLimit,
    #[error("output byte limit reached")] OutputLimit,
    #[error("invalid or out-of-order protocol command")] Protocol,
    #[error("input/output operation failed")] Io(#[from] std::io::Error),
    #[error("JSON serialization failed")] Json(#[from] serde_json::Error),
}
impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED", Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputChanged => "INPUT_CHANGED", Self::InvalidConfig => "INVALID_CONFIG",
            Self::InputLimit => "INPUT_LIMIT", Self::Malformed => "MALFORMED_SYNC_LOG",
            Self::RecordLimit => "RECORD_LIMIT", Self::OutputLimit => "OUTPUT_LIMIT",
            Self::Protocol => "PROTOCOL_ERROR", Self::Io(_) => "IO_ERROR", Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool { false }
}
