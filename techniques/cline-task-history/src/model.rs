use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.chat.cline-task-history";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
pub const MAX_PHYSICAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_MESSAGES: usize = (isize::MAX - 1) as usize;
pub const MAX_BLOCKS: usize = 16384;
pub const MAX_BLOCKS_PER_MESSAGE: usize = 512;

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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Attributes {
    pub message_ordinal: usize,
    pub role: &'static str,
    pub text_blocks: usize,
    pub tool_use_blocks: usize,
    pub tool_result_blocks: usize,
    pub other_blocks: usize,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: &'static str,
    pub record_path: String,
    pub parser: &'static str,
    pub parser_version: &'static str,
}
#[derive(Debug, Clone, Serialize)]
pub struct Artifact {
    #[serde(rename = "type")] pub artifact_type: &'static str,
    pub category: &'static str,
    pub attributes: Attributes,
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
    #[error("unsupported source or staged input")] UnsupportedInput,
    #[error("staged file changed during inspection")] InputChanged,
    #[error("invalid configuration; maxInputBytes must be 1..=8388608")] InvalidConfig,
    #[error("input exceeds the hard byte limit")] InputLimit,
    #[error("Cline task history JSON is malformed or unsupported")] Malformed,
    #[error("message or content block count exceeds the hard limit")] RecordLimit,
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
            Self::InputLimit => "INPUT_LIMIT", Self::Malformed => "MALFORMED_CLINE_HISTORY",
            Self::RecordLimit => "RECORD_LIMIT", Self::OutputLimit => "OUTPUT_LIMIT",
            Self::Protocol => "PROTOCOL_ERROR", Self::Io(_) => "IO_ERROR", Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool { false }
}
