use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.cloud.dropbox-profile";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
pub const MAX_INFO_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_PHYSICAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;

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
impl Default for ParseConfig {
    fn default() -> Self { Self { max_input_bytes: default_max_input() } }
}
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
    pub account_type: &'static str,
    pub local_sync_path: String,
    #[serde(skip_serializing_if = "Option::is_none")] pub is_team: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")] pub subscription_type: Option<String>,
    pub local_path_observed: bool,
    pub synced_contents_assessed: bool,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    pub record_path: String,
    pub parser: &'static str,
    pub parser_version: &'static str,
}
#[derive(Debug, Clone, Serialize)]
pub struct Artifact {
    #[serde(rename = "type")] pub artifact_type: &'static str,
    pub category: &'static str,
    pub attributes: Value,
    #[serde(skip_serializing_if = "Option::is_none")] pub timestamp: Option<String>,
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
    #[error("invalid configuration; maxInputBytes must be 1..=8388608")] InvalidConfig,
    #[error("input exceeds the source-specific hard byte limit")] InputLimit,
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
            Self::InputLimit => "INPUT_LIMIT", Self::OutputLimit => "OUTPUT_LIMIT",
            Self::Protocol => "PROTOCOL_ERROR", Self::Io(_) => "IO_ERROR", Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool { false }
}
