use std::{collections::BTreeMap, path::PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.cloud.sync";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;

#[derive(Debug, Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)] pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)] pub companions: Vec<PathBuf>,
    #[serde(default)] pub metadata: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")] pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")] pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Provenance {
    pub source: String,
    pub format: String,
    #[serde(skip_serializing_if = "String::is_empty")] pub json_pointer: String,
    pub parser: String,
    pub parser_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning { pub code: String, pub message: String }

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig { pub max_artifacts: u64, pub max_input_bytes: u64 }
impl Default for ParseConfig {
    fn default() -> Self { Self { max_artifacts: HARD_MAX_ARTIFACTS, max_input_bytes: HARD_MAX_INPUT_BYTES } }
}
impl ParseConfig {
    pub fn from_json(value: &Value) -> Self {
        let mut result = Self::default();
        if let Some(v) = value.get("maxArtifacts").and_then(Value::as_u64) { result.max_artifacts = v.min(HARD_MAX_ARTIFACTS); }
        if let Some(v) = value.get("maxInputBytes").and_then(Value::as_u64) { result.max_input_bytes = v.min(HARD_MAX_INPUT_BYTES); }
        result
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats { pub artifacts: u64, pub warnings: u64, pub formats: BTreeMap<String, u64> }

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")] Cancelled,
    #[error("unsupported staged input: {0}")] UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")] InputTooLarge { actual: u64, limit: u64 },
    #[error("artifact limit reached ({0})")] ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")] OutputLimit(u64),
    #[error("invalid protocol message: {0}")] Protocol(String),
    #[error("malformed cloud-sync input: {0}")] MalformedInput(String),
    #[error("I/O error: {0}")] Io(#[from] std::io::Error),
    #[error("JSON error: {0}")] Json(#[from] serde_json::Error),
}
impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED", Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE", Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT", Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::MalformedInput(_) => "MALFORMED_INPUT", Self::Io(_) => "IO_ERROR", Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool { !matches!(self, Self::Protocol(_)) }
}
