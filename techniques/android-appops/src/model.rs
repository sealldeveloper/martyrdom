use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_NODES: usize = 1_000_000;
pub const HARD_MAX_DEPTH: usize = 128;
pub const HARD_MAX_STRING_BYTES: usize = (isize::MAX - 1) as usize;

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
    pub byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xml_path: Option<String>,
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
    pub max_nodes: usize,
    pub max_depth: usize,
    pub progress_interval: u64,
}
impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_artifacts: (i64::MAX - 1) as u64,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_nodes: 250_000,
            max_depth: 64,
            progress_interval: 500,
        }
    }
}
impl ParseConfig {
    pub fn from_json(value: &Value) -> Self {
        let mut c = Self::default();
        if let Some(v) = value.get("maxArtifacts").and_then(Value::as_u64) {
            c.max_artifacts = v.clamp(1, HARD_MAX_ARTIFACTS)
        }
        if let Some(v) = value.get("maxInputBytes").and_then(Value::as_u64) {
            c.max_input_bytes = v.clamp(1, HARD_MAX_INPUT_BYTES)
        }
        if let Some(v) = value.get("maxNodes").and_then(Value::as_u64) {
            c.max_nodes = (v as usize).clamp(1, HARD_MAX_NODES)
        }
        if let Some(v) = value.get("maxDepth").and_then(Value::as_u64) {
            c.max_depth = (v as usize).clamp(1, HARD_MAX_DEPTH)
        }
        if let Some(v) = value.get("progressInterval").and_then(Value::as_u64) {
            c.progress_interval = v.clamp(1, 100_000)
        }
        c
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
    pub fn record(&mut self, k: &str) {
        self.artifacts += 1;
        *self.records.entry(k.into()).or_default() += 1;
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
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("malformed Android binary XML: {0}")]
    MalformedAbx(String),
    #[error("malformed Android XML: {0}")]
    MalformedXml(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::MalformedAbx(_) => "MALFORMED_ABX",
            Self::MalformedXml(_) => "MALFORMED_XML",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_))
    }
}

pub fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}
pub fn provenance(
    input: &InputMessage,
    byte_offset: Option<u64>,
    xml_path: Option<String>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        byte_offset,
        xml_path,
        parser: "org.martyrdom.android.appops".into(),
        parser_version: PLUGIN_VERSION.into(),
    }
}
pub fn extend_context(a: &mut Map<String, Value>, input: &InputMessage) {
    a.insert("platform".into(), Value::String("android".into()));
    a.insert("source_path".into(), Value::String(source_name(input)));
    if let Some(v) = &input.object_id {
        a.insert("source_object_id".into(), v.clone());
    }
    for k in ["android_user_id", "androidUserId", "device_id", "deviceId"] {
        if let Some(v) = input.metadata.get(k) {
            a.insert(k.into(), v.clone());
        }
    }
}
