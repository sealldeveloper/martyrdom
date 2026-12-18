use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.vm.extractor";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_CONFIG_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_REFERENCES: usize = 4096;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const DISK_PROBE_BYTES: usize = 64 * 1024;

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
    pub format: String,
    pub locator: Value,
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
    pub max_config_bytes: u64,
    pub max_references: usize,
    pub max_artifacts: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_config_bytes: 4 * 1024 * 1024,
            max_references: 1024,
            max_artifacts: (i64::MAX - 1) as u64,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Self {
        let mut config = Self::default();
        if let Some(value) = value.get("maxConfigBytes").and_then(Value::as_u64) {
            config.max_config_bytes = value.clamp(1, HARD_MAX_CONFIG_BYTES);
        }
        if let Some(value) = value.get("maxReferences").and_then(Value::as_u64) {
            config.max_references = (value as usize).clamp(1, HARD_MAX_REFERENCES);
        }
        if let Some(value) = value.get("maxArtifacts").and_then(Value::as_u64) {
            config.max_artifacts = value.clamp(1, HARD_MAX_ARTIFACTS);
        }
        config
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub formats: BTreeMap<String, u64>,
    pub references: u64,
    pub candidates: u64,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("configuration exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("reference limit reached ({0})")]
    ReferenceLimit(usize),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("malformed virtual-machine configuration: {0}")]
    MalformedConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("XML error: {0}")]
    Xml(#[from] quick_xml::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::ReferenceLimit(_) => "REFERENCE_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::MalformedConfig(_) => "MALFORMED_CONFIG",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Xml(_) => "XML_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiskReference {
    pub raw: String,
    pub normalized: Option<String>,
    pub relationship: String,
    pub locator: Value,
    pub declared_format: Option<String>,
    pub parent_reference: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ConfigDetails {
    pub platform: &'static str,
    pub format: &'static str,
    pub name: Option<String>,
    pub guest_os: Option<String>,
    pub firmware: Option<String>,
    pub references: Vec<DiskReference>,
    pub snapshots: Vec<SnapshotDetails>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SnapshotDetails {
    pub snapshot_id: String,
    pub name: Option<String>,
    pub parent_id: Option<String>,
    pub state_file: Option<String>,
    pub locator: Value,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DiskDetails {
    pub format: &'static str,
    pub signature_valid: bool,
    pub virtual_size: Option<u64>,
    pub version: Option<u32>,
    pub disk_role: &'static str,
    pub references: Vec<DiskReference>,
    pub warnings: Vec<Warning>,
}
