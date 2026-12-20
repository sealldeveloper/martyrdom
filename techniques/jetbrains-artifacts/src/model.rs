//! Core types, operational bounds, configuration, and errors for the JetBrains IDE parser.

use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.dev.jetbrains";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";

/// Hard ceiling matching the XML selector `maximumBytes` (16 MiB).
pub const HARD_MAX_XML_BYTES: u64 = 16 * 1024 * 1024;
/// Hard ceiling matching the LocalHistory selector `maximumBytes` (256 MiB).
pub const HARD_MAX_LOCAL_HISTORY_BYTES: u64 = 256 * 1024 * 1024;
/// Hard ceiling on companion `changes.storageRecordIndex` file size (64 MiB).
pub const HARD_MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;
/// Hard ceiling on XML nodes parsed by `roxmltree`.
pub const HARD_MAX_XML_NODES: u32 = 500_000;
/// Hard ceiling on projects / data sources / LocalHistory events emitted per file.
pub const HARD_MAX_RECORDS: usize = 200_000;
/// Hard ceiling on changes decoded from a single LocalHistory ChangeSet.
pub const HARD_MAX_CHANGES_PER_SET: usize = 10_000;
/// Hard ceiling on recursive deleted entry depth in LocalHistory `DeleteChange`.
pub const HARD_MAX_DELETE_TREE_DEPTH: usize = 64;
/// Hard ceiling on deleted entries recorded per `DeleteChange`.
pub const HARD_MAX_DELETE_ENTRIES: usize = 4_096;
/// Hard ceiling on a single LocalHistory ChangeSet record byte length (16 MiB).
pub const HARD_MAX_CHANGESET_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling on emitted string field length in bytes (16 KiB).
pub const HARD_MAX_TEXT_BYTES: usize = 16 * 1024;
/// Hard ceiling on total JSONL stdout output matching `limits.maxOutputMb` (32 MiB).
pub const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
/// Hard ceiling on a single inbound JSONL protocol line (256 KiB).
pub const MAX_INBOUND_FRAME_BYTES: usize = 256 * 1024;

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
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_object_id: Option<Value>,
    pub input_id: String,
    pub parser: String,
    pub parser_version: String,
    pub format: String,
    pub locator: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ParseConfig {
    pub max_xml_bytes: u64,
    pub max_local_history_bytes: u64,
    pub max_index_bytes: u64,
    pub max_xml_nodes: u32,
    pub max_records: usize,
    pub max_changes_per_set: usize,
    pub max_text_bytes: usize,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_xml_bytes: HARD_MAX_XML_BYTES,
            max_local_history_bytes: HARD_MAX_LOCAL_HISTORY_BYTES,
            max_index_bytes: HARD_MAX_INDEX_BYTES,
            max_xml_nodes: HARD_MAX_XML_NODES,
            max_records: HARD_MAX_RECORDS,
            max_changes_per_set: HARD_MAX_CHANGES_PER_SET,
            max_text_bytes: HARD_MAX_TEXT_BYTES,
            progress_interval: 250,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if value.is_null() {
            return Ok(config);
        }
        let object = value.as_object().ok_or_else(|| {
            PluginError::InvalidConfig("configuration must be a JSON object".into())
        })?;
        const ALLOWED: &[&str] = &[
            "maxXmlBytes",
            "maxLocalHistoryBytes",
            "maxIndexBytes",
            "maxXmlNodes",
            "maxRecords",
            "maxChangesPerSet",
            "maxTextBytes",
            "progressInterval",
        ];
        for key in object.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(PluginError::InvalidConfig(format!(
                    "unknown configuration key {key:?}"
                )));
            }
        }
        if let Some(v) = object.get("maxXmlBytes") {
            config.max_xml_bytes = bounded(v, 64, HARD_MAX_XML_BYTES, "maxXmlBytes")?;
        }
        if let Some(v) = object.get("maxLocalHistoryBytes") {
            config.max_local_history_bytes = bounded(
                v,
                64,
                HARD_MAX_LOCAL_HISTORY_BYTES,
                "maxLocalHistoryBytes",
            )?;
        }
        if let Some(v) = object.get("maxIndexBytes") {
            config.max_index_bytes = bounded(v, 32, HARD_MAX_INDEX_BYTES, "maxIndexBytes")?;
        }
        if let Some(v) = object.get("maxXmlNodes") {
            config.max_xml_nodes =
                bounded(v, 16, u64::from(HARD_MAX_XML_NODES), "maxXmlNodes")? as u32;
        }
        if let Some(v) = object.get("maxRecords") {
            config.max_records =
                bounded(v, 1, HARD_MAX_RECORDS as u64, "maxRecords")? as usize;
        }
        if let Some(v) = object.get("maxChangesPerSet") {
            config.max_changes_per_set = bounded(
                v,
                1,
                HARD_MAX_CHANGES_PER_SET as u64,
                "maxChangesPerSet",
            )? as usize;
        }
        if let Some(v) = object.get("maxTextBytes") {
            config.max_text_bytes =
                bounded(v, 64, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(v) = object.get("progressInterval") {
            config.progress_interval = bounded(v, 1, 50_000, "progressInterval")?;
        }
        Ok(config)
    }
}

fn bounded(value: &Value, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
    let n = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be a positive integer")))?;
    if !(minimum..=maximum).contains(&n) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(n)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub artifact_types: BTreeMap<String, u64>,
}

impl ParseStats {
    pub fn record(&mut self, artifact_type: &str) {
        self.artifacts += 1;
        *self
            .artifact_types
            .entry(artifact_type.to_owned())
            .or_default() += 1;
    }
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_updates: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_updates
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid input metadata: {0}")]
    InvalidMetadata(String),
    #[error("unsupported input: {0}")]
    UnsupportedInput(String),
    #[error("input size {actual} exceeds limit {limit} bytes")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("malformed evidence: {0}")]
    Malformed(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::InvalidMetadata(_) => "INVALID_METADATA",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_LIMIT",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig(_) | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

/// Resolves the forensic source path string from input metadata, falling back to `staged_path`.
pub fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    for key in ["source_path", "path", "source", "original_path", "filename"] {
        if let Some(val) = input.metadata.get(key) {
            let s = val.as_str().ok_or_else(|| {
                PluginError::InvalidMetadata(format!("metadata.{key} must be a string"))
            })?;
            if s.is_empty() || s.len() > 4096 || s.chars().any(|c| c == '\0' || c.is_control()) {
                return Err(PluginError::InvalidMetadata(format!(
                    "metadata.{key} contains invalid characters or length"
                )));
            }
            return Ok(s.to_owned());
        }
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.contains('\0') {
        return Err(PluginError::InvalidMetadata(
            "staged_path is empty or contains NUL bytes".into(),
        ));
    }
    Ok(fallback)
}

/// Extracts the file basename from a path string supporting both `/` and `\` separators.
pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or(path)
}

/// Truncates a string safely on a UTF-8 character boundary to at most `max_bytes`.
pub fn clamp_text(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}
