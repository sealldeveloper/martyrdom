//! Core types, bounds, configuration, and errors for the Outlook Autocomplete parser.

use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.mail.outlook-autocomplete";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";

/// Hard ceiling matching the selector `maximumBytes` (32 MiB).
pub const HARD_MAX_INPUT_BYTES: u64 = 33_554_432;
/// Hard ceiling on MAPI rows per file (`<= 50_000`).
pub const HARD_MAX_ROWS: u32 = 50_000;
/// Hard ceiling on MAPI properties per row (`<= 1_024`).
pub const HARD_MAX_PROPS_PER_ROW: u32 = 1_024;
/// Hard ceiling on items in a multi-valued MAPI property (`PT_MV_*`).
pub const HARD_MAX_MV_ITEMS: u32 = 4_096;
/// Hard ceiling on a single variable-length MAPI property payload (4 MiB).
pub const HARD_MAX_VALUE_BYTES: usize = 4 * 1024 * 1024;
/// Hard ceiling on decoded string length emitted in JSON attributes (64 KiB).
pub const HARD_MAX_TEXT_BYTES: usize = 64 * 1024;
/// Hard ceiling on binary hex payload length emitted in JSON attributes (4 KiB raw = 8 KiB hex).
pub const HARD_MAX_BINARY_EMIT_BYTES: usize = 4 * 1024;
/// Hard ceiling on total JSONL stdout output matching `limits.maxOutputMb` (16 MiB).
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
    pub max_input_bytes: u64,
    pub max_rows: u32,
    pub max_props_per_row: u32,
    pub max_mv_items: u32,
    pub max_value_bytes: usize,
    pub max_text_bytes: usize,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_rows: HARD_MAX_ROWS,
            max_props_per_row: HARD_MAX_PROPS_PER_ROW,
            max_mv_items: HARD_MAX_MV_ITEMS,
            max_value_bytes: HARD_MAX_VALUE_BYTES,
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
            "maxInputBytes",
            "maxRows",
            "maxPropsPerRow",
            "maxMvItems",
            "maxValueBytes",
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
        if let Some(v) = object.get("maxInputBytes") {
            config.max_input_bytes = bounded(v, 16, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = object.get("maxRows") {
            config.max_rows = bounded(v, 1, u64::from(HARD_MAX_ROWS), "maxRows")? as u32;
        }
        if let Some(v) = object.get("maxPropsPerRow") {
            config.max_props_per_row =
                bounded(v, 1, u64::from(HARD_MAX_PROPS_PER_ROW), "maxPropsPerRow")? as u32;
        }
        if let Some(v) = object.get("maxMvItems") {
            config.max_mv_items =
                bounded(v, 1, u64::from(HARD_MAX_MV_ITEMS), "maxMvItems")? as u32;
        }
        if let Some(v) = object.get("maxValueBytes") {
            config.max_value_bytes =
                bounded(v, 64, HARD_MAX_VALUE_BYTES as u64, "maxValueBytes")? as usize;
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
    pub rows_parsed: u64,
    pub bytes_read: u64,
    pub format_version: u32,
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

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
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
        self.progress.push((completed, total, message.into()));
        Ok(())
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
    #[error("malformed Outlook autocomplete file: {0}")]
    Malformed(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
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
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::Protocol(_) | Self::InvalidConfig(_) | Self::OutputLimit(_)
        )
    }
}

pub fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

pub fn input_basename(input: &InputMessage) -> String {
    if let Some(value) = input.metadata.get("basename").and_then(Value::as_str) {
        return value.to_owned();
    }
    if let Some(path) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        && let Some(value) = path.replace('\\', "/").rsplit('/').next()
    {
        return value.to_owned();
    }
    input
        .staged_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_owned()
}
