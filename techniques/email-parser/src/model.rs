use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.email.parser";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_MESSAGE_BYTES: u64 = 64 * 1024 * 1024;
pub const HARD_MAX_MESSAGES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_MIME_PARTS: usize = 5_000;
pub const HARD_MAX_DECODED_BYTES_PER_MESSAGE: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_DECODED_BYTES_TOTAL: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_BODY_CHARS: usize = 1024 * 1024;
pub const HARD_MAX_NESTED_DEPTH: usize = 16;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_HEADER_VALUE_CHARS: usize = 16 * 1024;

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
    pub message_index: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_offset_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_offset_end: Option<u64>,
    pub message_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_part_index: Option<u64>,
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
    pub max_input_bytes: u64,
    pub max_message_bytes: u64,
    pub max_messages: u64,
    pub max_mime_parts: usize,
    pub max_decoded_bytes_per_message: u64,
    pub max_decoded_bytes_total: u64,
    pub max_body_chars: usize,
    pub max_nested_depth: usize,
    pub max_artifacts: u64,
    pub progress_interval: u64,
    pub include_bodies: bool,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_message_bytes: 32 * 1024 * 1024,
            max_messages: (i64::MAX - 1) as u64,
            max_mime_parts: 1_000,
            max_decoded_bytes_per_message: 64 * 1024 * 1024,
            max_decoded_bytes_total: 256 * 1024 * 1024,
            max_body_chars: 128 * 1024,
            max_nested_depth: 4,
            max_artifacts: (i64::MAX - 1) as u64,
            progress_interval: 100,
            include_bodies: true,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Self {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes").and_then(Value::as_u64) {
            config.max_input_bytes = value.clamp(1, HARD_MAX_INPUT_BYTES);
        }
        if let Some(value) = value.get("maxMessageBytes").and_then(Value::as_u64) {
            config.max_message_bytes = value.clamp(1, HARD_MAX_MESSAGE_BYTES);
        }
        if let Some(value) = value.get("maxMessages").and_then(Value::as_u64) {
            config.max_messages = value.clamp(1, HARD_MAX_MESSAGES);
        }
        if let Some(value) = value.get("maxMimeParts").and_then(Value::as_u64) {
            config.max_mime_parts = value.clamp(1, HARD_MAX_MIME_PARTS as u64) as usize;
        }
        if let Some(value) = value
            .get("maxDecodedBytesPerMessage")
            .and_then(Value::as_u64)
        {
            config.max_decoded_bytes_per_message =
                value.clamp(1, HARD_MAX_DECODED_BYTES_PER_MESSAGE);
        }
        if let Some(value) = value.get("maxDecodedBytesTotal").and_then(Value::as_u64) {
            config.max_decoded_bytes_total = value.clamp(1, HARD_MAX_DECODED_BYTES_TOTAL);
        }
        if let Some(value) = value.get("maxBodyChars").and_then(Value::as_u64) {
            config.max_body_chars = value.clamp(1, HARD_MAX_BODY_CHARS as u64) as usize;
        }
        if let Some(value) = value.get("maxNestedDepth").and_then(Value::as_u64) {
            config.max_nested_depth = value.clamp(0, HARD_MAX_NESTED_DEPTH as u64) as usize;
        }
        if let Some(value) = value.get("maxArtifacts").and_then(Value::as_u64) {
            config.max_artifacts = value.clamp(1, HARD_MAX_ARTIFACTS);
        }
        if let Some(value) = value.get("progressInterval").and_then(Value::as_u64) {
            config.progress_interval = value.clamp(1, 10_000);
        }
        if let Some(value) = value.get("includeBodies").and_then(Value::as_bool) {
            config.include_bodies = value;
        }
        config
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub messages: u64,
    pub attachments: u64,
    pub relationships: u64,
    pub warnings: u64,
    pub skipped_messages: u64,
    pub decoded_bytes: u64,
    pub formats: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_required: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompoundFormat {
    OutlookPst,
    OutlookOst,
    OutlookPstOrOst,
    OutlookMsg,
}

impl CompoundFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OutlookPst => "outlook-pst",
            Self::OutlookOst => "outlook-ost",
            Self::OutlookPstOrOst => "outlook-pst-or-ost",
            Self::OutlookMsg => "outlook-msg",
        }
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported email input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("message exceeds configured byte limit ({actual} > {limit})")]
    MessageTooLarge { actual: u64, limit: u64 },
    #[error("malformed email message: {0}")]
    MalformedMessage(String),
    #[error("MIME part limit exceeded ({actual} > {limit})")]
    MimePartLimit { actual: usize, limit: usize },
    #[error("decoded MIME byte limit exceeded ({actual} > {limit})")]
    DecodedByteLimit { actual: u64, limit: u64 },
    #[error("message limit reached ({0})")]
    MessageLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("compound mail adapter failed: {0}")]
    Adapter(String),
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
            Self::MessageTooLarge { .. } => "MESSAGE_TOO_LARGE",
            Self::MalformedMessage(_) => "MALFORMED_MESSAGE",
            Self::MimePartLimit { .. } => "MIME_PART_LIMIT",
            Self::DecodedByteLimit { .. } => "DECODED_BYTE_LIMIT",
            Self::MessageLimit(_) => "MESSAGE_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Adapter(_) => "ADAPTER_ERROR",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_))
    }
}
