use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const TECHNIQUE_ID: &str = "org.postmortem.data-source.integrity";
pub const HARD_MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
pub const HARD_MAX_SEGMENTS: usize = 16_384;
pub const HARD_MAX_CHECKPOINT_BYTES: u64 = 256 * 1024;
pub const HARD_MAX_LABEL_BYTES: usize = 4_096;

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
    pub byte_offset: u64,
    pub byte_length: u64,
    pub parser: String,
    pub parser_version: String,
    pub segment_count: usize,
    pub hash_scope: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_hashed: u64,
    pub segment_count: usize,
    pub verification_passed: u64,
    pub verification_failed: u64,
    pub expected_hashes_missing: u64,
    pub resumed_from_checkpoint: bool,
    pub records: BTreeMap<String, u64>,
}

impl ParseStats {
    pub fn record(&mut self, kind: &str) {
        self.artifacts += 1;
        *self.records.entry(kind.to_owned()).or_default() += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("invalid configuration: {0}")]
    InvalidConfiguration(String),
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("ambiguous split-image segment order: {0}")]
    AmbiguousSegmentOrder(String),
    #[error("split-image segment sequence is incomplete: {0}")]
    MissingSegment(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("expected hash conflict for {algorithm}: {details}")]
    ExpectedHashConflict { algorithm: String, details: String },
    #[error("invalid expected hash: {0}")]
    InvalidExpectedHash(String),
    #[error("checkpoint is invalid or stale: {0}")]
    InvalidCheckpoint(String),
    #[error("checkpoint exceeds the hard size limit")]
    CheckpointTooLarge,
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
            Self::InvalidConfiguration(_) => "INVALID_CONFIGURATION",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::AmbiguousSegmentOrder(_) => "AMBIGUOUS_SEGMENT_ORDER",
            Self::MissingSegment(_) => "MISSING_SEGMENT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::ExpectedHashConflict { .. } => "EXPECTED_HASH_CONFLICT",
            Self::InvalidExpectedHash(_) => "INVALID_EXPECTED_HASH",
            Self::InvalidCheckpoint(_) => "INVALID_CHECKPOINT",
            Self::CheckpointTooLarge => "CHECKPOINT_TOO_LARGE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Cancelled
                | Self::UnsupportedInput(_)
                | Self::AmbiguousSegmentOrder(_)
                | Self::MissingSegment(_)
                | Self::InputTooLarge { .. }
                | Self::InvalidCheckpoint(_)
                | Self::Io(_)
        )
    }
}

pub fn sanitize_text(value: &str, max_bytes: usize) -> String {
    let mut output = String::with_capacity(value.len().min(max_bytes));
    for character in value.chars() {
        if output.len() >= max_bytes {
            break;
        }
        let replacement = if character.is_control() && !matches!(character, '\t' | '\n' | '\r') {
            '�'
        } else {
            character
        };
        if output.len() + replacement.len_utf8() > max_bytes {
            break;
        }
        output.push(replacement);
    }
    output.trim().to_owned()
}

pub fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(|value| sanitize_text(value, HARD_MAX_LABEL_BYTES))
}

pub fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath", "name"])
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("input:{}", sanitize_text(&input.input_id, 512)))
}
