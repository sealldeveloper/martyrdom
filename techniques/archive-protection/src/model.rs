use std::{collections::BTreeSet, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.archive.protection";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PARSER_VERSION: &str = "martyrdom-archive-protection/1";

const DEFAULT_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_HEADER_BYTES: u64 = (i64::MAX - 1) as u64;
const HARD_MAX_HEADER_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_ENTRIES: u64 = (i64::MAX - 1) as u64;
const HARD_MAX_ENTRIES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_EVIDENCE_RANGES: usize = 256;
const HARD_MAX_EVIDENCE_RANGES: usize = 4096;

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

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_header_bytes: u64,
    pub max_entries: u64,
    pub max_evidence_ranges: usize,
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if !value.is_object() && !value.is_null() {
            return Err(PluginError::InvalidConfig(
                "start config must be an object".into(),
            ));
        }
        Ok(Self {
            max_input_bytes: bounded_u64(
                value,
                "maxInputBytes",
                DEFAULT_MAX_INPUT_BYTES,
                1,
                HARD_MAX_INPUT_BYTES,
            )?,
            max_header_bytes: bounded_u64(
                value,
                "maxHeaderBytes",
                DEFAULT_MAX_HEADER_BYTES,
                32,
                HARD_MAX_HEADER_BYTES,
            )?,
            max_entries: bounded_u64(
                value,
                "maxEntries",
                DEFAULT_MAX_ENTRIES,
                1,
                HARD_MAX_ENTRIES,
            )?,
            max_evidence_ranges: bounded_u64(
                value,
                "maxEvidenceRanges",
                DEFAULT_MAX_EVIDENCE_RANGES as u64,
                1,
                HARD_MAX_EVIDENCE_RANGES as u64,
            )? as usize,
        })
    }
}

fn bounded_u64(
    value: &Value,
    key: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, PluginError> {
    let result = value
        .get(key)
        .map(|item| {
            item.as_u64().ok_or_else(|| {
                PluginError::InvalidConfig(format!("{key} must be an unsigned integer"))
            })
        })
        .transpose()?
        .unwrap_or(default);
    if !(minimum..=maximum).contains(&result) {
        return Err(PluginError::InvalidConfig(format!(
            "{key} must be between {minimum} and {maximum}"
        )));
    }
    Ok(result)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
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
    pub parser: String,
    pub parser_version: String,
    pub bytes_examined: u64,
    pub file_size: u64,
    pub byte_ranges: Vec<ByteRange>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ByteRange {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionStatus {
    Encrypted,
    NotEncrypted,
    Indeterminate,
}

impl ProtectionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Encrypted => "encrypted",
            Self::NotEncrypted => "not_encrypted",
            Self::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Analysis {
    pub format: &'static str,
    pub format_version: String,
    pub status: ProtectionStatus,
    pub header_encrypted: Option<bool>,
    pub entry_count: Option<u64>,
    pub encrypted_entry_count: Option<u64>,
    pub clear_entry_count: Option<u64>,
    pub encrypted_stream_count: Option<u64>,
    pub encryption_methods: BTreeSet<String>,
    pub complete: bool,
    pub partial_reasons: Vec<String>,
    pub evidence: Vec<ByteRange>,
    pub bytes_examined: u64,
}

impl Analysis {
    pub fn new(format: &'static str, version: impl Into<String>) -> Self {
        Self {
            format,
            format_version: version.into(),
            status: ProtectionStatus::Indeterminate,
            header_encrypted: Some(false),
            entry_count: None,
            encrypted_entry_count: None,
            clear_entry_count: None,
            encrypted_stream_count: None,
            encryption_methods: BTreeSet::new(),
            complete: true,
            partial_reasons: Vec::new(),
            evidence: Vec::new(),
            bytes_examined: 0,
        }
    }

    pub fn evidence(&mut self, offset: u64, length: u64, config: &ParseConfig) {
        if self.evidence.len() < config.max_evidence_ranges {
            self.evidence.push(ByteRange { offset, length });
        } else if !self
            .partial_reasons
            .iter()
            .any(|v| v == "evidence_range_limit")
        {
            self.partial_reasons.push("evidence_range_limit".into());
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_examined: u64,
    pub encrypted: u64,
    pub not_encrypted: u64,
    pub indeterminate: u64,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("malformed archive: {0}")]
    Malformed(String),
    #[error("configured bound exceeded: {0}")]
    Limit(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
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
            Self::Malformed(_) => "MALFORMED_ARCHIVE",
            Self::Limit(_) => "LIMIT_EXCEEDED",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Cancelled
                | Self::UnsupportedInput(_)
                | Self::Malformed(_)
                | Self::Limit(_)
                | Self::Io(_)
        )
    }
}
