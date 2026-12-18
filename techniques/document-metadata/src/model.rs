use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.document.metadata";
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARCHIVE_ENTRIES: usize = 10_000;
pub const HARD_MAX_UNCOMPRESSED_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_METADATA_MEMBER_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_PARSED_METADATA_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_STRING_CHARS: usize = 16 * 1024;
pub const HARD_MAX_EXTERNAL_REFERENCES: usize = 1_000;
pub const HARD_MAX_ARTIFACTS: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_ZIP_RATIO: u64 = 200;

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
    pub provenance: Value,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_archive_entries: usize,
    pub max_uncompressed_bytes: u64,
    pub max_metadata_member_bytes: u64,
    pub max_parsed_metadata_bytes: u64,
    pub max_string_chars: usize,
    pub max_external_references: usize,
    pub max_artifacts: usize,
    pub max_zip_ratio: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_archive_entries: 5_000,
            max_uncompressed_bytes: (i64::MAX - 1) as u64,
            max_metadata_member_bytes: 1024 * 1024,
            max_parsed_metadata_bytes: 8 * 1024 * 1024,
            max_string_chars: 8 * 1024,
            max_external_references: 500,
            max_artifacts: (isize::MAX - 1) as usize,
            max_zip_ratio: 100,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Self {
        let mut config = Self::default();
        macro_rules! bounded_u64 {
            ($key:literal, $field:ident, $hard:expr) => {
                if let Some(v) = value.get($key).and_then(Value::as_u64) {
                    config.$field = v.clamp(1, $hard);
                }
            };
        }
        bounded_u64!("maxInputBytes", max_input_bytes, HARD_MAX_INPUT_BYTES);
        bounded_u64!(
            "maxUncompressedBytes",
            max_uncompressed_bytes,
            HARD_MAX_UNCOMPRESSED_BYTES
        );
        bounded_u64!(
            "maxMetadataMemberBytes",
            max_metadata_member_bytes,
            HARD_MAX_METADATA_MEMBER_BYTES
        );
        bounded_u64!(
            "maxParsedMetadataBytes",
            max_parsed_metadata_bytes,
            HARD_MAX_PARSED_METADATA_BYTES
        );
        bounded_u64!("maxZipRatio", max_zip_ratio, HARD_MAX_ZIP_RATIO);
        if let Some(v) = value.get("maxArchiveEntries").and_then(Value::as_u64) {
            config.max_archive_entries = v.clamp(1, HARD_MAX_ARCHIVE_ENTRIES as u64) as usize;
        }
        if let Some(v) = value.get("maxStringChars").and_then(Value::as_u64) {
            config.max_string_chars = v.clamp(1, HARD_MAX_STRING_CHARS as u64) as usize;
        }
        if let Some(v) = value.get("maxExternalReferences").and_then(Value::as_u64) {
            config.max_external_references =
                v.clamp(1, HARD_MAX_EXTERNAL_REFERENCES as u64) as usize;
        }
        if let Some(v) = value.get("maxArtifacts").and_then(Value::as_u64) {
            config.max_artifacts = v.clamp(1, HARD_MAX_ARTIFACTS as u64) as usize;
        }
        config
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub metadata_artifacts: u64,
    pub external_references: u64,
    pub warnings: u64,
    pub parsed_metadata_bytes: u64,
    pub cancelled: bool,
    pub format: String,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported document input")]
    UnsupportedInput,
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("archive entry limit exceeded ({actual} > {limit})")]
    ArchiveEntryLimit { actual: usize, limit: usize },
    #[error("archive declared uncompressed byte limit exceeded ({actual} > {limit})")]
    UncompressedLimit { actual: u64, limit: u64 },
    #[error("archive member {member:?} exceeds metadata byte limit ({actual} > {limit})")]
    MetadataMemberLimit {
        member: String,
        actual: u64,
        limit: u64,
    },
    #[error("archive member {member:?} exceeds compression-ratio limit")]
    CompressionRatio { member: String },
    #[error("parsed metadata byte limit exceeded ({actual} > {limit})")]
    ParsedMetadataLimit { actual: u64, limit: u64 },
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(usize),
    #[error("malformed document: {0}")]
    Malformed(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::ArchiveEntryLimit { .. } => "ARCHIVE_ENTRY_LIMIT",
            Self::UncompressedLimit { .. } => "UNCOMPRESSED_BYTE_LIMIT",
            Self::MetadataMemberLimit { .. } => "METADATA_MEMBER_LIMIT",
            Self::CompressionRatio { .. } => "COMPRESSION_RATIO_LIMIT",
            Self::ParsedMetadataLimit { .. } => "PARSED_METADATA_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::Malformed(_) => "MALFORMED_DOCUMENT",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Zip(_) => "MALFORMED_ARCHIVE",
        }
    }

    pub fn recoverable(&self) -> bool {
        true
    }
}
