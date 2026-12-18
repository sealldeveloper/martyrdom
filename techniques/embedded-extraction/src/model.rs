use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.embedded.extraction";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_MEMBER_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_MEMBERS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_DEPTH: u32 = 8;
pub const HARD_MAX_COMPRESSION_RATIO: u64 = 600;
pub const HARD_MAX_NESTED_BYTES: u64 = (i64::MAX - 1) as u64;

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
    pub container: String,
    pub entry_index: u64,
    pub member_path: String,
    pub archive_format: String,
    pub container_depth: u32,
    pub parser: String,
    pub parser_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ParseConfig {
    pub output_directory: Option<PathBuf>,
    pub max_input_bytes: u64,
    pub max_member_bytes: u64,
    pub max_total_extracted_bytes: u64,
    pub max_members: u64,
    pub max_nesting_depth: u32,
    pub max_compression_ratio: u64,
    pub compression_ratio_min_bytes: u64,
    pub max_nested_archive_bytes: u64,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            output_directory: None,
            max_input_bytes: (i64::MAX - 1) as u64,
            max_member_bytes: (i64::MAX - 1) as u64,
            max_total_extracted_bytes: 512 * 1024 * 1024,
            max_members: 10_000,
            max_nesting_depth: 4,
            max_compression_ratio: 200,
            compression_ratio_min_bytes: 1024 * 1024,
            max_nested_archive_bytes: 32 * 1024 * 1024,
            progress_interval: 100,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Self {
        let mut config = Self::default();
        if let Some(path) = value.get("outputDirectory").and_then(Value::as_str) {
            if !path.is_empty() {
                config.output_directory = Some(PathBuf::from(path));
            }
        }
        if let Some(value) = value.get("maxInputBytes").and_then(Value::as_u64) {
            config.max_input_bytes = value.clamp(1, HARD_MAX_INPUT_BYTES);
        }
        if let Some(value) = value.get("maxMemberBytes").and_then(Value::as_u64) {
            config.max_member_bytes = value.clamp(1, HARD_MAX_MEMBER_BYTES);
        }
        if let Some(value) = value.get("maxTotalExtractedBytes").and_then(Value::as_u64) {
            config.max_total_extracted_bytes = value.clamp(1, HARD_MAX_TOTAL_BYTES);
        }
        if let Some(value) = value.get("maxMembers").and_then(Value::as_u64) {
            config.max_members = value.clamp(1, HARD_MAX_MEMBERS);
        }
        if let Some(value) = value.get("maxNestingDepth").and_then(Value::as_u64) {
            config.max_nesting_depth = value.min(HARD_MAX_DEPTH as u64) as u32;
        }
        if let Some(value) = value.get("maxCompressionRatio").and_then(Value::as_u64) {
            config.max_compression_ratio = value.clamp(1, HARD_MAX_COMPRESSION_RATIO);
        }
        if let Some(value) = value
            .get("compressionRatioMinBytes")
            .and_then(Value::as_u64)
        {
            config.compression_ratio_min_bytes = value.clamp(1, HARD_MAX_MEMBER_BYTES);
        }
        if let Some(value) = value.get("maxNestedArchiveBytes").and_then(Value::as_u64) {
            config.max_nested_archive_bytes = value.clamp(1, HARD_MAX_NESTED_BYTES);
        }
        if let Some(value) = value.get("progressInterval").and_then(Value::as_u64) {
            config.progress_interval = value.clamp(1, 100_000);
        }
        config
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub members_scanned: u64,
    pub bytes_extracted: u64,
    pub formats: BTreeMap<String, u64>,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("archive member exceeds configured byte limit ({actual} > {limit})")]
    MemberTooLarge { actual: u64, limit: u64 },
    #[error("total extracted bytes exceed configured limit ({actual} > {limit})")]
    TotalBytesLimit { actual: u64, limit: u64 },
    #[error("archive member count exceeds configured limit ({0})")]
    MemberLimit(u64),
    #[error("archive nesting depth exceeds configured limit ({0})")]
    DepthLimit(u32),
    #[error("suspicious compression ratio {actual}:1 exceeds configured limit {limit}:1")]
    CompressionRatio { actual: u64, limit: u64 },
    #[error("unsafe archive member path: {0}")]
    UnsafePath(String),
    #[error("controlled output directory is invalid: {0}")]
    InvalidOutputDirectory(String),
    #[error("malformed or unsupported archive: {0}")]
    MalformedArchive(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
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
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::MemberTooLarge { .. } => "MEMBER_TOO_LARGE",
            Self::TotalBytesLimit { .. } => "TOTAL_BYTES_LIMIT",
            Self::MemberLimit(_) => "MEMBER_LIMIT",
            Self::DepthLimit(_) => "DEPTH_LIMIT",
            Self::CompressionRatio { .. } => "ARCHIVE_BOMB",
            Self::UnsafePath(_) => "UNSAFE_MEMBER_PATH",
            Self::InvalidOutputDirectory(_) => "INVALID_OUTPUT_DIRECTORY",
            Self::MalformedArchive(_) => "MALFORMED_ARCHIVE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Zip(_) => "ZIP_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_))
    }
}
