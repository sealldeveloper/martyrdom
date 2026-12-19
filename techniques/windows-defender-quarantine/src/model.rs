use std::{fs, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.defender-quarantine";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const CONTAINER_HEADER_LEN: usize = 0x3C;
pub const DEFAULT_MAX_INPUT_BYTES: u64 = 128 * 1024 * 1024;
pub const HARD_MAX_INPUT_BYTES: u64 = 128 * 1024 * 1024;
pub const HARD_MAX_ENTRIES_INPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_DERIVED_BYTES: u64 = 128 * 1024 * 1024;
pub const HARD_MAX_DERIVED_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_MAX_ENTRIES_RECORDS: usize = 4_096;
pub const HARD_MAX_ENTRIES_RECORDS: usize = 16_384;
pub const MAX_PROTOCOL_OUTPUT_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Entry,
    ResourceData,
}

impl RecordKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::ResourceData => "resource_data",
        }
    }

    pub fn format_name(self) -> &'static str {
        match self {
            Self::Entry => "defender_quarantine_entry",
            Self::ResourceData => "defender_quarantine_resource_data",
        }
    }
}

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
    pub parser: String,
    pub parser_version: String,
    pub format: String,
    pub schema_version: String,
    pub locator: String,
    pub byte_offset: u64,
    pub byte_length: u64,
    pub data_byte_offset: u64,
    pub data_byte_length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: &'static str,
    pub mime_type: &'static str,
    pub sensitivity: &'static str,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
    pub source_offset: u64,
    pub source_length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct QuarantineConfig {
    /// Opt-in flag to materialize decrypted quarantined malware samples to disk.
    /// Defaults to `false` (safe metadata and hash extraction only).
    pub extract_quarantined_sample: bool,
    pub output_directory: Option<PathBuf>,
    pub max_input_bytes: u64,
    pub max_derived_bytes: u64,
    pub max_entries_records: usize,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            extract_quarantined_sample: false,
            output_directory: None,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_derived_bytes: DEFAULT_MAX_DERIVED_BYTES,
            max_entries_records: DEFAULT_MAX_ENTRIES_RECORDS,
        }
    }
}

impl QuarantineConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if value.is_null() {
            return Ok(config);
        }
        let object = value
            .as_object()
            .ok_or_else(|| PluginError::InvalidConfig("config must be a JSON object".into()))?;
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "extractQuarantinedSample"
                    | "outputDirectory"
                    | "maxInputBytes"
                    | "maxDerivedBytes"
                    | "maxEntriesRecords"
            ) {
                return Err(PluginError::InvalidConfig(format!(
                    "unsupported config key {key:?}"
                )));
            }
        }
        if let Some(v) = object.get("extractQuarantinedSample") {
            config.extract_quarantined_sample = v.as_bool().ok_or_else(|| {
                PluginError::InvalidConfig("extractQuarantinedSample must be a boolean".into())
            })?;
        }
        if let Some(v) = object.get("maxInputBytes") {
            config.max_input_bytes = bounded_u64(
                v,
                CONTAINER_HEADER_LEN as u64,
                HARD_MAX_INPUT_BYTES,
                "maxInputBytes",
            )?;
        }
        if let Some(v) = object.get("maxDerivedBytes") {
            config.max_derived_bytes =
                bounded_u64(v, 1, HARD_MAX_DERIVED_BYTES, "maxDerivedBytes")?;
        }
        if let Some(v) = object.get("maxEntriesRecords") {
            config.max_entries_records = bounded_u64(
                v,
                1,
                HARD_MAX_ENTRIES_RECORDS as u64,
                "maxEntriesRecords",
            )? as usize;
        }
        if let Some(v) = object.get("outputDirectory")
            && !v.is_null()
        {
            let raw = v.as_str().ok_or_else(|| {
                PluginError::InvalidConfig("outputDirectory must be a string".into())
            })?;
            if raw.is_empty() || raw.contains('\0') {
                return Err(PluginError::InvalidConfig(
                    "outputDirectory must be a valid non-empty path".into(),
                ));
            }
            let path = PathBuf::from(raw);
            validate_output_directory(&path)?;
            config.output_directory = Some(path);
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        if !(CONTAINER_HEADER_LEN as u64..=HARD_MAX_INPUT_BYTES).contains(&self.max_input_bytes) {
            return Err(PluginError::InvalidConfig(format!(
                "maxInputBytes must be between {CONTAINER_HEADER_LEN} and {HARD_MAX_INPUT_BYTES}"
            )));
        }
        if !(1..=HARD_MAX_DERIVED_BYTES).contains(&self.max_derived_bytes) {
            return Err(PluginError::InvalidConfig(format!(
                "maxDerivedBytes must be between 1 and {HARD_MAX_DERIVED_BYTES}"
            )));
        }
        if !(1..=HARD_MAX_ENTRIES_RECORDS).contains(&self.max_entries_records) {
            return Err(PluginError::InvalidConfig(format!(
                "maxEntriesRecords must be between 1 and {HARD_MAX_ENTRIES_RECORDS}"
            )));
        }
        if let Some(dir) = &self.output_directory {
            validate_output_directory(dir)?;
        }
        Ok(())
    }
}

pub fn validate_output_directory(path: &std::path::Path) -> Result<(), PluginError> {
    if !path.is_absolute() {
        return Err(PluginError::InvalidConfig(
            "outputDirectory must be an absolute path".into(),
        ));
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| {
        PluginError::InvalidConfig("outputDirectory does not exist or is inaccessible".into())
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        return Err(PluginError::InvalidConfig(
            "outputDirectory must be an existing non-symlink directory".into(),
        ));
    }
    Ok(())
}

fn bounded_u64(value: &Value, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
    let parsed = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(minimum..=maximum).contains(&parsed) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(parsed)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub entries_parsed: u64,
    pub bytes_read: u64,
    pub derived_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_kind: Option<RecordKind>,
    pub materialized: bool,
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
    #[error("malformed Windows Defender quarantine file: {0}")]
    Malformed(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("derived file export failed: {0}")]
    ExportFailed(String),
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
            Self::Malformed(_) => "MALFORMED_DEFENDER_QUARANTINE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::ExportFailed(_) => "EXPORT_FAILED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}

pub fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(|s| s.replace('\\', "/"))
        .unwrap_or_else(|| input.staged_path.display().to_string())
}
