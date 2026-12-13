use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::mapping::ExtensionCatalog;

pub const PLUGIN_ID: &str = "org.postmortem.extension.mismatch";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_MAX_READ_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_READ_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_READ_CHUNK_BYTES: usize = 64 * 1024;
pub const HARD_MAX_READ_CHUNK_BYTES: usize = 256 * 1024;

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
    pub parser: String,
    pub parser_version: String,
    pub mapping_database: String,
    pub mapping_version: String,
    pub mime_evidence_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_id: Option<String>,
    pub bytes_examined: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub byte_ranges: Vec<ByteRange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
pub enum CheckType {
    All,
    NoText,
    MediaAndExecutable,
}

impl CheckType {
    fn from_value(value: Option<&Value>) -> Result<Self, PluginError> {
        match value.and_then(Value::as_str).unwrap_or("all") {
            "all" => Ok(Self::All),
            "no_text" | "noText" => Ok(Self::NoText),
            "media_and_executable" | "mediaAndExecutable" => Ok(Self::MediaAndExecutable),
            other => Err(PluginError::InvalidConfig(format!(
                "checkType must be all, no_text, or media_and_executable (got {other:?})"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParseConfig {
    pub skip_known_files: bool,
    pub skip_extensionless: bool,
    pub skip_deleted_files: bool,
    pub analyze_ambiguous: bool,
    pub local_detection: bool,
    pub verify_metadata_detection: bool,
    pub minimum_confidence_score: u8,
    pub max_read_bytes: usize,
    pub read_chunk_bytes: usize,
    pub check_type: CheckType,
    pub catalog: ExtensionCatalog,
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if !value.is_object() && !value.is_null() {
            return Err(PluginError::InvalidConfig(
                "start config must be a JSON object".into(),
            ));
        }
        let max_read_bytes = bounded_usize(
            value.get("maxReadBytes"),
            DEFAULT_MAX_READ_BYTES,
            512,
            HARD_MAX_READ_BYTES,
            "maxReadBytes",
        )?;
        let read_chunk_bytes = bounded_usize(
            value.get("readChunkBytes"),
            DEFAULT_READ_CHUNK_BYTES,
            512,
            HARD_MAX_READ_CHUNK_BYTES.min(max_read_bytes),
            "readChunkBytes",
        )?;
        let minimum_confidence_score = value
            .get("minimumConfidenceScore")
            .map(|value| {
                value.as_u64().ok_or_else(|| {
                    PluginError::InvalidConfig("minimumConfidenceScore must be an integer".into())
                })
            })
            .transpose()?
            .unwrap_or(70);
        if minimum_confidence_score > 100 {
            return Err(PluginError::InvalidConfig(
                "minimumConfidenceScore must be between 0 and 100".into(),
            ));
        }

        Ok(Self {
            skip_known_files: bool_value(value, "skipKnownFiles", true)?,
            skip_extensionless: bool_value(value, "skipExtensionless", true)?,
            skip_deleted_files: bool_value(value, "skipDeletedFiles", true)?,
            analyze_ambiguous: bool_value(value, "analyzeAmbiguous", false)?,
            local_detection: bool_value(value, "localDetection", true)?,
            verify_metadata_detection: bool_value(value, "verifyMetadataDetection", false)?,
            minimum_confidence_score: minimum_confidence_score as u8,
            max_read_bytes,
            read_chunk_bytes,
            check_type: CheckType::from_value(value.get("checkType"))?,
            catalog: ExtensionCatalog::from_config(value)?,
        })
    }
}

fn bool_value(value: &Value, name: &str, default: bool) -> Result<bool, PluginError> {
    value
        .get(name)
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be a boolean")))
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn bounded_usize(
    value: Option<&Value>,
    default: usize,
    minimum: usize,
    maximum: usize,
    name: &str,
) -> Result<usize, PluginError> {
    let Some(value) = value else {
        return Ok(default.clamp(minimum, maximum));
    };
    let number = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    let number = usize::try_from(number)
        .map_err(|_| PluginError::InvalidConfig(format!("{name} is too large")))?;
    if !(minimum..=maximum).contains(&number) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(number)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub checked: u64,
    pub matched: u64,
    pub mismatched: u64,
    pub skipped_known: u64,
    pub skipped_extensionless: u64,
    pub skipped_deleted: u64,
    pub skipped_ambiguous: u64,
    pub skipped_unsupported_mime: u64,
    pub skipped_low_confidence: u64,
    pub skipped_scope: u64,
    pub detected_types: BTreeMap<String, u64>,
}

impl ParseStats {
    pub(crate) fn record_type(&mut self, mime_type: &str) {
        *self.detected_types.entry(mime_type.to_owned()).or_default() += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid embedded extension mapping: {0}")]
    MappingDatabase(String),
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
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::MappingDatabase(_) => "MAPPING_DATABASE_ERROR",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::UnsupportedInput(_) | Self::Io(_)
        )
    }
}
