use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.dji.drone";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_MAX_DAT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_DAT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_MEDIA_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_MEDIA_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_XMP_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_XMP_BYTES: usize = (isize::MAX - 1) as usize;
pub const DEFAULT_MAX_POINTS: u64 = 50_000;
pub const HARD_MAX_POINTS: u64 = 200_000;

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
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_type: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_number: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_dat_bytes: u64,
    pub max_media_bytes: u64,
    pub max_xmp_bytes: usize,
    pub max_points: u64,
    pub progress_interval_records: u64,
    pub default_timezone_offset_minutes: Option<i32>,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_dat_bytes: DEFAULT_MAX_DAT_BYTES,
            max_media_bytes: DEFAULT_MAX_MEDIA_BYTES,
            max_xmp_bytes: DEFAULT_MAX_XMP_BYTES,
            max_points: DEFAULT_MAX_POINTS,
            progress_interval_records: 1_000,
            default_timezone_offset_minutes: None,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxDatBytes") {
            config.max_dat_bytes = bounded_u64(value, 1_024, HARD_MAX_DAT_BYTES, "maxDatBytes")?;
        }
        if let Some(value) = value.get("maxMediaBytes") {
            config.max_media_bytes =
                bounded_u64(value, 1_024, HARD_MAX_MEDIA_BYTES, "maxMediaBytes")?;
        }
        if let Some(value) = value.get("maxXmpBytes") {
            config.max_xmp_bytes =
                bounded_u64(value, 1_024, HARD_MAX_XMP_BYTES as u64, "maxXmpBytes")? as usize;
        }
        if let Some(value) = value.get("maxPoints") {
            config.max_points = bounded_u64(value, 1, HARD_MAX_POINTS, "maxPoints")?;
        }
        if let Some(value) = value.get("progressIntervalRecords") {
            config.progress_interval_records =
                bounded_u64(value, 1, 100_000, "progressIntervalRecords")?;
        }
        if let Some(value) = value.get("defaultTimezoneOffsetMinutes") {
            let offset = value.as_i64().ok_or_else(|| {
                PluginError::InvalidConfig("defaultTimezoneOffsetMinutes must be an integer".into())
            })?;
            if !(-1439..=1439).contains(&offset) {
                return Err(PluginError::InvalidConfig(
                    "defaultTimezoneOffsetMinutes must be between -1439 and 1439".into(),
                ));
            }
            config.default_timezone_offset_minutes = Some(offset as i32);
        }
        Ok(config)
    }
}

fn bounded_u64(value: &Value, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
    let value = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(minimum..=maximum).contains(&value) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(value)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub formats: BTreeMap<String, u64>,
    pub records_scanned: u64,
    pub points_emitted: u64,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("unsupported or encrypted DJI format: {0}")]
    UnsupportedVersion(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("point limit reached ({0})")]
    PointLimit(u64),
    #[error("malformed DJI evidence: {0}")]
    MalformedEvidence(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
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
            Self::UnsupportedVersion(_) => "UNSUPPORTED_VERSION",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::PointLimit(_) => "POINT_LIMIT",
            Self::MalformedEvidence(_) => "MALFORMED_EVIDENCE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Xml(_) => "XML_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}
