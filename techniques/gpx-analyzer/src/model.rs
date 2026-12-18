use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.gpx.analyzer";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_XML_DEPTH: usize = 64;
pub const HARD_MAX_XML_DEPTH: usize = 128;
pub const DEFAULT_MAX_XML_EVENTS: u64 = 2_000_000;
pub const HARD_MAX_XML_EVENTS: u64 = 8_000_000;
pub const DEFAULT_MAX_POINTS: u64 = 25_000;
pub const HARD_MAX_POINTS: u64 = 100_000;
pub const DEFAULT_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;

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
    pub gpx_version: String,
    pub xml_path: String,
    pub byte_offset: u64,
    pub byte_length: u64,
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
    pub max_input_bytes: u64,
    pub max_xml_depth: usize,
    pub max_xml_events: u64,
    pub max_points: u64,
    pub max_text_bytes: usize,
    pub progress_interval_events: u64,
    pub default_timezone_offset_minutes: Option<i32>,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_xml_depth: DEFAULT_MAX_XML_DEPTH,
            max_xml_events: DEFAULT_MAX_XML_EVENTS,
            max_points: DEFAULT_MAX_POINTS,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            progress_interval_events: 10_000,
            default_timezone_offset_minutes: None,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(value) = value.get("maxInputBytes") {
            config.max_input_bytes =
                bounded_u64(value, 1_024, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(value) = value.get("maxXmlDepth") {
            config.max_xml_depth =
                bounded_u64(value, 4, HARD_MAX_XML_DEPTH as u64, "maxXmlDepth")? as usize;
        }
        if let Some(value) = value.get("maxXmlEvents") {
            config.max_xml_events = bounded_u64(value, 100, HARD_MAX_XML_EVENTS, "maxXmlEvents")?;
        }
        if let Some(value) = value.get("maxPoints") {
            config.max_points = bounded_u64(value, 1, HARD_MAX_POINTS, "maxPoints")?;
        }
        if let Some(value) = value.get("maxTextBytes") {
            config.max_text_bytes =
                bounded_u64(value, 64, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(value) = value.get("progressIntervalEvents") {
            config.progress_interval_events =
                bounded_u64(value, 100, 1_000_000, "progressIntervalEvents")?;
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
    pub xml_events: u64,
    pub point_records_seen: u64,
    pub points: u64,
    pub waypoints: u64,
    pub routes: u64,
    pub tracks: u64,
    pub artifact_types: BTreeMap<String, u64>,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("unsupported GPX document: {0}")]
    UnsupportedGpx(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("XML depth limit reached ({0})")]
    XmlDepthLimit(usize),
    #[error("XML event limit reached ({0})")]
    XmlEventLimit(u64),
    #[error("GPX point limit reached ({0})")]
    PointLimit(u64),
    #[error("XML document type declarations and external entities are not allowed")]
    UnsafeXml,
    #[error("malformed GPX evidence: {0}")]
    MalformedGpx(String),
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
            Self::UnsupportedGpx(_) => "UNSUPPORTED_GPX",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::XmlDepthLimit(_) => "XML_DEPTH_LIMIT",
            Self::XmlEventLimit(_) => "XML_EVENT_LIMIT",
            Self::PointLimit(_) => "POINT_LIMIT",
            Self::UnsafeXml => "UNSAFE_XML",
            Self::MalformedGpx(_) => "MALFORMED_GPX",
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
