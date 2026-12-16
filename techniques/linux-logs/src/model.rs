use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.linux.logs";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const HARD_MAX_DECODED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const HARD_MAX_TOTAL_INPUT_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const HARD_MAX_ARTIFACTS: u64 = 2_000_000;
pub const HARD_MAX_RECORDS: u64 = 20_000_000;
pub const HARD_MAX_TEXT_BYTES: usize = 1024 * 1024;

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
    pub locator: String,
    pub schema_version: String,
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

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_decoded_bytes: u64,
    pub max_total_input_bytes: u64,
    pub max_artifacts: u64,
    pub max_records: u64,
    pub max_text_bytes: usize,
    pub progress_interval: u64,
    pub syslog_year: Option<i32>,
    pub timezone_offset_minutes: Option<i32>,
    pub repeated_failure_threshold: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: 1024 * 1024 * 1024,
            max_decoded_bytes: 2 * 1024 * 1024 * 1024,
            max_total_input_bytes: 8 * 1024 * 1024 * 1024,
            max_artifacts: 500_000,
            max_records: 5_000_000,
            max_text_bytes: 256 * 1024,
            progress_interval: 1000,
            syslog_year: None,
            timezone_offset_minutes: None,
            repeated_failure_threshold: 5,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut c = Self::default();
        if let Some(v) = value.get("maxInputBytes") {
            c.max_input_bytes = bounded(v, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = value.get("maxDecodedBytes") {
            c.max_decoded_bytes = bounded(v, 1, HARD_MAX_DECODED_BYTES, "maxDecodedBytes")?;
        }
        if let Some(v) = value.get("maxTotalInputBytes") {
            c.max_total_input_bytes =
                bounded(v, 1, HARD_MAX_TOTAL_INPUT_BYTES, "maxTotalInputBytes")?;
        }
        if let Some(v) = value.get("maxArtifacts") {
            c.max_artifacts = bounded(v, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(v) = value.get("maxRecords") {
            c.max_records = bounded(v, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(v) = value.get("maxTextBytes") {
            c.max_text_bytes =
                bounded(v, 256, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(v) = value.get("progressInterval") {
            c.progress_interval = bounded(v, 1, 100_000, "progressInterval")?;
        }
        if let Some(v) = value.get("syslogYear") {
            let y = v.as_i64().ok_or_else(|| {
                PluginError::InvalidConfig("syslogYear must be an integer".into())
            })?;
            if !(1970..=9999).contains(&y) {
                return Err(PluginError::InvalidConfig(
                    "syslogYear must be between 1970 and 9999".into(),
                ));
            }
            c.syslog_year = Some(y as i32);
        }
        if let Some(v) = value.get("timezoneOffsetMinutes") {
            let n = v.as_i64().ok_or_else(|| {
                PluginError::InvalidConfig("timezoneOffsetMinutes must be an integer".into())
            })?;
            if !(-1439..=1439).contains(&n) {
                return Err(PluginError::InvalidConfig(
                    "timezoneOffsetMinutes must be between -1439 and 1439".into(),
                ));
            }
            c.timezone_offset_minutes = Some(n as i32);
        }
        if let Some(v) = value.get("repeatedFailureThreshold") {
            c.repeated_failure_threshold = bounded(v, 2, 10_000, "repeatedFailureThreshold")?;
        }
        if c.max_input_bytes > c.max_total_input_bytes {
            return Err(PluginError::InvalidConfig(
                "maxInputBytes cannot exceed maxTotalInputBytes".into(),
            ));
        }
        Ok(c)
    }
}
fn bounded(v: &Value, min: u64, max: u64, name: &str) -> Result<u64, PluginError> {
    let n = v
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(min..=max).contains(&n) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(n)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub bytes_read: u64,
    pub artifact_types: BTreeMap<String, u64>,
}
impl ParseStats {
    pub fn record(&mut self, t: &str) {
        self.artifacts = self.artifacts.saturating_add(1);
        *self.artifact_types.entry(t.into()).or_default() += 1;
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
    #[error("decoded input exceeds configured byte limit ({actual} > {limit})")]
    DecodedTooLarge { actual: u64, limit: u64 },
    #[error("decoded log line exceeds configured text limit ({actual} > {limit})")]
    TextTooLarge { actual: usize, limit: usize },
    #[error("run exceeds configured aggregate byte limit ({actual} > {limit})")]
    TotalInputTooLarge { actual: u64, limit: u64 },
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("malformed evidence: {0}")]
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
            Self::DecodedTooLarge { .. } => "DECODED_TOO_LARGE",
            Self::TextTooLarge { .. } => "TEXT_TOO_LARGE",
            Self::TotalInputTooLarge { .. } => "TOTAL_INPUT_TOO_LARGE",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool {
        matches!(self, Self::UnsupportedInput(_) | Self::Malformed(_))
    }
}

pub fn source_name(i: &InputMessage) -> String {
    i.metadata
        .get("source_path")
        .or_else(|| i.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(normalize_source_path)
        .unwrap_or_else(|| normalize_source_path(&i.staged_path.to_string_lossy()))
}
pub fn normalize_source_path(p: &str) -> String {
    let p = p.replace('\\', "/");
    if p.starts_with('/') {
        p
    } else {
        format!("/{p}")
    }
}
pub fn input_basename(i: &InputMessage) -> String {
    i.metadata
        .get("basename")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| source_name(i).rsplit('/').next().map(str::to_owned))
        .unwrap_or_default()
}
pub fn provenance(
    i: &InputMessage,
    format: &str,
    locator: impl Into<String>,
    off: Option<u64>,
    len: Option<u64>,
) -> Provenance {
    Provenance {
        source: source_name(i),
        source_object_id: i.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: format.into(),
        locator: locator.into(),
        schema_version: "1".into(),
        byte_offset: off,
        byte_length: len,
    }
}
