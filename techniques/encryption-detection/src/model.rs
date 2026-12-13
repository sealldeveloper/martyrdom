use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.postmortem.encryption.detection";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DETECTOR_VERSION: &str = "postmortem-encryption-signatures/1";

const DEFAULT_MINIMUM_ENTROPY: f64 = 7.5;
const DEFAULT_MINIMUM_FILE_SIZE: u64 = 5 * 1024 * 1024;
const DEFAULT_MAX_SAMPLE_BYTES: usize = 16 * 1024 * 1024;
const HARD_MAX_SAMPLE_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_REGION_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_REGIONS: usize = 256;
const HARD_MAX_REGIONS: usize = 1024;
const DEFAULT_SPECIALIZED_SCAN_BYTES: usize = 8 * 1024 * 1024;
const HARD_SPECIALIZED_SCAN_BYTES: usize = 32 * 1024 * 1024;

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
    pub detector_version: String,
    pub method: String,
    pub bytes_examined: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub byte_ranges: Vec<ByteRange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ByteRange {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct EntropyRegion {
    pub offset: u64,
    pub length: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ParseConfig {
    pub minimum_entropy: f64,
    pub minimum_file_size: u64,
    pub file_size_multiple_512: bool,
    pub max_sample_bytes: usize,
    pub region_bytes: usize,
    pub max_regions: usize,
    pub max_reported_regions: usize,
    pub specialized_scan_bytes: usize,
    pub skip_known_good: bool,
    pub analyze_slack: bool,
    pub suppress_known_compressed: bool,
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if !value.is_object() && !value.is_null() {
            return Err(PluginError::InvalidConfig(
                "start config must be a JSON object".into(),
            ));
        }
        let minimum_entropy = number(value, "minimumEntropy", DEFAULT_MINIMUM_ENTROPY)?;
        if !(6.0..=8.0).contains(&minimum_entropy) {
            return Err(PluginError::InvalidConfig(
                "minimumEntropy must be between 6.0 and 8.0".into(),
            ));
        }
        let minimum_file_size = bounded_u64(
            value,
            "minimumFileSize",
            DEFAULT_MINIMUM_FILE_SIZE,
            0,
            1 << 40,
        )?;
        let max_sample_bytes = bounded_usize(
            value,
            "maxSampleBytes",
            DEFAULT_MAX_SAMPLE_BYTES,
            4096,
            HARD_MAX_SAMPLE_BYTES,
        )?;
        let region_bytes = bounded_usize(
            value,
            "regionBytes",
            DEFAULT_REGION_BYTES,
            4096,
            1024 * 1024,
        )?;
        let max_regions = bounded_usize(
            value,
            "maxRegions",
            DEFAULT_MAX_REGIONS,
            1,
            HARD_MAX_REGIONS,
        )?;
        let max_reported_regions = bounded_usize(value, "maxReportedRegions", 32, 1, 128)?;
        let specialized_scan_bytes = bounded_usize(
            value,
            "specializedScanBytes",
            DEFAULT_SPECIALIZED_SCAN_BYTES,
            4096,
            HARD_SPECIALIZED_SCAN_BYTES,
        )?;

        Ok(Self {
            minimum_entropy,
            minimum_file_size,
            file_size_multiple_512: boolean(value, "fileSizeMultiple512", true)?,
            max_sample_bytes,
            region_bytes,
            max_regions,
            max_reported_regions,
            specialized_scan_bytes,
            skip_known_good: boolean(value, "skipKnownGood", true)?,
            analyze_slack: boolean(value, "analyzeSlack", true)?,
            suppress_known_compressed: boolean(value, "suppressKnownCompressed", true)?,
        })
    }
}

fn number(value: &Value, key: &str, default: f64) -> Result<f64, PluginError> {
    value
        .get(key)
        .map(|item| {
            item.as_f64()
                .filter(|number| number.is_finite())
                .ok_or_else(|| PluginError::InvalidConfig(format!("{key} must be a number")))
        })
        .transpose()
        .map(|number| number.unwrap_or(default))
}

fn boolean(value: &Value, key: &str, default: bool) -> Result<bool, PluginError> {
    value
        .get(key)
        .map(|item| {
            item.as_bool()
                .ok_or_else(|| PluginError::InvalidConfig(format!("{key} must be a boolean")))
        })
        .transpose()
        .map(|item| item.unwrap_or(default))
}

fn bounded_u64(
    value: &Value,
    key: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, PluginError> {
    let number = value
        .get(key)
        .map(|item| {
            item.as_u64()
                .ok_or_else(|| PluginError::InvalidConfig(format!("{key} must be an integer")))
        })
        .transpose()?
        .unwrap_or(default);
    if !(minimum..=maximum).contains(&number) {
        return Err(PluginError::InvalidConfig(format!(
            "{key} must be between {minimum} and {maximum}"
        )));
    }
    Ok(number)
}

fn bounded_usize(
    value: &Value,
    key: &str,
    default: usize,
    minimum: usize,
    maximum: usize,
) -> Result<usize, PluginError> {
    let number = bounded_u64(value, key, default as u64, minimum as u64, maximum as u64)?;
    usize::try_from(number).map_err(|_| PluginError::InvalidConfig(format!("{key} is too large")))
}

#[derive(Debug, Default, Clone, Serialize, PartialEq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub sampled_bytes: u64,
    pub regions_examined: u64,
    pub high_entropy_regions: u64,
    pub detected: u64,
    pub suspected: u64,
    pub skipped_known_good: u64,
    pub skipped_slack: u64,
    pub skipped_too_small: u64,
    pub skipped_size_constraint: u64,
    pub suppressed_compressed: u64,
    pub findings_by_type: BTreeMap<String, u64>,
}

impl ParseStats {
    pub(crate) fn finding(&mut self, kind: &str, detected: bool) {
        self.artifacts += 1;
        if detected {
            self.detected += 1;
        } else {
            self.suspected += 1;
        }
        *self.findings_by_type.entry(kind.to_owned()).or_default() += 1;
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
