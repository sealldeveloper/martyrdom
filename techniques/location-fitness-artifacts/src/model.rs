use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::{
    geo::{insert_f64, insert_str, validate_coords},
    time::ParsedTime,
};

pub const PLUGIN_ID: &str = "org.martyrdom.geolocation.history";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;
pub const HARD_MAX_INPUT_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 100_000;
pub const HARD_MAX_RECORDS: usize = 500_000;
pub const DEFAULT_MAX_HEALTH_RECORDS: usize = 25_000;
pub const HARD_MAX_HEALTH_RECORDS: usize = 250_000;

const PROGRESS_INTERVAL: u64 = 4_096;

#[derive(Clone, Debug, Deserialize)]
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

#[derive(Clone, Debug, Serialize, PartialEq)]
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

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub geo_locations: u64,
    pub health_records: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_records: usize,
    pub max_health_records: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
            max_health_records: DEFAULT_MAX_HEALTH_RECORDS,
        }
    }
}

impl ParserConfig {
    /// Parse `start.config` with a strict allowlist (`maxInputBytes`, `maxRecords`,
    /// `maxHealthRecords`) and bounded ranges. Untrusted keys/values are never reflected
    /// in error messages.
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords", "maxHealthRecords"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = bounded_u64(
            obj.get("maxInputBytes"),
            DEFAULT_MAX_INPUT_BYTES,
            HARD_MAX_INPUT_BYTES,
        )?;
        let max_records = bounded_usize(
            obj.get("maxRecords"),
            DEFAULT_MAX_RECORDS,
            HARD_MAX_RECORDS,
        )?;
        let max_health_records = bounded_usize(
            obj.get("maxHealthRecords"),
            DEFAULT_MAX_HEALTH_RECORDS,
            HARD_MAX_HEALTH_RECORDS,
        )?;

        Ok(Self {
            max_input_bytes,
            max_records,
            max_health_records,
        })
    }
}

fn bounded_u64(val: Option<&Value>, default: u64, max: u64) -> Result<u64, PluginError> {
    val.map_or(Ok(default), |v| {
        v.as_u64()
            .filter(|n| *n > 0 && *n <= max)
            .ok_or(PluginError::InvalidConfig)
    })
}

fn bounded_usize(val: Option<&Value>, default: usize, max: usize) -> Result<usize, PluginError> {
    val.map_or(Ok(default), |v| {
        v.as_u64()
            .filter(|n| *n > 0 && *n <= max as u64)
            .map(|n| n as usize)
            .ok_or(PluginError::InvalidConfig)
    })
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid location-fitness parser configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds bounded size limit")]
    InputLimit,
    #[error("XML document type entity expansion or external DTD is not allowed")]
    UnsafeXml,
    #[error("XML nesting depth exceeds safety bound")]
    XmlDepthLimit,
    #[error("malformed input data: {0}")]
    MalformedInput(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
    #[error("XML failure: {0}")]
    Xml(#[from] quick_xml::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::UnsafeXml => "UNSAFE_XML",
            Self::XmlDepthLimit => "XML_DEPTH_LIMIT",
            Self::MalformedInput(_) => "MALFORMED_INPUT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Xml(_) => "XML_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::InvalidConfig | Self::OutputLimit(_))
    }
}

pub struct Emitter<'a> {
    pub source: &'a str,
    pub input_id: &'a str,
    pub sha256: &'a str,
    pub config: &'a ParserConfig,
    pub cancelled: Arc<AtomicBool>,
    pub stats: ParseStats,
    sink: &'a mut dyn ArtifactSink,
    record_cap_warned: bool,
    health_cap_warned: bool,
}

impl<'a> Emitter<'a> {
    pub fn new(
        source: &'a str,
        input_id: &'a str,
        sha256: &'a str,
        bytes_read: u64,
        config: &'a ParserConfig,
        cancelled: Arc<AtomicBool>,
        sink: &'a mut dyn ArtifactSink,
    ) -> Self {
        Self {
            source,
            input_id,
            sha256,
            config,
            cancelled,
            stats: ParseStats {
                bytes_read,
                ..Default::default()
            },
            sink,
            record_cap_warned: false,
            health_cap_warned: false,
        }
    }

    pub fn check_cancelled(&self) -> Result<(), PluginError> {
        if self.cancelled.load(Ordering::Relaxed) {
            Err(PluginError::Cancelled)
        } else {
            Ok(())
        }
    }

    pub fn records_capped(&self) -> bool {
        self.stats.artifacts as usize >= self.config.max_records
    }

    pub fn health_capped(&self) -> bool {
        self.records_capped()
            || self.stats.health_records as usize >= self.config.max_health_records
    }

    pub fn warn(&mut self) {
        self.stats.warnings = self.stats.warnings.saturating_add(1);
    }

    fn note_record_cap(&mut self) {
        self.stats.truncated = true;
        if !self.record_cap_warned {
            self.record_cap_warned = true;
            self.warn();
        }
    }

    fn note_health_cap(&mut self) {
        self.stats.truncated = true;
        if !self.health_cap_warned {
            self.health_cap_warned = true;
            self.warn();
        }
    }

    /// Emit a normalized `geo.location` artifact compatible with Martyrdom's native
    /// offline Geolocation view (`apps/desktop/src/geolocation_view.rs`).
    #[allow(clippy::too_many_arguments)]
    pub fn emit_geo(
        &mut self,
        operation: &str,
        location: Option<String>,
        location_kind: &str,
        latitude: f64,
        longitude: f64,
        time: Option<&ParsedTime>,
        mut attributes: Map<String, Value>,
    ) -> Result<bool, PluginError> {
        self.check_cancelled()?;
        let Some((lat, lon)) = validate_coords(latitude, longitude) else {
            self.warn();
            return Ok(true);
        };
        if self.records_capped() {
            self.note_record_cap();
            return Ok(false);
        }

        insert_f64(&mut attributes, "latitude", lat);
        insert_f64(&mut attributes, "longitude", lon);
        insert_str(&mut attributes, "location_kind", location_kind);

        let top_timestamp = if let Some(t) = time {
            if let Some(ref utc) = t.utc {
                insert_str(&mut attributes, "timestamp", utc);
            }
            insert_str(&mut attributes, "timestamp_raw", &t.raw);
            if let Some(ref tz) = t.source_timezone {
                insert_str(&mut attributes, "source_timezone", tz);
            }
            t.utc.clone()
        } else {
            None
        };

        let artifact = Artifact {
            artifact_type: "geo.location".to_owned(),
            category: "geolocation".to_owned(),
            timestamp: top_timestamp,
            attributes,
            provenance: Provenance {
                source: self.source.to_owned(),
                input_id: self.input_id.to_owned(),
                operation: operation.to_owned(),
                parser: PLUGIN_ID.to_owned(),
                parser_version: PLUGIN_VERSION.to_owned(),
                sha256: self.sha256.to_owned(),
                location,
            },
            sensitivity: "private".to_owned(),
        };

        self.sink.artifact(artifact)?;
        self.stats.artifacts = self.stats.artifacts.saturating_add(1);
        self.stats.geo_locations = self.stats.geo_locations.saturating_add(1);
        if self.stats.artifacts % PROGRESS_INTERVAL == 0 {
            self.sink.progress(
                self.stats.artifacts,
                None,
                "extracting location and fitness records",
            )?;
        }
        Ok(true)
    }

    /// Emit a normalized `health.activity_record` artifact.
    pub fn emit_health(
        &mut self,
        operation: &str,
        location: Option<String>,
        time: Option<&ParsedTime>,
        mut attributes: Map<String, Value>,
    ) -> Result<bool, PluginError> {
        self.check_cancelled()?;
        if self.health_capped() {
            self.note_health_cap();
            return Ok(false);
        }

        let top_timestamp = if let Some(t) = time {
            if let Some(ref utc) = t.utc {
                insert_str(&mut attributes, "timestamp", utc);
            }
            insert_str(&mut attributes, "timestamp_raw", &t.raw);
            if let Some(ref tz) = t.source_timezone {
                insert_str(&mut attributes, "source_timezone", tz);
            }
            t.utc.clone()
        } else {
            None
        };

        let artifact = Artifact {
            artifact_type: "health.activity_record".to_owned(),
            category: "health".to_owned(),
            timestamp: top_timestamp,
            attributes,
            provenance: Provenance {
                source: self.source.to_owned(),
                input_id: self.input_id.to_owned(),
                operation: operation.to_owned(),
                parser: PLUGIN_ID.to_owned(),
                parser_version: PLUGIN_VERSION.to_owned(),
                sha256: self.sha256.to_owned(),
                location,
            },
            sensitivity: "private".to_owned(),
        };

        self.sink.artifact(artifact)?;
        self.stats.artifacts = self.stats.artifacts.saturating_add(1);
        self.stats.health_records = self.stats.health_records.saturating_add(1);
        if self.stats.artifacts % PROGRESS_INTERVAL == 0 {
            self.sink.progress(
                self.stats.artifacts,
                None,
                "extracting location and fitness records",
            )?;
        }
        Ok(true)
    }
}
