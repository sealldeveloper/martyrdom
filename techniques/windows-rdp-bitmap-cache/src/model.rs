use std::{fs, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.rdp-bitmap-cache";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_MAX_TILES: u64 = 2_000;
pub const HARD_MAX_TILES: u64 = 10_000;
pub const DEFAULT_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_DERIVED_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_DERIVED_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_TILE_DIMENSION: u16 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheFormat {
    ClassicBmc,
    Rdp8PersistentCache,
}

impl CacheFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClassicBmc => "classic_bmc",
            Self::Rdp8PersistentCache => "rdp8_persistent_cache",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PixelFormat {
    Rgb565,
    Bgr24,
    Bgrx32,
    Bgra32,
}

impl PixelFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rgb565 => "rgb565",
            Self::Bgr24 => "bgr24",
            Self::Bgrx32 => "bgrx32",
            Self::Bgra32 => "bgra32",
        }
    }

    pub fn bits_per_pixel(self) -> u8 {
        match self {
            Self::Rgb565 => 16,
            Self::Bgr24 => 24,
            Self::Bgrx32 | Self::Bgra32 => 32,
        }
    }

    pub fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Rgb565 => 2,
            Self::Bgr24 => 3,
            Self::Bgrx32 | Self::Bgra32 => 4,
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
pub struct DecodeConfig {
    pub max_tiles: u64,
    pub max_input_bytes: u64,
    pub max_derived_bytes: u64,
    pub progress_interval: u64,
    pub output_directory: Option<PathBuf>,
}

impl Default for DecodeConfig {
    fn default() -> Self {
        Self {
            max_tiles: DEFAULT_MAX_TILES,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_derived_bytes: DEFAULT_MAX_DERIVED_BYTES,
            progress_interval: 100,
            output_directory: None,
        }
    }
}

impl DecodeConfig {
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
                "maxTiles"
                    | "maxInputBytes"
                    | "maxDerivedBytes"
                    | "progressInterval"
                    | "outputDirectory"
            ) {
                return Err(PluginError::InvalidConfig(format!(
                    "unsupported config key {key:?}"
                )));
            }
        }
        if let Some(v) = object.get("maxTiles") {
            config.max_tiles = bounded_u64(v, 1, HARD_MAX_TILES, "maxTiles")?;
        }
        if let Some(v) = object.get("maxInputBytes") {
            config.max_input_bytes = bounded_u64(v, 12, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = object.get("maxDerivedBytes") {
            config.max_derived_bytes =
                bounded_u64(v, 64, HARD_MAX_DERIVED_BYTES, "maxDerivedBytes")?;
        }
        if let Some(v) = object.get("progressInterval") {
            config.progress_interval = bounded_u64(v, 1, 10_000, "progressInterval")?;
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
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        if !(1..=HARD_MAX_TILES).contains(&self.max_tiles) {
            return Err(PluginError::InvalidConfig(format!(
                "maxTiles must be between 1 and {HARD_MAX_TILES}"
            )));
        }
        if !(12..=HARD_MAX_INPUT_BYTES).contains(&self.max_input_bytes) {
            return Err(PluginError::InvalidConfig(format!(
                "maxInputBytes must be between 12 and {HARD_MAX_INPUT_BYTES}"
            )));
        }
        if !(64..=HARD_MAX_DERIVED_BYTES).contains(&self.max_derived_bytes) {
            return Err(PluginError::InvalidConfig(format!(
                "maxDerivedBytes must be between 64 and {HARD_MAX_DERIVED_BYTES}"
            )));
        }
        if !(1..=10_000).contains(&self.progress_interval) {
            return Err(PluginError::InvalidConfig(
                "progressInterval must be between 1 and 10000".into(),
            ));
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
pub struct DecodeStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub tiles_decoded: u64,
    pub empty_tiles: u64,
    pub bytes_read: u64,
    pub derived_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_format: Option<CacheFormat>,
    pub truncated: bool,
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
    #[error("malformed Windows RDP bitmap cache: {0}")]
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
            Self::Malformed(_) => "MALFORMED_RDP_CACHE",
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
