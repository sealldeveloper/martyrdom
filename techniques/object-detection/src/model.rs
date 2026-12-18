use std::{collections::BTreeSet, path::PathBuf, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.object.detection";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROVIDER_PROTOCOL: &str = "martyrdom.object-detection-provider/v1";

const DEFAULT_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_MAX_MODEL_BYTES: u64 = 1024 * 1024 * 1024;
const HARD_MAX_MODEL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_MAX_PIXELS: u64 = 25_000_000;
const HARD_MAX_PIXELS: u64 = 100_000_000;
const DEFAULT_MAX_DIMENSION: u32 = 1_024;
const HARD_MAX_DIMENSION: u32 = 4_096;
const DEFAULT_BATCH_SIZE: usize = 4;
const HARD_MAX_BATCH_SIZE: usize = 16;
const DEFAULT_MAX_DETECTIONS: usize = 100;
const HARD_MAX_DETECTIONS: usize = 1_000;
const DEFAULT_MAX_BATCH_RGB_BYTES: u64 = 64 * 1024 * 1024;
const HARD_MAX_BATCH_RGB_BYTES: u64 = 256 * 1024 * 1024;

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
    pub model_id: String,
    pub model_version: String,
    pub model_sha256: String,
    pub model_hash_verified: bool,
    pub provider_name: String,
    pub provider_version: String,
    pub provider_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_executable_sha256: Option<String>,
    pub coordinate_space: String,
    pub original_dimensions: Dimensions,
    pub inference_dimensions: Dimensions,
    pub resize_method: String,
    pub orientation_applied: bool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct Dimensions {
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BoundingBox {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Detection {
    pub label: String,
    pub confidence: f32,
    #[serde(rename = "boundingBox")]
    pub bounding_box: BoundingBox,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "classifierId"
    )]
    pub classifier_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub detections: u64,
    pub resized: bool,
}

#[derive(Debug, Clone)]
pub struct PreparedImage {
    pub input: InputMessage,
    pub source: String,
    pub original: Dimensions,
    pub inference: Dimensions,
    pub rgb: Vec<u8>,
    pub bytes_read: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelSpec {
    pub id: String,
    pub version: String,
    pub sha256: String,
    #[serde(default)]
    pub path: Option<PathBuf>,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedModel {
    pub spec: ModelSpec,
    pub hash_verified: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProviderMetadata {
    pub kind: String,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ProviderConfig {
    Command {
        name: String,
        version: String,
        executable: PathBuf,
        executable_sha256: String,
        #[serde(default)]
        args: Vec<String>,
    },
    DeterministicTest {
        #[serde(default)]
        allow_test_provider: bool,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfigDocument {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    provider: Option<ProviderConfig>,
    #[serde(default)]
    model: Option<ModelSpec>,
    #[serde(default = "default_max_input_bytes")]
    max_input_bytes: u64,
    #[serde(default = "default_max_model_bytes")]
    max_model_bytes: u64,
    #[serde(default = "default_max_pixels")]
    max_pixels: u64,
    #[serde(default = "default_max_dimension")]
    max_inference_dimension: u32,
    #[serde(default = "default_batch_size")]
    batch_size: usize,
    #[serde(default = "default_max_detections")]
    max_detections_per_image: usize,
    #[serde(default = "default_max_batch_rgb_bytes")]
    max_batch_rgb_bytes: u64,
    #[serde(default = "default_min_confidence")]
    minimum_confidence: f32,
    #[serde(default = "default_provider_timeout")]
    provider_timeout_seconds: u64,
}

const fn default_max_input_bytes() -> u64 {
    DEFAULT_MAX_INPUT_BYTES
}
const fn default_max_model_bytes() -> u64 {
    DEFAULT_MAX_MODEL_BYTES
}
const fn default_max_pixels() -> u64 {
    DEFAULT_MAX_PIXELS
}
const fn default_max_dimension() -> u32 {
    DEFAULT_MAX_DIMENSION
}
const fn default_batch_size() -> usize {
    DEFAULT_BATCH_SIZE
}
const fn default_max_detections() -> usize {
    DEFAULT_MAX_DETECTIONS
}
const fn default_max_batch_rgb_bytes() -> u64 {
    DEFAULT_MAX_BATCH_RGB_BYTES
}
const fn default_provider_timeout() -> u64 {
    60
}
const fn default_min_confidence() -> f32 {
    0.5
}

#[derive(Debug, Clone)]
pub struct ParseConfig {
    pub provider: ProviderConfig,
    pub model: ModelSpec,
    pub max_input_bytes: u64,
    pub max_model_bytes: u64,
    pub max_pixels: u64,
    pub max_inference_dimension: u32,
    pub batch_size: usize,
    pub max_detections_per_image: usize,
    pub max_batch_rgb_bytes: u64,
    pub minimum_confidence: f32,
    pub provider_timeout: Duration,
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let document: ConfigDocument = serde_json::from_value(value.clone())
            .map_err(|error| PluginError::InvalidConfig(error.to_string()))?;
        if !document.enabled {
            return Err(PluginError::Disabled);
        }
        let provider = document.provider.ok_or_else(|| {
            PluginError::InvalidConfig("provider is required when enabled is true".into())
        })?;
        let model = document.model.ok_or_else(|| {
            PluginError::InvalidConfig("model is required when enabled is true".into())
        })?;
        validate_range(
            document.max_input_bytes,
            1024,
            HARD_MAX_INPUT_BYTES,
            "maxInputBytes",
        )?;
        validate_range(
            document.max_model_bytes,
            1024,
            HARD_MAX_MODEL_BYTES,
            "maxModelBytes",
        )?;
        validate_range(document.max_pixels, 1, HARD_MAX_PIXELS, "maxPixels")?;
        validate_range(
            document.max_inference_dimension as u64,
            32,
            HARD_MAX_DIMENSION as u64,
            "maxInferenceDimension",
        )?;
        validate_range(
            document.batch_size as u64,
            1,
            HARD_MAX_BATCH_SIZE as u64,
            "batchSize",
        )?;
        validate_range(
            document.max_detections_per_image as u64,
            1,
            HARD_MAX_DETECTIONS as u64,
            "maxDetectionsPerImage",
        )?;
        validate_range(
            document.max_batch_rgb_bytes,
            1024 * 1024,
            HARD_MAX_BATCH_RGB_BYTES,
            "maxBatchRgbBytes",
        )?;
        validate_range(
            document.provider_timeout_seconds,
            1,
            300,
            "providerTimeoutSeconds",
        )?;
        if !document.minimum_confidence.is_finite()
            || !(0.0..=1.0).contains(&document.minimum_confidence)
        {
            return Err(PluginError::InvalidConfig(
                "minimumConfidence must be a finite number between 0 and 1".into(),
            ));
        }
        validate_model(&model)?;
        validate_provider(&provider)?;
        Ok(Self {
            provider,
            model,
            max_input_bytes: document.max_input_bytes,
            max_model_bytes: document.max_model_bytes,
            max_pixels: document.max_pixels,
            max_inference_dimension: document.max_inference_dimension,
            batch_size: document.batch_size,
            max_detections_per_image: document.max_detections_per_image,
            max_batch_rgb_bytes: document.max_batch_rgb_bytes,
            minimum_confidence: document.minimum_confidence,
            provider_timeout: Duration::from_secs(document.provider_timeout_seconds),
        })
    }
}

fn validate_range(value: u64, min: u64, max: u64, name: &str) -> Result<(), PluginError> {
    if !(min..=max).contains(&value) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(())
}

fn validate_model(model: &ModelSpec) -> Result<(), PluginError> {
    validate_identifier(&model.id, "model.id", 160)?;
    validate_identifier(&model.version, "model.version", 128)?;
    validate_sha256(&model.sha256, "model.sha256")?;
    if model.capabilities.is_empty() || model.capabilities.len() > 32 {
        return Err(PluginError::InvalidConfig(
            "model.capabilities must contain between 1 and 32 values".into(),
        ));
    }
    let capabilities = model.capabilities.iter().collect::<BTreeSet<_>>();
    if capabilities.len() != model.capabilities.len() {
        return Err(PluginError::InvalidConfig(
            "model.capabilities must not contain duplicates".into(),
        ));
    }
    for capability in &model.capabilities {
        validate_token(capability, "model capability", 96)?;
    }
    for required in ["object-detection", "normalized-bounding-boxes"] {
        if !model.capabilities.iter().any(|value| value == required) {
            return Err(PluginError::InvalidConfig(format!(
                "model capability {required:?} is required"
            )));
        }
    }
    if model.labels.len() > 10_000 {
        return Err(PluginError::InvalidConfig(
            "model.labels must contain at most 10000 values".into(),
        ));
    }
    let mut labels = BTreeSet::new();
    for label in &model.labels {
        validate_identifier(label, "model label", 128)?;
        if !labels.insert(label) {
            return Err(PluginError::InvalidConfig(
                "model.labels must not contain duplicates".into(),
            ));
        }
    }
    Ok(())
}

fn validate_provider(provider: &ProviderConfig) -> Result<(), PluginError> {
    match provider {
        ProviderConfig::Command {
            name,
            version,
            executable,
            executable_sha256,
            args,
        } => {
            validate_identifier(name, "provider.name", 160)?;
            validate_identifier(version, "provider.version", 128)?;
            validate_sha256(executable_sha256, "provider.executableSha256")?;
            if !executable.is_absolute() {
                return Err(PluginError::InvalidConfig(
                    "provider.executable must be an absolute local path".into(),
                ));
            }
            if args.len() > 32
                || args
                    .iter()
                    .any(|arg| arg.len() > 1024 || arg.chars().any(char::is_control))
            {
                return Err(PluginError::InvalidConfig(
                    "provider.args must contain at most 32 bounded non-control arguments".into(),
                ));
            }
        }
        ProviderConfig::DeterministicTest {
            allow_test_provider,
        } => {
            if !allow_test_provider {
                return Err(PluginError::InvalidConfig(
                    "deterministic-test provider requires allowTestProvider=true".into(),
                ));
            }
        }
    }
    Ok(())
}

pub fn validate_sha256(value: &str, field: &str) -> Result<(), PluginError> {
    if value.len() != 64 || !value.as_bytes().iter().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig(format!(
            "{field} must be a 64-character hexadecimal SHA-256"
        )));
    }
    Ok(())
}

fn validate_identifier(value: &str, field: &str, max: usize) -> Result<(), PluginError> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > max
        || value.chars().any(char::is_control)
    {
        return Err(PluginError::InvalidConfig(format!(
            "{field} must be a bounded non-control string"
        )));
    }
    Ok(())
}

fn validate_token(value: &str, field: &str, max: usize) -> Result<(), PluginError> {
    validate_identifier(value, field, max)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(PluginError::InvalidConfig(format!(
            "{field} contains unsupported characters"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderResponse {
    pub protocol: String,
    pub provider: ProviderResponseIdentity,
    pub results: Vec<ProviderImageResult>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderResponseIdentity {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderImageResult {
    pub input_id: String,
    #[serde(default)]
    pub detections: Vec<Detection>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderRequest<'a> {
    pub protocol: &'static str,
    pub model: &'a ModelSpec,
    pub images: Vec<ProviderImageRequest<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderImageRequest<'a> {
    pub input_id: &'a str,
    pub width: u32,
    pub height: u32,
    pub pixel_format: &'static str,
    pub rgb_base64: String,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error(
        "object detection is disabled; set enabled=true and explicitly configure a local provider and model"
    )]
    Disabled,
    #[error("input was cancelled")]
    Cancelled,
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("image dimensions exceed configured pixel limit ({actual} > {limit})")]
    PixelLimit { actual: u64, limit: u64 },
    #[error("model file exceeds configured byte limit ({actual} > {limit})")]
    ModelTooLarge { actual: u64, limit: u64 },
    #[error("prepared inference batch exceeds configured RGB memory limit ({actual} > {limit})")]
    MemoryLimit { actual: u64, limit: u64 },
    #[error("configured SHA-256 mismatch for {subject}: expected {expected}, observed {observed}")]
    HashMismatch {
        subject: String,
        expected: String,
        observed: String,
    },
    #[error("provider failed: {0}")]
    Provider(String),
    #[error("provider exceeded its {0:?} deadline")]
    ProviderTimeout(Duration),
    #[error("malformed provider response: {0}")]
    MalformedProvider(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("image decode error: {0}")]
    Image(#[from] image::ImageError),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Disabled => "DISABLED",
            Self::Cancelled => "CANCELLED",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::PixelLimit { .. } => "PIXEL_LIMIT",
            Self::ModelTooLarge { .. } => "MODEL_TOO_LARGE",
            Self::MemoryLimit { .. } => "MEMORY_LIMIT",
            Self::HashMismatch { .. } => "HASH_MISMATCH",
            Self::Provider(_) => "PROVIDER_ERROR",
            Self::ProviderTimeout(_) => "PROVIDER_TIMEOUT",
            Self::MalformedProvider(_) => "MALFORMED_PROVIDER_RESPONSE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Image(_) => "IMAGE_DECODE_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Cancelled
                | Self::UnsupportedInput(_)
                | Self::InputTooLarge { .. }
                | Self::PixelLimit { .. }
                | Self::MemoryLimit { .. }
                | Self::Image(_)
                | Self::ProviderTimeout(_)
        )
    }
}
