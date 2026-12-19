use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.macos.unified-logs";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HARD_MAX_INPUT_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSED_CHUNK_BYTES: usize = 16 * 1024 * 1024;
pub const HARD_MAX_DECOMPRESSED_CHUNK_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_EVENTS: usize = 100_000;
pub const HARD_MAX_EVENTS: usize = 250_000;
pub const HARD_MAX_MESSAGE_BYTES: usize = 16 * 1024;
pub const HARD_MAX_COMPANION_BYTES: u64 = 16 * 1024 * 1024;
pub const HARD_MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const MIN_CHUNK_HEADER_BYTES: u64 = 16;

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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_decompressed_chunk_bytes: usize,
    pub max_events: usize,
    pub max_message_bytes: usize,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_decompressed_chunk_bytes: DEFAULT_MAX_DECOMPRESSED_CHUNK_BYTES,
            max_events: DEFAULT_MAX_EVENTS,
            max_message_bytes: HARD_MAX_MESSAGE_BYTES,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if value.is_null() {
            return Ok(config);
        }
        let object = value.as_object().ok_or_else(|| {
            PluginError::InvalidConfig("configuration must be a JSON object".into())
        })?;
        const ALLOWED: &[&str] = &[
            "maxInputBytes",
            "maxDecompressedChunkBytes",
            "maxEvents",
            "maxMessageBytes",
        ];
        for key in object.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                return Err(PluginError::InvalidConfig(format!(
                    "unknown configuration key {key:?}"
                )));
            }
        }
        if let Some(v) = object.get("maxInputBytes") {
            config.max_input_bytes = bounded_u64(
                v,
                MIN_CHUNK_HEADER_BYTES,
                HARD_MAX_INPUT_BYTES,
                "maxInputBytes",
            )?;
        }
        if let Some(v) = object.get("maxDecompressedChunkBytes") {
            config.max_decompressed_chunk_bytes = bounded_u64(
                v,
                1024,
                HARD_MAX_DECOMPRESSED_CHUNK_BYTES as u64,
                "maxDecompressedChunkBytes",
            )? as usize;
        }
        if let Some(v) = object.get("maxEvents") {
            config.max_events =
                bounded_u64(v, 1, HARD_MAX_EVENTS as u64, "maxEvents")? as usize;
        }
        if let Some(v) = object.get("maxMessageBytes") {
            config.max_message_bytes = bounded_u64(
                v,
                64,
                HARD_MAX_MESSAGE_BYTES as u64,
                "maxMessageBytes",
            )? as usize;
        }
        Ok(config)
    }
}

fn bounded_u64(value: &Value, minimum: u64, maximum: u64, name: &str) -> Result<u64, PluginError> {
    let n = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an unsigned integer")))?;
    if !(minimum..=maximum).contains(&n) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(n)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub chunks_parsed: u64,
    pub bytes_read: u64,
    pub timesync_files_loaded: u64,
    pub uuidtext_files_loaded: u64,
    pub artifact_types: BTreeMap<String, u64>,
    pub truncated: bool,
    pub cancelled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_reason: Option<String>,
}

impl ParseStats {
    pub fn record_artifact(&mut self, artifact_type: &str) {
        self.artifacts += 1;
        *self
            .artifact_types
            .entry(artifact_type.to_owned())
            .or_default() += 1;
    }
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("operation cancelled")]
    Cancelled,
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid or untrusted source path context: {0}")]
    InvalidContext(String),
    #[error("unsupported or non-regular input file: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("malformed macOS tracev3 input: {0}")]
    Malformed(String),
    #[error("protocol output exceeded {0} byte limit")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::InvalidContext(_) => "INVALID_CONTEXT",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::Malformed(_) => "MALFORMED_TRACEV3",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::Protocol(_) | Self::InvalidConfig(_) | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn read_regular_file_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(
            "symlinks are rejected for staged inputs".into(),
        ));
    }
    if !meta.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input is not a regular file".into(),
        ));
    }
    if meta.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: meta.len(),
            limit,
        });
    }
    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(PluginError::UnsupportedInput(
            "opened input is not a regular file".into(),
        ));
    }
    if opened_meta.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: opened_meta.len(),
            limit,
        });
    }
    let mut bytes = Vec::with_capacity(opened_meta.len() as usize);
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputTooLarge {
            actual: bytes.len() as u64,
            limit,
        });
    }
    Ok(bytes)
}

pub fn is_safe_non_symlink_dir(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.is_dir(),
        Err(_) => false,
    }
}

pub fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = raw
            .as_str()
            .ok_or_else(|| PluginError::InvalidContext("source_path must be a string".into()))?;
        if s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return Err(PluginError::InvalidContext(
                "source_path contains invalid characters or length".into(),
            ));
        }
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext(
            "staged_path cannot be represented as a valid source path".into(),
        ));
    }
    Ok(fallback)
}

pub fn format_uuid_bytes(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

pub fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}
