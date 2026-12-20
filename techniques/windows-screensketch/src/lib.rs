//! Opt-in, bounded offline Windows Snipping Tool and ScreenSketch parser for Martyrdom.

pub mod parser;

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::parser::{
    classify_capture_kind, parse_jpeg_headers, parse_png_headers, parse_screensketch_json,
};

pub const PLUGIN_ID: &str = "org.martyrdom.windows.screensketch";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone, Deserialize)]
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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_end: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub records_extracted: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub progress_updates: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_updates
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self { max_input_bytes })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ScreenSketch parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported Windows ScreenSketch input: {0}")]
    Malformed(&'static str),
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} byte limit")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed(_) => "MALFORMED_INPUT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputFormat {
    Png,
    Jpeg,
    Json,
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() || opened_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
}

fn validate_source_path(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let normalized = path.replace('\\', "/");
    if normalized
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input.metadata.get("source_path") {
        let s = raw.as_str().ok_or(PluginError::InvalidContext)?;
        validate_source_path(s)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
}

fn extract_user_profile(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    let idx = parts.iter().position(|p| p.eq_ignore_ascii_case("Users"))?;
    let profile = parts.get(idx + 1).copied()?;
    if profile.is_empty()
        || profile == "."
        || profile == ".."
        || profile.len() > 256
        || profile.chars().any(char::is_control)
    {
        return None;
    }
    Some(profile.to_owned())
}

fn detect_format(source_path: &str, bytes: &[u8]) -> Result<InputFormat, PluginError> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Ok(InputFormat::Png);
    }
    if bytes.starts_with(&[0xFF, 0xD8]) {
        return Ok(InputFormat::Jpeg);
    }

    let lower = path_basename(source_path).to_ascii_lowercase();
    if lower.ends_with(".png") {
        return Ok(InputFormat::Png);
    }
    if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        return Ok(InputFormat::Jpeg);
    }
    if lower.ends_with(".json") {
        return Ok(InputFormat::Json);
    }

    let trimmed = bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(bytes)
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace());
    if trimmed == Some(b'{') {
        return Ok(InputFormat::Json);
    }

    Err(PluginError::Malformed(
        "file is not a supported PNG, JPEG, or ScreenSketch JSON artifact",
    ))
}

/// Parse a staged Windows Snipping Tool / ScreenSketch image or JSON metadata file.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    check_cancelled(cancelled)?;

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let capture_kind = classify_capture_kind(&source_path);
    let file_name = path_basename(&source_path).to_owned();
    let user_profile = extract_user_profile(&source_path);

    let mut attributes = Map::new();
    attributes.insert("capture_kind".into(), json!(capture_kind));
    attributes.insert("file_name".into(), json!(file_name));
    attributes.insert("file_size".into(), json!(bytes_read));
    attributes.insert("sha256".into(), json!(sha256));
    if let Some(profile) = user_profile {
        attributes.insert("user_profile".into(), json!(profile));
    }

    let (timestamp, warnings, truncated, operation) = match detect_format(&source_path, &bytes)? {
        InputFormat::Png => {
            let png = parse_png_headers(&bytes)?;
            attributes.insert("format".into(), json!("png"));
            attributes.insert("width".into(), json!(png.width));
            attributes.insert("height".into(), json!(png.height));
            attributes.insert("bit_depth".into(), json!(png.bit_depth));
            attributes.insert("color_type".into(), json!(png.color_type));
            attributes.insert("color_type_name".into(), json!(png.color_type_name));
            if let Some(ref ts) = png.time_utc {
                attributes.insert("png_time".into(), json!(ts));
            }
            if !png.text_chunks.is_empty() {
                attributes.insert(
                    "text_metadata".into(),
                    serde_json::to_value(&png.text_chunks)?,
                );
            }
            (
                png.time_utc,
                png.warnings,
                png.text_chunks_truncated,
                "offline Windows ScreenSketch PNG header inspection",
            )
        }
        InputFormat::Jpeg => {
            let jpeg = parse_jpeg_headers(&bytes)?;
            attributes.insert("format".into(), json!("jpeg"));
            attributes.insert("width".into(), json!(jpeg.width));
            attributes.insert("height".into(), json!(jpeg.height));
            attributes.insert("bit_depth".into(), json!(jpeg.bit_depth));
            attributes.insert("components".into(), json!(jpeg.components));
            attributes.insert("sof_marker".into(), json!(jpeg.sof_marker));
            attributes.insert("exif_present".into(), json!(jpeg.exif_present));
            (
                None,
                jpeg.warnings,
                false,
                "offline Windows ScreenSketch JPEG header inspection",
            )
        }
        InputFormat::Json => {
            let meta = parse_screensketch_json(&bytes)?;
            attributes.insert("format".into(), json!("screensketch_json"));
            attributes.insert("top_level_keys".into(), json!(meta.top_level_keys));
            attributes.insert("session_timestamps".into(), json!(meta.session_timestamps));
            attributes.insert(
                "capture_regions".into(),
                serde_json::to_value(&meta.capture_regions)?,
            );
            attributes.insert("annotation_count".into(), json!(meta.annotation_count));
            attributes.insert(
                "annotations".into(),
                serde_json::to_value(&meta.annotations)?,
            );
            (
                meta.primary_timestamp,
                0,
                meta.truncated,
                "offline Windows ScreenSketch JSON metadata parsing",
            )
        }
    };

    check_cancelled(cancelled)?;

    sink.artifact(Artifact {
        artifact_type: "windows.screenshot_artifact".into(),
        category: "data".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source_path,
            input_id: input.input_id.clone(),
            operation: operation.into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256,
            line_start: None,
            line_end: None,
        },
        sensitivity: "private".into(),
    })?;

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Windows ScreenSketch artifact inspection complete",
    )?;

    Ok(ParseStats {
        artifacts: 1,
        warnings,
        bytes_read,
        records_extracted: 1,
        truncated,
        cancelled: false,
    })
}
