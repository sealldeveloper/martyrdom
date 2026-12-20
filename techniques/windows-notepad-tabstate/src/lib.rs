//! Opt-in, bounded offline Windows 11 Notepad `TabState/*.bin` parser for Martyrdom.

pub mod tabstate;
pub mod time;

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

use crate::tabstate::{classify_tab_filename, parse_tabstate_bytes};

pub const PLUGIN_ID: &str = "org.martyrdom.windows.notepad-tabstate";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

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
    #[error("invalid Notepad TabState parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported Windows 11 Notepad TabState input: {0}")]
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

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

/// Parse a staged Windows 11 Notepad `TabState/*.bin` file and emit a `windows.notepad_tab` artifact.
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
    let parsed = parse_tabstate_bytes(&bytes)?;
    check_cancelled(cancelled)?;

    let identity = classify_tab_filename(&source_path);
    let has_content = !parsed.content_text.is_empty()
        || parsed
            .unsaved_chunks
            .iter()
            .any(|c| !c.added_text.is_empty());

    let mut attributes = Map::new();
    insert_opt_str(&mut attributes, "tab_guid", identity.tab_guid.as_deref());
    attributes.insert("state_kind".into(), json!(identity.state_kind));
    if let Some(copy_index) = identity.copy_index {
        attributes.insert("copy_index".into(), json!(copy_index));
    }
    attributes.insert("sequence_byte".into(), json!(parsed.sequence_byte));
    attributes.insert("is_saved_file".into(), json!(parsed.is_saved_file));
    insert_opt_str(&mut attributes, "file_path", parsed.file_path.as_deref());
    insert_opt_str(&mut attributes, "encoding", parsed.encoding.as_deref());
    insert_opt_str(&mut attributes, "line_ending", parsed.line_ending.as_deref());
    if let Some(saved_size) = parsed.saved_file_size {
        attributes.insert("saved_file_size".into(), json!(saved_size));
    }
    insert_opt_str(
        &mut attributes,
        "saved_sha256",
        parsed.saved_sha256.as_deref(),
    );
    insert_opt_str(
        &mut attributes,
        "last_write_timestamp",
        parsed.last_write_timestamp.as_deref(),
    );
    if let Some(ft) = parsed.last_write_filetime {
        attributes.insert("last_write_filetime".into(), json!(ft));
    }
    attributes.insert("cursor_start".into(), json!(parsed.cursor_start));
    attributes.insert("cursor_end".into(), json!(parsed.cursor_end));
    attributes.insert("content_text".into(), json!(parsed.content_text));
    attributes.insert("content_length".into(), json!(parsed.content_length));
    attributes.insert("content_truncated".into(), json!(parsed.content_truncated));
    attributes.insert(
        "unsaved_chunks".into(),
        serde_json::to_value(&parsed.unsaved_chunks)?,
    );
    attributes.insert(
        "unsaved_chunk_count".into(),
        json!(parsed.unsaved_chunks.len()),
    );
    if let Some(profile) = extract_user_profile(&source_path) {
        attributes.insert("user_profile".into(), json!(profile));
    }

    let sensitivity = if has_content { "private" } else { "normal" };
    let truncated = parsed.content_truncated || parsed.unsaved_chunks_truncated;

    sink.artifact(Artifact {
        artifact_type: "windows.notepad_tab".into(),
        category: "data".into(),
        timestamp: parsed.last_write_timestamp,
        attributes,
        provenance: Provenance {
            source: source_path,
            input_id: input.input_id.clone(),
            operation: "offline Windows 11 Notepad TabState parsing".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256,
            line_start: None,
            line_end: None,
        },
        sensitivity: sensitivity.into(),
    })?;

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Windows 11 Notepad TabState parsing complete",
    )?;

    Ok(ParseStats {
        artifacts: 1,
        warnings: parsed.warnings,
        bytes_read,
        records_extracted: 1,
        truncated,
        cancelled: false,
    })
}
