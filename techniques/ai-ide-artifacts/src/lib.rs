//! Opt-in offline forensic parser for AI coding IDEs and desktop MCP clients.
//!
//! Supports:
//! - Cursor & Windsurf (`state.vscdb` SQLite `cursorDiskKV` and `ItemTable` + optional `-wal`)
//! - Claude Desktop & IDE MCP server configs (`claude_desktop_config.json`, `mcp.json`)
//! - Claude Desktop MCP and main logs (`logs/mcp*.log`, `logs/main.log`)

pub mod claude_logs;
pub mod mcp_config;
pub mod timestamp;
pub mod vscdb;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.ai.ide-artifacts";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const MAX_SQLITE_BYTES: u64 = 1_073_741_824; // 1 GiB
pub const MAX_CONFIG_BYTES: u64 = 16_777_216; // 16 MiB
pub const MAX_LOG_BYTES: u64 = 67_108_864; // 64 MiB
pub const DEFAULT_MAX_ROWS: usize = 50_000;
pub const HARD_MAX_ROWS: usize = 50_000;
pub const DEFAULT_MAX_EVENTS: usize = 50_000;
pub const HARD_MAX_EVENTS: usize = 50_000;
pub const DEFAULT_MAX_TEXT_BYTES: usize = 65_536;
pub const MIN_TEXT_BYTES: usize = 256;
pub const MAX_TEXT_BYTES: usize = 262_144;

const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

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

#[derive(Clone, Serialize, PartialEq, Debug)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Serialize, PartialEq, Eq, Debug)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_number: Option<u64>,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub rows_scanned: u64,
    pub truncated: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(a);
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ParserConfig {
    pub capture_secret_env: bool,
    pub max_sqlite_bytes: u64,
    pub max_config_bytes: u64,
    pub max_log_bytes: u64,
    pub max_rows: usize,
    pub max_events: usize,
    pub max_text_bytes: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            capture_secret_env: false,
            max_sqlite_bytes: MAX_SQLITE_BYTES,
            max_config_bytes: MAX_CONFIG_BYTES,
            max_log_bytes: MAX_LOG_BYTES,
            max_rows: DEFAULT_MAX_ROWS,
            max_events: DEFAULT_MAX_EVENTS,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
        }
    }
}

impl ParserConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "captureSecretEnv",
            "maxSqliteBytes",
            "maxConfigBytes",
            "maxLogBytes",
            "maxRows",
            "maxEvents",
            "maxTextBytes",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let capture_secret_env = o
            .get("captureSecretEnv")
            .map_or(Ok(false), |val| {
                val.as_bool().ok_or(PluginError::InvalidConfig)
            })?;

        let max_sqlite_bytes = o
            .get("maxSqliteBytes")
            .map_or(Ok(MAX_SQLITE_BYTES), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_SQLITE_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        let max_config_bytes = o
            .get("maxConfigBytes")
            .map_or(Ok(MAX_CONFIG_BYTES), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_CONFIG_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        let max_log_bytes = o.get("maxLogBytes").map_or(Ok(MAX_LOG_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_LOG_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_rows = o.get("maxRows").map_or(Ok(DEFAULT_MAX_ROWS), |val| {
            val.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n > 0 && *n <= HARD_MAX_ROWS)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_events = o.get("maxEvents").map_or(Ok(DEFAULT_MAX_EVENTS), |val| {
            val.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n > 0 && *n <= HARD_MAX_EVENTS)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_text_bytes = o
            .get("maxTextBytes")
            .map_or(Ok(DEFAULT_MAX_TEXT_BYTES), |val| {
                val.as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| (MIN_TEXT_BYTES..=MAX_TEXT_BYTES).contains(n))
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            capture_secret_env,
            max_sqlite_bytes,
            max_config_bytes,
            max_log_bytes,
            max_rows,
            max_events,
            max_text_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid AI IDE artifacts parser configuration")]
    InvalidConfig,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit")]
    InputLimit,
    #[error("input file is malformed or unreadable")]
    Malformed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite query failure")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON serialization failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_INPUT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputKind {
    Vscdb,
    McpConfig,
    ClaudeLog,
}

/// Primary entry point: classify and parse a staged input file.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;

    let meta = fs::symlink_metadata(&input.staged_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PluginError::UnsupportedInput
        } else {
            PluginError::Io(err)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }

    let kind = classify_input(input)?;
    match kind {
        InputKind::Vscdb => vscdb::parse_vscdb(input, config, &cancelled, sink),
        InputKind::McpConfig => mcp_config::parse_mcp_config(input, config, &cancelled, sink),
        InputKind::ClaudeLog => claude_logs::parse_claude_log(input, config, &cancelled, sink),
    }
}

fn classify_input(input: &InputMessage) -> Result<InputKind, PluginError> {
    let source = source_path_string(input);
    let source_name = basename_lower(&source);
    let staged_name = basename_lower(&input.staged_path.to_string_lossy());

    for name in [source_name.as_str(), staged_name.as_str()] {
        if name == "state.vscdb" || name.ends_with(".vscdb") {
            return Ok(InputKind::Vscdb);
        }
        if name == "claude_desktop_config.json" || name == "mcp.json" || name == "mcp_config.json" {
            return Ok(InputKind::McpConfig);
        }
        if (name.starts_with("mcp") && name.ends_with(".log")) || name == "main.log" {
            return Ok(InputKind::ClaudeLog);
        }
    }

    // Fallback: inspect magic bytes for SQLite database header.
    if has_sqlite_header(&input.staged_path)? {
        return Ok(InputKind::Vscdb);
    }

    Err(PluginError::UnsupportedInput)
}

pub(crate) fn has_sqlite_header(path: &Path) -> Result<bool, PluginError> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 16];
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            return Ok(false);
        }
        total += n;
    }
    Ok(&buf == SQLITE_HEADER)
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn source_path_string(input: &InputMessage) -> String {
    for key in ["source_path", "original_path", "path", "relative_path"] {
        if let Some(s) = input.metadata.get(key).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return s.to_owned();
        }
    }
    input.staged_path.to_string_lossy().into_owned()
}

pub(crate) fn basename_lower(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

pub(crate) fn read_bounded_and_hash(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(Vec<u8>, String), PluginError> {
    check_cancelled(cancelled)?;
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PluginError::UnsupportedInput
        } else {
            PluginError::Io(err)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > limit {
        return Err(PluginError::InputLimit);
    }

    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut out = Vec::with_capacity(usize::try_from(meta.len().min(1_048_576)).unwrap_or(0));
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
        out.extend_from_slice(&buf[..n]);
    }

    Ok((out, hex::encode(hasher.finalize())))
}

/// Truncate UTF-8 text cleanly on a character boundary, returning `(slice, truncated)`.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let end = text.floor_char_boundary(max_bytes);
    (&text[..end], true)
}

pub(crate) fn base_provenance(
    input: &InputMessage,
    operation: &str,
    sha256: &str,
) -> Provenance {
    Provenance {
        source: source_path_string(input),
        input_id: input.input_id.clone(),
        table: None,
        key: None,
        row_id: None,
        line_number: None,
        operation: operation.to_owned(),
        parser: PLUGIN_ID.to_owned(),
        parser_version: PLUGIN_VERSION.to_owned(),
        sha256: sha256.to_owned(),
    }
}
