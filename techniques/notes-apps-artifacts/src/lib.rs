//! Opt-in, bounded offline forensic parser for Notion, Obsidian, Joplin, and Evernote Legacy
//! desktop note-taking and knowledge management artifacts.

pub mod evernote;
pub mod joplin;
pub mod notion;
pub mod obsidian;
pub mod sqlite_util;
pub mod timestamp;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.office.notes-apps";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_BODY_BYTES: usize = 64 * 1024;
pub const DEFAULT_MAX_ROWS_PER_TABLE: usize = 50_000;
pub const MAX_ROWS_PER_TABLE: usize = 50_000;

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

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub app: String,
    pub table: String,
    pub record_id: String,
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

#[derive(Debug, Clone)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_rows_per_table: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_rows_per_table: DEFAULT_MAX_ROWS_PER_TABLE,
        }
    }
}

impl ParserConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let obj = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRowsPerTable"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_rows_per_table =
            obj.get("maxRowsPerTable")
                .map_or(Ok(DEFAULT_MAX_ROWS_PER_TABLE), |val| {
                    val.as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .filter(|n| *n > 0 && *n <= MAX_ROWS_PER_TABLE)
                        .ok_or(PluginError::InvalidConfig)
                })?;

        Ok(Self {
            max_input_bytes,
            max_rows_per_table,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid notes-apps parser configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular non-symlink file")]
    InputLimit,
    #[error("unsupported notes-apps input format")]
    UnsupportedInput,
    #[error("malformed or unrecognized notes-apps database or configuration file")]
    Malformed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure")]
    Io(#[from] std::io::Error),
    #[error("SQLite query failure")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON serialization failure")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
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

/// Parse a staged Notion, Obsidian, Joplin, or Evernote artifact file and emit normalized
/// `office.note_entry` and `office.workspace_config` artifacts.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;

    let meta = fs::symlink_metadata(&input.staged_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PluginError::InputLimit
        } else {
            PluginError::Io(err)
        }
    })?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() == 0
        || meta.len() > config.max_input_bytes
    {
        return Err(PluginError::InputLimit);
    }

    if sqlite_util::is_sqlite_file(&input.staged_path)? {
        let staged = sqlite_util::stage_and_open_sqlite(input, config.max_input_bytes, &cancelled)?;
        let tables = sqlite_util::list_tables(&staged.connection)?;
        let hint = format!(
            "{} {}",
            source.to_ascii_lowercase(),
            input.staged_path.to_string_lossy().to_ascii_lowercase()
        );

        if evernote::matches_schema(&tables) {
            return evernote::parse_evernote(
                &staged, &tables, input, &source, config, &cancelled, sink,
            );
        }
        if joplin::matches_schema(&tables) {
            return joplin::parse_joplin(&staged, &tables, input, &source, config, &cancelled, sink);
        }
        if notion::matches_schema(&tables) {
            return notion::parse_notion(&staged, &tables, input, &source, config, &cancelled, sink);
        }
        if tables.contains_key("block") && hint.contains("notion") {
            return notion::parse_notion(&staged, &tables, input, &source, config, &cancelled, sink);
        }
        if tables.contains_key("notes") && hint.contains("joplin") {
            return joplin::parse_joplin(&staged, &tables, input, &source, config, &cancelled, sink);
        }
        return Err(PluginError::Malformed);
    }

    if let Some(obs_kind) = obsidian::detect_obsidian_kind(&source, &input.staged_path) {
        return obsidian::parse_obsidian(obs_kind, input, &source, config, &cancelled, sink);
    }

    Err(PluginError::UnsupportedInput)
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = raw.as_str().ok_or(PluginError::InvalidContext)?;
        if s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return Err(PluginError::InvalidContext);
        }
        return Ok(s.to_owned());
    }
    let fallback = input
        .staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .unwrap_or("unknown");
    Ok(fallback.to_owned())
}

pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_parser_config_strictly() {
        assert!(ParserConfig::from_json(&Value::Null).is_ok());
        assert!(ParserConfig::from_json(&json!({})).is_ok());
        assert!(
            ParserConfig::from_json(&json!({
                "maxInputBytes": 1024 * 1024,
                "maxRowsPerTable": 1000
            }))
            .is_ok()
        );
        assert_eq!(
            ParserConfig::from_json(&json!({"unknown": true}))
                .unwrap_err()
                .code(),
            "INVALID_CONFIG"
        );
        assert_eq!(
            ParserConfig::from_json(&json!({"maxRowsPerTable": MAX_ROWS_PER_TABLE + 1}))
                .unwrap_err()
                .code(),
            "INVALID_CONFIG"
        );
        assert_eq!(
            ParserConfig::from_json(&json!({"maxInputBytes": 0}))
                .unwrap_err()
                .code(),
            "INVALID_CONFIG"
        );
    }
}
