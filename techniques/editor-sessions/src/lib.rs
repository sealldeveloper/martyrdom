//! Opt-in, bounded offline forensic parser for Notepad++ and Sublime Text
//! session tabs, unsaved scratch buffers, and find/replace search history.

pub mod notepadpp;
pub mod sublime;
pub mod text;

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

use crate::{
    notepadpp::{
        looks_like_notepadpp_config_xml, looks_like_notepadpp_session_xml, parse_backup_buffer,
        parse_config_xml, parse_session_xml,
    },
    sublime::parse_sublime_session,
    text::{decode_structured_text, extract_user_profile, path_basename, validate_source_path},
};

pub const PLUGIN_ID: &str = "org.martyrdom.editor.sessions";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 100_000;
pub const MAX_RECORDS_CAP: usize = 100_000;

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
    pub max_records: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_RECORDS_CAP as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            max_input_bytes,
            max_records,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid editor sessions parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported editor session input: {0}")]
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
enum InputKind {
    NotepadSessionXml,
    NotepadConfigXml,
    NotepadBackup,
    SublimeSession,
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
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

fn classify_input(source_path: &str, bytes: &[u8]) -> Result<InputKind, PluginError> {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    let basename = path_basename(source_path).to_ascii_lowercase();

    if normalized.contains("notepad++/backup/") {
        return Ok(InputKind::NotepadBackup);
    }
    if basename == "session.xml" {
        return Ok(InputKind::NotepadSessionXml);
    }
    if basename == "config.xml" {
        return Ok(InputKind::NotepadConfigXml);
    }
    if basename.ends_with(".sublime_session") {
        return Ok(InputKind::SublimeSession);
    }

    if let Ok((decoded, _)) = decode_structured_text(bytes) {
        let trimmed = decoded.trim_start();
        if looks_like_notepadpp_session_xml(trimmed) {
            return Ok(InputKind::NotepadSessionXml);
        }
        if looks_like_notepadpp_config_xml(trimmed) {
            return Ok(InputKind::NotepadConfigXml);
        }
        if trimmed.starts_with('{') && trimmed.contains("\"windows\"") {
            return Ok(InputKind::SublimeSession);
        }
    }

    Err(PluginError::Malformed(
        "file is not a recognized Notepad++ or Sublime Text session artifact",
    ))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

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
    let user_profile = extract_user_profile(&source_path);
    let kind = classify_input(&source_path, &bytes)?;

    match kind {
        InputKind::NotepadSessionXml => {
            let (decoded, encoding) = decode_structured_text(&bytes)?;
            let parsed = parse_session_xml(&decoded, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for tab in parsed.tabs {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("editor".into(), json!("notepad++"));
                attributes.insert("source_artifact".into(), json!("notepadpp_session_xml"));
                attributes.insert("file_path".into(), json!(tab.filename));
                attributes.insert("view".into(), json!(tab.view));
                attributes.insert("is_unsaved_backup".into(), json!(tab.is_unsaved_backup));
                attributes.insert("file_encoding_text".into(), json!(encoding.as_str()));
                insert_opt_str(
                    &mut attributes,
                    "backup_file_path",
                    tab.backup_file_path.as_deref(),
                );
                insert_opt_str(&mut attributes, "lang", tab.lang.as_deref());
                insert_opt_str(&mut attributes, "start_func", tab.start_func.as_deref());
                insert_opt_str(&mut attributes, "encoding", tab.encoding.as_deref());
                insert_opt_str(
                    &mut attributes,
                    "original_file_last_modif_timestamp",
                    tab.raw_timestamp.as_deref(),
                );
                insert_opt_str(
                    &mut attributes,
                    "original_file_last_modif_timestamp_high",
                    tab.raw_timestamp_high.as_deref(),
                );
                if let Some(line) = tab.first_visible_line {
                    attributes.insert("first_visible_line".into(), json!(line));
                }
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "editor.session_tab".into(),
                    category: "application".into(),
                    timestamp: tab.timestamp,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Notepad++ session.xml parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Notepad++ session.xml parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::NotepadConfigXml => {
            let (decoded, encoding) = decode_structured_text(&bytes)?;
            let parsed = parse_config_xml(&decoded, config.max_records, cancelled)?;
            let mut emitted = 0u64;

            for entry in parsed.searches {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("editor".into(), json!("notepad++"));
                attributes.insert("source_artifact".into(), json!("notepadpp_config_xml"));
                attributes.insert("entry_type".into(), json!(entry.entry_type));
                attributes.insert("query".into(), json!(entry.query));
                attributes.insert("history_index".into(), json!(entry.index));
                attributes.insert("file_encoding_text".into(), json!(encoding.as_str()));
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "editor.search_history".into(),
                    category: "application".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Notepad++ config.xml FindHistory parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            for recent in parsed.recent_files {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("editor".into(), json!("notepad++"));
                attributes.insert("source_artifact".into(), json!("notepadpp_recent_history"));
                attributes.insert("file_path".into(), json!(recent.filename));
                attributes.insert("history_index".into(), json!(recent.index));
                attributes.insert("is_recent_history".into(), json!(true));
                attributes.insert("file_encoding_text".into(), json!(encoding.as_str()));
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "editor.session_tab".into(),
                    category: "application".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Notepad++ config.xml History parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Notepad++ config.xml parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::NotepadBackup => {
            let backup = parse_backup_buffer(&source_path, &bytes);
            let mut attributes = Map::new();
            attributes.insert("editor".into(), json!("notepad++"));
            attributes.insert("source_artifact".into(), json!("notepadpp_backup"));
            attributes.insert("backup_filename".into(), json!(backup.backup_filename));
            insert_opt_str(
                &mut attributes,
                "original_name",
                backup.original_name.as_deref(),
            );
            attributes.insert("is_unsaved_backup".into(), json!(true));
            attributes.insert("content".into(), json!(backup.content));
            attributes.insert("content_bytes".into(), json!(backup.content_bytes));
            attributes.insert("total_bytes".into(), json!(backup.total_bytes));
            attributes.insert("content_truncated".into(), json!(backup.content_truncated));
            attributes.insert("encoding".into(), json!(backup.encoding));
            insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

            sink.artifact(Artifact {
                artifact_type: "editor.session_tab".into(),
                category: "application".into(),
                timestamp: backup.timestamp,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline Notepad++ backup buffer recovery".into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                },
                sensitivity: "private".into(),
            })?;

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Notepad++ backup buffer recovery complete",
            )?;
            Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                records_extracted: 1,
                truncated: backup.content_truncated,
                cancelled: false,
            })
        }
        InputKind::SublimeSession => {
            let (decoded, encoding) = decode_structured_text(&bytes)?;
            let parsed = parse_sublime_session(&decoded, config.max_records, cancelled)?;
            let mut emitted = 0u64;

            for buf in parsed.buffers {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("editor".into(), json!("sublime_text"));
                attributes.insert("source_artifact".into(), json!("sublime_session_buffer"));
                attributes.insert("window_index".into(), json!(buf.window_index));
                attributes.insert("buffer_index".into(), json!(buf.buffer_index));
                attributes.insert("is_unsaved".into(), json!(buf.is_unsaved));
                insert_opt_str(&mut attributes, "file_path", buf.file_path.as_deref());
                insert_opt_str(&mut attributes, "syntax", buf.syntax.as_deref());
                insert_opt_str(&mut attributes, "tab_name", buf.tab_name.as_deref());
                if let Some(contents) = buf.contents {
                    attributes.insert("content".into(), json!(contents));
                    attributes.insert("content_bytes".into(), json!(buf.content_bytes));
                    attributes.insert("total_content_bytes".into(), json!(buf.total_content_bytes));
                    attributes.insert("content_truncated".into(), json!(buf.content_truncated));
                }
                attributes.insert("file_encoding_text".into(), json!(encoding.as_str()));
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "editor.session_tab".into(),
                    category: "application".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Sublime Text session buffer parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            for hist in parsed.history_tabs {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("editor".into(), json!("sublime_text"));
                attributes.insert("source_artifact".into(), json!(hist.entry_kind));
                attributes.insert("history_index".into(), json!(hist.index));
                if let Some(w) = hist.window_index {
                    attributes.insert("window_index".into(), json!(w));
                }
                if hist.entry_kind == "folder_history" {
                    attributes.insert("folder_path".into(), json!(hist.path));
                } else {
                    attributes.insert("file_path".into(), json!(hist.path));
                }
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "editor.session_tab".into(),
                    category: "application".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Sublime Text session history parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            for search in parsed.searches {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("editor".into(), json!("sublime_text"));
                attributes.insert("source_artifact".into(), json!("sublime_find_state"));
                attributes.insert("entry_type".into(), json!(search.entry_type));
                attributes.insert("query".into(), json!(search.query));
                attributes.insert("history_index".into(), json!(search.index));
                if let Some(w) = search.window_index {
                    attributes.insert("window_index".into(), json!(w));
                }
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "editor.search_history".into(),
                    category: "application".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Sublime Text find_state parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Sublime Text session parsing complete",
            )?;
            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
    }
}
