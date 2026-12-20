//! Bounded offline parser for macOS Spotlight Shortcuts, Shared File Lists
//! (`*.sfl2`/`*.sfl3`), Finder/Dock plists, and Homebrew logs.

pub mod bookmark;
pub mod finder_dock;
pub mod homebrew;
pub mod sfl;
pub mod spotlight;
pub mod time;

use std::{
    fs::File,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    finder_dock::{parse_dock_plist, parse_finder_plist},
    homebrew::parse_homebrew_log,
    sfl::parse_sfl,
    spotlight::parse_spotlight_shortcuts,
};

pub const PLUGIN_ID: &str = "org.martyrdom.macos.recent-items";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 50_000;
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
    #[error("invalid macOS recent-items parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported macOS recent-items input: {0}")]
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
    SpotlightShortcuts,
    SharedFileList,
    FinderPlist,
    DockPlist,
    HomebrewLog,
}

pub fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or("")
}

pub fn extract_macos_user(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    let idx = parts.iter().position(|p| p.eq_ignore_ascii_case("Users"))?;
    let user = parts.get(idx + 1).copied()?;
    if user.is_empty()
        || user == "."
        || user == ".."
        || user.len() > 256
        || user.chars().any(char::is_control)
    {
        return None;
    }
    Some(user.to_owned())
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

fn classify_input(source_path: &str) -> Result<InputKind, PluginError> {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    let base = path_basename(&normalized);

    if base == "com.apple.spotlight.shortcuts" || base == "com.apple.spotlight.shortcuts.plist" {
        return Ok(InputKind::SpotlightShortcuts);
    }
    if base.ends_with(".sfl2") || base.ends_with(".sfl3") {
        return Ok(InputKind::SharedFileList);
    }
    if base == "com.apple.finder.plist" {
        return Ok(InputKind::FinderPlist);
    }
    if base == "com.apple.dock.plist" {
        return Ok(InputKind::DockPlist);
    }
    if normalized.contains("/library/logs/homebrew/") {
        return Ok(InputKind::HomebrewLog);
    }
    Err(PluginError::Malformed(
        "unrecognized macOS recent-items input path",
    ))
}

fn parse_plist_bytes(bytes: &[u8]) -> Result<plist::Value, PluginError> {
    plist::Value::from_reader(Cursor::new(bytes))
        .map_err(|_| PluginError::Malformed("invalid binary or XML plist"))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

/// Parse a staged macOS Spotlight Shortcuts, Shared File List, Finder/Dock plist,
/// or Homebrew log file and emit forensic artifacts.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let kind = classify_input(&source_path)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    check_cancelled(cancelled)?;

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let user = extract_macos_user(&source_path);

    match kind {
        InputKind::SpotlightShortcuts => {
            let root = parse_plist_bytes(&bytes)?;
            let parsed = parse_spotlight_shortcuts(&root, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("query".into(), json!(rec.query));
                insert_opt_str(&mut attributes, "display_name", rec.display_name.as_deref());
                insert_opt_str(&mut attributes, "url", rec.url.as_deref());
                insert_opt_str(&mut attributes, "user_query", rec.user_query.as_deref());
                insert_opt_str(&mut attributes, "user", user.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "macos.spotlight_shortcut".into(),
                    category: "user_activity".into(),
                    timestamp: rec.last_used,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline macOS Spotlight Shortcuts parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: None,
                        line_end: None,
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "macOS Spotlight Shortcuts parsing complete",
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
        InputKind::SharedFileList => {
            let root = parse_plist_bytes(&bytes)?;
            let parsed = parse_sfl(&root, &source_path, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("source_artifact".into(), json!("shared_file_list"));
                attributes.insert("list_category".into(), json!(rec.list_category));
                insert_opt_str(&mut attributes, "item_name", rec.item_name.as_deref());
                insert_opt_str(&mut attributes, "uuid", rec.uuid.as_deref());
                insert_opt_str(&mut attributes, "url", rec.url.as_deref());
                insert_opt_str(&mut attributes, "path", rec.path.as_deref());
                insert_opt_str(&mut attributes, "volume_name", rec.volume_name.as_deref());
                if let Some(vis) = rec.visibility {
                    attributes.insert("visibility".into(), json!(vis));
                }
                if !rec.extracted_urls.is_empty() {
                    attributes.insert("extracted_urls".into(), json!(rec.extracted_urls));
                }
                insert_opt_str(&mut attributes, "user", user.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "macos.recent_item".into(),
                    category: "user_activity".into(),
                    timestamp: rec.timestamp,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline macOS Shared File List parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: None,
                        line_end: None,
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "macOS Shared File List parsing complete",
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
        InputKind::FinderPlist => {
            let root = parse_plist_bytes(&bytes)?;
            let parsed = parse_finder_plist(&root, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("source_artifact".into(), json!("finder_plist"));
                attributes.insert("list_category".into(), json!(rec.source_list));
                insert_opt_str(&mut attributes, "item_name", rec.item_name.as_deref());
                insert_opt_str(&mut attributes, "path", rec.path.as_deref());
                insert_opt_str(&mut attributes, "url", rec.url.as_deref());
                insert_opt_str(&mut attributes, "volume_name", rec.volume_name.as_deref());
                insert_opt_str(&mut attributes, "position_x", rec.position_x.as_deref());
                insert_opt_str(&mut attributes, "position_y", rec.position_y.as_deref());
                insert_opt_str(&mut attributes, "user", user.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "macos.recent_item".into(),
                    category: "user_activity".into(),
                    timestamp: rec.timestamp,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline macOS Finder plist parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: None,
                        line_end: None,
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "macOS Finder plist parsing complete",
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
        InputKind::DockPlist => {
            let root = parse_plist_bytes(&bytes)?;
            let parsed = parse_dock_plist(&root, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("section".into(), json!(rec.section));
                attributes.insert("index".into(), json!(rec.index));
                insert_opt_str(&mut attributes, "file_label", rec.file_label.as_deref());
                insert_opt_str(
                    &mut attributes,
                    "bundle_identifier",
                    rec.bundle_identifier.as_deref(),
                );
                insert_opt_str(&mut attributes, "url", rec.url.as_deref());
                insert_opt_str(&mut attributes, "path", rec.path.as_deref());
                insert_opt_str(&mut attributes, "tile_type", rec.tile_type.as_deref());
                if let Some(ft) = rec.file_type {
                    attributes.insert("file_type".into(), json!(ft));
                }
                if let Some(g) = rec.guid {
                    attributes.insert("guid".into(), json!(g));
                }
                insert_opt_str(&mut attributes, "user", user.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "macos.dock_item".into(),
                    category: "application".into(),
                    timestamp: rec.timestamp,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline macOS Dock plist parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: None,
                        line_end: None,
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }
            sink.progress(
                bytes_read,
                Some(bytes_read),
                "macOS Dock plist parsing complete",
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
        InputKind::HomebrewLog => {
            let text = String::from_utf8_lossy(&bytes);
            let rec = parse_homebrew_log(&text, &source_path, cancelled)?;
            let mut attributes = Map::new();
            attributes.insert("formula".into(), json!(rec.formula));
            attributes.insert("log_stage".into(), json!(rec.log_stage));
            insert_opt_str(&mut attributes, "command_line", rec.command_line.as_deref());
            attributes.insert("result".into(), json!(rec.result));
            insert_opt_str(
                &mut attributes,
                "result_detail",
                rec.result_detail.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "raw_timestamp",
                rec.raw_timestamp.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "homebrew_version",
                rec.homebrew_version.as_deref(),
            );
            insert_opt_str(&mut attributes, "user", user.as_deref());

            let line_end = if rec.line_count > 0 {
                Some(rec.line_count)
            } else {
                None
            };

            sink.artifact(Artifact {
                artifact_type: "macos.homebrew_event".into(),
                category: "package_management".into(),
                timestamp: rec.timestamp,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline macOS Homebrew log parsing".into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                    line_start: line_end.map(|_| 1),
                    line_end,
                },
                sensitivity: "internal".into(),
            })?;

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "macOS Homebrew log parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                records_extracted: 1,
                truncated: false,
                cancelled: false,
            })
        }
    }
}
