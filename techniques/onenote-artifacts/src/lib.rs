//! Standalone offline Microsoft OneNote binary revision store (`[MS-ONESTORE]` / `[MS-ONE]`)
//! and `OneNoteOfflineCache_Files` forensic parser for Martyrdom.

pub mod onestore;

use crate::onestore::{OneStoreError, OneStoreFileType, parse_onenote_bytes};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.office.onenote";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_ARTIFACTS: usize = (isize::MAX - 1) as usize;
pub const MAX_ARTIFACTS_CAP: usize = 100_000;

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

#[derive(Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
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
    pub notes: u64,
    pub embedded: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str)
    -> Result<(), PluginError>;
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

#[derive(Debug, Clone, Copy)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_artifacts: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_artifacts: DEFAULT_MAX_ARTIFACTS,
        }
    }
}

impl ParserConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let obj = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxArtifacts"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_artifacts = obj
            .get("maxArtifacts")
            .map_or(Ok(DEFAULT_MAX_ARTIFACTS), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_ARTIFACTS_CAP as u64)
                    .map(|n| n as usize)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            max_input_bytes,
            max_artifacts,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid OneNote parser configuration")]
    InvalidConfig,
    #[error("invalid OneNote source path or metadata context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("OneNote file is malformed or has an invalid MS-ONESTORE header or magic")]
    Malformed,
    #[error("cycle detected while traversing OneNote FileNodeListFragment chain")]
    CycleDetected,
    #[error("OneNote revision store exceeded safety traversal or artifact limits")]
    BoundsExceeded,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_ONENOTE",
            Self::CycleDetected => "CYCLE_DETECTED",
            Self::BoundsExceeded => "BOUNDS_EXCEEDED",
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

pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    if !is_onenote_source_path(&source) {
        return Err(PluginError::InvalidContext);
    }

    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    let file_sha256 = hex::encode(Sha256::digest(&bytes));
    check(&cancelled)?;

    let allow_cache_blob = is_cache_blob_source_path(&source);
    let parsed = parse_onenote_bytes(&bytes, allow_cache_blob, &cancelled)
        .map_err(map_onestore_error)?;

    let operation = match parsed.file_type {
        OneStoreFileType::Section => "offline MS-ONESTORE OneNote section revision store parsing",
        OneStoreFileType::Toc => "offline MS-ONESTORE OneNote table-of-contents parsing",
        OneStoreFileType::CacheFragment => "offline OneNote cache FileNodeListFragment parsing",
        OneStoreFileType::CacheEmbeddedBlob => {
            "offline OneNote cache FileDataStoreObject extraction"
        }
    };

    let mut emitted = 0u64;
    let mut notes_count = 0u64;
    let mut embedded_count = 0u64;

    for note in parsed.notes {
        check(&cancelled)?;
        if emitted as usize >= config.max_artifacts {
            return Err(PluginError::BoundsExceeded);
        }

        let primary_ts = note
            .modified_at
            .clone()
            .or_else(|| note.created_at.clone());

        let mut attributes = Map::new();
        attributes.insert(
            "title".into(),
            note.title.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert("text".into(), json!(note.text));
        attributes.insert(
            "author".into(),
            note.author.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert(
            "created_at".into(),
            note.created_at.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert(
            "modified_at".into(),
            note.modified_at.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert(
            "is_historical_revision".into(),
            json!(note.is_historical_revision),
        );
        attributes.insert("revision_index".into(), json!(note.revision_index));
        attributes.insert(
            "section_guid".into(),
            note.section_guid.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert("file_type".into(), json!(note.file_type.as_str()));
        attributes.insert(
            "object_space_guid".into(),
            note.object_space_guid
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        attributes.insert(
            "revision_guid".into(),
            note.revision_guid.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert(
            "revision_role".into(),
            note.revision_role.map(|r| json!(r)).unwrap_or(Value::Null),
        );
        attributes.insert("text_encodings".into(), json!(note.text_encodings));
        attributes.insert("byte_offset".into(), json!(note.byte_offset));

        sink.artifact(Artifact {
            artifact_type: "office.onenote_note".into(),
            category: "documents".into(),
            timestamp: primary_ts,
            attributes,
            provenance: Provenance {
                source: source.clone(),
                input_id: input.input_id.clone(),
                operation: operation.into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: file_sha256.clone(),
            },
            sensitivity: "private".into(),
        })?;

        emitted += 1;
        notes_count += 1;
    }

    for emb in parsed.embedded {
        check(&cancelled)?;
        if emitted as usize >= config.max_artifacts {
            return Err(PluginError::BoundsExceeded);
        }

        let mut attributes = Map::new();
        attributes.insert(
            "filename".into(),
            emb.filename.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert(
            "extension".into(),
            emb.extension.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert(
            "source_filepath".into(),
            emb.source_filepath
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        attributes.insert("detected_type".into(), json!(emb.detected_type));
        attributes.insert("size".into(), json!(emb.size));
        attributes.insert("offset".into(), json!(emb.offset));
        attributes.insert("payload_offset".into(), json!(emb.payload_offset));
        attributes.insert("sha256".into(), json!(emb.sha256));
        attributes.insert(
            "is_executable_or_script".into(),
            json!(emb.is_executable_or_script),
        );
        attributes.insert(
            "file_data_guid".into(),
            emb.file_data_guid.map(Value::String).unwrap_or(Value::Null),
        );
        attributes.insert(
            "section_guid".into(),
            emb.section_guid.map(Value::String).unwrap_or(Value::Null),
        );

        sink.artifact(Artifact {
            artifact_type: "office.onenote_embedded".into(),
            category: "documents".into(),
            timestamp: emb.timestamp,
            attributes,
            provenance: Provenance {
                source: source.clone(),
                input_id: input.input_id.clone(),
                operation: operation.into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: file_sha256.clone(),
            },
            sensitivity: "private".into(),
        })?;

        emitted += 1;
        embedded_count += 1;
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "OneNote revision store parsing complete",
    )?;

    Ok(ParseStats {
        artifacts: emitted,
        notes: notes_count,
        embedded: embedded_count,
        warnings: parsed.warnings,
        bytes_read,
        cancelled: false,
    })
}

fn check(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let f = File::open(path)?;
    let mut b = Vec::with_capacity(m.len() as usize);
    f.take(limit + 1).read_to_end(&mut b)?;
    if b.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(b)
}

fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    let s = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .ok_or(PluginError::InvalidContext)?;
    validate_path_string(s)?;
    Ok(s.to_owned())
}

fn validate_path_string(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let norm = path.replace('\\', "/");
    if norm.split('/').any(|part| part == "." || part == "..") {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

pub fn is_onenote_source_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or("");
    basename.ends_with(".one")
        || basename.ends_with(".onetoc2")
        || (basename.ends_with(".onebin") && lower.contains("onenote"))
        || lower.contains("onenoteofflinecache_files")
}

pub fn is_cache_blob_source_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or("");
    (basename.ends_with(".onebin") && lower.contains("onenote"))
        || lower.contains("onenoteofflinecache_files")
}

fn map_onestore_error(err: OneStoreError) -> PluginError {
    match err {
        OneStoreError::Cancelled => PluginError::Cancelled,
        OneStoreError::CycleDetected => PluginError::CycleDetected,
        OneStoreError::BoundsExceeded => PluginError::BoundsExceeded,
        OneStoreError::Truncated
        | OneStoreError::InvalidHeaderMagic
        | OneStoreError::InvalidFragmentMagic
        | OneStoreError::InvalidFooterMagic
        | OneStoreError::InvalidFileDataStoreObject
        | OneStoreError::MalformedNode => PluginError::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_unknown_fields_and_out_of_range_limits() {
        assert!(ParserConfig::from_json(&json!({})).is_ok());
        assert!(ParserConfig::from_json(&json!(null)).is_ok());
        assert!(
            ParserConfig::from_json(&json!({
                "maxInputBytes": 1024,
                "maxArtifacts": 250
            }))
            .is_ok()
        );
        assert_eq!(
            ParserConfig::from_json(&json!({"unknown": 1}))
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
        assert_eq!(
            ParserConfig::from_json(&json!({"maxInputBytes": MAX_INPUT_BYTES + 1}))
                .unwrap_err()
                .code(),
            "INVALID_CONFIG"
        );
    }

    #[test]
    fn source_path_selector_matching() {
        assert!(is_onenote_source_path(
            r"C:\Users\alice\Documents\OneNote Notebooks\Work\Projects.one"
        ));
        assert!(is_onenote_source_path(
            r"C:\Users\alice\AppData\Local\Microsoft\OneNote\16.0\cache\section.ONEBIN"
        ));
        assert!(is_onenote_source_path(
            r"C:\Users\alice\AppData\Local\Microsoft\OneNote\16.0\OneNoteOfflineCache_Files\{11111111-2222-3333-4444-555555555555}.bin"
        ));
        assert!(!is_onenote_source_path(r"C:\Users\alice\Downloads\random.onebin"));
        assert!(!is_onenote_source_path(r"C:\Users\alice\Documents\notes.docx"));
    }
}
