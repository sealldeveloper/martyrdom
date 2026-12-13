use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
pub const HARD_MAX_HASH_SET_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const HARD_MAX_TOTAL_HASH_SET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const HARD_MAX_HASH_ENTRIES: usize = 5_000_000;
pub const HARD_MAX_HASH_SETS: usize = 128;
pub const HARD_MAX_HITS_PER_INPUT: usize = 100_000;
pub const HARD_MAX_COMMENT_BYTES: usize = 16 * 1024;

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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Provenance {
    pub source: String,
    pub byte_offset: u64,
    pub byte_length: u64,
    pub parser: String,
    pub parser_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_hashed: u64,
    pub hash_set_hits: u64,
    pub known_status: String,
    pub records: BTreeMap<String, u64>,
}

impl ParseStats {
    pub fn record(&mut self, kind: &str) {
        self.artifacts += 1;
        *self.records.entry(kind.to_owned()).or_default() += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("invalid configuration: {0}")]
    InvalidConfiguration(String),
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("hash set exceeds configured byte limit ({actual} > {limit})")]
    HashSetTooLarge { actual: u64, limit: u64 },
    #[error("total hash-set bytes exceed configured limit ({actual} > {limit})")]
    TotalHashSetsTooLarge { actual: u64, limit: u64 },
    #[error("hash set exceeds the remaining entry capacity ({0})")]
    HashEntryLimit(usize),
    #[error("invalid hash set: {0}")]
    InvalidHashSet(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::InvalidConfiguration(_) => "INVALID_CONFIGURATION",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::HashSetTooLarge { .. } => "HASH_SET_TOO_LARGE",
            Self::TotalHashSetsTooLarge { .. } => "HASH_SETS_TOO_LARGE",
            Self::HashEntryLimit(_) => "HASH_ENTRY_LIMIT",
            Self::InvalidHashSet(_) => "INVALID_HASH_SET",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Csv(_) => "CSV_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::UnsupportedInput(_) | Self::InputTooLarge { .. } | Self::Io(_)
        )
    }
}

pub fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

pub fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| format!("input:{}", input.input_id))
}

pub fn provenance(input: &InputMessage, size: u64) -> Provenance {
    Provenance {
        source: source_name(input),
        byte_offset: 0,
        byte_length: size,
        parser: "org.postmortem.hash.lookup".into(),
        parser_version: PLUGIN_VERSION.into(),
    }
}

pub fn sanitize_text(value: &str, max_bytes: usize) -> String {
    let mut output = String::with_capacity(value.len().min(max_bytes));
    for character in value.chars() {
        if output.len() >= max_bytes {
            break;
        }
        let replacement = if character.is_control() && !matches!(character, '\t' | '\n' | '\r') {
            '�'
        } else {
            character
        };
        if output.len() + replacement.len_utf8() > max_bytes {
            break;
        }
        output.push(replacement);
    }
    output.trim().to_owned()
}
