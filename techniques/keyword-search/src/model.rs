use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.keyword.search";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_EXTRACTED_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_ARCHIVE_MEMBER_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARCHIVE_MEMBERS: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_HITS_PER_INPUT: usize = 100_000;
pub const HARD_MAX_LISTS: usize = 128;
pub const HARD_MAX_EXPRESSIONS: usize = 2048;
pub const HARD_MAX_LITERAL_BYTES: usize = 4096;
pub const HARD_MAX_REGEX_BYTES: usize = 512;
pub const HARD_MAX_TOTAL_EXPRESSION_BYTES: usize = 512 * 1024;
pub const HARD_MAX_SNIPPET_CHARS: usize = 1024;
pub const HARD_MAX_MATCH_TEXT_BYTES: usize = 4096;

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
    pub byte_offset: u64,
    pub byte_length: u64,
    pub parser: String,
    pub parser_version: String,
    pub extraction_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extraction_unit: Option<String>,
    pub coordinate_space: String,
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
    pub hits: u64,
    pub bytes_read: u64,
    pub extracted_text_bytes: u64,
    pub extraction_method: String,
    pub text_truncated: bool,
    pub hits_truncated: bool,
    pub skipped_known_file: bool,
    pub records: BTreeMap<String, u64>,
}

impl ParseStats {
    pub(crate) fn record(&mut self, artifact_type: &str) {
        self.artifacts += 1;
        self.hits += 1;
        *self.records.entry(artifact_type.to_owned()).or_default() += 1;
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
    #[error("text extraction failed: {0}")]
    Extraction(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("regular expression error: {0}")]
    Regex(#[from] regex::Error),
    #[error("literal search plan error: {0}")]
    AhoCorasick(#[from] aho_corasick::BuildError),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::InvalidConfiguration(_) => "INVALID_CONFIGURATION",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::Extraction(_) => "EXTRACTION_ERROR",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Zip(_) => "ZIP_ERROR",
            Self::Regex(_) => "REGEX_ERROR",
            Self::AhoCorasick(_) => "SEARCH_PLAN_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Cancelled
                | Self::UnsupportedInput(_)
                | Self::InputTooLarge { .. }
                | Self::Extraction(_)
                | Self::Io(_)
                | Self::Zip(_)
        )
    }
}

pub fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(|value| bounded_text(value, 64 * 1024))
}

pub fn source_path(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath", "path"])
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("input:{}", input.input_id))
}

pub fn basename(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["basename", "name", "filename"])
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let source = source_path(input);
            source
                .trim_end_matches(['/', '\\'])
                .rsplit(['/', '\\'])
                .next()
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| format!("input-{}", input.input_id))
}

pub fn bounded_text(value: &str, max_bytes: usize) -> String {
    bounded_text_with_truncation(value, max_bytes).0
}

pub(crate) fn bounded_text_with_truncation(value: &str, max_bytes: usize) -> (String, bool) {
    let has_control = if value.is_ascii() {
        value
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n' | b'\r'))
    } else {
        value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    };
    if !has_control && value.len() <= max_bytes {
        return (value.to_owned(), false);
    }
    let mut output = String::with_capacity(value.len().min(max_bytes));
    let mut truncated = false;
    for character in value.chars() {
        let character = if character.is_control() && !matches!(character, '\t' | '\n' | '\r') {
            char::REPLACEMENT_CHARACTER
        } else {
            character
        };
        if output.len() + character.len_utf8() > max_bytes {
            truncated = true;
            break;
        }
        output.push(character);
    }
    (output, truncated)
}
