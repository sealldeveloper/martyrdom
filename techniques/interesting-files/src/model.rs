use std::{borrow::Cow, collections::BTreeMap, path::PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.interesting.files";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RULE_SCHEMA: &str = "martyrdom.interesting-files/v1";
pub const HARD_MAX_RULE_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const HARD_MAX_TOTAL_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const HARD_MAX_RULE_SETS: usize = 256;
pub const HARD_MAX_RULES: usize = 4096;
pub const HARD_MAX_CONDITIONS: usize = 16_384;
pub const HARD_MAX_REGEX_BYTES: usize = 2048;
pub const HARD_MAX_TOTAL_REGEX_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_IN_VALUES: usize = 1024;
pub const HARD_MAX_ARTIFACT_RECORDS: usize = 10_000;
pub const HARD_MAX_ARTIFACTS_PER_INPUT: usize = 4096;
pub const HARD_MAX_EVALUATED_STRING_BYTES: usize = 64 * 1024;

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
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    pub parser: String,
    pub parser_version: String,
    pub rule_schema: String,
    pub rule_set_id: String,
    pub rule_set_version: String,
    pub rule_set_sha256: String,
    pub rule_source: String,
    pub evaluation_time: String,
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
    pub rule_sets_evaluated: u64,
    pub rules_evaluated: u64,
    pub conditions_evaluated: u64,
    pub rule_sets_matched: u64,
    pub rules_matched: u64,
    pub excluded_rule_sets: u64,
    pub skipped_known_rule_sets: u64,
    pub truncated_artifact_records: u64,
    pub score_classes: BTreeMap<String, u64>,
}

impl ParseStats {
    pub(crate) fn record_score_class(&mut self, score_class: &str) {
        *self
            .score_classes
            .entry(score_class.to_owned())
            .or_default() += 1;
    }
}

#[derive(Debug, Clone)]
pub struct ParseConfig {
    pub(crate) rule_sets: Vec<crate::rules::CompiledRuleSet>,
    pub evaluation_time: DateTime<Utc>,
    pub max_artifacts_per_input: usize,
    pub max_artifact_records: usize,
    pub rule_batch_size: usize,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("invalid configuration: {0}")]
    InvalidConfiguration(String),
    #[error("invalid rule set: {0}")]
    InvalidRuleSet(String),
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("rule file exceeds configured limit ({actual} > {limit})")]
    RuleFileTooLarge { actual: u64, limit: u64 },
    #[error("total rule-file bytes exceed configured limit ({actual} > {limit})")]
    TotalRuleFilesTooLarge { actual: u64, limit: u64 },
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::InvalidConfiguration(_) => "INVALID_CONFIGURATION",
            Self::InvalidRuleSet(_) => "INVALID_RULE_SET",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::RuleFileTooLarge { .. } => "RULE_FILE_TOO_LARGE",
            Self::TotalRuleFilesTooLarge { .. } => "RULE_FILES_TOO_LARGE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::UnsupportedInput(_) | Self::Io(_)
        )
    }
}

pub fn source_path(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath", "path"])
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("input:{}", input.input_id))
}

pub fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(|value| bounded_text(value, HARD_MAX_EVALUATED_STRING_BYTES).into_owned())
}

pub fn bounded_text(value: &str, max_bytes: usize) -> Cow<'_, str> {
    let needs_sanitizing = value.len() > max_bytes
        || if value.is_ascii() {
            value
                .bytes()
                .any(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n' | b'\r'))
        } else {
            value
                .chars()
                .any(|character| character.is_control() && !matches!(character, '\t' | '\n' | '\r'))
        };
    if !needs_sanitizing {
        return Cow::Borrowed(value);
    }
    let mut output = String::with_capacity(value.len().min(max_bytes));
    for character in value.chars() {
        let replacement = if character.is_control() && !matches!(character, '\t' | '\n' | '\r') {
            char::REPLACEMENT_CHARACTER
        } else {
            character
        };
        if output.len() + replacement.len_utf8() > max_bytes {
            break;
        }
        output.push(replacement);
    }
    Cow::Owned(output)
}
