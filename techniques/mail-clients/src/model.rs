use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.mail.clients";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_MESSAGE_BYTES: u64 = 128 * 1024 * 1024;
pub const HARD_MAX_MESSAGES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TEXT_CHARS: usize = 1024 * 1024;
pub const HARD_MAX_BODY_CHARS: usize = 1024 * 1024;
pub const HARD_MAX_SQLITE_ROWS: u64 = 2_000_000;
pub const HARD_MAX_MIME_PARTS: usize = 10_000;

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_object_id: Option<Value>,
    pub parser: String,
    pub parser_version: String,
    pub format: String,
    pub locator: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_field: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_message_bytes: u64,
    pub max_messages: u64,
    pub max_artifacts: u64,
    pub max_sqlite_rows: u64,
    pub max_text_chars: usize,
    pub max_body_chars: usize,
    pub max_mime_parts: usize,
    pub progress_interval: u64,
    pub include_bodies: bool,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: (i64::MAX - 1) as u64,
            max_message_bytes: 64 * 1024 * 1024,
            max_messages: (i64::MAX - 1) as u64,
            max_artifacts: (i64::MAX - 1) as u64,
            max_sqlite_rows: 500_000,
            max_text_chars: 128 * 1024,
            max_body_chars: 128 * 1024,
            max_mime_parts: 2_000,
            progress_interval: 500,
            include_bodies: false,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        config.max_input_bytes = number(
            value,
            "maxInputBytes",
            config.max_input_bytes,
            1,
            HARD_MAX_INPUT_BYTES,
        )?;
        config.max_message_bytes = number(
            value,
            "maxMessageBytes",
            config.max_message_bytes,
            1,
            HARD_MAX_MESSAGE_BYTES,
        )?;
        config.max_messages = number(
            value,
            "maxMessages",
            config.max_messages,
            1,
            HARD_MAX_MESSAGES,
        )?;
        config.max_artifacts = number(
            value,
            "maxArtifacts",
            config.max_artifacts,
            1,
            HARD_MAX_ARTIFACTS,
        )?;
        config.max_sqlite_rows = number(
            value,
            "maxSqliteRows",
            config.max_sqlite_rows,
            1,
            HARD_MAX_SQLITE_ROWS,
        )?;
        config.max_text_chars = number(
            value,
            "maxTextChars",
            config.max_text_chars as u64,
            1,
            HARD_MAX_TEXT_CHARS as u64,
        )? as usize;
        config.max_body_chars = number(
            value,
            "maxBodyChars",
            config.max_body_chars as u64,
            1,
            HARD_MAX_BODY_CHARS as u64,
        )? as usize;
        config.max_mime_parts = number(
            value,
            "maxMimeParts",
            config.max_mime_parts as u64,
            1,
            HARD_MAX_MIME_PARTS as u64,
        )? as usize;
        config.progress_interval = number(
            value,
            "progressInterval",
            config.progress_interval,
            1,
            100_000,
        )?;
        if let Some(include) = value.get("includeBodies") {
            config.include_bodies = include.as_bool().ok_or_else(|| {
                PluginError::InvalidConfig("includeBodies must be a boolean".into())
            })?;
        }
        Ok(config)
    }
}

fn number(
    value: &Value,
    key: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, PluginError> {
    let Some(value) = value.get(key) else {
        return Ok(default);
    };
    let value = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{key} must be an unsigned integer")))?;
    if !(minimum..=maximum).contains(&value) {
        return Err(PluginError::InvalidConfig(format!(
            "{key} must be between {minimum} and {maximum}"
        )));
    }
    Ok(value)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub messages: u64,
    pub attachments: u64,
    pub identities: u64,
    pub accounts: u64,
    pub relationships: u64,
    pub skipped_records: u64,
    pub bytes_read: u64,
    pub artifact_types: BTreeMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_required: Option<String>,
}

impl ParseStats {
    pub fn record(&mut self, artifact_type: &str) {
        self.artifacts += 1;
        *self
            .artifact_types
            .entry(artifact_type.to_owned())
            .or_default() += 1;
        match artifact_type {
            "email.message" => self.messages += 1,
            "email.attachment" => self.attachments += 1,
            "email.identity" => self.identities += 1,
            "email.account" => self.accounts += 1,
            "email.relationship" => self.relationships += 1,
            _ => {}
        }
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported desktop mail input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("message exceeds configured byte limit ({actual} > {limit})")]
    MessageTooLarge { actual: u64, limit: u64 },
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("malformed evidence: {0}")]
    Malformed(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("SQLite parser error: {0}")]
    Sqlite(String),
    #[error("Outlook adapter failed: {0}")]
    Adapter(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("property-list error: {0}")]
    Plist(#[from] plist::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::MessageTooLarge { .. } => "MESSAGE_TOO_LARGE",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::Sqlite(_) => "SQLITE_ERROR",
            Self::Adapter(_) => "ADAPTER_ERROR",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Plist(_) => "PLIST_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}

pub fn source_path(input: &InputMessage) -> String {
    for key in ["source_path", "sourcePath", "path"] {
        if let Some(value) = input.metadata.get(key).and_then(Value::as_str) {
            return normalize_path(value);
        }
    }
    normalize_path(&input.staged_path.to_string_lossy())
}

pub fn basename(input: &InputMessage) -> String {
    input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| source_path(input).rsplit('/').next().map(ToOwned::to_owned))
        .unwrap_or_default()
}

pub fn normalize_path(value: &str) -> String {
    value.replace('\\', "/")
}

pub fn stable_id(namespace: &str, components: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    for component in components {
        hasher.update([0]);
        hasher.update(component.trim().to_ascii_lowercase().as_bytes());
    }
    format!("{namespace}:sha256:{:x}", hasher.finalize())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn provenance(input: &InputMessage, format: &str, locator: impl Into<String>) -> Provenance {
    Provenance {
        source: source_path(input),
        source_object_id: input.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: format.into(),
        locator: locator.into(),
        byte_offset: None,
        byte_length: None,
        source_field: None,
    }
}
