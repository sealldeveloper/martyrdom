use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, path::PathBuf};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.macos.keychain";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "1";
const HARD_MAX_INPUT: u64 = 4 * 1024 * 1024 * 1024;
const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
const HARD_MAX_BLOB: u64 = 256 * 1024 * 1024;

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
    pub schema_version: String,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}
#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_records: u64,
    pub max_artifacts: u64,
    pub max_ciphertext_bytes: u64,
    pub progress_interval: u64,
}
impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_artifacts: (i64::MAX - 1) as u64,
            max_ciphertext_bytes: 64 * 1024 * 1024,
            progress_interval: 500,
        }
    }
}
impl ParseConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let mut c = Self::default();
        if let Some(x) = v.get("maxInputBytes") {
            c.max_input_bytes = bounded(x, 1, HARD_MAX_INPUT, "maxInputBytes")?;
        }
        if let Some(x) = v.get("maxRecords") {
            c.max_records = bounded(x, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(x) = v.get("maxArtifacts") {
            c.max_artifacts = bounded(x, 1, HARD_MAX_RECORDS, "maxArtifacts")?;
        }
        if let Some(x) = v.get("maxCiphertextBytes") {
            c.max_ciphertext_bytes = bounded(x, 1, HARD_MAX_BLOB, "maxCiphertextBytes")?;
        }
        if let Some(x) = v.get("progressInterval") {
            c.progress_interval = bounded(x, 1, 100_000, "progressInterval")?;
        }
        Ok(c)
    }
}
fn bounded(v: &Value, min: u64, max: u64, name: &str) -> Result<u64, PluginError> {
    let n = v
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(min..=max).contains(&n) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(n)
}
#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub bytes_read: u64,
    pub artifact_types: BTreeMap<String, u64>,
}
impl ParseStats {
    pub fn record(&mut self, t: &str) {
        self.artifacts += 1;
        *self.artifact_types.entry(t.into()).or_default() += 1;
    }
}
#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("ciphertext blob exceeds configured byte limit ({actual} > {limit})")]
    BlobTooLarge { actual: u64, limit: u64 },
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("the supplied legacy keychain unlock material was incorrect or unsupported")]
    KeychainLocked,
    #[error("malformed evidence: {0}")]
    Malformed(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}
impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::BlobTooLarge { .. } => "BLOB_TOO_LARGE",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::KeychainLocked => "KEYCHAIN_LOCKED",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}
pub fn source_name(i: &InputMessage) -> String {
    i.metadata
        .get("source_path")
        .or_else(|| i.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(|s| s.replace('\\', "/"))
        .unwrap_or_else(|| i.staged_path.display().to_string())
}
pub fn provenance(i: &InputMessage, table: &str, rowid: i64) -> Provenance {
    Provenance {
        source: source_name(i),
        source_object_id: i.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: "sqlite/macos-keychain-v2".into(),
        locator: format!("table={table};rowid={rowid}"),
        schema_version: SCHEMA_VERSION.into(),
    }
}
