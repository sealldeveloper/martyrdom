use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const PLUGIN_ID: &str = "org.martyrdom.firefox.credential-audit";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PARSER_VERSION: &str = "martyrdom-firefox-credential-audit/1";

pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_JSON_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_LOGIN_ENTRIES: usize = 1_000_000;
pub const HARD_MAX_ENCRYPTED_FIELD_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_CANDIDATES: usize = 4096;
pub const HARD_MAX_CANDIDATE_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_CANDIDATE_TOTAL_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_KDF_ITERATIONS: u32 = 10_000_000;
pub const HARD_MAX_KDF_WORK: u64 = 100_000_000;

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

#[derive(Debug)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_json_bytes: u64,
    pub max_login_entries: usize,
    pub max_encrypted_field_bytes: usize,
    pub max_kdf_iterations: u32,
    pub max_kdf_work: u64,
    pub candidates: Vec<Zeroizing<String>>,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_json_bytes: 16 * 1024 * 1024,
            max_login_entries: 100_000,
            max_encrypted_field_bytes: 64 * 1024,
            max_kdf_iterations: 2_000_000,
            max_kdf_work: 10_000_000,
            candidates: Vec::new(),
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &mut Value) -> Result<Self, PluginError> {
        if !value.is_object() && !value.is_null() {
            return Err(PluginError::InvalidConfig(
                "start config must be an object".into(),
            ));
        }
        let mut config = Self::default();
        let object = value
            .as_object_mut()
            .ok_or_else(|| PluginError::InvalidConfig("start config must be an object".into()))?;
        const ALLOWED: &[&str] = &[
            "maxInputBytes",
            "maxJsonBytes",
            "maxLoginEntries",
            "maxEncryptedFieldBytes",
            "maxKdfIterations",
            "maxKdfWork",
            "candidatePrimaryPasswords",
        ];
        if let Some(key) = object.keys().find(|key| !ALLOWED.contains(&key.as_str())) {
            return Err(PluginError::InvalidConfig(format!(
                "unsupported configuration field {key:?}"
            )));
        }
        config.max_input_bytes = take_bounded_u64(
            object,
            "maxInputBytes",
            config.max_input_bytes,
            1,
            HARD_MAX_INPUT_BYTES,
        )?;
        config.max_json_bytes = take_bounded_u64(
            object,
            "maxJsonBytes",
            config.max_json_bytes,
            1,
            HARD_MAX_JSON_BYTES,
        )?;
        config.max_login_entries = take_bounded_u64(
            object,
            "maxLoginEntries",
            config.max_login_entries as u64,
            1,
            HARD_MAX_LOGIN_ENTRIES as u64,
        )? as usize;
        config.max_encrypted_field_bytes = take_bounded_u64(
            object,
            "maxEncryptedFieldBytes",
            config.max_encrypted_field_bytes as u64,
            1,
            HARD_MAX_ENCRYPTED_FIELD_BYTES as u64,
        )? as usize;
        config.max_kdf_iterations = take_bounded_u64(
            object,
            "maxKdfIterations",
            config.max_kdf_iterations as u64,
            1,
            HARD_MAX_KDF_ITERATIONS as u64,
        )? as u32;
        config.max_kdf_work = take_bounded_u64(
            object,
            "maxKdfWork",
            config.max_kdf_work,
            1,
            HARD_MAX_KDF_WORK,
        )?;
        if let Some(mut supplied) = object.remove("candidatePrimaryPasswords") {
            let array = supplied.as_array_mut().ok_or_else(|| {
                PluginError::InvalidConfig(
                    "candidatePrimaryPasswords must be an array of strings".into(),
                )
            })?;
            if array.len() > HARD_MAX_CANDIDATES {
                zeroize_json_strings(array);
                return Err(PluginError::InvalidConfig(format!(
                    "candidatePrimaryPasswords may contain at most {HARD_MAX_CANDIDATES} values"
                )));
            }
            let mut total = 0usize;
            for item in array {
                let Some(text) = item.as_str() else {
                    zeroize_value(&mut supplied);
                    return Err(PluginError::InvalidConfig(
                        "candidatePrimaryPasswords entries must be strings".into(),
                    ));
                };
                if text.as_bytes().contains(&0) || text.len() > HARD_MAX_CANDIDATE_BYTES {
                    zeroize_value(&mut supplied);
                    return Err(PluginError::InvalidConfig(format!(
                        "each candidate must contain no NUL and at most {HARD_MAX_CANDIDATE_BYTES} UTF-8 bytes"
                    )));
                }
                total = total.checked_add(text.len()).ok_or_else(|| {
                    PluginError::InvalidConfig("candidate byte total overflowed".into())
                })?;
                if total > HARD_MAX_CANDIDATE_TOTAL_BYTES {
                    zeroize_value(&mut supplied);
                    return Err(PluginError::InvalidConfig(format!(
                        "candidate UTF-8 bytes may total at most {HARD_MAX_CANDIDATE_TOTAL_BYTES}"
                    )));
                }
                let taken = match item {
                    Value::String(text) => std::mem::take(text),
                    _ => unreachable!(),
                };
                config.candidates.push(Zeroizing::new(taken));
            }
        }
        Ok(config)
    }
}

fn take_bounded_u64(
    object: &mut Map<String, Value>,
    key: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, PluginError> {
    let Some(value) = object.remove(key) else {
        return Ok(default);
    };
    let number = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{key} must be an unsigned integer")))?;
    if !(minimum..=maximum).contains(&number) {
        return Err(PluginError::InvalidConfig(format!(
            "{key} must be between {minimum} and {maximum}"
        )));
    }
    Ok(number)
}

fn zeroize_json_strings(values: &mut [Value]) {
    for value in values {
        zeroize_value(value);
    }
}
fn zeroize_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => zeroize_json_strings(values),
        Value::Object(values) => {
            for value in values.values_mut() {
                zeroize_value(value);
            }
        }
        _ => {}
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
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
    pub schema_version: String,
    pub locator: String,
    pub file_size: u64,
    pub bytes_examined: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_examined: u64,
    pub candidates_tested: u64,
    pub artifact_types: BTreeMap<String, u64>,
    pub cancelled: bool,
}
impl ParseStats {
    pub fn record(&mut self, kind: &str) {
        self.artifacts += 1;
        *self.artifact_types.entry(kind.to_owned()).or_default() += 1;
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
    #[error("malformed or unsupported Firefox credential store: {0}")]
    Malformed(String),
    #[error("configured bound exceeded: {0}")]
    Limit(String),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::Malformed(_) => "MALFORMED_FIREFOX_CREDENTIAL_STORE",
            Self::Limit(_) => "LIMIT_EXCEEDED",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Sqlite(_) => "SQLITE_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }
    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::InvalidConfig(_))
    }
}

pub fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}
