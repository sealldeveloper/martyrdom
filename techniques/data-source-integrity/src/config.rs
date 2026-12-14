use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{HARD_MAX_INPUT_BYTES, PluginError, sanitize_text};

const DEFAULT_READ_BUFFER_BYTES: usize = 1024 * 1024;
const DEFAULT_PROGRESS_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_CHECKPOINT_BYTES: u64 = 256 * 1024 * 1024;
const MIN_BUFFER_BYTES: usize = 4 * 1024;
const MAX_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const MIN_PROGRESS_BYTES: u64 = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
}

impl HashAlgorithm {
    pub const ALL: [Self; 3] = [Self::Md5, Self::Sha1, Self::Sha256];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
        }
    }

    pub const fn hex_len(self) -> usize {
        match self {
            Self::Md5 => 32,
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value
            .chars()
            .filter(|character| character.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase()
            .as_str()
        {
            "md5" => Some(Self::Md5),
            "sha1" => Some(Self::Sha1),
            "sha256" | "sha2256" => Some(Self::Sha256),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedHash {
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone)]
pub struct IntegrityConfig {
    pub algorithms: Vec<HashAlgorithm>,
    pub verify_existing: bool,
    pub calculate_missing: bool,
    pub expected_hashes: BTreeMap<HashAlgorithm, ExpectedHash>,
    pub max_input_bytes: u64,
    pub read_buffer_bytes: usize,
    pub progress_bytes: u64,
    pub checkpoint_bytes: u64,
    pub checkpoint_path: Option<PathBuf>,
    pub resume_from_checkpoint: bool,
    pub remove_checkpoint_on_success: bool,
    pub emit_pass_results: bool,
    pub emit_missing_results: bool,
}

impl Default for IntegrityConfig {
    fn default() -> Self {
        Self {
            algorithms: HashAlgorithm::ALL.to_vec(),
            verify_existing: true,
            calculate_missing: true,
            expected_hashes: BTreeMap::new(),
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            read_buffer_bytes: DEFAULT_READ_BUFFER_BYTES,
            progress_bytes: DEFAULT_PROGRESS_BYTES,
            checkpoint_bytes: DEFAULT_CHECKPOINT_BYTES,
            checkpoint_path: None,
            resume_from_checkpoint: true,
            remove_checkpoint_on_success: true,
            emit_pass_results: true,
            emit_missing_results: true,
        }
    }
}

impl IntegrityConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let Some(object) = value.as_object() else {
            return Err(PluginError::InvalidConfiguration(
                "start config must be an object".into(),
            ));
        };
        let mut config = Self::default();
        if let Some(value) = object.get("algorithms") {
            let values = value.as_array().ok_or_else(|| {
                PluginError::InvalidConfiguration("algorithms must be an array".into())
            })?;
            if values.is_empty() {
                return Err(PluginError::InvalidConfiguration(
                    "algorithms must not be empty".into(),
                ));
            }
            let mut algorithms = Vec::new();
            for value in values {
                let name = value.as_str().ok_or_else(|| {
                    PluginError::InvalidConfiguration("algorithm values must be strings".into())
                })?;
                let algorithm = HashAlgorithm::parse(name).ok_or_else(|| {
                    PluginError::InvalidConfiguration(format!(
                        "unsupported hash algorithm {name:?}"
                    ))
                })?;
                if !algorithms.contains(&algorithm) {
                    algorithms.push(algorithm);
                }
            }
            algorithms.sort();
            config.algorithms = algorithms;
        }
        config.verify_existing = boolean(object, "verifyExisting", config.verify_existing)?;
        config.calculate_missing = boolean(object, "calculateMissing", config.calculate_missing)?;
        if !config.verify_existing && !config.calculate_missing {
            return Err(PluginError::InvalidConfiguration(
                "verifyExisting and calculateMissing cannot both be false".into(),
            ));
        }
        config.max_input_bytes = unsigned(object, "maxInputBytes", config.max_input_bytes)?;
        if config.max_input_bytes == 0 || config.max_input_bytes > HARD_MAX_INPUT_BYTES {
            return Err(PluginError::InvalidConfiguration(format!(
                "maxInputBytes must be between 1 and {HARD_MAX_INPUT_BYTES}"
            )));
        }
        config.read_buffer_bytes = usize_value(
            object,
            "readBufferBytes",
            config.read_buffer_bytes,
            MIN_BUFFER_BYTES,
            MAX_BUFFER_BYTES,
        )?;
        config.progress_bytes = unsigned(object, "progressBytes", config.progress_bytes)?;
        config.checkpoint_bytes = unsigned(object, "checkpointBytes", config.checkpoint_bytes)?;
        if config.progress_bytes < MIN_PROGRESS_BYTES
            || config.checkpoint_bytes < MIN_PROGRESS_BYTES
        {
            return Err(PluginError::InvalidConfiguration(format!(
                "progressBytes and checkpointBytes must be at least {MIN_PROGRESS_BYTES}"
            )));
        }
        config.resume_from_checkpoint = boolean(
            object,
            "resumeFromCheckpoint",
            config.resume_from_checkpoint,
        )?;
        config.remove_checkpoint_on_success = boolean(
            object,
            "removeCheckpointOnSuccess",
            config.remove_checkpoint_on_success,
        )?;
        config.emit_pass_results = boolean(object, "emitPassResults", config.emit_pass_results)?;
        config.emit_missing_results =
            boolean(object, "emitMissingResults", config.emit_missing_results)?;
        if let Some(value) = object.get("checkpointPath") {
            let path = value.as_str().ok_or_else(|| {
                PluginError::InvalidConfiguration("checkpointPath must be a string".into())
            })?;
            if path.is_empty() || path.len() > 4096 || path.contains('\0') {
                return Err(PluginError::InvalidConfiguration(
                    "checkpointPath is invalid".into(),
                ));
            }
            config.checkpoint_path = Some(PathBuf::from(path));
        }
        let default_source = object
            .get("expectedHashSource")
            .and_then(Value::as_str)
            .map(|value| sanitize_text(value, 512))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "examiner_supplied".into());
        if let Some(value) = object.get("expectedHashes") {
            config.expected_hashes = parse_expected_hashes(value, &default_source)?;
        }
        for algorithm in config.expected_hashes.keys() {
            if !config.algorithms.contains(algorithm) {
                return Err(PluginError::InvalidConfiguration(format!(
                    "expected {} was supplied but that algorithm is disabled",
                    algorithm.display_name()
                )));
            }
        }
        Ok(config)
    }
}

pub fn parse_expected_hashes(
    value: &Value,
    default_source: &str,
) -> Result<BTreeMap<HashAlgorithm, ExpectedHash>, PluginError> {
    let object = value.as_object().ok_or_else(|| {
        PluginError::InvalidExpectedHash("expected hashes must be an object".into())
    })?;
    let mut hashes = BTreeMap::new();
    for (name, value) in object {
        let algorithm = HashAlgorithm::parse(name).ok_or_else(|| {
            PluginError::InvalidExpectedHash(format!("unsupported algorithm {name:?}"))
        })?;
        let (raw, source) = if let Some(raw) = value.as_str() {
            (raw, default_source.to_owned())
        } else if let Some(object) = value.as_object() {
            let raw = object.get("value").and_then(Value::as_str).ok_or_else(|| {
                PluginError::InvalidExpectedHash(format!(
                    "{name} object must contain a string value"
                ))
            })?;
            let source = object
                .get("source")
                .and_then(Value::as_str)
                .map(|value| sanitize_text(value, 512))
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| default_source.to_owned());
            (raw, source)
        } else {
            return Err(PluginError::InvalidExpectedHash(format!(
                "{name} must be a string or object"
            )));
        };
        let normalized = normalize_digest(raw, algorithm)?;
        hashes.insert(
            algorithm,
            ExpectedHash {
                value: normalized,
                source,
            },
        );
    }
    Ok(hashes)
}

fn normalize_digest(value: &str, algorithm: HashAlgorithm) -> Result<String, PluginError> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.len() != algorithm.hex_len()
        || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(PluginError::InvalidExpectedHash(format!(
            "{} must contain exactly {} hexadecimal characters",
            algorithm.display_name(),
            algorithm.hex_len()
        )));
    }
    Ok(normalized)
}

fn boolean(
    object: &serde_json::Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, PluginError> {
    object
        .get(key)
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                PluginError::InvalidConfiguration(format!("{key} must be a boolean"))
            })
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn unsigned(
    object: &serde_json::Map<String, Value>,
    key: &str,
    default: u64,
) -> Result<u64, PluginError> {
    object
        .get(key)
        .map(|value| {
            value.as_u64().ok_or_else(|| {
                PluginError::InvalidConfiguration(format!("{key} must be an unsigned integer"))
            })
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn usize_value(
    object: &serde_json::Map<String, Value>,
    key: &str,
    default: usize,
    minimum: usize,
    maximum: usize,
) -> Result<usize, PluginError> {
    let value = unsigned(object, key, default as u64)?;
    let value = usize::try_from(value).map_err(|_| {
        PluginError::InvalidConfiguration(format!("{key} does not fit this platform"))
    })?;
    if !(minimum..=maximum).contains(&value) {
        return Err(PluginError::InvalidConfiguration(format!(
            "{key} must be between {minimum} and {maximum}"
        )));
    }
    Ok(value)
}
