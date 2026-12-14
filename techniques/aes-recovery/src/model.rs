use std::path::PathBuf;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.crypto.aes-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const HARD_MAX_OUTPUT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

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
    #[serde(skip_serializing_if = "Option::is_none")]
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
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Clone)]
pub struct RecoveryConfig {
    pub(crate) key: Vec<u8>,
    pub(crate) iv: [u8; 16],
    pub output_directory: PathBuf,
    pub output_name: Option<String>,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub(crate) expected_plaintext_sha256: Option<[u8; 32]>,
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let object = value
            .as_object()
            .ok_or_else(|| PluginError::InvalidConfig("config must be an object".into()))?;
        const ALLOWED: &[&str] = &[
            "mode",
            "padding",
            "key",
            "iv",
            "keyHex",
            "ivHex",
            "outputDirectory",
            "outputName",
            "maxInputBytes",
            "maxOutputBytes",
            "expectedPlaintextSha256",
        ];
        if object.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
            return Err(PluginError::InvalidConfig(
                "config contains an unsupported property".into(),
            ));
        }
        if let Some(value) = object.get("mode") {
            let mode = value
                .as_str()
                .ok_or_else(|| PluginError::InvalidConfig("mode must be the string CBC".into()))?;
            if !mode.eq_ignore_ascii_case("CBC") {
                return Err(PluginError::InvalidConfig(
                    "only AES CBC mode is supported".into(),
                ));
            }
        }
        if let Some(value) = object.get("padding") {
            let padding = value.as_str().ok_or_else(|| {
                PluginError::InvalidConfig("padding must be the string PKCS7".into())
            })?;
            if !padding.eq_ignore_ascii_case("PKCS7") {
                return Err(PluginError::InvalidConfig(
                    "only PKCS7 padding is supported".into(),
                ));
            }
        }

        if object.contains_key("key") && object.contains_key("keyHex") {
            return Err(PluginError::InvalidConfig(
                "supply key or keyHex, not both".into(),
            ));
        }
        if object.contains_key("iv") && object.contains_key("ivHex") {
            return Err(PluginError::InvalidConfig(
                "supply iv or ivHex, not both".into(),
            ));
        }
        let key = match object.get("keyHex") {
            Some(value) => decode_hex_secret(value, "keyHex")?,
            None => decode_secret(object.get("key"), "key")?,
        };
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(PluginError::InvalidConfig(format!(
                "decoded AES key must be 16, 24, or 32 bytes (got {})",
                key.len()
            )));
        }
        let iv_bytes = match object.get("ivHex") {
            Some(value) => decode_hex_secret(value, "ivHex")?,
            None => decode_secret(object.get("iv"), "iv")?,
        };
        let iv: [u8; 16] = iv_bytes.try_into().map_err(|bytes: Vec<u8>| {
            PluginError::InvalidConfig(format!(
                "decoded AES CBC IV must be 16 bytes (got {})",
                bytes.len()
            ))
        })?;
        let output_directory = object
            .get("outputDirectory")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                PluginError::InvalidConfig(
                    "outputDirectory is required and must be coordinator-controlled".into(),
                )
            })?;
        let output_name = object
            .get("outputName")
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| PluginError::InvalidConfig("outputName must be a string".into()))
            })
            .transpose()?;
        if output_name
            .as_ref()
            .is_some_and(|name| name.is_empty() || name.len() > 255)
        {
            return Err(PluginError::InvalidConfig(
                "outputName must contain 1 to 255 bytes".into(),
            ));
        }
        let max_input_bytes = numeric_limit(
            object.get("maxInputBytes"),
            "maxInputBytes",
            512 * 1024 * 1024,
            16,
            HARD_MAX_INPUT_BYTES,
        )?;
        let max_output_bytes = numeric_limit(
            object.get("maxOutputBytes"),
            "maxOutputBytes",
            512 * 1024 * 1024,
            1,
            HARD_MAX_OUTPUT_BYTES,
        )?;
        let expected_plaintext_sha256 = object
            .get("expectedPlaintextSha256")
            .map(|value| {
                let text = value.as_str().ok_or_else(|| {
                    PluginError::InvalidConfig(
                        "expectedPlaintextSha256 must be 64 hexadecimal characters".into(),
                    )
                })?;
                let bytes = hex::decode(text).map_err(|_| {
                    PluginError::InvalidConfig(
                        "expectedPlaintextSha256 must be 64 hexadecimal characters".into(),
                    )
                })?;
                bytes.try_into().map_err(|_| {
                    PluginError::InvalidConfig(
                        "expectedPlaintextSha256 must be 64 hexadecimal characters".into(),
                    )
                })
            })
            .transpose()?;

        Ok(Self {
            key,
            iv,
            output_directory,
            output_name,
            max_input_bytes,
            max_output_bytes,
            expected_plaintext_sha256,
        })
    }

    pub fn key_bits(&self) -> usize {
        self.key.len() * 8
    }

    pub fn has_expected_digest(&self) -> bool {
        self.expected_plaintext_sha256.is_some()
    }
}

fn numeric_limit(
    value: Option<&Value>,
    field: &str,
    default: u64,
    minimum: u64,
    maximum: u64,
) -> Result<u64, PluginError> {
    let Some(value) = value else {
        return Ok(default);
    };
    let number = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{field} must be an integer")))?;
    if !(minimum..=maximum).contains(&number) {
        return Err(PluginError::InvalidConfig(format!(
            "{field} must be between {minimum} and {maximum}"
        )));
    }
    Ok(number)
}

fn decode_hex_secret(value: &Value, field: &str) -> Result<Vec<u8>, PluginError> {
    let encoded = value
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| PluginError::InvalidConfig(format!("{field} must be a non-empty string")))?;
    hex::decode(encoded)
        .map_err(|_| PluginError::InvalidConfig(format!("{field} is not valid hexadecimal")))
}

fn decode_secret(value: Option<&Value>, field: &str) -> Result<Vec<u8>, PluginError> {
    let object = value.and_then(Value::as_object).ok_or_else(|| {
        PluginError::InvalidConfig(format!(
            "{field} must be an object containing encoding and value"
        ))
    })?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "encoding" | "value"))
    {
        return Err(PluginError::InvalidConfig(format!(
            "{field} contains an unsupported property"
        )));
    }
    let encoding = object
        .get("encoding")
        .and_then(Value::as_str)
        .ok_or_else(|| PluginError::InvalidConfig(format!("{field}.encoding is required")))?;
    let encoded = object
        .get("value")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| PluginError::InvalidConfig(format!("{field}.value is required")))?;
    match encoding.to_ascii_lowercase().as_str() {
        "hex" => hex::decode(encoded)
            .map_err(|_| PluginError::InvalidConfig(format!("{field} is not valid hexadecimal"))),
        "base64" => BASE64
            .decode(encoded)
            .map_err(|_| PluginError::InvalidConfig(format!("{field} is not valid base64"))),
        "utf8" => Ok(encoded.as_bytes().to_vec()),
        _ => Err(PluginError::InvalidConfig(format!(
            "{field}.encoding must be hex, base64, or utf8"
        ))),
    }
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct RecoveryStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub ciphertext_bytes: u64,
    pub plaintext_bytes: u64,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("invalid worker configuration: {0}")]
    InvalidConfig(String),
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("decrypted output exceeds configured byte limit ({actual} > {limit})")]
    OutputTooLarge { actual: u64, limit: u64 },
    #[error("ciphertext length must be a non-zero multiple of the AES block size")]
    InvalidCiphertextLength,
    #[error("AES-CBC plaintext has invalid PKCS7 padding; key, IV, or ciphertext is incorrect")]
    InvalidPadding,
    #[error("decrypted plaintext SHA-256 does not match the analyst-supplied digest")]
    DigestMismatch,
    #[error("controlled output directory is invalid: {0}")]
    InvalidOutputDirectory(String),
    #[error("output byte limit reached ({0})")]
    ProtocolOutputLimit(u64),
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
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::OutputTooLarge { .. } => "OUTPUT_TOO_LARGE",
            Self::InvalidCiphertextLength => "INVALID_CIPHERTEXT_LENGTH",
            Self::InvalidPadding => "DECRYPTION_FAILED",
            Self::DigestMismatch => "PLAINTEXT_DIGEST_MISMATCH",
            Self::InvalidOutputDirectory(_) => "INVALID_OUTPUT_DIRECTORY",
            Self::ProtocolOutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_))
    }
}
