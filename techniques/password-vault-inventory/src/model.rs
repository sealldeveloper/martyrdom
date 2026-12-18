use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.password.vault-inventory";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
pub const MAX_PREFIX_BYTES: usize = 64 * 1024;
pub const MAX_PHYSICAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_LOCATOR_BYTES: usize = 4096;
pub const MAX_FILENAME_BYTES: usize = 255;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ParseConfig {
    #[serde(default = "default_max_read")]
    pub max_read_bytes: usize,
    #[serde(default = "default_max_input")]
    pub max_input_bytes: u64,
}

const fn default_max_input() -> u64 {
    MAX_PHYSICAL_BYTES
}

const fn default_max_read() -> usize {
    MAX_PREFIX_BYTES
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_read_bytes: default_max_read(),
            max_input_bytes: default_max_input(),
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let parsed: Self =
            serde_json::from_value(value.clone()).map_err(|_| PluginError::InvalidConfig)?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        if !(152..=MAX_PREFIX_BYTES).contains(&self.max_read_bytes)
            || !(1..=MAX_PHYSICAL_BYTES).contains(&self.max_input_bytes)
        {
            return Err(PluginError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Keepass,
    PasswordSafe,
    Onepassword,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StoreFormat {
    Kdbx,
    Kdb,
    KeepassUnknown,
    Pws3,
    Opvault,
    Onepassword,
    Onepux,
    Agilekeychain,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DetectionState {
    SignatureIdentified,
    SignaturePrefixOnly,
    ExtensionOrPathCandidate,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HeaderState {
    FramingValid,
    FixedHeaderPlausible,
    SignatureOnly,
    Truncated,
    Malformed,
    UnsupportedVersion,
    UnsupportedFields,
    PrefixLimitReached,
    NotAssessed,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HeaderReason {
    None,
    SignatureIncomplete,
    VersionMissing,
    UnsupportedVersion,
    FieldHeaderTruncated,
    FieldPayloadTruncated,
    NegativeLength,
    LengthExceedsLimit,
    DuplicateField,
    UnknownField,
    InvalidFieldLength,
    InvalidCompression,
    EndMarkerInvalid,
    RequiredFieldMissing,
    EndMarkerMissing,
    FixedHeaderIncomplete,
    FormatNotImplemented,
    SignatureAbsent,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EncryptionAssessment {
    Unknown,
    FormatDefined,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CandidateBasis {
    Extension,
    ContainerPath,
}

/// This allowlisted structure cannot carry header payloads or arbitrary metadata.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Attributes {
    pub file_path: String,
    pub file_name: String,
    pub locator_truncated: bool,
    pub service_family: Family,
    pub format: StoreFormat,
    pub detected_version: Option<String>,
    pub detection_state: DetectionState,
    pub signature_valid: bool,
    pub header_state: HeaderState,
    pub header_reason: HeaderReason,
    pub candidate_basis: Option<CandidateBasis>,
    pub encryption_assessed: EncryptionAssessment,
    pub credentials_extracted: bool,
    pub decryption_attempted: bool,
    pub entry_count_known: bool,
    pub database_integrity_assessed: bool,
    pub logical_size: u64,
    pub staged_size: u64,
    pub bytes_examined: u64,
    pub partial_input: bool,
    pub prefix_limited: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    pub parser: String,
    pub parser_version: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub attributes: Attributes,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub bytes_read: u64,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("secure regular-file input checks failed")]
    UnsupportedInput,
    #[error("staged file changed during inspection")]
    InputChanged,
    #[error("invalid or contradictory input size metadata")]
    InvalidMetadata,
    #[error(
        "invalid configuration; maxReadBytes must be 152..=65536 and maxInputBytes must be 1..=17179869184"
    )]
    InvalidConfig,
    #[error("logical input size exceeds the configured source limit")]
    InputLimit,
    #[error("output byte limit reached")]
    OutputLimit,
    #[error("invalid or out-of-order protocol command")]
    Protocol,
    #[error("input/output operation failed")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization failed")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputChanged => "INPUT_CHANGED",
            Self::InvalidMetadata => "INVALID_METADATA",
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InputLimit => "INPUT_LIMIT",
            Self::OutputLimit => "OUTPUT_LIMIT",
            Self::Protocol => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    /// This worker never converts a failed or cancelled input into success.
    /// All diagnostic frames are fatal; the executable exits nonzero.
    pub fn recoverable(&self) -> bool {
        false
    }
}
