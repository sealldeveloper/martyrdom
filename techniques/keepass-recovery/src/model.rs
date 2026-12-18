use std::path::PathBuf;

use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.password.keepass-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "martyrdom.plugin/v1";
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_KEYFILE_BYTES: u64 = 1024 * 1024;
pub const HARD_MAX_ENTRIES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_FIELD_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_TOTAL_FIELD_BYTES: u64 = (i64::MAX - 1) as u64;

#[derive(Deserialize)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecoveryConfig {
    #[serde(default)]
    pub password: Option<Zeroizing<String>>,
    #[serde(default = "default_max_input")]
    pub max_input_bytes: u64,
    #[serde(default = "default_max_entries")]
    pub max_entries: u64,
    #[serde(default = "default_max_field")]
    pub max_field_bytes: usize,
    #[serde(default = "default_max_total_fields")]
    pub max_total_field_bytes: u64,
}

const fn default_max_input() -> u64 {
    HARD_MAX_INPUT_BYTES
}
const fn default_max_entries() -> u64 {
    (i64::MAX - 1) as u64
}
const fn default_max_field() -> usize {
    HARD_MAX_FIELD_BYTES
}
const fn default_max_total_fields() -> u64 {
    HARD_MAX_TOTAL_FIELD_BYTES
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            password: None,
            max_input_bytes: default_max_input(),
            max_entries: default_max_entries(),
            max_field_bytes: default_max_field(),
            max_total_field_bytes: default_max_total_fields(),
        }
    }
}

impl RecoveryConfig {
    pub fn validate(&self) -> Result<(), PluginError> {
        if !(1..=HARD_MAX_INPUT_BYTES).contains(&self.max_input_bytes)
            || !(1..=HARD_MAX_ENTRIES).contains(&self.max_entries)
            || !(1..=HARD_MAX_FIELD_BYTES).contains(&self.max_field_bytes)
            || !(1..=HARD_MAX_TOTAL_FIELD_BYTES).contains(&self.max_total_field_bytes)
            || self
                .password
                .as_ref()
                .is_some_and(|value| value.len() > 1024 || value.contains('\0'))
        {
            return Err(PluginError::InvalidConfig);
        }
        Ok(())
    }
}

pub struct SecretText(pub Zeroizing<String>);

impl SecretText {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl Serialize for SecretText {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

#[derive(Serialize)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: &'static str,
    pub category: &'static str,
    pub attributes: VaultEntryAttributes,
    pub provenance: Provenance,
    pub sensitivity: &'static str,
}

#[derive(Serialize)]
pub struct VaultEntryAttributes {
    pub state: &'static str,
    pub database_version: String,
    pub group_path: Vec<String>,
    pub entry_uuid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub attachment_count: u64,
    pub custom_field_count: u64,
    pub authentication_verified: bool,
    pub secret_fields: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub parser: &'static str,
    pub parser_version: &'static str,
    pub operation: &'static str,
}

#[derive(Default, Serialize)]
pub struct RecoveryStats {
    pub artifacts: u64,
    pub entries: u64,
    pub bytes_read: u64,
    pub cancelled: bool,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid recovery configuration")]
    InvalidConfig,
    #[error("invalid or out-of-order protocol command")]
    Protocol,
    #[error("operation cancelled")]
    Cancelled,
    #[error("input must be a complete regular KDBX file")]
    UnsupportedInput,
    #[error("input exceeds the configured size limit")]
    InputLimit,
    #[error("unsupported or malformed KDBX header")]
    UnsupportedDatabase,
    #[error("KDBX work factor exceeds the recovery safety limit")]
    WorkFactor,
    #[error("a password or one staged keyfile companion is required")]
    MissingCredential,
    #[error("database authentication or integrity verification failed")]
    AuthenticationFailed,
    #[error("recovered entry or output limit exceeded")]
    OutputLimit,
    #[error("input/output operation failed")]
    Io(#[from] std::io::Error),
    #[error("JSON processing failed")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::Protocol => "PROTOCOL_ERROR",
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::UnsupportedDatabase => "UNSUPPORTED_KDBX",
            Self::WorkFactor => "WORK_FACTOR_LIMIT",
            Self::MissingCredential => "MISSING_CREDENTIAL",
            Self::AuthenticationFailed => "AUTHENTICATION_FAILED",
            Self::OutputLimit => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }
}
