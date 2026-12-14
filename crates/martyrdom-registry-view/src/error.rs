use thiserror::Error;

pub type Result<T> = std::result::Result<T, RegistryError>;

/// Evidence adapters must return a stable, sanitized code. The optional message
/// is for trusted server logs and is never copied into public DTOs by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    pub code: String,
    pub message: Option<String>,
}

impl ProviderError {
    pub fn new(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: None,
        }
    }

    pub fn with_message(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: Some(message.into()),
        }
    }
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "evidence provider failed ({})", self.code)
    }
}

impl std::error::Error for ProviderError {}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RegistryError {
    #[error("request was cancelled")]
    Cancelled,
    #[error("registry hive was not found in the requested case and data source")]
    NotFound,
    #[error("invalid request field: {0}")]
    InvalidRequest(&'static str),
    #[error("cursor is invalid, expired, or belongs to another query")]
    InvalidCursor,
    #[error("registry key was not found")]
    KeyNotFound,
    #[error("evidence provider failed ({code})")]
    Provider { code: String },
    #[error("registry hive is invalid or unsupported")]
    InvalidHive,
    #[error("resource limit exceeded: {0}")]
    ResourceLimit(&'static str),
    #[error("serialized response exceeded its configured output limit")]
    OutputLimit,
    #[error("sanitized fixture is invalid: {0}")]
    InvalidFixture(&'static str),
}

impl From<ProviderError> for RegistryError {
    fn from(value: ProviderError) -> Self {
        Self::Provider { code: value.code }
    }
}
