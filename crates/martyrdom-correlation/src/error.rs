use crate::PropertyType;

pub type Result<T> = std::result::Result<T, CorrelationError>;

#[derive(Debug, thiserror::Error)]
pub enum CorrelationError {
    #[error("invalid {field}: {reason}")]
    InvalidInput { field: &'static str, reason: String },
    #[error("property input did not contain a usable correlation key")]
    EmptyProperty,
    #[error("property type {0:?} is disabled by repository privacy policy")]
    PropertyTypeDisabled(PropertyType),
    #[error("repository key does not match the key used to initialize this database")]
    RepositoryKeyMismatch,
    #[error(
        "privacy or canonicalization policy differs from the policy used to initialize this database"
    )]
    RepositoryConfigurationMismatch,
    #[error("repository schema version {found} is not supported (expected {expected})")]
    UnsupportedSchema { found: i64, expected: i64 },
    #[error("case {0} has not been registered")]
    CaseNotFound(String),
    #[error("data source {data_source_id} is not registered in case {case_id}")]
    DataSourceNotFound {
        case_id: String,
        data_source_id: String,
    },
    #[error("batch ID {batch_id} was already used for different input")]
    IdempotencyConflict { batch_id: String },
    #[error("property was not found")]
    PropertyNotFound,
    #[error("assessment version conflict: expected {expected:?}, current {current:?}")]
    AssessmentConflict {
        expected: Option<u64>,
        current: Option<u64>,
    },
    #[error("comments are disabled by repository privacy policy")]
    CommentsDisabled,
    #[error("invalid or expired pagination cursor")]
    InvalidCursor,
    #[error("correlation repository database operation failed: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("failed to encode or decode repository data: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl CorrelationError {
    pub(crate) fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidInput {
            field,
            reason: reason.into(),
        }
    }
}
