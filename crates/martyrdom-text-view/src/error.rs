use thiserror::Error;

pub type Result<T> = std::result::Result<T, TextViewError>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TextViewError {
    #[error("indexed text document was not found")]
    NotFound,
    #[error("invalid indexed text request: {0}")]
    InvalidInput(String),
    #[error("indexed text operation was cancelled")]
    Cancelled,
    #[error("indexed text store failed: {0}")]
    Store(String),
    #[error("indexed text store violated its contract: {0}")]
    Invariant(String),
}
