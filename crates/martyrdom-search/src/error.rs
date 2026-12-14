use std::io;

#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("query was cancelled")]
    Cancelled,
    #[error("revision conflict: {0}")]
    RevisionConflict(String),
    #[error("review object was not found: {0}")]
    NotFound(String),
    #[error("cursor is invalid or does not belong to this query")]
    InvalidCursor,
    #[error(
        "cursor refers to index generation {cursor_generation}, current generation is {current_generation}"
    )]
    StaleCursor {
        cursor_generation: u64,
        current_generation: u64,
    },
    #[error("index watermark regression: incoming {incoming}, current {current}")]
    WatermarkRegression { incoming: u64, current: u64 },
    #[error("index error: {0}")]
    Tantivy(#[from] tantivy::TantivyError),
    #[error("index directory error: {0}")]
    Directory(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, SearchError>;
