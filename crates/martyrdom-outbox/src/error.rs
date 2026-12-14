use crate::CrashPoint;

pub type Result<T> = std::result::Result<T, OutboxError>;

#[derive(Debug, thiserror::Error)]
pub enum OutboxError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid outbox input: {0}")]
    Invalid(String),
    #[error("idempotency conflict: {0}")]
    Conflict(String),
    #[error("unsupported {kind} schema version {version}")]
    UnsupportedSchema { kind: &'static str, version: u64 },
    #[error("receipt digest mismatch for run {run_id} sequence {sequence}")]
    ReceiptDigestMismatch { run_id: String, sequence: u64 },
    #[error("{name} exceeds the maximum encoded size of {maximum} bytes (received {actual})")]
    PayloadTooLarge {
        name: String,
        maximum: usize,
        actual: usize,
    },
    #[error("{name} exceeds the maximum limit of {maximum} (received {actual})")]
    LimitExceeded {
        name: &'static str,
        maximum: usize,
        actual: usize,
    },
    #[error("batch sequence gap: expected {expected}, received {actual}")]
    SequenceGap { expected: u64, actual: u64 },
    #[error(
        "analytics watermark did not advance: previous {previous}, received {received} for sequence {sequence}"
    )]
    NonMonotonicWatermark {
        previous: u64,
        received: u64,
        sequence: u64,
    },
    #[error("numeric value exceeds the supported SQLite range: {0}")]
    NumericOverflow(&'static str),
    #[error("outbox lease {event_id} is no longer owned by {worker_id}")]
    LeaseLost { event_id: u64, worker_id: String },
    #[error("simulated process crash at {0:?}")]
    SimulatedCrash(CrashPoint),
}
