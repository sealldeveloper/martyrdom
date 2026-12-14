//! Cross-store commit receipts, SQLite checkpoints, a transactional outbox, and recovery.
//!
//! The analytical store commits first. Its durable receipt is then applied to SQLite together
//! with the ingest checkpoint and outbox event in one transaction. This is deliberately not a
//! distributed transaction: reconciliation closes the crash window between those two commits.

mod analytics;
mod control;
mod coordinator;
mod dispatcher;
mod error;
mod model;

pub use analytics::{AnalyticsStore, SqliteAnalyticsReceiptStore};
pub use control::ControlStore;
pub use coordinator::{CommitCoordinator, ReconcileReport};
pub use dispatcher::{DispatchOutcome, Dispatcher, DispatcherConfig, EventSink};
pub use error::{OutboxError, Result};
pub use model::{
    AnalyticsBatch, AnalyticsCommit, AnalyticsEngine, AnalyticsPosition, AnalyticsReceipt,
    BatchCommittedPayload, BatchId, Checkpoint, CommitResult, ControlApply, CrashPoint, DeadLetter,
    EventEnvelope, EventPayload, FailureDisposition, LeasedEvent, OutboxEvent, OutboxStatus,
    RunConsistency, RunRecoveryState, SinkAck, EVENT_SCHEMA_VERSION, MAX_EVENT_PAYLOAD_BYTES,
    MAX_QUERY_LIMIT, MAX_SUMMARY_BYTES, RECEIPT_SCHEMA_VERSION,
};
