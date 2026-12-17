use std::{
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use crate::{
    AnalyticsEngine, AnalyticsPosition, AnalyticsReceipt, BatchCommittedPayload, BatchId,
    Checkpoint, ControlApply, DeadLetter, EventPayload, FailureDisposition, LeasedEvent,
    OutboxError, OutboxEvent, OutboxStatus, Result, analytics::to_i64, model::validate_limit,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const MAX_IDLE_CONNECTIONS: usize = 8;
const PREPARED_STATEMENT_CACHE_CAPACITY: usize = 64;

pub const BATCH_COMMITTED_EVENT: &str = "ingest.batch_committed";

const EVENT_COLUMNS: &str = "id,stream_key,run_id,batch_sequence,dedupe_key,event_type,payload_json,status, \
    attempts,available_at_ms,lease_owner,lease_until_ms,last_error,created_at_ms,delivered_at_ms";

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS ingest_checkpoints (
    run_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    last_sequence INTEGER NOT NULL CHECK(last_sequence > 0),
    processed_rows INTEGER NOT NULL CHECK(processed_rows >= 0),
    analytics_generation TEXT NOT NULL,
    analytics_watermark INTEGER NOT NULL CHECK(analytics_watermark > 0),
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS analytics_commits (
    run_id TEXT NOT NULL,
    batch_sequence INTEGER NOT NULL CHECK(batch_sequence > 0),
    checksum TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    schema_version INTEGER NOT NULL,
    engine TEXT NOT NULL,
    analytics_generation TEXT NOT NULL,
    case_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    record_kind TEXT NOT NULL,
    row_count INTEGER NOT NULL CHECK(row_count >= 0),
    analytics_watermark INTEGER NOT NULL CHECK(analytics_watermark > 0),
    commit_token TEXT NOT NULL,
    committed_at_ms INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    receipt_digest TEXT NOT NULL,
    PRIMARY KEY(run_id, batch_sequence)
);
CREATE TABLE IF NOT EXISTS outbox_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    stream_key TEXT NOT NULL,
    run_id TEXT NOT NULL,
    batch_sequence INTEGER NOT NULL CHECK(batch_sequence > 0),
    dedupe_key TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','leased','delivered','dead')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    available_at_ms INTEGER NOT NULL,
    lease_owner TEXT,
    lease_until_ms INTEGER,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    delivered_at_ms INTEGER,
    FOREIGN KEY(run_id, batch_sequence)
        REFERENCES analytics_commits(run_id, batch_sequence) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_outbox_dispatch
    ON outbox_events(status, available_at_ms, lease_until_ms, id);
CREATE INDEX IF NOT EXISTS idx_outbox_stream_id
    ON outbox_events(stream_key, id);
"#;

#[derive(Debug)]
struct PooledConnection {
    connection: Option<Connection>,
    pool: Arc<Mutex<Vec<Connection>>>,
    reusable: bool,
}

impl PooledConnection {
    fn new(connection: Connection, pool: Arc<Mutex<Vec<Connection>>>) -> Self {
        Self {
            connection: Some(connection),
            pool,
            reusable: true,
        }
    }

    fn discard(&mut self) {
        self.reusable = false;
        self.connection.take();
    }
}

impl Deref for PooledConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.connection
            .as_ref()
            .expect("pooled connection is present while borrowed")
    }
}

impl DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.connection
            .as_mut()
            .expect("pooled connection is present while borrowed")
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        let Some(connection) = self.connection.take() else {
            return;
        };
        if !self.reusable || std::thread::panicking() || !connection.is_autocommit() {
            return;
        }
        if let Ok(mut idle) = self.pool.lock()
            && idle.len() < MAX_IDLE_CONNECTIONS
        {
            idle.push(connection);
        }
    }
}

#[derive(Debug, Clone)]
pub struct ControlStore {
    path: PathBuf,
    pool: Arc<Mutex<Vec<Connection>>>,
}

impl ControlStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            pool: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn initialize(&self) -> Result<()> {
        self.clear_pool();
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                OutboxError::Invalid(format!("could not create control-store directory: {error}"))
            })?;
        }
        let connection = self.open_connection()?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.execute_batch(SCHEMA)?;
        drop(connection);
        Ok(())
    }

    /// Atomically records the analytics receipt, advances the ingest checkpoint, and inserts the
    /// durable event. A duplicate receipt returns the original event without enqueueing another.
    pub fn apply_receipt(&self, receipt: &AnalyticsReceipt, now_ms: i64) -> Result<ControlApply> {
        self.apply_receipt_with(receipt, now_ms, |_, _, _, _| Ok(()))
    }

    /// Applies a receipt and lets an embedding application update its authoritative control rows
    /// and durable event journal inside the exact same SQLite transaction. The callback runs only
    /// for a new receipt, after the outbox row has its durable ID and before commit. Exact retries
    /// return the original result without re-running application mutations.
    pub fn apply_receipt_with<F>(
        &self,
        receipt: &AnalyticsReceipt,
        now_ms: i64,
        apply: F,
    ) -> Result<ControlApply>
    where
        F: FnOnce(&rusqlite::Transaction<'_>, &Checkpoint, u64, &EventPayload) -> Result<()>,
    {
        self.apply_receipt_with_hooks(receipt, now_ms, |_, _| Ok(()), apply)
    }

    /// Variant used when the embedding application shares a global durable event-ID allocator.
    /// `prepare_event` runs immediately before the outbox insert, allowing the application to
    /// advance SQLite's `outbox_events` sequence beyond IDs already allocated by its journal.
    pub fn apply_receipt_with_hooks<P, F>(
        &self,
        receipt: &AnalyticsReceipt,
        now_ms: i64,
        prepare_event: P,
        apply: F,
    ) -> Result<ControlApply>
    where
        P: FnOnce(&rusqlite::Transaction<'_>, &Checkpoint) -> Result<()>,
        F: FnOnce(&rusqlite::Transaction<'_>, &Checkpoint, u64, &EventPayload) -> Result<()>,
    {
        validate_receipt(receipt)?;
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;

            if let Some(stored) =
                load_control_receipt(&transaction, &receipt.id.run_id, receipt.id.sequence)?
            {
                if stored != *receipt {
                    return Err(OutboxError::Conflict(format!(
                        "control store has a different receipt for run {} sequence {}",
                        receipt.id.run_id, receipt.id.sequence
                    )));
                }
                let checkpoint = load_checkpoint(&transaction, &receipt.id.run_id)?
                    .expect("a committed receipt has a checkpoint");
                let dedupe_key = event_dedupe_key(receipt);
                let event_id: i64 = {
                    let mut statement = transaction
                        .prepare_cached("SELECT id FROM outbox_events WHERE dedupe_key=?")?;
                    statement.query_row([dedupe_key], |row| row.get(0))?
                };
                transaction.commit()?;
                return Ok(ControlApply {
                    checkpoint,
                    event_id: nonnegative_u64(event_id, 0)?,
                    duplicate: true,
                });
            }

            let previous = load_checkpoint(&transaction, &receipt.id.run_id)?;
            let expected = previous
                .as_ref()
                .map_or(1, |checkpoint| checkpoint.last_sequence.saturating_add(1));
            if receipt.id.sequence != expected {
                return Err(OutboxError::SequenceGap {
                    expected,
                    actual: receipt.id.sequence,
                });
            }
            if let Some(checkpoint) = previous.as_ref() {
                if checkpoint.case_id != receipt.case_id
                    || checkpoint.source_id != receipt.source_id
                    || checkpoint.job_id != receipt.job_id
                    || checkpoint.analytics_generation != receipt.analytics_generation
                {
                    return Err(OutboxError::Conflict(format!(
                        "run {} changed case, source, or job identity",
                        receipt.id.run_id
                    )));
                }
                if receipt.analytics_watermark <= checkpoint.analytics_watermark {
                    return Err(OutboxError::NonMonotonicWatermark {
                        previous: checkpoint.analytics_watermark,
                        received: receipt.analytics_watermark,
                        sequence: receipt.id.sequence,
                    });
                }
            }
            let processed_rows = previous
                .as_ref()
                .map_or(Ok(receipt.row_count), |checkpoint| {
                    checkpoint
                        .processed_rows
                        .checked_add(receipt.row_count)
                        .ok_or(OutboxError::NumericOverflow("processed row count"))
                })?;
            let checkpoint = Checkpoint {
                run_id: receipt.id.run_id.clone(),
                case_id: receipt.case_id.clone(),
                source_id: receipt.source_id.clone(),
                job_id: receipt.job_id.clone(),
                analytics_generation: receipt.analytics_generation.clone(),
                last_sequence: receipt.id.sequence,
                processed_rows,
                analytics_watermark: receipt.analytics_watermark,
                updated_at_ms: now_ms,
            };

            {
                let mut statement = transaction.prepare_cached(
                    "INSERT INTO analytics_commits( \
                        run_id,batch_sequence,checksum,idempotency_key,schema_version,engine,analytics_generation,case_id,source_id,job_id, \
                        record_kind,row_count,analytics_watermark,commit_token,committed_at_ms,summary_json,receipt_digest \
                     ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                )?;
                statement.execute(params![
                    receipt.id.run_id,
                    to_i64(receipt.id.sequence, "batch sequence")?,
                    receipt.id.checksum,
                    receipt.idempotency_key,
                    i64::from(receipt.schema_version),
                    receipt.engine.as_str(),
                    receipt.analytics_generation,
                    receipt.case_id,
                    receipt.source_id,
                    receipt.job_id,
                    receipt.record_kind,
                    to_i64(receipt.row_count, "row count")?,
                    to_i64(receipt.analytics_watermark, "analytics watermark")?,
                    receipt.commit_token,
                    receipt.committed_at_ms,
                    serde_json::to_string(&receipt.summary)?,
                    receipt.receipt_digest,
                ])?;
            }
            {
                let mut statement = transaction.prepare_cached(
                    "INSERT INTO ingest_checkpoints( \
                        run_id,case_id,source_id,job_id,analytics_generation,last_sequence,processed_rows,analytics_watermark,updated_at_ms \
                     ) VALUES(?,?,?,?,?,?,?,?,?) \
                     ON CONFLICT(run_id) DO UPDATE SET \
                        last_sequence=excluded.last_sequence, \
                        processed_rows=excluded.processed_rows, \
                        analytics_generation=excluded.analytics_generation, \
                        analytics_watermark=excluded.analytics_watermark, \
                        updated_at_ms=excluded.updated_at_ms",
                )?;
                statement.execute(params![
                    checkpoint.run_id,
                    checkpoint.case_id,
                    checkpoint.source_id,
                    checkpoint.job_id,
                    checkpoint.analytics_generation,
                    to_i64(checkpoint.last_sequence, "checkpoint sequence")?,
                    to_i64(checkpoint.processed_rows, "processed row count")?,
                    to_i64(checkpoint.analytics_watermark, "analytics watermark")?,
                    checkpoint.updated_at_ms,
                ])?;
            }

            let payload = EventPayload::IngestBatchCommitted(BatchCommittedPayload {
                case_id: receipt.case_id.clone(),
                data_source_id: receipt.source_id.clone(),
                job_id: receipt.job_id.clone(),
                run_id: receipt.id.run_id.clone(),
                batch_sequence: receipt.id.sequence,
                checksum: receipt.id.checksum.clone(),
                idempotency_key: receipt.idempotency_key.clone(),
                record_kind: receipt.record_kind.clone(),
                rows: receipt.row_count,
                processed: checkpoint.processed_rows,
                analytics: AnalyticsPosition {
                    engine: receipt.engine.clone(),
                    generation: receipt.analytics_generation.clone(),
                    watermark: receipt.analytics_watermark,
                    commit_token: receipt.commit_token.clone(),
                },
                summary: receipt.summary.clone(),
            });
            payload.validate()?;
            prepare_event(&transaction, &checkpoint)?;
            {
                let mut statement = transaction.prepare_cached(
                    "INSERT INTO outbox_events( \
                        stream_key,run_id,batch_sequence,dedupe_key,event_type,payload_json,status,attempts, \
                        available_at_ms,created_at_ms \
                     ) VALUES(?,?,?,?,?,?,?,0,?,?)",
                )?;
                statement.execute(params![
                    receipt.case_id,
                    receipt.id.run_id,
                    to_i64(receipt.id.sequence, "batch sequence")?,
                    event_dedupe_key(receipt),
                    BATCH_COMMITTED_EVENT,
                    serde_json::to_string(&payload)?,
                    OutboxStatus::Pending.as_str(),
                    now_ms,
                    now_ms,
                ])?;
            }
            let event_id = nonnegative_u64(transaction.last_insert_rowid(), 0)?;
            apply(&transaction, &checkpoint, event_id, &payload)?;
            transaction.commit()?;
            Ok(ControlApply {
                checkpoint,
                event_id,
                duplicate: false,
            })
        })
    }

    pub fn checkpoint(&self, run_id: &str) -> Result<Option<Checkpoint>> {
        self.with_connection(|connection| load_checkpoint(connection, run_id))
    }

    pub fn receipt(&self, run_id: &str, sequence: u64) -> Result<Option<AnalyticsReceipt>> {
        self.with_connection(|connection| load_control_receipt(connection, run_id, sequence))
    }

    /// Leases the oldest eligible event while enforcing head-of-line ordering per stream.
    /// An earlier pending or leased event blocks later events for the same case stream.
    pub fn lease_next(
        &self,
        worker_id: &str,
        now_ms: i64,
        lease_for_ms: i64,
    ) -> Result<Option<LeasedEvent>> {
        if worker_id.trim().is_empty() || worker_id.contains('\0') {
            return Err(OutboxError::Invalid(
                "worker_id must be non-empty and contain no NUL bytes".into(),
            ));
        }
        if lease_for_ms <= 0 {
            return Err(OutboxError::Invalid(
                "lease duration must be positive".into(),
            ));
        }
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let candidate: Option<i64> = {
                let mut statement = transaction.prepare_cached(
                    "SELECT candidate.id FROM outbox_events candidate \
                     WHERE ( \
                        (candidate.status='pending' AND candidate.available_at_ms<=?1) \
                        OR (candidate.status='leased' AND candidate.lease_until_ms<=?1) \
                     ) \
                     AND NOT EXISTS ( \
                        SELECT 1 FROM outbox_events earlier \
                        WHERE earlier.stream_key=candidate.stream_key \
                          AND earlier.id<candidate.id \
                          AND earlier.status IN ('pending','leased') \
                     ) \
                     ORDER BY candidate.id ASC LIMIT 1",
                )?;
                statement.query_row([now_ms], |row| row.get(0)).optional()?
            };
            let Some(candidate) = candidate else {
                transaction.commit()?;
                return Ok(None);
            };
            let lease_until_ms = now_ms.saturating_add(lease_for_ms);
            let changed = {
                let mut statement = transaction.prepare_cached(
                    "UPDATE outbox_events \
                     SET status='leased',lease_owner=?,lease_until_ms=?,attempts=attempts+1 \
                     WHERE id=? AND ( \
                        (status='pending' AND available_at_ms<=?) \
                        OR (status='leased' AND lease_until_ms<=?) \
                     )",
                )?;
                statement.execute(params![worker_id, lease_until_ms, candidate, now_ms, now_ms])?
            };
            if changed != 1 {
                return Err(OutboxError::Conflict(format!(
                    "outbox candidate {candidate} changed while leasing"
                )));
            }
            let event = query_event(&transaction, candidate)?
                .expect("leased event exists in the same transaction");
            transaction.commit()?;
            Ok(Some(LeasedEvent { event }))
        })
    }

    pub fn mark_delivered(&self, event_id: u64, worker_id: &str, now_ms: i64) -> Result<()> {
        let event_id_i64 = to_i64(event_id, "event id")?;
        self.with_connection(|connection| {
            let mut statement = connection.prepare_cached(
                "UPDATE outbox_events SET \
                    status='delivered',delivered_at_ms=?,lease_owner=NULL,lease_until_ms=NULL,last_error=NULL \
                 WHERE id=? AND status='leased' AND lease_owner=?",
            )?;
            let changed = statement.execute(params![now_ms, event_id_i64, worker_id])?;
            if changed != 1 {
                return Err(OutboxError::LeaseLost {
                    event_id,
                    worker_id: worker_id.to_owned(),
                });
            }
            Ok(())
        })
    }

    pub fn fail_lease(
        &self,
        event_id: u64,
        worker_id: &str,
        now_ms: i64,
        retry_delay_ms: i64,
        max_attempts: u32,
        error: &str,
    ) -> Result<FailureDisposition> {
        if retry_delay_ms < 0 || max_attempts == 0 {
            return Err(OutboxError::Invalid(
                "retry delay must be non-negative and max_attempts must be positive".into(),
            ));
        }
        let event_id_i64 = to_i64(event_id, "event id")?;
        self.with_connection(|connection| {
            let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let attempts: Option<i64> = transaction
                .query_row(
                    "SELECT attempts FROM outbox_events \
                     WHERE id=? AND status='leased' AND lease_owner=?",
                    params![event_id_i64, worker_id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(attempts) = attempts else {
                return Err(OutboxError::LeaseLost {
                    event_id,
                    worker_id: worker_id.to_owned(),
                });
            };
            let message: String = error.chars().take(4_096).collect();
            let disposition = if attempts >= i64::from(max_attempts) {
                transaction.execute(
                    "UPDATE outbox_events SET \
                        status='dead',lease_owner=NULL,lease_until_ms=NULL,last_error=? \
                     WHERE id=? AND status='leased' AND lease_owner=?",
                    params![message, event_id_i64, worker_id],
                )?;
                FailureDisposition::DeadLetter
            } else {
                transaction.execute(
                    "UPDATE outbox_events SET \
                        status='pending',available_at_ms=?,lease_owner=NULL,lease_until_ms=NULL,last_error=? \
                     WHERE id=? AND status='leased' AND lease_owner=?",
                    params![
                        now_ms.saturating_add(retry_delay_ms),
                        message,
                        event_id_i64,
                        worker_id
                    ],
                )?;
                FailureDisposition::Retry
            };
            transaction.commit()?;
            Ok(disposition)
        })
    }

    /// Replays every committed event, independently of its live-dispatch state.
    ///
    /// This is the durable SSE journal. Including pending, leased, and dead-lettered rows closes
    /// the race where a live sink accepted an event but SQLite had not yet recorded delivery.
    pub fn replay_committed(
        &self,
        stream_key: &str,
        after_event_id: u64,
        limit: usize,
    ) -> Result<Vec<OutboxEvent>> {
        validate_limit("replay limit", limit)?;
        let after_event_id = to_i64(after_event_id, "event id")?;
        let limit = usize_to_i64(limit, "replay limit")?;
        self.with_connection(|connection| {
            let sql = format!(
                "SELECT {EVENT_COLUMNS} FROM outbox_events \
                 WHERE stream_key=? AND id>? \
                 ORDER BY id ASC LIMIT ?"
            );
            let mut statement = connection.prepare_cached(&sql)?;
            let rows = statement.query_map(params![stream_key, after_event_id, limit], map_event)?;
            Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
        })
    }

    pub fn event(&self, event_id: u64) -> Result<Option<OutboxEvent>> {
        let event_id = to_i64(event_id, "event id")?;
        self.with_connection(|connection| query_event(connection, event_id))
    }

    pub fn outbox_count(&self) -> Result<u64> {
        self.with_connection(|connection| {
            let count: i64 =
                connection.query_row("SELECT COUNT(*) FROM outbox_events", [], |row| row.get(0))?;
            Ok(count.max(0) as u64)
        })
    }

    pub fn dead_letters(&self, limit: usize) -> Result<Vec<DeadLetter>> {
        validate_limit("dead-letter limit", limit)?;
        let limit = usize_to_i64(limit, "dead-letter limit")?;
        self.with_connection(|connection| {
            let sql = format!(
                "SELECT {EVENT_COLUMNS} FROM outbox_events \
                 WHERE status='dead' ORDER BY id ASC LIMIT ?"
            );
            let mut statement = connection.prepare_cached(&sql)?;
            let rows = statement.query_map([limit], map_event)?;
            Ok(rows
                .collect::<std::result::Result<Vec<_>, _>>()?
                .into_iter()
                .map(|event| DeadLetter { event })
                .collect())
        })
    }

    fn clear_pool(&self) {
        if let Ok(mut idle) = self.pool.lock() {
            idle.clear();
        }
    }

    fn open_connection(&self) -> Result<Connection> {
        let connection = Connection::open(&self.path)?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "busy_timeout", 30_000)?;
        connection.set_prepared_statement_cache_capacity(PREPARED_STATEMENT_CACHE_CAPACITY);
        Ok(connection)
    }

    fn connect(&self) -> Result<PooledConnection> {
        if let Ok(mut idle) = self.pool.lock()
            && let Some(connection) = idle.pop()
        {
            return Ok(PooledConnection::new(connection, Arc::clone(&self.pool)));
        }
        let connection = self.open_connection()?;
        Ok(PooledConnection::new(connection, Arc::clone(&self.pool)))
    }

    fn with_connection<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let mut pooled = self.connect()?;
        let result = f(&mut pooled);
        if result.is_err() {
            pooled.discard();
        }
        result
    }
}

fn validate_receipt(receipt: &AnalyticsReceipt) -> Result<()> {
    receipt.validate()
}

fn event_dedupe_key(receipt: &AnalyticsReceipt) -> String {
    format!("{BATCH_COMMITTED_EVENT}/{}", receipt.idempotency_key)
}

fn load_checkpoint(connection: &Connection, run_id: &str) -> Result<Option<Checkpoint>> {
    let mut statement = connection.prepare_cached(
        "SELECT run_id,case_id,source_id,job_id,analytics_generation,last_sequence,processed_rows, \
                analytics_watermark,updated_at_ms \
         FROM ingest_checkpoints WHERE run_id=?",
    )?;
    Ok(statement
        .query_row([run_id], |row| {
            Ok(Checkpoint {
                run_id: row.get(0)?,
                case_id: row.get(1)?,
                source_id: row.get(2)?,
                job_id: row.get(3)?,
                analytics_generation: row.get(4)?,
                last_sequence: nonnegative_u64(row.get(5)?, 5)?,
                processed_rows: nonnegative_u64(row.get(6)?, 6)?,
                analytics_watermark: nonnegative_u64(row.get(7)?, 7)?,
                updated_at_ms: row.get(8)?,
            })
        })
        .optional()?)
}

fn load_control_receipt(
    connection: &Connection,
    run_id: &str,
    sequence: u64,
) -> Result<Option<AnalyticsReceipt>> {
    let mut statement = connection.prepare_cached(
        "SELECT schema_version,engine,analytics_generation,run_id,batch_sequence,checksum,idempotency_key,case_id,source_id,job_id, \
                record_kind,row_count,analytics_watermark,commit_token,committed_at_ms,summary_json,receipt_digest \
         FROM analytics_commits WHERE run_id=? AND batch_sequence=?",
    )?;
    Ok(statement
        .query_row(
            params![run_id, to_i64(sequence, "batch sequence")?],
            |row| {
                let schema_version: i64 = row.get(0)?;
                let engine: String = row.get(1)?;
                let summary_json: String = row.get(15)?;
                let receipt = AnalyticsReceipt {
                    schema_version: u16::try_from(schema_version)
                        .map_err(|error| conversion_error(0, error))?,
                    engine: AnalyticsEngine::parse(&engine)
                        .map_err(|error| conversion_error(1, error))?,
                    analytics_generation: row.get(2)?,
                    id: BatchId {
                        run_id: row.get(3)?,
                        sequence: nonnegative_u64(row.get(4)?, 4)?,
                        checksum: row.get(5)?,
                    },
                    idempotency_key: row.get(6)?,
                    case_id: row.get(7)?,
                    source_id: row.get(8)?,
                    job_id: row.get(9)?,
                    record_kind: row.get(10)?,
                    row_count: nonnegative_u64(row.get(11)?, 11)?,
                    analytics_watermark: nonnegative_u64(row.get(12)?, 12)?,
                    commit_token: row.get(13)?,
                    committed_at_ms: row.get(14)?,
                    summary: serde_json::from_str(&summary_json)
                        .map_err(|error| conversion_error(15, error))?,
                    receipt_digest: row.get(16)?,
                };
                receipt
                    .validate()
                    .map_err(|error| conversion_error(16, error))?;
                Ok(receipt)
            },
        )
        .optional()?)
}

fn query_event(connection: &Connection, id: i64) -> Result<Option<OutboxEvent>> {
    let sql = format!("SELECT {EVENT_COLUMNS} FROM outbox_events WHERE id=?");
    let mut statement = connection.prepare_cached(&sql)?;
    Ok(statement.query_row([id], map_event).optional()?)
}

fn map_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxEvent> {
    let payload_json: String = row.get(6)?;
    let status: String = row.get(7)?;
    let attempts: i64 = row.get(8)?;
    Ok(OutboxEvent {
        id: nonnegative_u64(row.get(0)?, 0)?,
        stream_key: row.get(1)?,
        run_id: row.get(2)?,
        batch_sequence: nonnegative_u64(row.get(3)?, 3)?,
        dedupe_key: row.get(4)?,
        event_type: row.get(5)?,
        payload: serde_json::from_str::<EventPayload>(&payload_json)
            .map_err(|error| conversion_error(6, error))?,
        status: OutboxStatus::parse(&status).map_err(|error| conversion_error(7, error))?,
        attempts: u32::try_from(attempts).map_err(|error| conversion_error(8, error))?,
        available_at_ms: row.get(9)?,
        lease_owner: row.get(10)?,
        lease_until_ms: row.get(11)?,
        last_error: row.get(12)?,
        created_at_ms: row.get(13)?,
        delivered_at_ms: row.get(14)?,
    })
}

fn conversion_error(
    column: usize,
    error: impl std::error::Error + Send + Sync + 'static,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(column, rusqlite::types::Type::Text, Box::new(error))
}

fn nonnegative_u64(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|error| conversion_error(column, error))
}

fn usize_to_i64(value: usize, name: &'static str) -> Result<i64> {
    i64::try_from(value).map_err(|_| OutboxError::NumericOverflow(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn pool_reuses_connections_handles_recreation_and_discards_dirty_connections() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nested").join("control.sqlite");
        let store = ControlStore::new(&path);
        store.initialize().unwrap();

        // First query opens a connection and returns it to the idle pool on drop.
        assert_eq!(store.outbox_count().unwrap(), 0);
        assert_eq!(store.pool.lock().unwrap().len(), 1);

        // Verify WAL and synchronous = FULL (2) on pooled connections.
        {
            let conn = store.connect().unwrap();
            let journal_mode: String = conn
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .unwrap();
            let synchronous: i64 = conn
                .pragma_query_value(None, "synchronous", |row| row.get(0))
                .unwrap();
            assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
            assert_eq!(synchronous, 2);
        }
        assert_eq!(store.pool.lock().unwrap().len(), 1);

        // Pool stays bounded at MAX_IDLE_CONNECTIONS.
        let held: Vec<_> = (0..MAX_IDLE_CONNECTIONS + 3)
            .map(|_| store.connect().unwrap())
            .collect();
        drop(held);
        assert_eq!(store.pool.lock().unwrap().len(), MAX_IDLE_CONNECTIONS);

        // A connection dropped with an open transaction is discarded, not pooled.
        store.clear_pool();
        {
            let conn = store.connect().unwrap();
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            assert!(!conn.is_autocommit());
        }
        assert_eq!(store.pool.lock().unwrap().len(), 0);

        // A connection that encounters an error inside with_connection is discarded.
        assert!(
            store
                .with_connection(|conn| {
                    conn.execute_batch("SELECT * FROM nonexistent_table")?;
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(store.pool.lock().unwrap().len(), 0);

        // Populate pool, delete the database files on disk, and re-initialize cleanly.
        assert_eq!(store.outbox_count().unwrap(), 0);
        assert_eq!(store.pool.lock().unwrap().len(), 1);
        for suffix in ["", "-wal", "-shm"] {
            let file = format!("{}{suffix}", path.display());
            let _ = std::fs::remove_file(file);
        }
        store.initialize().unwrap();
        assert_eq!(store.pool.lock().unwrap().len(), 0);
        assert_eq!(store.outbox_count().unwrap(), 0);
        assert_eq!(store.pool.lock().unwrap().len(), 1);
    }
}
