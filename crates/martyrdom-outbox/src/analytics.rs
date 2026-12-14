use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::{
    AnalyticsBatch, AnalyticsCommit, AnalyticsEngine, AnalyticsReceipt, BatchId, OutboxError,
    RECEIPT_SCHEMA_VERSION, Result, model::validate_limit,
};

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS analytics_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS analytics_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    watermark INTEGER NOT NULL CHECK(watermark >= 0)
);
INSERT OR IGNORE INTO analytics_state(singleton, watermark) VALUES(1, 0);
CREATE TABLE IF NOT EXISTS analytics_batch_receipts (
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
    analytics_watermark INTEGER NOT NULL UNIQUE CHECK(analytics_watermark > 0),
    commit_token TEXT NOT NULL UNIQUE,
    committed_at_ms INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    receipt_digest TEXT NOT NULL,
    PRIMARY KEY(run_id, batch_sequence)
);
CREATE INDEX IF NOT EXISTS idx_analytics_receipts_run_sequence
    ON analytics_batch_receipts(run_id, batch_sequence);
"#;

const RECEIPT_COLUMNS: &str = "schema_version,engine,analytics_generation,run_id,batch_sequence,checksum,\
    idempotency_key,case_id,source_id,job_id,record_kind,row_count,analytics_watermark,commit_token,\
    committed_at_ms,summary_json,receipt_digest";

/// Contract required from DuckDB and ClickHouse adapters.
///
/// A production adapter must make the analytical rows and the queryable receipt represent the
/// same acknowledged batch. Retrying a slot with the same checksum returns its original receipt;
/// retrying it with a different checksum is a conflict.
pub trait AnalyticsStore: Send + Sync {
    fn engine(&self) -> AnalyticsEngine;
    /// Opaque identity of this concrete rebuildable analytical projection.
    fn generation(&self) -> Result<String>;
    fn commit_batch(&self, batch: &AnalyticsBatch) -> Result<AnalyticsCommit>;
    fn receipt(&self, run_id: &str, sequence: u64) -> Result<Option<AnalyticsReceipt>>;
    fn receipts_after(
        &self,
        run_id: &str,
        sequence: u64,
        limit: usize,
    ) -> Result<Vec<AnalyticsReceipt>>;
    fn latest_receipt(&self, run_id: &str) -> Result<Option<AnalyticsReceipt>>;
    fn current_watermark(&self) -> Result<u64>;
}

/// SQLite-backed receipt ledger used by this standalone implementation and its crash tests.
///
/// It models either the DuckDB or ClickHouse adapter contract; it is not an analytical row store.
#[derive(Debug, Clone)]
pub struct SqliteAnalyticsReceiptStore {
    path: PathBuf,
    engine: AnalyticsEngine,
}

impl SqliteAnalyticsReceiptStore {
    pub fn new(path: impl Into<PathBuf>, engine: AnalyticsEngine) -> Self {
        Self {
            path: path.into(),
            engine,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn initialize(&self) -> Result<()> {
        let connection = self.connect()?;
        connection.execute_batch(SCHEMA)?;
        connection.execute(
            "INSERT OR IGNORE INTO analytics_meta(key,value) VALUES('engine',?)",
            [self.engine.as_str()],
        )?;
        connection.execute(
            "INSERT OR IGNORE INTO analytics_meta(key,value) VALUES('generation',?)",
            [new_generation_id(&self.path)],
        )?;
        let stored: String = connection.query_row(
            "SELECT value FROM analytics_meta WHERE key='engine'",
            [],
            |row| row.get(0),
        )?;
        if stored != self.engine.as_str() {
            return Err(OutboxError::Conflict(format!(
                "receipt ledger was initialized for {stored}, not {}",
                self.engine
            )));
        }
        Ok(())
    }

    fn connect(&self) -> Result<Connection> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                OutboxError::Invalid(format!(
                    "could not create analytics receipt directory: {error}"
                ))
            })?;
        }
        let connection = Connection::open(&self.path)?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "busy_timeout", 30_000)?;
        Ok(connection)
    }
}

impl AnalyticsStore for SqliteAnalyticsReceiptStore {
    fn engine(&self) -> AnalyticsEngine {
        self.engine.clone()
    }

    fn generation(&self) -> Result<String> {
        Ok(self.connect()?.query_row(
            "SELECT value FROM analytics_meta WHERE key='generation'",
            [],
            |row| row.get(0),
        )?)
    }

    fn commit_batch(&self, batch: &AnalyticsBatch) -> Result<AnalyticsCommit> {
        batch.validate()?;
        let mut connection = self.connect()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(receipt) = load_receipt(&transaction, &batch.id.run_id, batch.id.sequence)? {
            if !receipt.matches_batch(batch) || receipt.engine != self.engine {
                return Err(OutboxError::Conflict(format!(
                    "run {} sequence {} was already committed with different content or metadata",
                    batch.id.run_id, batch.id.sequence
                )));
            }
            transaction.commit()?;
            return Ok(AnalyticsCommit {
                receipt,
                duplicate: true,
            });
        }

        let previous: i64 = transaction.query_row(
            "SELECT watermark FROM analytics_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let watermark = previous
            .checked_add(1)
            .ok_or(OutboxError::NumericOverflow("analytics watermark"))?;
        let analytics_generation: String = transaction.query_row(
            "SELECT value FROM analytics_meta WHERE key='generation'",
            [],
            |row| row.get(0),
        )?;
        let committed_at_ms = unix_time_ms();
        let receipt = AnalyticsReceipt {
            schema_version: RECEIPT_SCHEMA_VERSION,
            engine: self.engine.clone(),
            analytics_generation,
            id: batch.id.clone(),
            idempotency_key: batch.id.idempotency_key(),
            case_id: batch.case_id.clone(),
            source_id: batch.source_id.clone(),
            job_id: batch.job_id.clone(),
            record_kind: batch.record_kind.clone(),
            row_count: batch.row_count,
            analytics_watermark: u64::try_from(watermark)
                .map_err(|_| OutboxError::NumericOverflow("analytics watermark"))?,
            commit_token: format!(
                "{}:{watermark}:{}",
                self.engine.as_str(),
                &batch.id.checksum[..16]
            ),
            committed_at_ms,
            summary: batch.summary.clone(),
            receipt_digest: String::new(),
        }
        .seal()?;
        transaction.execute(
            "INSERT INTO analytics_batch_receipts( \
                run_id,batch_sequence,checksum,idempotency_key,schema_version,engine,analytics_generation,\
                case_id,source_id,job_id,record_kind,row_count,analytics_watermark,commit_token,\
                committed_at_ms,summary_json,receipt_digest \
             ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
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
            ],
        )?;
        transaction.execute(
            "UPDATE analytics_state SET watermark=? WHERE singleton=1",
            [watermark],
        )?;
        let receipt = load_receipt(&transaction, &batch.id.run_id, batch.id.sequence)?
            .expect("receipt inserted in the same transaction");
        transaction.commit()?;
        Ok(AnalyticsCommit {
            receipt,
            duplicate: false,
        })
    }

    fn receipt(&self, run_id: &str, sequence: u64) -> Result<Option<AnalyticsReceipt>> {
        load_receipt(&self.connect()?, run_id, sequence)
    }

    fn receipts_after(
        &self,
        run_id: &str,
        sequence: u64,
        limit: usize,
    ) -> Result<Vec<AnalyticsReceipt>> {
        validate_limit("receipt query limit", limit)?;
        let connection = self.connect()?;
        let sql = format!(
            "SELECT {RECEIPT_COLUMNS} FROM analytics_batch_receipts \
             WHERE run_id=? AND batch_sequence>? ORDER BY batch_sequence ASC LIMIT ?"
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(
            params![
                run_id,
                to_i64(sequence, "batch sequence")?,
                usize_to_i64(limit, "receipt query limit")?
            ],
            map_receipt,
        )?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    fn latest_receipt(&self, run_id: &str) -> Result<Option<AnalyticsReceipt>> {
        let connection = self.connect()?;
        let sql = format!(
            "SELECT {RECEIPT_COLUMNS} FROM analytics_batch_receipts \
             WHERE run_id=? ORDER BY batch_sequence DESC LIMIT 1"
        );
        Ok(connection
            .query_row(&sql, [run_id], map_receipt)
            .optional()?)
    }

    fn current_watermark(&self) -> Result<u64> {
        let watermark: i64 = self.connect()?.query_row(
            "SELECT watermark FROM analytics_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        Ok(watermark.max(0) as u64)
    }
}

fn load_receipt(
    connection: &Connection,
    run_id: &str,
    sequence: u64,
) -> Result<Option<AnalyticsReceipt>> {
    let sql = format!(
        "SELECT {RECEIPT_COLUMNS} FROM analytics_batch_receipts \
         WHERE run_id=? AND batch_sequence=?"
    );
    Ok(connection
        .query_row(
            &sql,
            params![run_id, to_i64(sequence, "batch sequence")?],
            map_receipt,
        )
        .optional()?)
}

fn map_receipt(row: &rusqlite::Row<'_>) -> rusqlite::Result<AnalyticsReceipt> {
    let schema_version: i64 = row.get(0)?;
    let engine: String = row.get(1)?;
    let summary_json: String = row.get(15)?;
    let receipt = AnalyticsReceipt {
        schema_version: u16::try_from(schema_version)
            .map_err(|error| conversion_error(0, error))?,
        engine: AnalyticsEngine::parse(&engine).map_err(|error| conversion_error(1, error))?,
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

pub(crate) fn to_i64(value: u64, name: &'static str) -> Result<i64> {
    i64::try_from(value).map_err(|_| OutboxError::NumericOverflow(name))
}

fn usize_to_i64(value: usize, name: &'static str) -> Result<i64> {
    i64::try_from(value).map_err(|_| OutboxError::NumericOverflow(name))
}

fn unix_time_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    millis.min(i64::MAX as u128) as i64
}

fn new_generation_id(path: &Path) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = blake3::Hasher::new();
    hasher.update(path.as_os_str().as_encoded_bytes());
    hasher.update(&std::process::id().to_be_bytes());
    hasher.update(&unix_time_ms().to_be_bytes());
    hasher.update(&COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    format!("pmg1-{}", hasher.finalize().to_hex())
}
