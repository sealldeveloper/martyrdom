use std::{fmt, io};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{OutboxError, Result};

pub const RECEIPT_SCHEMA_VERSION: u16 = 1;
pub const EVENT_SCHEMA_VERSION: u16 = 1;
pub const MAX_SUMMARY_BYTES: usize = 64 * 1024;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 128 * 1024;
pub const MAX_QUERY_LIMIT: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalyticsEngine {
    DuckDb,
    ClickHouse,
}

impl AnalyticsEngine {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::DuckDb => "duckdb",
            Self::ClickHouse => "clickhouse",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self> {
        match value {
            "duckdb" => Ok(Self::DuckDb),
            "clickhouse" => Ok(Self::ClickHouse),
            other => Err(OutboxError::Invalid(format!(
                "unknown analytics engine {other:?}"
            ))),
        }
    }
}

impl fmt::Display for AnalyticsEngine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchId {
    pub run_id: String,
    pub sequence: u64,
    pub checksum: String,
}

impl BatchId {
    pub fn new(
        run_id: impl Into<String>,
        sequence: u64,
        checksum: impl Into<String>,
    ) -> Result<Self> {
        let id = Self {
            run_id: run_id.into(),
            sequence,
            checksum: checksum.into().to_ascii_lowercase(),
        };
        id.validate()?;
        Ok(id)
    }

    pub fn from_checksum(
        run_id: impl Into<String>,
        batch_sequence: u64,
        checksum: impl Into<String>,
    ) -> Result<Self> {
        Self::new(run_id, batch_sequence, checksum)
    }

    pub fn for_payload(run_id: impl Into<String>, sequence: u64, payload: &[u8]) -> Result<Self> {
        Self::new(run_id, sequence, blake3::hash(payload).to_hex().to_string())
    }

    /// Streams canonical JSON serialization directly into BLAKE3 using an 8 KiB
    /// stack buffer, producing the exact same checksum as `for_payload` on
    /// `serde_json::to_vec(payload)` without allocating the serialized buffer.
    pub fn for_json<T: Serialize + ?Sized>(
        run_id: impl Into<String>,
        sequence: u64,
        payload: &T,
    ) -> Result<Self> {
        let mut writer = BufferedBlake3Writer::new();
        serde_json::to_writer(&mut writer, payload)?;
        let checksum = writer.finalize().to_hex().to_string();
        Self::from_checksum(run_id, sequence, checksum)
    }

    pub fn idempotency_key(&self) -> String {
        format!("pm1/{}/{}/{}", self.run_id, self.sequence, self.checksum)
    }

    pub fn validate(&self) -> Result<()> {
        validate_text("run_id", &self.run_id)?;
        if self.sequence == 0 {
            return Err(OutboxError::Invalid("batch sequences are one-based".into()));
        }
        if self.checksum.len() != 64
            || !self
                .checksum
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(OutboxError::Invalid(
                "checksum must be a lowercase 64-character hexadecimal digest".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyticsBatch {
    pub id: BatchId,
    pub case_id: String,
    pub source_id: String,
    pub job_id: String,
    pub record_kind: String,
    pub row_count: u64,
    #[serde(default)]
    pub summary: Value,
}

impl AnalyticsBatch {
    #[allow(clippy::too_many_arguments)]
    pub fn for_checksum(
        run_id: impl Into<String>,
        sequence: u64,
        checksum: impl Into<String>,
        case_id: impl Into<String>,
        source_id: impl Into<String>,
        job_id: impl Into<String>,
        record_kind: impl Into<String>,
        row_count: u64,
        summary: Value,
    ) -> Result<Self> {
        let batch = Self {
            id: BatchId::from_checksum(run_id, sequence, checksum)?,
            case_id: case_id.into(),
            source_id: source_id.into(),
            job_id: job_id.into(),
            record_kind: record_kind.into(),
            row_count,
            summary,
        };
        batch.validate()?;
        Ok(batch)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn for_payload(
        run_id: impl Into<String>,
        sequence: u64,
        payload: &[u8],
        case_id: impl Into<String>,
        source_id: impl Into<String>,
        job_id: impl Into<String>,
        record_kind: impl Into<String>,
        row_count: u64,
        summary: Value,
    ) -> Result<Self> {
        let batch = Self {
            id: BatchId::for_payload(run_id, sequence, payload)?,
            case_id: case_id.into(),
            source_id: source_id.into(),
            job_id: job_id.into(),
            record_kind: record_kind.into(),
            row_count,
            summary,
        };
        batch.validate()?;
        Ok(batch)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn for_json<T: Serialize + ?Sized>(
        run_id: impl Into<String>,
        sequence: u64,
        payload: &T,
        case_id: impl Into<String>,
        source_id: impl Into<String>,
        job_id: impl Into<String>,
        record_kind: impl Into<String>,
        row_count: u64,
        summary: Value,
    ) -> Result<Self> {
        let batch = Self {
            id: BatchId::for_json(run_id, sequence, payload)?,
            case_id: case_id.into(),
            source_id: source_id.into(),
            job_id: job_id.into(),
            record_kind: record_kind.into(),
            row_count,
            summary,
        };
        batch.validate()?;
        Ok(batch)
    }

    pub fn validate(&self) -> Result<()> {
        self.id.validate()?;
        validate_text("case_id", &self.case_id)?;
        validate_text("source_id", &self.source_id)?;
        validate_text("job_id", &self.job_id)?;
        validate_text("record_kind", &self.record_kind)?;
        validate_json_size("batch summary", &self.summary, MAX_SUMMARY_BYTES)
    }
}

/// Durable acknowledgement that binds one logical batch to one analytical projection commit.
///
/// `analytics_generation` identifies the concrete rebuildable projection. The receipt digest
/// detects accidental corruption of copied receipts; it is not a signature or trust boundary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyticsReceipt {
    pub schema_version: u16,
    pub engine: AnalyticsEngine,
    pub analytics_generation: String,
    pub id: BatchId,
    pub idempotency_key: String,
    pub case_id: String,
    pub source_id: String,
    pub job_id: String,
    pub record_kind: String,
    pub row_count: u64,
    pub analytics_watermark: u64,
    pub commit_token: String,
    pub committed_at_ms: i64,
    #[serde(default)]
    pub summary: Value,
    pub receipt_digest: String,
}

impl AnalyticsReceipt {
    pub fn validate(&self) -> Result<()> {
        self.id.validate()?;
        if self.schema_version != RECEIPT_SCHEMA_VERSION {
            return Err(OutboxError::UnsupportedSchema {
                kind: "analytics receipt",
                version: u64::from(self.schema_version),
            });
        }
        validate_text("analytics_generation", &self.analytics_generation)?;
        validate_text("case_id", &self.case_id)?;
        validate_text("source_id", &self.source_id)?;
        validate_text("job_id", &self.job_id)?;
        validate_text("record_kind", &self.record_kind)?;
        validate_text("commit_token", &self.commit_token)?;
        if self.idempotency_key != self.id.idempotency_key() {
            return Err(OutboxError::Invalid(
                "receipt idempotency key does not match run, sequence, and checksum".into(),
            ));
        }
        if self.analytics_watermark == 0 {
            return Err(OutboxError::Invalid(
                "analytics watermark must be positive".into(),
            ));
        }
        validate_json_size("receipt summary", &self.summary, MAX_SUMMARY_BYTES)?;
        let expected = self.calculate_digest()?;
        if self.receipt_digest != expected {
            return Err(OutboxError::ReceiptDigestMismatch {
                run_id: self.id.run_id.clone(),
                sequence: self.id.sequence,
            });
        }
        Ok(())
    }

    pub fn calculate_digest(&self) -> Result<String> {
        let mut hasher = blake3::Hasher::new();
        digest_part(&mut hasher, &self.schema_version.to_be_bytes());
        digest_part(&mut hasher, self.engine.as_str().as_bytes());
        digest_part(&mut hasher, self.analytics_generation.as_bytes());
        digest_part(&mut hasher, self.id.run_id.as_bytes());
        digest_part(&mut hasher, &self.id.sequence.to_be_bytes());
        digest_part(&mut hasher, self.id.checksum.as_bytes());
        digest_part(&mut hasher, self.idempotency_key.as_bytes());
        digest_part(&mut hasher, self.case_id.as_bytes());
        digest_part(&mut hasher, self.source_id.as_bytes());
        digest_part(&mut hasher, self.job_id.as_bytes());
        digest_part(&mut hasher, self.record_kind.as_bytes());
        digest_part(&mut hasher, &self.row_count.to_be_bytes());
        digest_part(&mut hasher, &self.analytics_watermark.to_be_bytes());
        digest_part(&mut hasher, self.commit_token.as_bytes());
        digest_part(&mut hasher, &self.committed_at_ms.to_be_bytes());
        digest_part(&mut hasher, &serde_json::to_vec(&self.summary)?);
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn seal(mut self) -> Result<Self> {
        self.receipt_digest = self.calculate_digest()?;
        self.validate()?;
        Ok(self)
    }

    pub(crate) fn matches_batch(&self, batch: &AnalyticsBatch) -> bool {
        self.id == batch.id
            && self.idempotency_key == batch.id.idempotency_key()
            && self.case_id == batch.case_id
            && self.source_id == batch.source_id
            && self.job_id == batch.job_id
            && self.record_kind == batch.record_kind
            && self.row_count == batch.row_count
            && self.summary == batch.summary
    }

    pub fn same_logical_commit(&self, other: &Self) -> bool {
        self.id == other.id
            && self.idempotency_key == other.idempotency_key
            && self.case_id == other.case_id
            && self.source_id == other.source_id
            && self.job_id == other.job_id
            && self.record_kind == other.record_kind
            && self.row_count == other.row_count
            && self.summary == other.summary
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyticsCommit {
    pub receipt: AnalyticsReceipt,
    pub duplicate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Checkpoint {
    pub run_id: String,
    pub case_id: String,
    pub source_id: String,
    pub job_id: String,
    pub analytics_generation: String,
    pub last_sequence: u64,
    pub processed_rows: u64,
    pub analytics_watermark: u64,
    pub updated_at_ms: i64,
}

impl Checkpoint {
    pub fn resume_sequence(&self) -> u64 {
        self.last_sequence.saturating_add(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    Pending,
    Leased,
    Delivered,
    Dead,
}

impl OutboxStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Leased => "leased",
            Self::Delivered => "delivered",
            Self::Dead => "dead",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "leased" => Ok(Self::Leased),
            "delivered" => Ok(Self::Delivered),
            "dead" => Ok(Self::Dead),
            other => Err(OutboxError::Invalid(format!(
                "unknown outbox status {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchCommittedPayload {
    pub case_id: String,
    pub data_source_id: String,
    pub job_id: String,
    pub run_id: String,
    pub batch_sequence: u64,
    pub checksum: String,
    pub idempotency_key: String,
    pub record_kind: String,
    pub rows: u64,
    pub processed: u64,
    pub analytics: AnalyticsPosition,
    #[serde(default)]
    pub summary: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyticsPosition {
    pub engine: AnalyticsEngine,
    pub generation: String,
    pub watermark: u64,
    pub commit_token: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum EventPayload {
    IngestBatchCommitted(BatchCommittedPayload),
}

impl EventPayload {
    pub fn event_type(&self) -> &'static str {
        match self {
            Self::IngestBatchCommitted(_) => "ingest.batch_committed",
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_json_size("outbox event payload", self, MAX_EVENT_PAYLOAD_BYTES)?;
        match self {
            Self::IngestBatchCommitted(payload) => {
                validate_text("case_id", &payload.case_id)?;
                validate_text("data_source_id", &payload.data_source_id)?;
                validate_text("job_id", &payload.job_id)?;
                validate_text("run_id", &payload.run_id)?;
                validate_text("record_kind", &payload.record_kind)?;
                validate_text("analytics generation", &payload.analytics.generation)?;
                validate_text("analytics commit token", &payload.analytics.commit_token)?;
                validate_json_size("event summary", &payload.summary, MAX_SUMMARY_BYTES)?;
                if payload.batch_sequence == 0 || payload.analytics.watermark == 0 {
                    return Err(OutboxError::Invalid(
                        "event sequence and analytics watermark must be positive".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventEnvelope {
    pub schema_version: u16,
    pub id: u64,
    pub stream_key: String,
    pub dedupe_key: String,
    pub occurred_at_ms: i64,
    pub payload: EventPayload,
}

impl EventEnvelope {
    pub fn event_type(&self) -> &'static str {
        self.payload.event_type()
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != EVENT_SCHEMA_VERSION {
            return Err(OutboxError::UnsupportedSchema {
                kind: "event envelope",
                version: u64::from(self.schema_version),
            });
        }
        if self.id == 0 {
            return Err(OutboxError::Invalid("event ID must be positive".into()));
        }
        validate_text("stream_key", &self.stream_key)?;
        validate_text("dedupe_key", &self.dedupe_key)?;
        self.payload.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxEvent {
    pub id: u64,
    pub stream_key: String,
    pub run_id: String,
    pub batch_sequence: u64,
    pub dedupe_key: String,
    pub event_type: String,
    pub payload: EventPayload,
    pub status: OutboxStatus,
    pub attempts: u32,
    pub available_at_ms: i64,
    pub lease_owner: Option<String>,
    pub lease_until_ms: Option<i64>,
    pub last_error: Option<String>,
    pub created_at_ms: i64,
    pub delivered_at_ms: Option<i64>,
}

impl OutboxEvent {
    pub fn envelope(&self) -> EventEnvelope {
        EventEnvelope {
            schema_version: EVENT_SCHEMA_VERSION,
            id: self.id,
            stream_key: self.stream_key.clone(),
            dedupe_key: self.dedupe_key.clone(),
            occurred_at_ms: self.created_at_ms,
            payload: self.payload.clone(),
        }
    }

    /// Value for the SSE `id:` field and `Last-Event-ID` resume cursor.
    pub fn sse_id(&self) -> String {
        self.id.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeasedEvent {
    pub event: OutboxEvent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeadLetter {
    pub event: OutboxEvent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlApply {
    pub checkpoint: Checkpoint,
    pub event_id: u64,
    pub duplicate: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommitResult {
    pub receipt: AnalyticsReceipt,
    pub checkpoint: Checkpoint,
    pub event_id: u64,
    pub analytics_duplicate: bool,
    pub control_duplicate: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    BeforeAnalyticsCommit,
    AfterAnalyticsCommit,
    AfterControlCommit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureDisposition {
    Retry,
    DeadLetter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkAck {
    Delivered,
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunConsistency {
    Empty,
    InSync,
    AnalyticsAhead,
    AnalyticsMissing,
    Diverged,
    ProjectionGenerationChanged,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RunRecoveryState {
    pub run_id: String,
    pub consistency: RunConsistency,
    pub checkpoint: Option<Checkpoint>,
    pub analytics_receipt: Option<AnalyticsReceipt>,
    pub control_receipt: Option<AnalyticsReceipt>,
}

pub(crate) fn validate_text(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(OutboxError::Invalid(format!(
            "{name} must be non-empty and contain no NUL bytes"
        )));
    }
    Ok(())
}

pub(crate) fn validate_limit(name: &'static str, limit: usize) -> Result<()> {
    if limit > MAX_QUERY_LIMIT {
        return Err(OutboxError::LimitExceeded {
            name,
            maximum: MAX_QUERY_LIMIT,
            actual: limit,
        });
    }
    Ok(())
}

fn validate_json_size(name: &str, value: &impl Serialize, maximum: usize) -> Result<()> {
    let size = serde_json::to_vec(value)?.len();
    if size > maximum {
        return Err(OutboxError::PayloadTooLarge {
            name: name.to_owned(),
            maximum,
            actual: size,
        });
    }
    Ok(())
}

fn digest_part(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

struct BufferedBlake3Writer {
    hasher: blake3::Hasher,
    buf: [u8; 8 * 1024],
    len: usize,
}

impl BufferedBlake3Writer {
    fn new() -> Self {
        Self {
            hasher: blake3::Hasher::new(),
            buf: [0u8; 8 * 1024],
            len: 0,
        }
    }

    fn finalize(mut self) -> blake3::Hash {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
        self.hasher.finalize()
    }
}

impl io::Write for BufferedBlake3Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() >= self.buf.len() - self.len {
            if self.len > 0 {
                self.hasher.update(&self.buf[..self.len]);
                self.len = 0;
            }
            if bytes.len() >= self.buf.len() {
                self.hasher.update(bytes);
                return Ok(bytes.len());
            }
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_json_checksum_matches_materialized_payload_across_buffer_boundaries() {
        for count in [0usize, 1, 37, 250, 1200] {
            let rows: Vec<Value> = (0..count)
                .map(|index| {
                    serde_json::json!({
                        "id": format!("file-{index:06}"),
                        "path": format!("dir/{index}/sample-name-{}.bin", "x".repeat(index % 19)),
                        "size": index as u64 * 17,
                        "tags": if index % 7 == 0 { vec!["Notable"] } else { Vec::<&str>::new() },
                    })
                })
                .collect();
            let payload = ("file-batch-v1", "case-1", "source-1", "job-1", 3u64, rows);
            let bytes = serde_json::to_vec(&payload).unwrap();
            let from_bytes = BatchId::for_payload("job-1", 3, &bytes).unwrap();
            let from_stream = BatchId::for_json("job-1", 3, &payload).unwrap();
            assert_eq!(from_stream, from_bytes);
            assert_eq!(
                BatchId::from_checksum("job-1", 3, from_bytes.checksum.clone()).unwrap(),
                from_bytes
            );

            let batch_bytes = AnalyticsBatch::for_payload(
                "job-1",
                3,
                &bytes,
                "case-1",
                "source-1",
                "job-1",
                "files",
                count as u64,
                serde_json::json!({"files": count}),
            )
            .unwrap();
            let batch_stream = AnalyticsBatch::for_json(
                "job-1",
                3,
                &payload,
                "case-1",
                "source-1",
                "job-1",
                "files",
                count as u64,
                serde_json::json!({"files": count}),
            )
            .unwrap();
            let batch_checksum = AnalyticsBatch::for_checksum(
                "job-1",
                3,
                from_stream.checksum.clone(),
                "case-1",
                "source-1",
                "job-1",
                "files",
                count as u64,
                serde_json::json!({"files": count}),
            )
            .unwrap();
            assert_eq!(batch_stream, batch_bytes);
            assert_eq!(batch_checksum, batch_bytes);
        }
    }
}
