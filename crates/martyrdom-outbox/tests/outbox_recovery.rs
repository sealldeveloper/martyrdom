use std::sync::{Arc, Mutex};

use martyrdom_outbox::{
    AnalyticsBatch, AnalyticsEngine, AnalyticsReceipt, AnalyticsStore, BatchId, CommitCoordinator,
    ControlStore, CrashPoint, DispatchOutcome, Dispatcher, DispatcherConfig, EventPayload,
    EventSink, MAX_QUERY_LIMIT, OutboxError, OutboxStatus, RunConsistency,
    SqliteAnalyticsReceiptStore,
};
use serde_json::json;
use tempfile::TempDir;

struct Harness {
    _temp: TempDir,
    analytics_path: std::path::PathBuf,
    control_path: std::path::PathBuf,
    analytics: Arc<SqliteAnalyticsReceiptStore>,
    control: ControlStore,
    coordinator: CommitCoordinator,
}

impl Harness {
    fn new(engine: AnalyticsEngine) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let analytics_path = temp.path().join("analytics-receipts.sqlite");
        let control_path = temp.path().join("control.sqlite");
        let analytics = Arc::new(SqliteAnalyticsReceiptStore::new(&analytics_path, engine));
        analytics.initialize().unwrap();
        let control = ControlStore::new(&control_path);
        control.initialize().unwrap();
        let coordinator = CommitCoordinator::new(analytics.clone(), control.clone());
        Self {
            _temp: temp,
            analytics_path,
            control_path,
            analytics,
            control,
            coordinator,
        }
    }

    fn restart(
        &self,
        engine: AnalyticsEngine,
    ) -> (
        Arc<SqliteAnalyticsReceiptStore>,
        ControlStore,
        CommitCoordinator,
    ) {
        let analytics = Arc::new(SqliteAnalyticsReceiptStore::new(
            &self.analytics_path,
            engine,
        ));
        analytics.initialize().unwrap();
        let control = ControlStore::new(&self.control_path);
        control.initialize().unwrap();
        let coordinator = CommitCoordinator::new(analytics.clone(), control.clone());
        (analytics, control, coordinator)
    }
}

fn batch(run_id: &str, sequence: u64, payload: &str, rows: u64) -> AnalyticsBatch {
    AnalyticsBatch::for_payload(
        run_id,
        sequence,
        payload.as_bytes(),
        "case-1",
        "source-1",
        "job-1",
        "files",
        rows,
        json!({"files": rows}),
    )
    .unwrap()
}

#[test]
fn supplied_latest_receipt_preserves_inspection_states() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    let compare = |run: &str| {
        let latest = harness.analytics.latest_receipt(run).unwrap();
        assert_eq!(
            harness.coordinator.inspect_run(run).unwrap(),
            harness
                .coordinator
                .inspect_run_with_latest(run, latest)
                .unwrap()
        );
    };
    compare("run-states"); // empty
    harness
        .analytics
        .commit_batch(&batch("run-states", 1, "one", 1))
        .unwrap();
    compare("run-states"); // analytics ahead with no checkpoint
    harness
        .control
        .apply_receipt(
            &harness
                .analytics
                .latest_receipt("run-states")
                .unwrap()
                .unwrap(),
            1,
        )
        .unwrap();
    compare("run-states"); // in sync
    harness
        .analytics
        .commit_batch(&batch("run-states", 2, "two", 1))
        .unwrap();
    compare("run-states"); // analytics ahead after a checkpoint (boundary read)
}

#[test]
fn duplicate_batches_keep_one_receipt_checkpoint_and_event() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    let first = harness
        .coordinator
        .commit(&batch("run-1", 1, "batch-one", 10), 100, None)
        .unwrap();
    assert_eq!(first.receipt.analytics_watermark, 1);
    assert!(!first.analytics_duplicate);
    assert!(!first.control_duplicate);

    let duplicate = harness
        .coordinator
        .commit(&batch("run-1", 1, "batch-one", 10), 101, None)
        .unwrap();
    assert!(duplicate.analytics_duplicate);
    assert!(duplicate.control_duplicate);
    assert_eq!(duplicate.event_id, first.event_id);
    assert_eq!(duplicate.receipt, first.receipt);
    assert_eq!(harness.control.outbox_count().unwrap(), 1);
    assert_eq!(harness.analytics.current_watermark().unwrap(), 1);
    assert_eq!(
        harness
            .control
            .checkpoint("run-1")
            .unwrap()
            .unwrap()
            .processed_rows,
        10
    );

    let conflict = harness
        .coordinator
        .commit(&batch("run-1", 1, "different-content", 10), 102, None)
        .unwrap_err();
    assert!(matches!(conflict, OutboxError::Conflict(_)));

    let second = harness
        .coordinator
        .commit(&batch("run-1", 2, "batch-two", 7), 103, None)
        .unwrap();
    assert_eq!(second.receipt.analytics_watermark, 2);
    assert_eq!(second.checkpoint.processed_rows, 17);

    let (reopened, _, restarted) = harness.restart(AnalyticsEngine::DuckDb);
    let third = restarted
        .commit(&batch("run-1", 3, "batch-three", 3), 104, None)
        .unwrap();
    assert_eq!(third.receipt.analytics_watermark, 3);
    assert_eq!(reopened.current_watermark().unwrap(), 3);
}

#[test]
fn crash_points_leave_reconcilable_boundaries() {
    let harness = Harness::new(AnalyticsEngine::ClickHouse);
    let first_batch = batch("run-crash", 1, "first", 5);

    let error = harness
        .coordinator
        .commit(&first_batch, 10, Some(CrashPoint::BeforeAnalyticsCommit))
        .unwrap_err();
    assert!(matches!(
        error,
        OutboxError::SimulatedCrash(CrashPoint::BeforeAnalyticsCommit)
    ));
    assert!(harness.analytics.receipt("run-crash", 1).unwrap().is_none());
    assert!(harness.control.checkpoint("run-crash").unwrap().is_none());

    let error = harness
        .coordinator
        .commit(&first_batch, 11, Some(CrashPoint::AfterAnalyticsCommit))
        .unwrap_err();
    assert!(matches!(
        error,
        OutboxError::SimulatedCrash(CrashPoint::AfterAnalyticsCommit)
    ));
    assert!(harness.analytics.receipt("run-crash", 1).unwrap().is_some());
    assert!(harness.control.checkpoint("run-crash").unwrap().is_none());
    assert_eq!(harness.control.outbox_count().unwrap(), 0);

    let (_, restarted_control, restarted) = harness.restart(AnalyticsEngine::ClickHouse);
    let report = restarted.reconcile_run("run-crash", 12, 100).unwrap();
    assert_eq!(report.inspected, 1);
    assert_eq!(report.applied, 1);
    assert_eq!(report.checkpoint.unwrap().last_sequence, 1);
    assert_eq!(restarted_control.outbox_count().unwrap(), 1);

    let second_batch = batch("run-crash", 2, "second", 4);
    let error = restarted
        .commit(&second_batch, 13, Some(CrashPoint::AfterControlCommit))
        .unwrap_err();
    assert!(matches!(
        error,
        OutboxError::SimulatedCrash(CrashPoint::AfterControlCommit)
    ));
    let checkpoint = restarted_control.checkpoint("run-crash").unwrap().unwrap();
    assert_eq!(checkpoint.last_sequence, 2);
    assert_eq!(checkpoint.processed_rows, 9);
    assert_eq!(restarted_control.outbox_count().unwrap(), 2);

    let retried = restarted.commit(&second_batch, 14, None).unwrap();
    assert!(retried.analytics_duplicate);
    assert!(retried.control_duplicate);
    assert_eq!(restarted_control.outbox_count().unwrap(), 2);
}

#[derive(Clone, Default)]
struct RecordingSink {
    delivered: Arc<Mutex<Vec<u64>>>,
}

impl EventSink for RecordingSink {
    fn send(&mut self, event: &martyrdom_outbox::OutboxEvent) -> std::result::Result<(), String> {
        self.delivered.lock().unwrap().push(event.id);
        Ok(())
    }
}

#[test]
fn dispatcher_restart_reclaims_lease_and_sse_replay_resumes_in_order() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    let first = harness
        .coordinator
        .commit(&batch("run-dispatch", 1, "one", 1), 100, None)
        .unwrap();
    let second = harness
        .coordinator
        .commit(&batch("run-dispatch", 2, "two", 1), 100, None)
        .unwrap();

    let abandoned = harness
        .control
        .lease_next("dispatcher-a", 100, 10)
        .unwrap()
        .unwrap();
    assert_eq!(abandoned.event.id, first.event_id);
    assert_eq!(abandoned.event.attempts, 1);

    let restarted_control = ControlStore::new(&harness.control_path);
    restarted_control.initialize().unwrap();
    let sink = RecordingSink::default();
    let delivered = sink.delivered.clone();
    let mut dispatcher = Dispatcher::new(
        restarted_control.clone(),
        "dispatcher-b",
        sink,
        DispatcherConfig {
            lease_for_ms: 10,
            max_attempts: 3,
            base_retry_ms: 0,
            max_retry_ms: 0,
        },
    );

    assert_eq!(
        dispatcher.dispatch_once(105).unwrap(),
        DispatchOutcome::Idle
    );
    assert_eq!(
        dispatcher.dispatch_once(111).unwrap(),
        DispatchOutcome::Delivered {
            event_id: first.event_id,
            attempt: 2,
        }
    );
    assert_eq!(
        dispatcher.dispatch_once(112).unwrap(),
        DispatchOutcome::Delivered {
            event_id: second.event_id,
            attempt: 1,
        }
    );
    assert_eq!(
        *delivered.lock().unwrap(),
        vec![first.event_id, second.event_id]
    );

    let replay = restarted_control
        .replay_committed("case-1", 0, 100)
        .unwrap();
    assert_eq!(
        replay.iter().map(|event| event.id).collect::<Vec<_>>(),
        vec![first.event_id, second.event_id]
    );
    assert!(
        replay
            .iter()
            .all(|event| event.status == OutboxStatus::Delivered)
    );
    assert_eq!(replay[0].sse_id(), first.event_id.to_string());

    let resumed = restarted_control
        .replay_committed("case-1", first.event_id, 100)
        .unwrap();
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0].id, second.event_id);
}

#[derive(Clone)]
struct PoisonFirstSink {
    poison_id: u64,
    attempts: Arc<Mutex<Vec<u64>>>,
    delivered: Arc<Mutex<Vec<u64>>>,
}

impl EventSink for PoisonFirstSink {
    fn send(&mut self, event: &martyrdom_outbox::OutboxEvent) -> std::result::Result<(), String> {
        self.attempts.lock().unwrap().push(event.id);
        if event.id == self.poison_id {
            Err("fixture rejects this event".into())
        } else {
            self.delivered.lock().unwrap().push(event.id);
            Ok(())
        }
    }
}

#[test]
fn poisoned_event_dead_letters_before_later_stream_event_can_pass() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    let first = harness
        .coordinator
        .commit(&batch("run-poison", 1, "poison", 1), 0, None)
        .unwrap();
    let second = harness
        .coordinator
        .commit(&batch("run-poison", 2, "healthy", 1), 0, None)
        .unwrap();
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let sink = PoisonFirstSink {
        poison_id: first.event_id,
        attempts: attempts.clone(),
        delivered: delivered.clone(),
    };
    let mut dispatcher = Dispatcher::new(
        harness.control.clone(),
        "dispatcher",
        sink,
        DispatcherConfig {
            lease_for_ms: 10,
            max_attempts: 2,
            base_retry_ms: 0,
            max_retry_ms: 0,
        },
    );

    assert_eq!(
        dispatcher.dispatch_once(0).unwrap(),
        DispatchOutcome::RetryScheduled {
            event_id: first.event_id,
            attempt: 1,
            available_at_ms: 0,
        }
    );
    assert_eq!(
        dispatcher.dispatch_once(0).unwrap(),
        DispatchOutcome::DeadLettered {
            event_id: first.event_id,
            attempts: 2,
        }
    );
    assert_eq!(
        dispatcher.dispatch_once(0).unwrap(),
        DispatchOutcome::Delivered {
            event_id: second.event_id,
            attempt: 1,
        }
    );
    assert_eq!(
        *attempts.lock().unwrap(),
        vec![first.event_id, first.event_id, second.event_id]
    );
    assert_eq!(*delivered.lock().unwrap(), vec![second.event_id]);

    let dead = harness.control.dead_letters(10).unwrap();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].event.id, first.event_id);
    assert_eq!(dead[0].event.status, OutboxStatus::Dead);
    let replay = harness.control.replay_committed("case-1", 0, 100).unwrap();
    assert_eq!(replay.len(), 2);
    assert_eq!(replay[0].id, first.event_id);
    assert_eq!(replay[0].status, OutboxStatus::Dead);
    assert_eq!(replay[1].id, second.event_id);
    assert_eq!(replay[1].status, OutboxStatus::Delivered);
}

fn synthetic_receipt(sequence: u64, watermark: u64, rows: u64) -> AnalyticsReceipt {
    let id = BatchId::for_payload(
        "run-watermark",
        sequence,
        format!("payload-{sequence}").as_bytes(),
    )
    .unwrap();
    AnalyticsReceipt {
        schema_version: martyrdom_outbox::RECEIPT_SCHEMA_VERSION,
        engine: AnalyticsEngine::DuckDb,
        analytics_generation: "test-generation".into(),
        idempotency_key: id.idempotency_key(),
        id,
        case_id: "case-1".into(),
        source_id: "source-1".into(),
        job_id: "job-1".into(),
        record_kind: "files".into(),
        row_count: rows,
        analytics_watermark: watermark,
        commit_token: format!("duckdb:{watermark}"),
        committed_at_ms: 1,
        summary: json!({"files": rows}),
        receipt_digest: String::new(),
    }
    .seal()
    .unwrap()
}

#[test]
fn typed_envelopes_are_bounded_and_recovery_state_is_explicit() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    let committed = harness
        .coordinator
        .commit(&batch("run-state", 1, "one", 2), 10, None)
        .unwrap();
    let event = harness.control.event(committed.event_id).unwrap().unwrap();
    let envelope = event.envelope();
    envelope.validate().unwrap();
    assert_eq!(envelope.id, committed.event_id);
    assert!(matches!(
        envelope.payload,
        EventPayload::IngestBatchCommitted(ref payload)
            if payload.processed == 2 && payload.analytics.generation == committed.receipt.analytics_generation
    ));
    assert_eq!(
        harness
            .coordinator
            .inspect_run("run-state")
            .unwrap()
            .consistency,
        RunConsistency::InSync
    );
    assert!(matches!(
        harness
            .control
            .replay_committed("case-1", 0, MAX_QUERY_LIMIT + 1),
        Err(OutboxError::LimitExceeded { .. })
    ));

    let oversized = vec![b'x'; martyrdom_outbox::MAX_SUMMARY_BYTES + 1];
    let error = AnalyticsBatch::for_payload(
        "run-large",
        1,
        b"payload",
        "case-1",
        "source-1",
        "job-1",
        "files",
        1,
        json!({"data": String::from_utf8(oversized).unwrap()}),
    )
    .unwrap_err();
    assert!(matches!(error, OutboxError::PayloadTooLarge { .. }));
}

#[test]
fn bounded_multi_page_reconciliation_catches_up() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    for sequence in 1..=5 {
        harness
            .analytics
            .commit_batch(&batch(
                "run-pages",
                sequence,
                &format!("batch-{sequence}"),
                1,
            ))
            .unwrap();
    }
    assert_eq!(
        harness
            .coordinator
            .inspect_run("run-pages")
            .unwrap()
            .consistency,
        RunConsistency::AnalyticsAhead
    );
    let partial = harness
        .coordinator
        .reconcile_until_caught_up("run-pages", 20, 2, 1)
        .unwrap();
    assert_eq!(partial.applied, 2);
    assert!(!partial.caught_up);
    let complete = harness
        .coordinator
        .reconcile_until_caught_up("run-pages", 21, 2, 2)
        .unwrap();
    assert_eq!(complete.applied, 3);
    assert!(complete.caught_up);
    assert_eq!(complete.checkpoint.unwrap().last_sequence, 5);
}

#[test]
fn inspection_reports_analytics_ahead_after_an_existing_checkpoint() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    harness
        .coordinator
        .commit(&batch("run-boundary", 1, "one", 1), 1, None)
        .unwrap();
    harness
        .analytics
        .commit_batch(&batch("run-boundary", 2, "two", 1))
        .unwrap();
    assert_eq!(
        harness
            .coordinator
            .inspect_run("run-boundary")
            .unwrap()
            .consistency,
        RunConsistency::AnalyticsAhead
    );
}

#[test]
fn embedding_callback_rolls_back_receipt_checkpoint_and_event_together() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    let receipt = harness
        .analytics
        .commit_batch(&batch("run-callback", 1, "one", 1))
        .unwrap()
        .receipt;
    let error = harness
        .control
        .apply_receipt_with(&receipt, 1, |transaction, _, _, _| {
            transaction.execute("CREATE TABLE app_state(value TEXT NOT NULL)", [])?;
            transaction.execute("INSERT INTO app_state(value) VALUES('before-failure')", [])?;
            Err(OutboxError::Conflict("fixture callback failed".into()))
        })
        .unwrap_err();
    assert!(matches!(error, OutboxError::Conflict(_)));
    assert!(
        harness
            .control
            .checkpoint("run-callback")
            .unwrap()
            .is_none()
    );
    assert_eq!(harness.control.outbox_count().unwrap(), 0);
    assert!(
        harness
            .control
            .receipt("run-callback", 1)
            .unwrap()
            .is_none()
    );
}

#[test]
fn checkpoint_rejects_non_monotonic_watermarks_without_partial_outbox_write() {
    let harness = Harness::new(AnalyticsEngine::DuckDb);
    harness
        .control
        .apply_receipt(&synthetic_receipt(1, 10, 4), 1)
        .unwrap();

    let error = harness
        .control
        .apply_receipt(&synthetic_receipt(2, 10, 3), 2)
        .unwrap_err();
    assert!(matches!(
        error,
        OutboxError::NonMonotonicWatermark {
            previous: 10,
            received: 10,
            sequence: 2,
        }
    ));
    let checkpoint = harness
        .control
        .checkpoint("run-watermark")
        .unwrap()
        .unwrap();
    assert_eq!(checkpoint.last_sequence, 1);
    assert_eq!(checkpoint.processed_rows, 4);
    assert_eq!(harness.control.outbox_count().unwrap(), 1);

    let accepted = harness
        .control
        .apply_receipt(&synthetic_receipt(2, 11, 3), 3)
        .unwrap();
    assert_eq!(accepted.checkpoint.last_sequence, 2);
    assert_eq!(accepted.checkpoint.processed_rows, 7);
    assert_eq!(accepted.checkpoint.analytics_watermark, 11);
    assert_eq!(harness.control.outbox_count().unwrap(), 2);
}
