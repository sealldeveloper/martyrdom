use std::sync::Arc;

use martyrdom_api::{
    AppState,
    analytics::{AnalyticsStore, DuckDbAnalyticsStore, OutboxAnalyticsAdapter},
    config::Config,
    control::{ControlStore, SqliteControlStore},
    events::EventBus,
    models::{CaseRecord, DataSourceRecord, FileBatch, FileRecord, JobRecord},
};
use martyrdom_outbox::{CommitCoordinator, OutboxStatus, RunConsistency};
use tempfile::tempdir;

fn timestamp() -> String {
    "2026-01-01T00:00:00.000Z".into()
}

fn file(id: &str) -> FileRecord {
    FileRecord {
        id: id.into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        parent_id: None,
        name: format!("{id}.txt"),
        path: format!("/{id}.txt"),
        extension: "txt".into(),
        mime_type: "text/plain".into(),
        acquisition_mime_type: "text/plain".into(),
        detected_mime_type: None,
        detected_mime_confidence: None,
        detected_mime_parser: None,
        detected_mime_version: None,
        size: Some(4),
        modified_at: None,
        created_at: None,
        accessed_at: None,
        hash: None,
        kind: "file".into(),
        allocation: "allocated".into(),
        artifact_count: 0,
        tags: Vec::new(),
        owner: None,
        permissions: None,
        preview_text: Some("test".into()),
        content_path: None,
        derivation_depth: 0,
        content_sha256: None,
        ancestry_hashes: Vec::new(),
    }
}

fn seed_control(store: &SqliteControlStore) -> JobRecord {
    store
        .create_case(&CaseRecord {
            id: "case".into(),
            name: "Case".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
            created_at: timestamp(),
            updated_at: timestamp(),
            status: "open".into(),
            data_source_count: 0,
        })
        .unwrap();
    store
        .create_source(&DataSourceRecord {
            id: "source".into(),
            case_id: "case".into(),
            name: "Source".into(),
            path: "/evidence".into(),
            canonical_path: "/evidence".into(),
            kind: "directory".into(),
            status: "indexing".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: timestamp(),
            updated_at: timestamp(),
        })
        .unwrap();
    let job = JobRecord {
        id: "job".into(),
        case_id: "case".into(),
        data_source_id: "source".into(),
        technique_id: None,
        technique_version: None,
        parent_job_id: None,
        status: "running".into(),
        phase: "indexing".into(),
        processed: 0,
        total: None,
        warning_count: 2,
        message: String::new(),
        error: None,
        created_at: timestamp(),
        started_at: Some(timestamp()),
        completed_at: None,
        elapsed_ms: 0,
    };
    store.create_job(&job).unwrap();
    job
}

#[test]
fn analytics_ahead_is_reconciled_once_and_pending_event_replays_by_durable_id() {
    let temp = tempdir().unwrap();
    let analytics_path = temp.path().join("analytics.duckdb");
    let control_path = temp.path().join("control.sqlite");
    let analytics = Arc::new(DuckDbAnalyticsStore::new(&analytics_path));
    analytics.initialize().unwrap();
    let control = Arc::new(SqliteControlStore::new(&control_path));
    control.initialize().unwrap();
    let mut job = seed_control(&control);
    let batch = FileBatch {
        case_id: "case".into(),
        source_id: "source".into(),
        rows: vec![file("one"), file("two")],
        batch_sequence: 1,
    };

    // Crash boundary: DuckDB rows and receipt commit, while SQLite remains behind.
    let analytics_commit = analytics
        .append_file_batch_for_job(&batch, &job.id)
        .unwrap();
    let receipt = analytics_commit.receipt.clone().unwrap();
    let outbox_control = martyrdom_outbox::ControlStore::new(&control_path);
    let coordinator = CommitCoordinator::new(
        Arc::new(OutboxAnalyticsAdapter::new(analytics.clone())),
        outbox_control.clone(),
    );
    assert_eq!(
        coordinator.inspect_run(&job.id).unwrap(),
        coordinator
            .inspect_run_with_latest(&job.id, Some(receipt.clone()))
            .unwrap()
    );
    assert_eq!(
        coordinator.inspect_run(&job.id).unwrap().consistency,
        RunConsistency::AnalyticsAhead
    );
    assert!(outbox_control.checkpoint(&job.id).unwrap().is_none());

    let applied = control.apply_file_batch_receipt(&receipt, &job).unwrap();
    assert!(!applied.duplicate);
    assert_eq!(applied.checkpoint.processed_rows, 2);
    job.processed = applied.checkpoint.processed_rows;
    assert_eq!(
        coordinator.inspect_run(&job.id).unwrap(),
        coordinator
            .inspect_run_with_latest(&job.id, Some(receipt.clone()))
            .unwrap()
    );
    assert_eq!(
        coordinator.inspect_run(&job.id).unwrap().consistency,
        RunConsistency::InSync
    );
    let stored_job = control.get_job("case", "source", "job").unwrap().unwrap();
    assert_eq!(stored_job.processed, 2);
    assert_eq!(stored_job.warning_count, 2);

    // Exact retries return the same receipt and do not create another event.
    let retry = analytics
        .append_file_batch_for_job(&batch, &job.id)
        .unwrap();
    assert!(retry.duplicate);
    assert_eq!(retry.rows, 2);
    assert_eq!(retry.receipt.as_ref(), Some(&receipt));
    let duplicate = control.apply_file_batch_receipt(&receipt, &job).unwrap();
    assert!(duplicate.duplicate);
    assert_eq!(duplicate.event_id, applied.event_id);
    assert_eq!(outbox_control.outbox_count().unwrap(), 1);

    // Startup construction reclaims/drains pending rows. SSE backlog uses the
    // same durable ID and remains replayable after delivery acknowledgement.
    let bus = EventBus::new(control.clone(), &control_path, 16).unwrap();
    let durable = bus.backlog("case", 0, 10).unwrap();
    assert_eq!(durable.len(), 1);
    assert_eq!(durable[0].sequence, applied.event_id);
    assert_eq!(durable[0].event_type, "ingest.batchCommitted");
    assert_eq!(
        outbox_control
            .event(applied.event_id)
            .unwrap()
            .unwrap()
            .status,
        OutboxStatus::Delivered
    );
    assert_eq!(bus.backlog("case", applied.event_id, 10).unwrap().len(), 0);
}

#[test]
fn startup_recovers_analytics_ahead_without_duplicate_control_events() {
    let temp = tempdir().unwrap();
    let config = Config::for_data_dir(temp.path().join("state"));
    std::fs::create_dir_all(&config.data_dir).unwrap();
    let analytics = DuckDbAnalyticsStore::new(&config.analytics_db);
    analytics.initialize().unwrap();
    let control = SqliteControlStore::new(&config.control_db);
    control.initialize().unwrap();
    let job = seed_control(&control);
    // A second eligible job forces the startup ordered-receipt prefetch path.
    let mut empty_job = job.clone();
    empty_job.id = "empty-job".into();
    control.create_job(&empty_job).unwrap();
    let batch = FileBatch {
        case_id: "case".into(),
        source_id: "source".into(),
        rows: vec![file("one"), file("two")],
        batch_sequence: 1,
    };
    let receipt = analytics
        .append_file_batch_for_job(&batch, &job.id)
        .unwrap()
        .receipt
        .unwrap();
    assert!(
        martyrdom_outbox::ControlStore::new(&config.control_db)
            .checkpoint(&job.id)
            .unwrap()
            .is_none()
    );
    drop(analytics);
    for _ in 0..2 {
        let state = AppState::bootstrap(config.clone()).unwrap();
        let checkpoint = martyrdom_outbox::ControlStore::new(&config.control_db)
            .checkpoint(&job.id)
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.last_sequence, receipt.id.sequence);
        assert_eq!(checkpoint.processed_rows, 2);
        let recovered = state
            .control
            .get_job("case", "source", &job.id)
            .unwrap()
            .unwrap();
        assert_eq!(recovered.processed, 2);
        assert_eq!(recovered.status, "failed");
        assert_eq!(recovered.phase, "interrupted");
        assert!(recovered.completed_at.is_some());
        assert_eq!(
            state
                .control
                .get_source("case", "source")
                .unwrap()
                .unwrap()
                .status,
            "failed"
        );
        assert_eq!(
            state
                .control
                .get_job("case", "source", &empty_job.id)
                .unwrap()
                .unwrap()
                .processed,
            0
        );
        assert!(
            martyrdom_outbox::ControlStore::new(&config.control_db)
                .checkpoint(&empty_job.id)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            martyrdom_outbox::ControlStore::new(&config.control_db)
                .outbox_count()
                .unwrap(),
            1
        );
        drop(state);
    }
}

#[test]
fn ordered_latest_receipt_reads_match_individual_reads_with_missing_and_duplicate_ids() {
    let temp = tempdir().unwrap();
    let analytics = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
    analytics.initialize().unwrap();
    let batch = FileBatch {
        case_id: "case".into(),
        source_id: "source".into(),
        rows: vec![file("one")],
        batch_sequence: 1,
    };
    analytics
        .append_file_batch_for_job(&batch, "first")
        .unwrap();
    analytics
        .append_file_batch_for_job(
            &FileBatch {
                source_id: "second-source".into(),
                rows: vec![file("two")],
                ..batch
            },
            "second",
        )
        .unwrap();
    let ids = ["missing", "second", "first", "second", "missing"];
    let sequential: Vec<_> = ids
        .iter()
        .map(|id| analytics.outbox_latest_receipt(id).unwrap())
        .collect();
    assert_eq!(analytics.outbox_latest_receipts(&ids).unwrap(), sequential);
    assert_eq!(analytics.outbox_latest_receipts(&[]).unwrap(), Vec::new());
}

#[test]
fn changed_batch_content_is_rejected_without_advancing_control_state() {
    let temp = tempdir().unwrap();
    let analytics = DuckDbAnalyticsStore::new(temp.path().join("analytics.duckdb"));
    analytics.initialize().unwrap();
    let control_path = temp.path().join("control.sqlite");
    let control = SqliteControlStore::new(&control_path);
    control.initialize().unwrap();
    let job = seed_control(&control);
    let first = FileBatch {
        case_id: "case".into(),
        source_id: "source".into(),
        rows: vec![file("one")],
        batch_sequence: 1,
    };
    analytics
        .append_file_batch_for_job(&first, &job.id)
        .unwrap();
    let changed = FileBatch {
        rows: vec![file("changed")],
        ..first
    };
    assert!(
        analytics
            .append_file_batch_for_job(&changed, &job.id)
            .is_err()
    );
    let outbox = martyrdom_outbox::ControlStore::new(control_path);
    assert!(outbox.checkpoint(&job.id).unwrap().is_none());
    assert_eq!(outbox.outbox_count().unwrap(), 0);
}
