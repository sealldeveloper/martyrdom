//! Opt-in baseline for the complete API bootstrap, including file-batch outbox
//! reconciliation. This is not a benchmark of that phase in isolation.
use std::{sync::Arc, time::Instant};

use martyrdom_api::{
    analytics::OutboxAnalyticsAdapter,
    api::AppState,
    config::Config,
    control::{ControlStore, SqliteControlStore},
    models::{CaseRecord, DataSourceRecord},
};
use martyrdom_outbox::{CommitCoordinator, RunConsistency};
use rusqlite::params;
use tempfile::tempdir;

const TIME: &str = "2026-01-01T00:00:00.000Z";

#[test]
#[ignore = "run explicitly for full-bootstrap scaling measurements"]
fn full_bootstrap_scales_with_file_batch_history() {
    for count in [0, 100, 500, 600] {
        let root = tempdir().unwrap();
        let data_dir = root.path().join("state");
        std::fs::create_dir_all(&data_dir).unwrap();
        let config = Config::for_data_dir(data_dir);
        let control = SqliteControlStore::new(&config.control_db);
        control.initialize().unwrap();
        control
            .create_case(&CaseRecord {
                id: "case".into(),
                name: "Case".into(),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
                created_at: TIME.into(),
                updated_at: TIME.into(),
                status: "open".into(),
                data_source_count: 0,
            })
            .unwrap();
        control
            .create_source(&DataSourceRecord {
                id: "source".into(),
                case_id: "case".into(),
                name: "Source".into(),
                path: "/evidence".into(),
                canonical_path: "/evidence".into(),
                kind: "directory".into(),
                status: "ready".into(),
                file_count: 0,
                artifact_count: 0,
                technique_ids: Vec::new(),
                error: None,
                created_at: TIME.into(),
                updated_at: TIME.into(),
            })
            .unwrap();
        {
            let mut connection = rusqlite::Connection::open(&config.control_db).unwrap();
            let transaction = connection.transaction().unwrap();
            {
                let mut insert = transaction
                    .prepare("INSERT INTO jobs(id,case_id,data_source_id,status,phase,created_at) VALUES(?,'case','source','completed','completed',?)")
                    .unwrap();
                for i in 0..count {
                    insert
                        .execute(params![format!("job-{i:06}"), TIME])
                        .unwrap();
                }
            }
            transaction.commit().unwrap();
        }
        for iteration in 0..2 {
            let started = Instant::now();
            let state = AppState::bootstrap(config.clone()).unwrap();
            let elapsed = started.elapsed();
            assert_eq!(state.control.list_cases().unwrap().len(), 1);
            assert_eq!(
                state.control.list_jobs("case").unwrap().len(),
                count.min(500)
            );
            println!(
                "bootstrap_baseline jobs={count} iteration={iteration} elapsed_ms={:.3}",
                elapsed.as_secs_f64() * 1_000.0
            );
            if count == 500 && iteration == 1 {
                let jobs = state.control.list_jobs("case").unwrap();
                let started = Instant::now();
                for job in &jobs {
                    assert!(
                        state
                            .analytics
                            .outbox_latest_receipt(&job.id)
                            .unwrap()
                            .is_none()
                    );
                }
                println!(
                    "startup_component latest_duckdb_ms={:.3}",
                    started.elapsed().as_secs_f64() * 1_000.0
                );
                let ids: Vec<_> = jobs.iter().map(|job| job.id.as_str()).collect();
                let started = Instant::now();
                let latest = state.analytics.outbox_latest_receipts(&ids).unwrap();
                println!(
                    "startup_component reused_latest_duckdb_ms={:.3}",
                    started.elapsed().as_secs_f64() * 1_000.0
                );
                assert_eq!(latest.len(), jobs.len());
                assert!(latest.iter().all(Option::is_none));
                let outbox_control = martyrdom_outbox::ControlStore::new(&config.control_db);
                let started = Instant::now();
                for job in &jobs {
                    assert!(outbox_control.checkpoint(&job.id).unwrap().is_none());
                }
                println!(
                    "startup_component checkpoint_sqlite_ms={:.3}",
                    started.elapsed().as_secs_f64() * 1_000.0
                );
                let coordinator = CommitCoordinator::new(
                    Arc::new(OutboxAnalyticsAdapter::new(state.analytics.clone())),
                    outbox_control,
                );
                let started = Instant::now();
                for job in &jobs {
                    assert_eq!(
                        coordinator.inspect_run(&job.id).unwrap().consistency,
                        RunConsistency::Empty
                    );
                }
                println!(
                    "startup_component inspect_runs_ms={:.3}",
                    started.elapsed().as_secs_f64() * 1_000.0
                );
                let started = Instant::now();
                for (job, receipt) in jobs.iter().zip(latest) {
                    assert_eq!(
                        coordinator
                            .inspect_run_with_latest(&job.id, receipt)
                            .unwrap()
                            .consistency,
                        RunConsistency::Empty
                    );
                }
                println!(
                    "startup_component inspect_with_reused_latest_ms={:.3}",
                    started.elapsed().as_secs_f64() * 1_000.0
                );
            }
            drop(state);
        }
        let connection = rusqlite::Connection::open(&config.control_db).unwrap();
        let persisted: i64 = connection
            .query_row("SELECT COUNT(*) FROM jobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(persisted, count as i64);
    }
}
