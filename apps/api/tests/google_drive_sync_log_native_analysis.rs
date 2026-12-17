//! Optional real legacy Google Drive worker path: directory indexing, primary-
//! only staging, structural log parsing and committed events. Set
//! MARTYRDOM_GOOGLE_DRIVE_SYNC_LOG_WORKER to an already-built local binary and
//! run `cargo test --test google_drive_sync_log_native_analysis -- --ignored`.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_GOOGLE_DRIVE_SYNC_LOG_WORKER pointing to a built native worker"]
fn legacy_drive_log_directory_analysis_omits_messages_and_sidecar() {
    let worker = std::env::var_os("MARTYRDOM_GOOGLE_DRIVE_SYNC_LOG_WORKER")
        .expect("set MARTYRDOM_GOOGLE_DRIVE_SYNC_LOG_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested legacy Drive worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let profile = root.join("Users/research/AppData/Local/Google/Drive/user_default");
    fs::create_dir_all(&profile).unwrap();
    const SECRET: &str = "PRIVATE_GOOGLE_DRIVE_LOG_MESSAGE_CANARY";
    fs::write(profile.join("sync_log.log"), format!(
        "2018-03-01 12:48:14,224 -0800 INFO pid=2376 7780:MainThread    sync_app.py:361 secret={SECRET}\n  continued path and token {SECRET}\n"
    )).unwrap();
    fs::write(profile.join("sync_log.log-wal"), b"NOT_A_GOOGLE_DRIVE_LOG_SIDECAR").unwrap();
    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-google-drive-sync-log");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable legacy Drive log".into(), number: String::new(),
        examiner: String::new(), description: String::new(),
    }).unwrap();
    let source = core.create_source(&case.id, CreateDataSource {
        bitlocker_unlock: None,
        name: None, path: root.to_string_lossy().into_owned(), kind: "directory".into(),
        technique_ids: Some(vec![]),
    }).unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let item = core.list_sources(&case.id).unwrap().into_iter()
            .find(|item| item.id == source.id).unwrap();
        if item.status == "ready" { break; }
        assert_ne!(item.status, "failed", "indexing: {:?}", item.error);
        assert!(Instant::now() < deadline, "source indexing timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let run = core.start_analysis(&case.id, &source.id,
        serde_json::from_value::<CreateAnalysisRun>(json!({
            "techniqueIds": ["org.martyrdom.cloud.google-drive-sync-log"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "legacy Drive analysis did not complete: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "legacy Drive analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("cloud.google_drive_sync_log_event".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "expected one structural log event");
    let serialized = serde_json::to_string(&artifacts.items).unwrap();
    assert!(!serialized.contains(SECRET), "raw log messages must not persist");
    assert!(!serialized.contains("NOT_A_GOOGLE_DRIVE_LOG_SIDECAR"));
    assert!(!serialized.contains("pid=2376") && !serialized.contains("MainThread"));
    assert_eq!(artifacts.items[0].parser_id, "org.martyrdom.cloud.google-drive-sync-log");
    assert!(artifacts.items[0].timestamp.is_some(), "offset-bearing log time is an instant");
}
