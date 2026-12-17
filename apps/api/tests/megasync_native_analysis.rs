//! Optional Linux NativeCore integration test with a compiled MEGAsync worker.
//! Set MARTYRDOM_MEGASYNC_LOG_WORKER to its built binary and run
//! `cargo test --test megasync_native_analysis -- --ignored`.
//! This does not validate native Windows execution or complete sync history.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_MEGASYNC_LOG_WORKER pointing to a built native worker"]
fn megasync_directory_analysis_persists_only_yearless_log_levels() {
    let worker = std::env::var_os("MARTYRDOM_MEGASYNC_LOG_WORKER")
        .expect("set MARTYRDOM_MEGASYNC_LOG_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested MEGAsync worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let profile = root.join("Users/research/AppData/Local/Mega Limited/MEGAsync/logs");
    fs::create_dir_all(&profile).unwrap();
    const SECRET: &str = "PRIVATE_MEGA_MESSAGE_TOKEN_CANARY";
    fs::write(profile.join("MEGAsync.log"), format!(
        "----------------------------- program start -----------------------------\r\n03/02-12:34:56.123456 12345 INFO token={SECRET} path=C:\\private\\file\r\n[repeated x2]\r\n"
    )).unwrap();
    fs::write(profile.join("MEGAsync.log-wal"), b"NOT_A_MEGA_LOG_SIDECAR").unwrap();

    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-megasync-logs");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable MEGAsync log".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.cloud.megasync-logs"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "MEGAsync analysis did not complete: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "MEGAsync analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("cloud.megasync_log_level".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "repetition is not an extra event");
    let item = &artifacts.items[0];
    assert_eq!(item.parser_id, "org.martyrdom.cloud.megasync-logs");
    assert!(item.timestamp.is_none(), "yearless UTC clock is not a timeline instant");
    assert_eq!(item.details["attributes"], json!({
        "level": "INFO", "utc_clock": "03/02-12:34:56.123456"
    }));
    let serialized = serde_json::to_string(&artifacts.items).unwrap();
    for forbidden in [SECRET, "NOT_A_MEGA_LOG_SIDECAR", "C:\\private\\file", "[repeated x2]"] {
        assert!(!serialized.contains(forbidden), "raw log or sidecar persisted");
    }
}
