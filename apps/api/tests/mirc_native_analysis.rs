//! Opt-in Linux NativeCore integration test with the compiled mIRC log worker.
//! Set MARTYRDOM_MIRC_LOG_WORKER to the built binary and run
//! `cargo test --test mirc_native_analysis -- --ignored`.
//! This tests one synthetic historical session-start format, not Windows runtime
//! or mIRC chat completeness.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_MIRC_LOG_WORKER pointing to a built native worker"]
fn mirc_directory_analysis_persists_only_unzoned_session_start() {
    let worker = std::env::var_os("MARTYRDOM_MIRC_LOG_WORKER")
        .expect("set MARTYRDOM_MIRC_LOG_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested mIRC worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let profile = root.join("Users/research/AppData/Roaming/mIRC/logs");
    fs::create_dir_all(&profile).unwrap();
    const MESSAGE_SECRET: &str = "PRIVATE_MIRC_MESSAGE_TOKEN_CANARY";
    const SOURCE_SECRET: &str = "PRIVATE_MIRC_CHANNEL_SOURCE_CANARY";
    let file = profile.join(format!("#{SOURCE_SECRET}.log"));
    fs::write(&file, format!(
        "\r\nSession Start: Thu Feb 29 01:02:03 2024\r\nSession Ident: #{MESSAGE_SECRET}\r\n*** Now talking in #{MESSAGE_SECRET}\r\n<{MESSAGE_SECRET}> private message {MESSAGE_SECRET}\r\n"
    )).unwrap();
    fs::write(profile.join(format!("#{SOURCE_SECRET}.log-wal")), b"NOT_A_MIRC_LOG_SIDECAR").unwrap();

    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-mirc-logs");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable mIRC log".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.chat.mirc-logs"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "mIRC analysis did not complete: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "mIRC analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("chat.mirc_log_session".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "message and ident lines are not extra events");
    let item = &artifacts.items[0];
    assert_eq!(item.parser_id, "org.martyrdom.chat.mirc-logs");
    assert!(item.timestamp.is_none(), "unzoned local time is not a timeline instant");
    assert_eq!(item.details["attributes"], json!({
        "event_kind": "session_start",
        "local_clock": "Thu Feb 29 01:02:03 2024",
        "clock_basis": "source_wall_clock_without_timezone"
    }));
    assert_eq!(item.provenance["source"], "mIRC user log (path withheld)");
    assert_eq!(item.provenance["techniqueId"], "org.martyrdom.chat.mirc-logs");
    let details = item.details.to_string();
    for forbidden in [MESSAGE_SECRET, SOURCE_SECRET, "NOT_A_MIRC_LOG_SIDECAR"] {
        assert!(!details.contains(forbidden), "raw message, filename or sidecar in worker output");
    }
}
