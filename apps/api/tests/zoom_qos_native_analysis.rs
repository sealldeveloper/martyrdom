//! Optional Linux NativeCore check: pinned Zoom KAPE root, exact QoS source,
//! primary-only staging and real experimental worker. This is synthetic input,
//! NOT validation against an app-authored Windows Zoom capture.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_ZOOM_QOS_WORKER pointing to a built native worker"]
fn zoom_qos_ingests_only_direct_tpstat_log_without_private_fields_or_utc() {
    let worker = std::env::var_os("MARTYRDOM_ZOOM_QOS_WORKER")
        .expect("set MARTYRDOM_ZOOM_QOS_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested Zoom worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let tpstat = root.join("Users/research/AppData/Roaming/Zoom/logs/tpstat");
    fs::create_dir_all(tpstat.join("nested")).unwrap();
    const SECRET: &str = "PRIVATE_ZOOM_PARTICIPANT_CANARY_NEVER_PERSIST";
    let safe_line = format!(
        "{{\"timeStamp\":1717654324777,\"audio\":{{\"recvInfo\":{{\"avgLoss\":\"0.25%\",\"latency\":\"7ms\"}}}},\"unknown\":{{\"participant\":\"{SECRET}\"}}}}\n"
    );
    fs::write(tpstat.join("tp_stat_12345678_0.log"), &safe_line).unwrap();
    fs::write(tpstat.join("nested/tp_stat_999999_0.log"), &safe_line).unwrap();
    // A same-basename SQLite-looking sidecar must not be staged for a JSONL worker.
    fs::write(tpstat.join("tp_stat_12345678_0.log-wal"), &safe_line).unwrap();
    fs::write(root.join("Users/research/AppData/Roaming/Zoom/logs/tp_stat_999999_0.log"), &safe_line).unwrap();

    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-zoom-qos");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable synthetic Zoom QoS".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.app.zoom-qos"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "Zoom QoS analysis did not complete: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "Zoom QoS analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("app.zoom_qos_observation".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "only a direct tpstat JSONL file may be staged");
    let row = &artifacts.items[0];
    assert_eq!(row.parser_id, "org.martyrdom.app.zoom-qos");
    assert!(row.timestamp.is_none(), "Zoom has not documented the timestamp unit or timezone");
    let attributes = &row.details["attributes"];
    assert_eq!(attributes["rawTimeStamp"], 1717654324777_u64);
    assert_eq!(attributes.pointer("/audio/recv/avgLossPercent"), Some(&json!(0.25)));
    assert_eq!(row.provenance["source"], "zoom_autosave_qos_jsonl");
    let text = row.details.to_string();
    assert!(!text.contains(SECRET), "unknown participant field must not persist");
    assert!(!text.contains("999999"), "lookalike file must not be ingested");
}
