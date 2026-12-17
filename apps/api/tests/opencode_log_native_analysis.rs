//! Optional Linux NativeCore check of the byte-pinned OpenCode log root and
//! experimental real worker. Synthetic lines do not establish client/version
//! compatibility or the original location of the public issue attachment.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_OPENCODE_LOG_WORKER pointing to a built native worker"]
fn opencode_log_ingests_only_direct_log_without_private_body_or_run_id() {
    let worker = std::env::var_os("MARTYRDOM_OPENCODE_LOG_WORKER")
        .expect("set MARTYRDOM_OPENCODE_LOG_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested OpenCode worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let logs = root.join("Users/research/.local/share/opencode/log");
    fs::create_dir_all(logs.join("nested")).unwrap();
    const SECRET: &str = "PRIVATE_OPENCODE_PROMPT_CANARY_NEVER_PERSIST";
    let line = format!("timestamp=2026-07-06T21:08:22.134Z level=INFO run=deadbeef message=\\\"{SECRET}\\\"\n");
    fs::write(logs.join("opencode.log"), &line).unwrap();
    fs::write(logs.join("nested/opencode.log"), &line).unwrap();
    fs::write(logs.join("opencode.log-wal"), &line).unwrap();
    fs::write(root.join("Users/research/.local/share/opencode/opencode.db"), &line).unwrap();

    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-opencode-log");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable synthetic OpenCode log".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.chat.opencode-log"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        if matches!(job.status.as_str(), "failed" | "cancelled" | "skipped") {
            let child = core.list_jobs(&case.id).unwrap().into_iter()
                .find(|item| item.id == run.technique_runs[0].job_id).unwrap();
            panic!("OpenCode analysis failed: parent {} {:?}, child {} {:?}",
                job.status, job.error, child.status, child.error);
        }
        assert!(Instant::now() < deadline, "OpenCode analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("chat.opencode_log_event".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "only a direct opencode.log may be staged");
    let row = &artifacts.items[0];
    assert_eq!(row.parser_id, "org.martyrdom.chat.opencode-log");
    assert_eq!(row.timestamp.as_deref(), Some("2026-07-06T21:08:22.134Z"));
    assert_eq!(row.details["category"], "chat");
    assert_eq!(row.details["sensitivity"], "private");
    assert_eq!(row.details["attributes"]["level"], "INFO");
    assert_eq!(row.provenance["parser"], "org.martyrdom.chat.opencode-log");
    assert_eq!(row.provenance["techniqueId"], "org.martyrdom.chat.opencode-log");
    assert_eq!(row.provenance["source"], "opencode_v1_17_14_structured_log");
    assert_eq!(row.provenance["lineNumber"], 1);
    assert_eq!(row.provenance["byteOffset"], 0);
    // The coordinator is allowed to retain the original evidence source path;
    // no worker-controlled title, value, details or provenance may carry a
    // message or run ID into a display projection.
    let worker_fields = format!("{} {} {} {}", row.title, row.value, row.details, row.provenance);
    assert!(!worker_fields.contains(SECRET), "private message must not persist in worker fields");
    assert!(!worker_fields.contains("deadbeef"), "run ID must not persist in worker fields");
}
