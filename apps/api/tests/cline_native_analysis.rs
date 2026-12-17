//! Opt-in Linux NativeCore test with the compiled Cline task-history worker.
//! Set MARTYRDOM_CLINE_TASK_HISTORY_WORKER to the built binary and run
//! `cargo test --test cline_native_analysis -- --ignored`.
//! This validates a synthetic v3.x message structure, not native Windows,
//! Cline 4.x, message completeness, or content recovery.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_CLINE_TASK_HISTORY_WORKER pointing to a built native worker"]
fn cline_directory_analysis_persists_only_message_structure() {
    let worker = std::env::var_os("MARTYRDOM_CLINE_TASK_HISTORY_WORKER")
        .expect("set MARTYRDOM_CLINE_TASK_HISTORY_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested Cline worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let task = root.join("Users/research/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/12345");
    fs::create_dir_all(&task).unwrap();
    const CONTENT_SECRET: &str = "PRIVATE_CLINE_PROMPT_OR_TOOL_CANARY";
    const SIDECAR_SECRET: &str = "NOT_A_CLINE_JSON_SIDECAR";
    let file = task.join("api_conversation_history.json");
    fs::write(&file, json!([
        {"role": "user", "content": [{"type": "text", "text": CONTENT_SECRET}]},
        {"role": "assistant", "content": [{"type": "text", "text": CONTENT_SECRET}]}
    ]).to_string()).unwrap();
    fs::write(task.join("api_conversation_history.json-wal"), SIDECAR_SECRET).unwrap();
    // A nested lookalike may satisfy a coarse manifest pathContains selector,
    // but the worker must reject it rather than treating it as a task file.
    let nested = task.join("nested");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("api_conversation_history.json"),
        json!([{"role": "user", "content": [{"type": "text", "text": SIDECAR_SECRET}]}]).to_string()).unwrap();

    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-cline-task-history");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable Cline history".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.chat.cline-task-history"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "Cline analysis did not complete: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "Cline analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("chat.cline_message_structure".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 2, "one structural record per saved message");
    let mut ordinals = Vec::new();
    for item in &artifacts.items {
        assert_eq!(item.parser_id, "org.martyrdom.chat.cline-task-history");
        assert!(item.timestamp.is_none(), "no source timestamp is recorded");
        let attrs = &item.details["attributes"];
        let keys = attrs.as_object().expect("Cline structure attributes must be an object");
        assert_eq!(keys.len(), 6, "no message body, IDs, paths or arbitrary attributes");
        for key in ["message_ordinal", "role", "text_blocks", "tool_use_blocks",
            "tool_result_blocks", "other_blocks"] {
            assert!(keys.contains_key(key), "missing structural attribute: {key}");
        }
        assert_eq!(attrs["text_blocks"], 1);
        for kind in ["tool_use_blocks", "tool_result_blocks", "other_blocks"] {
            assert_eq!(attrs[kind], 0);
        }
        assert!(attrs["role"] == "user" || attrs["role"] == "assistant");
        let ordinal = attrs["message_ordinal"].as_u64().unwrap();
        assert_eq!(item.provenance["source"], "Cline VS Code task history (path withheld)");
        assert_eq!(item.provenance["techniqueId"], "org.martyrdom.chat.cline-task-history");
        assert_eq!(item.provenance["recordPath"], format!("/messages/{}", ordinal - 1));
        ordinals.push(ordinal);
        let details = item.details.to_string();
        for forbidden in [CONTENT_SECRET, SIDECAR_SECRET, "Users/research/", "tasks/12345/"] {
            assert!(!details.contains(forbidden), "private task contents or source path in worker details");
        }
    }
    ordinals.sort_unstable();
    assert_eq!(ordinals, [1, 2]);
}
