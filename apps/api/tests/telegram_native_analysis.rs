//! Real coordinator admission, indexing, staging, worker protocol and artifact commit.
//! Set MARTYRDOM_TELEGRAM_LOG_WORKER to a built native worker for a parser-to-API test;
//! otherwise a disposable protocol worker checks the same coordinator path.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn telegram_directory_analysis_excludes_misleading_sidecar_and_commits_lifecycle() {
    let temp = tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    let profile = evidence.join("Users/research/AppData/Roaming/Telegram Desktop");
    fs::create_dir_all(&profile).unwrap();
    const SECRET: &str = "PRIVATE_TELEGRAM_LOG_BODY_CANARY";
    fs::write(profile.join("log.txt"), format!(
        "[2024.02.29 01:02:03] Launched version: {SECRET}\r\n\
         [2024.02.29 01:02:04] Logs started\r\n\
         [2024.02.29 01:02:05] Command line: --token={SECRET}\r\n"
    )).unwrap();
    // A non-SQLite file must not acquire a generic SQLite sidecar just because
    // its filename has a sibling with this suffix.
    fs::write(profile.join("log.txt-wal"), b"NOT_A_TELEGRAM_LOG_SIDECAR").unwrap();

    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-telegram-logs");
    let real_worker = std::env::var_os("MARTYRDOM_TELEGRAM_LOG_WORKER");
    if let Some(path) = &real_worker {
        assert!(Path::new(path).is_file(), "requested Telegram worker binary does not exist");
        fs::copy(path, &installed).unwrap();
    } else {
        // The fallback tests coordinator admission, staging and protocol even
        // in API-only builds. It is NOT a test of Telegram log parsing.
        fs::write(&installed, r##"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"start"'*) printf '%s\n' '{"type":"ready","plugin_version":"0.1.0"}' ;;
    *'"type":"input"'*)
      case "$line" in *'"companions":[]'*) ;; *) exit 9 ;; esac
      input_id=$(printf '%s' "$line" | sed -n 's/.*"input_id":"\([^"]*\)".*/\1/p')
      printf '{"type":"artifact","input_id":"%s","artifact":{"type":"chat.telegram_log_lifecycle","category":"chat","attributes":{"event_kind":"launch","clock_basis":"device_local_without_timezone","local_clock":"2024.02.29 01:02:03"},"provenance":{"source":"Users/research/AppData/Roaming/Telegram Desktop/log.txt","recordPath":"/line/1","parser":"org.martyrdom.chat.telegram-logs","parser_version":"0.1.0"},"sensitivity":"private"}}\n' "$input_id"
      printf '{"type":"complete","input_id":"%s","stats":{"artifacts":1,"warnings":0}}\n' "$input_id" ;;
    *'"type":"finish"'*) exit 0 ;;
  esac
done
"##).unwrap();
    }
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable Telegram log".into(), number: String::new(),
        examiner: String::new(), description: String::new(),
    }).unwrap();
    let source = core.create_source(&case.id, CreateDataSource {
        bitlocker_unlock: None,
        name: None, path: evidence.to_string_lossy().into_owned(),
        kind: "directory".into(), technique_ids: Some(vec![]),
    }).unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let current = core.list_sources(&case.id).unwrap().into_iter()
            .find(|item| item.id == source.id).unwrap();
        if current.status == "ready" { break; }
        assert_ne!(current.status, "failed", "source indexing: {:?}", current.error);
        assert!(Instant::now() < deadline, "source indexing timed out");
        std::thread::sleep(Duration::from_millis(30));
    }

    let run = core.start_analysis(&case.id, &source.id,
        serde_json::from_value::<CreateAnalysisRun>(json!({
            "techniqueIds": ["org.martyrdom.chat.telegram-logs"]
        })).unwrap(),
    ).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "Telegram analysis ended without artifacts: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "Telegram analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("chat.telegram_log_lifecycle".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    let expected = if real_worker.is_some() { 2 } else { 1 };
    assert_eq!(artifacts.total, expected, "expected lifecycle artifacts");
    let serialized = serde_json::to_string(&artifacts.items).unwrap();
    assert!(!serialized.contains(SECRET), "log bodies must not be persisted");
    assert!(!serialized.contains("NOT_A_TELEGRAM_LOG_SIDECAR"));
    for artifact in &artifacts.items {
        assert_eq!(artifact.parser_id, "org.martyrdom.chat.telegram-logs");
        assert!(artifact.timestamp.is_none(), "local wall-clock is not UTC");
    }
}
