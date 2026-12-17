//! Optional real-worker test: directory indexing -> primary-only staging ->
//! legacy Skype parser -> committed private message artifacts. This is not a
//! Windows runtime test and does not establish WAL or deleted-row completeness.
//! Set MARTYRDOM_SKYPE_CLASSIC_WORKER to the built binary and run
//! `cargo test --test skype_native_analysis -- --ignored`.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use rusqlite::Connection;
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_SKYPE_CLASSIC_WORKER pointing to a built native worker"]
fn skype_directory_analysis_uses_real_worker_and_excludes_sidecar() {
    let worker = std::env::var_os("MARTYRDOM_SKYPE_CLASSIC_WORKER")
        .expect("set MARTYRDOM_SKYPE_CLASSIC_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested Skype worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let profile = root.join("Users/research/AppData/Roaming/Skype/legacy-profile");
    fs::create_dir_all(&profile).unwrap();
    let primary = profile.join("main.db");
    const SECRET: &str = "PRIVATE_SKYPE_CREDENTIAL_COLUMN_CANARY";
    let db = Connection::open(&primary).unwrap();
    db.execute_batch("CREATE TABLE Messages (id INTEGER PRIMARY KEY, timestamp INTEGER, author TEXT, from_dispname TEXT, chatname TEXT, body_xml TEXT, access_token TEXT); CREATE TABLE Chats (id INTEGER); CREATE TABLE Conversations (id INTEGER);").unwrap();
    db.execute("INSERT INTO Messages (id,timestamp,author,from_dispname,chatname,body_xml,access_token) VALUES (1,1375219588,'research','display','sample-chat','hello from a test',?1)", [SECRET]).unwrap();
    drop(db);
    fs::write(profile.join("main.db-wal"), b"NOT_A_SKYPE_DATABASE_SIDECAR").unwrap();

    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-skype-classic");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable legacy Skype".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.chat.skype-classic"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "Skype analysis did not complete: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "Skype analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()), artifact_type: Some("chat.message".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "expected a parsed legacy message");
    let serialized = serde_json::to_string(&artifacts.items).unwrap();
    assert!(!serialized.contains(SECRET), "credential column must never be persisted");
    assert!(!serialized.contains("NOT_A_SKYPE_DATABASE_SIDECAR"));
    assert_eq!(artifacts.items[0].parser_id, "org.martyrdom.chat.skype-classic");
    assert!(artifacts.items[0].timestamp.is_some(), "POSIX seconds are a UTC instant");
}
