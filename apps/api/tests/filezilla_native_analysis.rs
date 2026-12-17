//! Optional real FileZilla worker test across directory indexing, primary-only
//! staging, native protocol, and persisted sensitive settings. Set
//! MARTYRDOM_FILEZILLA_CLIENT_WORKER to an already-built local binary and
//! run `cargo test --test filezilla_native_analysis -- --ignored`.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_FILEZILLA_CLIENT_WORKER pointing to a built native worker"]
fn filezilla_directory_analysis_commits_only_noncredential_settings() {
    let worker = std::env::var_os("MARTYRDOM_FILEZILLA_CLIENT_WORKER")
        .expect("set MARTYRDOM_FILEZILLA_CLIENT_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested FileZilla worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let profile = root.join("Users/research/AppData/Roaming/FileZilla");
    fs::create_dir_all(&profile).unwrap();
    const SECRET: &str = "PRIVATE_FILEZILLA_PASSWORD_CANARY";
    fs::write(profile.join("sitemanager.xml"), format!(
        "<FileZilla3><Servers><Server><Host>example.test</Host><Port>22</Port><Protocol>1</Protocol><User>{SECRET}</User><Pass>{SECRET}</Pass><Name>{SECRET}</Name></Server></Servers></FileZilla3>"
    )).unwrap();
    fs::write(profile.join("sitemanager.xml-wal"), b"NOT_A_FILEZILLA_SIDECAR").unwrap();
    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-filezilla-client");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable FileZilla settings".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.transfer.filezilla-client"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "FileZilla analysis did not complete: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "FileZilla analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("app.filezilla_server_config".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "expected one parsed server setting");
    let serialized = serde_json::to_string(&artifacts.items).unwrap();
    assert!(!serialized.contains(SECRET), "credentials and site names must not persist");
    assert!(!serialized.contains("NOT_A_FILEZILLA_SIDECAR"));
    assert!(serialized.contains("example.test"));
    assert_eq!(artifacts.items[0].parser_id, "org.martyrdom.transfer.filezilla-client");
    assert!(artifacts.items[0].timestamp.is_none(), "settings have no activity timestamp");
}
