//! Optional Linux NativeCore check of the pinned classic Teams config selector,
//! primary-only staging, real worker protocol, and persisted allowlisted settings.
//! Build the Teams worker first and set MARTYRDOM_TEAMS_CONFIG_WORKER to its binary;
//! then run `cargo test --test teams_config_native_analysis -- --ignored`.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_TEAMS_CONFIG_WORKER pointing to a built native worker"]
fn classic_teams_config_ingests_only_direct_file_without_identity_fields() {
    let worker = std::env::var_os("MARTYRDOM_TEAMS_CONFIG_WORKER")
        .expect("set MARTYRDOM_TEAMS_CONFIG_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested Teams worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let profile = root.join("Users/research/AppData/Roaming/Microsoft/Teams");
    fs::create_dir_all(profile.join("IndexedDB")).unwrap();
    const SECRET: &str = "SENSITIVE_TEAM_ACCOUNT_CANARY";
    fs::write(profile.join("desktop-config.json"), format!(
        r#"{{"userUpn":"{SECRET}","userAccounts":{{"token":"{SECRET}"}},"appPreferenceSettings":{{"disableGpu":true}},"currentWebLanguage":"en-GB"}}"#
    )).unwrap();
    fs::write(profile.join("desktop-config.json-wal"), b"NOT_A_TEAMS_CONFIG_COMPANION").unwrap();
    fs::write(profile.join("IndexedDB/desktop-config.json"),
        r#"{"appPreferenceSettings":{"runningOnClose":false}}"#).unwrap();
    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-teams-desktop-config");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable Teams configuration".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.chat.teams-desktop-config"]
        })).unwrap()).unwrap();
    assert_eq!(run.technique_runs.len(), 1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let job = core.list_jobs(&case.id).unwrap().into_iter()
            .find(|item| item.id == run.job.id).unwrap();
        if job.status == "complete" { break; }
        assert!(!matches!(job.status.as_str(), "failed" | "cancelled" | "skipped"),
            "Teams config analysis did not complete: {} {:?}", job.status, job.error);
        assert!(Instant::now() < deadline, "Teams config analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("app.teams_desktop_config".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "expected only the direct config file");
    assert_eq!(artifacts.items[0].parser_id, "org.martyrdom.chat.teams-desktop-config");
    assert!(artifacts.items[0].timestamp.is_none(), "settings have no activity timestamp");
    let serialized = serde_json::to_string(&artifacts.items).unwrap();
    assert!(serialized.contains("settings_on_disk_not_proof_of_execution"));
    assert!(!serialized.contains(SECRET), "user identity and tokens must not persist");
    assert!(!serialized.contains("NOT_A_TEAMS_CONFIG_COMPANION"));
}
