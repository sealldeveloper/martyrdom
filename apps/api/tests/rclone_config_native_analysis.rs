//! Optional Linux NativeCore check of the byte-pinned direct Windows-user
//! rclone configuration rule and the experimental worker. This synthetic
//! config does not validate a native Windows client, connection or transfer.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::{Duration, Instant}};

use martyrdom_api::{Config, NativeCore, models::{ArtifactQuery, CreateAnalysisRun, CreateCase, CreateDataSource}};
use serde_json::json;
use tempfile::tempdir;

#[test]
#[ignore = "requires MARTYRDOM_RCLONE_CONFIG_WORKER pointing to a built native worker"]
fn rclone_config_ingests_only_direct_user_file_and_omits_secrets() {
    let worker = std::env::var_os("MARTYRDOM_RCLONE_CONFIG_WORKER")
        .expect("set MARTYRDOM_RCLONE_CONFIG_WORKER before running this ignored integration test");
    assert!(Path::new(&worker).is_file(), "requested rclone worker does not exist");
    let temp = tempdir().unwrap();
    let root = temp.path().join("evidence");
    let direct = root.join("Users/research/AppData/Roaming/rclone");
    fs::create_dir_all(direct.join("nested")).unwrap();
    const SECRET: &str = "PRIVATE_RCLONE_TOKEN_CANARY_NEVER_PERSIST";
    const REMOTE: &str = "PRIVATE_RCLONE_REMOTE_NAME_NEVER_PERSIST";
    let config_text = format!("[{REMOTE}]\ntype = local\ntoken = {SECRET}\n");
    fs::write(direct.join("rclone.conf"), &config_text).unwrap();
    fs::write(direct.join("nested/rclone.conf"), &config_text).unwrap();
    fs::write(direct.join("rclone.conf-wal"), &config_text).unwrap();
    let local = root.join("Users/research/AppData/Local/rclone");
    fs::create_dir_all(&local).unwrap();
    fs::write(local.join("rclone.conf"), &config_text).unwrap();
    let service = root.join("Windows/System32/config/systemprofile/AppData/Roaming/rclone");
    fs::create_dir_all(&service).unwrap();
    fs::write(service.join("rclone.conf"), &config_text).unwrap();

    let bin_dir = temp.path().join("workers");
    fs::create_dir(&bin_dir).unwrap();
    let installed = bin_dir.join("martyrdom-rclone-config");
    fs::copy(worker, &installed).unwrap();
    let mut permissions = fs::metadata(&installed).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&installed, permissions).unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.technique_bin_dir = Some(bin_dir);
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core.create_case(CreateCase {
        name: "Disposable synthetic rclone config".into(), number: String::new(),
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
            "techniqueIds": ["org.martyrdom.cloud.rclone-config"]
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
            panic!("rclone analysis failed: parent {} {:?}, child {} {:?}",
                job.status, job.error, child.status, child.error);
        }
        assert!(Instant::now() < deadline, "rclone analysis timed out");
        std::thread::sleep(Duration::from_millis(30));
    }
    let artifacts = core.list_artifacts(&case.id, ArtifactQuery {
        data_source_id: Some(source.id.clone()),
        artifact_type: Some("cloud.rclone_configured_backend".into()),
        ..ArtifactQuery::default()
    }).unwrap();
    assert_eq!(artifacts.total, 1, "only the direct user config may be staged");
    let row = &artifacts.items[0];
    assert_eq!(row.parser_id, "org.martyrdom.cloud.rclone-config");
    assert!(row.timestamp.is_none(), "saved configuration has no activity timestamp");
    assert_eq!(row.details["category"], "cloud");
    assert_eq!(row.details["sensitivity"], "private");
    assert_eq!(row.details["attributes"]["application"], "rclone");
    assert_eq!(row.details["attributes"]["backend_type"], "local");
    assert_eq!(row.details["attributes"]["assessment"], "configuration_only_not_proof_of_transfer");
    assert_eq!(row.provenance["parser"], "org.martyrdom.cloud.rclone-config");
    assert_eq!(row.provenance["techniqueId"], "org.martyrdom.cloud.rclone-config");
    assert_eq!(row.provenance["source"], "rclone_v1_56_plus_direct_windows_user_config");
    assert_eq!(row.provenance["section_ordinal"], 1);
    // The coordinator may retain the authorized original source path; worker
    // controlled presentation fields must never contain remote names or values.
    let worker_fields = format!("{} {} {} {}", row.title, row.value, row.details, row.provenance);
    assert!(!worker_fields.contains(SECRET), "token must not persist in worker fields");
    assert!(!worker_fields.contains(REMOTE), "remote name must not persist in worker fields");
}
