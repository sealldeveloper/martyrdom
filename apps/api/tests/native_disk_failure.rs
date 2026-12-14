use martyrdom_api::{
    Config, NativeCore,
    models::{CreateCase, CreateDataSource},
};
use std::{
    fs,
    time::{Duration, Instant},
};

#[test]
#[ignore = "requires tsk_loaddb"]
fn unsupported_disk_releases_the_only_ingest_slot() {
    let temp = tempfile::tempdir().unwrap();
    let disk = temp.path().join("blank.img");
    fs::write(&disk, [0u8; 4096]).unwrap();
    let folder = temp.path().join("valid");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("sample.txt"), b"fixture").unwrap();

    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.max_ingest_jobs = 1;
    let core = NativeCore::bootstrap(config).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "Disposable catalog failure".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();
    for (path, kind, expected, job_status) in [
        (disk, "disk-image", "failed", "failed"),
        (folder, "directory", "ready", "complete"),
    ] {
        let source = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: None,
                    path: path.display().to_string(),
                    kind: kind.into(),
                    technique_ids: Some(vec![]),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let sources = core.list_sources(&case.id).unwrap();
            let current = sources.iter().find(|s| s.id == source.id).unwrap();
            let jobs = core.list_jobs(&case.id).unwrap();
            if matches!(current.status.as_str(), "ready" | "failed")
                && !jobs
                    .iter()
                    .any(|j| matches!(j.status.as_str(), "queued" | "running"))
            {
                assert_eq!(current.status, expected, "{:?}", current.error);
                let job = jobs
                    .iter()
                    .find(|j| j.data_source_id == source.id && j.parent_job_id.is_none())
                    .unwrap();
                assert_eq!(job.status, job_status, "{}", job.message);
                assert_eq!(current.artifact_count, 0);
                if kind == "disk-image" {
                    let error = current.error.as_deref().unwrap();
                    assert!(error.contains("no supported filesystem"), "{error}");
                }
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{kind} stalled at {}",
                current.status
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
