//! Opt-in, read-only corpus regression. No member names or contents in output.
use martyrdom_api::{
    Config, NativeCore,
    models::{CreateCase, CreateDataSource, FileQuery},
};
use std::time::{Duration, Instant};

#[test]
#[ignore = "set MARTYRDOM_CONFINEMENT_AD1 to the single-segment v4 fixture"]
fn confinement_import_and_preview() {
    let tmp = tempfile::tempdir().unwrap();
    let core = NativeCore::bootstrap(Config::for_data_dir(tmp.path().join("state"))).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "Temporary logical import".into(),
            number: String::new(),
            examiner: String::new(),
            description: String::new(),
        })
        .unwrap();
    let source = core
        .create_source(
            &case.id,
            CreateDataSource {
                name: None,
                path: std::env::var("MARTYRDOM_CONFINEMENT_AD1").unwrap(),
                kind: "disk-image".into(),
                technique_ids: Some(vec![]),
                bitlocker_unlock: None,
            },
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let sources = core.list_sources(&case.id).unwrap();
        let current = sources.iter().find(|s| s.id == source.id).unwrap();
        assert_ne!(current.status, "failed", "{:?}", current.error);
        if current.status == "ready"
            && !core
                .list_jobs(&case.id)
                .unwrap()
                .iter()
                .any(|j| matches!(j.status.as_str(), "queued" | "running"))
        {
            assert_eq!(current.file_count, 12946);
            break;
        }
        assert!(Instant::now() < deadline, "AD1 import timeout");
        std::thread::sleep(Duration::from_millis(100));
    }
    let files = core
        .list_files(
            &case.id,
            FileQuery {
                kind: Some("file".into()),
                data_source_id: Some(source.id),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(files.total, 9589);
    let item = files
        .items
        .iter()
        .find(|f| f.size.unwrap_or(0) > 32)
        .unwrap();
    let slice = core.read_file_range(&case.id, &item.id, 1, 32).unwrap();
    assert_eq!(slice.offset, 1);
    assert_eq!(slice.bytes.len(), 32);
    assert_eq!(Some(slice.total), item.size);
}
