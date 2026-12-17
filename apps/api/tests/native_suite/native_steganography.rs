use martyrdom_api::{
    Config, NativeCore,
    models::{ArtifactQuery, CreateCase, CreateDataSource},
};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

#[test]
#[ignore = "requires release build of techniques/steganography"]
fn stego_findings_link_back_to_carrier() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("evidence");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("normal.txt"), "ordinary note").unwrap();
    fs::write(input.join("candidate.txt"), "\u{200b}\u{200c}".repeat(40)).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../techniques")
        .canonicalize()
        .unwrap();
    let mut cfg = Config::for_data_dir(tmp.path().join("state"));
    cfg.technique_bin_dir = Some(root.join("steganography/target/release"));
    cfg.technique_dev_root = Some(root);
    let core = NativeCore::bootstrap(cfg).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "Steganography smoke".into(),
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
                path: input.display().to_string(),
                kind: "directory".into(),
                technique_ids: Some(vec!["org.martyrdom.steganography".into()]),
                bitlocker_unlock: None,
            },
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let jobs = core.list_jobs(&case.id).unwrap();
        for job in &jobs {
            assert_ne!(job.status, "failed", "{}", job.message);
        }
        if !jobs.is_empty() && jobs.iter().all(|job| job.status == "complete") {
            break;
        }
        assert!(Instant::now() < deadline, "steganography run timed out");
        std::thread::sleep(Duration::from_millis(100));
    }
    let page = core
        .list_artifacts(
            &case.id,
            ArtifactQuery {
                artifact_type: Some("stego.indicator".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(page.total, 1);
    let hit = &page.items[0];
    assert_eq!(hit.details["attributes"]["status"], "unresolved");
    let carrier = core
        .artifact_source_file(&case.id, &source.id, &hit.id)
        .unwrap();
    assert_eq!(carrier.name, "candidate.txt");
}
