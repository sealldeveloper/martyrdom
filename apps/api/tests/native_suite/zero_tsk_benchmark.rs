//! End-to-end zero-TSK verification & performance benchmark harness.
//!
//! Run in release mode to measure real-world throughput with Sleuth Kit CLI
//! binaries completely disabled:
//! ```bash
//! MARTYRDOM_INPROCESS_FASTPATH=1 \
//! MARTYRDOM_TSK_LOADDB=/nonexistent/tsk_loaddb \
//! MARTYRDOM_TSK_ICAT=/nonexistent/icat \
//! MARTYRDOM_TSK_FLS=/nonexistent/fls \
//! MARTYRDOM_TSK_ISTAT=/nonexistent/istat \
//! MARTYRDOM_TSK_BLKCAT=/nonexistent/blkcat \
//! cargo test --release --manifest-path apps/api/Cargo.toml --no-default-features \
//!   --test native_suite --locked -- --ignored --nocapture zero_tsk_benchmark
//! ```

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use martyrdom_api::{
    Config, NativeCore,
    models::{CreateCase, CreateDataSource},
};

const CORE_INPROCESS_TECHNIQUES: &[&str] = &[
    "org.martyrdom.file.type",
    "org.martyrdom.extension.mismatch",
    "org.martyrdom.hash.lookup",
    "org.martyrdom.encryption.detection",
    "org.martyrdom.picture.analyzer",
    "org.martyrdom.image.perceptual",
    "org.martyrdom.steganography",
];

#[test]
#[ignore = "real-image end-to-end zero-TSK NativeCore benchmark"]
fn zero_tsk_end_to_end_real_images() {
    let images: &[(&str, &str)] = &[
        ("2020JimmyWilson.E01", "/home/n/Downloads/2020JimmyWilson.E01"),
        (
            "Deleted.vhd",
            "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/24-isitdtu-corruptedharddrive/image-1/Deleted.vhd",
        ),
        (
            "router.img",
            "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/25-r3ctf-dfir/image-1/router.img",
        ),
        (
            "userdata.img",
            "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/25-r3ctf-batman/image-1/userdata.img",
        ),
        (
            "GhostInTheDark.001",
            "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/25-l3ak-ghost-in-the-dark/image-1/GhostInTheDark.001",
        ),
        (
            "challenge.img",
            "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/24-asdctf-dfircorruptfs/image-1/challenge.img",
        ),
        (
            "disk.raw",
            "/home/n/.local/share/martyrdom-ctf-originals/dos-disk-derived/disk.raw",
        ),
    ];

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let techniques_dir = repo_root.join("techniques");

    println!("\n================ ZERO-TSK END-TO-END REAL-IMAGE BENCHMARK ================");
    for (label, path_str) in images {
        let img_path = Path::new(path_str);
        if !img_path.is_file() {
            println!("SKIP {label}: not found at {path_str}");
            continue;
        }
        let temp = tempfile::tempdir().unwrap();
        let mut config = Config::for_data_dir(temp.path().join("state"));
        config.technique_dev_root = Some(techniques_dir.clone());
        // Explicitly poison TSK CLI paths to prove 100% zero Sleuth Kit execution!
        config.tsk_icat_program = Some(PathBuf::from("/nonexistent/martyrdom-no-icat"));
        config.tsk_fls_program = Some(PathBuf::from("/nonexistent/martyrdom-no-fls"));

        let core = NativeCore::bootstrap(config).unwrap();
        let case = core
            .create_case(CreateCase {
                name: format!("ZeroTSK {label}"),
                number: String::new(),
                examiner: String::new(),
                description: String::new(),
            })
            .unwrap();

        let started = Instant::now();
        let source = core
            .create_source(
                &case.id,
                CreateDataSource {
                    name: Some((*label).to_owned()),
                    path: img_path.display().to_string(),
                    kind: "disk-image".into(),
                    technique_ids: Some(
                        CORE_INPROCESS_TECHNIQUES
                            .iter()
                            .map(|s| (*s).to_owned())
                            .collect(),
                    ),
                    bitlocker_unlock: None,
                },
            )
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            let sources = core.list_sources(&case.id).unwrap();
            let current = sources.iter().find(|s| s.id == source.id).unwrap();
            let jobs = core.list_jobs(&case.id).unwrap();
            let active = jobs
                .iter()
                .any(|j| matches!(j.status.as_str(), "queued" | "running"));
            if matches!(current.status.as_str(), "ready" | "failed") && !active {
                let wall_s = started.elapsed().as_secs_f64();
                assert_eq!(
                    current.status, "ready",
                    "{label} failed with error: {:?}",
                    current.error
                );
                let child_jobs: Vec<_> = jobs
                    .iter()
                    .filter(|j| j.parent_job_id.is_some())
                    .collect();
                let failed_children: Vec<_> = child_jobs
                    .iter()
                    .filter(|j| j.status == "failed")
                    .map(|j| format!("{:?} ({:?})", j.technique_id, j.error))
                    .collect();
                let completed_children = child_jobs
                    .iter()
                    .filter(|j| j.status == "complete")
                    .count();
                println!(
                    "  {label:<20} | wall={wall_s:6.2}s | files={:6} | artifacts={:6} | tech_ok={completed_children}/{} | failed={}",
                    current.file_count,
                    current.artifact_count,
                    child_jobs.len(),
                    failed_children.len()
                );
                assert!(
                    failed_children.is_empty(),
                    "{label} had failed techniques without TSK: {:?}",
                    failed_children
                );
                break;
            }
            assert!(Instant::now() < deadline, "{label} timed out");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    println!("==========================================================================\n");
}
