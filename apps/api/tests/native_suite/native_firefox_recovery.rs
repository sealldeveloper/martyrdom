//! Run with --no-default-features after building techniques/browser-firefox.
use martyrdom_api::{
    Config, NativeCore,
    models::{CreateAnalysisRun, CreateCase, CreateDataSource},
};
use std::{
    fs,
    time::{Duration, Instant},
};

#[test]
#[ignore = "requires the separately built Firefox worker"]
fn native_firefox_accounts_for_malformed_databases_across_batches() {
    check_recovery("directory");
}

#[test]
#[ignore = "requires Firefox worker, mkfs.ext2, tsk_loaddb and icat"]
fn native_firefox_recovers_on_unmounted_disk_image() {
    check_recovery("disk-image");
}

fn check_recovery(kind: &str) {
    let temp = tempfile::tempdir().unwrap();
    let evidence = temp.path().join("evidence");
    for i in 0..38 {
        let profile = evidence.join(format!("home/test/.mozilla/firefox/{i:02}.default"));
        fs::create_dir_all(&profile).unwrap();
        if matches!(i, 33 | 36) {
            fs::write(profile.join("places.sqlite"), b"not a database").unwrap();
        } else {
            fs::write(
                profile.join("prefs.js"),
                b"user_pref(\"browser.startup.page\", 1);\n",
            )
            .unwrap();
        }
    }
    let evidence = if kind == "disk-image" {
        // Populate an ordinary temporary file, never a device or mounted volume.
        let image = temp.path().join("synthetic.img");
        fs::File::create_new(&image)
            .unwrap()
            .set_len(32 * 1024 * 1024)
            .unwrap();
        let status = std::process::Command::new("mkfs.ext2")
            .args(["-q", "-d"])
            .arg(&evidence)
            .arg(&image)
            .status()
            .unwrap();
        assert!(status.success());
        fs::remove_dir_all(&evidence).unwrap();
        image
    } else {
        evidence
    };
    let mut config = Config::for_data_dir(temp.path().join("state"));
    config.max_technique_inputs = 32;
    // Match desktop worker resolution: beside the manifest, then debug, then release.
    // Installed packages use an authoritative shared worker directory instead.
    let mut initial = config.clone();
    if kind == "disk-image" {
        // Simulate a failed attempt without modifying any installed worker.
        let failed_bin = temp.path().join("failed-bin");
        fs::create_dir(&failed_bin).unwrap();
        // A missing executable is skipped. Use a real nonzero exit instead.
        fs::copy("/bin/false", failed_bin.join("martyrdom-browser-firefox")).unwrap();
        initial.technique_bin_dir = Some(failed_bin);
    }
    let core = NativeCore::bootstrap(initial).unwrap();
    let case = core
        .create_case(CreateCase {
            name: "Disposable input recovery".into(),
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
                path: evidence.display().to_string(),
                kind: kind.into(),
                technique_ids: Some(vec![]),
                bitlocker_unlock: None,
            },
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let sources = core.list_sources(&case.id).unwrap();
        let s = sources.iter().find(|s| s.id == source.id).unwrap();
        if s.status == "ready" {
            break;
        }
        assert!(
            s.status != "failed" && Instant::now() < deadline,
            "{:?}",
            s.error
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let request: CreateAnalysisRun = serde_json::from_value(serde_json::json!({
        "techniqueIds": ["org.martyrdom.browser.firefox"]
    }))
    .unwrap();
    let first = core.start_analysis(&case.id, &source.id, request).unwrap();
    let (core, plan) = if kind == "disk-image" {
        loop {
            let jobs = core.list_jobs(&case.id).unwrap();
            let parent = jobs.iter().find(|j| j.id == first.job.id).unwrap();
            if !matches!(parent.status.as_str(), "queued" | "running") {
                let child = jobs
                    .iter()
                    .find(|j| j.id == first.technique_runs[0].job_id)
                    .unwrap();
                assert_eq!(child.status, "failed", "{}", child.message);
                assert_eq!(parent.status, "failed");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "failed worker left the job active"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(core);
        let reopened = NativeCore::bootstrap(config).unwrap();
        let retry = reopened
            .retry_analysis_job(&case.id, &source.id, &first.job.id)
            .unwrap();
        assert_ne!(retry.job.id, first.job.id);
        assert_ne!(
            retry.technique_runs[0].job_id,
            first.technique_runs[0].job_id
        );
        (reopened, retry)
    } else {
        (core, first)
    };
    loop {
        let snapshot = core.analysis_progress(&case.id, Some(&source.id)).unwrap();
        let parent = snapshot.jobs.iter().find(|j| j.id == plan.job.id).unwrap();
        if !matches!(parent.status.as_str(), "queued" | "running") {
            let child = snapshot
                .jobs
                .iter()
                .find(|j| j.id == plan.technique_runs[0].job_id)
                .unwrap();
            assert_eq!(
                child.status, "complete",
                "{} {:?}",
                child.message, child.error
            );
            assert_eq!(parent.status, "complete");
            assert_eq!((child.processed, child.total), (38, Some(38)));
            assert_eq!(child.warning_count, 2);
            let run = snapshot.runs.iter().find(|r| r.job_id == child.id).unwrap();
            assert_eq!(run.status, "complete");
            assert_eq!(run.processed, 38);
            assert_eq!(run.artifact_count, 36, "one preference per valid fixture");
            assert_eq!(run.warning_count, child.warning_count);
            println!(
                "Native Firefox ({kind}): {} processed, {} warnings, {} findings",
                run.processed, run.warning_count, run.artifact_count
            );
            break;
        }
        assert!(Instant::now() < deadline, "analysis did not finish");
        std::thread::sleep(Duration::from_millis(50));
    }
}
