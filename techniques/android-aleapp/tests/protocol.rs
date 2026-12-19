use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tempfile::tempdir;

fn fake_backend(directory: &Path) -> PathBuf {
    let target = directory.join("fake-aleapp");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/fake_aleapp.py"),
        &target,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    }
    target
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-android-aleapp"))
        .env_remove("MARTYRDOM_ALEAPP")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            serde_json::to_writer(&mut *stdin, message).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("stdout must contain JSONL only"))
        .collect()
}

#[test]
fn fake_backend_emits_report_selected_artifacts_timeline_and_verbatim_fields() {
    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("android-logical.zip");
    let evidence = b"PK\x03\x04fixture-android-acquisition";
    fs::write(&input, evidence).unwrap();
    let output_root = temp.path().join("controlled-output");
    fs::create_dir(&output_root).unwrap();

    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"android-fixture",
            "config":{
                "backendExecutable":backend,
                "outputDirectory":output_root,
                "maxOutputBytes":10485760,
                "maxArtifacts":100,
                "timeoutSeconds":10,
                "pollMillis":10
            }
        }),
        json!({
            "type":"input","input_id":"android-1","object_id":42,
            "staged_path":input,"companions":[],
            "metadata":{"source_path":"evidence/android-logical.zip","device_id":"fixture-device"}
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["native_available"], true);
    assert_eq!(frames[0]["capabilities"]["network"], false);
    assert_eq!(frames[0]["capabilities"]["decrypts_evidence"], false);
    assert_eq!(frames[0]["capabilities"]["accepts_passwords"], false);
    assert_eq!(
        frames[0]["capabilities"]["backend_version"],
        "ALEAPP 9.9.9-martyrdom-fixture"
    );

    let types = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .map(|frame| frame["artifact"]["type"].as_str().unwrap())
        .collect::<Vec<_>>();
    for expected in [
        "report.aleapp",
        "mobile.message",
        "mobile.call",
        "mobile.contact",
        "mobile.location",
        "mobile.application",
        "mobile.network",
        "mobile.account",
        "mobile.device",
        "timeline.event",
    ] {
        assert!(types.contains(&expected), "missing {expected}: {types:?}");
    }

    let message = frames
        .iter()
        .find(|frame| frame["artifact"]["type"] == "mobile.message")
        .unwrap();
    assert_eq!(
        message["artifact"]["timestamp"],
        "2026-02-03T04:05:06+00:00"
    );
    assert_eq!(message["artifact"]["attributes"]["message"], "fixture text");
    assert_eq!(
        message["artifact"]["attributes"]["fields"]["access_token"],
        "do-not-emit"
    );
    assert!(
        message["artifact"]["attributes"]
            .get("redacted_columns")
            .is_none()
    );
    assert_eq!(message["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        message["artifact"]["provenance"]["source"],
        "evidence/android-logical.zip"
    );
    assert_eq!(message["artifact"]["provenance"]["row_number"], 2);
    assert_eq!(
        message["artifact"]["provenance"]["source_file"],
        "/data/user_de/0/com.android.providers.telephony/databases/mmssms.db"
    );
    assert_eq!(
        message["artifact"]["provenance"]["backend_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    let timeline = frames
        .iter()
        .find(|frame| frame["artifact"]["type"] == "timeline.event")
        .unwrap();
    assert_eq!(timeline["artifact"]["provenance"]["table"], "data");
    assert_eq!(timeline["artifact"]["provenance"]["rowid"], 1);
    assert_eq!(
        timeline["artifact"]["attributes"]["fields"]["Auth"]["Refresh Token"],
        "do-not-emit-nested"
    );
    assert!(
        timeline["artifact"]["attributes"]
            .get("redacted_columns")
            .is_none()
    );

    let account = frames
        .iter()
        .find(|frame| frame["artifact"]["type"] == "mobile.account")
        .unwrap();
    assert_eq!(
        account["artifact"]["attributes"]["fields"]["refresh_token"],
        "do-not-emit-account-token"
    );
    let report = frames
        .iter()
        .find(|frame| frame["artifact"]["type"] == "report.aleapp")
        .unwrap();
    assert_eq!(report["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        report["artifact"]["attributes"]["contains_unredacted_evidence"],
        true
    );
    assert_eq!(
        report["artifact"]["attributes"]["normalized_secret_columns_redacted"],
        false
    );

    let derived = frames
        .iter()
        .find(|frame| frame["type"] == "derived_file")
        .unwrap();
    assert_eq!(derived["relationship"], "aleapp_html_report");
    let report_path = Path::new(derived["path"].as_str().unwrap());
    assert!(report_path.starts_with(&output_root));
    assert!(report_path.is_file());
    assert_eq!(
        fs::read(&input).unwrap(),
        evidence,
        "staged evidence changed"
    );

    let complete = frames.last().unwrap();
    assert_eq!(complete["type"], "complete");
    assert_eq!(complete["stats"]["artifacts"], 10);
    assert_eq!(complete["stats"]["derived_files"], 1);
    assert_eq!(complete["stats"]["tsv_rows"], 8);
    assert_eq!(complete["stats"]["timeline_rows"], 1);
    assert_eq!(complete["stats"]["cancelled"], false);
}

#[test]
fn unavailable_backend_is_capability_reported_without_network_or_fallback_execution() {
    let temp = tempdir().unwrap();
    let input = temp.path().join("android.zip");
    fs::write(&input, b"PKfixture").unwrap();
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"missing","config":{}}),
        json!({"type":"input","input_id":"missing","staged_path":input}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["native_available"], false);
    assert!(
        frames
            .iter()
            .any(|frame| { frame["type"] == "error" && frame["code"] == "BACKEND_UNAVAILABLE" })
    );
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
}

#[test]
fn backend_probe_rejects_names_that_only_contain_aleapp_as_a_substring() {
    let temp = tempdir().unwrap();
    let backend = temp.path().join("not-aleapp");
    fs::write(
        &backend,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo NOTALEAPP-9.9.9; exit 0; fi\nexit 1\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backend, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad-version",
            "config":{"backendExecutable":backend}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "BACKEND_PROBE_FAILED");
    assert!(!frames.iter().any(|frame| frame["type"] == "ready"));
}

#[cfg(unix)]
#[test]
fn filesystem_inputs_with_symlinks_are_rejected_before_backend_execution() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("android-fs");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("build.prop"), b"ro.build.version.release=16\n").unwrap();
    let outside = temp.path().join("outside.db");
    fs::write(&outside, b"evidence").unwrap();
    symlink(&outside, input.join("escaped.db")).unwrap();
    let output_root = temp.path().join("output");
    fs::create_dir(&output_root).unwrap();

    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"symlink",
            "config":{"backendExecutable":backend,"outputDirectory":output_root}
        }),
        json!({"type":"input","input_id":"fs","staged_path":input}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| frame["code"] == "SYMLINK_INPUT"));
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    assert_eq!(fs::read_dir(&output_root).unwrap().count(), 0);
}

#[test]
fn in_flight_cancellation_kills_backend_and_removes_partial_report() {
    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("slow-android.zip");
    fs::write(&input, b"PKfixture").unwrap();
    let output_root = temp.path().join("output");
    fs::create_dir(&output_root).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-android-aleapp"))
        .env_remove("MARTYRDOM_ALEAPP")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.as_mut().unwrap();
    for message in [
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel",
            "config":{"backendExecutable":backend,"outputDirectory":output_root,"timeoutSeconds":20,"pollMillis":10}
        }),
        json!({"type":"input","input_id":"slow","staged_path":input}),
    ] {
        serde_json::to_writer(&mut *stdin, &message).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    stdin.flush().unwrap();

    let started = Instant::now();
    while fs::read_dir(&output_root).unwrap().next().is_none() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "backend did not start"
        );
        thread::sleep(Duration::from_millis(20));
    }
    for message in [json!({"type":"cancel"}), json!({"type":"finish"})] {
        serde_json::to_writer(&mut *stdin, &message).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    child.stdin.take();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(frames.iter().any(|frame| frame["code"] == "CANCELLED"));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(fs::read_dir(&output_root).unwrap().count(), 0);
}

#[test]
fn oversized_timeline_rows_are_skipped_before_json_allocation() {
    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("timelineoversize-android.zip");
    fs::write(&input, b"PKfixture").unwrap();
    let output_root = temp.path().join("output");
    fs::create_dir(&output_root).unwrap();
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"timeline-limit",
            "config":{
                "backendExecutable":backend,"outputDirectory":output_root,
                "maxTimelineRowBytes":1024,"timeoutSeconds":20,"pollMillis":10
            }
        }),
        json!({"type":"input","input_id":"timelineoversize","staged_path":input}),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|frame| frame["code"] == "TIMELINE_ROW_LIMIT")
    );
    assert!(!frames.iter().any(|frame| {
        frame["type"] == "artifact" && frame["artifact"]["type"] == "timeline.event"
    }));
    assert_eq!(frames.last().unwrap()["stats"]["timeline_rows"], 0);
}

#[test]
fn output_limit_kills_backend_and_removes_report() {
    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("huge-android.zip");
    fs::write(&input, b"PKfixture").unwrap();
    let output_root = temp.path().join("output");
    fs::create_dir(&output_root).unwrap();
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"limit",
            "config":{
                "backendExecutable":backend,"outputDirectory":output_root,
                "maxOutputBytes":1024,"timeoutSeconds":20,"pollMillis":10
            }
        }),
        json!({"type":"input","input_id":"huge","staged_path":input}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| frame["code"] == "OUTPUT_LIMIT"));
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    assert_eq!(fs::read_dir(&output_root).unwrap().count(), 0);
}

#[test]
fn manifest_is_valid_secret_free_and_declares_the_external_boundary() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../manifest.schema.json");
    let manifest: Value = serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
    let schema: Value = serde_json::from_slice(&fs::read(schema_path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors = validator
        .iter_errors(&manifest)
        .map(|error| error.to_string())
        .collect::<Vec<_>>();
    assert!(errors.is_empty(), "manifest errors: {errors:?}");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert!(manifest["license"].as_str().unwrap().contains("MIT"));
    let outputs = manifest["outputs"].as_array().unwrap();
    for expected in ["mobile.message", "timeline.event", "report.aleapp"] {
        assert!(outputs.iter().any(|value| value == expected));
    }
    let manifest_text = serde_json::to_string(&manifest)
        .unwrap()
        .to_ascii_lowercase();
    assert!(!manifest_text.contains("password"));
    assert!(!manifest_text.contains("keychain"));
}
