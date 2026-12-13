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
    let target = directory.join("fake-photorec");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/fake_photorec.py"),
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

fn slow_backend(directory: &Path) -> PathBuf {
    let target = directory.join("slow-photorec");
    fs::write(
        &target,
        r#"#!/usr/bin/python3
import pathlib, sys, time
if "/version" in sys.argv:
    print("PhotoRec 7.2-slow-fixture")
    raise SystemExit(0)
out = pathlib.Path(sys.argv[sys.argv.index("/d") + 1] + ".1")
out.mkdir()
(out / "partial.jpg").write_bytes(b"partial")
time.sleep(30)
"#,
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-photorec-carver"))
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
fn fake_backend_emits_controlled_file_and_exact_byte_run_provenance() {
    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("Unalloc_1_0_32.unalloc");
    let original = b"12345678abcdefghijklmnopABCDEFGH";
    fs::write(&input, original).unwrap();
    let output_root = temp.path().join("controlled-output");
    fs::create_dir(&output_root).unwrap();

    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"carve-run",
            "config":{
                "backendExecutable":backend,
                "outputDirectory":output_root,
                "minFreeBytes":0,
                "maxRecoveredBytes":1048576,
                "maxRecoveredFiles":100,
                "timeoutSeconds":10,
                "fileTypeFilter":{"mode":"include","types":["jpg"]}
            }
        }),
        json!({
            "type":"input","input_id":"range-1","object_id":42,
            "staged_path":input,"companions":[],
            "metadata":{
                "source_path":"disk0/$Unalloc/Unalloc_1_0_32",
                "allocation_status":"unallocated",
                "source_offset":4096,
                "source_length":original.len()
            }
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["native_available"], true);
    assert_eq!(frames[0]["capabilities"]["writes_evidence"], false);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "file.carved");
    assert_eq!(artifact["artifact"]["attributes"]["name"], "f0000000.jpg");
    assert_eq!(
        artifact["artifact"]["provenance"]["source"],
        "disk0/$Unalloc/Unalloc_1_0_32"
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["source_range_offset"],
        4096
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["byte_runs"][0]["file_offset"],
        0
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["byte_runs"][0]["source_offset"],
        4104
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["byte_runs"][0]["length"],
        16
    );
    assert!(
        artifact["artifact"]["provenance"]["backend_sha256"]
            .as_str()
            .unwrap()
            .len()
            == 64
    );

    let derived = frames
        .iter()
        .find(|frame| frame["type"] == "derived_file")
        .unwrap();
    assert_eq!(derived["relationship"], "carved_from_unallocated");
    assert_eq!(derived["source_offset"], 4104);
    assert_eq!(derived["source_length"], 16);
    let derived_path = Path::new(derived["path"].as_str().unwrap());
    assert!(derived_path.starts_with(&output_root));
    assert_eq!(fs::read(derived_path).unwrap(), &original[8..24]);
    assert_eq!(
        fs::read(&input).unwrap(),
        original,
        "staged evidence was modified"
    );

    let complete = frames.last().unwrap();
    assert_eq!(complete["type"], "complete");
    assert_eq!(complete["stats"]["artifacts"], 1);
    assert_eq!(complete["stats"]["derived_files"], 1);
    assert_eq!(complete["stats"]["recovered_bytes"], 16);
}

#[test]
fn allocated_or_ambiguous_input_is_rejected_before_backend_execution() {
    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("ordinary.bin");
    fs::write(&input, b"12345678abcdefghijklmnop").unwrap();
    let output_root = temp.path().join("controlled-output");
    fs::create_dir(&output_root).unwrap();
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"reject",
            "config":{"backendExecutable":backend,"outputDirectory":output_root,"minFreeBytes":0}
        }),
        json!({
            "type":"input","input_id":"allocated","staged_path":input,
            "metadata":{"source_path":"disk0/file.bin","source_offset":0,"source_length":24}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames.iter().any(|frame| {
            frame["type"] == "error" && frame["code"] == "INVALID_UNALLOCATED_RANGE"
        })
    );
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    assert_eq!(fs::read_dir(&output_root).unwrap().count(), 0);
}

#[test]
fn cancellation_before_input_creates_no_output() {
    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("Unalloc.bin");
    fs::write(&input, b"12345678abcdefghijklmnop").unwrap();
    let output_root = temp.path().join("controlled-output");
    fs::create_dir(&output_root).unwrap();
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel",
            "config":{"backendExecutable":backend,"outputDirectory":output_root,"minFreeBytes":0}
        }),
        json!({"type":"cancel"}),
        json!({
            "type":"input","input_id":"cancelled","staged_path":input,
            "metadata":{
                "source_path":"disk0/$Unalloc/range","allocation_status":"unallocated",
                "source_offset":0,"source_length":24
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| frame["code"] == "CANCELLED"));
    assert!(!frames.iter().any(|frame| frame["type"] == "derived_file"));
    assert_eq!(fs::read_dir(&output_root).unwrap().count(), 0);
}

#[test]
fn in_flight_cancellation_kills_backend_and_removes_partial_output() {
    let temp = tempdir().unwrap();
    let backend = slow_backend(temp.path());
    let input = temp.path().join("Unalloc.bin");
    fs::write(&input, b"12345678abcdefghijklmnop").unwrap();
    let output_root = temp.path().join("controlled-output");
    fs::create_dir(&output_root).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-photorec-carver"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.as_mut().unwrap();
    for message in [
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel-live",
            "config":{
                "backendExecutable":backend,"outputDirectory":output_root,
                "minFreeBytes":0,"timeoutSeconds":20
            }
        }),
        json!({
            "type":"input","input_id":"cancelled-live","staged_path":input,
            "metadata":{
                "source_path":"disk0/$Unalloc/range","allocation_status":"unallocated",
                "source_offset":0,"source_length":24
            }
        }),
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
        thread::sleep(Duration::from_millis(25));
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
fn recovered_byte_limit_fails_closed_and_removes_partial_output() {
    let temp = tempdir().unwrap();
    let backend = fake_backend(temp.path());
    let input = temp.path().join("Unalloc.bin");
    fs::write(&input, b"12345678abcdefghijklmnop").unwrap();
    let output_root = temp.path().join("controlled-output");
    fs::create_dir(&output_root).unwrap();
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"limit",
            "config":{
                "backendExecutable":backend,"outputDirectory":output_root,
                "minFreeBytes":0,"maxRecoveredBytes":8
            }
        }),
        json!({
            "type":"input","input_id":"limited","staged_path":input,
            "metadata":{
                "source_path":"disk0/$Unalloc/range","is_unallocated":true,
                "source_offset":0,"source_length":24
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|frame| frame["code"] == "RECOVERED_OUTPUT_LIMIT")
    );
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    assert_eq!(fs::read_dir(&output_root).unwrap().count(), 0);
}

#[test]
fn manifest_is_conservative_and_declares_external_license_boundary() {
    let manifest: Value = serde_json::from_slice(
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["outputs"], json!(["file.carved"]));
    assert_eq!(manifest["network"], false);
    assert!(
        manifest["license"]
            .as_str()
            .unwrap()
            .contains("GPL-2.0-or-later")
    );
    for selector in manifest["selectors"].as_array().unwrap() {
        assert_eq!(selector["caseSensitive"], false);
        assert!(
            selector
                .get("maximumBytes")
                .and_then(Value::as_u64)
                .is_some()
        );
        assert!(selector.get("pathContains").is_none());
    }
}
