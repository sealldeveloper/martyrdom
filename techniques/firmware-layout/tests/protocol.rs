use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-firmware-layout"))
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
fn emits_layout_artifacts_and_bounded_completion() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"firmware-run","config":{"maxScanBytes":1048576}}),
        json!({"type":"input","input_id":"flash-1","object_id":"file-9","staged_path":fixture("synthetic-firmware.bin"),"metadata":{"source_path":"/evidence/flash.bin"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["plugin_version"], env!("CARGO_PKG_VERSION"));
    let artifacts: Vec<_> = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect();
    assert_eq!(artifacts.len(), 9);
    assert!(artifacts.iter().all(|frame| frame["input_id"] == "flash-1"));
    assert!(
        artifacts
            .iter()
            .all(|frame| frame["artifact"]["sensitivity"] == "normal")
    );
    assert!(
        artifacts
            .iter()
            .all(|frame| frame["artifact"]["provenance"]["source"] == "/evidence/flash.bin")
    );
    assert!(!frames.iter().any(|frame| frame["type"] == "derived_file"));
    let complete = frames.last().unwrap();
    assert_eq!(complete["type"], "complete");
    assert_eq!(complete["stats"]["artifacts"], 9);
    assert_eq!(complete["stats"]["scan_complete"], true);
}

#[test]
fn invalid_bounds_fail_before_ready() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":{"maxScanBytes":3}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(frames[0]["recoverable"], false);
}

#[test]
fn cancel_before_input_returns_cancelled_completion() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"cancelled","staged_path":fixture("synthetic-firmware.bin"),"metadata":{}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|frame| frame["type"] == "error" && frame["code"] == "CANCELLED")
    );
    assert_eq!(frames.last().unwrap()["stats"]["cancelled"], true);
}
