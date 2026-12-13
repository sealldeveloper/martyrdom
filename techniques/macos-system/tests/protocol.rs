use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[test]
fn jsonl_protocol_emits_ready_artifact_progress_and_complete() {
    let binary = env!("CARGO_BIN_EXE_postmortem-macos-system");
    let fixture = format!(
        "{}/fixtures/SystemVersion.plist",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.as_mut().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"test","config":{}})
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type":"input","input_id":"system","object_id":"7","staged_path":fixture,"metadata":{"source_path":"/System/Library/CoreServices/SystemVersion.plist"}})).unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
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
    assert_eq!(frames[0]["type"], "ready");
    assert!(
        frames
            .iter()
            .any(|v| v["type"] == "artifact" && v["artifact"]["type"] == "os.system_info")
    );
    assert!(frames.iter().any(|v| v["type"] == "progress"));
    assert!(
        frames
            .iter()
            .any(|v| v["type"] == "complete" && v["stats"]["artifacts"] == 1)
    );
}

#[test]
fn invalid_config_fails_closed() {
    let binary = env!("CARGO_BIN_EXE_postmortem-macos-system");
    let output = Command::new(binary).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().and_then(|mut child| {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(stdin, "{}", json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"test","config":{"maxArtifacts":0}})).unwrap();
        writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
        child.wait_with_output()
    }).unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("INVALID_CONFIG"));
}
