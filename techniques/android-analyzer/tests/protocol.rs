use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use tempfile::TempDir;

#[test]
fn speaks_jsonl_and_emits_typed_android_artifacts() {
    let temp = TempDir::new().unwrap();
    let path = temp.path().join("packages.list");
    std::fs::write(
        &path,
        "com.example 10123 0 /data/user/0/com.example default 3003\n",
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_postmortem-android-analyzer");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin,"{}",json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"test","config":{"maxArtifacts":100}})).unwrap();
    writeln!(stdin,"{}",json!({"type":"input","input_id":"packages","staged_path":path,"metadata":{"source_path":"data/system/packages.list"}})).unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let frames = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "software.package");
    assert_eq!(
        artifact["artifact"]["provenance"]["parser"],
        "org.postmortem.android.core"
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame["type"] == "complete" && frame["stats"]["artifacts"] == 1)
    );
}

#[test]
fn rejects_inputs_before_start() {
    let binary = env!("CARGO_BIN_EXE_postmortem-android-analyzer");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"type":"input","input_id":"x","staged_path":"/nonexistent"})
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let frames = String::from_utf8(output.stdout).unwrap();
    assert!(frames.contains("PROTOCOL_ERROR"));
}
