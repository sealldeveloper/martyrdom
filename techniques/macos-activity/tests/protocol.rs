use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[test]
fn protocol_emits_saved_state() {
    let binary = env!("CARGO_BIN_EXE_postmortem-macos-activity");
    let fixture = format!("{}/fixtures/saved-state.plist", env!("CARGO_MANIFEST_DIR"));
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
    writeln!(stdin,"{}",json!({"type":"input","input_id":"state","staged_path":fixture,"metadata":{"source_path":"/Users/a/Library/Saved Application State/com.apple.finder.savedState/windows.plist"}})).unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let frames: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|x| serde_json::from_str(x).unwrap())
        .collect();
    assert!(frames.iter().any(|x| x["type"] == "ready"));
    assert!(
        frames
            .iter()
            .any(|x| x["type"] == "artifact" && x["artifact"]["type"] == "os.application_state")
    );
    assert!(
        frames
            .iter()
            .any(|x| x["type"] == "complete" && x["stats"]["artifacts"] == 1)
    );
}
#[test]
fn invalid_config_fails_closed() {
    let binary = env!("CARGO_BIN_EXE_postmortem-macos-activity");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.as_mut().unwrap();
    writeln!(stdin,"{}",json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"test","config":{"maxRecords":0}})).unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("INVALID_CONFIG")
    );
}
