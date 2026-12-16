use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[test]
fn protocol_emits_ready_artifact_progress_complete() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-search-index");
    let fixture = format!("{}/fixtures/Windows.db", env!("CARGO_MANIFEST_DIR"));
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.as_mut().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}})
    )
    .unwrap();
    writeln!(stdin,"{}",json!({"type":"input","input_id":"search","object_id":"7","staged_path":fixture,"metadata":{"source_path":"/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db"}})).unwrap();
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
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "ready");
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "artifact" && f["artifact"]["type"] == "os.search_index_item")
    );
    assert!(frames.iter().any(|f| f["type"] == "progress"));
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "complete" && f["stats"]["artifacts"] == 1)
    );
}
#[test]
fn invalid_config_fails_closed() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-windows-search-index");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.as_mut().unwrap();
    writeln!(stdin,"{}",json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"maxArtifacts":0}})).unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("INVALID_CONFIG")
    );
}
