use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
#[test]
fn speaks_jsonl_and_emits_declared_type() {
    let binary = env!("CARGO_BIN_EXE_martyrdom-android-activity");
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/package-usage.list");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin,"{}",json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"maxArtifacts":100}})).unwrap();
    writeln!(stdin,"{}",json!({"type":"input","input_id":"usage","staged_path":path,"metadata":{"source_path":"data/system/package-usage.list"}})).unwrap();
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
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "mobile.application_usage");
    assert_eq!(
        artifact["artifact"]["provenance"]["parser"],
        "org.martyrdom.android.activity"
    );
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "complete" && f["stats"]["artifacts"] == 1)
    );
}
