use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-shell"))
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
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn speaks_protocol_and_preserves_source_object() {
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"shell-1","config":{"progressInterval":1}}),
        json!({"type":"input","input_id":"lnk-1","object_id":"object-7","staged_path":fixture("sample.lnk"),"metadata":{"basename":"sample.lnk","source_path":"C:/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/sample.lnk"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["provenance"]["sourceObjectId"],
        "object-7"
    );
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn invalid_config_and_cancel_are_structured() {
    let invalid = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":{"maxStreams":0}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["code"], "INVALID_CONFIG");
    let cancelled = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"lnk","staged_path":fixture("sample.lnk"),"metadata":{"basename":"sample.lnk"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        cancelled
            .iter()
            .any(|frame| frame["type"] == "error" && frame["code"] == "CANCELLED")
    );
}
