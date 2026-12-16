use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-linux-journal"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            writeln!(stdin, "{}", serde_json::to_string(message).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn invalid_config_is_rejected_before_ready() {
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{"maxRecords":0}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
}

#[test]
fn invalid_magic_fails_closed_after_capability_probe() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/not-a-journal");
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"bad","staged_path":path,"metadata":{"source_path":"/var/log/journal/x/system.journal"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert!(
        frames
            .iter()
            .any(|frame| frame["type"] == "error" && frame["code"] == "UNSUPPORTED_INPUT")
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame["type"] == "complete" && frame["input_id"] == "bad")
    );
}
