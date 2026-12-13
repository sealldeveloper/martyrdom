use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-picture-analyzer"))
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
fn speaks_jsonl_and_emits_typed_media_and_location_artifacts() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}),
        json!({
            "type":"input",
            "input_id":"picture-1",
            "object_id":"file-42",
            "staged_path":fixture("sample.jpg"),
            "metadata":{"source_path":"Users/alice/Pictures/harbour.jpg"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.first().unwrap()["type"], "ready");
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "artifact" && frame["artifact"]["type"] == "media.image.metadata"
    }));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "artifact" && frame["artifact"]["type"] == "geo.location"
    }));
    assert_eq!(frames.last().unwrap()["type"], "complete");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 2);
}

#[test]
fn cancel_before_input_is_recoverable_and_completes_input() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("sample.jpg"),
            "metadata":{"source_path":"sample.jpg"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error"
            && frame["input_id"] == "cancelled"
            && frame["code"] == "CANCELLED"
            && frame["recoverable"] == true
    }));
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn invalid_start_configuration_is_rejected() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"bad-config",
            "config":{"maxInputBytes":0}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(frames[0]["recoverable"], false);
}
