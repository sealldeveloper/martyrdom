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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-vm-extractor"))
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
        .map(|line| serde_json::from_str(line).expect("stdout must be JSONL only"))
        .collect()
}

#[test]
fn speaks_protocol_and_emits_read_only_candidates() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}),
        json!({
            "type":"input",
            "input_id":"vm-1",
            "object_id":"file-9",
            "staged_path":fixture("descriptor.vmdk"),
            "companions":[],
            "metadata":{"source_path":"VMs/descriptor.vmdk"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.first().unwrap()["type"], "ready");
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "artifact"
            && frame["artifact"]["type"] == "vm.disk"
            && frame["artifact"]["attributes"]["signature_valid"] == true
    }));
    let candidate = frames
        .iter()
        .find(|frame| {
            frame["type"] == "artifact" && frame["artifact"]["type"] == "vm.data_source_candidate"
        })
        .unwrap();
    assert_eq!(candidate["artifact"]["attributes"]["mounted"], false);
    assert_eq!(candidate["artifact"]["attributes"]["executed"], false);
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn cancel_before_input_is_recoverable_and_completes() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("lab.vmx"),
            "metadata":{"source_path":"lab.vmx"}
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
fn wrong_protocol_is_rejected() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"wrong/v1","run_id":"wrong","config":{}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[0]["recoverable"], false);
}
