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

fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-defender"))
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
        .map(|line| serde_json::from_str(line).expect("stdout JSONL"))
        .collect()
}

#[test]
fn protocol_emits_ready_artifacts_progress_and_complete() {
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"fixture","config":{}}),
        json!({"type":"input","input_id":"log","object_id":"object-1","staged_path":fixture("MPLog-20250102-030405.log"),"metadata":{"source_path":"C:/ProgramData/Microsoft/Windows Defender/Support/MPLog-20250102-030405.log"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert!(frames.iter().any(|frame| frame["type"] == "artifact"));
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert!(
        frames.iter().any(|frame| frame["type"] == "complete"
            && frame["stats"]["artifacts"].as_u64().unwrap() > 0)
    );
}

#[test]
fn invalid_config_and_wrong_path_return_structured_errors() {
    let invalid = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":{"maxRecords":0}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["code"], "INVALID_CONFIG");

    let unsupported = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad-path","config":{}}),
        json!({"type":"input","input_id":"log","staged_path":fixture("MPLog-20250102-030405.log"),"metadata":{"source_path":"C:/Temp/MPLog-20250102-030405.log"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        unsupported
            .iter()
            .any(|frame| frame["type"] == "error" && frame["code"] == "UNSUPPORTED_INPUT")
    );
    assert!(unsupported.iter().any(|frame| frame["type"] == "complete"));
}
