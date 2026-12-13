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

fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-linux-system"))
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
fn protocol_emits_artifacts_progress_and_complete() {
    let frames = run(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"linux-1","config":{"progressInterval":1}}),
        json!({"type":"input","input_id":"service","object_id":"object-1","staged_path":fixture("fixture.service"),"metadata":{"basename":"fixture.service","source_path":"/etc/systemd/system/fixture.service"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "os.service")
        .unwrap();
    assert_eq!(
        artifact["artifact"]["provenance"]["sourceObjectId"],
        "object-1"
    );
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn protocol_rejects_invalid_config_and_honors_cancel() {
    let invalid = run(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"bad","config":{"maxArtifacts":0}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["code"], "INVALID_CONFIG");

    let cancelled = run(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"input","input_id":"os","staged_path":fixture("os-release"),"metadata":{"basename":"os-release","source_path":"/etc/os-release"}}),
        json!({"type":"cancel"}),
        json!({"type":"finish"}),
    ]);
    assert!(
        cancelled
            .iter()
            .any(|frame| frame["type"] == "error" && frame["code"] == "CANCELLED")
    );
}
