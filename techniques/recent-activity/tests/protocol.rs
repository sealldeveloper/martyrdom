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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-recent-activity"))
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
        .map(|line| serde_json::from_str(line).expect("stdout is JSONL"))
        .collect()
}

#[test]
fn speaks_plugin_protocol_and_preserves_provenance() {
    let frames = run(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"recent-1","config":{"progressInterval":1}}),
        json!({"type":"input","input_id":"xbel-1","object_id":"file-42","staged_path":fixture("recently-used.xbel"),"metadata":{"basename":"recently-used.xbel","source_path":"/home/alice/.local/share/recently-used.xbel"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2);
    assert_eq!(
        artifacts[0]["artifact"]["provenance"]["sourceObjectId"],
        "file-42"
    );
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn invalid_configuration_and_cancellation_are_reported() {
    let invalid = run(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"bad","config":{"maxXmlDepth":1}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["code"], "INVALID_CONFIG");
    assert_eq!(invalid[0]["recoverable"], false);

    let cancelled = run(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"cancelled","staged_path":fixture("os-release"),"metadata":{"basename":"os-release","source_path":"/etc/os-release"}}),
        json!({"type":"finish"}),
    ]);
    assert!(cancelled.iter().any(|frame| frame["type"] == "error"
        && frame["code"] == "CANCELLED"
        && frame["recoverable"] == true));
}
