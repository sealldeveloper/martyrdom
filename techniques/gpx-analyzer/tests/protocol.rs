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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-gpx-analyzer"))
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
fn speaks_jsonl_and_emits_autopsy_equivalent_gpx_result_groups() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}),
        json!({
            "type":"input",
            "input_id":"gpx-1",
            "object_id":"file-42",
            "staged_path":fixture("sample-1.1.gpx"),
            "metadata":{"source_path":"Users/alice/GPS/activity.gpx"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.first().unwrap()["type"], "ready");
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    for artifact_type in ["gps.bookmark", "gps.route", "gps.track", "geo.location"] {
        assert!(
            frames.iter().any(|frame| {
                frame["type"] == "artifact" && frame["artifact"]["type"] == artifact_type
            }),
            "missing {artifact_type}"
        );
    }
    assert_eq!(frames.last().unwrap()["type"], "complete");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 9);
    let serialized = serde_json::to_string(&frames).unwrap();
    assert!(!serialized.contains("file:///etc/passwd"));
}

#[test]
fn cancellation_and_unsafe_xml_are_recoverable_input_errors() {
    let cancelled = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"cancelled","staged_path":fixture("sample-1.0.gpx")}),
        json!({"type":"finish"}),
    ]);
    assert!(cancelled.iter().any(|frame| {
        frame["type"] == "error" && frame["code"] == "CANCELLED" && frame["recoverable"] == true
    }));
    assert_eq!(cancelled.last().unwrap()["type"], "complete");

    let unsafe_frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"unsafe","config":{}}),
        json!({"type":"input","input_id":"unsafe","staged_path":fixture("malicious-doctype.gpx")}),
        json!({"type":"finish"}),
    ]);
    assert!(unsafe_frames.iter().any(|frame| {
        frame["type"] == "error" && frame["code"] == "UNSAFE_XML" && frame["recoverable"] == true
    }));
}

#[test]
fn invalid_start_configuration_is_rejected() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"bad-config",
            "config":{"maxXmlDepth":1}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(frames[0]["recoverable"], false);
}
