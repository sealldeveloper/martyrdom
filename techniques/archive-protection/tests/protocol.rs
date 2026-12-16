use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn run(lines: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-archive-protection"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for line in lines {
            writeln!(stdin, "{}", line).unwrap();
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
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
        .display()
        .to_string()
}
#[test]
fn protocol_emits_one_bounded_artifact_and_complete() {
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{}}),
        json!({"type":"input","input_id":"a","object_id":42,"staged_path":fixture("encrypted-aes.zip"),"metadata":{"source_path":"/evidence/secret.zip"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames.iter().find(|v| v["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "analysis.archive_protection");
    assert_eq!(artifact["artifact"]["attributes"]["status"], "encrypted");
    assert_eq!(
        artifact["artifact"]["provenance"]["source"],
        "/evidence/secret.zip"
    );
    assert_eq!(frames.last().unwrap()["type"], "complete");
}
#[test]
fn invalid_protocol_is_rejected_and_valid_run_still_emits_one_artifact() {
    let frames = run(&[
        json!({"type":"start","protocol":"bad","run_id":"r","config":{}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{}}),
        json!({"type":"input","input_id":"a","staged_path":fixture("plain.zip"),"metadata":{}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.iter().filter(|v| v["type"] == "artifact").count(), 1);
}
