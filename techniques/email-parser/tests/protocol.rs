use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[test]
fn jsonl_protocol_streams_normalized_email_without_payload_leakage() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.eml");
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-email-parser"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"protocol-test",
            "config":{"maxArtifacts":100,"maxBodyChars":4096}
        }),
        json!({
            "type":"input",
            "input_id":"email-1",
            "object_id":"file-1",
            "staged_path":fixture,
            "companions":[],
            "metadata":{"source_path":"Evidence/Mail/Sample.EML"}
        }),
        json!({"type":"finish"}),
    ] {
        serde_json::to_writer(&mut stdin, &frame).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(frames[0]["type"], "ready");
    assert!(frames.iter().any(|frame| {
        frame["type"] == "artifact"
            && frame["artifact"]["type"] == "email.message"
            && frame["artifact"]["provenance"]["source"] == "Evidence/Mail/Sample.EML"
    }));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "artifact" && frame["artifact"]["type"] == "email.attachment"
    }));
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["messages"], 1);
    assert_eq!(complete["stats"]["attachments"], 1);
    assert!(!stdout.contains("SECRET-DKIM-VALUE"));
    assert!(!stdout.contains("SECRET-AUTH-VALUE"));
    assert!(!stdout.contains("AAECA3NlY3JldC1iaW5hcnk"));
}
