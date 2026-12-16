use serde_json::{Value, json};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

#[test]
fn jsonl_protocol_emits_bounded_metadata_and_no_document_payload() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample.docm");
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-document-metadata"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for frame in [
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"document-test","config":{"maxArtifacts":20}}),
        json!({"type":"input","input_id":"document-1","object_id":"file-1","staged_path":fixture,"companions":[],"metadata":{"source_path":"Evidence/Documents/Sample.docm"}}),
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
    let metadata = frames
        .iter()
        .find(|frame| {
            frame["type"] == "artifact" && frame["artifact"]["type"] == "document.metadata"
        })
        .unwrap();
    assert_eq!(
        metadata["artifact"]["provenance"]["source"],
        "Evidence/Documents/Sample.docm"
    );
    assert_eq!(metadata["artifact"]["sensitivity"], "private");
    assert!(frames.iter().any(|frame| frame["type"] == "artifact"
        && frame["artifact"]["type"] == "document.external_reference"));
    let complete = frames
        .iter()
        .find(|frame| frame["type"] == "complete")
        .unwrap();
    assert_eq!(complete["stats"]["metadata_artifacts"], 1);
    assert_eq!(complete["stats"]["external_references"], 1);
    assert!(!stdout.contains("not-real-macro"));
    assert!(!stdout.contains("not-real-ole"));
    assert!(!stdout.contains("word/document.xml\"") || !stdout.contains("<w:document"));
}
