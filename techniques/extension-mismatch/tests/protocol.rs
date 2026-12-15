use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-extension-mismatch"))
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
fn emits_likely_notable_mismatch_from_file_type_metadata() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"mismatch-1","config":{}}),
        json!({
            "type":"input",
            "input_id":"invoice",
            "object_id":"file-42",
            "staged_path":fixture("disguised.exe"),
            "metadata":{
                "source_path":"/evidence/Documents/invoice.exe",
                "file_type":{
                    "mime_type":"application/pdf",
                    "confidence_score":100,
                    "signature_id":"document.pdf",
                    "byte_ranges":[{"offset":0,"length":5}],
                    "bytes_examined":52
                }
            }
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames.first().unwrap()["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["input_id"], "invoice");
    assert_eq!(artifact["artifact"]["type"], "analysis.extension_mismatch");
    assert_eq!(artifact["artifact"]["category"], "analysis");
    assert_eq!(artifact["artifact"]["attributes"]["extension"], "exe");
    assert_eq!(
        artifact["artifact"]["attributes"]["detected_mime_type"],
        "application/pdf"
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["mappingDatabase"],
        "martyrdom-extension-map"
    );
    assert_eq!(frames.last().unwrap()["type"], "complete");
    assert_eq!(
        frames.last().unwrap(),
        &json!({
            "input_id": "invoice", "type": "complete",
            "stats": {
                "artifacts": 1, "bytes_read": 0, "checked": 1,
                "detected_types": {"application/pdf": 1}, "matched": 0, "mismatched": 1,
                "skipped_ambiguous": 0, "skipped_deleted": 0, "skipped_extensionless": 0,
                "skipped_known": 0, "skipped_low_confidence": 0, "skipped_scope": 0,
                "skipped_unsupported_mime": 0, "warnings": 0
            }
        })
    );

    let serialized = serde_json::to_string(&frames).unwrap();
    assert!(!serialized.contains("/Type /Catalog"));
}

#[test]
fn local_detection_suppresses_polyglot_verdict_by_default() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"polyglot","config":{}}),
        json!({
            "type":"input",
            "input_id":"polyglot",
            "staged_path":fixture("polyglot.exe"),
            "metadata":{"source_path":"/evidence/polyglot.exe"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    assert_eq!(frames.last().unwrap()["stats"]["skipped_ambiguous"], 1);
}

#[test]
fn invalid_custom_mapping_fails_before_ready() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"bad-config",
            "config":{"customMappings":[{"mimeType":"application/pdf","extensions":["../exe"]}]}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(frames[0]["recoverable"], false);
}

#[test]
fn wrong_protocol_never_sends_ready() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"wrong/v1","run_id":"wrong","config":{}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[0]["recoverable"], false);
}

#[test]
fn cancellation_returns_recoverable_error_and_completion() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("disguised.exe"),
            "metadata":{"source_path":"/evidence/invoice.exe"}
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
    assert_eq!(frames.last().unwrap()["stats"]["cancelled"], true);
}
