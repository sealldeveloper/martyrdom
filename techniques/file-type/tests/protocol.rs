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
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-file-type"))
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
fn emits_typed_result_and_completion_over_protocol() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"type-1","config":{"maxReadBytes":65536}}),
        json!({
            "type":"input",
            "input_id":"pdf-1",
            "object_id":"file-42",
            "staged_path":fixture("disguised.bin"),
            "metadata":{
                "source_path":"/evidence/invoice.exe",
                "basename":"invoice.exe",
                "mime_type":"application/x-dosexec"
            }
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames.first().unwrap()["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["input_id"], "pdf-1");
    assert_eq!(artifact["artifact"]["type"], "file.type");
    assert_eq!(
        artifact["artifact"]["attributes"]["mime_type"],
        "application/pdf"
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["signatureId"],
        "document.pdf"
    );
    assert_eq!(frames.last().unwrap()["type"], "complete");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1);
    assert_eq!(
        frames.last().unwrap(),
        &json!({
            "type": "complete", "input_id": "pdf-1",
            "stats": {
                "artifacts": 1, "warnings": 0,
                "bytes_read": fixture("disguised.bin").metadata().unwrap().len(),
                "detected_types": {"application/pdf": 1}
            }
        })
    );
}

#[test]
fn malformed_custom_rules_fail_before_ready() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"martyrdom.plugin/v1",
            "run_id":"bad-config",
            "config":{"customSignatures":[{
                "id":"bad rule",
                "mimeType":"not-a-mime",
                "description":"bad",
                "patterns":[{"offset":0,"ascii":"X"}]
            }]}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(frames[0]["recoverable"], false);
}

#[test]
fn cancel_before_input_returns_cancelled_completion() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("unknown.bin"),
            "metadata":{}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
    assert_eq!(frames.last().unwrap()["type"], "complete");
    assert_eq!(frames.last().unwrap()["stats"]["cancelled"], true);
}
