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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-hash-lookup"))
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
fn speaks_protocol_and_emits_typed_hash_and_hit_results() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"hash-1",
            "config":{
                "artifactBatchSize":2,
                "hashSets":[
                    {"path":fixture("known-good.txt"),"name":"Known fixtures","type":"known_good"},
                    {"path":fixture("notable-nsrl.csv"),"name":"Notable fixtures","type":"notable","format":"nsrl"}
                ]
            }
        }),
        json!({
            "type":"input",
            "input_id":"sample-1",
            "object_id":"file-123",
            "staged_path":fixture("sample.bin"),
            "companions":[],
            "metadata":{"source_path":"/evidence/Users/alice/sample.bin","size":21}
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames.first().unwrap()["type"], "ready");
    assert_eq!(frames.first().unwrap()["hash_sets"], 2);
    let hash = frames
        .iter()
        .find(|frame| frame["type"] == "artifact" && frame["artifact"]["type"] == "file.hash")
        .unwrap();
    assert_eq!(hash["artifact"]["category"], "data");
    assert_eq!(hash["artifact"]["attributes"]["known_status"], "notable");
    assert_eq!(
        hash["artifact"]["attributes"]["sha256"],
        "13385a55a3e758c2c3d85f0431fa1a2a40ec689a567173000a0a320dccd7db22"
    );
    let hits = frames
        .iter()
        .filter(|frame| {
            frame["type"] == "artifact" && frame["artifact"]["type"] == "analysis.hash_set_hit"
        })
        .collect::<Vec<_>>();
    assert_eq!(hits.len(), 2);
    assert!(
        hits.iter()
            .any(|frame| frame["artifact"]["attributes"]["notable"] == true)
    );
    assert!(frames.iter().any(|frame| {
        frame["type"] == "complete"
            && frame["input_id"] == "sample-1"
            && frame["stats"]["hash_set_hits"] == 2
    }));

    let encoded = serde_json::to_string(&frames).unwrap();
    assert!(!encoded.contains("SECRET_COMMENT_MUST_BE_OPT_IN"));
    assert!(!encoded.contains("PRIVATE_FIXTURE_NAME"));
    assert!(!encoded.contains("known-good.txt"));
    assert!(!encoded.contains("notable-nsrl.csv"));
}

#[test]
fn computes_hashes_without_configured_sets() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"hash-empty","config":{}}),
        json!({"type":"input","input_id":"sample","staged_path":fixture("sample.bin"),"metadata":{}}),
        json!({"type":"finish"}),
    ]);
    let hash = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(hash["artifact"]["attributes"]["known_status"], "unknown");
    assert_eq!(hash["artifact"]["attributes"]["hash_set_hit_count"], 0);
    assert_eq!(
        hash["artifact"]["attributes"]["source_path"],
        "input:sample"
    );
    assert!(
        !serde_json::to_string(hash)
            .unwrap()
            .contains("fixtures/sample.bin")
    );
}

#[test]
fn cancel_before_input_returns_cancelled_completion() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"hash-cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"cancelled","staged_path":fixture("sample.bin"),"metadata":{"source_path":"/sample.bin"}}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "complete"
            && frame["input_id"] == "cancelled"
            && frame["stats"]["cancelled"] == true
    }));
}

#[test]
fn invalid_start_never_becomes_ready() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"hash-invalid","config":{"algorithms":[]}}),
        json!({"type":"finish"}),
    ]);
    assert!(!frames.iter().any(|frame| frame["type"] == "ready"));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error"
            && frame["code"] == "INVALID_CONFIGURATION"
            && frame["recoverable"] == false
    }));
}
