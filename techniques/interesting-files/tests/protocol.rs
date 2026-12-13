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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-interesting-files"))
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
fn loads_versioned_rules_and_emits_provenanced_analysis_result() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"interesting-1",
            "config":{
                "evaluationTime":"2026-01-10T00:00:00Z",
                "ruleBatchSize":1,
                "ruleSetPaths":[fixture("official-like-rules.v1.json")]
            }
        }),
        json!({
            "type":"input",
            "input_id":"archive-1",
            "object_id":"file-123",
            "staged_path":fixture("sample.bin"),
            "companions":[],
            "metadata":{
                "source_path":"C:/Users/alice/Downloads/archive.zip",
                "name":"archive.zip",
                "size":20,
                "modifiedAt":"2026-01-09T00:00:00Z",
                "mime_type":"application/zip",
                "known_status":"unknown"
            }
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["rule_sets"], 1);
    assert_eq!(frames[0]["rules"], 2);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "progress"
            && frame["input_id"] == "archive-1"
            && frame["completed"] == 1
            && frame["total"] == 1
    }));
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "analysis.interesting_file");
    assert_eq!(artifact["artifact"]["category"], "analysis");
    assert_eq!(artifact["artifact"]["attributes"]["score"], 75);
    assert_eq!(
        artifact["artifact"]["attributes"]["score_class"],
        "likely_notable"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["matched_rule_ids"][0],
        "archive-in-downloads"
    );
    assert_eq!(artifact["artifact"]["provenance"]["ruleSource"], "file");
    assert_eq!(
        artifact["artifact"]["provenance"]["ruleSetSha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(frames.iter().any(|frame| {
        frame["type"] == "complete"
            && frame["input_id"] == "archive-1"
            && frame["stats"]["artifacts"] == 1
    }));

    let encoded = serde_json::to_string(&frames).unwrap();
    assert!(!encoded.contains("official-like-rules.v1.json"));
    assert!(!encoded.contains(&fixture("sample.bin").display().to_string()));
}

#[test]
fn known_good_file_is_skipped_when_rule_set_requests_it() {
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"known",
            "config":{"ruleSetPaths":[fixture("official-like-rules.v1.json")]}
        }),
        json!({
            "type":"input","input_id":"known-file","staged_path":fixture("sample.bin"),
            "metadata":{
                "source_path":"/Users/alice/Downloads/archive.zip",
                "mime_type":"application/zip",
                "known_status":"known"
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "complete" && frame["stats"]["skipped_known_rule_sets"] == 1
    }));
}

#[test]
fn cancel_before_input_returns_cancelled_completion() {
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"cancel",
            "config":{"ruleSetPaths":[fixture("official-like-rules.v1.json")]}
        }),
        json!({"type":"cancel"}),
        json!({
            "type":"input","input_id":"cancelled","staged_path":fixture("sample.bin"),
            "metadata":{"source_path":"/Users/alice/Downloads/archive.zip"}
        }),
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
fn invalid_rule_set_never_becomes_ready() {
    let frames = run_protocol(&[
        json!({
            "type":"start","protocol":"postmortem.plugin/v1","run_id":"invalid",
            "config":{"ruleSets":[{
                "schema":"postmortem.interesting-files/v1","id":"bad","name":"Bad","version":"1",
                "rules":[{"id":"bad-regex","effect":"include","conditions":[
                    {"field":"name","operator":"regex","value":"(?=secret)secret"}
                ]}]
            }]}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(!frames.iter().any(|frame| frame["type"] == "ready"));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error"
            && frame["code"] == "INVALID_RULE_SET"
            && frame["recoverable"] == false
    }));
}
