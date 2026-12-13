use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use tempfile::NamedTempFile;

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-keyword-search"))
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
fn speaks_protocol_and_emits_keyword_hit_frames() {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(b"Contact analyst@example.test or use CASE-2048.")
        .unwrap();
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"keyword-1",
            "config":{
                "builtInLists":["email_addresses"],
                "keywordLists":[{
                    "id":"case-ids",
                    "name":"Case identifiers",
                    "keywords":[{"value":"CASE-[0-9]+","matchType":"regex"}]
                }]
            }
        }),
        json!({
            "type":"input",
            "input_id":"text-1",
            "object_id":"file-1",
            "staged_path":file.path(),
            "metadata":{
                "source_path":"/evidence/notes/contact.txt",
                "basename":"contact.txt"
            }
        }),
        json!({"type":"finish"}),
    ]);

    let ready = frames.first().unwrap();
    assert_eq!(ready["type"], "ready");
    assert_eq!(ready["keyword_lists"], 2);
    assert_eq!(ready["expressions"], 2);
    assert_eq!(ready["search_plan_sha256"].as_str().unwrap().len(), 64);
    let hits = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(hits.len(), 2);
    assert!(
        hits.iter()
            .all(|frame| frame["artifact"]["type"] == "analysis.keyword_hit")
    );
    assert!(
        hits.iter()
            .any(|frame| frame["artifact"]["attributes"]["matched_text"] == "analyst@example.test")
    );
    assert!(
        hits.iter()
            .any(|frame| frame["artifact"]["attributes"]["matched_text"] == "CASE-2048")
    );
    assert!(frames.iter().any(|frame| {
        frame["type"] == "complete" && frame["input_id"] == "text-1" && frame["stats"]["hits"] == 2
    }));
    let encoded = serde_json::to_string(&frames).unwrap();
    assert!(!encoded.contains(file.path().to_string_lossy().as_ref()));
}

#[test]
fn invalid_configuration_never_becomes_ready() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"keyword-bad",
            "config":{
                "keywordLists":[{
                    "name":"bad",
                    "keywords":[{"value":".*","matchType":"regex"}]
                }]
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(!frames.iter().any(|frame| frame["type"] == "ready"));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error"
            && frame["code"] == "INVALID_CONFIGURATION"
            && frame["recoverable"] == false
    }));
}

#[test]
fn input_before_start_is_rejected() {
    let frames = run_protocol(&[
        json!({
            "type":"input",
            "input_id":"early",
            "staged_path":"/not/read",
            "metadata":{}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error"
            && frame["input_id"] == "early"
            && frame["code"] == "PROTOCOL_ERROR"
    }));
}
