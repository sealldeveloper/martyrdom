use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn fixture(path: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(path)
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-yara-analyzer"))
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
fn compiles_once_isolates_bad_rules_and_emits_offsets() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"yara-1",
            "config":{
                "ruleSets":[{
                    "name":"fixture-set",
                    "directories":[fixture("rules")]
                }],
                "scanTimeoutSeconds":5,
                "maxInputBytes":104857600,
                "maxMatchesPerPattern":8
            }
        }),
        json!({
            "type":"input",
            "input_id":"sample-1",
            "object_id":42,
            "staged_path":fixture("samples/match.txt"),
            "companions":[],
            "metadata":{
                "basename":"match.txt",
                "source_path":"/evidence/match.txt"
            }
        }),
        json!({"type":"finish"}),
    ]);

    let ready = frames.first().unwrap();
    assert_eq!(ready["type"], "ready");
    assert_eq!(ready["engine"], "YARA-X");
    assert_eq!(ready["network"], false);
    assert_eq!(ready["rule_summary"]["compiled_files"], 1);
    assert_eq!(ready["rule_summary"]["rejected_files"], 1);
    let diagnostics = ready["rule_summary"]["diagnostics"].as_array().unwrap();
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic["source"] == "fixture-set/detection.yar"
            && diagnostic["code"] == "RULE_COMPILE_WARNING"
    }));
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic["source"] == "fixture-set/invalid.yar"
            && diagnostic["code"] == "RULE_COMPILE_ERROR"
    }));

    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["input_id"], "sample-1");
    assert_eq!(artifact["artifact"]["type"], "analysis.yara_match");
    assert_eq!(
        artifact["artifact"]["attributes"]["rule"],
        "Postmortem_Demo"
    );
    assert_eq!(artifact["artifact"]["attributes"]["disposition"], "notable");
    assert_eq!(
        artifact["artifact"]["attributes"]["rule_set"],
        "fixture-set"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["rule_source"],
        "detection.yar"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["rule_source_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["source"],
        "/evidence/match.txt"
    );
    let offset = artifact["artifact"]["attributes"]["patterns"][0]["matches"][0]["offset"]
        .as_u64()
        .unwrap();
    assert!(offset > 0);

    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert_eq!(frames.last().unwrap()["type"], "complete");
    let encoded = serde_json::to_string(&frames).unwrap();
    assert!(!encoded.contains("POSTMORTEM_YARA_FIXTURE"));
    assert!(!encoded.contains("this fixture proves syntax-error isolation"));
}

#[test]
fn cancellation_prevents_artifact_emission() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"yara-cancel",
            "config":{"ruleFiles":[fixture("rules/detection.yar")]}
        }),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("samples/match.txt"),
            "metadata":{"source_path":"/evidence/match.txt"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
}

#[test]
fn refuses_to_scan_without_configured_rules() {
    let frames = run_protocol(&[
        json!({
            "type":"start",
            "protocol":"postmortem.plugin/v1",
            "run_id":"yara-empty",
            "config":{}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "CONFIG_ERROR");
    assert_eq!(frames[0]["recoverable"], false);
}
