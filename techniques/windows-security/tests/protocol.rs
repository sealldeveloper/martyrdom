use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn run(messages: &[Value]) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-security"))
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
    let raw = String::from_utf8(output.stdout).unwrap();
    let frames = raw
        .lines()
        .map(|line| serde_json::from_str(line).expect("stdout JSONL"))
        .collect();
    (frames, raw)
}

#[test]
fn parses_audit_policy_csv_with_neutral_data_artifacts() {
    let (frames, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"audit","config":{}}),
        json!({"type":"input","input_id":"audit","object_id":"fixture-audit","staged_path":fixture("Audit.csv"),"metadata":{"basename":"Audit.csv","source_path":"/Windows/System32/GroupPolicy/Machine/Microsoft/Windows NT/Audit/Audit.csv"}}),
        json!({"type":"finish"}),
    ]);
    let artifacts = frames
        .iter()
        .filter(|frame| frame["type"] == "artifact")
        .collect::<Vec<_>>();
    assert_eq!(artifacts.len(), 2);
    assert!(
        artifacts
            .iter()
            .all(|frame| frame["artifact"]["type"] == "os.audit_policy")
    );
    assert!(
        artifacts
            .iter()
            .all(|frame| frame["artifact"]["category"] == "data")
    );
    assert!(
        !frames
            .iter()
            .any(|frame| frame["artifact"]["type"] == "analysis.security_finding")
    );
    assert!(
        frames
            .iter()
            .any(|frame| frame["type"] == "complete" && frame["stats"]["artifacts"] == 2)
    );
}

#[test]
fn credential_metadata_never_reads_or_emits_file_content() {
    let (frames, raw) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"credential","config":{}}),
        json!({"type":"input","input_id":"credential","object_id":"fixture-credential","staged_path":fixture("01234567-89ab-cdef-0123-456789abcdef"),"metadata":{"basename":"01234567-89ab-cdef-0123-456789abcdef","source_path":"/Users/Fixture/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/01234567-89ab-cdef-0123-456789abcdef"}}),
        json!({"type":"finish"}),
    ]);
    assert!(!raw.contains("NEVER-READ-OR-EMIT"));
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "os.credential_protection");
    assert_eq!(artifact["artifact"]["attributes"]["content_read"], false);
    assert_eq!(
        artifact["artifact"]["attributes"]["secret_material_emitted"],
        false
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["profile_sid"],
        "S-1-5-21-1"
    );
}

#[test]
fn invalid_config_and_malformed_hive_are_recoverable_protocol_errors() {
    let (invalid, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":{"maxRecords":0}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["code"], "INVALID_CONFIG");

    let (malformed, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad-hive","config":{}}),
        json!({"type":"input","input_id":"software-bad","staged_path":fixture("not-a-hive.bin"),"metadata":{"basename":"SOFTWARE","source_path":"/Windows/System32/config/SOFTWARE"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        malformed
            .iter()
            .any(|frame| frame["type"] == "error" && frame["code"] == "REGISTRY_ERROR")
    );
    assert!(malformed.iter().any(|frame| frame["type"] == "complete"));
}

#[test]
fn findings_are_disabled_by_default() {
    let config = martyrdom_windows_security::ParseConfig::default();
    assert!(!config.emit_security_findings);
}
