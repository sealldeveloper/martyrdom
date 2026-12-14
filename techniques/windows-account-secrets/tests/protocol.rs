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

fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-account-secrets"))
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
        .map(|line| serde_json::from_str(line).expect("stdout JSONL"))
        .collect()
}

#[test]
fn rejects_invalid_config_and_malformed_hive_without_crashing() {
    let invalid = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":{"maxQuestions":0}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["code"], "INVALID_CONFIG");

    let malformed = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad-hive","config":{}}),
        json!({"type":"input","input_id":"sam-bad","object_id":"fixture","staged_path":fixture("not-a-hive.bin"),"metadata":{"basename":"SAM","source_path":"/Windows/System32/config/SAM"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(malformed[0]["type"], "ready");
    assert!(
        malformed
            .iter()
            .any(|frame| { frame["type"] == "warning" && frame["input_id"] == "sam-bad" })
    );
    assert!(
        malformed
            .iter()
            .any(|frame| { frame["type"] == "complete" && frame["input_id"] == "sam-bad" })
    );
}

#[test]
fn rejects_unconsumed_transaction_log_companions_before_hive_parsing() {
    let directory = tempfile::tempdir().unwrap();
    let sam = directory.path().join("SAM");
    let system = directory.path().join("SYSTEM");
    let orphan_log = directory.path().join("SECURITY.LOG1");
    std::fs::write(&sam, b"malformed sam fixture").unwrap();
    std::fs::write(&system, b"malformed system fixture").unwrap();
    std::fs::write(&orphan_log, b"unconsumed log fixture").unwrap();

    let output = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"orphan-log","config":{}}),
        json!({
            "type":"input",
            "input_id":"sam-orphan-log",
            "object_id":"fixture",
            "staged_path":sam,
            "companions":[system, orphan_log],
            "metadata":{"basename":"SAM","source_path":"/Windows/System32/config/SAM"}
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(output[0]["type"], "ready");
    let warning = output
        .iter()
        .find(|frame| frame["type"] == "warning" && frame["input_id"] == "sam-orphan-log")
        .expect("pairing warning");
    assert_eq!(warning["code"], "HIVE_PAIRING_ERROR");
    assert!(
        warning["message"]
            .as_str()
            .unwrap()
            .contains("does not belong to exactly one supplied hive")
    );
}

#[test]
fn manifest_is_sam_primary_only_and_supports_direct_sam_bak() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.windows.account-secrets");
    assert_eq!(
        manifest["executable"][0],
        "martyrdom-windows-account-secrets"
    );
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .all(|selector| { selector["basename"] == "SAM" || selector["basename"] == "sam.bak" })
    );
    assert!(selectors.iter().any(|selector| {
        selector["basename"] == "sam.bak" && selector["sourceRootOnly"] == true
    }));
    assert!(
        manifest["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "os.account_credential")
    );
}
