use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
        .display()
        .to_string()
}
fn run(lines: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-firefox-credential-audit"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for line in lines {
            writeln!(stdin, "{}", line).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn protocol_emits_bounded_artifact_and_never_echoes_candidate() {
    let secret = "do-not-echo-this-candidate";
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"candidatePrimaryPasswords":[secret]}}),
        json!({"type":"input","input_id":"a","object_id":"file-1","staged_path":fixture("key4.db"),"metadata":{"source_path":"profile/key4.db"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames.iter().find(|v| v["type"] == "artifact").unwrap();
    assert_eq!(
        artifact["artifact"]["type"],
        "analysis.firefox_credential_recovery"
    );
    assert_eq!(
        artifact["artifact"]["provenance"]["source"],
        "profile/key4.db"
    );
    assert_eq!(frames.last().unwrap()["type"], "complete");
    assert!(!serde_json::to_string(&frames).unwrap().contains(secret));
}

#[test]
fn strict_config_and_protocol_errors_are_fail_closed() {
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"candidateDictionaryPath":"/tmp/x"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    let frames = run(&[
        json!({"type":"start","protocol":"bad","run_id":"r","config":{}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
}
