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
    let mut child = Command::new(env!("CARGO_BIN_EXE_postmortem-browser-state"))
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
fn speaks_protocol_and_emits_only_manifested_types() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"state-1","config":{"progressInterval":1}}),
        json!({
            "type":"input",
            "input_id":"preferences-1",
            "object_id":123,
            "staged_path":fixture("Preferences-modern.json"),
            "companions":[],
            "metadata":{
                "basename":"Preferences",
                "source_path":"/evidence/BraveSoftware/Brave-Browser/User Data/Default/Preferences"
            }
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames.first().unwrap()["type"], "ready");
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["input_id"], "preferences-1");
    assert!(matches!(
        artifact["artifact"]["type"].as_str(),
        Some("web.permission" | "web.site_setting")
    ));
    assert_eq!(artifact["artifact"]["attributes"]["browser"], "Brave");
    assert_eq!(frames.last().unwrap()["type"], "complete");

    let encoded = serde_json::to_string(&frames).unwrap();
    assert!(!encoded.contains("PREFERENCE_SECRET_DO_NOT_LEAK"));
}

#[test]
fn cancel_before_input_returns_cancelled_completion() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"postmortem.plugin/v1","run_id":"state-cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("TransportSecurity-modern.json"),
            "metadata":{"basename":"TransportSecurity"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
}
