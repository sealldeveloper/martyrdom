use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::{Value, json};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-extensions"))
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
fn speaks_martyrdom_jsonl_protocol_preserving_full_urls() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-1","config":{}}),
        json!({
            "type":"input",
            "input_id":"extension-1",
            "object_id":"file-42",
            "staged_path":fixture("chromium-manifest.json"),
            "companions":[],
            "metadata":{
                "source_path":"Users/alice/AppData/Local/Microsoft/Edge/User Data/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json"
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
    assert_eq!(artifact["input_id"], "extension-1");
    assert_eq!(artifact["artifact"]["type"], "web.extension");
    assert_eq!(
        artifact["artifact"]["attributes"]["browser"],
        "Microsoft Edge"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["update_url"],
        "https://updates.example.test/service/update2/crx?token=SECRET_UPDATE_TOKEN#fragment"
    );
    assert_eq!(
        artifact["artifact"]["attributes"]["homepage_url"],
        "https://user:password@example.test/product?session=SECRET_SESSION"
    );
    assert!(
        artifact["artifact"]["attributes"]
            .get("update_url_credentials_or_query_redacted")
            .is_none()
    );
    assert!(
        artifact["artifact"]["attributes"]
            .get("homepage_url_credentials_or_query_redacted")
            .is_none()
    );
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn preferences_state_is_emitted_without_profile_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let staged = temp.path().join("Preferences");
    std::fs::write(
        &staged,
        json!({"extensions":{"settings":{
            "abcdefghijklmnopabcdefghijklmnop": {
                "state": 1, "from_webstore": true,
                "active_permissions": {"api": ["storage"]},
                "manifest": {"oauth2": {"client_secret": "SECRET_DO_NOT_EMIT"}}
            }
        }}})
        .to_string(),
    )
    .unwrap();
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-state","config":{}}),
        json!({"type":"input","input_id":"prefs-1","staged_path":staged,
            "metadata":{"source_path":"/Users/alice/Library/Application Support/Google/Chrome/Default/Preferences"}}),
        json!({"type":"finish"}),
    ]);
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["attributes"]["enabled"], true);
    assert_eq!(
        artifact["artifact"]["provenance"]["json_pointer"],
        "/extensions/settings/abcdefghijklmnopabcdefghijklmnop"
    );
    assert!(
        !serde_json::to_string(&frames)
            .unwrap()
            .contains("SECRET_DO_NOT_EMIT")
    );
}

#[test]
fn cancel_before_input_produces_recoverable_input_error_and_completion() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run-cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("chromium-manifest.json"),
            "metadata":{
                "source_path":"Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json"
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn rejects_wrong_protocol_without_starting() {
    let frames = run_protocol(&[
        json!({"type":"start","protocol":"wrong/v1","run_id":"run-wrong","config":{}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[0]["recoverable"], false);
}
