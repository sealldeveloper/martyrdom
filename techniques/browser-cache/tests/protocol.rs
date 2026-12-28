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

fn run_protocol(messages: &[Value]) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-cache"))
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
    let frames = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("stdout must contain JSONL only"))
        .collect();
    (frames, String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn speaks_protocol_and_never_emits_cache_payload_or_secret_headers() {
    let (frames, stderr) = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cache-run","config":{"progressInterval":1}}),
        json!({
            "type":"input",
            "input_id":"simple-1",
            "object_id":17,
            "staged_path":fixture("0123456789abcdef_0"),
            "companions":[],
            "metadata":{
                "basename":"0123456789abcdef_0",
                "source_path":"/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/0123456789abcdef_0"
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(stderr.is_empty());
    assert_eq!(frames.first().unwrap()["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "web.cache");
    assert_eq!(artifact["artifact"]["attributes"]["status_code"], 200);
    assert_eq!(
        artifact["artifact"]["attributes"]["url"],
        "https://cache.example/resource?token=SECRET_TOKEN&ok=1"
    );
    assert!(
        artifact["artifact"]["attributes"]
            .get("url_redacted")
            .is_none()
    );
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert_eq!(frames.last().unwrap()["type"], "complete");
    let output = serde_json::to_string(&frames).unwrap();
    for canary in [
        "BODY_SECRET_SHOULD_NOT_LEAK",
        "COOKIE_SECRET_SHOULD_NOT_LEAK",
    ] {
        assert!(!output.contains(canary));
    }
}

#[test]
fn cancel_before_input_produces_recoverable_error_and_completion() {
    let (frames, _) = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel-run","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input",
            "input_id":"cancelled",
            "staged_path":fixture("Cache.db"),
            "metadata":{
                "basename":"Cache.db",
                "source_path":"/Users/alice/Library/Caches/com.apple.Safari/Cache.db"
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error"
            && frame["input_id"] == "cancelled"
            && frame["code"] == "CANCELLED"
            && frame["recoverable"] == true
    }));
    assert!(frames.iter().any(|frame| {
        frame["type"] == "complete"
            && frame["input_id"] == "cancelled"
            && frame["stats"]["cancelled"] == true
    }));
}

#[test]
fn manifest_declares_only_web_cache_and_no_network() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.browser.cache");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["web.cache"]));
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "Cache.db")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "data_1")
    );
    assert!(selectors.iter().all(|selector| {
        let is_exact_basename = selector.get("basename").is_some()
            && selector.get("pathSuffix").is_none();
        let is_scoped_simple_cache = selector.get("basename").is_none()
            && selector.get("pathSuffix").and_then(Value::as_str) == Some("_0")
            && matches!(
                selector.get("pathContains").and_then(Value::as_str),
                Some("/Cache/" | "/Cache_Data/")
            )
            && selector.get("pathContainsAny").is_some_and(Value::is_array);
        (is_exact_basename || is_scoped_simple_cache)
            && selector.get("extension").is_none()
            && selector.get("mimeType").is_none()
            && selector["caseSensitive"] == false
            && (selector["sourceRootOnly"] == true
                || selector.get("pathContainsAny").is_some_and(Value::is_array))
    }));
    assert!(
        selectors
            .iter()
            .filter(|selector| selector["basename"] == "data_1")
            .all(|selector| selector["sourceRootOnly"] == true
                || selector["pathContains"] == "/Cache/")
    );
}
