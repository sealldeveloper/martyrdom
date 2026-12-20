#![cfg(unix)]
//! Vendored fixtures deliberately synthetic. Public user logs may contain secrets.
use std::{io::Cursor, path::Path};
use martyrdom_opencode_log::protocol::{run_protocol, run_protocol_with_limit};
use serde_json::{Value, json};

const SOURCE: &str = "Users/private-profile/.local/share/opencode/log/opencode.log";
const PRIVATE: &str = "PRIVATE_PROMPT_SECRET_RUN_ID_NOT_OUTPUT";
const SAMPLE: &str = "timestamp=2026-07-06T21:08:22.134Z level=INFO run=ff8c8021 message=\"PRIVATE_PROMPT_SECRET_RUN_ID_NOT_OUTPUT\" directory=\"C:/Users/private-profile/Secret\"\n";

fn inspect_file(path: &Path, metadata: Value, companions: &[&str], config: Value)
    -> (Result<(), String>, Vec<Value>) {
    let frames = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config}),
        json!({"type":"input","input_id":"opaque","staged_path":path,"companions":companions,"metadata":metadata}),
        json!({"type":"finish"})];
    let input = frames.iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut output = Vec::new();
    let status = run_protocol(Cursor::new(input.into_bytes()), &mut output).map_err(|e| e.code().to_owned());
    let frames = String::from_utf8(output).unwrap().lines().map(|s| serde_json::from_str(s).unwrap()).collect();
    (status, frames)
}
fn inspect(bytes: &[u8]) -> (Result<(), String>, Vec<Value>) {
    let dir = tempfile::tempdir().unwrap(); let file = dir.path().join("staged");
    std::fs::write(&file, bytes).unwrap();
    inspect_file(&file, json!({"source_path":SOURCE,"size":bytes.len()}), &[], json!({}))
}
fn reject(bytes: &[u8], code: &str) {
    let (status, frames) = inspect(bytes);
    assert_eq!(status.unwrap_err(), code);
    assert!(!frames.iter().any(|f| f["type"] == "artifact" || f["type"] == "complete"));
    let output = serde_json::to_string(&frames).unwrap();
    for forbidden in [PRIVATE, "private-profile", "ff8c8021"] { assert!(!output.contains(forbidden)); }
}
#[test]
fn synthetic_time_severity_line_without_run_message_account_or_path() {
    let bytes = format!("{SAMPLE}timestamp=2024-02-29T23:59:59.999Z level=ERROR run=12345678 cause=\"{PRIVATE}\"\r\n");
    let (status, frames) = inspect(bytes.as_bytes()); status.unwrap();
    assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(),
        ["ready", "artifact", "artifact", "complete"]);
    let item = &frames[1]["artifact"];
    assert_eq!(item, &json!({"type":"chat.opencode_log_event","category":"chat", "timestamp":"2026-07-06T21:08:22.134Z",
        "sensitivity":"private", "attributes":{"level":"INFO"}, "provenance": {
            "source":"opencode_v1_17_14_structured_log", "lineNumber":1,"byteOffset":0,
            "parser":"org.martyrdom.chat.opencode-log", "parserVersion":"0.1.0"}}));
    assert_eq!(frames[2]["artifact"]["timestamp"], "2024-02-29T23:59:59.999Z");
    assert_eq!(frames[2]["artifact"]["attributes"]["level"], "ERROR");
    assert_eq!(frames[2]["artifact"]["provenance"]["byteOffset"], SAMPLE.len());
    assert_eq!(frames[3]["stats"]["bytes_read"], bytes.len());
    assert_eq!(frames[3]["stats"]["artifacts"], 2);
    let out = serde_json::to_string(&frames).unwrap();
    for forbidden in [PRIVATE, "private-profile", "ff8c8021", "12345678", "directory", "message", "cause", "source_path"] {
        assert!(!out.contains(forbidden), "leak: {forbidden}");
    }
}
#[test]
fn whole_file_fail_closed_malformed_prefix_and_truncation() {
    for bad in [
        "timestamp=2026-07-06T21:08:22.134Z level=TRACE run=ff8c8021\n",
        "timestamp=2026-07-06T21:08:22.134Z level=INFO run=ff8c8021x\n",
        "timestamp=2026-07-06T21:08:22.134Z level=INFO run=nothexzz\n",
        "timestamp=2026-02-29T21:08:22.134Z level=INFO run=ff8c8021\n",
        "timestamp=2026-07-06T21:08:22Z level=INFO run=ff8c8021\n",
        "timestamp=2026-07-06T21:08:22.134+00:00 level=INFO run=ff8c8021\n",
        "timestamp=2026-07-06T21:08:22.134Z level=INFO run=ff8c8021",
        "timestamp=2026-07-06T21:08:22.134Z level=INFO run=ff8c8021\n\n",
        "timestamp=2026-07-06T21:08:22.134Z level=INFO run=ff8c8021 \n",
        "timestamp=2026-07-06T21:08:22.134Z level=INFO run=ff8c8021 xxx\ryyy\n",
    ] {
        reject(format!("{SAMPLE}{bad}").as_bytes(), "MALFORMED_OPENCODE_LOG");
    }
    for tail in [vec![0, b'\n'], vec![0xff, b'\n']] {
        let mut invalid = SAMPLE.as_bytes().to_vec(); invalid.extend(tail);
        reject(&invalid, "MALFORMED_OPENCODE_LOG");
    }
    reject(format!("{SAMPLE}{}\n", "x".repeat(16 * 1024)).as_bytes(), "MALFORMED_OPENCODE_LOG");
    let long_valid = format!("timestamp=2026-07-06T21:08:22.134Z level=INFO run=ff8c8021 {}\n", "x".repeat(16 * 1024));
    let (status, frames) = inspect(format!("{SAMPLE}{long_valid}").as_bytes());
    status.unwrap();
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 2);
    let (status, frames) = inspect(SAMPLE.repeat(60_001).as_bytes());
    status.unwrap();
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 60_001);
}
#[test]
fn rejects_lookalikes_metadata_companions_symlinks_and_unsafe_ids() {
    let dir = tempfile::tempdir().unwrap(); let file = dir.path().join("staged"); std::fs::write(&file, SAMPLE).unwrap();
    let missing = dir.path().join("absent");
    for source in ["Users/a/.local/share/opencode/log/sub/opencode.log",
        "Users/a/.local/share/opencode/log/opencode.LOG", "Users/a/.local/share/opencode/log/trace.jsonl",
        "Users/a/.local/share/opencode/storage/opencode.log", "Users/a/.local/share/opencode/log/opencode.log:ADS",
        "Users/a/.local/share/opencode/log/../opencode.log", "//server/Users/a/.local/share/opencode/log/opencode.log"] {
        let (status, frames) = inspect_file(&missing, json!({"source_path":source,"size":1}), &[], json!({}));
        status.unwrap();
        assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(),
            ["ready", "warning", "complete"]);
        assert_eq!(frames[1]["code"], "UNSUPPORTED_OPENCODE_SOURCE");
        assert_eq!(frames[2]["stats"]["warnings"], 1);
        assert_eq!(frames[2]["stats"]["artifacts"], 0);
        assert_eq!(frames[2]["stats"]["bytes_read"], 0);
        assert!(!serde_json::to_string(&frames).unwrap().contains(source));
    }
    let metadata = json!({"source_path":SOURCE,"size":SAMPLE.len()});
    for (path, meta, companions, config, code) in [
        (Path::new("relative"), metadata.clone(), vec![], json!({}), "UNSUPPORTED_INPUT"),
        (&file, json!({"source_path":SOURCE}), vec![], json!({}), "PROTOCOL_ERROR"),
        (&file, json!({"source_path":SOURCE,"size":SAMPLE.len()+1}), vec![], json!({}), "PROTOCOL_ERROR"),
        (&file, metadata.clone(), vec!["/companion"], json!({}), "UNSUPPORTED_INPUT"),
        (&file, metadata.clone(), vec![], json!({"maxInputBytes":100}), "INPUT_LIMIT"),
        (&file, metadata.clone(), vec![], json!({"decodePrivate":true}), "INVALID_CONFIG"),
        (&file, json!({"source_path":SOURCE,"size":SAMPLE.len(),"materialization":{"kind":"prefix"}}), vec![], json!({}), "UNSUPPORTED_INPUT"),
    ] {
        let (status, frames) = inspect_file(path, meta, &companions, config);
        assert_eq!(status.unwrap_err(), code);
        assert!(!frames.iter().any(|f| f["type"] == "artifact" || f["type"] == "complete"));
    }
    let (status, frames) = inspect_file(&missing,
        json!({"source_path":SOURCE,"size":SAMPLE.len(),"basename":"fake.log"}), &[], json!({}));
    status.unwrap();
    assert_eq!(frames[1]["type"], "warning");
    assert_eq!(frames[2]["stats"]["artifacts"], 0);
    let linked_parent = dir.path().join("linked-parent");
    std::os::unix::fs::symlink(dir.path(), &linked_parent).unwrap();
    assert_eq!(inspect_file(&linked_parent.join("staged"), metadata.clone(), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let symlink = dir.path().join("link"); std::os::unix::fs::symlink(&file, &symlink).unwrap();
    assert_eq!(inspect_file(&symlink, metadata.clone(), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    assert_eq!(inspect_file(&fifo, metadata, &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let identity_derived = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"t"}),
        json!({"type":"input","input_id":"private-profile-123","staged_path":file,
            "metadata":{"source_path":SOURCE,"size":SAMPLE.len()}})].iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut out = Vec::new();
    assert_eq!(run_protocol(Cursor::new(identity_derived.into_bytes()), &mut out).unwrap_err().code(), "UNSUPPORTED_INPUT");
    assert!(!String::from_utf8(out).unwrap().contains("private-profile"));
    let nested_derived = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"t"}),
        json!({"type":"input","input_id":"private-profile-123","staged_path":missing,
            "metadata":{"source_path":"Users/private-profile/.local/share/opencode/log/nested/opencode.log","size":1}})]
        .iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut nested_output = Vec::new();
    assert_eq!(run_protocol(Cursor::new(nested_derived.into_bytes()), &mut nested_output).unwrap_err().code(), "UNSUPPORTED_INPUT");
    assert!(!String::from_utf8(nested_output).unwrap().contains("private-profile"));
    let duplicate = format!("{{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"t\"}}\n{{\"type\":\"input\",\"input_id\":\"x\",\"staged_path\":\"/nonexistent\",\"metadata\":{{\"source_path\":\"{SOURCE}\",\"source_path\":\"{SOURCE}\",\"size\":1}}}}\n");
    assert_eq!(run_protocol(Cursor::new(duplicate.into_bytes()), Vec::new()).unwrap_err().code(), "PROTOCOL_ERROR");
}
#[test]
#[ignore = "requires separately downloaded, hash-pinned private user attachment; never vendor it"]
fn opt_in_real_public_log_is_size_and_sha256_gated() {
    let path = std::env::var("MARTYRDOM_OPENCODE_LOG_FIXTURE")
        .expect("set MARTYRDOM_OPENCODE_LOG_FIXTURE to an authorized private path");
    let bytes = std::fs::read(&path).expect("read authorized fixture without printing content");
    assert_eq!(bytes.len(), 5_734_784, "fixture byte size mismatch");
    let digest = std::process::Command::new("sha256sum").arg(&path).output().expect("sha256sum");
    assert!(digest.status.success(), "fixture digest failed");
    assert_eq!(&digest.stdout[..64], b"709fb1c0e2924ec86c1fe399b83df107f1c02d833aff35f3c2bdaef0dc32e951",
        "fixture digest mismatch");
    // Synthetic source path models the KAPE path contract; the issue upload
    // does not prove its original on-disk path or permission to redistribute.
    let (status, frames) = inspect(&bytes); status.unwrap();
    let count = frames.iter().filter(|f| f["type"] == "artifact").count();
    assert_eq!(count, 32_083, "structural line count mismatch");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], count);
    assert_eq!(frames.last().unwrap()["stats"]["bytes_read"], bytes.len());
    for frame in &frames {
        if frame["type"] == "artifact" {
            assert_eq!(frame["artifact"]["sensitivity"], "private");
            assert_eq!(frame["artifact"]["attributes"].as_object().unwrap().len(), 1);
            assert_eq!(frame["artifact"]["provenance"].as_object().unwrap().len(), 5);
            assert_eq!(frame["artifact"].as_object().unwrap().len(), 6);
        }
    }
}

#[test]
fn selected_direct_log_survives_nested_selector_hint_in_same_run() {
    let dir = tempfile::tempdir().unwrap(); let file = dir.path().join("staged"); std::fs::write(&file, SAMPLE).unwrap();
    let absent = dir.path().join("absent");
    let frames = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}),
        json!({"type":"input","input_id":"nested-opaque","staged_path":absent,
            "metadata":{"source_path":"Users/private-profile/.local/share/opencode/log/nested/opencode.log","size":1}}),
        json!({"type":"input","input_id":"direct-opaque","staged_path":file,
            "metadata":{"source_path":SOURCE,"size":SAMPLE.len()}}),
        json!({"type":"finish"})];
    let input = frames.iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut output = Vec::new();
    run_protocol(Cursor::new(input.into_bytes()), &mut output).unwrap();
    let frames = String::from_utf8(output).unwrap().lines().map(|s| serde_json::from_str::<Value>(s).unwrap()).collect::<Vec<_>>();
    assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(),
        ["ready", "warning", "complete", "artifact", "complete"]);
    assert_eq!(frames[1]["code"], "UNSUPPORTED_OPENCODE_SOURCE");
    assert_eq!(frames[2]["stats"]["artifacts"], 0);
    assert_eq!(frames[2]["stats"]["bytes_read"], 0);
    assert_eq!(frames[4]["stats"]["artifacts"], 1);
    let output = serde_json::to_string(&frames).unwrap();
    for private in ["private-profile", "nested/opencode.log", "PRIVATE_PROMPT_SECRET", "ff8c8021"] {
        assert!(!output.contains(private), "leak: {private}");
    }
}

#[test]
fn output_limit_and_cancel_never_emit_success() {
    let dir = tempfile::tempdir().unwrap(); let file = dir.path().join("staged"); std::fs::write(&file, SAMPLE).unwrap();
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}),
        json!({"type":"input","input_id":"opaque","staged_path":file,"metadata":{"source_path":SOURCE,"size":SAMPLE.len()}}),
        json!({"type":"finish"})].iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut out = Vec::new();
    assert_eq!(run_protocol_with_limit(Cursor::new(input.into_bytes()), &mut out, 75).unwrap_err().code(), "OUTPUT_LIMIT");
    assert!(!String::from_utf8(out).unwrap().contains("complete"));
    let cancel = "{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"test\"}\n{\"type\":\"cancel\"}\n";
    assert_eq!(run_protocol(Cursor::new(cancel.as_bytes().to_vec()), Vec::new()).unwrap_err().code(), "CANCELLED");
}
