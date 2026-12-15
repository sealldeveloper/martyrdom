#![cfg(unix)]
//! Synthetic log data; never bundle the public issue attachment (it contains personal paths).
use std::{io::Cursor, path::Path};
use martyrdom_telegram_logs::protocol::{run_protocol, run_protocol_with_limit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SOURCE: &str = "Users/research/AppData/Roaming/Telegram Desktop/log.txt";
const PRIVATE: &str = "PRIVATE_EMAIL_PASSWORD_CHAT_PATH_TOKEN";

fn sample() -> Vec<u8> {
    format!("[2024.02.29 01:02:03] Launched version: {PRIVATE}\r\n\
[2024.02.29 01:02:04] Executable dir: C:\\Users\\{PRIVATE}\\Telegram.exe\r\n\
[2024.02.29 01:02:05] Logs started\r\n\
[2024.02.29 01:02:06] Moved logging from '{PRIVATE}' to '{PRIVATE}'!\r\n\
[2024.02.29 01:02:07] Command line: --password={PRIVATE}\r\n").into_bytes()
}

fn inspect_file(path: &Path, source: &str, declared_size: Option<u64>, config: Value,
    companions: &[&str]) -> (Result<(), String>, Vec<Value>) {
    let mut metadata = json!({"source_path":source});
    if let Some(size) = declared_size { metadata["size"] = json!(size); }
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config}),
        json!({"type":"input","input_id":"one","staged_path":path,"companions":companions,"metadata":metadata}),
        json!({"type":"finish"})].iter().map(|x| format!("{x}\n")).collect::<String>();
    let mut out = Vec::new();
    let result = run_protocol(Cursor::new(input.into_bytes()), &mut out).map_err(|e| e.code().to_owned());
    let frames = String::from_utf8(out).unwrap().lines().map(|s| serde_json::from_str(s).unwrap()).collect();
    (result, frames)
}

fn inspect(bytes: &[u8], source: &str) -> (Result<(), String>, Vec<Value>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("opaque-staged");
    std::fs::write(&path, bytes).unwrap();
    inspect_file(&path, source, Some(bytes.len() as u64), json!({}), &[])
}

#[test]
fn only_three_lifecycle_kinds_and_unzoned_local_clocks_emitted() {
    let (result, frames) = inspect(&sample(), SOURCE);
    result.unwrap();
    assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(),
        ["ready", "artifact", "artifact", "artifact", "complete"]);
    for (i, expected) in [(1, "launch"), (2, "logs_started"), (3, "logging_moved")] {
        let artifact = &frames[i]["artifact"];
        assert_eq!(artifact["type"], "chat.telegram_log_lifecycle");
        assert_eq!(artifact["attributes"]["event_kind"], expected);
        assert_eq!(artifact["attributes"]["clock_basis"], "device_local_without_timezone");
        assert!(artifact["attributes"]["local_clock"].as_str().unwrap().starts_with("2024.02.29 "));
        assert_eq!(artifact["provenance"]["source"], SOURCE);
        assert!(artifact.get("timestamp").is_none()); // no invented UTC instant
    }
    assert_eq!(frames[1]["artifact"]["provenance"]["recordPath"], "/line/1");
    assert_eq!(frames[2]["artifact"]["provenance"]["recordPath"], "/line/3");
    assert_eq!(frames[3]["artifact"]["provenance"]["recordPath"], "/line/4");
    assert_eq!(frames[4]["stats"]["artifacts"], 3);
    assert!(!serde_json::to_string(&frames).unwrap().contains(PRIVATE));
}

#[test]
fn malformed_log_is_rejected_before_any_event() {
    let mut cases = vec![b"[2024.02.29 01:02:03] Executable dir: /secret\n".to_vec(),
        b"[2024.02.30 01:02:03] Launched version: private\n".to_vec(),
        b"[2024.02.29 25:02:03] Launched version: private\n".to_vec(),
        b"[2024.02.29 01:02:03] Launched version: private".to_vec(),
        b"[2024.02.29 01:02:03] Launched version: private\n".to_vec(),
        b"Launched version: private\n".to_vec()];
    let mut broken_after_launch = sample();
    broken_after_launch.extend_from_slice(b"[2024.99.99 01:02:03] secret\n");
    cases.push(broken_after_launch);
    for bytes in cases {
        let (result, frames) = inspect(&bytes, SOURCE);
        assert_eq!(result.unwrap_err(), "MALFORMED_TELEGRAM_LOG");
        assert_eq!(frames.last().unwrap()["code"], "MALFORMED_TELEGRAM_LOG");
        assert!(!frames.iter().any(|f| f["type"] == "artifact" || f["type"] == "complete"));
        assert!(!serde_json::to_string(&frames).unwrap().contains("private"));
    }
}

#[test]
fn strict_source_size_and_nofollow_gate() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    for source in ["Users/u/Downloads/log.txt", "Users/u/AppData/Roaming/Telegram Desktop/DebugLogs/log.txt",
        "Users/u/AppData/Roaming/Telegram Desktop/log_start0.txt",
        "Users/u/AppData/Roaming/Telegram Desktop/sub/log.txt"] {
        let (result, frames) = inspect_file(&missing, source, None, json!({}), &[]);
        result.unwrap();
        assert_eq!(frames[1]["code"], "UNSUPPORTED_TELEGRAM_LOG_SOURCE");
        assert_eq!(frames[2]["stats"]["artifacts"], 0);
    }
    let bytes = sample();
    let path = dir.path().join("opaque-staged");
    std::fs::write(&path, bytes).unwrap();
    assert_eq!(inspect_file(&path, SOURCE, Some(1), json!({}), &[]).0.unwrap_err(), "PROTOCOL_ERROR");
    assert_eq!(inspect_file(&path, SOURCE, None, json!({"maxInputBytes":16}), &[]).0.unwrap_err(), "INPUT_LIMIT");
    assert_eq!(inspect_file(&path, SOURCE, None, json!({"extractChats":true}), &[]).0.unwrap_err(), "INVALID_CONFIG");
    assert_eq!(inspect_file(&path, SOURCE, None, json!({}), &["secret"]).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert_eq!(inspect_file(&link, SOURCE, None, json!({}), &[]).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let big = dir.path().join("oversized");
    std::fs::write(&big, vec![0; 1024 * 1024 + 1]).unwrap();
    assert_eq!(inspect_file(&big, SOURCE, None, json!({}), &[]).0.unwrap_err(), "INPUT_LIMIT");
}

#[test]
fn oversized_line_and_line_count_reject_before_any_event() {
    let mut long_line = sample();
    long_line.extend_from_slice(b"[2024.01.01 01:01:01] ");
    long_line.extend(std::iter::repeat_n(b'X', 8192));
    long_line.push(b'\n');
    let (result, frames) = inspect(&long_line, SOURCE);
    assert_eq!(result.unwrap_err(), "RECORD_LIMIT");
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));

    let mut many_lines = sample();
    for _ in 0..10_001 { many_lines.extend_from_slice(b"[2024.01.01 01:01:01] private\n"); }
    let (result, frames) = inspect(&many_lines, SOURCE);
    assert_eq!(result.unwrap_err(), "RECORD_LIMIT");
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
}

#[test]
fn line_event_and_output_ceiling_and_cancel_never_complete() {
    let mut too_many = Vec::new();
    for _ in 0..513 { too_many.extend_from_slice(b"[2024.01.01 01:01:01] Launched version: 1\n"); }
    let (result, frames) = inspect(&too_many, SOURCE);
    assert_eq!(result.unwrap_err(), "RECORD_LIMIT");
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"cancel"}), json!({"type":"finish"})]
        .iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut output = Vec::new();
    assert_eq!(run_protocol(Cursor::new(input.into_bytes()), &mut output).unwrap_err().code(), "CANCELLED");
    assert!(!String::from_utf8(output).unwrap().contains("complete"));
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("staged");
    std::fs::write(&file, sample()).unwrap();
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"one","staged_path":file,
            "metadata":{"source_path":SOURCE}}), json!({"type":"finish"})]
        .iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut out = Vec::new();
    assert_eq!(run_protocol_with_limit(Cursor::new(input.into_bytes()), &mut out, 75).unwrap_err().code(), "OUTPUT_LIMIT");
    assert!(!String::from_utf8(out).unwrap().contains("complete"));
}

#[test]
fn opt_in_public_issue_fixture_hash_and_lifecycle_count_only() {
    let Ok(path) = std::env::var("MARTYRDOM_TELEGRAM_LOG_FIXTURE") else { return; };
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(bytes.len(), 3225);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)),
        "484bbe2916c79ac57a7a58cee5c128a9b8efe935e93e7361f894a49682bfeea4");
    let (result, frames) = inspect(&bytes, SOURCE);
    result.unwrap();
    assert_eq!(frames.iter().filter(|f| f["type"] == "artifact").count(), 3);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 3);
}
