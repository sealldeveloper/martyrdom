#![cfg(unix)]
//! Synthetic only. Optional real Plaso specimen is hash-gated and never vendored.
use std::{io::Cursor, path::Path};
use martyrdom_google_drive_sync_log::protocol::{run_protocol, run_protocol_with_limit};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SOURCE: &str = "Users/researcher/AppData/Local/Google/Drive/user_default/sync_log.log";
const HEADER: &str = "2018-03-01 12:48:14,224 -0800 INFO pid=2376 7780:MainThread    sync_app.py:361 secret_path=/home/researcher/private token=NEVER_EXPOSE\n";

fn inspect_file(path: &Path, source: &str, size: Option<u64>, companions: &[&str], config: Value)
    -> (Result<(), String>, Vec<Value>) {
    let mut frames = vec![json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config})];
    let mut metadata = json!({"source_path":source});
    if let Some(size) = size { metadata["size"] = json!(size); }
    frames.push(json!({"type":"input","input_id":"one","staged_path":path,"companions":companions,"metadata":metadata}));
    frames.push(json!({"type":"finish"}));
    let input = frames.iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut output = Vec::new();
    let result = run_protocol(Cursor::new(input.into_bytes()), &mut output).map_err(|e| e.code().to_owned());
    let frames = String::from_utf8(output).unwrap().lines().map(|s| serde_json::from_str(s).unwrap()).collect();
    (result, frames)
}
fn inspect(bytes: &[u8], source: &str) -> (Result<(), String>, Vec<Value>) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("opaque-staged");
    std::fs::write(&file, bytes).unwrap();
    inspect_file(&file, source, Some(bytes.len() as u64), &[], json!({}))
}
fn assert_reject(bytes: &[u8], code: &str) {
    let (status, frames) = inspect(bytes, SOURCE);
    assert_eq!(status.unwrap_err(), code);
    assert!(!frames.iter().any(|f| f["type"] == "artifact" || f["type"] == "complete"));
    let output = serde_json::to_string(&frames).unwrap();
    assert!(!output.contains("NEVER_EXPOSE") && !output.contains("researcher/private"));
}
#[test]
fn headers_and_private_multiline_bodies_emit_only_structure() {
    let text = format!("{HEADER}Traceback (most recent call last):\n  File \"C:\\secrets\\PRIVATE\"\n\n2018-03-01 12:48:15.005 +0530 WARNING pid=12 4:Worker cloud_watcher.py:17 account=NEVER_EXPOSE\n");
    let (status, frames) = inspect(text.as_bytes(), SOURCE);
    status.unwrap();
    assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(),
        ["ready", "artifact", "artifact", "complete"]);
    let first = &frames[1]["artifact"];
    assert_eq!(first["type"], "cloud.google_drive_sync_log_event");
    assert_eq!(first["timestamp"], "2018-03-01T12:48:14.224-08:00");
    assert_eq!(first["attributes"], json!({"level":"INFO","code_filename":"sync_app.py","code_line":361}));
    assert_eq!(first["provenance"]["lineNumber"], 1);
    assert_eq!(frames[2]["artifact"]["timestamp"], "2018-03-01T12:48:15.005+05:30");
    assert_eq!(frames[2]["artifact"]["provenance"]["lineNumber"], 5);
    assert_eq!(frames[3]["stats"]["artifacts"], 2);
    let output = serde_json::to_string(&frames).unwrap();
    for secret in ["NEVER_EXPOSE", "PRIVATE", "researcher", "pid=2376", "MainThread", "secret_path"] {
        assert!(!output.contains(secret), "leaked {secret}");
    }
}
#[test]
fn malformed_calendar_offset_grammar_and_truncation_fail_before_artifacts() {
    for bad in [
        HEADER.replace("-0800", "-2460"), HEADER.replace("-0800", "-0860"),
        HEADER.replace("2018-03-01", "2018-02-30"), HEADER.replace("12:48:14", "25:48:14"),
        HEADER.replace("sync_app.py", "../sync_app.py"), HEADER.replace("sync_app.py", "C:\\secret.py"),
        HEADER.replace("sync_app.py:361", "sync_app.py:0"), HEADER.replace("INFO", "BOGUS"),
        HEADER.replace("pid=2376", "pid=x"), HEADER.replace("7780:", "x:"),
        HEADER.replace("2018-", "2018x"), format!("{HEADER}2018-03-01 broken continuation\n"),
        format!("{HEADER}second event without final newline"),
        format!("orphan body\n{HEADER}"),
    ] { assert_reject(bad.as_bytes(), "MALFORMED_SYNC_LOG"); }
    let mut nul = HEADER.as_bytes().to_vec(); nul.push(0); assert_reject(&nul, "MALFORMED_SYNC_LOG");
    let mut invalid_utf8 = HEADER.as_bytes().to_vec(); invalid_utf8.extend(b"\xff\n"); assert_reject(&invalid_utf8, "MALFORMED_SYNC_LOG");
}
#[test]
fn stage_source_companions_limits_and_partial_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("opaque"); std::fs::write(&file, HEADER).unwrap();
    let missing = dir.path().join("absent");
    for path in ["Users/u/AppData/Local/Google/DriveFS/user_default/sync_log.log",
        "Users/u/AppData/Local/Google/Drive/other/sync_log.log",
        "Users/u/AppData/Local/Google/Drive/user_default/sync_log.log.bak"] {
        assert_eq!(inspect_file(&missing, path, Some(1), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    }
    let size = HEADER.len() as u64;
    assert_eq!(inspect_file(&file, SOURCE, None, &[], json!({})).0.unwrap_err(), "PROTOCOL_ERROR");
    assert_eq!(inspect_file(&file, SOURCE, Some(size + 1), &[], json!({})).0.unwrap_err(), "PROTOCOL_ERROR");
    assert_eq!(inspect_file(&file, SOURCE, Some(size), &["/companion"], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    assert_eq!(inspect_file(&file, SOURCE, Some(size), &[], json!({"maxInputBytes":12})).0.unwrap_err(), "INPUT_LIMIT");
    assert_eq!(inspect_file(&file, SOURCE, Some(size), &[], json!({"decodeMessages":true})).0.unwrap_err(), "INVALID_CONFIG");
    let frames = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}),
        json!({"type":"input","input_id":"one","staged_path":file,
            "metadata":{"source_path":SOURCE,"size":size,
                "materialization":{"kind":"prefix","offset":0,"length":size,"logical_size":size+1}}})];
    let input = frames.iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut output = Vec::new();
    assert_eq!(run_protocol(Cursor::new(input.into_bytes()), &mut output).unwrap_err().code(), "UNSUPPORTED_INPUT");
    assert!(!String::from_utf8(output).unwrap().contains("complete"));
    let link = dir.path().join("link"); std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(inspect_file(&link, SOURCE, None, &[], json!({})).0.unwrap_err(), "PROTOCOL_ERROR");
    assert_eq!(inspect_file(&link, SOURCE, Some(size), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    assert_eq!(inspect_file(&fifo, SOURCE, Some(size), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let long = format!("{HEADER}{}\n", "x".repeat(8192));
    let (status, frames) = inspect(long.as_bytes(), SOURCE);
    status.unwrap();
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1);
    let oversized = dir.path().join("oversized");
    std::fs::write(&oversized, vec![b'X'; 4 * 1024 * 1024 + 1]).unwrap();
    assert_eq!(inspect_file(&oversized, SOURCE, Some(4 * 1024 * 1024 + 1), &[], json!({"maxInputBytes": 4 * 1024 * 1024})).0.unwrap_err(), "INPUT_LIMIT");
}
#[test]
fn duplicate_metadata_cancel_and_output_cap_fail_closed() {
    let input = format!("{{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"test\"}}\n{{\"type\":\"input\",\"input_id\":\"x\",\"staged_path\":\"/nonexistent\",\"metadata\":{{\"source_path\":\"{SOURCE}\",\"source_path\":\"{SOURCE}\",\"size\":12}}}}\n");
    let mut output = Vec::new();
    assert_eq!(run_protocol(Cursor::new(input.into_bytes()), &mut output).unwrap_err().code(), "PROTOCOL_ERROR");
    assert!(!String::from_utf8(output).unwrap().contains("complete"));
    let cancel = "{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"test\"}\n{\"type\":\"cancel\"}\n";
    assert_eq!(run_protocol(Cursor::new(cancel.as_bytes().to_vec()), Vec::new()).unwrap_err().code(), "CANCELLED");
    let dir = tempfile::tempdir().unwrap(); let file = dir.path().join("staged"); std::fs::write(&file, HEADER).unwrap();
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test"}),
        json!({"type":"input","input_id":"one","staged_path":file,"metadata":{"source_path":SOURCE,"size":HEADER.len()}}),
        json!({"type":"finish"})].iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut output = Vec::new();
    assert_eq!(run_protocol_with_limit(Cursor::new(input.into_bytes()), &mut output, 75).unwrap_err().code(), "OUTPUT_LIMIT");
    assert!(!String::from_utf8(output).unwrap().contains("complete"));
}
#[test]
fn unbounded_records_and_line_cap_behave_as_expected() {
    let (status, frames) = inspect(HEADER.repeat(8001).as_bytes(), SOURCE);
    status.unwrap();
    assert_eq!(frames.iter().filter(|f| f["type"] == "artifact").count(), 8001);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 8001);
    let too_many_lines = format!("{HEADER}{}", "continuation\n".repeat(40_000));
    assert_reject(too_many_lines.as_bytes(), "RECORD_LIMIT");
}
#[test]
fn opt_in_sha256_gated_debian_plaso_fixture() {
    let Ok(path) = std::env::var("MARTYRDOM_GOOGLE_DRIVE_SYNC_LOG_FIXTURE") else { return; };
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 520_262);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)),
        "a4cae0b93c699fdbab7f85b10cd1959bc4dd2f9bc744fca012513807691cb771");
    let (status, frames) = inspect(&bytes, SOURCE);
    status.unwrap();
    assert_eq!(frames.iter().filter(|f| f["type"] == "artifact").count(), 2_190);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 2_190);
    assert_eq!(frames.last().unwrap()["stats"]["bytes_read"], 520_262);
    let serialized = serde_json::to_string(&frames).unwrap();
    assert!(!serialized.contains("johngalvin-fake-account@gmail.com"));
}
