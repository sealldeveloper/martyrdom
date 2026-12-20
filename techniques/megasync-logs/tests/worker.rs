#![cfg(unix)]
//! No account data is vendored. Real Windows log requires opt-in and a fixed hash.
use std::{io::Cursor, path::Path};
use martyrdom_megasync_logs::protocol::{run_protocol, run_protocol_with_limit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SOURCE: &str = "Users/private-profile/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log";
const SECRET: &str = "PRIVATE_MEGA_MESSAGE_OR_TOKEN_NEVER_OUTPUT";
const HEADER: &str = "03/02-12:34:56.123456 98765 INFO PRIVATE_MEGA_MESSAGE_OR_TOKEN_NEVER_OUTPUT\r\n";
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
fn assert_reject(bytes: &[u8], expected: &str) {
    let (status, frames) = inspect(bytes, SOURCE);
    assert_eq!(status.unwrap_err(), expected);
    assert!(!frames.iter().any(|f| f["type"] == "artifact" || f["type"] == "complete"));
    let output = serde_json::to_string(&frames).unwrap();
    assert!(!output.contains(SECRET) && !output.contains("private-profile"));
}
#[test]
fn emits_only_level_partial_utc_clock_and_physical_provenance() {
    let input = format!("----------------------------- program start -----------------------------\r\n{HEADER}[repeated x12]\r\n03/02-12:34:57.000001 76543 WARN file=C:\\private\\profile token={SECRET}\r\n");
    let (status, frames) = inspect(input.as_bytes(), SOURCE);
    status.unwrap();
    assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(),
        ["ready", "artifact", "artifact", "complete"]);
    let first = &frames[1]["artifact"];
    assert_eq!(first["type"], "cloud.megasync_log_level");
    assert_eq!(first["sensitivity"], "sensitive");
    assert_eq!(first["attributes"], json!({"level":"INFO","utc_clock":"03/02-12:34:56.123456"}));
    assert_eq!(first["provenance"]["lineNumber"], 2);
    assert_eq!(first["provenance"]["byteOffset"], 75);
    assert!(first.get("timestamp").is_none());
    assert_eq!(frames[2]["artifact"]["attributes"]["level"], "WARN");
    assert_eq!(frames[2]["artifact"]["provenance"]["lineNumber"], 4);
    let second_offset = input.find("03/02-12:34:57.000001").unwrap() as u64;
    assert_eq!(frames[2]["artifact"]["provenance"]["byteOffset"], second_offset);
    assert_eq!(frames[3]["stats"]["artifacts"], 2);
    assert_eq!(frames[3]["stats"]["bytes_read"], input.len());
    let out = serde_json::to_string(&frames).unwrap();
    for forbidden in [SECRET, "private-profile", "98765", "76543", "C:\\private", "token", "[repeated", "2025", "5.7.1"] {
        assert!(!out.contains(forbidden), "output leaked forbidden field: {forbidden}");
    }
}
#[test]
fn validates_known_level_padding_calendar_and_all_lines_before_emission() {
    for (level, padding) in [("CRIT", " "), ("ERR", "  "), ("WARN", " "), ("INFO", " "), ("DBG", "  "), ("DTL", "  ")] {
        let line = format!("02/29-23:59:59.999999 4 {level}{padding}{SECRET}\n");
        let (status, frames) = inspect(line.as_bytes(), SOURCE);
        status.unwrap();
        assert_eq!(frames[1]["artifact"]["attributes"]["level"], level);
        assert_eq!(frames[1]["artifact"]["attributes"]["utc_clock"], "02/29-23:59:59.999999");
    }
    for malformed in [
        HEADER.replace("03/02", "02/30"), HEADER.replace("03/02", "04/31"),
        HEADER.replace("03/02", "00/02"), HEADER.replace("12:34:56", "24:34:56"),
        HEADER.replace("12:34:56", "12:60:56"), HEADER.replace("12:34:56", "12:34:60"),
        HEADER.replace(".123456", ".12345"), HEADER.replace(".123456", ".1234567"),
        HEADER.replace(" INFO ", " BOGUS "), HEADER.replace(" INFO ", " INFO"),
        HEADER.replace("98765", "9x765"), HEADER.replace("98765", ""),
        HEADER.replace("03/02", "2025-03-02"), HEADER.trim_end().to_owned(),
        format!("{HEADER}some unknown continuation\r\n"),
        format!("{HEADER}[repeated x0]\r\n"),
        format!("{HEADER}[repeated x4294967296]\r\n"),
        format!("{HEADER}[repeated x1]\r\n[repeated x2]\r\n"),
        format!("{HEADER}\r\n"),
        format!("{HEADER}03/02-12:34:56.123456 1 INFO bad\rmore\r\n"),
    ] { assert_reject(malformed.as_bytes(), "MALFORMED_MEGA_LOG"); }
    let mut nul = HEADER.as_bytes().to_vec(); nul.push(0); assert_reject(&nul, "MALFORMED_MEGA_LOG");
    let mut invalid_utf8 = HEADER.as_bytes().to_vec(); invalid_utf8.extend(b"\xff\n"); assert_reject(&invalid_utf8, "MALFORMED_MEGA_LOG");
}
#[test]
fn rejects_wrong_original_and_partial_companion_or_mutable_staged_files() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("opaque"); std::fs::write(&file, HEADER).unwrap();
    let missing = dir.path().join("absent");
    for source in ["Users/u/AppData/Local/MEGAsync/logs/MEGAsync.log",
        "Users/u/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.0.log",
        "Users/u/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log.gz",
        "Users/u/AppData/Local/Mega Limited/MEGAsync/logs/nested/MEGAsync.log",
        "Users/u/AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log:secret"] {
        assert_eq!(inspect_file(&missing, source, Some(1), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    }
    let size = HEADER.len() as u64;
    assert_eq!(inspect_file(Path::new("relative-stage"), SOURCE, Some(size), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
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
    assert_eq!(inspect_file(&link, SOURCE, Some(size), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    assert_eq!(inspect_file(&fifo, SOURCE, Some(size), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
}
#[test]
fn duplicate_keys_cancel_caps_and_invalid_size_fail_closed() {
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
    let very_long = format!("03/02-12:34:56.123456 1 INFO {}\n", "x".repeat(8192));
    let (status, frames) = inspect(very_long.as_bytes(), SOURCE);
    status.unwrap();
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1);
    let oversized = dir.path().join("oversized");
    std::fs::write(&oversized, vec![b'X'; 4 * 1024 * 1024 + 1]).unwrap();
    assert_eq!(inspect_file(&oversized, SOURCE, Some(4 * 1024 * 1024 + 1), &[], json!({"maxInputBytes": 4 * 1024 * 1024})).0.unwrap_err(), "INPUT_LIMIT");
}
#[test]
fn record_cap_and_unknown_log_gap_reject_whole_file() {
    let (status, frames) = inspect(HEADER.repeat(8001).as_bytes(), SOURCE);
    status.unwrap();
    assert_eq!(frames.iter().filter(|f| f["type"] == "artifact").count(), 8001);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 8001);
    assert_reject(format!("{HEADER}<log gap - out of logging memory at this point>\r\n").as_bytes(), "MALFORMED_MEGA_LOG");
    let too_many_lines = format!("{HEADER}{}", "----------------------------- program start -----------------------------\n".repeat(40_000));
    assert_reject(too_many_lines.as_bytes(), "RECORD_LIMIT");
}
#[test]
fn opt_in_sha256_gated_public_windows_571_fixture() {
    let Ok(path) = std::env::var("MARTYRDOM_MEGA_LOG_FIXTURE") else { return; };
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 22_534);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)),
        "88c1eecb82166554268bea7313e3d48feaa08a591c64f9b69eb02593862d1d1b");
    let (status, frames) = inspect(&bytes, SOURCE);
    status.unwrap();
    assert_eq!(frames.iter().filter(|f| f["type"] == "artifact").count(), 148);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 148);
    assert_eq!(frames.last().unwrap()["stats"]["bytes_read"], 22_534);
    assert!(frames.iter().filter(|f| f["type"] == "artifact").all(|f| f["artifact"].get("timestamp").is_none()));
    let out = serde_json::to_string(&frames).unwrap();
    assert!(!out.contains("Version string") && !out.contains("5.7.1") && !out.contains("private-profile"));
}
