#![cfg(unix)]
//! All synthetic fixtures below are invented. The W3C public log is opt-in and never bundled.
use std::{io::Cursor, path::Path};
use martyrdom_mirc_logs::protocol::{run_protocol, run_protocol_with_limit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SOURCE: &str = "Users/research/AppData/Roaming/mIRC/logs/#example.log";
const PRIVATE: &str = "SECRET_NICK_PASSWORD_MESSAGE_TOKEN";
const HEADER: &str = "Session Start: Thu Feb 29 01:02:03 2024\r\n";
fn sample() -> Vec<u8> {
    format!("\r\n{HEADER}Session Ident: #{PRIVATE}\r\n*** Now talking in #{PRIVATE}\r\n<{PRIVATE}> chat content {PRIVATE}\r\n* {PRIVATE} changed modes\r\n").into_bytes()
}
fn inspect_file(path: &Path, source: &str, size: Option<u64>, config: Value,
    companions: &[&str]) -> (Result<(), String>, Vec<Value>) {
    let mut metadata = json!({"source_path":source});
    if let Some(size) = size { metadata["size"] = json!(size); }
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config}),
        json!({"type":"input","input_id":"one","staged_path":path,"companions":companions,"metadata":metadata}),
        json!({"type":"finish"})].iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut out = Vec::new();
    let result = run_protocol(Cursor::new(input.into_bytes()), &mut out).map_err(|e| e.code().to_owned());
    let frames = String::from_utf8(out).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    (result, frames)
}
fn inspect(bytes: &[u8], source: &str) -> (Result<(), String>, Vec<Value>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("opaque-staged");
    std::fs::write(&path, bytes).unwrap();
    inspect_file(&path, source, Some(bytes.len() as u64), json!({}), &[])
}

#[test]
fn emits_only_one_private_unzoned_structural_marker() {
    let (result, frames) = inspect(&sample(), SOURCE);
    result.unwrap();
    assert_eq!(frames.iter().map(|frame| frame["type"].as_str().unwrap()).collect::<Vec<_>>(),
        ["ready", "artifact", "complete"]);
    let artifact = &frames[1]["artifact"];
    assert_eq!(artifact["type"], "chat.mirc_log_session");
    assert_eq!(artifact["sensitivity"], "private");
    assert_eq!(artifact["attributes"], json!({"event_kind":"session_start",
        "local_clock":"Thu Feb 29 01:02:03 2024", "clock_basis":"source_wall_clock_without_timezone"}));
    assert_eq!(artifact["provenance"]["recordPath"], "/line/2");
    assert_eq!(artifact["provenance"]["source"], "mIRC user log (path withheld)");
    assert!(!serde_json::to_string(&frames).unwrap().contains("#example.log"));
    assert!(artifact.get("timestamp").is_none());
    assert_eq!(frames[2]["stats"]["artifacts"], 1);
    assert!(!serde_json::to_string(&frames).unwrap().contains(PRIVATE));
    let sensitive_source = format!("Users/research/AppData/Roaming/mIRC/logs/#{PRIVATE}.log");
    let (result, frames) = inspect(&sample(), &sensitive_source);
    result.unwrap();
    assert!(!serde_json::to_string(&frames).unwrap().contains(PRIVATE));
}

#[test]
fn absent_or_custom_timestamps_are_unsupported_not_no_history() {
    for bytes in [b"<nick> message\n".as_slice(), b"[2024-02-29 01:02] <nick> message\n",
        b"Session Start: Tue Feb 29 01:02:03 2024\nSession Ident: #test\n",
        b"Session Start: Thu Feb 29 01:02:03 2024 +1100\nSession Ident: #test\n",
        b"".as_slice(), b"Session Start: Thu Feb 29 01:02:03 2024"] {
        let (result, frames) = inspect(bytes, SOURCE);
        result.unwrap();
        assert_eq!(frames[1]["code"], "UNSUPPORTED_MIRC_LOG_FORMAT");
        assert_eq!(frames[2]["stats"]["artifacts"], 0);
        assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    }
}

#[test]
fn corrupted_tail_fails_whole_file_before_artifact() {
    for suffix in [b"Session Start: Thu Feb 29 01:02:03 2024\n".as_slice(),
        b"totally-unrelated raw line\n", b"<bad nick\n", b"Session Close: Tue Feb 29 01:02:03 2024\n"] {
        let mut bytes = sample(); bytes.extend_from_slice(suffix);
        let (result, frames) = inspect(&bytes, SOURCE);
        assert_eq!(result.unwrap_err(), "MALFORMED_MIRC_LOG");
        assert!(!frames.iter().any(|frame| frame["type"] == "artifact" || frame["type"] == "complete"));
    }
}

#[test]
fn strict_path_rejection_precedes_staging_io() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nonexistent");
    for source in ["Users/u/Downloads/mIRC/logs/a.log", "Users/u/AppData/Roaming/mIRC/logs/network/a.log",
        "Users/u/AppData/Roaming/mIRC/logs/a.log-wal", "Users/u/AppData/Roaming/mIRC/logs/a.log:ads",
        "Users/u/AppData/Roaming/mIRC/logs/../a.log", "//server/Users/u/AppData/Roaming/mIRC/logs/a.log"] {
        let (result, frames) = inspect_file(&missing, source, None, json!({}), &[]);
        result.unwrap();
        assert_eq!(frames[1]["code"], "UNSUPPORTED_MIRC_LOG_SOURCE");
        assert_eq!(frames[2]["stats"]["bytes_read"], 0);
    }
}

#[test]
fn cap_config_companions_symlink_and_inconsistent_size_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("opaque"); std::fs::write(&file, sample()).unwrap();
    std::fs::write(dir.path().join("opaque-wal"), PRIVATE).unwrap();
    let (result, frames) = inspect_file(&file, SOURCE, None, json!({}), &[]);
    result.unwrap();
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1);
    assert!(!serde_json::to_string(&frames).unwrap().contains(PRIVATE));
    assert_eq!(inspect_file(&file, SOURCE, Some(1), json!({}), &[]).0.unwrap_err(), "PROTOCOL_ERROR");
    assert_eq!(inspect_file(&file, SOURCE, None, json!({"maxInputBytes":16}), &[]).0.unwrap_err(), "INPUT_LIMIT");
    assert_eq!(inspect_file(&file, SOURCE, None, json!({"extractChats":true}), &[]).0.unwrap_err(), "INVALID_CONFIG");
    assert_eq!(inspect_file(&file, SOURCE, None, json!({}), &["path-to-sidecar"]).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"one","staged_path":file,
            "metadata":{"source_path":SOURCE,"materialization":{"kind":"prefix"}}}), json!({"type":"finish"})]
        .iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut out = Vec::new();
    assert_eq!(run_protocol(Cursor::new(input.into_bytes()), &mut out).unwrap_err().code(), "UNSUPPORTED_INPUT");
    assert!(!String::from_utf8(out).unwrap().contains("\"type\":\"artifact\""));
    let link = dir.path().join("link"); std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(inspect_file(&link, SOURCE, None, json!({}), &[]).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let oversized = dir.path().join("big"); std::fs::write(&oversized, vec![0_u8; 1_048_577]).unwrap();
    assert_eq!(inspect_file(&oversized, SOURCE, None, json!({"maxInputBytes": 1_048_576}), &[]).0.unwrap_err(), "INPUT_LIMIT");
}

#[test]
fn hard_line_and_file_limits_reject_without_partial_output() {
    let mut long = sample(); long.extend(vec![b'X'; 8193]); long.push(b'\n');
    let (result, frames) = inspect(&long, SOURCE);
    assert_eq!(result.unwrap_err(), "MALFORMED_MIRC_LOG");
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    let mut long_valid = sample(); long_valid.extend_from_slice(b"*** "); long_valid.extend(vec![b'X'; 8193]); long_valid.push(b'\n');
    let (result, frames) = inspect(&long_valid, SOURCE);
    result.unwrap();
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1);
    let mut lines = sample();
    for _ in 0..10_001 { lines.extend_from_slice(b"*** status\n"); }
    let (result, frames) = inspect(&lines, SOURCE);
    assert_eq!(result.unwrap_err(), "RECORD_LIMIT");
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
}

#[test]
fn bounded_fuzzed_non_mirc_bytes_never_emit_artifacts() {
    for seed in 0..256_u64 {
        let mut x = seed + 1;
        let mut bytes = vec![0_u8; (seed as usize * 19) % 2048];
        for byte in &mut bytes { x ^= x << 13; x ^= x >> 7; x ^= x << 17; *byte = x as u8; }
        let (_, frames) = inspect(&bytes, SOURCE);
        assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
    }
}

#[test]
fn protocol_cancel_duplicate_id_and_output_ceiling_fail_closed() {
    let start = json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}});
    let input = [start.clone(), json!({"type":"cancel"}), json!({"type":"finish"})]
        .iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut out = Vec::new();
    assert_eq!(run_protocol(Cursor::new(input.into_bytes()), &mut out).unwrap_err().code(), "CANCELLED");
    assert!(!String::from_utf8(out).unwrap().contains("complete"));
    let dir = tempfile::tempdir().unwrap(); let file = dir.path().join("opaque");
    std::fs::write(&file, sample()).unwrap();
    let one = json!({"type":"input","input_id":"one","staged_path":file,
        "metadata":{"source_path":SOURCE}});
    let input = [start.clone(), one.clone(), one, json!({"type":"finish"})]
        .iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut out = Vec::new();
    assert_eq!(run_protocol(Cursor::new(input.into_bytes()), &mut out).unwrap_err().code(), "PROTOCOL_ERROR");
    assert_eq!(String::from_utf8(out).unwrap().matches("\"type\":\"artifact\"").count(), 1);
    let input = [start, json!({"type":"input","input_id":"one","staged_path":file,
        "metadata":{"source_path":SOURCE}}), json!({"type":"finish"})]
        .iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut out = Vec::new();
    assert_eq!(run_protocol_with_limit(Cursor::new(input.into_bytes()), &mut out, 75).unwrap_err().code(), "OUTPUT_LIMIT");
    assert!(!String::from_utf8(out).unwrap().contains("complete"));
}

#[test]
#[ignore = "requires MARTYRDOM_MIRC_LOG_FIXTURE set to the independently downloaded W3C log"]
fn optional_w3c_author_attributed_real_log_is_hash_gated() {
    let path = std::env::var("MARTYRDOM_MIRC_LOG_FIXTURE")
        .expect("set MARTYRDOM_MIRC_LOG_FIXTURE to the downloaded W3C log before running this ignored test");
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(bytes.len(), 8152);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)),
        "d3b6ed1ff59882d409233ffaca36824bc87cc3ecfa65f5658d3bb80bcd67cfcf");
    let (result, frames) = inspect(&bytes, SOURCE);
    result.unwrap();
    assert_eq!(frames.iter().filter(|frame| frame["type"] == "artifact").count(), 1);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1);
    assert_eq!(frames[1]["artifact"]["attributes"]["event_kind"], "session_start");
    assert!(frames[1]["artifact"].get("timestamp").is_none());
}
