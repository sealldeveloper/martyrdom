#![cfg(unix)]
//! Synthetic only: documented field shape, NOT complete app-authored fixture.
//! Zoom format/version compatibility and native Windows runtime unvalidated.
use std::{io::Cursor, path::Path};
use martyrdom_zoom_qos::protocol::{run_protocol, run_protocol_with_limit};
use serde_json::{Value, json};

const SOURCE: &str = "Users/private-profile/AppData/Roaming/Zoom/logs/tpstat/tp_stat_12345678915_0.log";
const PRIVATE: &str = "PRIVATE_PARTICIPANT_ACCOUNT_OR_PATH_NEVER_OUTPUT";
const SAMPLE: &str = "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"avgLoss\":\"0.25%\",\"jitter\":\"4ms\",\"latency\":\"7ms\",\"maxLoss\":\"0%\"},\"sendInfo\":{\"latency\":\"N/A\"}},\"video\":{\"recvInfo\":{\"fps\":\"12fps\",\"res\":\"256*144\"}},\"share\":{\"sendInfo\":{\"fps\":\"19fps\",\"res\":\"1920*1080\"}},\"unknown\":{\"participant\":\"PRIVATE_PARTICIPANT_ACCOUNT_OR_PATH_NEVER_OUTPUT\"}}\n";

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
    for forbidden in [PRIVATE, "12345678915", "private-profile"] { assert!(!output.contains(forbidden)); }
}
#[test]
fn synthetic_allowlisted_units_raw_time_no_identifiers_or_utc() {
    let bytes = format!("{SAMPLE}{SAMPLE}");
    let (status, frames) = inspect(bytes.as_bytes()); status.unwrap();
    assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(),
        ["ready", "artifact", "artifact", "complete"]);
    let item = &frames[1]["artifact"];
    assert_eq!(item["type"], "app.zoom_qos_observation");
    assert_eq!(item["sensitivity"], "private");
    assert_eq!(item["attributes"], json!({
        "rawTimeStamp":1717654324777u64,
        "audio":{"recv":{"avgLossPercent":0.25,"maxLossPercent":0.0,"jitterMs":4.0,"latencyMs":7.0}},
        "video":{"recv":{"fps":12.0,"resolutionWidthPx":256,"resolutionHeightPx":144}},
        "share":{"send":{"fps":19.0,"resolutionWidthPx":1920,"resolutionHeightPx":1080}}
    }));
    assert!(item.get("timestamp").is_none());
    assert_eq!(item["provenance"], json!({"source":"zoom_autosave_qos_jsonl","lineNumber":1,
        "byteOffset":0,"parser":"org.martyrdom.app.zoom-qos","parserVersion":"0.1.0"}));
    assert_eq!(frames[2]["artifact"]["provenance"]["byteOffset"], SAMPLE.len());
    assert_eq!(frames[3]["stats"]["bytes_read"], bytes.len());
    assert_eq!(frames[3]["stats"]["artifacts"], 2);
    let output = serde_json::to_string(&frames).unwrap();
    for forbidden in [PRIVATE, "12345678915", "private-profile", "participant", "unknown", "source_path", "UTC"] {
        assert!(!output.contains(forbidden), "leaked {forbidden}");
    }
}
#[test]
fn accepts_crlf_and_omits_unavailable_metrics_without_fabricating_values() {
    let sample = "{\"timeStamp\":1,\"share\":{\"sendInfo\":{\"fps\":\"N/A\",\"res\":\"N/A\"},\"recvInfo\":{\"latency\":\"10.5ms\"}}}\r\n";
    let (status, frames) = inspect(sample.as_bytes()); status.unwrap();
    assert_eq!(frames[1]["artifact"]["attributes"],
        json!({"rawTimeStamp":1,"share":{"recv":{"latencyMs":10.5}}}));
    assert!(frames[1]["artifact"].get("timestamp").is_none());
}
#[test]
fn rejects_whole_file_on_invalid_second_line_duplicate_keys_and_truncation() {
    for bad in [
        "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"latency\":\"5ms\",\"latency\":\"6ms\"}}}\n",
        "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"foo\":{\"a\":1,\"a\":2},\"latency\":\"5ms\"}}}\n",
        "{\"timeStamp\":1717654324777,\"timeStamp\":1,\"audio\":{\"recvInfo\":{\"latency\":\"5ms\"}}}\n",
        "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"latency\":\"5ms\"}}},\n",
        "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"latency\":\"5ms\"}}}",
        "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"latency\":\"5ms\"}}}\n\n",
        "{\"timeStamp\":\"1717654324777\",\"audio\":{\"recvInfo\":{\"latency\":\"5ms\"}}}\n",
        "{\"timeStamp\":1717654324777.0,\"audio\":{\"recvInfo\":{\"latency\":\"5ms\"}}}\n",
        "{\"timeStamp\":-5,\"audio\":{\"recvInfo\":{\"latency\":\"5ms\"}}}\n",
        "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"latency\":\"N/A\"}}}\n",
        "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"latency\":\"5s\"}}}\n",
        "{\"timeStamp\":1717654324777,\"audio\":{\"recvInfo\":{\"avgLoss\":\"101%\"}}}\n",
        "{\"timeStamp\":1717654324777,\"video\":{\"sendInfo\":{\"res\":\"1920x1080\"}}}\n",
        "{\"timeStamp\":1717654324777,\"video\":{\"sendInfo\":{\"res\":\"0*1080\"}}}\n",
        "{\"timeStamp\":1717654324777,\"video\":{\"sendInfo\":{\"fps\":\"NaNfps\"}}}\n",
    ] {
        reject(format!("{SAMPLE}{bad}").as_bytes(), "MALFORMED_ZOOM_QOS");
    }
    let mut invalid = SAMPLE.as_bytes().to_vec(); invalid.extend(b"\xff\n"); reject(&invalid, "MALFORMED_ZOOM_QOS");
    let mut nul = SAMPLE.as_bytes().to_vec(); nul.extend(b"\0\n"); reject(&nul, "MALFORMED_ZOOM_QOS");
    reject(format!("{SAMPLE}{}\n", "x".repeat(16 * 1024)).as_bytes(), "MALFORMED_ZOOM_QOS");
    let long_valid = format!("{{\"timeStamp\":1717654324777,\"audio\":{{\"recvInfo\":{{\"latency\":\"5ms\"}}}},\"pad\":\"{}\"}}\n", "x".repeat(16 * 1024));
    let (status, frames) = inspect(format!("{SAMPLE}{long_valid}").as_bytes());
    status.unwrap();
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 2);
    let (status, frames) = inspect(SAMPLE.repeat(8001).as_bytes());
    status.unwrap();
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 8001);
}
#[test]
fn rejects_unsafe_sources_staging_prefix_and_protocol_keys() {
    let dir = tempfile::tempdir().unwrap(); let file = dir.path().join("staged"); std::fs::write(&file, SAMPLE).unwrap();
    let missing = dir.path().join("absent");
    for source in ["Users/a/AppData/Local/Zoom/logs/tpstat/tp_stat_123_0.log",
        "Users/a/AppData/Roaming/Zoom/logs/tp_stat_123_0.log",
        "Users/a/AppData/Roaming/Zoom/logs/tpstat/sub/tp_stat_123_0.log",
        "Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_ID_0.log",
        "Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.log:ADS",
        "Users/a/AppData/Roaming/Zoom/logs/tpstat/../tp_stat_123_0.log",
        "//server/Users/a/AppData/Roaming/Zoom/logs/tpstat/tp_stat_123_0.log"] {
        assert_eq!(inspect_file(&missing, json!({"source_path":source,"size":1}), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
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
        (&file, json!({"source_path":SOURCE,"size":SAMPLE.len(),"basename":"fake.log"}), vec![], json!({}), "UNSUPPORTED_INPUT"),
    ] {
        let (status, frames) = inspect_file(path, meta, &companions, config);
        assert_eq!(status.unwrap_err(), code);
        assert!(!frames.iter().any(|f| f["type"] == "artifact" || f["type"] == "complete"));
    }
    let linked_parent = dir.path().join("linked-parent");
    std::os::unix::fs::symlink(dir.path(), &linked_parent).unwrap();
    assert_eq!(inspect_file(&linked_parent.join("staged"), metadata.clone(), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let symlink = dir.path().join("link"); std::os::unix::fs::symlink(&file, &symlink).unwrap();
    assert_eq!(inspect_file(&symlink, metadata.clone(), &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    assert_eq!(inspect_file(&fifo, metadata, &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let duplicate = format!("{{\"type\":\"start\",\"protocol\":\"martyrdom.plugin/v1\",\"run_id\":\"t\"}}\n{{\"type\":\"input\",\"input_id\":\"x\",\"staged_path\":\"/nonexistent\",\"metadata\":{{\"source_path\":\"{SOURCE}\",\"source_path\":\"{SOURCE}\",\"size\":1}}}}\n");
    assert_eq!(run_protocol(Cursor::new(duplicate.into_bytes()), Vec::new()).unwrap_err().code(), "PROTOCOL_ERROR");
    let filename_derived = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"t"}),
        json!({"type":"input","input_id":"id-12345678915","staged_path":file,
            "metadata":{"source_path":SOURCE,"size":SAMPLE.len()}})].iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut out = Vec::new();
    assert_eq!(run_protocol(Cursor::new(filename_derived.into_bytes()), &mut out).unwrap_err().code(), "UNSUPPORTED_INPUT");
    assert!(!String::from_utf8(out).unwrap().contains("12345678915"));
}
#[test]
fn output_cap_and_cancel_never_emit_success() {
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
