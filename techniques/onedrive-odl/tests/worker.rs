#![cfg(unix)]
//! Offline synthetic structural fixtures, not evidence from a OneDrive installation.
use std::{io::{Cursor, Write}, path::Path};
use flate2::{write::GzEncoder, Compression};
use martyrdom_onedrive_odl::protocol::{run_protocol, run_protocol_with_limit};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PLAIN_SOURCE: &str = "Users/test/AppData/Local/Microsoft/OneDrive/logs/Personal/sample.odl";
const GZIP_SOURCE: &str = "Users/test/AppData/Local/Microsoft/OneDrive/logs/Business1/sample.odlgz";

fn record(payload: &[u8]) -> Vec<u8> {
    let filename = b"Code.cpp";
    let function = b"Code::Dispatch";
    let size = 12 + filename.len() + function.len() + payload.len();
    let mut out = Vec::new();
    out.extend(b"\xcc\xdd\xee\xff\0\0\0\0");
    out.extend(1_669_333_291_913_u64.to_le_bytes());
    out.extend([0; 32]);
    out.extend((size as u32).to_le_bytes());
    out.extend([0; 4]);
    out.extend((filename.len() as u32).to_le_bytes());
    out.extend(filename);
    out.extend([0; 4]);
    out.extend((function.len() as u32).to_le_bytes());
    out.extend(function);
    out.extend(payload);
    out
}

fn document(records: &[u8], zipped: bool) -> Vec<u8> {
    let mut header = vec![0_u8; 256];
    header[..8].copy_from_slice(b"EBFGONED");
    header[8..12].copy_from_slice(&2_u32.to_le_bytes());
    if zipped {
        let mut compressor = GzEncoder::new(Vec::new(), Compression::default());
        compressor.write_all(records).unwrap();
        header.extend(compressor.finish().unwrap());
    } else { header.extend(records); }
    header
}

fn inspect_file(path: &Path, source: &str, size: Option<u64>, companions: &[&str], config: Value)
    -> (Result<(), String>, Vec<Value>) {
    let mut frames = vec![json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config})];
    let mut metadata = json!({"source_path":source});
    if let Some(size) = size { metadata["size"] = json!(size); }
    frames.push(json!({"type":"input","input_id":"one","staged_path":path,"companions":companions,"metadata":metadata}));
    frames.push(json!({"type":"finish"}));
    let input = frames.iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut output = Vec::new();
    let status = run_protocol(Cursor::new(input.into_bytes()), &mut output).map_err(|e| e.code().to_owned());
    let output = String::from_utf8(output).unwrap().lines().map(|s| serde_json::from_str(s).unwrap()).collect();
    (status, output)
}
fn inspect(bytes: &[u8], source: &str) -> (Result<(), String>, Vec<Value>) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("opaque-staged-file");
    std::fs::write(&path, bytes).unwrap();
    inspect_file(&path, source, Some(bytes.len() as u64), &[], json!({}))
}

#[test]
fn plain_and_gzip_emit_only_bounded_structural_timestamps() {
    let marker = b"UNREAD_PRIVATE_PARAM_TOKEN";
    for (zipped, source, path) in [(false, PLAIN_SOURCE, "/file-byte-offset/256"),
        (true, GZIP_SOURCE, "/inflated-byte-offset/0")] {
        let bytes = document(&record(marker), zipped);
        let (status, frames) = inspect(&bytes, source);
        status.unwrap();
        assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(),
            ["ready", "artifact", "complete"]);
        let artifact = &frames[1]["artifact"];
        assert_eq!(artifact["type"], "cloud.onedrive_odl_record");
        assert_eq!(artifact["timestamp"], "2022-11-24T23:41:31.913Z");
        assert_eq!(artifact["attributes"], json!({"code_filename":"Code.cpp",
            "code_function_name":"Code::Dispatch"}));
        assert_eq!(artifact["provenance"]["source"], source);
        assert_eq!(artifact["provenance"]["recordPath"], path);
        assert_eq!(frames[2]["stats"]["artifacts"], 1);
        assert!(!serde_json::to_string(&frames).unwrap().contains("UNREAD_PRIVATE_PARAM_TOKEN"));
    }
}

#[test]
fn bad_signature_header_length_record_timestamp_and_trailer_fail_without_artifacts() {
    let base = document(&record(b"secret parameter"), false);
    let mut cases = Vec::new();
    let mut wrong = base.clone(); wrong[0] ^= 1; cases.push(wrong);
    let mut wrong = base.clone(); wrong[8] = 3; cases.push(wrong);
    let mut wrong = base.clone(); wrong[256] ^= 1; cases.push(wrong);
    let mut wrong = base.clone(); wrong[256 + 48..256 + 52].copy_from_slice(&u32::MAX.to_le_bytes()); cases.push(wrong);
    let mut wrong = base.clone(); wrong[256 + 8..256 + 16].fill(0); cases.push(wrong);
    let mut wrong = base.clone(); wrong.extend(b"TRAILING_SECRET"); cases.push(wrong);
    let mut wrong = base.clone(); wrong.truncate(260); cases.push(wrong);
    let mut wrong = base.clone(); wrong[256 + 60] = b'/'; cases.push(wrong);
    for bytes in cases {
        let (status, frames) = inspect(&bytes, PLAIN_SOURCE);
        assert_eq!(status.unwrap_err(), "MALFORMED_ODL");
        assert_eq!(frames.last().unwrap()["code"], "MALFORMED_ODL");
        assert!(!frames.iter().any(|f| f["type"] == "artifact" || f["type"] == "complete"));
        assert!(!serde_json::to_string(&frames).unwrap().contains("SECRET"));
    }
}

#[test]
fn corrupt_crc_trailing_gzip_and_expansion_bomb_fail_closed() {
    let mut corrupted = document(&record(b"SECRET"), true);
    *corrupted.last_mut().unwrap() ^= 0xAA;
    let (status, frames) = inspect(&corrupted, GZIP_SOURCE);
    assert_eq!(status.unwrap_err(), "MALFORMED_ODL");
    assert!(!frames.iter().any(|f| f["type"] == "artifact"));
    let mut trailing = document(&record(b"secret"), true);
    trailing.extend(b"OTHER_MEMBER");
    assert_eq!(inspect(&trailing, GZIP_SOURCE).0.unwrap_err(), "MALFORMED_ODL");
    let bomb = document(&vec![b'x';16 * 1024 * 1024 + 1], true);
    assert_eq!(inspect(&bomb, GZIP_SOURCE).0.unwrap_err(), "EXPANDED_LIMIT");
}

#[test]
fn noncanonical_source_does_not_read_file_and_input_limits_fail() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("missing");
    for source in ["Users/test/AppData/Local/Microsoft/OneDrive/logs/Business2/a.odl",
        "Users/test/AppData/Local/Microsoft/OneDrive/logs/Personal/a.odl/sub",
        "Users/test/AppData/Local/Microsoft/OneDrive/logs/Common/../a.odl"] {
        let (status, frames) = inspect_file(&missing, source, None, &[], json!({}));
        status.unwrap();
        assert_eq!(frames[1]["code"], "UNSUPPORTED_ONEDRIVE_SOURCE");
        assert_eq!(frames[2]["stats"]["artifacts"], 0);
    }
    let bytes = document(&record(b"secret"), false);
    let path = temp.path().join("staged");
    std::fs::write(&path, bytes).unwrap();
    assert_eq!(inspect_file(&path, PLAIN_SOURCE, Some(999), &[], json!({})).0.unwrap_err(), "PROTOCOL_ERROR");
    assert_eq!(inspect_file(&path, PLAIN_SOURCE, None, &["/companion"], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    assert_eq!(inspect_file(&path, PLAIN_SOURCE, None, &[], json!({"maxInputBytes":128})).0.unwrap_err(), "INPUT_LIMIT");
    assert_eq!(inspect_file(&path, PLAIN_SOURCE, None, &[], json!({"decodeStrings":true})).0.unwrap_err(), "INVALID_CONFIG");
    let link = temp.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert_eq!(inspect_file(&link, PLAIN_SOURCE, None, &[], json!({})).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let oversized = temp.path().join("oversized");
    std::fs::write(&oversized, vec![0; 5 * 1024 * 1024 + 1]).unwrap();
    assert_eq!(inspect_file(&oversized, PLAIN_SOURCE, None, &[], json!({"maxInputBytes": 5 * 1024 * 1024})).0.unwrap_err(), "INPUT_LIMIT");
    assert_eq!(inspect(&document(&record(b""), false), GZIP_SOURCE).0.unwrap_err(), "MALFORMED_ODL");
    assert_eq!(inspect(&document(&record(b""), true), PLAIN_SOURCE).0.unwrap_err(), "MALFORMED_ODL");
}

#[test]
fn cancellation_and_output_cap_never_emit_successful_completion() {
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"cancel"}), json!({"type":"finish"})]
        .iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut output = Vec::new();
    let outcome = run_protocol(Cursor::new(input.into_bytes()), &mut output);
    assert_eq!(outcome.unwrap_err().code(), "CANCELLED");
    assert!(!String::from_utf8(output).unwrap().contains("complete"));

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("staged");
    std::fs::write(&path, document(&record(b""), false)).unwrap();
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"one","staged_path":path,
            "metadata":{"source_path":PLAIN_SOURCE}}), json!({"type":"finish"})]
        .iter().map(|f| format!("{f}\n")).collect::<String>();
    let mut output = Vec::new();
    let outcome = run_protocol_with_limit(Cursor::new(input.into_bytes()), &mut output, 75);
    assert_eq!(outcome.unwrap_err().code(), "OUTPUT_LIMIT");
    assert!(!String::from_utf8(output).unwrap().contains("complete"));
}

#[test]
fn emits_more_than_ten_thousand_records_without_cap() {
    let mut records = Vec::new();
    let item = record(b"");
    for _ in 0..10_001 { records.extend_from_slice(&item); }
    let (status, frames) = inspect(&document(&records, false), PLAIN_SOURCE);
    status.unwrap();
    assert_eq!(frames.iter().filter(|f| f["type"] == "artifact").count(), 10_001);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 10_001);
}

#[test]
fn opt_in_real_plaso_fixture_exact_hash_and_count() {
    let Ok(path) = std::env::var("MARTYRDOM_ONEDRIVE_ODL_FIXTURE") else { return; };
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 85_120);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)),
        "c15a4597a12074fcf352cd8abc7873ba4a7b6a773cfa32f6a80349226170f417");
    let (status, frames) = inspect(&bytes, GZIP_SOURCE);
    status.unwrap();
    assert_eq!(frames.iter().filter(|f| f["type"] == "artifact").count(), 3_038);
    assert_eq!(frames[1]["artifact"]["provenance"]["recordPath"], "/inflated-byte-offset/0");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 3_038);
}
