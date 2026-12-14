use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_windows_usn::{CollectingSink, InputMessage, ParseConfig, PluginError, parse_input};
use serde_json::{Map, Value};

fn fixture() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/synthetic-v2-v3.j")
}

fn input(path: std::path::PathBuf) -> InputMessage {
    InputMessage {
        input_id: "usn".into(),
        object_id: Some(Value::String("tsk:$UsnJrnl:$J".into())),
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            Value::String("/$Extend/$UsnJrnl:$J".into()),
        )]),
    }
}

#[test]
fn parses_v2_and_v3_with_lossless_identifiers_and_timestamps() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture()),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("synthetic USN fixture must parse");

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.records_seen, 2);
    assert_eq!(stats.zero_padding_bytes, 4096 + 64);
    assert!(!stats.partial);
    assert!(sink.warnings.is_empty());

    let v2 = &sink.artifacts[0];
    assert_eq!(v2.artifact_type, "fs.usn_record");
    assert_eq!(v2.category, "file-system");
    assert_eq!(
        v2.timestamp.as_deref(),
        Some("2024-01-01T00:00:00.000000000Z")
    );
    assert_eq!(v2.attributes["recordVersion"]["major"], 2);
    assert_eq!(v2.attributes["recordIndex"], "0");
    assert_eq!(v2.attributes["recordLength"], "80");
    assert_eq!(v2.attributes["usn"], "123456789");
    assert_eq!(v2.attributes["usnRawUnsigned"], "123456789");
    assert_eq!(v2.attributes["filename"], "report.txt");
    assert_eq!(v2.attributes["filenameScope"], "basename-only");
    assert_eq!(v2.attributes["pathResolved"], false);
    assert_eq!(
        v2.attributes["fileReference"]["raw"],
        ((7u64 << 48) | 42).to_string()
    );
    assert_eq!(v2.attributes["fileReference"]["recordNumber"], "42");
    assert_eq!(v2.attributes["fileReference"]["sequenceNumber"], "7");
    assert_eq!(v2.attributes["parentFileReference"]["recordNumber"], "5");
    assert_eq!(
        v2.attributes["timestamps"]["journal_recorded"]["raw"],
        "133485408000000000"
    );
    assert_eq!(
        v2.attributes["timestamps"]["journal_recorded"]["sourceField"],
        "USN_RECORD_V2.TimeStamp"
    );
    assert_eq!(
        v2.attributes["timestamps"]["journal_recorded"]["normalizedUtc"],
        "2024-01-01T00:00:00.000000000Z"
    );
    assert_eq!(v2.attributes["lifecycle"]["fileCreateReasonPresent"], true);
    assert_eq!(v2.attributes["lifecycle"]["fileDeleteReasonPresent"], false);
    assert_eq!(
        v2.attributes["lifecycle"]["basis"],
        "USN reason bitmask only; not current file state"
    );
    assert!(
        v2.attributes["reason"]["flags"]
            .as_array()
            .unwrap()
            .contains(&Value::String("USN_REASON_FILE_CREATE".into()))
    );
    assert_eq!(v2.attributes["recordProvenance"]["byteOffset"], "4096");
    assert_eq!(v2.provenance.byte_offset, 4096);
    assert_eq!(v2.provenance.byte_length, 80);

    let v3 = &sink.artifacts[1];
    assert_eq!(v3.attributes["recordVersion"]["major"], 3);
    assert_eq!(v3.attributes["recordIndex"], "1");
    assert_eq!(v3.attributes["recordLength"], "104");
    assert_eq!(v3.attributes["usn"], "9223372036854775000");
    assert_eq!(v3.attributes["usnRawUnsigned"], "9223372036854775000");
    assert_eq!(v3.attributes["filename"], "old-name.docx");
    assert_eq!(
        v3.attributes["fileReference"]["rawLittleEndianHex"],
        "000102030405060708090A0B0C0D0E0F"
    );
    assert_eq!(
        v3.attributes["fileReference"]["low64"],
        "506097522914230528"
    );
    assert_eq!(
        v3.attributes["fileReference"]["high64"],
        "1084818905618843912"
    );
    assert_eq!(v3.attributes["rename"]["role"], "old-name");
    assert_eq!(v3.attributes["rename"]["paired"], false);
    assert_eq!(v3.attributes["rename"]["pathResolved"], false);
    assert_eq!(v3.attributes["recordProvenance"]["byteOffset"], "4176");
}

#[test]
fn consecutive_growing_and_shrinking_envelopes_keep_record_boundaries() {
    let fixture = std::fs::read(fixture()).unwrap();
    let v2 = &fixture[4096..4176];
    let v3 = &fixture[4176..4280];
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("alternating.j");
    let mut journal = Vec::new();
    for bytes in [v2, v3, v2, v3] {
        journal.extend_from_slice(bytes);
    }
    std::fs::write(&path, journal).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.records_seen, 4);
    assert_eq!(stats.artifacts, 4);
    assert_eq!(stats.bytes_scanned, 368);
    assert!(!stats.partial);
    assert!(sink.warnings.is_empty());
    assert_eq!(
        sink.artifacts
            .iter()
            .map(|artifact| (
                artifact.provenance.byte_offset,
                artifact.provenance.byte_length,
                artifact.attributes["filename"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        vec![
            (0, 80, "report.txt"),
            (80, 104, "old-name.docx"),
            (184, 80, "report.txt"),
            (264, 104, "old-name.docx")
        ],
    );
}

#[test]
fn stops_at_malformed_data_and_does_not_resynchronize_into_fake_slack() {
    let fixture = std::fs::read(fixture()).unwrap();
    let valid = &fixture[4096..4176];
    let mut evidence = valid.to_vec();
    evidence.extend_from_slice(&[7, 0, 0, 0, 2, 0, 0, 0]);
    evidence.extend_from_slice(valid);

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("malformed.j");
    std::fs::write(&path, evidence).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("a validated prefix is retained");

    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.malformed_records, 1);
    assert!(stats.partial);
    assert_eq!(stats.partial_reason.as_deref(), Some("malformed_record"));
    assert_eq!(sink.warnings.len(), 1);
    assert_eq!(sink.warnings[0].code, "MALFORMED_USN_RECORD");
    assert!(sink.warnings[0].message.contains("no resynchronization"));
}

#[test]
fn malformed_first_record_fails_closed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("garbage.j");
    std::fs::write(&path, [64, 0, 0, 0, 99, 0, 0, 0]).unwrap();
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input(path),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    );
    assert!(matches!(result, Err(PluginError::Malformed(_))));
    assert!(sink.artifacts.is_empty());
    assert_eq!(sink.warnings[0].code, "MALFORMED_USN_RECORD");
}

#[test]
fn zero_only_sparse_stream_is_an_honest_empty_result() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("empty.j");
    std::fs::write(&path, vec![0u8; 8192]).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert_eq!(stats.zero_padding_bytes, 8192);
    assert!(sink.artifacts.is_empty());
    assert!(sink.warnings.is_empty());
}

#[test]
fn honors_cancellation_before_reading() {
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input(fixture()),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    );
    assert!(matches!(result, Err(PluginError::Cancelled)));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn validates_configuration_bounds() {
    assert!(ParseConfig::from_json(&serde_json::json!({"maxRecords":0})).is_err());
    assert!(ParseConfig::from_json(&serde_json::json!({"maxRecordBytes":1048577})).is_err());
    assert!(ParseConfig::from_json(&serde_json::json!({"maxFilenameBytes":"large"})).is_err());
}
