use std::{
    fs,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_windows_recycle_bin::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, json};
use tempfile::tempdir;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}
fn input(path: std::path::PathBuf, source: &str) -> InputMessage {
    InputMessage {
        input_id: "input-1".into(),
        object_id: Some(json!("object-7")),
        staged_path: path,
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(source))]),
    }
}

#[test]
fn parses_v2_with_exact_offsets_sid_and_payload_correlation() {
    let mut value = input(
        fixture("$IABC123.txt"),
        r"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$IABC123.txt",
    );
    value.companions.push(fixture("$RABC123.txt"));
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &value,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.companions_examined, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.deleted_item");
    assert_eq!(
        artifact.attributes["original_path"],
        r"C:\Users\analyst\Documents\case notes.txt"
    );
    assert_eq!(artifact.attributes["original_size_bytes"], "79");
    assert_eq!(
        artifact.attributes["recycle_bin_sid"],
        "S-1-5-21-1-2-3-1001"
    );
    assert_eq!(artifact.attributes["expected_payload_name"], "$RABC123.txt");
    assert_eq!(artifact.attributes["payload_supplied"], true);
    assert_eq!(artifact.attributes["content_recovered"], false);
    assert_eq!(
        artifact.attributes["field_sources"]["original_path"]["byteOffset"],
        28
    );
    assert_eq!(artifact.provenance.byte_length, 112);
    assert_eq!(
        artifact.timestamp.as_deref(),
        Some("2024-07-01T02:03:04.123456000Z")
    );
}

#[test]
fn parses_fixed_length_v1_without_claiming_payload() {
    let value = input(
        fixture("$ILEGACY.bin"),
        "/$RECYCLE.BIN/S-1-5-18/$ILEGACY.bin",
    );
    let mut sink = CollectingSink::default();
    parse_input(
        &value,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["recycle_record_version"], 1);
    assert_eq!(
        artifact.attributes["original_path"],
        r"D:\evidence\legacy.bin"
    );
    assert_eq!(artifact.attributes["payload_state"], "not_supplied");
    assert_eq!(artifact.provenance.byte_length, 544);
}

#[test]
fn rejects_truncated_invalid_and_oversized_records() {
    let directory = tempdir().unwrap();
    let truncated = directory.path().join("$IBAD");
    fs::write(&truncated, [2u8; 12]).unwrap();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input(truncated, "/$Recycle.Bin/S-1-5-18/$IBAD"),
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::Malformed(_))
    ));

    let oversized = directory.path().join("$IHUGE");
    fs::write(&oversized, vec![0u8; 1024 * 1024 + 1]).unwrap();
    assert!(matches!(
        parse_input(
            &input(oversized, "/$Recycle.Bin/S-1-5-18/$IHUGE"),
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::InputTooLarge { .. })
    ));
}

#[test]
fn cancellation_happens_before_evidence_is_emitted() {
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input(
            fixture("$IABC123.txt"),
            "/$Recycle.Bin/S-1-5-18/$IABC123.txt",
        ),
        &ParseConfig::default(),
        cancelled,
        &mut sink,
    );
    assert!(matches!(result, Err(PluginError::Cancelled)));
    assert!(sink.artifacts.is_empty());
}
