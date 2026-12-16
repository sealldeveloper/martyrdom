use std::sync::atomic::AtomicBool;

use martyrdom_firmware_layout::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};
use tempfile::tempdir;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn input(path: std::path::PathBuf) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        Value::String("/evidence/firmware.bin".into()),
    );
    InputMessage {
        input_id: "firmware-1".into(),
        object_id: Some(Value::String("object-7".into())),
        staged_path: path,
        companions: vec![],
        metadata,
    }
}

#[test]
fn characterizes_synthetic_layout_with_exact_offsets() {
    let expected: Value = serde_json::from_slice(
        &std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("expected/synthetic-firmware.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("synthetic-firmware.bin")),
        &ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 9);
    assert!(stats.scan_complete);
    for (kind, count) in expected["artifact_counts"].as_object().unwrap() {
        assert_eq!(
            sink.artifacts
                .iter()
                .filter(|a| &a.artifact_type == kind)
                .count() as u64,
            count.as_u64().unwrap()
        );
    }
    let esp_table = sink
        .artifacts
        .iter()
        .find(|a| {
            a.attributes.get("format").and_then(Value::as_str) == Some("esp32-partition-table")
        })
        .unwrap();
    assert_eq!(
        esp_table.attributes["offset"],
        expected["offsets"]["esp_table"]
    );
    assert_eq!(esp_table.provenance.source, "/evidence/firmware.bin");
    assert_eq!(esp_table.attributes["source_object_id"], "object-7");
    assert_eq!(esp_table.provenance.byte_ranges[0].offset, 0x8000);

    for wanted in expected["partitions"].as_array().unwrap() {
        let actual = sink
            .artifacts
            .iter()
            .find(|artifact| {
                artifact.artifact_type == "firmware.partition"
                    && artifact.attributes.get("label") == wanted.get("label")
            })
            .unwrap();
        assert_eq!(actual.attributes["partition_offset"], wanted["offset"]);
        assert_eq!(actual.attributes["partition_size"], wanted["size"]);
    }
    for (filesystem, key) in [
        ("squashfs", "squashfs"),
        ("cpio-newc", "cpio"),
        ("ubi", "ubi"),
        ("jffs2", "jffs2"),
    ] {
        let actual = sink
            .artifacts
            .iter()
            .find(|a| a.attributes.get("filesystem").and_then(Value::as_str) == Some(filesystem))
            .unwrap();
        assert_eq!(actual.attributes["offset"], expected["offsets"][key]);
        assert!(actual.provenance.byte_ranges[0].length > 0);
    }
    let uimage = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("format").and_then(Value::as_str) == Some("u-boot-uimage"))
        .unwrap();
    assert_eq!(uimage.attributes["offset"], expected["offsets"]["uimage"]);
    assert_eq!(uimage.attributes["header_crc_valid"], true);
}

#[test]
fn bounded_scan_reports_incomplete_without_reading_later_signatures() {
    let mut config = ParseConfig::default();
    config.max_scan_bytes = 0x10000;
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(fixture("synthetic-firmware.bin")),
        &config,
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert!(!stats.scan_complete);
    assert_eq!(stats.bytes_scanned, 0x10000);
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "SCAN_TRUNCATED")
    );
    assert!(!sink.artifacts.iter().any(|artifact| {
        artifact
            .attributes
            .get("filesystem")
            .and_then(Value::as_str)
            == Some("squashfs")
    }));
}

#[test]
fn rejects_files_over_the_configured_input_limit() {
    let mut config = ParseConfig::default();
    config.max_input_bytes = 32;
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input(fixture("synthetic-firmware.bin")),
        &config,
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::InputTooLarge { .. }));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn false_magic_without_structural_validation_is_not_emitted() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("false.bin");
    std::fs::write(
        &path,
        b"hsqs UBI# 070701 \x85\x19 \x27\x05\x19\x56 \xaa\x50",
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path),
        &ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
}

#[test]
fn cancellation_is_checked_before_io() {
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input(fixture("synthetic-firmware.bin")),
        &ParseConfig::default(),
        &AtomicBool::new(true),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}
