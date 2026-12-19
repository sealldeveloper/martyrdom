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

#[test]
fn non_firmware_headers_skip_scanning_immediately() {
    let temp = tempdir().unwrap();
    let mut pe = vec![0u8; 64 * 1024];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");

    let mut png = vec![0u8; 64 * 1024];
    png[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut sqlite = vec![0u8; 64 * 1024];
    sqlite[..16].copy_from_slice(b"SQLite format 3\0");

    let mut zip = vec![0u8; 64 * 1024];
    zip[..4].copy_from_slice(b"PK\x03\x04");

    let text = vec![b'A'; 64 * 1024];

    for (name, bytes) in [
        ("app.bin", pe),
        ("icon.bin", png),
        ("cache.bin", sqlite),
        ("bundle.bin", zip),
        ("readme.bin", text),
    ] {
        let path = temp.path().join(name);
        std::fs::write(&path, &bytes).unwrap();
        let mut sink = CollectingSink::default();
        let stats = parse_input(
            &input(path),
            &ParseConfig::default(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 0, "{name} should emit no firmware artifacts");
        assert!(stats.scan_complete, "{name} should finish cleanly");
        assert!(
            stats.bytes_scanned <= 4096,
            "{name} scanned {} bytes instead of stopping after 4 KiB header",
            stats.bytes_scanned
        );
    }
}

#[test]
fn noisy_two_byte_magic_patterns_do_not_trigger_match_limits() {
    let temp = tempdir().unwrap();
    let mut noisy = Vec::with_capacity(256 * 1024);
    for _ in 0..2000 {
        noisy.extend_from_slice(&[0xaa, 0x50, 0xff, 0xff, 0x85, 0x19, 0x00, 0x00, 0, 0, 0, 0]);
    }
    let path = temp.path().join("noise.bin");
    std::fs::write(&path, &noisy).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path),
        &ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 0);
    assert!(
        !sink.warnings.iter().any(|w| w.code == "MATCH_LIMIT"),
        "invalid 2-byte noise should be pre-filtered without hitting MATCH_LIMIT"
    );
}
