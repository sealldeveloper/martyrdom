use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use postmortem_picture_analyzer::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};
use tempfile::NamedTempFile;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn input(name: &str, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: name.into(),
        object_id: Some(Value::String("file-42".into())),
        staged_path: fixture(name),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn extracts_curated_exif_xmp_iptc_timeline_and_geolocation() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("sample.jpg", "Users/alice/Pictures/harbour.jpg"),
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.formats["JPEG"], 1);
    assert_eq!(stats.metadata_sources["EXIF"], 1);
    assert_eq!(stats.metadata_sources["XMP"], 1);
    assert_eq!(stats.metadata_sources["IPTC-IIM"], 1);
    assert!(sink.warnings.is_empty(), "warnings: {:?}", sink.warnings);

    let image = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "media.image.metadata")
        .unwrap();
    assert_eq!(image.timestamp.as_deref(), Some("2024-05-05T21:08:09.123Z"));
    assert_eq!(image.attributes["width_px"], 64);
    assert_eq!(image.attributes["height_px"], 48);
    assert_eq!(image.attributes["camera_make"], "Acme Imaging");
    assert_eq!(image.attributes["camera_model"], "ForensicCam X1");
    assert_eq!(image.attributes["has_embedded_thumbnail"], true);
    assert_eq!(image.attributes["captured_at_raw"], "2024:05:06 07:08:09");
    assert_eq!(image.attributes["captured_at_timezone_known"], true);
    assert_eq!(image.attributes["iptc"]["city"], "Sydney");
    assert_eq!(image.attributes["xmp"]["title"], "Harbour test");
    assert!((image.attributes["latitude"].as_f64().unwrap() + 33.85).abs() < 1e-9);
    assert!((image.attributes["longitude"].as_f64().unwrap() - 151.2).abs() < 1e-9);
    assert_eq!(image.attributes["coordinate_system"], "WGS84");
    assert_eq!(image.sensitivity, "private");
    assert_eq!(image.provenance.source, "Users/alice/Pictures/harbour.jpg");
    assert!(
        image
            .provenance
            .fields
            .iter()
            .any(|field| field == "EXIF:GPS/GPSLatitude")
    );
    assert!(
        image
            .provenance
            .fields
            .iter()
            .any(|field| field == "IPTC:2:90")
    );
    assert!(
        image
            .provenance
            .metadata_blocks
            .iter()
            .any(|block| block.kind == "EXIF")
    );
    assert!(
        image
            .provenance
            .metadata_blocks
            .iter()
            .any(|block| block.kind == "XMP")
    );
    assert!(
        image
            .provenance
            .metadata_blocks
            .iter()
            .any(|block| block.kind.contains("IPTC"))
    );

    let location = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "geo.location")
        .unwrap();
    assert_eq!(location.attributes["location_kind"], "image_capture");
    assert!((location.attributes["latitude"].as_f64().unwrap() + 33.85).abs() < 1e-9);
    assert_eq!(location.timestamp, image.timestamp);

    let serialized = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!serialized.contains("Binary data"));
    assert!(!serialized.contains("thumbnail.jpg"));
    assert!(serialized.len() < 64 * 1024);
}

#[test]
fn parses_png_dimensions_and_xmp_without_decoding_pixels() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("sample-xmp.png", "Evidence/DCIM/SAMPLE-XMP.PNG"),
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["container_format"], "PNG");
    assert_eq!(artifact.attributes["width_px"], 80);
    assert_eq!(artifact.attributes["height_px"], 60);
    assert_eq!(artifact.attributes["camera_make"], "PNG Camera");
    assert_eq!(artifact.attributes["camera_model"], "Metadata Model");
    assert_eq!(artifact.timestamp.as_deref(), Some("2023-02-03T04:05:06Z"));
    assert_eq!(artifact.attributes["geolocation_ready"], false);
}

#[test]
fn cancellation_is_checked_before_io() {
    let cancelled = Arc::new(AtomicBool::new(false));
    cancelled.store(true, Ordering::Relaxed);
    let error = parse_input(
        &input("sample.jpg", "sample.jpg"),
        &ParseConfig::default(),
        cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}

#[test]
fn rejects_non_images_and_oversized_inputs() {
    let file = NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"not an image").unwrap();
    let bad_input = InputMessage {
        input_id: "bad".into(),
        object_id: None,
        staged_path: file.path().into(),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let error = parse_input(
        &bad_input,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::UnsupportedInput(_)));

    let config = ParseConfig::from_json(&serde_json::json!({"maxInputBytes": 1024})).unwrap();
    let error = parse_input(
        &input("sample.jpg", "sample.jpg"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::InputTooLarge { .. }));
}
