use std::sync::{Arc, atomic::AtomicBool};

use postmortem_dji_drone::{CollectingSink, InputMessage, ParseConfig, PluginError, parse_input};
use serde_json::{Map, Value, json};

fn input(name: &str) -> InputMessage {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    InputMessage {
        input_id: name.into(),
        object_id: Some(json!(42)),
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            Value::String(format!("evidence/DJI/{name}")),
        )]),
    }
}

#[test]
fn parses_crc_valid_v3_track_and_summary() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("synthetic_dji_v3.dat"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.records_scanned, 2);
    assert_eq!(stats.points_emitted, 2);
    assert_eq!(stats.artifacts, 3);
    let flight = &sink.artifacts[0];
    assert_eq!(flight.artifact_type, "drone.flight");
    assert_eq!(flight.timestamp.as_deref(), Some("2024-01-02T03:04:05Z"));
    assert_eq!(flight.attributes["track_point_count"], json!(2));
    assert_eq!(
        flight.provenance.source,
        "evidence/DJI/synthetic_dji_v3.dat"
    );

    let point = &sink.artifacts[1];
    assert_eq!(point.artifact_type, "geo.location");
    assert_eq!(point.attributes["latitude"], json!(-33.85));
    assert_eq!(point.attributes["longitude"], json!(151.2));
    assert_eq!(point.attributes["altitude_msl_m"], json!(110.25));
    assert_eq!(point.attributes["velocity_x_mps"], json!(1.2));
    assert_eq!(point.provenance.record_type, Some(0x0830));
    assert_eq!(point.sensitivity, "restricted");
}

#[test]
fn parses_curated_dji_xmp_and_emits_geolocation() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("synthetic_dji_xmp.jpg"),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    let media = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "drone.media.capture")
        .unwrap();
    assert_eq!(media.timestamp.as_deref(), Some("2024-01-01T17:04:05Z"));
    assert_eq!(media.attributes["aircraft_or_camera_model"], "Mavic 3 Pro");
    assert_eq!(media.attributes["device_serial_number"], "SYNTHETIC-DEVICE");
    assert_eq!(media.attributes["absolute_altitude_m"], json!(110.25));
    assert_eq!(media.attributes["latitude"], json!(-33.85));
    assert!(
        media
            .provenance
            .fields
            .iter()
            .any(|field| field.contains("GimbalYawDegree"))
    );

    let geo = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "geo.location")
        .unwrap();
    assert_eq!(geo.attributes["camera_heading_deg"], json!(75.0));
    assert_eq!(geo.attributes["aircraft_heading_deg"], json!(45.0));
}

#[test]
fn fails_closed_when_point_limit_would_truncate_track() {
    let mut sink = CollectingSink::default();
    let config = ParseConfig {
        max_points: 1,
        ..ParseConfig::default()
    };
    let error = parse_input(
        &input("synthetic_dji_v3.dat"),
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::PointLimit(1)));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn honours_cancellation_before_reading() {
    let mut sink = CollectingSink::default();
    let cancelled = Arc::new(AtomicBool::new(true));
    let error = parse_input(
        &input("synthetic_dji_v3.dat"),
        ParseConfig::default(),
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}

#[test]
fn rejects_unrecognized_dat_instead_of_guessing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("FLY001.DAT");
    std::fs::write(&path, vec![0_u8; 1024]).unwrap();
    let input = InputMessage {
        input_id: "unknown".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::UnsupportedVersion(_)));
    assert!(sink.artifacts.is_empty());
}
