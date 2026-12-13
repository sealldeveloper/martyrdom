use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use postmortem_gpx_analyzer::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use tempfile::NamedTempFile;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn input(name: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        Value::String(format!("Evidence/GPS/{name}")),
    );
    InputMessage {
        input_id: name.into(),
        object_id: Some(Value::String("file-42".into())),
        staged_path: fixture(name),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_gpx_11_bookmarks_routes_tracks_locations_and_timeline() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("sample-1.1.gpx"),
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 9);
    assert_eq!(stats.points, 6);
    assert_eq!(stats.point_records_seen, 6);
    assert_eq!(stats.waypoints, 1);
    assert_eq!(stats.routes, 1);
    assert_eq!(stats.tracks, 1);
    assert_eq!(stats.artifact_types["gps.bookmark"], 1);
    assert_eq!(stats.artifact_types["gps.route"], 1);
    assert_eq!(stats.artifact_types["gps.track"], 1);
    assert_eq!(stats.artifact_types["geo.location"], 6);
    assert!(sink.warnings.is_empty(), "warnings: {:?}", sink.warnings);

    let bookmark = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "gps.bookmark")
        .unwrap();
    assert_eq!(bookmark.attributes["name"], "Sydney & Harbour");
    assert_eq!(bookmark.attributes["latitude"], json!(-33.865143));
    assert_eq!(bookmark.attributes["longitude"], json!(151.2099));
    assert_eq!(
        bookmark.attributes["timestamp_raw"],
        "2024-01-02T10:00:00+11:00"
    );
    assert_eq!(
        bookmark.attributes["timestamp_normalized"],
        "2024-01-01T23:00:00Z"
    );
    assert_eq!(bookmark.timestamp.as_deref(), Some("2024-01-01T23:00:00Z"));
    assert_eq!(bookmark.provenance.xml_path, "/gpx/wpt[1]");
    assert!(bookmark.provenance.byte_length > 0);
    assert_eq!(bookmark.provenance.gpx_version, "1.1");

    let raw = std::fs::read(fixture("sample-1.1.gpx")).unwrap();
    let start = bookmark.provenance.byte_offset as usize;
    let end = start + bookmark.provenance.byte_length as usize;
    let evidence = std::str::from_utf8(&raw[start..end]).unwrap();
    assert!(evidence.starts_with("<wpt "), "{evidence:?}");
    assert!(evidence.ends_with("</wpt>"), "{evidence:?}");

    let route = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "gps.route")
        .unwrap();
    assert_eq!(route.attributes["name"], "Morning route");
    assert_eq!(route.attributes["point_count"], 2);
    assert_eq!(route.attributes["timestamped_point_count"], 2);
    assert_eq!(route.attributes["number"], 7);
    assert!(route.attributes["distance_m"].as_f64().unwrap() > 100.0);
    assert_eq!(route.attributes["duration_seconds"], 60.0);
    assert_eq!(route.attributes["max_speed_mps"], 2.75);

    let track = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "gps.track")
        .unwrap();
    assert_eq!(track.attributes["name"], "Evening track");
    assert_eq!(track.attributes["segment_count"], 2);
    assert_eq!(track.attributes["point_count"], 3);
    assert!(track.attributes["distance_m"].as_f64().unwrap() > 0.0);

    let derived = sink
        .artifacts
        .iter()
        .find(|artifact| {
            artifact.artifact_type == "geo.location"
                && artifact.attributes["location_kind"] == "gpx_track_point"
                && artifact.attributes["segment_index"] == 1
                && artifact.attributes["point_index"] == 2
        })
        .unwrap();
    assert_eq!(derived.attributes["speed_source"], "distance_over_time");
    assert!(derived.attributes["speed_mps"].as_f64().unwrap() > 0.0);

    let first_of_second_segment = sink
        .artifacts
        .iter()
        .find(|artifact| {
            artifact.artifact_type == "geo.location"
                && artifact.attributes["location_kind"] == "gpx_track_point"
                && artifact.attributes["segment_index"] == 2
                && artifact.attributes["point_index"] == 1
        })
        .unwrap();
    assert!(
        first_of_second_segment
            .attributes
            .get("speed_mps")
            .is_none()
    );
    assert!(sink.progress.last().unwrap().2.contains("complete"));
}

#[test]
fn parses_gpx_10_speed_course_and_exact_source() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("sample-1.0.gpx"),
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 2);
    let bookmark = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "gps.bookmark")
        .unwrap();
    assert_eq!(bookmark.attributes["gpx_version"], "1.0");
    assert_eq!(bookmark.attributes["creator"], "Legacy GPS");
    assert_eq!(bookmark.attributes["speed_mps"], 1.5);
    assert_eq!(bookmark.attributes["speed_source"], "gpx_speed");
    assert_eq!(bookmark.attributes["course"], 90.0);
    assert_eq!(bookmark.provenance.source, "Evidence/GPS/sample-1.0.gpx");
}

#[test]
fn skips_invalid_coordinates_and_preserves_timezone_unknown_timestamp() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input("invalid-point.gpx"),
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.point_records_seen, 2);
    assert_eq!(stats.points, 1);
    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "INVALID_COORDINATE");
    let bookmark = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "gps.bookmark")
        .unwrap();
    assert_eq!(bookmark.attributes["timestamp_raw"], "2024-03-04T05:06:07");
    assert_eq!(bookmark.attributes["timestamp_timezone_known"], false);
    assert!(bookmark.timestamp.is_none());
}

#[test]
fn rejects_doctype_depth_event_point_and_size_limit_abuse() {
    let error = parse_input(
        &input("malicious-doctype.gpx"),
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::UnsafeXml));

    let deep = NamedTempFile::new().unwrap();
    std::fs::write(
        deep.path(),
        b"<gpx version=\"1.1\"><a><b><c><d><e/></d></c></b></a></gpx>",
    )
    .unwrap();
    let deep_input = InputMessage {
        input_id: "deep".into(),
        object_id: None,
        staged_path: deep.path().into(),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let config = ParseConfig::from_json(&json!({"maxXmlDepth":4})).unwrap();
    let error = parse_input(
        &deep_input,
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::XmlDepthLimit(4)));

    let config = ParseConfig::from_json(&json!({"maxXmlEvents":100})).unwrap();
    let events = NamedTempFile::new().unwrap();
    let mut xml = String::from("<gpx version=\"1.1\">");
    for _ in 0..100 {
        xml.push_str("<!--x-->");
    }
    xml.push_str("</gpx>");
    std::fs::write(events.path(), xml).unwrap();
    let events_input = InputMessage {
        staged_path: events.path().into(),
        ..deep_input.clone()
    };
    let error = parse_input(
        &events_input,
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::XmlEventLimit(100)));

    let config = ParseConfig::from_json(&json!({"maxPoints":1})).unwrap();
    let error = parse_input(
        &input("invalid-point.gpx"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::PointLimit(1)));

    let config = ParseConfig::from_json(&json!({"maxInputBytes":1024})).unwrap();
    let error = parse_input(
        &input("sample-1.1.gpx"),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::InputTooLarge { .. }));
}

#[test]
fn cancellation_is_checked_before_io() {
    let cancelled = Arc::new(AtomicBool::new(false));
    cancelled.store(true, Ordering::Relaxed);
    let error = parse_input(
        &input("sample-1.1.gpx"),
        &ParseConfig::default(),
        cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}
