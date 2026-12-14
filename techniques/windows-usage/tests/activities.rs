use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_windows_usage::{CollectingSink, InputMessage, ParseConfig, parse_input};
use rusqlite::Connection;
use serde_json::{Map, json};

fn create_fixture(path: &std::path::Path) {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(include_str!("../fixtures/activities.sql"))
        .unwrap();
}

#[test]
fn parses_activity_and_operation_with_exact_time_and_row_provenance() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ActivitiesCache.db");
    create_fixture(&path);
    let input = InputMessage {
        input_id: "activities".into(),
        object_id: Some(json!("object-activities")),
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            json!(
                "C:/Users/alice/AppData/Local/ConnectedDevicesPlatform/S-1-5-21-111-222-333-1001/ActivitiesCache.db"
            ),
        )]),
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig {
            progress_interval: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.artifact_types["os.timeline_activity"], 2);
    assert!(
        sink.artifacts
            .iter()
            .all(|artifact| artifact.category == "data")
    );
    let activity = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["source_table"] == "Activity")
        .unwrap();
    assert_eq!(activity.timestamp.as_deref(), Some("2023-11-14T22:13:20Z"));
    assert_eq!(activity.attributes["source_row_id"], "1");
    assert_eq!(
        activity.attributes["timestamps"]["modified"]["raw"],
        "1700000000"
    );
    assert_eq!(
        activity.attributes["timestamps"]["modified"]["sourceField"],
        "LastModifiedTime"
    );
    assert_eq!(
        activity.attributes["application_id"],
        "microsoft.windowscalculator_8wekyb3d8bbwe!App"
    );
    assert_eq!(activity.attributes["user_sid"], "S-1-5-21-111-222-333-1001");
    assert_eq!(activity.attributes["payload_bytes"], "14");
    assert!(activity.attributes.get("payload").is_none());
    assert_eq!(activity.provenance.locator, "sqlite:table=Activity;rowid=1");

    let operation = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["source_table"] == "ActivityOperation")
        .unwrap();
    assert_eq!(
        operation.attributes["operation_order"],
        "9223372036854775806"
    );
    assert!(operation.attributes["source_row_id"].is_string());
    assert!(!sink.progress.is_empty());
}

#[test]
fn rejects_non_sqlite_file_without_invoking_ese() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ActivitiesCache.db");
    std::fs::write(&path, b"not sqlite").unwrap();
    let input = InputMessage {
        input_id: "bad".into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let error = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), "MALFORMED_EVIDENCE");
}
