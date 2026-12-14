use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_windows_execution::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, json};

#[test]
fn parses_task_with_semantic_taxonomy_and_exact_utf8_provenance() {
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scheduled-task.xml");
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!("C:/Windows/System32/Tasks/Fixture/Updater"),
    );
    metadata.insert("basename".into(), json!("Updater"));
    let input = InputMessage {
        input_id: "task-1".into(),
        object_id: Some(json!(77)),
        staged_path: fixture,
        companions: Vec::new(),
        metadata,
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.scheduled_task");
    assert_eq!(artifact.attributes["semantic_type"], "os.scheduled_task");
    assert_eq!(artifact.attributes["evidence_kind"], "scheduled_task_xml");
    assert_eq!(artifact.attributes["execution_claim"], false);
    assert_eq!(artifact.attributes["task_uri"], "\\Fixture\\Updater");
    assert_eq!(
        artifact.attributes["timestamps"]["trigger_0_start_boundary"]["raw"],
        "2024-01-02T03:00:00+00:00"
    );
    assert_eq!(
        artifact.attributes["timestamps"]["trigger_0_start_boundary"]["normalized"],
        "2024-01-02T03:00:00.000000000Z"
    );
    assert_eq!(
        artifact.attributes["triggers"][0]["schedule"]["schedule_type"],
        "weekly"
    );
    assert_eq!(
        artifact.attributes["triggers"][0]["schedule"]["days_of_week"],
        json!(["Sunday", "Wednesday"])
    );
    assert_eq!(
        artifact.attributes["triggers"][0]["repetition"]["interval"],
        "PT1H"
    );
    assert_eq!(artifact.provenance.source_object_id, Some(json!(77)));
    assert!(
        artifact.attributes["field_provenance"]["actions[0].command"]["byte_offset"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .is_ok()
    );
    let serialized = serde_json::to_string(artifact).unwrap();
    assert!(!serialized.contains("NEVER-EMIT"));
    assert_eq!(
        artifact.timestamp.as_deref(),
        Some("2024-01-02T03:04:05.000000000Z")
    );
}

#[test]
fn rejects_task_files_above_path_selector_ceiling_before_reading() {
    let file = tempfile::NamedTempFile::new().unwrap();
    file.as_file().set_len(16 * 1024 * 1024 + 1).unwrap();
    let mut metadata = Map::new();
    metadata.insert("basename".into(), json!("OversizedTask"));
    metadata.insert(
        "source_path".into(),
        json!("Windows/System32/Tasks/OversizedTask"),
    );
    let input = InputMessage {
        input_id: "oversized-task".into(),
        object_id: None,
        staged_path: file.path().to_owned(),
        companions: Vec::new(),
        metadata,
    };
    let error = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        PluginError::InputTooLarge {
            limit: 16_777_216,
            ..
        }
    ));
}
