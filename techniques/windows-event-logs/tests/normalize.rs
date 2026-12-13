use std::{path::PathBuf, sync::Arc};

use postmortem_windows_event_logs::{InputMessage, ParseConfig, normalize_record};
use serde_json::{Map, Value, json};

fn input() -> InputMessage {
    InputMessage {
        input_id: "fixture".into(),
        object_id: Some(json!(99)),
        staged_path: PathBuf::from("fixture.evtx"),
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            Value::String("/Windows/System32/winevt/Logs/Security.evtx".into()),
        )]),
    }
}

#[test]
fn classifies_only_exact_known_provider_event_pairs() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "fixtures/representative-events.json"
    ))
    .unwrap();
    for fixture in fixtures.as_array().unwrap() {
        let record_id = fixture["record_id"].as_u64().unwrap();
        let normalized = normalize_record(
            &input(),
            record_id,
            false,
            &fixture["event"],
            ParseConfig::default(),
        )
        .unwrap();
        assert_eq!(normalized.artifacts.len(), 1);
        let artifact = &normalized.artifacts[0];
        assert_eq!(
            artifact.artifact_type,
            fixture["expected_type"].as_str().unwrap(),
            "record {record_id}"
        );
        assert_eq!(
            artifact.attributes["event_record_id"],
            Value::String(record_id.to_string())
        );
        assert_eq!(artifact.attributes["computer"], "HISTORICAL-HOST");
        if let Some(action) = fixture.get("expected_action").and_then(Value::as_str) {
            assert_eq!(artifact.attributes["action"], action);
        }
    }
}

#[test]
fn timestamp_contract_preserves_raw_source_and_valid_projection() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "fixtures/representative-events.json"
    ))
    .unwrap();
    let record = &fixtures[0]["event"];
    let artifact = normalize_record(&input(), 42, false, record, ParseConfig::default())
        .unwrap()
        .artifacts
        .remove(0);
    let timestamp = &artifact.attributes["timestamps"]["event_created"];
    assert_eq!(timestamp["raw"], "2024-05-01T10:20:30.1234567Z");
    assert_eq!(
        timestamp["sourceField"],
        "$.Event.System.TimeCreated.#attributes.SystemTime"
    );
    assert_eq!(timestamp["epoch"], "iso-8601");
    assert_eq!(timestamp["unit"], "string");
    assert_eq!(timestamp["precision"], "100-nanosecond");
    assert_eq!(timestamp["timezone"], "UTC");
    assert_eq!(
        timestamp["normalizedUtc"],
        "2024-05-01T10:20:30.1234567Z"
    );
    assert_eq!(
        artifact.timestamp.as_deref(),
        Some("2024-05-01T10:20:30.1234567Z")
    );
}

#[test]
fn invalid_source_time_remains_raw_without_normalized_projection() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "fixtures/representative-events.json"
    ))
    .unwrap();
    let record = fixtures.as_array().unwrap().last().unwrap();
    let artifact = normalize_record(
        &input(),
        record["record_id"].as_u64().unwrap(),
        false,
        &record["event"],
        ParseConfig::default(),
    )
    .unwrap()
    .artifacts
    .remove(0);
    let timestamp = &artifact.attributes["timestamps"]["event_created"];
    assert_eq!(timestamp["raw"], "not-a-valid-time");
    assert!(timestamp.get("normalizedUtc").is_none());
    assert!(artifact.timestamp.is_none());
}

#[test]
fn event_specific_times_are_canonical_and_not_duplicated_in_event_data() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "fixtures/representative-events.json"
    ))
    .unwrap();
    let fixture = &fixtures[5];
    let artifact = normalize_record(
        &input(),
        47,
        false,
        &fixture["event"],
        ParseConfig::default(),
    )
    .unwrap()
    .artifacts
    .remove(0);
    assert_eq!(
        artifact.attributes["timestamps"]["previous_time"]["raw"],
        "2024-05-01T10:24:59.0000000Z"
    );
    assert_eq!(
        artifact.attributes["timestamps"]["new_time"]["raw"],
        "2024-05-01T10:25:30.0000000Z"
    );
    assert!(artifact.attributes["event_data"].get("PreviousTime").is_none());
    assert!(artifact.attributes["event_data"].get("NewTime").is_none());
}

#[test]
fn process_and_logon_aliases_follow_semantic_priority() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "fixtures/representative-events.json"
    ))
    .unwrap();
    let logon = normalize_record(
        &input(),
        42,
        false,
        &fixtures[0]["event"],
        ParseConfig::default(),
    )
    .unwrap()
    .artifacts
    .remove(0);
    assert_eq!(logon.attributes["logon_id"], "0x1234");

    let process = normalize_record(
        &input(),
        44,
        false,
        &fixtures[2]["event"],
        ParseConfig::default(),
    )
    .unwrap()
    .artifacts
    .remove(0);
    assert_eq!(process.attributes["process_id"], 1234);
    assert_eq!(process.attributes["parent_process_id"], 500);
    assert_eq!(
        process.attributes["timestamps"]["utc_time"]["normalizedUtc"],
        "2024-05-01T10:22:29.999Z"
    );
}

#[test]
fn duplicate_base_artifact_is_opt_in() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "fixtures/representative-events.json"
    ))
    .unwrap();
    let config = ParseConfig {
        include_base_event_for_specialized: true,
        ..ParseConfig::default()
    };
    let normalized = normalize_record(&input(), 42, false, &fixtures[0]["event"], config).unwrap();
    assert_eq!(normalized.artifacts.len(), 2);
    assert_eq!(normalized.artifacts[0].artifact_type, "os.event_log_record");
    assert_eq!(normalized.artifacts[1].artifact_type, "os.logon_event");
}

#[test]
fn exact_field_provenance_is_recorded() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "fixtures/representative-events.json"
    ))
    .unwrap();
    let artifact = normalize_record(
        &input(),
        43,
        false,
        &fixtures[1]["event"],
        ParseConfig::default(),
    )
    .unwrap()
    .artifacts
    .remove(0);
    assert_eq!(
        artifact.provenance.fields["service_path"],
        "$.Event.EventData.ImagePath"
    );
    assert_eq!(artifact.provenance.record_id, "43");
    assert_eq!(artifact.provenance.source_object_id, Some(json!(99)));
}

#[test]
fn fixture_data_is_shareable_without_runtime_state() {
    let fixture = Arc::new(include_str!("fixtures/representative-events.json"));
    assert!(fixture.contains("HISTORICAL-HOST"));
}
