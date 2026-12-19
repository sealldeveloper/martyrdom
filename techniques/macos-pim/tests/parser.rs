use std::sync::atomic::AtomicBool;

use martyrdom_macos_pim::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, Value};

fn input(name: &str, source: &str) -> InputMessage {
    InputMessage {
        input_id: name.into(),
        object_id: Some(Value::String(format!("object-{name}"))),
        staged_path: std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name),
        companions: Vec::new(),
        metadata: Map::from_iter([("source_path".into(), Value::String(source.into()))]),
    }
}

#[test]
fn parses_contact_relations_including_notes_without_blobs() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(
            "AddressBook-v22.abcddb",
            "/Users/ada/Library/Application Support/AddressBook/AddressBook-v22.abcddb",
        ),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let contact = &sink.artifacts[0];
    assert_eq!(contact.artifact_type, "communications.contact");
    assert_eq!(contact.attributes["first_name"], "Ada");
    assert_eq!(
        contact.attributes["email_addresses"][0]["address"],
        "ada@example.test"
    );
    assert_eq!(
        contact.attributes["phone_numbers"][0]["fullnumber"],
        "+61 400 000 000"
    );
    assert_eq!(
        contact.attributes["notes"][0]["text"],
        "fixture note must not be emitted"
    );
    assert_eq!(
        contact.attributes["omitted_sensitive_fields"],
        serde_json::json!([])
    );
    let encoded = serde_json::to_string(contact).unwrap();
    assert!(!encoded.contains("imagedata"));
    assert!(
        contact
            .timestamp
            .as_deref()
            .unwrap()
            .starts_with("2023-03-08T")
    );
}

#[test]
fn parses_event_attendee_alarm_and_preserves_timezone_semantics() {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(
            "Calendar Cache",
            "/Users/ada/Library/Calendars/Calendar Cache",
        ),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 3);
    let event = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "calendar.event")
        .unwrap();
    assert_eq!(event.attributes["title"], "Fixture appointment");
    assert_eq!(event.attributes["start_timezone"], "Australia/Sydney");
    assert_eq!(event.attributes["calendar"]["title"], "Fixture Calendar");
    assert_eq!(event.attributes["location"]["address"], "1 Example Street");
    assert_eq!(
        event.attributes["time_interpretation"]["normalized_zone"],
        "UTC"
    );
    let attendee = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "calendar.attendee")
        .unwrap();
    assert_eq!(attendee.attributes["email"], "guest@example.test");
    assert_eq!(attendee.attributes["event_record_id"], 100);
    let alarm = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.artifact_type == "calendar.alarm")
        .unwrap();
    assert_eq!(alarm.attributes["relative_trigger_seconds"], -900);
    let encoded = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!encoded.contains("localstructureddata"));
    assert!(!encoded.contains("bookmark"));
}

#[test]
fn reads_committed_rows_from_supplied_wal_companion() {
    let temporary = tempfile::tempdir().unwrap();
    let database = temporary.path().join("AddressBook-v22.abcddb");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER PRIMARY KEY,Z_NAME TEXT,Z_SUPER INTEGER,Z_MAX INTEGER); CREATE TABLE ZABCDRECORD (Z_PK INTEGER PRIMARY KEY,Z_ENT INTEGER,ZUNIQUEID TEXT,ZFIRSTNAME TEXT,ZMODIFICATIONDATE REAL); INSERT INTO Z_PRIMARYKEY VALUES (16,'ABCDRecord',0,0),(21,'ABCDContact',16,1); PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    connection
        .execute(
            "INSERT INTO ZABCDRECORD VALUES (1,21,'wal-contact','Wally',700000000.0)",
            [],
        )
        .unwrap();
    let wal = std::path::PathBuf::from(format!("{}-wal", database.display()));
    let shm = std::path::PathBuf::from(format!("{}-shm", database.display()));
    assert!(wal.is_file());
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        Value::String(
            "/Users/wally/Library/Application Support/AddressBook/AddressBook-v22.abcddb".into(),
        ),
    );
    let wal_input = InputMessage {
        input_id: "wal".into(),
        object_id: None,
        staged_path: database,
        companions: vec![wal, shm],
        metadata,
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &wal_input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["first_name"], "Wally");
    drop(connection);
}

#[test]
fn cancellation_and_limits_fail_closed() {
    let mut sink = CollectingSink::default();
    let cancelled = AtomicBool::new(true);
    let error = parse_input(
        &input(
            "Calendar Cache",
            "/Users/ada/Library/Calendars/Calendar Cache",
        ),
        ParseConfig::default(),
        &cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(error.code(), "CANCELLED");

    let mut sink = CollectingSink::default();
    let config = ParseConfig::from_json(&serde_json::json!({"maxArtifacts": 1})).unwrap();
    let error = parse_input(
        &input(
            "Calendar Cache",
            "/Users/ada/Library/Calendars/Calendar Cache",
        ),
        config,
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(error.code(), "ARTIFACT_LIMIT");
}
