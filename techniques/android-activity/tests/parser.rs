use martyrdom_android_activity::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, Value};
use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

fn parse(name: &str, source: &str) -> CollectingSink {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source.into()));
    let input = InputMessage {
        input_id: name.into(),
        object_id: None,
        staged_path: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
        companions: vec![],
        metadata,
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    sink
}

#[test]
fn parses_calendar_events_calendars_and_reminders() {
    let sink = parse(
        "calendar.db",
        "data/user/0/com.android.providers.calendar/databases/calendar.db",
    );
    assert_eq!(sink.artifacts.len(), 3);
    let event = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("record_kind") == Some(&Value::String("event".into())))
        .unwrap();
    assert_eq!(event.artifact_type, "mobile.calendar_event");
    assert_eq!(event.attributes["title"], "Incident review");
    assert_eq!(event.timestamp.as_deref(), Some("2023-11-14T22:13:20.000Z"));
}
#[test]
fn parses_only_nonzero_package_usage() {
    let sink = parse("package-usage.list", "data/system/package-usage.list");
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].artifact_type, "mobile.application_usage");
    assert_eq!(
        sink.artifacts[0].attributes["package_name"],
        "com.example.app"
    );
    assert_eq!(
        sink.artifacts[0].attributes["usage_timestamps"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}
#[test]
fn parses_media_metadata_without_payloads() {
    let sink = parse(
        "external.db",
        "data/user/0/com.google.android.providers.media.module/databases/external.db",
    );
    assert_eq!(sink.artifacts.len(), 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "media.file_record");
    assert_eq!(a.attributes["mime_type"], "image/jpeg");
    assert_eq!(a.attributes["payload_emitted"], false);
}
#[test]
fn parses_health_records_without_blob_values_or_guessed_units() {
    let sink = parse(
        "healthconnect.db",
        "data/system_ce/0/healthconnect/healthconnect.db",
    );
    assert_eq!(sink.artifacts.len(), 1);
    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "mobile.health_record");
    assert_eq!(a.attributes["package_name"], "com.example.health");
    assert_eq!(a.attributes["measurements"]["count"], 1234);
    assert!(a.attributes["measurements"].get("uuid").is_none());
    assert_eq!(a.sensitivity, "restricted");
}

#[test]
fn reads_rows_present_only_in_a_wal_companion() {
    use rusqlite::Connection;
    use tempfile::TempDir;
    let temp = TempDir::new().unwrap();
    let db = temp.path().join("calendar.db");
    let conn = Connection::open(&db).unwrap();
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    conn.execute_batch("PRAGMA wal_autocheckpoint=0; CREATE TABLE Events(_id INTEGER PRIMARY KEY,title TEXT,dtstart INTEGER); INSERT INTO Events VALUES(1,'WAL event',1700000000000);").unwrap();
    let wal = PathBuf::from(format!("{}-wal", db.display()));
    assert!(wal.exists());
    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        Value::String("data/user/0/com.android.providers.calendar/databases/calendar.db".into()),
    );
    let input = InputMessage {
        input_id: "wal".into(),
        object_id: None,
        staged_path: db,
        companions: vec![wal],
        metadata,
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["title"], "WAL event");
    drop(conn);
}
