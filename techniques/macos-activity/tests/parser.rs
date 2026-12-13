use postmortem_macos_activity::{CollectingSink, InputMessage, ParseConfig, parse_input};
use rusqlite::Connection;
use serde_json::{Map, json};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

fn sqlite(sql: &str, name: &str, source: &str) -> (TempDir, InputMessage) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(name);
    let c = Connection::open(&p).unwrap();
    c.execute_batch(sql).unwrap();
    drop(c);
    let input = InputMessage {
        input_id: "test".into(),
        object_id: Some(json!("obj")),
        staged_path: p,
        companions: vec![],
        metadata: Map::from_iter([
            ("basename".into(), json!(name)),
            ("source_path".into(), json!(source)),
        ]),
    };
    (d, input)
}
fn parse(i: &InputMessage) -> CollectingSink {
    let mut s = CollectingSink::default();
    let stats = parse_input(
        i,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut s,
    )
    .unwrap();
    assert_eq!(stats.artifacts, s.artifacts.len() as u64);
    s
}
#[test]
fn parses_quarantine_with_cf_time_and_urls() {
    let (_d, i) = sqlite(
        include_str!("../fixtures/quarantine.sql"),
        "com.apple.LaunchServices.QuarantineEventsV2",
        "/Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
    );
    let s = parse(&i);
    let a = &s.artifacts[0];
    assert_eq!(a.artifact_type, "os.quarantine_event");
    assert_eq!(a.attributes["agent_bundle_id"], "com.apple.Safari");
    assert_eq!(a.attributes["origin_title"], "Example download");
    assert_eq!(a.attributes["origin_alias_blob"]["byteLength"], "2");
    assert_eq!(
        a.attributes["timestamps"]["quarantined"]["epoch"],
        "apple_cf_absolute_time"
    );
    assert!(a.timestamp.as_ref().unwrap().starts_with("2024-"));
}
#[test]
fn parses_tcc_without_claiming_access() {
    let (_d, i) = sqlite(
        include_str!("../fixtures/tcc.sql"),
        "TCC.db",
        "/Users/alice/Library/Application Support/com.apple.TCC/TCC.db",
    );
    let s = parse(&i);
    let a = &s.artifacts[0];
    assert_eq!(a.artifact_type, "os.privacy_consent");
    assert_eq!(a.attributes["authorization_interpretation"], "allowed");
    assert!(
        a.attributes["consent_semantics"]
            .as_str()
            .unwrap()
            .contains("not proof")
    );
    assert_eq!(a.attributes["code_requirement_blob"]["byteLength"], "3");
}
#[test]
fn parses_knowledge_activity_roles() {
    let (_d, i) = sqlite(
        include_str!("../fixtures/knowledge.sql"),
        "knowledgeC.db",
        "/Users/alice/Library/Application Support/Knowledge/knowledgeC.db",
    );
    let s = parse(&i);
    let a = &s.artifacts[0];
    assert_eq!(a.artifact_type, "os.timeline_activity");
    assert_eq!(a.attributes["bundle_id"], "com.apple.Terminal");
    assert!(a.attributes["timestamps"]["end"]["normalizedUtc"].is_string());
}
#[test]
fn parses_saved_application_windows() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/saved-state.plist");
    let i = InputMessage {
        input_id: "plist".into(),
        object_id: None,
        staged_path: p,
        companions: vec![],
        metadata: Map::from_iter([
            ("basename".into(), json!("windows.plist")),
            (
                "source_path".into(),
                json!(
                    "/Users/alice/Library/Saved Application State/com.apple.finder.savedState/windows.plist"
                ),
            ),
        ]),
    };
    let s = parse(&i);
    let a = &s.artifacts[0];
    assert_eq!(a.artifact_type, "os.application_state");
    assert_eq!(a.attributes["application_bundle_id"], "com.apple.finder");
    assert_eq!(a.attributes["window_title"], "Trash");
    assert!(a.timestamp.is_none());
}
