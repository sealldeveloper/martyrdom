use std::{fs, sync::atomic::AtomicBool};

use postmortem_macos_system::{CollectingSink, InputMessage, ParseConfig, parse_input};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use tempfile::tempdir;

fn input(path: std::path::PathBuf, source: &str) -> InputMessage {
    InputMessage {
        input_id: "test".into(),
        object_id: Some(json!(9)),
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([("source_path".into(), Value::String(source.into()))]),
    }
}

#[test]
fn shell_history_preserves_timestamp_and_redacts_secret_like_lines() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("history");
    fs::write(
        &path,
        ": 1710000000:0;open /Applications/Preview.app\nexport TOKEN=secret\n",
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(path, "/Users/analyst/.zsh_history"),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 2);
    assert_eq!(
        sink.artifacts[0].timestamp.as_deref(),
        Some("2024-03-09T16:00:00+00:00")
    );
    assert_eq!(sink.artifacts[1].attributes["command_redacted"], true);
    let encoded = serde_json::to_string(&sink.artifacts[1]).unwrap();
    assert!(!encoded.contains("TOKEN=secret"));
}

#[test]
fn fish_history_groups_command_and_decimal_timestamp() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("fish_history");
    fs::write(
        &path,
        "- cmd: open /Applications/Preview.app\n  when: 1710000000\n",
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(path, "/Users/analyst/.local/share/fish/fish_history"),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(
        sink.artifacts[0].attributes["command"],
        "open /Applications/Preview.app"
    );
    assert_eq!(sink.artifacts[0].attributes["timestamp_raw"], "1710000000");
}

#[test]
fn cron_marks_temporary_target_for_review_without_maliciousness_claim() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("crontab");
    fs::write(&path, "@reboot root /bin/sh /tmp/collect.sh\n").unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(path, "/etc/crontab"),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].artifact_type, "os.scheduled_task");
    assert_eq!(sink.artifacts[0].attributes["schedule"], "@reboot");
    assert_eq!(
        sink.artifacts[0].attributes["program_path"],
        "/tmp/collect.sh"
    );
    assert_eq!(sink.artifacts[0].attributes["unusual_location"], true);
    assert_eq!(
        sink.artifacts[0].attributes["assessment"],
        "location-review-only; no maliciousness claim"
    );
}

#[test]
fn macports_emits_real_installed_file_path() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("registry.db");
    let connection = Connection::open(&path).unwrap();
    connection.execute_batch("CREATE TABLE ports (id INTEGER, name TEXT, version TEXT, revision INTEGER, date INTEGER, state TEXT, location TEXT); CREATE TABLE files (id INTEGER, path TEXT, actual_path TEXT); INSERT INTO ports VALUES (1,'wget','1.24.5',0,1710000000,'installed','/opt/local/var/macports/software/wget'); INSERT INTO files VALUES (1,'/opt/local/bin/wget','/opt/local/bin/wget');").unwrap();
    drop(connection);
    let mut sink = CollectingSink::default();
    parse_input(
        &input(path, "/opt/local/var/macports/registry/registry.db"),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(
        sink.artifacts[0].attributes["install_path"],
        "/opt/local/bin/wget"
    );
    assert_eq!(sink.artifacts[0].attributes["version"], "1.24.5");
}
