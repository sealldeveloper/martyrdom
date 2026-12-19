use std::{fs, sync::atomic::AtomicBool};

use martyrdom_macos_system::{CollectingSink, InputMessage, ParseConfig, parse_input};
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
fn shell_history_preserves_timestamp_and_commands_verbatim() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("history");
    fs::write(
        &path,
        ": 1710000000:0;open /Applications/Preview.app\ncat /etc/passwd\ncurl --password hunter2 https://example.test/\nexport TOKEN=secret\n",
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
    assert_eq!(sink.artifacts.len(), 4);
    assert_eq!(
        sink.artifacts[0].timestamp.as_deref(),
        Some("2024-03-09T16:00:00+00:00")
    );
    assert!(
        sink.artifacts
            .iter()
            .all(|artifact| artifact.attributes["command_redacted"] == false)
    );
    let commands: Vec<_> = sink
        .artifacts
        .iter()
        .map(|artifact| artifact.attributes["command"].as_str().unwrap())
        .collect();
    assert_eq!(
        commands,
        vec![
            "open /Applications/Preview.app",
            "cat /etc/passwd",
            "curl --password hunter2 https://example.test/",
            "export TOKEN=secret",
        ]
    );
}

#[test]
fn fish_history_groups_command_and_decimal_timestamp() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("fish_history");
    fs::write(
        &path,
        "- cmd: open /Applications/Preview.app\n  when: 1710000000\n- cmd: curl --token SUPERSECRET https://example.test/\n  when: 1710000060\n",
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
    assert_eq!(sink.artifacts.len(), 2);
    assert_eq!(
        sink.artifacts[0].attributes["command"],
        "open /Applications/Preview.app"
    );
    assert_eq!(sink.artifacts[0].attributes["command_redacted"], false);
    assert_eq!(sink.artifacts[0].attributes["timestamp_raw"], "1710000000");
    assert_eq!(
        sink.artifacts[1].attributes["command"],
        "curl --token SUPERSECRET https://example.test/"
    );
    assert_eq!(sink.artifacts[1].attributes["command_redacted"], false);
}

#[test]
fn cron_startup_and_launchd_preserve_commands_verbatim() {
    let dir = tempdir().unwrap();
    let cron_path = dir.path().join("crontab");
    fs::write(
        &cron_path,
        "@reboot root /usr/bin/curl --password hunter2 https://example.test/\n",
    )
    .unwrap();
    let mut cron_sink = CollectingSink::default();
    parse_input(
        &input(cron_path, "/etc/crontab"),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut cron_sink,
    )
    .unwrap();
    assert_eq!(
        cron_sink.artifacts[0].attributes["command"],
        "/usr/bin/curl --password hunter2 https://example.test/"
    );
    assert_eq!(cron_sink.artifacts[0].attributes["command_redacted"], false);

    let rc_path = dir.path().join(".zshrc");
    fs::write(&rc_path, "curl --token SUPERSECRET https://example.test/\n").unwrap();
    let mut rc_sink = CollectingSink::default();
    parse_input(
        &input(rc_path, "/Users/analyst/.zshrc"),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut rc_sink,
    )
    .unwrap();
    assert_eq!(
        rc_sink.artifacts[0].attributes["command"],
        "curl --token SUPERSECRET https://example.test/"
    );
    assert_eq!(rc_sink.artifacts[0].attributes["command_redacted"], false);

    let plist_path = dir.path().join("org.example.agent.plist");
    fs::write(
        &plist_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>org.example.agent</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/curl</string>
    <string>--password</string>
    <string>hunter2</string>
  </array>
</dict></plist>"#,
    )
    .unwrap();
    let mut plist_sink = CollectingSink::default();
    parse_input(
        &input(
            plist_path,
            "/Users/analyst/Library/LaunchAgents/org.example.agent.plist",
        ),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut plist_sink,
    )
    .unwrap();
    assert_eq!(
        plist_sink.artifacts[0].attributes["program_arguments"],
        json!(["/usr/bin/curl", "--password", "hunter2"])
    );
    assert_eq!(
        plist_sink.artifacts[0].attributes["program_arguments_redacted"],
        false
    );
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
