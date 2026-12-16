use std::{
    io::Write,
    process::{Command, Stdio},
};

use rusqlite::Connection;
use serde_json::{Value, json};

fn create_fixture(path: &std::path::Path) {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(include_str!("../fixtures/activities.sql"))
        .unwrap();
}

fn run(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-usage"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            serde_json::to_writer(&mut *stdin, message).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn protocol_emits_declared_timeline_type() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ActivitiesCache.db");
    create_fixture(&path);
    let frames = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"usage-1","config":{"progressInterval":1}}),
        json!({"type":"input","input_id":"activity-1","object_id":"object-7","staged_path":path,"metadata":{"basename":"ActivitiesCache.db","source_path":"C:/Users/alice/AppData/Local/ConnectedDevicesPlatform/S-1-5-21-1/ActivitiesCache.db"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "os.timeline_activity");
    assert_eq!(artifact["artifact"]["category"], "data");
    assert_eq!(
        artifact["artifact"]["provenance"]["sourceObjectId"],
        "object-7"
    );
    assert!(artifact["artifact"]["attributes"]["source_row_id"].is_string());
    assert!(frames.iter().any(|frame| frame["type"] == "progress"));
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn invalid_config_and_pre_cancel_are_structured() {
    let invalid = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad","config":{"maxRecords":0}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(invalid[0]["code"], "INVALID_CONFIG");

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ActivitiesCache.db");
    create_fixture(&path);
    let cancelled = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"activity","staged_path":path,"metadata":{"basename":"ActivitiesCache.db"}}),
        json!({"type":"finish"}),
    ]);
    assert!(
        cancelled
            .iter()
            .any(|frame| { frame["type"] == "error" && frame["code"] == "CANCELLED" })
    );
}
