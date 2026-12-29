use std::{
    io::Write,
    process::{Command, Stdio},
};

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_protocol(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-browser-storage"))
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
        .map(|line| serde_json::from_str(line).expect("stdout must contain JSONL only"))
        .collect()
}

#[test]
fn speaks_martyrdom_protocol_and_preserves_storage_provenance() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("webappsstore.sqlite");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE webappsstore2(scope TEXT,key TEXT,value TEXT,secure INTEGER,owner TEXT);
             INSERT INTO webappsstore2 VALUES('tset.elpmaxe.:https:443','display','dense',1,'https://example.test');",
        )
        .unwrap();
    drop(connection);

    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"storage-run","config":{"maxValueBytes":1024}}),
        json!({
            "type":"input",
            "input_id":"storage-1",
            "object_id":"file-1",
            "staged_path":path,
            "companions":[],
            "metadata":{
                "source_path":"/evidence/Mozilla/Firefox/Profiles/x.default/webappsstore.sqlite"
            }
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames.first().unwrap()["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["input_id"], "storage-1");
    assert_eq!(artifact["artifact"]["type"], "web.storage");
    assert_eq!(artifact["artifact"]["sensitivity"], "sensitive");
    assert_eq!(artifact["artifact"]["attributes"]["key"], "display");
    assert_eq!(artifact["artifact"]["attributes"]["value"], "dense");
    assert_eq!(artifact["artifact"]["provenance"]["table"], "webappsstore2");
    assert_eq!(
        artifact["artifact"]["provenance"]["source"],
        "/evidence/Mozilla/Firefox/Profiles/x.default/webappsstore.sqlite"
    );
    assert_eq!(frames.last().unwrap()["type"], "complete");
}

#[test]
fn cancel_before_input_is_reported_without_artifacts() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("webappsstore.sqlite");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE webappsstore2(scope TEXT,key TEXT,value TEXT);")
        .unwrap();
    drop(connection);

    let frames = run_protocol(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"storage-cancel","config":{}}),
        json!({"type":"cancel"}),
        json!({
            "type":"input","input_id":"cancelled","staged_path":path,
            "metadata":{"source_path":"/evidence/Firefox/Profiles/x/webappsstore.sqlite"}
        }),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
}

#[test]
fn manifest_avoids_global_leveldb_and_generic_data_sqlite_selectors() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    let selectors = manifest["selectors"].as_array().unwrap();
    for selector in selectors {
        if let Some(any) = selector.get("pathContainsAny").and_then(Value::as_array) {
            assert!(
                any.len() <= 32,
                "pathContainsAny exceeded 32 literals: {}",
                any.len()
            );
        }
        if matches!(
            selector.get("extension").and_then(Value::as_str),
            Some("ldb" | "sst" | "log")
        ) || selector.get("basename").and_then(Value::as_str) == Some("CURRENT")
        {
            assert!(
                matches!(
                    selector.get("pathContains").and_then(Value::as_str),
                    Some("/Local Storage/leveldb/" | "/Session Storage/")
                ),
                "LevelDB selector must be strictly scoped to Local/Session Storage: {selector}"
            );
            assert!(
                selector
                    .get("pathContainsAny")
                    .and_then(Value::as_array)
                    .is_some_and(|any| !any.is_empty()),
                "LevelDB selector must constrain browser roots: {selector}"
            );
        }
        if selector.get("basename").and_then(Value::as_str) == Some("data.sqlite") {
            assert_eq!(
                selector.get("pathSuffix").and_then(Value::as_str),
                Some("/ls/data.sqlite"),
                "data.sqlite selector must use /ls/data.sqlite pathSuffix"
            );
            assert_eq!(
                selector.get("pathContains").and_then(Value::as_str),
                Some("/storage/"),
            );
            assert!(
                selector
                    .get("pathContainsAny")
                    .and_then(Value::as_array)
                    .is_some_and(|any| !any.is_empty())
            );
        }
        assert!(
            selector.get("pathContains").is_some()
                || selector.get("pathContainsAny").is_some()
                || selector.get("pathSuffix").is_some()
        );
    }
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "data.sqlite"
                && selector["pathSuffix"] == "/ls/data.sqlite")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["extension"] == "ldb"
                && selector["pathContains"] == "/Local Storage/leveldb/")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["extension"] == "log"
                && selector["pathContains"] == "/Session Storage/")
    );
    assert_eq!(manifest["outputs"], json!(["web.storage"]));
}
