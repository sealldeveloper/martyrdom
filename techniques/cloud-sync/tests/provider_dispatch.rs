use std::{fs, io::Write, process::{Command, Stdio}};
use serde_json::{json, Value};
use tempfile::tempdir;

fn run(file: &std::path::Path, source: &str) -> Vec<Value> {
    let mut process = Command::new(env!("CARGO_BIN_EXE_martyrdom-cloud-sync"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let stdin = process.stdin.as_mut().unwrap();
    for frame in [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"dispatch"}),
        json!({"type":"input","input_id":"a","staged_path":file,"metadata":{"source_path":source}}),
        json!({"type":"finish"})] {
        writeln!(stdin, "{frame}").unwrap();
    }
    drop(process.stdin.take());
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output.stdout.split(|&c| c == b'\n').filter(|s| !s.is_empty()).map(|s| serde_json::from_slice(s).unwrap()).collect()
}

#[test]
fn onedrive_dispatch_reports_only_status_not_private_fields() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("SyncDiagnostics.log");
    fs::write(&file, "Sync Diagnostics - Sync Progress\nDiagnostic Report\nUtcNow: 2024-06-18T05:55:27Z\nFilesToUpload = 1\nemail = secret@example.test\n").unwrap();
    let lines = run(&file, "C:/Users/alice/AppData/Local/Microsoft/OneDrive/logs/Business1/SyncDiagnostics.log");
    let artifact = lines.iter().find(|v| v["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "cloud.sync_status");
    assert_eq!(artifact["artifact"]["attributes"]["status_counters"]["FilesToUpload"], 1);
    assert!(artifact["artifact"]["provenance"].get("json_pointer").is_none());
    assert!(!serde_json::to_string(&lines).unwrap().contains("secret@example.test"));
    assert_eq!(lines.iter().find(|v| v["type"] == "complete").unwrap()["stats"]["artifacts"], 1);
}

#[test]
fn drivefs_dispatch_emits_only_schema_allowlisted_index_fields() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("metadata_sqlite_db");
    let connection = rusqlite::Connection::open(&file).unwrap();
    connection.execute_batch("CREATE TABLE items(stable_id TEXT, local_title TEXT, file_size INTEGER, private_token TEXT); INSERT INTO items VALUES('id-1','example.txt',42,'hidden-private-token');").unwrap();
    drop(connection);
    let lines = run(&file, "C:/Users/alice/AppData/Local/Google/DriveFS/12345/metadata_sqlite_db");
    let artifact = lines.iter().find(|v| v["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "cloud.indexed_item");
    assert_eq!(artifact["artifact"]["attributes"]["indexed_file_size"], 42);
    assert_eq!(artifact["artifact"]["attributes"]["sync_activity_claim"], false);
    assert!(artifact["artifact"]["provenance"].get("json_pointer").is_none());
    assert!(!serde_json::to_string(&lines).unwrap().contains("hidden-private-token"));
    assert_eq!(lines.iter().find(|v| v["type"] == "complete").unwrap()["stats"]["artifacts"], 1);
}
