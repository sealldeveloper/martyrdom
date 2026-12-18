#![cfg(unix)]
//! Offline synthetic SQLite; optional hash-pinned public Plaso fixture is
//! supplied externally via MARTYRDOM_DROPBOX_HISTORY_FIXTURE, never vendored.
use std::{io::Cursor, path::Path};
use martyrdom_dropbox_profile::protocol::run_protocol;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SOURCE: &str = "Users/test/AppData/Local/Dropbox/instance1/sync_history.db";
const FIXTURE_SHA256: &str = "70a8bb01fa84e07220cc1f422af5cbbc1d147ffd5d68c24aac1feddef91aa769";

fn make_db(path: &Path, rows: usize, bad_path: bool) {
    let mut db = Connection::open(path).unwrap();
    db.execute_batch("CREATE TABLE sync_history (event_type TEXT NOT NULL, file_event_type TEXT, direction TEXT, file_id TEXT, local_path TEXT, timestamp INTEGER NOT NULL, other_user INTEGER)").unwrap();
    let transaction = db.transaction().unwrap();
    for id in 0..rows {
        let path = if bad_path && id == 1 { "/home/test/Dropbox/../escape".to_owned() }
            else { format!("/home/test/Dropbox/document-{id}.txt") };
        transaction.execute("INSERT INTO sync_history(event_type,file_event_type,direction,file_id,local_path,timestamp,other_user) VALUES(?1,?2,?3,?4,?5,?6,0)",
            params!["file", "add", "upload", format!("synthetic-{id}"), path, 1_645_095_438i64 + id as i64]).unwrap();
    }
    transaction.commit().unwrap();
}

fn run(staged: &Path, source: &str, companions: Vec<String>) -> (Result<(), String>, Vec<Value>) {
    let commands = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"fixture","config":{}}),
        json!({"type":"input","input_id":"synthetic","staged_path":staged,"companions":companions,
            "metadata":{"source_path":source,"size":std::fs::metadata(staged).unwrap().len()}}), json!({"type":"finish"})];
    let stream = commands.iter().map(|value| format!("{value}\n")).collect::<String>();
    let mut result = Vec::new();
    let outcome = run_protocol(Cursor::new(stream.into_bytes()), &mut result).map_err(|e| e.code().to_owned());
    (outcome, String::from_utf8(result).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect())
}

#[test]
fn synthetic_sync_history_emits_provenanced_utc_events_not_cloud_completion() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("opaque-staged");
    make_db(&path, 2, false);
    let (status, frames) = run(&path, SOURCE, vec![]);
    status.unwrap();
    assert_eq!(frames.iter().map(|f| f["type"].as_str().unwrap()).collect::<Vec<_>>(), ["ready","artifact","artifact","complete"]);
    assert_eq!(frames[1]["artifact"]["type"], "cloud.dropbox_sync_event");
    assert_eq!(frames[1]["artifact"]["timestamp"], "2022-02-17T10:57:18Z");
    assert_eq!(frames[1]["artifact"]["attributes"]["local_path"], "/home/test/Dropbox/document-0.txt");
    assert_eq!(frames[1]["artifact"]["attributes"]["file_id"], "synthetic-0");
    assert_eq!(frames[1]["artifact"]["attributes"]["sync_history_complete"], false);
    assert_eq!(frames[1]["artifact"]["attributes"]["wal_assessed"], false);
    assert_eq!(frames[1]["artifact"]["provenance"]["recordPath"], "sync_history/rowid:1");
    assert_eq!(frames[3]["stats"]["artifacts"], 2);
}

#[test]
fn rejects_ambiguous_or_nonmatching_history_without_partial_results() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("opaque-staged");
    make_db(&path, 2, true);
    let (status, frames) = run(&path, SOURCE, vec![]);
    status.unwrap();
    assert_eq!(frames[1]["code"], "UNSUPPORTED_DROPBOX_HISTORY");
    assert_eq!(frames[2]["stats"]["artifacts"], 0);
    let (status, frames) = run(&path, "Users/test/AppData/Local/Dropbox/instance0/sync_history.db", vec![]);
    status.unwrap();
    assert_eq!(frames[1]["code"], "UNSUPPORTED_DROPBOX_SOURCE");
    let (status, frames) = run(&path, SOURCE, vec!["/private/sync_history.db-wal".into()]);
    assert_eq!(status.unwrap_err(), "UNSUPPORTED_INPUT");
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact" || frame["type"] == "complete"));
}

#[test]
fn unrelated_neighboring_wal_is_not_read_and_row_limit_is_explicit() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("opaque-staged");
    make_db(&path, 1_001, false);
    std::fs::write(temp.path().join("opaque-staged-wal"), b"NEVER_READ_SIDECAR_SECRET").unwrap();
    let (status, frames) = run(&path, SOURCE, vec![]);
    status.unwrap();
    assert!(!frames.iter().any(|frame| frame["code"] == "HISTORY_ROW_LIMIT"));
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1_001);
    assert_eq!(frames.last().unwrap()["stats"]["warnings"], 0);
    assert_eq!(frames.iter().filter(|frame| frame["type"] == "artifact").count(), 1_001);
    assert!(!serde_json::to_string(&frames).unwrap().contains("NEVER_READ_SIDECAR_SECRET"));
}

#[test]
fn final_component_symlinks_are_not_followed() {
    let temp = tempfile::tempdir().unwrap();
    let real = temp.path().join("real-database");
    make_db(&real, 1, false);
    let symlink = temp.path().join("opaque-staged");
    std::os::unix::fs::symlink(&real, &symlink).unwrap();
    let (status, frames) = run(&symlink, SOURCE, vec![]);
    assert_eq!(status.unwrap_err(), "UNSUPPORTED_INPUT");
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact" || frame["type"] == "complete"));
}

#[test]
fn optional_real_plaso_fixture_is_hash_pinned_and_reproduces_six_observed_rows() {
    let Some(path) = std::env::var_os("MARTYRDOM_DROPBOX_HISTORY_FIXTURE") else { return; };
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), FIXTURE_SHA256);
    assert_eq!(bytes.len(), 8192);
    let (status, frames) = run(Path::new(&path), "home/useraa/.dropbox/instance1/sync_history.db", vec![]);
    status.unwrap();
    let events: Vec<_> = frames.iter().filter(|frame| frame["type"] == "artifact").collect();
    assert_eq!(events.len(), 6);
    assert_eq!(events[0]["artifact"]["attributes"]["direction"], "upload");
    assert_eq!(events[0]["artifact"]["attributes"]["local_path"], "/home/useraa/Dropbox/loc1/create_local.txt");
    assert_eq!(events[0]["artifact"]["timestamp"], "2022-02-17T10:57:18Z");
    assert_eq!(events[5]["artifact"]["attributes"]["direction"], "download");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 6);
    assert_eq!(frames.last().unwrap()["stats"]["bytes_read"], 8192);
}
