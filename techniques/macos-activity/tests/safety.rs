use postmortem_macos_activity::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use rusqlite::Connection;
use serde_json::{Map, json};
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

fn input(path: PathBuf, name: &str, companions: Vec<PathBuf>) -> InputMessage {
    InputMessage {
        input_id: "safe".into(),
        object_id: None,
        staged_path: path,
        companions,
        metadata: Map::from_iter([
            ("basename".into(), json!(name)),
            (
                "source_path".into(),
                json!(format!("/Users/a/Library/Preferences/{name}")),
            ),
        ]),
    }
}
#[test]
fn cancellation_fails_before_parsing() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("TCC.db");
    Connection::open(&p)
        .unwrap()
        .execute_batch("CREATE TABLE access(service TEXT);")
        .unwrap();
    let cancelled = AtomicBool::new(true);
    let mut sink = CollectingSink::default();
    let e = parse_input(
        &input(p, "TCC.db", vec![]),
        ParseConfig::default(),
        Arc::new(cancelled),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
}
#[test]
fn record_limit_is_enforced() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("TCC.db");
    Connection::open(&p).unwrap().execute_batch("CREATE TABLE access(service TEXT,client TEXT);INSERT INTO access VALUES('camera','a'),('microphone','b');").unwrap();
    let cfg = ParseConfig {
        max_records: 1,
        ..ParseConfig::default()
    };
    let mut sink = CollectingSink::default();
    let e = parse_input(
        &input(p, "TCC.db", vec![]),
        cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::RecordLimit(1)));
}
#[test]
fn wal_companion_is_copied_and_applied() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("TCC.db");
    let c = Connection::open(&p).unwrap();
    c.pragma_update(None, "journal_mode", "WAL").unwrap();
    c.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    c.execute_batch("CREATE TABLE access(service TEXT,client TEXT,auth_value INTEGER,last_modified INTEGER);INSERT INTO access VALUES('camera','com.example',2,1700000000);").unwrap();
    let mut wal: OsString = p.as_os_str().to_owned();
    wal.push("-wal");
    let mut shm: OsString = p.as_os_str().to_owned();
    shm.push("-shm");
    let companions = vec![PathBuf::from(wal), PathBuf::from(shm)];
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(p, "TCC.db", companions),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts[0].attributes["client"], "com.example");
    drop(c);
}
#[cfg(unix)]
#[test]
fn symlink_input_is_rejected() {
    use std::os::unix::fs::symlink;
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real.db");
    Connection::open(&real)
        .unwrap()
        .execute_batch("CREATE TABLE access(service TEXT);")
        .unwrap();
    let link = d.path().join("TCC.db");
    symlink(&real, &link).unwrap();
    let mut sink = CollectingSink::default();
    let e = parse_input(
        &input(link, "TCC.db", vec![]),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::UnsupportedInput(_)));
}
