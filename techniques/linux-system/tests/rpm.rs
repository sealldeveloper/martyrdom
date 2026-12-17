use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_linux_system::{CollectingSink, InputMessage, LinuxRun, ParseConfig};
use rusqlite::{Connection, params};
use serde_json::{Map, Value};
use tempfile::tempdir;

#[test]
fn parses_sqlite_rpmdb_and_real_file_paths() {
    let directory = tempdir().unwrap();
    let database = directory.path().join("rpmdb.sqlite");
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch("CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL);")
        .unwrap();
    let full_header = rpm_header();
    connection
        .execute(
            "INSERT INTO Packages(hnum, blob) VALUES (1, ?1)",
            params![full_header],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO Packages(hnum, blob) VALUES (2, ?1)",
            params![&rpm_header()[8..]],
        )
        .unwrap();
    drop(connection);

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        Value::String("/var/lib/rpm/rpmdb.sqlite".into()),
    );
    metadata.insert("basename".into(), Value::String("rpmdb.sqlite".into()));
    let input = InputMessage {
        input_id: "rpm".into(),
        object_id: Some(Value::String("rpm-object".into())),
        staged_path: database,
        companions: Vec::new(),
        metadata,
    };
    let mut run = LinuxRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
    run.ingest(input).unwrap();
    let mut sink = CollectingSink::default();
    run.finish(&mut sink).unwrap();
    let installed = sink
        .artifacts
        .iter()
        .map(|(_, artifact)| artifact)
        .filter(|artifact| artifact.artifact_type == "os.installed_application")
        .collect::<Vec<_>>();
    assert_eq!(
        installed.len(),
        2,
        "both full and SQLite immutable RPM headers must parse"
    );
    let artifact = installed[0];
    assert_eq!(artifact.attributes["name"], "fixture-rpm");
    assert_eq!(artifact.attributes["version"], "1.0-2");
    assert_eq!(artifact.attributes["architecture"], "x86_64");
    assert_eq!(
        artifact.attributes["executable_path"],
        "/usr/bin/fixture-rpm"
    );
    assert_eq!(artifact.attributes["install_time_raw"], "1700000000");
    assert_eq!(artifact.provenance.locator, "Packages.hnum=1");
}

#[test]
fn parses_sqlite_rpmdb_with_uri_special_chars_and_wal_companion() {
    let directory = tempdir().unwrap();
    let special_dir = directory.path().join("dir #1 ?% 100%");
    std::fs::create_dir_all(&special_dir).unwrap();
    let database = special_dir.join("rpmdb.sqlite");
    let connection = Connection::open(&database).unwrap();
    connection
        .execute_batch("CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL);")
        .unwrap();
    connection
        .execute(
            "INSERT INTO Packages(hnum, blob) VALUES (1, ?1)",
            params![rpm_header()],
        )
        .unwrap();
    drop(connection);

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        Value::String("/var/lib/rpm/rpmdb.sqlite".into()),
    );
    metadata.insert("basename".into(), Value::String("rpmdb.sqlite".into()));
    let mut run = LinuxRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
    run.ingest(InputMessage {
        input_id: "rpm-special".into(),
        object_id: None,
        staged_path: database,
        companions: Vec::new(),
        metadata: metadata.clone(),
    })
    .unwrap();
    let mut sink = CollectingSink::default();
    run.finish(&mut sink).unwrap();
    assert_eq!(
        sink.artifacts
            .iter()
            .filter(|(_, a)| a.artifact_type == "os.installed_application")
            .count(),
        1
    );

    // WAL-mode database with live -wal companion must NOT use immutable=1 and must see WAL rows.
    let wal_db = directory.path().join("wal-rpmdb.sqlite");
    let writer = Connection::open(&wal_db).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;
             CREATE TABLE Packages(hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL);",
        )
        .unwrap();
    writer
        .execute(
            "INSERT INTO Packages(hnum, blob) VALUES (1, ?1)",
            params![rpm_header()],
        )
        .unwrap();
    let mut wal_path = wal_db.as_os_str().to_os_string();
    wal_path.push("-wal");
    assert!(std::path::Path::new(&wal_path).exists());

    let mut wal_run = LinuxRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
    wal_run
        .ingest(InputMessage {
            input_id: "rpm-wal".into(),
            object_id: None,
            staged_path: wal_db,
            companions: Vec::new(),
            metadata,
        })
        .unwrap();
    let mut wal_sink = CollectingSink::default();
    wal_run.finish(&mut wal_sink).unwrap();
    drop(writer);
    assert_eq!(
        wal_sink
            .artifacts
            .iter()
            .filter(|(_, a)| a.artifact_type == "os.installed_application")
            .count(),
        1
    );
}

fn rpm_header() -> Vec<u8> {
    let mut store = Vec::new();
    let mut indexes = Vec::<(u32, u32, u32, u32)>::new();
    add_string(&mut store, &mut indexes, 1000, "fixture-rpm");
    add_string(&mut store, &mut indexes, 1001, "1.0");
    add_string(&mut store, &mut indexes, 1002, "2");
    add_string(&mut store, &mut indexes, 1004, "Fixture RPM package");
    add_string(&mut store, &mut indexes, 1011, "Fixture Vendor");
    add_string(&mut store, &mut indexes, 1020, "https://example.test/rpm");
    add_string(&mut store, &mut indexes, 1022, "x86_64");
    add_u32s(&mut store, &mut indexes, 1008, &[1_700_000_000]);
    add_strings(&mut store, &mut indexes, 1118, &["/usr/bin/", "/etc/"]);
    add_strings(
        &mut store,
        &mut indexes,
        1117,
        &["fixture-rpm", "fixture-rpm.conf"],
    );
    add_u32s(&mut store, &mut indexes, 1116, &[0, 1]);

    let mut output = Vec::new();
    output.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01]);
    output.extend_from_slice(&[0, 0, 0, 0]);
    output.extend_from_slice(&(indexes.len() as u32).to_be_bytes());
    output.extend_from_slice(&(store.len() as u32).to_be_bytes());
    for (tag, kind, offset, count) in indexes {
        output.extend_from_slice(&tag.to_be_bytes());
        output.extend_from_slice(&kind.to_be_bytes());
        output.extend_from_slice(&offset.to_be_bytes());
        output.extend_from_slice(&count.to_be_bytes());
    }
    output.extend_from_slice(&store);
    output
}

fn add_string(store: &mut Vec<u8>, indexes: &mut Vec<(u32, u32, u32, u32)>, tag: u32, value: &str) {
    let offset = store.len() as u32;
    store.extend_from_slice(value.as_bytes());
    store.push(0);
    indexes.push((tag, 6, offset, 1));
}

fn add_strings(
    store: &mut Vec<u8>,
    indexes: &mut Vec<(u32, u32, u32, u32)>,
    tag: u32,
    values: &[&str],
) {
    let offset = store.len() as u32;
    for value in values {
        store.extend_from_slice(value.as_bytes());
        store.push(0);
    }
    indexes.push((tag, 8, offset, values.len() as u32));
}

fn add_u32s(
    store: &mut Vec<u8>,
    indexes: &mut Vec<(u32, u32, u32, u32)>,
    tag: u32,
    values: &[u32],
) {
    while !store.len().is_multiple_of(4) {
        store.push(0);
    }
    let offset = store.len() as u32;
    for value in values {
        store.extend_from_slice(&value.to_be_bytes());
    }
    indexes.push((tag, 4, offset, values.len() as u32));
}
