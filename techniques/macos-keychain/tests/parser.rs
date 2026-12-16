use martyrdom_macos_keychain::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use rusqlite::{Connection, params};
use serde_json::{Map, json};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

fn fixture(path: &Path) {
    let c = Connection::open(path).unwrap();
    c.execute_batch("PRAGMA journal_mode=WAL;
CREATE TABLE genp(rowid INTEGER PRIMARY KEY,cdat REAL,mdat REAL,acct BLOB,svce BLOB,data BLOB,agrp TEXT,pdmn TEXT,sync INTEGER,tomb INTEGER,UUID TEXT,pcsk BLOB);
CREATE TABLE inet(rowid INTEGER PRIMARY KEY,cdat REAL,mdat REAL,acct BLOB,srvr BLOB,data BLOB,agrp TEXT,pdmn TEXT,sync INTEGER,tomb INTEGER,UUID TEXT);
CREATE TABLE cert(rowid INTEGER PRIMARY KEY,cdat REAL,mdat REAL,ctyp INTEGER,cenc INTEGER,data BLOB,agrp TEXT,pdmn TEXT,sync INTEGER,tomb INTEGER,UUID TEXT);
CREATE TABLE keys(rowid INTEGER PRIMARY KEY,cdat REAL,mdat REAL,kcls INTEGER,bsiz INTEGER,esiz INTEGER,sign INTEGER,vrfy INTEGER,data BLOB,agrp TEXT,pdmn TEXT,sync INTEGER,tomb INTEGER,UUID TEXT,pcsk BLOB);").unwrap();
    c.execute("INSERT INTO genp VALUES(1,700000000,700000001,?1,?2,?3,'team.example','ak',1,0,'u-genp',?4)",params![b"secret-account",b"secret-service",b"secret-generic",b"wrapped-secret"]).unwrap();
    c.execute(
        "INSERT INTO inet VALUES(2,700000002,700000003,?1,?2,?3,'web.example','ck',0,0,'u-inet')",
        params![b"secret-login", b"secret-server", b"secret-inet"],
    )
    .unwrap();
    c.execute(
        "INSERT INTO cert VALUES(3,700000004,700000005,1,3,?1,'cert.example','dk',0,0,'u-cert')",
        params![b"secret-certificate"],
    )
    .unwrap();
    c.execute("INSERT INTO keys VALUES(4,700000006,700000007,42,256,256,1,1,?1,'key.example','dk',0,0,'u-key',?2)",params![b"secret-private-key",b"wrapped-private-key"]).unwrap();
    c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
}
fn input(path: &Path) -> InputMessage {
    InputMessage {
        input_id: "fixture".into(),
        object_id: Some(json!("file-1")),
        staged_path: path.into(),
        companions: vec![],
        metadata: Map::from_iter([
            ("basename".into(), json!("keychain-2.db")),
            (
                "source_path".into(),
                json!("Users/test/Library/Keychains/X/keychain-2.db"),
            ),
        ]),
    }
}
#[test]
fn inventories_metadata_without_secret_bytes() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("keychain-2.db");
    fixture(&p);
    let mut sink = CollectingSink::default();
    let s = parse_input(
        &input(&p),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(s.artifacts, 4);
    assert_eq!(s.artifact_types["os.keychain_item"], 2);
    assert_eq!(s.artifact_types["os.certificate"], 1);
    assert_eq!(s.artifact_types["os.cryptographic_key"], 1);
    let encoded = serde_json::to_string(&sink.artifacts).unwrap();
    for secret in [
        "secret-account",
        "secret-service",
        "secret-login",
        "secret-server",
        "secret-generic",
        "secret-inet",
        "secret-certificate",
        "secret-private-key",
        "wrapped-secret",
        "wrapped-private-key",
    ] {
        assert!(!encoded.contains(secret), "leaked {secret}");
    }
    let a = &sink.artifacts[0];
    assert_eq!(a.attributes["accessGroup"], "team.example");
    assert_eq!(a.attributes["encryptedPayload"]["byteLength"], "14");
    assert_eq!(a.attributes["encryptedPayload"]["content"], "not-emitted");
    assert_eq!(
        a.attributes["encryptedPayload"]["sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(a.timestamp.as_deref(), Some("2023-03-08T20:26:41+00:00"));
}
#[test]
fn reads_uncheckpointed_wal_companion() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("keychain-2.db");
    let c = Connection::open(&p).unwrap();
    c.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE genp(rowid INTEGER PRIMARY KEY,cdat REAL,mdat REAL,data BLOB,agrp TEXT,pdmn TEXT,sync INTEGER,tomb INTEGER,UUID TEXT); PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    c.execute(
        "INSERT INTO genp VALUES(1,1,2,?1,'wal.group','ak',0,0,'wal-uuid')",
        params![b"wal-secret"],
    )
    .unwrap();
    let wal = d.path().join("keychain-2.db-wal");
    assert!(std::fs::metadata(&wal).unwrap().len() > 0);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(&p),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(sink.artifacts[0].attributes["accessGroup"], "wal.group");
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("wal-secret")
    );
    drop(c);
}
#[test]
fn enforces_ciphertext_bound() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("keychain-2.db");
    fixture(&p);
    let mut sink = CollectingSink::default();
    let mut c = ParseConfig::default();
    c.max_ciphertext_bytes = 4;
    assert!(matches!(
        parse_input(&input(&p), c, Arc::new(AtomicBool::new(false)), &mut sink),
        Err(PluginError::BlobTooLarge { .. })
    ));
}
#[test]
fn honours_pre_cancel() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("keychain-2.db");
    fixture(&p);
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input(&p),
            ParseConfig::default(),
            Arc::new(AtomicBool::new(true)),
            &mut sink
        ),
        Err(PluginError::Cancelled)
    ));
}
