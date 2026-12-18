use martyrdom_apple_notes_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::{aes128_key_wrap, derive_kek, encrypt_note_gcm},
    protobuf::test_encode::{RunSpec, build_notestore_proto, gzip_bytes},
    recover_input,
};
use rusqlite::{Connection, params};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

const TEST_PASSWORD: &str = "AppleNotes!Forensic-2026";
const WRONG_PASSWORD: &str = "WrongPassword-Sentinel-9999";
const TEST_HINT: &str = "First pet + birth year";

// 2026-01-15T10:00:00Z -> Unix 1768471200 -> Core Data 790164000.0
const CD_CREATED: f64 = 790_164_000.0;
// 2026-01-15T10:30:00Z -> Unix 1768473000 -> Core Data 790165800.0
const CD_MODIFIED: f64 = 790_165_800.0;

fn binary_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_martyrdom-apple-notes-recovery"))
}

fn create_synthetic_notestore(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        r#"
        CREATE TABLE Z_PRIMARYKEY (
            Z_ENT INTEGER PRIMARY KEY,
            Z_NAME VARCHAR
        );
        INSERT INTO Z_PRIMARYKEY (Z_ENT, Z_NAME) VALUES (1, 'ICAccount');
        INSERT INTO Z_PRIMARYKEY (Z_ENT, Z_NAME) VALUES (2, 'ICFolder');
        INSERT INTO Z_PRIMARYKEY (Z_ENT, Z_NAME) VALUES (3, 'ICNote');
        INSERT INTO Z_PRIMARYKEY (Z_ENT, Z_NAME) VALUES (4, 'ICAttachment');

        CREATE TABLE ZICCLOUDSYNCINGOBJECT (
            Z_PK INTEGER PRIMARY KEY,
            Z_ENT INTEGER,
            ZIDENTIFIER VARCHAR,
            ZNAME VARCHAR,
            ZACCOUNTIDENTIFIER VARCHAR,
            ZTITLE1 VARCHAR,
            ZTITLE2 VARCHAR,
            ZSNIPPET VARCHAR,
            ZNOTEDATA INTEGER,
            ZFOLDER INTEGER,
            ZPARENT INTEGER,
            ZACCOUNT INTEGER,
            ZACCOUNT2 INTEGER,
            ZMARKEDFORDELETION INTEGER DEFAULT 0,
            ZISPINNED INTEGER DEFAULT 0,
            ZISPERSISTENT INTEGER DEFAULT 0,
            ZISPASSWORDPROTECTED INTEGER DEFAULT 0,
            ZCREATIONDATE3 REAL,
            ZMODIFICATIONDATE1 REAL,
            ZPASSWORDHINT VARCHAR,
            ZCRYPTOSALT BLOB,
            ZCRYPTOITERATIONCOUNT INTEGER,
            ZCRYPTOWRAPPEDKEY BLOB,
            ZCRYPTOINITIALIZATIONVECTOR BLOB,
            ZCRYPTOTAG BLOB,
            ZNOTE INTEGER,
            ZTYPEUTI VARCHAR
        );

        CREATE TABLE ZICNOTEDATA (
            Z_PK INTEGER PRIMARY KEY,
            ZNOTE INTEGER,
            ZDATA BLOB,
            ZCRYPTOINITIALIZATIONVECTOR BLOB,
            ZCRYPTOTAG BLOB
        );
        "#,
    )
    .unwrap();

    // Account: pk=1
    conn.execute(
        "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, Z_ENT, ZNAME, ZACCOUNTIDENTIFIER) VALUES (1, 1, 'iCloud', 'ACC-ICLOUD-01')",
        [],
    )
    .unwrap();

    // Folders: pk=2 ("Work"), pk=3 ("Incident Response", parent=2)
    conn.execute(
        "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, Z_ENT, ZIDENTIFIER, ZTITLE2, ZPARENT, ZACCOUNT2) VALUES (2, 2, 'FLD-WORK', 'Work', NULL, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, Z_ENT, ZIDENTIFIER, ZTITLE2, ZPARENT, ZACCOUNT2) VALUES (3, 2, 'FLD-IR', 'Incident Response', 2, 1)",
        [],
    )
    .unwrap();

    // Unlocked note body with checklists, link, attachment
    let unlocked_text =
        "IR Triage\nCollect NoteStore.sqlite\nVerify WAL\nhttps://forensics.example.test\n\u{FFFC}";
    let unlocked_runs = vec![
        RunSpec {
            length: "IR Triage\n".encode_utf16().count() as u32,
            checklist: None,
            link: None,
            attachment: None,
        },
        RunSpec {
            length: "Collect NoteStore.sqlite\n".encode_utf16().count() as u32,
            checklist: Some((&[0xAA; 16], true)),
            link: None,
            attachment: None,
        },
        RunSpec {
            length: "Verify WAL\n".encode_utf16().count() as u32,
            checklist: Some((&[0xBB; 16], false)),
            link: None,
            attachment: None,
        },
        RunSpec {
            length: "https://forensics.example.test\n".encode_utf16().count() as u32,
            checklist: None,
            link: Some("https://forensics.example.test"),
            attachment: None,
        },
        RunSpec {
            length: 1,
            checklist: None,
            link: None,
            attachment: Some(("ATT-001", "public.jpeg")),
        },
    ];
    let unlocked_zdata = gzip_bytes(&build_notestore_proto(unlocked_text, &unlocked_runs));

    conn.execute(
        "INSERT INTO ZICNOTEDATA (Z_PK, ZNOTE, ZDATA) VALUES (100, 10, ?1)",
        params![unlocked_zdata],
    )
    .unwrap();
    conn.execute(
        r#"
        INSERT INTO ZICCLOUDSYNCINGOBJECT (
            Z_PK, Z_ENT, ZIDENTIFIER, ZTITLE1, ZSNIPPET, ZNOTEDATA, ZFOLDER, ZACCOUNT,
            ZMARKEDFORDELETION, ZISPINNED, ZISPERSISTENT, ZISPASSWORDPROTECTED,
            ZCREATIONDATE3, ZMODIFICATIONDATE1
        ) VALUES (10, 3, 'NOTE-UNLOCKED-1', 'IR Triage', 'Collect NoteStore.sqlite', 100, 3, 1, 0, 1, 1, 0, ?1, ?2)
        "#,
        params![CD_CREATED, CD_MODIFIED],
    )
    .unwrap();

    // SQLite attachment row correlating an additional PDF attachment
    conn.execute(
        "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, Z_ENT, ZIDENTIFIER, ZNOTE, ZTYPEUTI) VALUES (40, 4, 'ATT-002', 10, 'com.adobe.pdf')",
        [],
    )
    .unwrap();

    // Password-locked note (16-byte Apple IV, PBKDF2-HMAC-SHA256 + RFC 3394 + AES-128-GCM)
    let locked_text = "Vault Recovery Codes\nBackup Code: ALPHA-9921\n";
    let locked_runs = vec![
        RunSpec {
            length: "Vault Recovery Codes\n".encode_utf16().count() as u32,
            checklist: None,
            link: None,
            attachment: None,
        },
        RunSpec {
            length: "Backup Code: ALPHA-9921\n".encode_utf16().count() as u32,
            checklist: Some((&[0xCC; 16], false)),
            link: None,
            attachment: None,
        },
    ];
    let locked_zdata_plain = gzip_bytes(&build_notestore_proto(locked_text, &locked_runs));
    let salt = [0x33u8; 16];
    let iterations: u32 = 2_000;
    let kek = derive_kek(TEST_PASSWORD.as_bytes(), &salt, iterations).unwrap();
    let note_key = [0x77u8; 16];
    let wrapped_key = aes128_key_wrap(&kek, &note_key);
    let iv16 = [0x55u8; 16];
    let (ciphertext, tag) = encrypt_note_gcm(&note_key, &iv16, &locked_zdata_plain).unwrap();

    conn.execute(
        "INSERT INTO ZICNOTEDATA (Z_PK, ZNOTE, ZDATA) VALUES (101, 11, ?1)",
        params![ciphertext],
    )
    .unwrap();
    conn.execute(
        r#"
        INSERT INTO ZICCLOUDSYNCINGOBJECT (
            Z_PK, Z_ENT, ZIDENTIFIER, ZTITLE1, ZNOTEDATA, ZFOLDER, ZACCOUNT,
            ZMARKEDFORDELETION, ZISPASSWORDPROTECTED, ZCREATIONDATE3, ZMODIFICATIONDATE1,
            ZPASSWORDHINT, ZCRYPTOSALT, ZCRYPTOITERATIONCOUNT, ZCRYPTOWRAPPEDKEY,
            ZCRYPTOINITIALIZATIONVECTOR, ZCRYPTOTAG
        ) VALUES (11, 3, 'NOTE-LOCKED-1', 'Vault Recovery Codes', 101, 2, 1, 0, 1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        "#,
        params![
            CD_CREATED,
            CD_MODIFIED,
            TEST_HINT,
            salt.as_slice(),
            i64::from(iterations),
            wrapped_key.as_slice(),
            iv16.as_slice(),
            tag.as_slice(),
        ],
    )
    .unwrap();

    // Second password-locked note using 12-byte IV stored on ZICNOTEDATA (schema variant)
    let locked12_plain = gzip_bytes(&build_notestore_proto("Pin: 4481", &[]));
    let iv12 = [0x99u8; 12];
    let (ct12, tag12) = encrypt_note_gcm(&note_key, &iv12, &locked12_plain).unwrap();

    conn.execute(
        "INSERT INTO ZICNOTEDATA (Z_PK, ZNOTE, ZDATA, ZCRYPTOINITIALIZATIONVECTOR, ZCRYPTOTAG) VALUES (102, 12, ?1, ?2, ?3)",
        params![ct12, iv12.as_slice(), tag12.as_slice()],
    )
    .unwrap();
    conn.execute(
        r#"
        INSERT INTO ZICCLOUDSYNCINGOBJECT (
            Z_PK, Z_ENT, ZIDENTIFIER, ZTITLE1, ZNOTEDATA, ZFOLDER, ZACCOUNT,
            ZMARKEDFORDELETION, ZISPASSWORDPROTECTED, ZCREATIONDATE3, ZMODIFICATIONDATE1,
            ZPASSWORDHINT, ZCRYPTOSALT, ZCRYPTOITERATIONCOUNT, ZCRYPTOWRAPPEDKEY
        ) VALUES (12, 3, 'NOTE-LOCKED-12B', 'Device PIN', 102, 2, 1, 1, 1, ?1, ?2, 'PIN hint', ?3, ?4, ?5)
        "#,
        params![
            CD_CREATED,
            CD_MODIFIED,
            salt.as_slice(),
            i64::from(iterations),
            wrapped_key.as_slice(),
        ],
    )
    .unwrap();
}

fn run_protocol_session(frames: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(binary_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        for frame in frames {
            writeln!(stdin, "{}", serde_json::to_string(frame).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "process exited with {:?}, stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let parsed: Vec<Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (parsed, stdout, stderr)
}

#[test]
fn parses_unlocked_notes_and_reports_locked_secret_required() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("NoteStore.sqlite");
    create_synthetic_notestore(&db_path);

    let (frames, stdout, stderr) = run_protocol_session(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-no-pw",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-1",
            "staged_path": db_path,
            "metadata": {
                "source_path": "/Users/alice/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(
        frames[0]["capabilities"]["persistent_key_material"],
        json!(false)
    );

    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .map(|f| &f["artifact"])
        .collect();
    assert_eq!(artifacts.len(), 3);

    // Note 1: unlocked note with full body, checklists, link, attachments, nested folder
    let unlocked = artifacts[0];
    assert_eq!(unlocked["type"], "apple.note");
    assert_eq!(unlocked["sensitivity"], "private");
    assert_eq!(unlocked["timestamp"], "2026-01-15T10:30:00Z");
    let u_attr = &unlocked["attributes"];
    assert_eq!(u_attr["title"], "IR Triage");
    assert_eq!(u_attr["folder"], "Incident Response");
    assert_eq!(u_attr["folder_path"], "Work / Incident Response");
    assert_eq!(u_attr["account"], "iCloud");
    assert_eq!(u_attr["account_identifier"], "ACC-ICLOUD-01");
    assert_eq!(u_attr["is_locked"], false);
    assert_eq!(u_attr["is_deleted"], false);
    assert_eq!(u_attr["is_pinned"], true);
    assert_eq!(u_attr["created_at"], "2026-01-15T10:00:00Z");
    assert_eq!(u_attr["modified_at"], "2026-01-15T10:30:00Z");
    assert_eq!(u_attr["decryption_state"], "plaintext");
    assert!(u_attr["body_text"].as_str().unwrap().contains("IR Triage"));
    assert_eq!(u_attr["checklists"][0]["text"], "Collect NoteStore.sqlite");
    assert_eq!(u_attr["checklists"][0]["done"], true);
    assert_eq!(u_attr["checklists"][0]["state"], "done");
    assert_eq!(u_attr["checklists"][1]["text"], "Verify WAL");
    assert_eq!(u_attr["checklists"][1]["done"], false);
    assert_eq!(u_attr["checklists"][1]["state"], "todo");
    assert_eq!(u_attr["links"], json!(["https://forensics.example.test"]));
    assert_eq!(
        u_attr["attachment_utis"],
        json!(["public.jpeg", "com.adobe.pdf"])
    );
    assert_eq!(
        unlocked["provenance"]["parser"],
        "org.martyrdom.apple.notes-recovery"
    );
    assert_eq!(unlocked["provenance"]["row_id"], 10);
    assert_eq!(unlocked["provenance"]["note_data_pk"], 100);

    // Note 2: locked note without password -> secret_required
    let locked = artifacts[1];
    assert_eq!(locked["sensitivity"], "private");
    assert_eq!(locked["attributes"]["is_locked"], true);
    assert_eq!(locked["attributes"]["decryption_state"], "secret_required");
    assert_eq!(locked["attributes"]["password_hint"], TEST_HINT);
    assert_eq!(locked["attributes"]["title"], "Vault Recovery Codes");
    assert_eq!(locked["attributes"]["folder"], "Work");
    assert_eq!(locked["attributes"]["created_at"], "2026-01-15T10:00:00Z");
    assert_eq!(locked["attributes"]["modified_at"], "2026-01-15T10:30:00Z");
    assert!(locked["attributes"].get("body_text").is_none());

    // Never leaks locked plaintext
    assert!(!stdout.contains("ALPHA-9921"));
}

#[test]
fn decrypts_locked_notes_with_password_and_never_reflects_secret() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("NoteStore.sqlite");
    create_synthetic_notestore(&db_path);

    let (frames, stdout, stderr) = run_protocol_session(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-unlock",
            "config": {
                "appleNotesPassword": TEST_PASSWORD
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-unlock-1",
            "staged_path": db_path,
            "metadata": {
                "source_path": "/Users/alice/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    // Password MUST NOT be reflected anywhere in stdout or stderr.
    assert!(!stdout.contains(TEST_PASSWORD));
    assert!(!stderr.contains(TEST_PASSWORD));

    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .map(|f| &f["artifact"])
        .collect();
    assert_eq!(artifacts.len(), 3);

    // Locked note 1 (16-byte Apple IV)
    let locked1 = artifacts[1];
    assert_eq!(locked1["sensitivity"], "secret");
    assert_eq!(locked1["attributes"]["is_locked"], true);
    assert_eq!(locked1["attributes"]["decryption_state"], "decrypted");
    assert_eq!(locked1["attributes"]["decryption_authenticated"], true);
    assert_eq!(locked1["attributes"]["secret_fields"], json!(["body_text"]));
    assert_eq!(locked1["attributes"]["password_hint"], TEST_HINT);
    assert!(
        locked1["attributes"]["body_text"]
            .as_str()
            .unwrap()
            .contains("Backup Code: ALPHA-9921")
    );
    assert_eq!(
        locked1["attributes"]["checklists"][0]["text"],
        "Backup Code: ALPHA-9921"
    );

    // Locked note 2 (12-byte IV on ZICNOTEDATA, deleted)
    let locked2 = artifacts[2];
    assert_eq!(locked2["sensitivity"], "secret");
    assert_eq!(locked2["attributes"]["decryption_state"], "decrypted");
    assert_eq!(locked2["attributes"]["decryption_authenticated"], true);
    assert_eq!(locked2["attributes"]["secret_fields"], json!(["body_text"]));
    assert_eq!(locked2["attributes"]["is_deleted"], true);
    assert_eq!(locked2["attributes"]["body_text"], "Pin: 4481");

    let complete = frames.last().unwrap();
    assert_eq!(complete["type"], "complete");
    assert_eq!(complete["stats"]["artifacts"], 3);
    assert_eq!(complete["stats"]["recovered"], 2);
    assert_eq!(complete["stats"]["warnings"], 0);
}

#[test]
fn wrong_password_emits_decryption_failed_without_reflecting_password() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("NoteStore.sqlite");
    create_synthetic_notestore(&db_path);

    let (frames, stdout, stderr) = run_protocol_session(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-wrong-pw",
            "config": {
                "appleNotesPassword": WRONG_PASSWORD
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-wrong-1",
            "staged_path": db_path
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(WRONG_PASSWORD));
    assert!(!stderr.contains(WRONG_PASSWORD));
    assert!(!stdout.contains("ALPHA-9921"));

    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .map(|f| &f["artifact"])
        .collect();
    assert_eq!(artifacts.len(), 3);
    assert_eq!(artifacts[0]["attributes"]["decryption_state"], "plaintext");
    assert_eq!(
        artifacts[1]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(artifacts[1]["attributes"]["decryption_authenticated"], false);
    assert_eq!(artifacts[1]["sensitivity"], "private");
    assert_eq!(
        artifacts[2]["attributes"]["decryption_state"],
        "decryption_failed"
    );

    let complete = frames.last().unwrap();
    assert_eq!(complete["stats"]["recovered"], 0);
    assert_eq!(complete["stats"]["warnings"], 2);
}

#[test]
fn recovers_uncheckpointed_notes_from_wal_companion_without_mutating_source() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("NoteStore.sqlite");
    let wal_path = dir.path().join("NoteStore.sqlite-wal");

    // Create WAL-mode database and leave a second note strictly inside the -wal file.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA wal_autocheckpoint = 0;
            CREATE TABLE ZICCLOUDSYNCINGOBJECT (
                Z_PK INTEGER PRIMARY KEY,
                ZIDENTIFIER VARCHAR,
                ZTITLE1 VARCHAR,
                ZNOTEDATA INTEGER,
                ZCREATIONDATE REAL,
                ZMODIFICATIONDATE REAL
            );
            CREATE TABLE ZICNOTEDATA (
                Z_PK INTEGER PRIMARY KEY,
                ZNOTE INTEGER,
                ZDATA BLOB
            );
            "#,
        )
        .unwrap();

        let base_zdata = gzip_bytes(&build_notestore_proto("Base note in main db", &[]));
        conn.execute(
            "INSERT INTO ZICNOTEDATA (Z_PK, ZNOTE, ZDATA) VALUES (1, 1, ?1)",
            params![base_zdata],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, ZIDENTIFIER, ZTITLE1, ZNOTEDATA, ZCREATIONDATE, ZMODIFICATIONDATE) VALUES (1, 'N-BASE', 'Base', 1, 0.0, 0.0)",
            [],
        )
        .unwrap();
        // Force a checkpoint for the base note, then insert the WAL-only note while keeping a reader open or copying before close.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();

        let wal_zdata = gzip_bytes(&build_notestore_proto("Uncheckpointed WAL note", &[]));
        conn.execute(
            "INSERT INTO ZICNOTEDATA (Z_PK, ZNOTE, ZDATA) VALUES (2, 2, ?1)",
            params![wal_zdata],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, ZIDENTIFIER, ZTITLE1, ZNOTEDATA, ZCREATIONDATE, ZMODIFICATIONDATE) VALUES (2, 'N-WAL', 'WAL Note', 2, 0.0, 0.0)",
            [],
        )
        .unwrap();

        // Snapshot the live main DB + WAL into an evidence directory before closing conn (which would checkpoint).
        let evidence_dir = dir.path().join("evidence");
        fs::create_dir(&evidence_dir).unwrap();
        let ev_db = evidence_dir.join("NoteStore.sqlite");
        let ev_wal = evidence_dir.join("NoteStore.sqlite-wal");
        fs::copy(&db_path, &ev_db).unwrap();
        fs::copy(&wal_path, &ev_wal).unwrap();

        let before_db = fs::read(&ev_db).unwrap();
        let before_wal = fs::read(&ev_wal).unwrap();
        assert!(!before_wal.is_empty());

        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &InputMessage {
                input_id: "wal-test".into(),
                object_id: None,
                staged_path: ev_db.clone(),
                companions: vec![],
                metadata: Map::new(),
            },
            &RecoveryConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 2);
        assert_eq!(sink.artifacts.len(), 2);
        assert_eq!(
            sink.artifacts[1].attributes["body_text"],
            "Uncheckpointed WAL note"
        );
        assert_eq!(sink.artifacts[1].attributes["wal_companion_applied"], true);

        // Original evidence files must be completely untouched.
        assert_eq!(fs::read(&ev_db).unwrap(), before_db);
        assert_eq!(fs::read(&ev_wal).unwrap(), before_wal);
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlink_staged_file_and_symlink_wal_companion() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real_db = dir.path().join("real.sqlite");
    create_synthetic_notestore(&real_db);

    // 1. Symlink as main staged_path
    let link_db = dir.path().join("NoteStore.sqlite");
    symlink(&real_db, &link_db).unwrap();

    let mut sink = CollectingSink::default();
    let err = recover_input(
        &InputMessage {
            input_id: "sym-main".into(),
            object_id: None,
            staged_path: link_db,
            companions: vec![],
            metadata: Map::new(),
        },
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "INPUT_LIMIT");

    // 2. Regular main DB with symlink -wal companion
    let wal_dir = TempDir::new().unwrap();
    let staged_db = wal_dir.path().join("NoteStore.sqlite");
    fs::copy(&real_db, &staged_db).unwrap();
    let dummy_target = wal_dir.path().join("dummy-target");
    fs::write(&dummy_target, b"dummy").unwrap();
    let symlink_wal = wal_dir.path().join("NoteStore.sqlite-wal");
    symlink(&dummy_target, &symlink_wal).unwrap();

    let err = recover_input(
        &InputMessage {
            input_id: "sym-wal".into(),
            object_id: None,
            staged_path: staged_db,
            companions: vec![],
            metadata: Map::new(),
        },
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "INPUT_LIMIT");
}

#[test]
fn supports_cancellation_and_protocol_error_handling() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("NoteStore.sqlite");
    create_synthetic_notestore(&db_path);

    // Pre-cancelled library call
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &InputMessage {
            input_id: "cancel-1".into(),
            object_id: None,
            staged_path: db_path.clone(),
            companions: vec![],
            metadata: Map::new(),
        },
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    // Protocol cancel frame before input
    let (frames, _, _) = run_protocol_session(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel",
            "config": {}
        }),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "in-cancel",
            "staged_path": db_path
        }),
        json!({"type": "finish"}),
    ]);

    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "CANCELLED"));
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "complete" && f["stats"]["cancelled"] == true)
    );

    // Non-SQLite file -> MALFORMED_NOTESTORE; invalid config -> INVALID_CONFIG without leaking value
    let bad_file = dir.path().join("bad.sqlite");
    fs::write(&bad_file, b"not a sqlite file at all, just plain text").unwrap();

    let (err_frames, stdout, _) = run_protocol_session(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad-cfg",
            "config": { "unknownSecretField": "SHOULD-NOT-LEAK" }
        }),
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-valid-after-bad",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-bad",
            "staged_path": bad_file
        }),
        json!({
            "type": "input",
            "input_id": "in-bad",
            "staged_path": bad_file
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains("SHOULD-NOT-LEAK"));
    assert_eq!(err_frames[0]["type"], "error");
    assert_eq!(err_frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(err_frames[1]["type"], "ready");
    assert!(
        err_frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "MALFORMED_NOTESTORE")
    );
    assert!(
        err_frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "PROTOCOL_ERROR")
    );
}

#[test]
fn handles_schema_variants_tampered_gcm_tag_work_factor_limit_and_corrupt_zdata() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("NoteStore.sqlite");
    let conn = Connection::open(&db_path).unwrap();

    // Minimal schema without Z_PRIMARYKEY or ZICNOTEDATA, using ZMERGEABLEDATA and ZCREATIONDATE/ZMODIFICATIONDATE
    conn.execute_batch(
        r#"
        CREATE TABLE ZICCLOUDSYNCINGOBJECT (
            Z_PK INTEGER PRIMARY KEY,
            ZTITLE1 VARCHAR,
            ZTITLE2 VARCHAR,
            ZFOLDER INTEGER,
            ZISPASSWORDPROTECTED INTEGER DEFAULT 0,
            ZCREATIONDATE REAL,
            ZMODIFICATIONDATE REAL,
            ZPASSWORDHINT VARCHAR,
            ZCRYPTOSALT BLOB,
            ZCRYPTOITERATIONCOUNT INTEGER,
            ZCRYPTOWRAPPEDKEY BLOB,
            ZCRYPTOINITIALIZATIONVECTOR BLOB,
            ZCRYPTOTAG BLOB,
            ZMERGEABLEDATA BLOB
        );
        "#,
    )
    .unwrap();

    // Folder row
    conn.execute(
        "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, ZTITLE2) VALUES (1, 'Legacy Folder')",
        [],
    )
    .unwrap();

    // Note 1: Unlocked note stored in ZMERGEABLEDATA
    let ok_zdata = gzip_bytes(&build_notestore_proto("Legacy body text", &[]));
    conn.execute(
        "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, ZTITLE1, ZFOLDER, ZCREATIONDATE, ZMODIFICATIONDATE, ZMERGEABLEDATA) VALUES (2, 'Legacy Note', 1, ?1, ?2, ?3)",
        params![CD_CREATED, CD_MODIFIED, ok_zdata],
    )
    .unwrap();

    // Note 2: Unlocked note with corrupt ZDATA -> warning, does not abort run
    conn.execute(
        "INSERT INTO ZICCLOUDSYNCINGOBJECT (Z_PK, ZTITLE1, ZFOLDER, ZMERGEABLEDATA) VALUES (3, 'Corrupt Note', 1, ?1)",
        params![b"not-valid-gzip".as_slice()],
    )
    .unwrap();

    // Note 3: Locked note with tampered GCM tag
    let salt = [0x12u8; 16];
    let iterations: u32 = 1_000;
    let kek = derive_kek(TEST_PASSWORD.as_bytes(), &salt, iterations).unwrap();
    let note_key = [0x34u8; 16];
    let wrapped_key = aes128_key_wrap(&kek, &note_key);
    let iv16 = [0x56u8; 16];
    let plain = gzip_bytes(&build_notestore_proto("Never leak this", &[]));
    let (ct, mut bad_tag) = encrypt_note_gcm(&note_key, &iv16, &plain).unwrap();
    bad_tag[0] ^= 0xFF;

    conn.execute(
        r#"
        INSERT INTO ZICCLOUDSYNCINGOBJECT (
            Z_PK, ZTITLE1, ZFOLDER, ZISPASSWORDPROTECTED, ZPASSWORDHINT,
            ZCRYPTOSALT, ZCRYPTOITERATIONCOUNT, ZCRYPTOWRAPPEDKEY,
            ZCRYPTOINITIALIZATIONVECTOR, ZCRYPTOTAG, ZMERGEABLEDATA
        ) VALUES (4, 'Tampered Note', 1, 1, 'tampered', ?1, ?2, ?3, ?4, ?5, ?6)
        "#,
        params![
            salt.as_slice(),
            i64::from(iterations),
            wrapped_key.as_slice(),
            iv16.as_slice(),
            bad_tag.as_slice(),
            ct,
        ],
    )
    .unwrap();

    // Note 4: Locked note with excessive PBKDF2 iteration count (> 5_000_000)
    conn.execute(
        r#"
        INSERT INTO ZICCLOUDSYNCINGOBJECT (
            Z_PK, ZTITLE1, ZFOLDER, ZISPASSWORDPROTECTED, ZPASSWORDHINT,
            ZCRYPTOSALT, ZCRYPTOITERATIONCOUNT, ZCRYPTOWRAPPEDKEY,
            ZCRYPTOINITIALIZATIONVECTOR, ZCRYPTOTAG, ZMERGEABLEDATA
        ) VALUES (5, 'DoS Note', 1, 1, 'too many rounds', ?1, 9000000, ?2, ?3, ?4, ?5)
        "#,
        params![
            salt.as_slice(),
            wrapped_key.as_slice(),
            iv16.as_slice(),
            bad_tag.as_slice(),
            b"ct".as_slice(),
        ],
    )
    .unwrap();
    drop(conn);

    let cfg = RecoveryConfig::from_json(&json!({ "appleNotesPassword": TEST_PASSWORD })).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &InputMessage {
            input_id: "variants-1".into(),
            object_id: None,
            staged_path: db_path,
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 4);
    assert_eq!(stats.warnings, 3);
    assert_eq!(stats.recovered, 0);

    assert_eq!(sink.artifacts[0].attributes["folder"], "Legacy Folder");
    assert_eq!(sink.artifacts[0].attributes["body_text"], "Legacy body text");
    assert_eq!(sink.artifacts[1].attributes["parse_warning"], "zdata_not_gzip");
    assert_eq!(
        sink.artifacts[2].attributes["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(
        sink.artifacts[2].attributes["decryption_failure_reason"],
        "gcm_authentication_failed"
    );
    assert_eq!(
        sink.artifacts[3].attributes["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(
        sink.artifacts[3].attributes["decryption_failure_reason"],
        "work_factor_limit"
    );
}

