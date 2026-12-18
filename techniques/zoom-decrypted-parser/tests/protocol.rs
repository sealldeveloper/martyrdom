use martyrdom_zoom_decrypted_parser::{
    CollectingSink, InputMessage, ParserConfig, PluginError, parse_input,
};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tempfile::tempdir;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-zoom-decrypted-parser"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for msg in messages {
            serde_json::to_writer(&mut *stdin, msg).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "worker exited non-zero: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).unwrap();
    hex::encode(Sha256::digest(&bytes))
}

fn create_synthetic_zoomus_db(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        r#"
        CREATE TABLE zoom_kv (
            section TEXT,
            key TEXT,
            value TEXT
        );
        INSERT INTO zoom_kv VALUES ('Account', 'user_id', 'u_10042');
        INSERT INTO zoom_kv VALUES ('Account', 'user_email', 'alice@corp.example');
        INSERT INTO zoom_kv VALUES ('Account', 'user_name', 'Alice Example');
        INSERT INTO zoom_kv VALUES ('Account', 'account_id', 'acct_9981');
        INSERT INTO zoom_kv VALUES ('Client', 'zoom_version', '5.17.11.34827');
        INSERT INTO zoom_kv VALUES ('Session', 'last_login', '1715350953');
        INSERT INTO zoom_kv VALUES ('Auth', 'access_token', 'SECRET_ACCESS_TOKEN_SHOULD_NEVER_LEAK');
        INSERT INTO zoom_kv VALUES ('Auth', 'session_cookie', 'SECRET_COOKIE_SHOULD_NEVER_LEAK');
        INSERT INTO zoom_kv VALUES ('ZoomChat', 'win_osencrypt_key', 'ZWOSKEY_SECRET_DPAPI_BLOB_DO_NOT_LEAK');
        INSERT INTO zoom_kv VALUES ('Misc', 'cached_blob', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1XzEwMDQyIn0.SUPER_SECRET_JWT_SIGNATURE_999');

        CREATE TABLE zoom_mm_buddy (
            jid TEXT,
            email TEXT,
            display_name TEXT,
            phone TEXT,
            department TEXT,
            company TEXT,
            is_external INTEGER
        );
        INSERT INTO zoom_mm_buddy VALUES (
            'alice_jid@xmpp.zoom.us',
            'alice@corp.example',
            'Alice Example',
            '+1-555-0101',
            'Security',
            'Corp Example',
            0
        );
        INSERT INTO zoom_mm_buddy VALUES (
            'bob_ext@xmpp.zoom.us',
            'bob@partner.example',
            'Bob Partner',
            '+1-555-0199',
            'Advisory',
            'Partner LLC',
            1
        );

        CREATE TABLE zoom_mm_session (
            session_id TEXT,
            name TEXT,
            topic TEXT,
            session_type INTEGER,
            member_count INTEGER,
            last_message_time INTEGER
        );
        INSERT INTO zoom_mm_session VALUES (
            'chan_ir_01',
            'Incident Response',
            'Triage coordination',
            2,
            12,
            1715351000000
        );

        CREATE TABLE zoom_mm_message (
            message_id TEXT,
            session_id TEXT,
            sender_jid TEXT,
            sender_name TEXT,
            body BLOB,
            timestamp INTEGER,
            message_type TEXT,
            is_edited INTEGER,
            is_deleted INTEGER,
            reply_to TEXT,
            is_encrypted INTEGER
        );
        INSERT INTO zoom_mm_message VALUES (
            'msg-001',
            'chan_ir_01',
            'alice_jid@xmpp.zoom.us',
            'Alice Example',
            'Confirmed alert on host-07',
            1715350953,
            'text',
            0,
            0,
            NULL,
            0
        );
        INSERT INTO zoom_mm_message VALUES (
            'msg-002',
            'chan_ir_01',
            'bob_ext@xmpp.zoom.us',
            'Bob Partner',
            'Updated timeline attached',
            1715350960456,
            'text',
            1,
            0,
            'msg-001',
            0
        );
        INSERT INTO zoom_mm_message VALUES (
            'msg-003',
            'chan_ir_01',
            'alice_jid@xmpp.zoom.us',
            'Alice Example',
            'ZWOSKEYAQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAencrypted',
            1715350970,
            'e2e',
            0,
            0,
            NULL,
            0
        );
        INSERT INTO zoom_mm_message VALUES (
            'msg-004',
            'chan_ir_01',
            'bob_ext@xmpp.zoom.us',
            'Bob Partner',
            X'DEADBEEF00010203FFFE8899AABBCCDD',
            1715350980,
            'e2e',
            0,
            1,
            NULL,
            0
        );

        CREATE TABLE zoom_mm_message_shard99 (
            msg_id TEXT,
            channel_id TEXT,
            from_jid TEXT,
            from_name TEXT,
            message TEXT,
            send_time INTEGER,
            msg_type TEXT,
            is_encrypted INTEGER
        );
        INSERT INTO zoom_mm_message_shard99 VALUES (
            'shard-msg-1',
            'chan_ir_01',
            'alice_jid@xmpp.zoom.us',
            'Alice Example',
            'flagged ciphertext payload',
            1715350990,
            'text',
            1
        );
        "#,
    )
    .unwrap();
}

fn create_synthetic_zoommeeting_db(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        r#"
        CREATE TABLE zoom_meeting_history (
            meeting_number TEXT,
            meeting_id TEXT,
            topic TEXT,
            host_name TEXT,
            host_id TEXT,
            start_time INTEGER,
            end_time INTEGER,
            duration_seconds INTEGER,
            join_url TEXT,
            participants TEXT
        );
        INSERT INTO zoom_meeting_history VALUES (
            '84592019283',
            'uuid-meeting-01',
            'Weekly Security Sync',
            'Alice Example',
            'u_10042',
            1715350000,
            1715351800,
            1800,
            'https://us02web.zoom.us/j/84592019283',
            '["Alice Example","Bob Partner"]'
        );
        INSERT INTO zoom_meeting_history VALUES (
            '91234567890',
            'uuid-meeting-02',
            'Emergency Bridge',
            'Bob Partner',
            'u_20099',
            1715360000000,
            1715360900000,
            NULL,
            'https://us02web.zoom.us/j/91234567890',
            'Alice Example, Bob Partner, Carol Lead'
        );
        "#,
    )
    .unwrap();
}

#[test]
fn synthetic_zoomus_db_extracts_all_tables_redacts_secrets_and_detects_field_encryption() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("zoomus.db");
    create_synthetic_zoomus_db(&db_path);
    let expected_sha = sha256_file(&db_path);

    let (frames, raw_stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-zoomus-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-zoomus-1",
            "staged_path": db_path,
            "metadata": {
                "source_path": "derived/zoom-native-db/zoomus.db"
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());

    // Verify no secret values appear anywhere in emitted JSONL.
    for forbidden in [
        "SECRET_ACCESS_TOKEN_SHOULD_NEVER_LEAK",
        "SECRET_COOKIE_SHOULD_NEVER_LEAK",
        "ZWOSKEY_SECRET_DPAPI_BLOB_DO_NOT_LEAK",
        "SUPER_SECRET_JWT_SIGNATURE_999",
    ] {
        assert!(
            !raw_stdout.contains(forbidden),
            "secret leaked into output: {forbidden}"
        );
    }

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["redacts_kv_secrets"], true);
    assert_eq!(frames[0]["capabilities"]["detects_encrypted_inputs"], true);

    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .map(|f| &f["artifact"])
        .collect();

    // 10 zoom_kv + 2 contacts + 1 conversation + 5 messages (4 main + 1 shard) = 18
    assert_eq!(artifacts.len(), 18);

    // Every artifact carries app="Zoom", table_name, sqlite_rowid, and full SHA-256 provenance.
    for a in &artifacts {
        assert_eq!(a["attributes"]["app"], "Zoom");
        assert!(a["attributes"]["table_name"].as_str().is_some());
        assert!(a["attributes"]["sqlite_rowid"].as_i64().unwrap() >= 1);
        assert_eq!(a["provenance"]["sha256"], expected_sha);
        assert_eq!(a["provenance"]["parser"], "org.martyrdom.chat.zoom-decrypted");
        assert_eq!(a["provenance"]["source"], "derived/zoom-native-db/zoomus.db");
    }

    // Check settings (app.setting)
    let settings: Vec<&&Value> = artifacts
        .iter()
        .filter(|a| a["type"] == "app.setting")
        .collect();
    assert_eq!(settings.len(), 10);

    let email_setting = settings
        .iter()
        .find(|a| a["attributes"]["key"] == "user_email")
        .unwrap();
    assert_eq!(email_setting["attributes"]["value"], "alice@corp.example");
    assert_eq!(email_setting["attributes"]["redacted"], false);

    let login_setting = settings
        .iter()
        .find(|a| a["attributes"]["key"] == "last_login")
        .unwrap();
    assert_eq!(login_setting["timestamp"], "2024-05-10T14:22:33Z");

    let token_setting = settings
        .iter()
        .find(|a| a["attributes"]["key"] == "access_token")
        .unwrap();
    assert_eq!(token_setting["attributes"]["redacted"], true);
    assert_eq!(token_setting["attributes"]["value"], Value::Null);
    assert_eq!(token_setting["attributes"]["redaction_reason"], "sensitive_key");

    let jwt_setting = settings
        .iter()
        .find(|a| a["attributes"]["key"] == "cached_blob")
        .unwrap();
    assert_eq!(jwt_setting["attributes"]["redacted"], true);
    assert_eq!(jwt_setting["attributes"]["value"], Value::Null);
    assert_eq!(jwt_setting["attributes"]["redaction_reason"], "sensitive_value");

    // Check contacts (chat.contact)
    let contacts: Vec<&&Value> = artifacts
        .iter()
        .filter(|a| a["type"] == "chat.contact")
        .collect();
    assert_eq!(contacts.len(), 2);
    assert_eq!(contacts[0]["attributes"]["jid"], "alice_jid@xmpp.zoom.us");
    assert_eq!(contacts[0]["attributes"]["email"], "alice@corp.example");
    assert_eq!(contacts[0]["attributes"]["display_name"], "Alice Example");
    assert_eq!(contacts[0]["attributes"]["phone"], "+1-555-0101");
    assert_eq!(contacts[0]["attributes"]["department"], "Security");
    assert_eq!(contacts[0]["attributes"]["company"], "Corp Example");
    assert_eq!(contacts[0]["attributes"]["is_external"], false);
    assert_eq!(contacts[1]["attributes"]["is_external"], true);

    // Check conversations (chat.conversation)
    let convs: Vec<&&Value> = artifacts
        .iter()
        .filter(|a| a["type"] == "chat.conversation")
        .collect();
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0]["attributes"]["session_id"], "chan_ir_01");
    assert_eq!(convs[0]["attributes"]["name"], "Incident Response");
    assert_eq!(convs[0]["attributes"]["topic"], "Triage coordination");
    assert_eq!(convs[0]["attributes"]["session_type"], "channel");
    assert_eq!(convs[0]["attributes"]["member_count"], 12);
    assert_eq!(
        convs[0]["attributes"]["last_message_time"],
        "2024-05-10T14:23:20Z"
    );
    assert_eq!(convs[0]["timestamp"], "2024-05-10T14:23:20Z");

    // Check messages (chat.message)
    let msgs: Vec<&&Value> = artifacts
        .iter()
        .filter(|a| a["type"] == "chat.message")
        .collect();
    assert_eq!(msgs.len(), 5);

    let m1 = msgs
        .iter()
        .find(|m| m["attributes"]["message_id"] == "msg-001")
        .unwrap();
    assert_eq!(m1["attributes"]["body"], "Confirmed alert on host-07");
    assert_eq!(m1["attributes"]["field_encrypted"], false);
    assert_eq!(m1["timestamp"], "2024-05-10T14:22:33Z");
    assert_eq!(m1["attributes"]["is_edited"], false);
    assert_eq!(m1["attributes"]["is_deleted"], false);

    let m2 = msgs
        .iter()
        .find(|m| m["attributes"]["message_id"] == "msg-002")
        .unwrap();
    assert_eq!(m2["timestamp"], "2024-05-10T14:22:40.456Z");
    assert_eq!(m2["attributes"]["is_edited"], true);
    assert_eq!(m2["attributes"]["reply_to"], "msg-001");
    assert_eq!(m2["attributes"]["field_encrypted"], false);

    // ZWOSKEY field-encrypted message
    let m3 = msgs
        .iter()
        .find(|m| m["attributes"]["message_id"] == "msg-003")
        .unwrap();
    assert_eq!(m3["attributes"]["field_encrypted"], true);
    assert_eq!(m3["attributes"]["body"], Value::Null);
    assert_eq!(m3["attributes"]["encryption_hint"], "zoom_zwoskey_prefix");
    assert!(m3["attributes"]["body_sha256"].as_str().unwrap().len() == 64);

    // Binary BLOB field-encrypted message
    let m4 = msgs
        .iter()
        .find(|m| m["attributes"]["message_id"] == "msg-004")
        .unwrap();
    assert_eq!(m4["attributes"]["field_encrypted"], true);
    assert_eq!(m4["attributes"]["body"], Value::Null);
    assert_eq!(m4["attributes"]["encryption_hint"], "binary_payload");
    assert_eq!(m4["attributes"]["is_deleted"], true);

    // Sharded message table with explicit is_encrypted = 1
    let m5 = msgs
        .iter()
        .find(|m| m["attributes"]["message_id"] == "shard-msg-1")
        .unwrap();
    assert_eq!(m5["attributes"]["table_name"], "zoom_mm_message_shard99");
    assert_eq!(m5["attributes"]["field_encrypted"], true);
    assert_eq!(m5["attributes"]["body"], Value::Null);
    assert_eq!(m5["attributes"]["encryption_hint"], "column_flag");

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 18);
    assert_eq!(complete["stats"]["settings"], 10);
    assert_eq!(complete["stats"]["contacts"], 2);
    assert_eq!(complete["stats"]["conversations"], 1);
    assert_eq!(complete["stats"]["messages"], 5);
    assert_eq!(complete["stats"]["warnings"], 0);
}

#[test]
fn synthetic_zoommeeting_db_extracts_calls_and_computes_duration() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("zoommeeting.db");
    create_synthetic_zoommeeting_db(&db_path);
    let expected_sha = sha256_file(&db_path);

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-meeting-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-meeting-1",
            "staged_path": db_path,
            "metadata": {
                "source_path": "derived/zoom-native-db/zoommeeting.db"
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());

    let calls: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["artifact"]["type"] == "chat.call")
        .map(|f| &f["artifact"])
        .collect();
    assert_eq!(calls.len(), 2);

    assert_eq!(calls[0]["attributes"]["meeting_number"], "84592019283");
    assert_eq!(calls[0]["attributes"]["meeting_id"], "uuid-meeting-01");
    assert_eq!(calls[0]["attributes"]["topic"], "Weekly Security Sync");
    assert_eq!(calls[0]["attributes"]["host_name"], "Alice Example");
    assert_eq!(calls[0]["attributes"]["host_id"], "u_10042");
    assert_eq!(calls[0]["attributes"]["duration_seconds"], 1800);
    assert_eq!(
        calls[0]["attributes"]["join_url"],
        "https://us02web.zoom.us/j/84592019283"
    );
    assert_eq!(
        calls[0]["attributes"]["participants"],
        json!(["Alice Example", "Bob Partner"])
    );
    assert_eq!(calls[0]["provenance"]["sha256"], expected_sha);

    // Second meeting computes duration_seconds from ms start/end timestamps and splits CSV participants.
    assert_eq!(calls[1]["attributes"]["meeting_number"], "91234567890");
    assert_eq!(calls[1]["attributes"]["duration_seconds"], 900);
    assert_eq!(
        calls[1]["attributes"]["participants"],
        json!(["Alice Example", "Bob Partner", "Carol Lead"])
    );

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["calls"], 2);
    assert_eq!(complete["stats"]["artifacts"], 2);
}

#[test]
fn encrypted_sqlcipher_input_skips_cleanly_with_non_fatal_warning() {
    let dir = tempdir().unwrap();
    let enc_path = dir.path().join("zoomus.enc.db");
    // Simulate a 4096-byte SQLCipher page without plaintext SQLite magic header.
    let mut encrypted_bytes = vec![0xA5u8; 4096];
    for (i, b) in encrypted_bytes.iter_mut().enumerate() {
        *b = ((i * 73 + 19) & 0xFF) as u8;
    }
    fs::write(&enc_path, &encrypted_bytes).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-enc-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-enc-1",
            "staged_path": enc_path,
            "metadata": {
                "source_path": "Users/Examined/AppData/Roaming/Zoom/data/zoomus.enc.db"
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert!(artifacts.is_empty());

    let errors: Vec<&Value> = frames.iter().filter(|f| f["type"] == "error").collect();
    assert!(errors.is_empty());

    let warnings: Vec<&Value> = frames.iter().filter(|f| f["type"] == "warning").collect();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0]["code"], "ENCRYPTED_INPUT");
    assert_eq!(warnings[0]["input_id"], "in-enc-1");

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 0);
    assert_eq!(complete["stats"]["warnings"], 1);
    assert_eq!(complete["stats"]["skipped_encrypted"], true);
}

#[test]
fn wal_companion_replays_uncheckpointed_rows_without_modifying_source() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("zoomus.db");

    // Create DB in WAL mode, disable auto-checkpoint, write a row into the WAL,
    // and copy out the raw DB + WAL while the writer still holds the WAL open
    // (simulating an acquired uncheckpointed WAL database).
    let staged_dir = tempdir().unwrap();
    let staged_db = staged_dir.path().join("zoomus.db");
    let staged_wal = staged_dir.path().join("zoomus.db-wal");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE zoom_mm_message (
                 message_id TEXT,
                 session_id TEXT,
                 sender_jid TEXT,
                 body TEXT,
                 timestamp INTEGER
             );
             INSERT INTO zoom_mm_message VALUES ('m-base', 's1', 'alice', 'base message', 1715350000);",
        )
        .unwrap();
        // Checkpoint the schema + base row into the main DB file.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        // Insert a second row that lives strictly in `-wal`.
        conn.execute(
            "INSERT INTO zoom_mm_message VALUES ('m-wal', 's1', 'bob', 'from wal companion', 1715350100)",
            [],
        )
        .unwrap();

        let wal_src = dir.path().join("zoomus.db-wal");
        assert!(wal_src.exists(), "expected -wal file to exist");
        fs::copy(&db_path, &staged_db).unwrap();
        fs::copy(&wal_src, &staged_wal).unwrap();
    }

    let orig_db_sha = sha256_file(&staged_db);
    let orig_wal_sha = sha256_file(&staged_wal);

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-wal-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-wal-1",
            "staged_path": staged_db,
            "companions": [staged_wal],
            "metadata": {
                "source_path": "derived/zoom-native-db/zoomus.db"
            }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());

    let msgs: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["artifact"]["type"] == "chat.message")
        .map(|f| &f["artifact"])
        .collect();
    assert_eq!(msgs.len(), 2);
    assert!(
        msgs.iter()
            .any(|m| m["attributes"]["body"] == "from wal companion")
    );

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["wal_replayed"], true);

    // Originals must remain completely untouched.
    assert_eq!(sha256_file(&staged_db), orig_db_sha);
    assert_eq!(sha256_file(&staged_wal), orig_wal_sha);
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_database_and_symlinked_wal_companion() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let real_db = dir.path().join("real_zoomus.db");
    create_synthetic_zoomus_db(&real_db);

    // 1. Symlinked primary DB
    let link_db = dir.path().join("link_zoomus.db");
    symlink(&real_db, &link_db).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-sym-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-sym-db",
            "staged_path": link_db,
            "metadata": { "source_path": "zoomus.db" }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    let err = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err["code"], "INPUT_LIMIT");
    assert_eq!(err["input_id"], "in-sym-db");

    // 2. Symlinked -wal companion
    let real_wal = dir.path().join("real.wal");
    fs::write(&real_wal, b"dummy wal bytes").unwrap();
    let link_wal = dir.path().join("real_zoomus.db-wal");
    symlink(&real_wal, &link_wal).unwrap();

    let (frames2, _, stderr2) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-sym-2",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-sym-wal",
            "staged_path": real_db,
            "companions": [link_wal],
            "metadata": { "source_path": "zoomus.db" }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr2.is_empty());
    let err2 = frames2.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err2["code"], "INPUT_LIMIT");
    assert_eq!(err2["input_id"], "in-sym-wal");
}

#[test]
fn enforces_max_rows_per_table_and_emits_truncation_warning() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("zoomus.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE messages (id INTEGER, sender TEXT, text TEXT, timestamp INTEGER);",
        )
        .unwrap();
        for i in 1..=12 {
            conn.execute(
                "INSERT INTO messages VALUES (?1, 'alice', ?2, ?3)",
                rusqlite::params![i, format!("message #{i}"), 1_715_350_000 + i],
            )
            .unwrap();
        }
    }

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cap-1",
            "config": { "maxRowsPerTable": 5 }
        }),
        json!({
            "type": "input",
            "input_id": "in-cap-1",
            "staged_path": db_path,
            "metadata": { "source_path": "zoom/zoomus.db" }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());

    let msgs: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(msgs.len(), 5);

    let warn = frames.iter().find(|f| f["type"] == "warning").unwrap();
    assert_eq!(warn["code"], "ROW_LIMIT_REACHED");

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["truncated_tables"], 1);
    assert_eq!(complete["stats"]["warnings"], 1);
}

#[test]
fn supports_cooperative_cancellation_in_library_and_protocol() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("zoomus.db");
    create_synthetic_zoomus_db(&db_path);

    // Direct library cancellation check
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let input = InputMessage {
        input_id: "in-cancel-lib".into(),
        object_id: None,
        staged_path: db_path.clone(),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let err = parse_input(&input, &ParserConfig::default(), cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());

    // Protocol-level cancel frame before input
    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel-1",
            "config": {}
        }),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "in-cancel-proto",
            "staged_path": db_path,
            "metadata": { "source_path": "zoomus.db" }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    let err_frame = frames.iter().find(|f| f["type"] == "error").unwrap();
    assert_eq!(err_frame["code"], "CANCELLED");
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);

    // Confirm AtomicBool works for non-cancelled path too
    let not_cancelled = Arc::new(AtomicBool::new(false));
    not_cancelled.store(false, Ordering::Relaxed);
    let mut sink2 = CollectingSink::default();
    let stats = parse_input(&input, &ParserConfig::default(), not_cancelled, &mut sink2).unwrap();
    assert_eq!(stats.artifacts, 18);
}

#[test]
fn adapts_to_alternate_zoom_version_schemas_and_handles_protocol_errors() {
    let dir = tempdir().unwrap();
    let alt_db = dir.path().join("zoom_export.sqlite");
    {
        let conn = Connection::open(&alt_db).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE zoom_conf_kv (k TEXT, v TEXT, sec TEXT);
            INSERT INTO zoom_conf_kv VALUES ('zoom_version', '6.1.0', 'General');
            INSERT INTO zoom_conf_kv VALUES ('oauth_token', 'HIDDEN_OAUTH_TOKEN', 'General');

            CREATE TABLE zoom_contacts (
                user_jid TEXT,
                mail TEXT,
                first_name TEXT,
                last_name TEXT,
                mobile TEXT,
                dept TEXT,
                org TEXT,
                external INTEGER
            );
            INSERT INTO zoom_contacts VALUES (
                'carol@xmpp.zoom.us',
                'carol@corp.example',
                'Carol',
                'Lead',
                '+1-555-0200',
                'Eng',
                'Corp',
                0
            );

            CREATE TABLE channels (
                channel_id TEXT,
                title TEXT,
                channel_type TEXT,
                participant_count INTEGER,
                updated_at TEXT
            );
            INSERT INTO channels VALUES (
                'ch-eng',
                'Engineering',
                'public_channel',
                42,
                '2024-06-01T10:00:00Z'
            );

            CREATE TABLE meeting_history (
                conf_no TEXT,
                meeting_topic TEXT,
                host TEXT,
                begin_time TEXT,
                duration INTEGER
            );
            INSERT INTO meeting_history VALUES (
                '777888999',
                'Architecture Review',
                'Carol Lead',
                '2024-06-01T11:30:00Z',
                2400
            );
            "#,
        )
        .unwrap();
    }

    let (frames, raw_stdout, stderr) = run_worker(&[
        // Protocol error: wrong protocol
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v99",
            "run_id": "bad-proto"
        }),
        // Protocol error: input before valid start
        json!({
            "type": "input",
            "input_id": "early-input",
            "staged_path": alt_db
        }),
        // Valid start + parse alternate schema
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-alt-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-alt-1",
            "staged_path": alt_db,
            "metadata": { "source_path": "exports/zoom/zoom_export.sqlite" }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    assert!(!raw_stdout.contains("HIDDEN_OAUTH_TOKEN"));

    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[1]["type"], "error");
    assert_eq!(frames[1]["code"], "INVALID_CONFIG");
    assert_eq!(frames[2]["type"], "ready");

    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .map(|f| &f["artifact"])
        .collect();
    assert_eq!(artifacts.len(), 5);

    let contact = artifacts
        .iter()
        .find(|a| a["type"] == "chat.contact")
        .unwrap();
    assert_eq!(contact["attributes"]["display_name"], "Carol Lead");
    assert_eq!(contact["attributes"]["department"], "Eng");

    let channel = artifacts
        .iter()
        .find(|a| a["type"] == "chat.conversation")
        .unwrap();
    assert_eq!(channel["attributes"]["session_id"], "ch-eng");
    assert_eq!(channel["attributes"]["member_count"], 42);
    assert_eq!(channel["timestamp"], "2024-06-01T10:00:00Z");

    let call = artifacts
        .iter()
        .find(|a| a["type"] == "chat.call")
        .unwrap();
    assert_eq!(call["attributes"]["meeting_number"], "777888999");
    assert_eq!(call["attributes"]["duration_seconds"], 2400);
    assert_eq!(call["timestamp"], "2024-06-01T11:30:00Z");
}

#[test]
fn plaintext_sqlite_with_no_zoom_tables_warns_without_failing() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("zoomus.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("CREATE TABLE unrelated_tbl (id INTEGER, note TEXT);")
            .unwrap();
    }

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-empty-1",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-empty-1",
            "staged_path": db_path,
            "metadata": { "source_path": "zoomus.db" }
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());

    let warn = frames.iter().find(|f| f["type"] == "warning").unwrap();
    assert_eq!(warn["code"], "NO_RECOGNIZED_TABLES");
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 0);
    assert_eq!(complete["stats"]["warnings"], 1);
}
