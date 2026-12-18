use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use flate2::{Compression, write::ZlibEncoder};
use martyrdom_whatsapp_crypt_recovery::{SQLITE_MIME_TYPE, derive_crypt15_aes_key};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

fn pb_field_varint(out: &mut Vec<u8>, field: u32, v: u64) {
    pb_varint(out, u64::from(field << 3));
    pb_varint(out, v);
}

fn pb_field_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_varint(out, u64::from((field << 3) | 2));
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn build_synthetic_crypt15(root_key: &[u8; 32], app_version: &str, jid_suffix: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("msgstore.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE chat(_id INTEGER PRIMARY KEY, raw_string_jid TEXT);
         CREATE TABLE message(_id INTEGER PRIMARY KEY, chat_row_id INTEGER, text_data TEXT);
         INSERT INTO chat VALUES(1, '15550001111@s.whatsapp.net');
         INSERT INTO message VALUES(1, 1, 'Protocol end-to-end verification payload.');",
    )
    .unwrap();
    drop(conn);
    let sqlite_bytes = fs::read(&db_path).unwrap();

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&sqlite_bytes).unwrap();
    let compressed = enc.finish().unwrap();

    let iv = [0xABu8; 16];
    let mut c15 = Vec::new();
    pb_field_bytes(&mut c15, 1, &iv);
    let mut meta = Vec::new();
    pb_field_bytes(&mut meta, 1, app_version.as_bytes());
    pb_field_bytes(&mut meta, 2, jid_suffix.as_bytes());
    pb_field_varint(&mut meta, 3, 2);

    let mut prefix = Vec::new();
    pb_field_varint(&mut prefix, 1, 1);
    pb_field_bytes(&mut prefix, 3, &c15);
    pb_field_bytes(&mut prefix, 4, &meta);

    let aes_key = derive_crypt15_aes_key(root_key);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(aes_key.as_slice()));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&iv[..12]), compressed.as_slice())
        .unwrap();

    let mut blob = Vec::new();
    blob.push(prefix.len() as u8);
    blob.push(0x01);
    blob.extend_from_slice(&prefix);
    blob.extend_from_slice(&ciphertext);
    blob
}

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-whatsapp-crypt-recovery"))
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
    assert!(
        output.status.success(),
        "worker exited non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

#[test]
fn protocol_crypt15_recovery_emits_restricted_artifact_and_derived_file_without_secret_leak() {
    let root = tempfile::tempdir().unwrap();
    let out_dir = root.path().join("output");
    fs::create_dir(&out_dir).unwrap();

    let root_key = [0x5Cu8; 32];
    let root_key_hex = hex::encode(root_key);
    let derived_hex = hex::encode(derive_crypt15_aes_key(&root_key).as_slice());

    let backup = root.path().join("msgstore.db.crypt15");
    fs::write(
        &backup,
        build_synthetic_crypt15(&root_key, "2.25.1.14", "73"),
    )
    .unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-c15",
            "config": {
                "whatsappDecrypt": true,
                "whatsappE2eeKeyHex": root_key_hex,
                "outputDirectory": out_dir,
            }
        }),
        json!({
            "type": "input",
            "input_id": "wa-msgstore-c15",
            "staged_path": backup,
            "metadata": {
                "source_path": "Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt15"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(&root_key_hex));
    assert!(!stderr.contains(&root_key_hex));
    assert!(!stdout.contains(&derived_hex));
    assert!(!stderr.contains(&derived_hex));

    assert_eq!(frames.len(), 4);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["artifact"]["type"], "file.decrypted");
    assert_eq!(frames[1]["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["decryption_state"],
        "recovered"
    );
    assert_eq!(
        frames[1]["artifact"]["attributes"]["decryption_authenticated"],
        true
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["crypt_version"], 15);
    assert_eq!(
        frames[1]["artifact"]["attributes"]["app_version"],
        "2.25.1.14"
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["jid_suffix"], "73");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["tables"],
        json!(["chat", "message"])
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["materialized"], true);

    assert_eq!(frames[2]["type"], "derived_file");
    assert_eq!(frames[2]["relationship"], "decrypted_copy");
    assert_eq!(frames[2]["sensitivity"], "restricted");
    assert_eq!(frames[2]["mime_type"], SQLITE_MIME_TYPE);
    assert_eq!(frames[2]["name"], "msgstore.db");
    let exported_path = frames[2]["path"].as_str().unwrap();
    let conn = Connection::open_with_flags(exported_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let text: String = conn
        .query_row("SELECT text_data FROM message WHERE _id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(text, "Protocol end-to-end verification payload.");

    assert_eq!(frames[3]["type"], "complete");
    assert_eq!(frames[3]["stats"]["derived_files"], 1);
}

#[test]
fn protocol_inventory_mode_emits_header_metadata_and_no_derived_file() {
    let root = tempfile::tempdir().unwrap();
    let backup = root.path().join("msgstore.db.crypt15");
    fs::write(
        &backup,
        build_synthetic_crypt15(&[0x11u8; 32], "2.24.19.80", "04"),
    )
    .unwrap();

    let (frames, _, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-inventory",
            "config": {
                "whatsappDecrypt": false
            }
        }),
        json!({
            "type": "input",
            "input_id": "inv-wa",
            "staged_path": backup,
            "metadata": {
                "source_path": "WhatsApp/Databases/msgstore.db.crypt15"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["decryption_state"],
        "decryption_disabled"
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["crypt_version"], 15);
    assert_eq!(
        frames[1]["artifact"]["attributes"]["app_version"],
        "2.24.19.80"
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["jid_suffix"], "04");
    assert_eq!(frames[1]["artifact"]["attributes"]["has_iv"], true);
    assert_eq!(frames[1]["artifact"]["attributes"]["materialized"], false);
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["stats"]["derived_files"], 0);
}

#[test]
fn protocol_wrong_key_emits_state_only_failure_without_leaking_key() {
    let root = tempfile::tempdir().unwrap();
    let out_dir = root.path().join("output");
    fs::create_dir(&out_dir).unwrap();

    let backup = root.path().join("msgstore.db.crypt15");
    fs::write(
        &backup,
        build_synthetic_crypt15(&[0x21u8; 32], "2.24.19.80", "04"),
    )
    .unwrap();
    let wrong_key_hex = hex::encode([0x9Fu8; 32]);

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-fail",
            "config": {
                "whatsappDecrypt": true,
                "whatsappE2eeKeyHex": wrong_key_hex,
                "outputDirectory": out_dir,
            }
        }),
        json!({
            "type": "input",
            "input_id": "bad-key-input",
            "staged_path": backup,
            "metadata": {}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(&wrong_key_hex));
    assert!(!stderr.contains(&wrong_key_hex));
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["materialized"], false);
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["stats"]["derived_files"], 0);
}

#[test]
fn protocol_invalid_config_rejects_secrets_in_inventory_mode_without_reflection() {
    let secret_hex = hex::encode([0xE7u8; 32]);
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-invalid",
            "config": {
                "whatsappDecrypt": false,
                "whatsappKeyHex": secret_hex,
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(&secret_hex));
    assert!(!stderr.contains(&secret_hex));
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
}

#[test]
fn protocol_cancel_command_marks_input_cancelled() {
    let root = tempfile::tempdir().unwrap();
    let backup = root.path().join("msgstore.db.crypt15");
    fs::write(
        &backup,
        build_synthetic_crypt15(&[0x31u8; 32], "2.24.19.80", "04"),
    )
    .unwrap();

    let (frames, _, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-cancel",
            "config": {
                "whatsappDecrypt": false
            }
        }),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "cancelled-input",
            "staged_path": backup,
            "metadata": {}
        }),
        json!({"type": "finish"}),
    ]);

    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["decryption_state"],
        "cancelled"
    );
    assert_eq!(frames[2]["stats"]["cancelled"], true);
}
