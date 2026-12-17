use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

use rusqlite::Connection;
use serde_json::{Value, json};

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-dropbox-dbx-recovery"))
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
fn protocol_direct_key_decryption_emits_restricted_artifact_and_derived_file_without_secret_leak() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("filecache.dbx");
    let out_dir = root.path().join("output");
    fs::create_dir(&out_dir).unwrap();

    let key_hex = hex::encode([0x4Cu8; 32]);
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA key = \"x'{key_hex}'\"; \
         PRAGMA cipher_compatibility = 4; \
         CREATE TABLE file_journal(id INTEGER, path TEXT); \
         INSERT INTO file_journal VALUES(1, '/Dropbox/evidence.txt');"
    ))
    .unwrap();
    drop(conn);

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-direct",
            "config": {
                "dropboxDecrypt": true,
                "dropboxDbxKeyHex": key_hex,
                "outputDirectory": out_dir,
            }
        }),
        json!({
            "type": "input",
            "input_id": "case-filecache",
            "staged_path": db,
            "metadata": {
                "source_path": "Users/Examined/AppData/Local/Dropbox/instance1/filecache.dbx",
                "companion_source_paths": {}
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(&key_hex));
    assert!(!stderr.contains(&key_hex));
    assert_eq!(frames.len(), 4);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["artifact"]["type"], "file.decrypted");
    assert_eq!(frames[1]["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["decryption_state"],
        "decrypted"
    );
    assert_eq!(
        frames[1]["artifact"]["attributes"]["table_names"],
        json!(["file_journal"])
    );
    assert_eq!(frames[2]["type"], "derived_file");
    assert_eq!(frames[2]["relationship"], "decrypted_copy");
    assert_eq!(frames[3]["type"], "complete");
    assert_eq!(frames[3]["stats"]["derived_files"], 1);
}

#[test]
fn protocol_inventory_mode_emits_decryption_disabled_without_derived_file() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("config.dbx");
    fs::write(&db, vec![0xA5u8; 4096]).unwrap();

    let (frames, _, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-inventory",
            "config": {
                "dropboxDecrypt": false
            }
        }),
        json!({
            "type": "input",
            "input_id": "inv-config",
            "staged_path": db,
            "metadata": {
                "source_path": "Users/Examined/AppData/Local/Dropbox/instance1/config.dbx"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["decryption_state"],
        "decryption_disabled"
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["materialized"], false);
    assert_eq!(frames[1]["artifact"]["sensitivity"], "restricted");
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["stats"]["derived_files"], 0);
}

#[test]
fn protocol_failure_reports_only_state_and_redacts_examiner_secrets() {
    let root = tempfile::tempdir().unwrap();
    let secret_password = "SuperSecretExaminerPassword98765";

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-fail",
            "config": {
                "dropboxDecrypt": true,
                "dpapiPassword": secret_password,
                "outputDirectory": root.path(),
            }
        }),
        json!({
            "type": "input",
            "input_id": "bad-input",
            "staged_path": root.path().join("unknown.dbx"),
            "metadata": {}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(secret_password));
    assert!(!stderr.contains(secret_password));
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(
        frames[1]["artifact"]["attributes"]["decryption_state"],
        "unsupported_input"
    );
    assert_eq!(frames[1]["artifact"]["attributes"]["materialized"], false);
    assert_eq!(frames[1]["artifact"]["sensitivity"], "restricted");
    assert_eq!(frames[2]["type"], "complete");
}

#[test]
fn protocol_invalid_config_rejects_start_without_leaking_secrets() {
    let key_hex = hex::encode([0x77u8; 32]);
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "proto-invalid",
            "config": {
                "dropboxDecrypt": false,
                "dropboxDbxKeyHex": key_hex,
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(!stdout.contains(&key_hex));
    assert!(!stderr.contains(&key_hex));
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
}
