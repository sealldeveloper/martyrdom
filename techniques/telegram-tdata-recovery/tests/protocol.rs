use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use martyrdom_telegram_tdata_recovery::{
    crypto::{
        KdfVariant, account_data_name, derive_passcode_key, encode_tdf, encrypt_local,
        write_qbytearray,
    },
    parsers::DBI_MTP_AUTHORIZATION,
};
use serde_json::{Value, json};
use tempfile::tempdir;

const VERSION: u32 = 5_006_000;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-telegram-tdata-recovery"))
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
    assert!(output.status.success(), "worker failed: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

fn write_tdata_dir(root: &Path, passcode: &str) -> ([u8; 256], String) {
    let local_key = [0x33u8; 256];
    let dc_auth_key = [0x99u8; 256];
    let salt = [0x77u8; 32];
    let pass_key =
        derive_passcode_key(passcode.as_bytes(), &salt, KdfVariant::TdesktopPbkdf2Sha512).unwrap();
    let key_enc = encrypt_local(&local_key, &pass_key, 0x01).unwrap();

    let mut info = Vec::new();
    info.extend_from_slice(&1u32.to_be_bytes());
    info.extend_from_slice(&0u32.to_be_bytes());
    info.extend_from_slice(&0u32.to_be_bytes());
    let info_enc = encrypt_local(&info, &local_key, 0x02).unwrap();

    let mut kd_payload = Vec::new();
    write_qbytearray(&mut kd_payload, &salt);
    write_qbytearray(&mut kd_payload, &key_enc);
    write_qbytearray(&mut kd_payload, &info_enc);
    fs::write(
        root.join("key_datas"),
        encode_tdf(VERSION, &kd_payload).unwrap(),
    )
    .unwrap();

    let mut auth = Vec::new();
    auth.extend_from_slice(&(-1i32).to_be_bytes());
    auth.extend_from_slice(&(-1i32).to_be_bytes());
    auth.extend_from_slice(&9_876_543_210u64.to_be_bytes());
    auth.extend_from_slice(&5i32.to_be_bytes());
    auth.extend_from_slice(&1u32.to_be_bytes());
    auth.extend_from_slice(&5i32.to_be_bytes());
    auth.extend_from_slice(&dc_auth_key);
    auth.extend_from_slice(&0u32.to_be_bytes());

    let mut acct_stream = Vec::new();
    acct_stream.extend_from_slice(&DBI_MTP_AUTHORIZATION.to_be_bytes());
    write_qbytearray(&mut acct_stream, &auth);
    let acct_enc = encrypt_local(&acct_stream, &local_key, 0x03).unwrap();
    let mut acct_payload = Vec::new();
    write_qbytearray(&mut acct_payload, &acct_enc);

    let acct_file = format!("{}s", account_data_name(0));
    fs::write(
        root.join(&acct_file),
        encode_tdf(VERSION, &acct_payload).unwrap(),
    )
    .unwrap();

    (dc_auth_key, acct_file)
}

#[test]
fn end_to_end_protocol_recovery_respects_auth_key_opt_in_and_does_not_reflect_passcode() {
    let dir = tempdir().unwrap();
    let passcode = "sentinel-telegram-passcode-do-not-reflect";
    let (dc_key, acct_file) = write_tdata_dir(dir.path(), passcode);
    let dc_key_hex = hex::encode(dc_key);
    let key_datas = dir.path().join("key_datas");
    let acct_path = dir.path().join(&acct_file);

    // 1. Default (telegramRecoverAuthKeys omitted -> false): recovers account ID/DC without raw key.
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-1",
            "config": { "telegramPasscode": passcode }
        }),
        json!({
            "type": "input",
            "input_id": "i-1",
            "staged_path": key_datas,
            "companions": [acct_path],
            "metadata": {
                "source_path": "/home/user/.local/share/TelegramDesktop/tdata/key_datas",
                "companion_source_paths": {
                    (acct_file.clone()): format!("/home/user/.local/share/TelegramDesktop/tdata/{acct_file}")
                }
            }
        }),
        json!({ "type": "finish" }),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "chat.telegram_tdata");
    assert_eq!(artifact["artifact"]["sensitivity"], "private");
    assert_eq!(artifact["artifact"]["attributes"]["decryption_state"], "decrypted");
    assert_eq!(artifact["artifact"]["attributes"]["accounts"][0]["user_id"], 9_876_543_210u64);
    assert_eq!(artifact["artifact"]["attributes"]["auth_keys_recovered"], false);
    assert!(artifact["artifact"]["attributes"].get("auth_keys").is_none());
    assert!(!stdout.contains(&dc_key_hex));
    assert!(!stdout.contains(passcode));
    assert!(!stderr.contains(passcode));

    // 2. Opt-in telegramRecoverAuthKeys: true -> emits classified secret auth_keys.
    let (frames_opt_in, stdout_opt_in, stderr_opt_in) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-2",
            "config": {
                "telegramPasscode": passcode,
                "telegramRecoverAuthKeys": true
            }
        }),
        json!({
            "type": "input",
            "input_id": "i-2",
            "staged_path": dir.path().join("key_datas"),
            "companions": [dir.path().join(&acct_file)],
            "metadata": {
                "source_path": "tdata/key_datas",
                "companion_source_paths": [format!("tdata/{acct_file}")]
            }
        }),
        json!({ "type": "finish" }),
    ]);

    let art2 = frames_opt_in.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art2["artifact"]["sensitivity"], "secret");
    assert_eq!(art2["artifact"]["attributes"]["auth_keys_recovered"], true);
    assert_eq!(
        art2["artifact"]["attributes"]["secret_fields"],
        json!(["auth_keys"])
    );
    assert_eq!(
        art2["artifact"]["attributes"]["auth_keys"][0]["auth_key_hex"],
        dc_key_hex
    );
    assert!(!stdout_opt_in.contains(passcode));
    assert!(!stderr_opt_in.contains(passcode));
}

#[test]
fn invalid_config_and_cancel_and_manifest_bounds() {
    let secret_sentinel = "ultra-secret-sentinel-value";
    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r-bad",
            "config": {
                "telegramPasscode": format!("{secret_sentinel}\0bad"),
                "unknownField": secret_sentinel
            }
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(secret_sentinel));
    assert!(!stderr.contains(secret_sentinel));

    // Cancellation over protocol
    let dir = tempdir().unwrap();
    let _ = write_tdata_dir(dir.path(), "");
    let (cancel_frames, _, _) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r-cancel",
            "config": {}
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "i-cancel",
            "staged_path": dir.path().join("key_datas"),
            "metadata": { "source_path": "tdata/key_datas" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(cancel_frames.iter().any(|f| f["type"] == "error" && f["code"] == "CANCELLED"));
    assert!(cancel_frames.iter().any(|f| f["type"] == "complete" && f["stats"]["cancelled"] == true));

    // Manifest bounds verification
    let manifest: Value = serde_json::from_slice(
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.chat.telegram-tdata-recovery");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["chat.telegram_tdata"]));
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["maximumBytes"].as_u64().unwrap() <= 16 * 1024 * 1024)
    );
}
