use flate2::{Compression, write::GzEncoder};
use martyrdom_onedrive_odl_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    keystore::{encode_base64_standard, encrypt_aes128_cbc_utf8, encrypt_aes128_cbc_utf16le},
    odl::{
        build_odl_block_v2_56, build_odl_block_v2_64, build_odl_block_v3_28, build_odl_block_v3_32,
        build_odl_header,
    },
    recover_input,
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tempfile::tempdir;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-onedrive-odl-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in messages {
            serde_json::to_writer(&mut *stdin, m).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "stderr: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

#[test]
fn raw_odl_v2_with_staged_companion_keystore_utf8_and_utf16le() {
    let dir = tempdir().unwrap();
    let key = [0x3Cu8; 16];
    let key_b64 = encode_base64_standard(&key);
    let ks_path = dir.path().join("general.keystore");
    fs::write(&ks_path, format!(r#"[{{"Key":"{key_b64}","Version":1}}]"#)).unwrap();

    // Event 1: v2 56-byte block header with UTF-16LE Base64 obfuscated path + URL
    let enc_utf16_path = encode_base64_standard(&encrypt_aes128_cbc_utf16le(
        r"C:\Users\alice\OneDrive - Contoso\Finance\Q4_Acquisition.xlsx",
        &key,
    ));
    let params1 = format!(
        "Action=Upload;File={enc_utf16_path};Url=https://contoso-my.sharepoint.com/personal/alice"
    );

    // Event 2: v2 64-byte block header with length-prefixed UTF-8 Base64 + raw 16B-aligned ciphertext
    let enc_utf8_b64 = encode_base64_standard(&encrypt_aes128_cbc_utf8("board_minutes.pdf", &key));
    let enc_raw_utf16 = encrypt_aes128_cbc_utf16le(r"C:\Users\alice\OneDrive\Payroll\2026.csv", &key);
    let mut params2 = Vec::new();
    params2.extend_from_slice(&(enc_utf8_b64.len() as u32).to_le_bytes());
    params2.extend_from_slice(enc_utf8_b64.as_bytes());
    params2.extend_from_slice(&(enc_raw_utf16.len() as u32).to_le_bytes());
    params2.extend_from_slice(&enc_raw_utf16);

    let mut odl_bytes = build_odl_header(2, "23.184.0903.0001", "Windows 10.0.19045").to_vec();
    odl_bytes.extend_from_slice(&build_odl_block_v2_56(
        1_709_210_096_789,
        "FileUploader.cpp",
        0x11,
        "UploadFile",
        params1.as_bytes(),
    ));
    odl_bytes.extend_from_slice(&build_odl_block_v2_64(
        1_709_210_100_000,
        "SyncEngine.cpp",
        0x22,
        "CommitChange",
        &params2,
    ));

    let odl_path = dir.path().join("SyncEngine-2024-02-29.odl");
    fs::write(&odl_path, &odl_bytes).unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-v2",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-v2",
            "staged_path": odl_path,
            "companions": [ks_path],
            "metadata": {
                "source_path": r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\logs\Business1\SyncEngine-2024-02-29.odl",
                "companion_source_paths": {
                    "general.keystore": r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\logs\Business1\general.keystore"
                }
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(&key_b64));
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["aes_cbc_deobfuscation"], true);
    assert_eq!(frames[0]["capabilities"]["persistent_key_material"], false);

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    let ev0 = &artifacts[0]["artifact"];
    assert_eq!(ev0["type"], "cloud.onedrive_odl_event");
    assert_eq!(ev0["category"], "cloud-storage");
    assert_eq!(ev0["sensitivity"], "private");
    assert_eq!(ev0["timestamp"], "2024-02-29T12:34:56.789Z");
    assert_eq!(ev0["attributes"]["odl_version"], 2);
    assert_eq!(ev0["attributes"]["onedrive_version"], "23.184.0903.0001");
    assert_eq!(ev0["attributes"]["os_version"], "Windows 10.0.19045");
    assert_eq!(ev0["attributes"]["compressed"], false);
    assert_eq!(ev0["attributes"]["code_file"], "FileUploader.cpp");
    assert_eq!(ev0["attributes"]["code_func"], "UploadFile");
    assert_eq!(ev0["attributes"]["deobfuscated"], true);
    assert_eq!(ev0["attributes"]["deobfuscation_state"], "deobfuscated");
    assert_eq!(ev0["attributes"]["keystore_source"], "companion");
    assert!(
        ev0["attributes"]["deobfuscated_strings"]
            .as_array()
            .unwrap()
            .contains(&json!(
                r"C:\Users\alice\OneDrive - Contoso\Finance\Q4_Acquisition.xlsx"
            ))
    );
    assert!(
        ev0["attributes"]["extracted_paths"]
            .as_array()
            .unwrap()
            .contains(&json!(
                r"C:\Users\alice\OneDrive - Contoso\Finance\Q4_Acquisition.xlsx"
            ))
    );
    assert!(
        ev0["attributes"]["extracted_urls"]
            .as_array()
            .unwrap()
            .contains(&json!(
                "https://contoso-my.sharepoint.com/personal/alice"
            ))
    );

    let ev1 = &artifacts[1]["artifact"];
    assert_eq!(ev1["attributes"]["code_file"], "SyncEngine.cpp");
    assert_eq!(ev1["attributes"]["code_func"], "CommitChange");
    assert_eq!(ev1["attributes"]["deobfuscated"], true);
    let deob1 = ev1["attributes"]["deobfuscated_strings"].as_array().unwrap();
    assert!(deob1.contains(&json!("board_minutes.pdf")));
    assert!(deob1.contains(&json!(r"C:\Users\alice\OneDrive\Payroll\2026.csv")));

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 2);
    assert_eq!(complete["stats"]["recovered"], 2);
    assert_eq!(complete["stats"]["warnings"], 0);
}

#[test]
fn raw_odl_v3_and_compressed_odlgz_aodl_odlsent() {
    let dir = tempdir().unwrap();
    let key = [0x7Eu8; 16];
    let key_b64 = encode_base64_standard(&key);
    let ks_path = dir.path().join("general.keystore");
    // Single-object keystore JSON format
    fs::write(&ks_path, format!(r#"{{"Key":"{key_b64}","Version":3}}"#)).unwrap();

    let enc_doc = encode_base64_standard(&encrypt_aes128_cbc_utf8(
        "/Users/bob/OneDrive/Contracts/nda_signed.pdf",
        &key,
    ));

    let mut blocks = Vec::new();
    blocks.extend_from_slice(&build_odl_block_v3_28(
        1_781_510_950_005,
        0x0003_0001,
        "CloudFilter.cpp",
        0x04,
        "HydrateFile",
        format!("SyncAction=Download;Target={enc_doc}").as_bytes(),
    ));
    blocks.extend_from_slice(&build_odl_block_v3_32(
        1_781_510_951_250,
        0x0003_0002,
        "Telemetry.cpp",
        0x08,
        "EmitHeartbeat",
        b"State=Healthy;QueueDepth=0",
    ));

    // Compressed `.odlgz` file
    let mut odlgz = build_odl_header(3, "24.201.1006.0002", "Windows 11 23H2").to_vec();
    odlgz.extend_from_slice(&gzip_bytes(&blocks));

    let gz_path = dir.path().join("SyncEngine-2026-06-15.odlgz");
    fs::write(&gz_path, &odlgz).unwrap();

    // Also test `.aodl` and `.odlsent` extensions
    let aodl_path = dir.path().join("Audit-2026.aodl");
    let odlsent_path = dir.path().join("Sent-2026.odlsent");
    let mut raw_v3 = build_odl_header(3, "24.201.1006.0002", "Windows 11 23H2").to_vec();
    raw_v3.extend_from_slice(&blocks);
    fs::write(&aodl_path, &raw_v3).unwrap();
    fs::write(&odlsent_path, &odlgz).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-v3",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-gz",
            "staged_path": gz_path,
            "companions": [ks_path],
            "metadata": {
                "source_path": "/Users/bob/Library/Logs/OneDrive/Personal/SyncEngine-2026-06-15.odlgz",
                "companion_source_paths": [
                    "/Users/bob/Library/Logs/OneDrive/Personal/general.keystore"
                ]
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-aodl",
            "staged_path": aodl_path,
            "metadata": {
                "source_path": "/Users/bob/Library/Logs/OneDrive/Personal/Audit-2026.aodl"
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-sent",
            "staged_path": odlsent_path,
            "metadata": {
                "source_path": "/Users/bob/Library/Logs/OneDrive/Personal/Sent-2026.odlsent"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let gz_artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "in-gz")
        .collect();
    assert_eq!(gz_artifacts.len(), 2);

    let a0 = &gz_artifacts[0]["artifact"];
    assert_eq!(a0["timestamp"], "2026-06-15T08:09:10.005Z");
    assert_eq!(a0["attributes"]["odl_version"], 3);
    assert_eq!(a0["attributes"]["compressed"], true);
    assert_eq!(a0["attributes"]["deobfuscated"], true);
    assert_eq!(a0["attributes"]["deobfuscation_state"], "deobfuscated");
    assert!(
        a0["attributes"]["deobfuscated_strings"]
            .as_array()
            .unwrap()
            .contains(&json!("/Users/bob/OneDrive/Contracts/nda_signed.pdf"))
    );

    let a1 = &gz_artifacts[1]["artifact"];
    assert_eq!(a1["attributes"]["code_func"], "EmitHeartbeat");
    assert_eq!(a1["attributes"]["deobfuscated"], false);
    assert_eq!(a1["attributes"]["deobfuscation_state"], "unobfuscated");

    // `.aodl` and `.odlsent` without keystore -> keystore_missing
    let aodl_artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "in-aodl")
        .collect();
    assert_eq!(aodl_artifacts.len(), 2);
    assert_eq!(
        aodl_artifacts[0]["artifact"]["attributes"]["deobfuscation_state"],
        "keystore_missing"
    );

    let sent_artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "in-sent")
        .collect();
    assert_eq!(sent_artifacts.len(), 2);
    assert_eq!(sent_artifacts[0]["artifact"]["attributes"]["compressed"], true);
}

#[test]
fn keystore_missing_mode_emits_all_unobfuscated_events() {
    let dir = tempdir().unwrap();
    let key = [0x12u8; 16];
    let obfuscated = encode_base64_standard(&encrypt_aes128_cbc_utf8("hidden_name.docx", &key));

    let mut odl = build_odl_header(2, "23.100.0101.0001", "Windows 10").to_vec();
    odl.extend_from_slice(&build_odl_block_v2_56(
        1_709_210_096_000,
        "Watcher.cpp",
        0x01,
        "OnRename",
        format!("Action=Rename;Item={obfuscated}").as_bytes(),
    ));
    let path = dir.path().join("SyncEngine.odl");
    fs::write(&path, &odl).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-no-ks",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-no-ks",
            "staged_path": path,
            "metadata": {"source_path": "C:/Users/alice/AppData/Local/Microsoft/OneDrive/logs/Personal/SyncEngine.odl"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 1);
    let attrs = &artifacts[0]["artifact"]["attributes"];
    assert_eq!(attrs["deobfuscated"], false);
    assert_eq!(attrs["deobfuscation_state"], "keystore_missing");
    assert_eq!(attrs["keystore_source"], "none");
    assert_eq!(attrs["deobfuscated_strings"], json!([]));
    assert!(!attrs["strings"].as_array().unwrap().is_empty());
}

#[test]
fn direct_config_hex_key_and_keystore_json_never_leak() {
    let dir = tempdir().unwrap();
    let key = [0x9Au8; 16];
    let key_hex = hex::encode(key);
    let enc = encode_base64_standard(&encrypt_aes128_cbc_utf8("top_secret_brief.pptx", &key));

    let mut odl = build_odl_header(3, "24.050.0303.0001", "Windows 11").to_vec();
    odl.extend_from_slice(&build_odl_block_v3_28(
        1_781_510_950_000,
        0,
        "Uploader.cpp",
        1,
        "SendFile",
        enc.as_bytes(),
    ));
    let path = dir.path().join("Upload.odl");
    fs::write(&path, &odl).unwrap();

    let (frames, stdout, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-hex",
            "config": {"onedriveKeyHex": key_hex}
        }),
        json!({
            "type": "input",
            "input_id": "in-hex",
            "staged_path": path,
            "metadata": {"source_path": "C:/Users/alice/OneDrive/logs/Upload.odl"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert!(!stdout.contains(&key_hex));
    assert!(!stderr.contains(&key_hex));

    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["attributes"]["keystore_source"], "config");
    assert_eq!(art["artifact"]["attributes"]["deobfuscated"], true);
    assert_eq!(
        art["artifact"]["attributes"]["deobfuscated_strings"],
        json!(["top_secret_brief.pptx"])
    );

    // Also test onedriveKeystoreJson config field
    let ks_json = format!(r#"[{{"Key":"{}","Version":1}}]"#, encode_base64_standard(&key));
    let (frames2, stdout2, stderr2) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-ks-json",
            "config": {"onedriveKeystoreJson": ks_json}
        }),
        json!({
            "type": "input",
            "input_id": "in-ks-json",
            "staged_path": path,
            "metadata": {"source_path": "C:/Users/alice/OneDrive/logs/Upload.odl"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr2.is_empty());
    assert!(!stdout2.contains(&encode_base64_standard(&key)));
    let art2 = frames2.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(
        art2["artifact"]["attributes"]["deobfuscated_strings"],
        json!(["top_secret_brief.pptx"])
    );
}

#[test]
fn rejects_zip_bomb_and_malformed_headers() {
    let dir = tempdir().unwrap();

    // 1. Zip bomb (>100:1 expansion)
    let mut bomb = build_odl_header(3, "24.1.1.1", "Windows 11").to_vec();
    bomb.extend_from_slice(&gzip_bytes(&vec![0u8; 512 * 1024]));
    let bomb_path = dir.path().join("bomb.odlgz");
    fs::write(&bomb_path, &bomb).unwrap();

    // 2. Malformed magic header
    let bad_magic_path = dir.path().join("bad_magic.odl");
    fs::write(&bad_magic_path, vec![0x41u8; 300]).unwrap();

    // 3. Truncated (< 256 bytes) header
    let short_path = dir.path().join("short.odl");
    fs::write(&short_path, b"EBFGONED\x02\x00\x00\x00").unwrap();

    // 4. Unsupported version (99)
    let bad_ver_path = dir.path().join("bad_ver.odl");
    fs::write(&bad_ver_path, build_odl_header(99, "1.0", "Win")).unwrap();

    // 5. Corrupt gzip payload after valid header
    let mut corrupt_gz = build_odl_header(3, "24.1.1.1", "Win").to_vec();
    corrupt_gz.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0xFF, 0xFF, 0xDE, 0xAD]);
    let corrupt_gz_path = dir.path().join("corrupt.odlgz");
    fs::write(&corrupt_gz_path, &corrupt_gz).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-bad", "config": {}}),
        json!({"type": "input", "input_id": "in-bomb", "staged_path": bomb_path, "metadata": {"source_path": "C:/OneDrive/logs/bomb.odlgz"}}),
        json!({"type": "input", "input_id": "in-magic", "staged_path": bad_magic_path, "metadata": {"source_path": "C:/OneDrive/logs/bad_magic.odl"}}),
        json!({"type": "input", "input_id": "in-short", "staged_path": short_path, "metadata": {"source_path": "C:/OneDrive/logs/short.odl"}}),
        json!({"type": "input", "input_id": "in-ver", "staged_path": bad_ver_path, "metadata": {"source_path": "C:/OneDrive/logs/bad_ver.odl"}}),
        json!({"type": "input", "input_id": "in-corrupt-gz", "staged_path": corrupt_gz_path, "metadata": {"source_path": "C:/OneDrive/logs/corrupt.odlgz"}}),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let err_for = |id: &str| {
        frames
            .iter()
            .find(|f| f["type"] == "error" && f["input_id"] == id)
            .unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(err_for("in-bomb"), "DECOMPRESSION_LIMIT");
    assert_eq!(err_for("in-magic"), "MALFORMED_ODL");
    assert_eq!(err_for("in-short"), "MALFORMED_ODL");
    assert_eq!(err_for("in-ver"), "MALFORMED_ODL");
    assert_eq!(err_for("in-corrupt-gz"), "MALFORMED_ODL");
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_cross_directory_companions() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let real_odl = dir.path().join("real.odl");
    let mut odl = build_odl_header(2, "23.1.1.1", "Win").to_vec();
    odl.extend_from_slice(&build_odl_block_v2_56(
        1_709_210_096_000,
        "A.cpp",
        0,
        "Fn",
        b"Action=Sync",
    ));
    fs::write(&real_odl, &odl).unwrap();

    let link_odl = dir.path().join("link.odl");
    symlink(&real_odl, &link_odl).unwrap();

    let real_ks = dir.path().join("real.keystore");
    fs::write(
        &real_ks,
        format!(r#"{{"Key":"{}"}}"#, encode_base64_standard(&[0x11u8; 16])),
    )
    .unwrap();
    let link_ks = dir.path().join("general.keystore");
    symlink(&real_ks, &link_ks).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-sec", "config": {}}),
        // 1. Primary symlink rejected
        json!({
            "type": "input",
            "input_id": "in-sym-odl",
            "staged_path": link_odl,
            "metadata": {"source_path": "C:/OneDrive/logs/Business1/link.odl"}
        }),
        // 2. Companion symlink rejected
        json!({
            "type": "input",
            "input_id": "in-sym-ks",
            "staged_path": real_odl,
            "companions": [link_ks],
            "metadata": {
                "source_path": "C:/OneDrive/logs/Business1/real.odl",
                "companion_source_paths": {
                    "general.keystore": "C:/OneDrive/logs/Business1/general.keystore"
                }
            }
        }),
        // 3. Cross-directory companion keystore rejected
        json!({
            "type": "input",
            "input_id": "in-cross-dir",
            "staged_path": real_odl,
            "companions": [real_ks],
            "metadata": {
                "source_path": "C:/OneDrive/logs/Business1/real.odl",
                "companion_source_paths": [
                    "C:/OneDrive/logs/Personal/general.keystore"
                ]
            }
        }),
        // 4. Missing companion_source_paths rejected
        json!({
            "type": "input",
            "input_id": "in-no-comp-meta",
            "staged_path": real_odl,
            "companions": [real_ks],
            "metadata": {
                "source_path": "C:/OneDrive/logs/Business1/real.odl"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let err_for = |id: &str| {
        frames
            .iter()
            .find(|f| f["type"] == "error" && f["input_id"] == id)
            .unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(err_for("in-sym-odl"), "INPUT_LIMIT");
    assert_eq!(err_for("in-sym-ks"), "INPUT_LIMIT");
    assert_eq!(err_for("in-cross-dir"), "INVALID_CONTEXT");
    assert_eq!(err_for("in-no-comp-meta"), "INVALID_CONTEXT");
}

#[test]
fn cancellation_and_protocol_errors() {
    let dir = tempdir().unwrap();
    let odl_path = dir.path().join("test.odl");
    let mut odl = build_odl_header(2, "23.1.1.1", "Win").to_vec();
    odl.extend_from_slice(&build_odl_block_v2_56(
        1_709_210_096_000,
        "A.cpp",
        0,
        "Fn",
        b"Action=Sync",
    ));
    fs::write(&odl_path, &odl).unwrap();

    // 1. Direct library cancellation
    let mut meta = Map::new();
    meta.insert("source_path".into(), json!("C:/OneDrive/logs/test.odl"));
    let input = InputMessage {
        input_id: "in-cancel".into(),
        object_id: None,
        staged_path: odl_path.clone(),
        companions: vec![],
        metadata: meta,
    };
    let config = RecoveryConfig::from_json(&json!({})).unwrap();
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &config, cancelled.clone(), &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
    cancelled.store(false, Ordering::Relaxed);

    // 2. Protocol-level cancel, unsupported protocol, unknown config key, missing start
    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v99", "run_id": "r1", "config": {}}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r2", "config": {"badField": true}}),
        json!({"type": "input", "input_id": "no-start", "staged_path": odl_path, "metadata": {"source_path": "C:/OneDrive/logs/test.odl"}}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r3", "config": {}}),
        json!({"type": "cancel"}),
        json!({"type": "input", "input_id": "cancelled-in", "staged_path": odl_path, "metadata": {"source_path": "C:/OneDrive/logs/test.odl"}}),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[1]["type"], "error");
    assert_eq!(frames[1]["code"], "INVALID_CONFIG");
    assert_eq!(frames[2]["type"], "error");
    assert_eq!(frames[2]["code"], "INVALID_CONFIG");
    assert_eq!(frames[2]["input_id"], "no-start");
    assert_eq!(frames[3]["type"], "ready");

    let cancel_err = frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "cancelled-in")
        .unwrap();
    assert_eq!(cancel_err["code"], "CANCELLED");
    let cancel_complete = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "cancelled-in")
        .unwrap();
    assert_eq!(cancel_complete["stats"]["cancelled"], true);
}
