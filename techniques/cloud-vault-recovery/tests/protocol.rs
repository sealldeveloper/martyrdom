use base64::{Engine, engine::general_purpose::STANDARD};
use martyrdom_cloud_vault_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    cryptomator::{CHUNK_PLAINTEXT_SIZE, CipherCombo, UnlockedMasterKeys},
    encfs::{EncfsCipher, build_synthetic_encfs6_xml, encode_volume_key},
    recover_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

fn run_plugin_jsonl(frames: &[Value]) -> (Vec<Value>, String) {
    let bin = env!("CARGO_BIN_EXE_martyrdom-cloud-vault-recovery");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        for frame in frames {
            let line = serde_json::to_string(frame).expect("serialize frame");
            writeln!(stdin, "{line}").expect("write stdin frame");
        }
    }

    let output = child.wait_with_output().expect("wait plugin");
    assert!(
        output.status.success(),
        "plugin exited with {:?}, stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    let parsed = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid jsonl output frame"))
        .collect();
    (parsed, stderr)
}

struct SyntheticVault {
    _tmp: TempDir,
    vault_dir: PathBuf,
    vault_jwt_path: PathBuf,
    masterkey_path: PathBuf,
    output_dir: PathBuf,
    password: &'static str,
    enc_master_key: [u8; 32],
    mac_master_key: [u8; 32],
    root_plaintext: Vec<u8>,
    nested_plaintext: Vec<u8>,
}

fn create_synthetic_cryptomator_v8_vault(include_traversal_file: bool) -> SyntheticVault {
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("vault");
    let output_dir = tmp.path().join("derived_out");
    fs::create_dir_all(&vault_dir).unwrap();
    fs::create_dir_all(&output_dir).unwrap();

    let password = "Correct-Horse-Vault-Passphrase!";
    let salt = [0x42u8; 8];
    let enc_master_key = [0x19u8; 32];
    let mac_master_key = [0x8Au8; 32];
    let keys = UnlockedMasterKeys::from_raw(enc_master_key, mac_master_key);

    let mk_json = keys
        .build_masterkey_json(password.as_bytes(), &salt, 16, 1, 999)
        .unwrap();
    let jwt_str = keys
        .build_vault_jwt(
            "11111111-2222-3333-4444-555555555555",
            8,
            CipherCombo::SivGcm,
            220,
            "masterkey.cryptomator",
        )
        .unwrap();

    let vault_jwt_path = vault_dir.join("vault.cryptomator");
    let masterkey_path = vault_dir.join("masterkey.cryptomator");
    fs::write(&vault_jwt_path, &jwt_str).unwrap();
    fs::write(&masterkey_path, &mk_json).unwrap();

    // Create root directory d/<p2>/<p30>/
    let (r2, r30) = keys.hash_directory_id("").unwrap();
    let root_data_dir = vault_dir.join("d").join(&r2).join(&r30);
    fs::create_dir_all(&root_data_dir).unwrap();

    // 1. Root file: report.txt
    let root_plaintext = b"Top secret forensic test payload inside Cryptomator v8!".to_vec();
    let enc_root_name = keys.encrypt_filename("report.txt", "").unwrap();
    let enc_root_body = keys
        .encrypt_file_siv_gcm(&root_plaintext, [0x11u8; 12], [0x51u8; 32], 0x01)
        .unwrap();
    fs::write(root_data_dir.join(&enc_root_name), &enc_root_body).unwrap();

    // 2. Nested subdirectory "docs" -> child dir ID "sub-dir-uuid-001" -> "notes.txt"
    let sub_dir_id = "sub-dir-uuid-001";
    let enc_sub_dir_name = keys.encrypt_filename("docs", "").unwrap();
    let sub_dir_entry = root_data_dir.join(&enc_sub_dir_name);
    fs::create_dir_all(&sub_dir_entry).unwrap();
    fs::write(sub_dir_entry.join("dir.c9r"), sub_dir_id.as_bytes()).unwrap();

    let (s2, s30) = keys.hash_directory_id(sub_dir_id).unwrap();
    let sub_data_dir = vault_dir.join("d").join(&s2).join(&s30);
    fs::create_dir_all(&sub_data_dir).unwrap();

    let nested_plaintext = b"Nested subdirectory file decrypted via Cryptomator v8 SIV_GCM.".to_vec();
    let enc_nested_name = keys.encrypt_filename("notes.txt", sub_dir_id).unwrap();
    let enc_nested_body = keys
        .encrypt_file_siv_gcm(&nested_plaintext, [0x22u8; 12], [0x62u8; 32], 0x02)
        .unwrap();
    fs::write(sub_data_dir.join(&enc_nested_name), &enc_nested_body).unwrap();

    // Optional path-traversal malicious filename entry
    if include_traversal_file {
        let evil_name = keys.encrypt_filename("../escape.txt", "").unwrap();
        let evil_body = keys
            .encrypt_file_siv_gcm(b"should never be extracted", [0x33u8; 12], [0x73u8; 32], 0x03)
            .unwrap();
        fs::write(root_data_dir.join(&evil_name), &evil_body).unwrap();
    }

    SyntheticVault {
        _tmp: tmp,
        vault_dir,
        vault_jwt_path,
        masterkey_path,
        output_dir,
        password,
        enc_master_key,
        mac_master_key,
        root_plaintext,
        nested_plaintext,
    }
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[test]
fn subprocess_cryptomator_v8_locked_wrong_password_and_full_decryption() {
    let vault = create_synthetic_cryptomator_v8_vault(true);

    // 1. Locked (no vaultPassword)
    let (frames, stderr) = run_plugin_jsonl(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-locked", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-locked",
            "staged_path": vault.vault_jwt_path,
            "metadata": {"source_path": "/evidence/MyVault/vault.cryptomator"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "ready");
    let art = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("artifact frame");
    assert_eq!(art["artifact"]["type"], "crypto.cloud_vault");
    assert_eq!(art["artifact"]["category"], "encryption");
    assert_eq!(art["artifact"]["sensitivity"], "private");
    assert_eq!(art["artifact"]["attributes"]["vault_type"], "Cryptomator");
    assert_eq!(art["artifact"]["attributes"]["decryption_status"], "locked");
    assert_eq!(art["artifact"]["attributes"]["vault_format"], 8);
    assert_eq!(art["artifact"]["attributes"]["cipher_combo"], "SIV_GCM");
    assert_eq!(
        art["artifact"]["attributes"]["scrypt_params"]["cost_param"],
        16
    );
    assert!(frames.iter().all(|f| f["type"] != "derived_file"));

    // 2. Wrong password
    let (frames, _) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-wrong",
            "config": {"vaultPassword": "wrong-passphrase-value"}
        }),
        json!({
            "type": "input",
            "input_id": "in-wrong",
            "staged_path": vault.vault_jwt_path,
            "metadata": {"source_path": "/evidence/MyVault/vault.cryptomator"}
        }),
        json!({"type": "finish"}),
    ]);
    let art = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("artifact frame");
    assert_eq!(
        art["artifact"]["attributes"]["decryption_status"],
        "wrong_password"
    );
    let dumped = serde_json::to_string(&frames).unwrap();
    assert!(!dumped.contains("wrong-passphrase-value"));

    // 3. Correct password + outputDirectory -> decrypts both valid files, rejects ../escape.txt, leaks no secrets
    let (frames, stderr) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-unlock",
            "config": {
                "vaultPassword": vault.password,
                "outputDirectory": vault.output_dir,
                "maxDerivedFiles": 64,
                "maxDerivedBytes": 67108864
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-unlock",
            "staged_path": vault.vault_jwt_path,
            "metadata": {"source_path": "/evidence/MyVault/vault.cryptomator"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(stderr.is_empty());

    // Verify path-traversal warning emitted and ../escape.txt NOT extracted
    let warnings: Vec<&Value> = frames.iter().filter(|f| f["type"] == "warning").collect();
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "UNSAFE_FILENAME_REJECTED"),
        "expected UNSAFE_FILENAME_REJECTED warning, got {warnings:?}"
    );

    let art = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("artifact frame");
    let attrs = &art["artifact"]["attributes"];
    assert_eq!(attrs["decryption_status"], "decrypted");
    assert_eq!(attrs["jwt_verified"], true);
    assert_eq!(attrs["version_mac_verified"], true);
    assert_eq!(attrs["vault_id"], "11111111-2222-3333-4444-555555555555");
    assert_eq!(attrs["decrypted_file_count"], 2);
    let names: Vec<&str> = attrs["decrypted_file_names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(names.contains(&"report.txt"));
    assert!(names.contains(&"docs/notes.txt"));
    assert!(!names.iter().any(|n| n.contains("escape")));

    // Verify derived_file frames & on-disk decrypted content
    let derived: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "derived_file")
        .collect();
    assert_eq!(derived.len(), 2);
    for df in &derived {
        assert_eq!(df["relationship"], "decrypted_copy");
        assert_eq!(df["sensitivity"], "restricted");
        let path = Path::new(df["path"].as_str().unwrap());
        assert!(path.starts_with(&vault.output_dir));
        let disk_bytes = fs::read(path).unwrap();
        assert_eq!(disk_bytes.len() as u64, df["size"].as_u64().unwrap());
        assert_eq!(sha256_hex(&disk_bytes), df["sha256"].as_str().unwrap());
        match df["name"].as_str().unwrap() {
            "report.txt" => assert_eq!(disk_bytes, vault.root_plaintext),
            "notes.txt" => assert_eq!(disk_bytes, vault.nested_plaintext),
            other => panic!("unexpected derived file name: {other}"),
        }
    }

    // Ensure ZERO secret leakage in entire JSONL output
    let all_json = serde_json::to_string(&frames).unwrap();
    assert!(!all_json.contains(vault.password));
    assert!(!all_json.contains(&hex::encode(vault.enc_master_key)));
    assert!(!all_json.contains(&hex::encode(vault.mac_master_key)));
    assert!(!all_json.contains(&STANDARD.encode(vault.enc_master_key)));
    assert!(!all_json.contains(&STANDARD.encode(vault.mac_master_key)));
}

#[test]
fn cryptomator_format7_siv_ctrmac_vault_decryption() {
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("v7");
    let out_dir = tmp.path().join("out");
    fs::create_dir_all(&vault_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let keys = UnlockedMasterKeys::from_raw([0x41u8; 32], [0x52u8; 32]);
    let password = "v7-ctrmac-password";
    let mk_json = keys
        .build_masterkey_json(password.as_bytes(), &[0x07u8; 8], 16, 1, 7)
        .unwrap();
    let mk_path = vault_dir.join("masterkey.cryptomator");
    fs::write(&mk_path, &mk_json).unwrap();

    let (r2, r30) = keys.hash_directory_id("").unwrap();
    let root_data_dir = vault_dir.join("d").join(&r2).join(&r30);
    fs::create_dir_all(&root_data_dir).unwrap();

    // Multi-chunk payload (> 32 KiB)
    let plaintext: Vec<u8> = (0..(CHUNK_PLAINTEXT_SIZE + 2048))
        .map(|i| (i % 253) as u8)
        .collect();
    let enc_name = keys.encrypt_filename("archive.bin", "").unwrap();
    let enc_body = keys
        .encrypt_file_siv_ctrmac(&plaintext, [0x99u8; 16], [0xAAu8; 32], 0x33)
        .unwrap();
    fs::write(root_data_dir.join(&enc_name), &enc_body).unwrap();

    let cfg = RecoveryConfig::from_json(&json!({
        "vaultPassword": password,
        "outputDirectory": out_dir,
    }))
    .unwrap();
    let input = InputMessage {
        input_id: "v7-in".into(),
        object_id: None,
        staged_path: mk_path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let stats = recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.derived_files, 1);
    assert_eq!(sink.artifacts[0].attributes["cipher_combo"], "SIV_CTRMAC");
    assert_eq!(sink.artifacts[0].attributes["format_version"], 7);
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "decrypted");

    let disk_bytes = fs::read(&sink.derived_files[0].path).unwrap();
    assert_eq!(disk_bytes, plaintext);
    assert_eq!(sink.derived_files[0].sha256, sha256_hex(&plaintext));
}

#[test]
fn subprocess_encfs_locked_unlocked_wrong_password_and_dtd_rejection() {
    let tmp = TempDir::new().unwrap();
    let salt = [0x31u8; 20];
    let password = "encfs-protocol-password";
    let vol_key = [0x7Eu8; 48]; // AES-256: 32B key + 16B IV
    let encoded =
        encode_volume_key(EncfsCipher::Aes, 256, password.as_bytes(), &salt, 1000, &vol_key)
            .unwrap();
    let xml = build_synthetic_encfs6_xml("ssl/aes", 256, 1024, 1000, &salt, &encoded);
    let xml_path = tmp.path().join(".encfs6.xml");
    fs::write(&xml_path, &xml).unwrap();

    // 1. Locked
    let (frames, _) = run_plugin_jsonl(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {}}),
        json!({
            "type": "input",
            "input_id": "encfs-locked",
            "staged_path": xml_path,
            "metadata": {"source_path": "/evidence/encfs/.encfs6.xml"}
        }),
        json!({"type": "finish"}),
    ]);
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(art["artifact"]["attributes"]["vault_type"], "EncFS");
    assert_eq!(art["artifact"]["attributes"]["decryption_status"], "locked");
    assert_eq!(art["artifact"]["attributes"]["cipher"], "ssl/aes");
    assert_eq!(art["artifact"]["attributes"]["key_size"], 256);
    assert_eq!(art["artifact"]["attributes"]["kdf_iterations"], 1000);

    // 2. Unlocked (verified checksum)
    let (frames, _) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r2",
            "config": {"vaultPassword": password}
        }),
        json!({
            "type": "input",
            "input_id": "encfs-ok",
            "staged_path": xml_path,
            "metadata": {"source_path": "/evidence/encfs/.encfs6.xml"}
        }),
        json!({"type": "finish"}),
    ]);
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(
        art["artifact"]["attributes"]["decryption_status"],
        "decrypted"
    );
    assert_eq!(art["artifact"]["attributes"]["checksum_verified"], true);
    let all_json = serde_json::to_string(&frames).unwrap();
    assert!(!all_json.contains(password));
    assert!(!all_json.contains(&hex::encode(vol_key)));
    assert!(!all_json.contains(&STANDARD.encode(vol_key)));

    // 3. Wrong password
    let (frames, _) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "r3",
            "config": {"vaultPassword": "wrong-encfs-password"}
        }),
        json!({
            "type": "input",
            "input_id": "encfs-bad",
            "staged_path": xml_path,
            "metadata": {"source_path": "/evidence/encfs/.encfs6.xml"}
        }),
        json!({"type": "finish"}),
    ]);
    let art = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(
        art["artifact"]["attributes"]["decryption_status"],
        "wrong_password"
    );
    assert_eq!(art["artifact"]["attributes"]["checksum_verified"], false);

    // 4. DTD rejection
    let dtd_path = tmp.path().join("encfs6.xml");
    fs::write(
        &dtd_path,
        r#"<?xml version="1.0"?><!DOCTYPE boost_serialization><boost_serialization><cfg/></boost_serialization>"#,
    )
    .unwrap();
    let (frames, _) = run_plugin_jsonl(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r4", "config": {}}),
        json!({
            "type": "input",
            "input_id": "encfs-dtd",
            "staged_path": dtd_path,
            "metadata": {"source_path": "/evidence/encfs/encfs6.xml"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "MALFORMED_VAULT"),
        "expected MALFORMED_VAULT error on DTD XML, got {frames:?}"
    );
}

#[test]
fn symlink_rejection_both_input_and_vault_data_dir() {
    let vault = create_synthetic_cryptomator_v8_vault(false);

    // 1. Symlinked staged_path input must fail with InputLimit.
    let link_path = vault._tmp.path().join("vault.cryptomator");
    symlink(&vault.vault_jwt_path, &link_path).unwrap();
    let cfg = RecoveryConfig::from_json(&json!({})).unwrap();
    let input = InputMessage {
        input_id: "sym-in".into(),
        object_id: None,
        staged_path: link_path,
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::InputLimit));

    // 2. Symlink placed inside Cryptomator's d/<p2>/<p30>/ must be skipped with SYMLINK_REJECTED warning.
    let keys = UnlockedMasterKeys::from_raw(vault.enc_master_key, vault.mac_master_key);
    let (r2, r30) = keys.hash_directory_id("").unwrap();
    let root_data_dir = vault.vault_dir.join("d").join(&r2).join(&r30);
    let outside_secret = vault._tmp.path().join("outside.txt");
    fs::write(&outside_secret, b"outside secret").unwrap();
    let sym_c9r_name = keys.encrypt_filename("symlinked.txt", "").unwrap();
    symlink(&outside_secret, root_data_dir.join(&sym_c9r_name)).unwrap();

    let cfg_unlock = RecoveryConfig::from_json(&json!({
        "vaultPassword": vault.password,
        "outputDirectory": vault.output_dir,
    }))
    .unwrap();
    let input2 = InputMessage {
        input_id: "sym-walk".into(),
        object_id: None,
        staged_path: vault.vault_jwt_path.clone(),
        companions: Vec::new(),
        metadata: Map::new(),
    };
    let mut sink2 = CollectingSink::default();
    recover_input(
        &input2,
        &cfg_unlock,
        Arc::new(AtomicBool::new(false)),
        &mut sink2,
    )
    .unwrap();
    assert!(
        sink2.warnings.iter().any(|w| w.code == "SYMLINK_REJECTED"),
        "expected SYMLINK_REJECTED warning, got {:?}",
        sink2.warnings
    );
    assert!(
        sink2
            .derived_files
            .iter()
            .all(|df| df.name != "symlinked.txt")
    );
    assert_eq!(vault.masterkey_path.exists(), true);
}

#[test]
fn strict_config_allowlist_and_cancellation() {
    // Unknown config key rejected.
    let (frames, _) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "bad-cfg",
            "config": {"unknownKey": true}
        }),
        json!({"type": "finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");

    // Pre-cancelled input returns CANCELLED error + complete(cancelled: true).
    let vault = create_synthetic_cryptomator_v8_vault(false);
    let (frames, _) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel",
            "config": {"vaultPassword": vault.password}
        }),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "in-cancelled",
            "staged_path": vault.vault_jwt_path,
            "metadata": {"source_path": "/evidence/vault.cryptomator"}
        }),
        json!({"type": "finish"}),
    ]);
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "CANCELLED"),
        "expected CANCELLED error frame, got {frames:?}"
    );
    assert!(
        frames
            .iter()
            .any(|f| f["type"] == "complete" && f["stats"]["cancelled"] == true),
        "expected complete frame with cancelled=true, got {frames:?}"
    );
}

#[test]
fn tampered_vault_jwt_signature_is_rejected_and_standalone_c9r_and_derived_limits_work() {
    let vault = create_synthetic_cryptomator_v8_vault(false);

    // 1. Standalone .c9r file input with ancestor vault.cryptomator + masterkey.cryptomator.
    let keys = UnlockedMasterKeys::from_raw(vault.enc_master_key, vault.mac_master_key);
    let (r2, r30) = keys.hash_directory_id("").unwrap();
    let root_c9r = vault
        .vault_dir
        .join("d")
        .join(&r2)
        .join(&r30)
        .join(keys.encrypt_filename("report.txt", "").unwrap());

    let out_single = vault._tmp.path().join("single_out");
    fs::create_dir_all(&out_single).unwrap();
    let cfg_single = RecoveryConfig::from_json(&json!({
        "vaultPassword": vault.password,
        "outputDirectory": out_single,
    }))
    .unwrap();
    let mut sink_single = CollectingSink::default();
    let stats_single = recover_input(
        &InputMessage {
            input_id: "c9r-direct".into(),
            object_id: None,
            staged_path: root_c9r,
            companions: Vec::new(),
            metadata: Map::new(),
        },
        &cfg_single,
        Arc::new(AtomicBool::new(false)),
        &mut sink_single,
    )
    .unwrap();
    assert_eq!(stats_single.derived_files, 1);
    assert_eq!(sink_single.derived_files[0].name, "report.txt");
    assert_eq!(
        fs::read(&sink_single.derived_files[0].path).unwrap(),
        vault.root_plaintext
    );

    // 2. maxDerivedFiles = 1 bounds extraction to 1 derived file out of 2 in vault.
    let out_capped = vault._tmp.path().join("capped_out");
    fs::create_dir_all(&out_capped).unwrap();
    let cfg_capped = RecoveryConfig::from_json(&json!({
        "vaultPassword": vault.password,
        "outputDirectory": out_capped,
        "maxDerivedFiles": 1,
    }))
    .unwrap();
    let mut sink_capped = CollectingSink::default();
    let stats_capped = recover_input(
        &InputMessage {
            input_id: "vault-capped".into(),
            object_id: None,
            staged_path: vault.vault_jwt_path.clone(),
            companions: Vec::new(),
            metadata: Map::new(),
        },
        &cfg_capped,
        Arc::new(AtomicBool::new(false)),
        &mut sink_capped,
    )
    .unwrap();
    assert_eq!(stats_capped.derived_files, 1);
    assert_eq!(
        sink_capped.artifacts[0].attributes["decrypted_file_count"],
        2
    );

    // 3. Tampered vault.cryptomator HS256 signature must fail JWT verification even with valid masterkey.
    let mut jwt_str = fs::read_to_string(&vault.vault_jwt_path).unwrap();
    let last_char = jwt_str.pop().unwrap();
    jwt_str.push(if last_char == 'A' { 'B' } else { 'A' });
    fs::write(&vault.vault_jwt_path, jwt_str).unwrap();

    let mut sink_tampered = CollectingSink::default();
    let stats_tampered = recover_input(
        &InputMessage {
            input_id: "vault-tampered-jwt".into(),
            object_id: None,
            staged_path: vault.vault_jwt_path.clone(),
            companions: Vec::new(),
            metadata: Map::new(),
        },
        &RecoveryConfig::from_json(&json!({"vaultPassword": vault.password})).unwrap(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_tampered,
    )
    .unwrap();
    assert_eq!(stats_tampered.derived_files, 0);
    assert_eq!(
        sink_tampered.artifacts[0].attributes["decryption_status"],
        "wrong_password"
    );
    assert_eq!(sink_tampered.artifacts[0].attributes["jwt_verified"], false);
}
