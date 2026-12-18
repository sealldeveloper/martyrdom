use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use martyrdom_apple_dmg_recovery::dmg::{
    build_synthetic_plain_udif_dmg, build_synthetic_v1_dmg, build_synthetic_v2_dmg,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn run_plugin(frames: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-apple-dmg-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for frame in frames {
            let line = serde_json::to_string(frame).expect("serialize frame");
            writeln!(stdin, "{line}").expect("write frame");
        }
    }

    let output = child.wait_with_output().expect("wait plugin");
    assert!(
        output.status.success(),
        "plugin exited with {:?}, stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_raw = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr_raw = String::from_utf8(output.stderr).expect("utf8 stderr");
    let parsed: Vec<Value> = stdout_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSONL frame"))
        .collect();
    (parsed, stdout_raw, stderr_raw)
}

#[test]
fn protocol_v2_aes128_and_aes256_inventory_unlock_derived_export_and_wrong_password() {
    let dir = tempdir().unwrap();
    let out_dir = tempdir().unwrap();
    let secret = "S3cr3t-AppleDMG-Passphrase-!#2026";
    let wrong_secret = "Wrong-AppleDMG-Passphrase-9999";

    let mut payload = build_synthetic_plain_udif_dmg(12 * 1024);
    // Include recognizable bytes across multiple 4 KiB chunks.
    payload[512..520].copy_from_slice(b"EFI PART");
    let expected_sha256 = hex::encode(Sha256::digest(&payload));

    let uuid128 = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef,
        0x01,
    ];
    let uuid256 = [
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x40, 0x11, 0x82, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78,
        0x89,
    ];

    let dmg128_path = dir.path().join("evidence_128.dmg");
    let dmg256_path = dir.path().join("evidence_256.sparseimage");
    fs::write(
        &dmg128_path,
        build_synthetic_v2_dmg(secret.as_bytes(), 128, 250, 4096, uuid128, &payload),
    )
    .unwrap();
    fs::write(
        &dmg256_path,
        build_synthetic_v2_dmg(secret.as_bytes(), 256, 300, 4096, uuid256, &payload),
    )
    .unwrap();

    // 1. Inventory mode (no passphrase)
    let (inv_frames, _, _) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-dmg-inv",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-128",
            "staged_path": dmg128_path,
            "metadata": { "source_path": "/case/evidence_128.dmg" }
        }),
        json!({
            "type": "input",
            "input_id": "in-256",
            "staged_path": dmg256_path,
            "metadata": { "source_path": "/case/evidence_256.sparseimage" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert_eq!(inv_frames[0]["type"], "ready");
    assert_eq!(inv_frames[0]["capabilities"]["apple_dmg_v2_encrcdsa"], true);
    assert_eq!(inv_frames[0]["capabilities"]["apple_dmg_v1_cdsaencr"], true);
    assert_eq!(
        inv_frames[0]["capabilities"]["persistent_key_material"],
        false
    );

    let inv_arts: Vec<&Value> = inv_frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(inv_arts.len(), 2);
    assert_eq!(inv_arts[0]["artifact"]["type"], "crypto.volume_header");
    assert_eq!(inv_arts[0]["artifact"]["category"], "encryption");
    assert_eq!(inv_arts[0]["artifact"]["sensitivity"], "private");
    assert_eq!(
        inv_arts[0]["artifact"]["attributes"]["volume_format"],
        "apple_dmg_v2"
    );
    assert_eq!(
        inv_arts[0]["artifact"]["attributes"]["decryption_status"],
        "locked"
    );
    assert_eq!(inv_arts[0]["artifact"]["attributes"]["cipher"], "AES-128-CBC");
    assert_eq!(inv_arts[0]["artifact"]["attributes"]["key_bits"], 128);
    assert_eq!(
        inv_arts[0]["artifact"]["attributes"]["kdf_algorithm"],
        "PBKDF2-HMAC-SHA1"
    );
    assert_eq!(inv_arts[0]["artifact"]["attributes"]["kdf_iterations"], 250);
    assert_eq!(
        inv_arts[0]["artifact"]["attributes"]["volume_uuid"],
        "11223344-5566-4778-899a-abbccddeef01"
    );
    assert_eq!(
        inv_arts[0]["artifact"]["attributes"]["header_bytes_hashed"],
        4096
    );
    assert_eq!(
        inv_arts[0]["artifact"]["attributes"]["full_file_hashed"],
        false
    );

    assert_eq!(inv_arts[1]["artifact"]["attributes"]["cipher"], "AES-256-CBC");
    assert_eq!(inv_arts[1]["artifact"]["attributes"]["key_bits"], 256);

    // 2. Verified unlock + opt-in derived_file chunk decryption
    let (ok_frames, ok_stdout, ok_stderr) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-dmg-unlock",
            "config": {
                "dmgPassphrase": secret,
                "extractDecryptedDmg": true,
                "outputDirectory": out_dir.path().to_str().unwrap(),
                "maxDerivedBytes": 1024 * 1024
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-unlock-128",
            "staged_path": dmg128_path,
            "metadata": { "source_path": "/case/evidence_128.dmg" }
        }),
        json!({
            "type": "input",
            "input_id": "in-unlock-256",
            "staged_path": dmg256_path,
            "metadata": { "source_path": "/case/evidence_256.sparseimage" }
        }),
        json!({ "type": "finish" }),
    ]);

    assert!(!ok_stdout.contains(secret));
    assert!(!ok_stderr.contains(secret));

    let ok_arts: Vec<&Value> = ok_frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(ok_arts.len(), 2);
    for art in &ok_arts {
        assert_eq!(
            art["artifact"]["attributes"]["decryption_status"],
            "verified"
        );
        assert_eq!(
            art["artifact"]["attributes"]["detected_inner_format"],
            "udif_koly"
        );
        assert_eq!(art["artifact"]["attributes"]["decrypted_copy_emitted"], true);
    }

    let derived: Vec<&Value> = ok_frames
        .iter()
        .filter(|f| f["type"] == "derived_file")
        .collect();
    assert_eq!(derived.len(), 2);
    assert_eq!(derived[0]["relationship"], "decrypted_copy");
    assert_eq!(derived[0]["name"], "evidence_128.decrypted.dmg");
    assert_eq!(derived[0]["sha256"], expected_sha256);
    assert_eq!(derived[0]["size"], payload.len() as u64);

    assert_eq!(derived[1]["relationship"], "decrypted_copy");
    assert_eq!(derived[1]["name"], "evidence_256.decrypted.dmg");
    assert_eq!(derived[1]["sha256"], expected_sha256);

    for d in &derived {
        let p = Path::new(d["path"].as_str().unwrap());
        assert_eq!(fs::read(p).unwrap(), payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    // 3. Wrong password
    let (bad_frames, bad_stdout, bad_stderr) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-dmg-wrong",
            "config": {
                "dmgPassphrase": wrong_secret,
                "extractDecryptedDmg": true,
                "outputDirectory": out_dir.path().to_str().unwrap()
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-wrong-256",
            "staged_path": dmg256_path,
            "metadata": { "source_path": "/case/evidence_256.sparseimage" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(!bad_stdout.contains(wrong_secret));
    assert!(!bad_stderr.contains(wrong_secret));
    assert!(bad_frames.iter().all(|f| f["type"] != "derived_file"));
    let bad_art = bad_frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("wrong_password artifact");
    assert_eq!(
        bad_art["artifact"]["attributes"]["decryption_status"],
        "wrong_password"
    );
    assert_eq!(
        bad_art["artifact"]["attributes"]["decrypted_copy_emitted"],
        false
    );
}

#[test]
fn protocol_v1_cdsaencr_verify_wrong_password_and_plain_udif_skip() {
    let dir = tempdir().unwrap();
    let out_dir = tempdir().unwrap();
    let v1_pass = "Legacy-V1-Passphrase-42!";
    let v1_wrong = "Wrong-V1-Passphrase-00!";

    // Payload with HFS+ volume header at offset 1024
    let mut hfs_payload = vec![0u8; 8192];
    hfs_payload[1024..1026].copy_from_slice(b"H+");
    hfs_payload[1026..1028].copy_from_slice(&4u16.to_be_bytes());
    let expected_sha256 = hex::encode(Sha256::digest(&hfs_payload));

    let v1_path = dir.path().join("archive_v1.dmg");
    let v1_bytes = build_synthetic_v1_dmg(v1_pass.as_bytes(), 200, 4096, [0x77; 16], &hfs_payload);
    fs::write(&v1_path, &v1_bytes).unwrap();

    let plain_path = dir.path().join("unencrypted.dmg");
    fs::write(&plain_path, build_synthetic_plain_udif_dmg(4096)).unwrap();

    // Verified v1 + plain UDIF skipped in same run
    let (frames, stdout_raw, stderr_raw) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-v1-plain",
            "config": {
                "dmgPassphrase": v1_pass,
                "extractDecryptedDmg": true,
                "outputDirectory": out_dir.path().to_str().unwrap()
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-v1",
            "staged_path": v1_path,
            "metadata": { "source_path": "/case/archive_v1.dmg" }
        }),
        json!({
            "type": "input",
            "input_id": "in-plain",
            "staged_path": plain_path,
            "metadata": { "source_path": "/case/unencrypted.dmg" }
        }),
        json!({ "type": "finish" }),
    ]);

    assert!(!stdout_raw.contains(v1_pass));
    assert!(!stderr_raw.contains(v1_pass));
    assert!(frames.iter().all(|f| f["type"] != "error"));

    let v1_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "in-v1")
        .expect("v1 artifact");
    assert_eq!(
        v1_art["artifact"]["attributes"]["volume_format"],
        "apple_dmg_v1"
    );
    assert_eq!(
        v1_art["artifact"]["attributes"]["decryption_status"],
        "verified"
    );
    assert_eq!(
        v1_art["artifact"]["attributes"]["detected_inner_format"],
        "hfs_plus"
    );
    assert_eq!(
        v1_art["artifact"]["attributes"]["decrypted_copy_emitted"],
        true
    );

    let v1_derived = frames
        .iter()
        .find(|f| f["type"] == "derived_file" && f["input_id"] == "in-v1")
        .expect("v1 derived file");
    assert_eq!(v1_derived["name"], "archive_v1.decrypted.dmg");
    assert_eq!(v1_derived["sha256"], expected_sha256);
    assert_eq!(
        fs::read(v1_derived["path"].as_str().unwrap()).unwrap(),
        hfs_payload
    );

    // Plain unencrypted DMG skipped cleanly without error or artifact
    assert!(frames
        .iter()
        .all(|f| !(f["type"] == "artifact" && f["input_id"] == "in-plain")));
    let plain_complete = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-plain")
        .expect("plain complete frame");
    assert_eq!(plain_complete["stats"]["artifacts"], 0);
    assert_eq!(plain_complete["stats"]["skipped"], 1);

    // Wrong password on v1
    let (bad_frames, bad_stdout, bad_stderr) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-v1-bad",
            "config": {
                "dmgPassphrase": v1_wrong
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-v1-bad",
            "staged_path": v1_path,
            "metadata": { "source_path": "/case/archive_v1.dmg" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(!bad_stdout.contains(v1_wrong));
    assert!(!bad_stderr.contains(v1_wrong));
    let bad_art = bad_frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("v1 bad artifact");
    assert_eq!(
        bad_art["artifact"]["attributes"]["decryption_status"],
        "wrong_password"
    );
}

#[cfg(unix)]
#[test]
fn protocol_rejects_symlinks_handles_cancel_and_rejects_unknown_config() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let real_path = dir.path().join("real.dmg");
    fs::write(&real_path, build_synthetic_plain_udif_dmg(4096)).unwrap();
    let link_path = dir.path().join("link.dmg");
    symlink(&real_path, &link_path).unwrap();

    // Symlink rejection
    let (sym_frames, _, _) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-sym",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-sym",
            "staged_path": link_path,
            "metadata": { "source_path": "/case/link.dmg" }
        }),
        json!({ "type": "finish" }),
    ]);
    let sym_err = sym_frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "in-sym")
        .expect("symlink error");
    assert_eq!(sym_err["code"], "INPUT_LIMIT");

    // Cancellation
    let (cancel_frames, _, _) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel",
            "config": {}
        }),
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "in-cancel",
            "staged_path": real_path,
            "metadata": { "source_path": "/case/real.dmg" }
        }),
        json!({ "type": "finish" }),
    ]);
    let cancel_err = cancel_frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "in-cancel")
        .expect("cancel error");
    assert_eq!(cancel_err["code"], "CANCELLED");
    let cancel_complete = cancel_frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-cancel")
        .expect("cancel complete");
    assert_eq!(cancel_complete["stats"]["cancelled"], true);

    // Invalid config never leaks passphrase
    let secret = "Secret-In-Bad-Config-NoLeak-777";
    let (cfg_frames, cfg_stdout, cfg_stderr) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad-cfg",
            "config": {
                "dmgPassphrase": secret,
                "unexpectedOption": true
            }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(!cfg_stdout.contains(secret));
    assert!(!cfg_stderr.contains(secret));
    assert_eq!(cfg_frames[0]["type"], "error");
    assert_eq!(cfg_frames[0]["code"], "INVALID_CONFIG");
}

#[test]
fn protocol_max_derived_bytes_limit_and_sparsebundle_token_header_only() {
    let dir = tempdir().unwrap();
    let out_dir = tempdir().unwrap();
    let secret = "Token-And-Limit-Pass-2026!";

    // 1. Encrypted DMG larger than maxDerivedBytes -> verified artifact, no derived_file emitted.
    let payload = build_synthetic_plain_udif_dmg(16 * 1024);
    let big_path = dir.path().join("bounded.dmg");
    fs::write(
        &big_path,
        build_synthetic_v2_dmg(secret.as_bytes(), 256, 150, 4096, [0x22; 16], &payload),
    )
    .unwrap();

    // 2. Sparsebundle token (header-only, data_size == 0).
    let token_path = dir.path().join("token");
    let token_bytes = build_synthetic_v2_dmg(secret.as_bytes(), 128, 150, 4096, [0x33; 16], &[]);
    fs::write(&token_path, &token_bytes).unwrap();

    let (frames, stdout_raw, stderr_raw) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-limit-token",
            "config": {
                "dmgPassphrase": secret,
                "extractDecryptedDmg": true,
                "outputDirectory": out_dir.path().to_str().unwrap(),
                "maxDerivedBytes": 4096
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-big",
            "staged_path": big_path,
            "metadata": { "source_path": "/case/bounded.dmg" }
        }),
        json!({
            "type": "input",
            "input_id": "in-token",
            "staged_path": token_path,
            "metadata": { "source_path": "/case/backup.sparsebundle/token" }
        }),
        json!({ "type": "finish" }),
    ]);

    assert!(!stdout_raw.contains(secret));
    assert!(!stderr_raw.contains(secret));
    assert!(frames.iter().all(|f| f["type"] != "derived_file"));

    let big_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "in-big")
        .expect("bounded dmg artifact");
    assert_eq!(
        big_art["artifact"]["attributes"]["decryption_status"],
        "verified"
    );
    assert_eq!(
        big_art["artifact"]["attributes"]["detected_inner_format"],
        "udif_koly"
    );
    assert_eq!(
        big_art["artifact"]["attributes"]["decrypted_copy_emitted"],
        false
    );
    assert_eq!(
        big_art["artifact"]["attributes"]["decrypted_copy_skipped_reason"],
        "exceeds_max_derived_bytes"
    );

    let tok_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "in-token")
        .expect("token artifact");
    assert_eq!(
        tok_art["artifact"]["attributes"]["decryption_status"],
        "verified"
    );
    assert_eq!(tok_art["artifact"]["attributes"]["data_size"], 0);
    assert_eq!(
        tok_art["artifact"]["attributes"]["detected_inner_format"],
        "unknown"
    );
    assert_eq!(
        tok_art["artifact"]["attributes"]["decrypted_copy_emitted"],
        false
    );
}

