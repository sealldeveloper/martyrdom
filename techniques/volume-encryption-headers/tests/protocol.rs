use std::{
    io::Write,
    process::{Command, Stdio},
};

use martyrdom_volume_encryption_headers::{
    luks::{build_synthetic_luks1_image, build_synthetic_luks2_image},
    veracrypt::{
        TRUECRYPT_DEFAULT_ITERATIONS, VERACRYPT_HIDDEN_HEADER_OFFSET, VERACRYPT_PREFIX_BYTES,
        VeraCryptFormat, VeraCryptHash, build_synthetic_veracrypt_header,
    },
};
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_plugin(frames: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-volume-encryption-headers"))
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
fn protocol_luks1_and_luks2_passphrase_verification_and_secret_non_reflection() {
    let dir = tempdir().unwrap();

    let secret = "S3cr3t-Examiner-Passphrase-!#9876";
    let luks1_path = dir.path().join("evidence.luks");
    let luks1_bytes = build_synthetic_luks1_image(
        secret.as_bytes(),
        "aes",
        "xts-plain64",
        "sha256",
        64,
        16,
        200,
        100,
        "12345678-aaaa-4bbb-8ccc-1234567890ab",
    );
    std::fs::write(&luks1_path, &luks1_bytes).unwrap();

    let luks2_path = dir.path().join("luks_container.bin");
    let luks2_bytes = build_synthetic_luks2_image(
        secret.as_bytes(),
        true,
        "87654321-bbbb-4ccc-8ddd-ba0987654321",
        "CASE_DATA",
        "martyrdom",
        16,
    );
    std::fs::write(&luks2_path, &luks2_bytes).unwrap();

    let (frames, stdout_raw, stderr_raw) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-luks-01",
            "config": {
                "volumePassphrase": secret
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-luks1",
            "staged_path": luks1_path,
            "metadata": { "source_path": "/case/evidence.luks" }
        }),
        json!({
            "type": "input",
            "input_id": "in-luks2",
            "staged_path": luks2_path,
            "metadata": { "source_path": "/case/luks_container.bin" }
        }),
        json!({ "type": "finish" }),
    ]);

    assert!(!stdout_raw.contains(secret));
    assert!(!stderr_raw.contains(secret));

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["luks1_header_analysis"], true);
    assert_eq!(frames[0]["capabilities"]["luks2_header_analysis"], true);
    assert_eq!(frames[0]["capabilities"]["persistent_key_material"], false);

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 2);

    assert_eq!(artifacts[0]["input_id"], "in-luks1");
    assert_eq!(artifacts[0]["artifact"]["type"], "crypto.volume_header");
    assert_eq!(artifacts[0]["artifact"]["category"], "encryption");
    assert_eq!(artifacts[0]["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["volume_format"],
        "luks1"
    );
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["passphrase_status"],
        "verified"
    );
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["verified_keyslot"],
        "0"
    );

    assert_eq!(artifacts[1]["input_id"], "in-luks2");
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["volume_format"],
        "luks2"
    );
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["label"],
        "CASE_DATA"
    );
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["header_checksum_valid"],
        true
    );
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["passphrase_status"],
        "verified"
    );
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["verified_keyslot"],
        "0"
    );

    let completes: Vec<&Value> = frames.iter().filter(|f| f["type"] == "complete").collect();
    assert_eq!(completes.len(), 2);
    assert_eq!(completes[0]["stats"]["verified"], 1);
    assert_eq!(completes[1]["stats"]["verified"], 1);
}

#[test]
fn protocol_veracrypt_truecrypt_and_bounded_prefix_io() {
    let dir = tempdir().unwrap();

    // Create a 2 MiB VeraCrypt container to verify bounded prefix reading (<= 131072 bytes)
    let vc_pass = "VC-Examiner-Secret-777";
    let vc_path = dir.path().join("vault.hc");
    let mut vc_container = vec![0x99u8; 2 * 1024 * 1024];
    let vc_hdr = build_synthetic_veracrypt_header(
        VeraCryptFormat::VeraCrypt,
        vc_pass.as_bytes(),
        VeraCryptHash::Sha512,
        250,
        5,
        0x010b,
        0,
        1_800_000,
        131_072,
        1_800_000,
        0,
        512,
        [0x51u8; 64],
    );
    vc_container[..512].copy_from_slice(&vc_hdr);
    std::fs::write(&vc_path, &vc_container).unwrap();

    // Create a TrueCrypt container with standard 1000 iterations
    let tc_path = dir.path().join("legacy.tc");
    let tc_hdr = build_synthetic_veracrypt_header(
        VeraCryptFormat::TrueCrypt,
        vc_pass.as_bytes(),
        VeraCryptHash::Sha512,
        TRUECRYPT_DEFAULT_ITERATIONS,
        5,
        0x0700,
        0,
        10_000_000,
        131_072,
        10_000_000,
        0,
        512,
        [0x62u8; 64],
    );
    std::fs::write(&tc_path, tc_hdr).unwrap();

    // Verify VeraCrypt with iterations override
    let (frames, stdout_raw, stderr_raw) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-vc-01",
            "config": {
                "volumePassphrase": vc_pass,
                "veracryptIterations": 250
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-vc",
            "staged_path": vc_path,
            "metadata": { "source_path": "/case/vault.hc" }
        }),
        json!({ "type": "finish" }),
    ]);

    assert!(!stdout_raw.contains(vc_pass));
    assert!(!stderr_raw.contains(vc_pass));

    let vc_art = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("artifact frame");
    let attrs = &vc_art["artifact"]["attributes"];
    assert_eq!(attrs["volume_format"], "veracrypt");
    assert_eq!(attrs["passphrase_status"], "verified");
    assert_eq!(attrs["verified_keyslot"], "primary");
    assert_eq!(attrs["header_crc32_valid"], true);
    assert_eq!(attrs["key_area_crc32_valid"], true);
    assert_eq!(attrs["file_size"], 2 * 1024 * 1024);
    assert_eq!(attrs["header_bytes_hashed"], VERACRYPT_PREFIX_BYTES);
    assert_eq!(attrs["full_file_hashed"], false);

    // Verify TrueCrypt with default 1000 iterations and explicit truecrypt format
    let (tc_frames, tc_stdout, _) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-tc-01",
            "config": {
                "volumePassphrase": vc_pass,
                "volumeFormat": "truecrypt"
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-tc",
            "staged_path": tc_path,
            "metadata": { "source_path": "/case/legacy.tc" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(!tc_stdout.contains(vc_pass));
    let tc_art = tc_frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("truecrypt artifact");
    assert_eq!(tc_art["artifact"]["attributes"]["volume_format"], "truecrypt");
    assert_eq!(
        tc_art["artifact"]["attributes"]["passphrase_status"],
        "verified"
    );

    // Wrong passphrase on hidden-capable container -> verification_failed, no secret leak
    let wrong_pass = "Wrong-Secret-Must-Not-Leak-999";
    let hidden_path = dir.path().join("outer.vc");
    let mut hidden_buf = vec![0x33u8; VERACRYPT_HIDDEN_HEADER_OFFSET + 512];
    hidden_buf[..512].copy_from_slice(&vc_hdr);
    std::fs::write(&hidden_path, &hidden_buf).unwrap();

    let (bad_frames, bad_stdout, bad_stderr) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-vc-bad",
            "config": {
                "volumePassphrase": wrong_pass,
                "veracryptIterations": 250,
                "veracryptHash": "sha512"
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-bad",
            "staged_path": hidden_path,
            "metadata": { "source_path": "/case/outer.vc" }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(!bad_stdout.contains(wrong_pass));
    assert!(!bad_stderr.contains(wrong_pass));
    let bad_art = bad_frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("verification_failed artifact");
    assert_eq!(
        bad_art["artifact"]["attributes"]["passphrase_status"],
        "verification_failed"
    );
    assert_eq!(
        bad_art["artifact"]["attributes"]["verified_keyslot"],
        Value::Null
    );
}

#[cfg(unix)]
#[test]
fn protocol_rejects_symlinks_and_handles_cancellation() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let real_path = dir.path().join("real.hc");
    std::fs::write(&real_path, vec![0x77u8; 512]).unwrap();
    let link_path = dir.path().join("symlink.hc");
    symlink(&real_path, &link_path).unwrap();

    // Symlink rejection
    let (frames, _, _) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-symlink",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-link",
            "staged_path": link_path,
            "metadata": { "source_path": "/case/symlink.hc" }
        }),
        json!({ "type": "finish" }),
    ]);

    let err_frame = frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "in-link")
        .expect("symlink error frame");
    assert_eq!(err_frame["code"], "INPUT_LIMIT");

    // Cancellation before input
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
            "input_id": "in-after-cancel",
            "staged_path": real_path,
            "metadata": { "source_path": "/case/real.hc" }
        }),
        json!({ "type": "finish" }),
    ]);

    let cancel_err = cancel_frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "in-after-cancel")
        .expect("cancel error frame");
    assert_eq!(cancel_err["code"], "CANCELLED");

    let cancel_complete = cancel_frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-after-cancel")
        .expect("cancel complete frame");
    assert_eq!(cancel_complete["stats"]["cancelled"], true);
}

#[test]
fn protocol_luks_wrong_passphrase_and_invalid_config_never_reflect_secret() {
    let dir = tempdir().unwrap();
    let luks1_path = dir.path().join("wrong_pass.luks");
    let luks1_bytes = build_synthetic_luks1_image(
        b"actual-passphrase",
        "aes",
        "xts-plain64",
        "sha256",
        64,
        16,
        200,
        100,
        "22222222-3333-4444-5555-666666666666",
    );
    std::fs::write(&luks1_path, &luks1_bytes).unwrap();

    let wrong_secret = "WrongLuksPass-DoNotReflect-XYZ";
    let (frames, stdout_raw, stderr_raw) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-luks-wrong",
            "config": {
                "volumePassphrase": wrong_secret
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-luks-wrong",
            "staged_path": luks1_path,
            "metadata": { "source_path": "/case/wrong_pass.luks" }
        }),
        json!({ "type": "finish" }),
    ]);

    assert!(!stdout_raw.contains(wrong_secret));
    assert!(!stderr_raw.contains(wrong_secret));
    let art = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("artifact frame");
    assert_eq!(
        art["artifact"]["attributes"]["passphrase_status"],
        "verification_failed"
    );
    assert_eq!(art["artifact"]["attributes"]["verified_keyslot"], Value::Null);

    // Invalid config combined with secret must not leak secret in error frame
    let bad_cfg_secret = "SecretInBadConfig-NoLeak-999";
    let (err_frames, err_stdout, err_stderr) = run_plugin(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad-cfg",
            "config": {
                "volumePassphrase": bad_cfg_secret,
                "veracryptPim": 999999
            }
        }),
        json!({ "type": "finish" }),
    ]);
    assert!(!err_stdout.contains(bad_cfg_secret));
    assert!(!err_stderr.contains(bad_cfg_secret));
    assert_eq!(err_frames[0]["type"], "error");
    assert_eq!(err_frames[0]["code"], "INVALID_CONFIG");
}
