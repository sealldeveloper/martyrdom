use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use tempfile::tempdir;
fn run(messages: &[Value]) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-android-adb-backup-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for message in messages {
            serde_json::to_writer(&mut *stdin, message).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSONL only"))
        .collect();
    (frames, stdout)
}
fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
#[test]
fn encrypted_protocol_recovery_is_restricted_and_secret_free() {
    let temp = tempdir().unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let secret = "correct horse";
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"password":secret,"outputDirectory":output}}),
        json!({"type":"input","input_id":"i","staged_path":fixture("aes-v5.ab"),"metadata":{"source_path":"/evidence/device.ab"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["type"], "file.decrypted");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifact["artifact"]["attributes"]["authentication"],
        "master_key_checksum"
    );
    let derived = frames.iter().find(|f| f["type"] == "derived_file").unwrap();
    assert_eq!(derived["relationship"], "android_backup_tar");
    assert_eq!(
        fs::read(derived["path"].as_str().unwrap()).unwrap(),
        include_bytes!("fixtures/expected.tar")
    );
    assert!(!stdout.contains(secret));
}
#[test]
fn missing_and_wrong_password_fail_recoverably_without_partial_claim() {
    for config in [
        json!({"outputDirectory":"/tmp"}),
        json!({"outputDirectory":"/tmp","password":"wrong-secret"}),
    ] {
        let (frames, stdout) = run(&[
            json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":config}),
            json!({"type":"input","input_id":"i","staged_path":fixture("aes-v5.ab")}),
            json!({"type":"finish"}),
        ]);
        assert!(
            frames
                .iter()
                .any(|f| f["type"] == "error" && f["recoverable"] == true)
        );
        assert!(!frames.iter().any(|f| f["type"] == "derived_file"));
        assert!(!stdout.contains("wrong-secret"));
    }
}
#[test]
fn invalid_config_and_cancellation_do_not_reflect_password() {
    let secret = "never-reflect-me";
    let (frames, stdout) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"password":secret,"unexpected":1}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(secret));
    let temp = tempdir().unwrap();
    let output = temp.path().join("out");
    fs::create_dir(&output).unwrap();
    let (frames, _) = run(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"r","config":{"password":"correct horse","outputDirectory":output}}),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"i","staged_path":fixture("aes-v5.ab")}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|f| f["code"] == "CANCELLED"));
    assert!(!frames.iter().any(|f| f["type"] == "derived_file"));
}
#[test]
fn manifest_is_bounded_offline_file_mode() {
    let manifest: Value = serde_json::from_slice(
        &fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["outputs"], json!(["file.decrypted"]));
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["selectors"][0]["extension"], "ab");
    assert!(manifest["selectors"][0]["maximumBytes"].as_u64().is_some());
}
