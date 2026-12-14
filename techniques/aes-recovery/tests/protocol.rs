use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn encrypt(plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new_from_slice(b"0123456789abcdef").unwrap();
    let padding = 16 - plaintext.len() % 16;
    let mut bytes = plaintext.to_vec();
    bytes.extend(std::iter::repeat_n(padding as u8, padding));
    let mut previous = *b"fedcba9876543210";
    for block in bytes.chunks_exact_mut(16) {
        for (value, chain) in block.iter_mut().zip(previous) {
            *value ^= chain;
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
        previous.copy_from_slice(block);
    }
    bytes
}

fn run_protocol(messages: &[Value]) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-aes-recovery"))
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
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("stdout must be JSONL only"))
        .collect();
    (frames, stdout)
}

#[test]
fn protocol_emits_restricted_artifact_and_decrypted_copy_claim_without_secrets() {
    let temp = tempdir().unwrap();
    let encrypted = temp.path().join("evidence.enc");
    let plaintext = b"protocol recovered evidence";
    fs::write(&encrypted, encrypt(plaintext)).unwrap();
    let output = temp.path().join("controlled-output");
    fs::create_dir(&output).unwrap();
    let expected = hex::encode(Sha256::digest(plaintext));
    let (frames, stdout) = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"recover-run",
            "config":{
                "key":{"encoding":"utf8","value":"0123456789abcdef"},
                "iv":{"encoding":"utf8","value":"fedcba9876543210"},
                "outputDirectory":output,
                "expectedPlaintextSha256":expected
            }
        }),
        json!({
            "type":"input","input_id":"encrypted-1","object_id":99,
            "staged_path":encrypted,"companions":[],
            "metadata":{"source_path":"/evidence/evidence.enc"}
        }),
        json!({"type":"finish"}),
    ]);

    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames
        .iter()
        .find(|frame| frame["type"] == "artifact")
        .unwrap();
    assert_eq!(artifact["artifact"]["type"], "file.decrypted");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(
        artifact["artifact"]["provenance"]["source"],
        "/evidence/evidence.enc"
    );
    let derived = frames
        .iter()
        .find(|frame| frame["type"] == "derived_file")
        .unwrap();
    assert_eq!(derived["relationship"], "decrypted_copy");
    assert_eq!(
        fs::read(derived["path"].as_str().unwrap()).unwrap(),
        plaintext
    );
    assert_eq!(frames.last().unwrap()["stats"]["derived_files"], 1);
    assert!(!stdout.contains("0123456789abcdef"));
    assert!(!stdout.contains("fedcba9876543210"));
}

#[test]
fn invalid_start_config_fails_without_echoing_secret_material() {
    let secret = "this-must-not-be-reflected";
    let (frames, stdout) = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"bad-config",
            "config":{
                "key":{"encoding":"hex","value":secret},
                "iv":{"encoding":"utf8","value":"short"},
                "outputDirectory":"/not/used"
            }
        }),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert!(!stdout.contains(secret));
}

#[test]
fn cancellation_before_input_emits_no_plaintext_or_claim() {
    let temp = tempdir().unwrap();
    let encrypted = temp.path().join("cancel.enc");
    fs::write(&encrypted, encrypt(b"should not be recovered")).unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let (frames, _) = run_protocol(&[
        json!({
            "type":"start","protocol":"martyrdom.plugin/v1","run_id":"cancel",
            "config":{
                "key":{"encoding":"utf8","value":"0123456789abcdef"},
                "iv":{"encoding":"utf8","value":"fedcba9876543210"},
                "outputDirectory":output
            }
        }),
        json!({"type":"cancel"}),
        json!({"type":"input","input_id":"cancelled","staged_path":encrypted}),
        json!({"type":"finish"}),
    ]);
    assert!(frames.iter().any(|frame| {
        frame["type"] == "error" && frame["input_id"] == "cancelled" && frame["code"] == "CANCELLED"
    }));
    assert!(!frames.iter().any(|frame| frame["type"] == "derived_file"));
    assert!(!frames.iter().any(|frame| frame["type"] == "artifact"));
}

#[test]
fn manifest_is_bounded_file_mode_and_explicitly_selected() {
    let manifest: Value = serde_json::from_slice(
        &fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["outputs"], json!(["file.decrypted"]));
    assert_eq!(manifest["network"], false);
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|selector| {
                selector["caseSensitive"] == false && selector["maximumBytes"].as_u64().is_some()
            })
    );
}
