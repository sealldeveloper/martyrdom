use std::{
    fs,
    sync::{Arc, atomic::AtomicBool},
};

use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use martyrdom_aes_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig, recover_input,
};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn encrypt_aes128_cbc(plaintext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let cipher = Aes128::new_from_slice(key).unwrap();
    let padding = 16 - plaintext.len() % 16;
    let mut padded = plaintext.to_vec();
    padded.extend(std::iter::repeat_n(padding as u8, padding));
    let mut previous = *iv;
    let mut output = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact_mut(16) {
        for (byte, chain) in chunk.iter_mut().zip(previous) {
            *byte ^= chain;
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
        previous.copy_from_slice(chunk);
        output.extend_from_slice(chunk);
    }
    output
}

fn input(path: &std::path::Path) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!("/evidence/document.enc"));
    InputMessage {
        input_id: "ciphertext-1".into(),
        object_id: Some(json!(42)),
        staged_path: path.to_owned(),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn recovers_aes_cbc_to_controlled_output_without_secret_metadata() {
    let temp = tempdir().unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let encrypted = temp.path().join("document.enc");
    let key = *b"0123456789abcdef";
    let iv = *b"fedcba9876543210";
    let plaintext = b"bounded recovered evidence\n";
    fs::write(&encrypted, encrypt_aes128_cbc(plaintext, &key, &iv)).unwrap();
    let digest = hex::encode(Sha256::digest(plaintext));
    let config = RecoveryConfig::from_json(&json!({
        "key":{"encoding":"utf8","value":"0123456789abcdef"},
        "iv":{"encoding":"hex","value":hex::encode(iv)},
        "outputDirectory":output,
        "expectedPlaintextSha256":digest
    }))
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input(&encrypted),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.derived_files, 1);
    assert_eq!(stats.warnings, 0);
    assert_eq!(sink.derived_files[0].relationship, "decrypted_copy");
    assert_eq!(sink.derived_files[0].name, "document");
    assert_eq!(fs::read(&sink.derived_files[0].path).unwrap(), plaintext);
    let artifact_json = serde_json::to_string(&sink.artifacts[0]).unwrap();
    assert!(artifact_json.contains("AES-128-CBC"));
    assert!(artifact_json.contains("pkcs7_and_expected_sha256"));
    assert!(!artifact_json.contains("0123456789abcdef"));
    assert!(!artifact_json.contains("fedcba9876543210"));
}

#[test]
fn accepts_hex_base64_and_utf8_key_material_with_valid_lengths() {
    let output = tempdir().unwrap();
    for config in [
        json!({
            "key":{"encoding":"hex","value":"000102030405060708090a0b0c0d0e0f"},
            "iv":{"encoding":"base64","value":"AAECAwQFBgcICQoLDA0ODw=="},
            "outputDirectory":output.path()
        }),
        json!({
            "key":{"encoding":"base64","value":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3"},
            "iv":{"encoding":"utf8","value":"abcdef9876543210"},
            "outputDirectory":output.path()
        }),
        json!({
            "key":{"encoding":"utf8","value":"0123456789abcdef0123456789abcdef"},
            "iv":{"encoding":"hex","value":"000102030405060708090a0b0c0d0e0f"},
            "outputDirectory":output.path()
        }),
        json!({
            "keyHex":"000102030405060708090a0b0c0d0e0f",
            "ivHex":"000102030405060708090a0b0c0d0e0f",
            "outputDirectory":output.path()
        }),
    ] {
        assert!(RecoveryConfig::from_json(&config).is_ok());
    }
}

#[test]
fn wrong_key_or_digest_fails_closed_and_removes_partial_output() {
    let temp = tempdir().unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let encrypted = temp.path().join("secret.enc");
    fs::write(
        &encrypted,
        encrypt_aes128_cbc(
            b"plaintext requiring validation",
            b"0123456789abcdef",
            b"fedcba9876543210",
        ),
    )
    .unwrap();
    let config = RecoveryConfig::from_json(&json!({
        "key":{"encoding":"utf8","value":"XXXXXXXXXXXXXXXX"},
        "iv":{"encoding":"utf8","value":"fedcba9876543210"},
        "outputDirectory":output,
        "expectedPlaintextSha256":"0000000000000000000000000000000000000000000000000000000000000000"
    }))
    .unwrap();
    let mut sink = CollectingSink::default();
    let error = recover_input(
        &input(&encrypted),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        PluginError::InvalidPadding | PluginError::DigestMismatch
    ));
    assert!(sink.artifacts.is_empty());
    assert!(sink.derived_files.is_empty());
    let files = walk_files(&output);
    assert!(files.is_empty(), "partial plaintext remained: {files:?}");
}

#[test]
fn rejects_non_block_aligned_input_before_creating_output() {
    let temp = tempdir().unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let encrypted = temp.path().join("broken.enc");
    fs::write(&encrypted, b"not a CBC block").unwrap();
    let config = RecoveryConfig::from_json(&json!({
        "key":{"encoding":"utf8","value":"0123456789abcdef"},
        "iv":{"encoding":"utf8","value":"fedcba9876543210"},
        "outputDirectory":output
    }))
    .unwrap();
    let error = recover_input(
        &input(&encrypted),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::InvalidCiphertextLength));
    assert!(walk_files(&output).is_empty());
}

#[test]
fn output_limit_failure_deletes_partial_plaintext() {
    let temp = tempdir().unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let encrypted = temp.path().join("large.enc");
    fs::write(
        &encrypted,
        encrypt_aes128_cbc(&[b'x'; 64], b"0123456789abcdef", b"fedcba9876543210"),
    )
    .unwrap();
    let config = RecoveryConfig::from_json(&json!({
        "key":{"encoding":"utf8","value":"0123456789abcdef"},
        "iv":{"encoding":"utf8","value":"fedcba9876543210"},
        "outputDirectory":output,
        "maxOutputBytes":32
    }))
    .unwrap();
    let error = recover_input(
        &input(&encrypted),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::OutputTooLarge { .. }));
    assert!(walk_files(&output).is_empty());
}

#[test]
fn padding_only_recovery_is_explicitly_marked_unauthenticated() {
    let temp = tempdir().unwrap();
    let output = temp.path().join("output");
    fs::create_dir(&output).unwrap();
    let encrypted = temp.path().join("data.aes");
    fs::write(
        &encrypted,
        encrypt_aes128_cbc(
            b"valid but unauthenticated",
            b"0123456789abcdef",
            b"fedcba9876543210",
        ),
    )
    .unwrap();
    let config = RecoveryConfig::from_json(&json!({
        "key":{"encoding":"utf8","value":"0123456789abcdef"},
        "iv":{"encoding":"utf8","value":"fedcba9876543210"},
        "outputDirectory":output
    }))
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input(&encrypted),
        &config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "UNAUTHENTICATED_CBC");
    assert_eq!(
        sink.artifacts[0].attributes["expected_sha256_matched"],
        false
    );
}

fn walk_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut result = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                result.extend(walk_files(&path));
            } else {
                result.push(path);
            }
        }
    }
    result
}
