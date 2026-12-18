use aes::{
    Aes256,
    cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use std::{
    fs,
    io::{Cursor, Write},
    path::Path,
    process::{Command, Stdio},
};

fn sha512(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().to_vec()
}

fn adjust(bytes: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0x36u8; len];
    let n = bytes.len().min(len);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

fn aes256_cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut buf = plaintext.to_vec();
    while buf.len() % 16 != 0 {
        buf.push(0);
    }
    let len = buf.len();
    cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
        .unwrap()
        .encrypt_padded_mut::<NoPadding>(&mut buf, len)
        .unwrap();
    buf
}

fn build_agile_docx(password: &str, plaintext: &[u8], include_integrity: bool, tamper_hmac: bool) -> Vec<u8> {
    let kd_salt = [0x1au8; 16];
    let pw_salt = [0x2bu8; 16];
    let secret_key = [0x3cu8; 32];
    let verifier_input = [0x4du8; 16];
    let hmac_key = [0x5eu8; 64];
    let spin_count = 100u32;

    let mut enc_pkg = Vec::new();
    enc_pkg.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    for (idx, chunk) in plaintext.chunks(4096).enumerate() {
        let iv = adjust(&sha512(&[&kd_salt, &(idx as u32).to_le_bytes()]), 16);
        enc_pkg.extend_from_slice(&aes256_cbc_encrypt(&secret_key, &iv, chunk));
    }

    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&hmac_key).unwrap();
    mac.update(&enc_pkg);
    let mut hmac_value = mac.finalize().into_bytes().to_vec();
    if tamper_hmac {
        hmac_value[0] ^= 0x01;
    }

    let iv_hk = adjust(&sha512(&[&kd_salt, &[0x5f, 0xb2, 0xad, 0x01, 0x0c, 0xb9, 0xe1, 0xf6]]), 16);
    let enc_hmac_key = aes256_cbc_encrypt(&secret_key, &iv_hk, &hmac_key);
    let iv_hv = adjust(&sha512(&[&kd_salt, &[0xa0, 0x67, 0x7f, 0x02, 0xb2, 0x2c, 0x84, 0x33]]), 16);
    let enc_hmac_value = aes256_cbc_encrypt(&secret_key, &iv_hv, &hmac_value);

    let mut utf16 = Vec::new();
    for u in password.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    let mut h = sha512(&[&pw_salt, &utf16]);
    for i in 0..spin_count {
        h = sha512(&[&i.to_le_bytes(), &h]);
    }
    let k_vhi = adjust(&sha512(&[&h, &[0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79]]), 32);
    let k_vhv = adjust(&sha512(&[&h, &[0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e]]), 32);
    let k_ekv = adjust(&sha512(&[&h, &[0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6]]), 32);
    let enc_vhi = aes256_cbc_encrypt(&k_vhi, &pw_salt, &verifier_input);
    let enc_vhv = aes256_cbc_encrypt(&k_vhv, &pw_salt, &sha512(&[&verifier_input]));
    let enc_ekv = aes256_cbc_encrypt(&k_ekv, &pw_salt, &secret_key);

    let integrity_xml = if include_integrity {
        format!(
            r#"<dataIntegrity encryptedHmacKey="{}" encryptedHmacValue="{}"/>"#,
            BASE64.encode(enc_hmac_key),
            BASE64.encode(enc_hmac_value)
        )
    } else {
        String::new()
    };

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{}"/>{}<keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><p:encryptedKey spinCount="{}" saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="{}" encryptedVerifierHashInput="{}" encryptedVerifierHashValue="{}" encryptedKeyValue="{}"/></keyEncryptor></keyEncryptors></encryption>"#,
        BASE64.encode(kd_salt),
        integrity_xml,
        spin_count,
        BASE64.encode(pw_salt),
        BASE64.encode(enc_vhi),
        BASE64.encode(enc_vhv),
        BASE64.encode(enc_ekv),
    );
    let mut info = Vec::new();
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&0x0000_0040u32.to_le_bytes());
    info.extend_from_slice(xml.as_bytes());

    let mut comp = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    comp.create_stream("/EncryptionInfo")
        .unwrap()
        .write_all(&info)
        .unwrap();
    comp.create_stream("/EncryptedPackage")
        .unwrap()
        .write_all(&enc_pkg)
        .unwrap();
    comp.into_inner().into_inner()
}

fn run_protocol(staged: &Path, output: &Path, password: &str, source_path: &str) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-document-password-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "doc-test",
            "config": {"password": password, "outputDirectory": output}
        })
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "doc-1",
            "staged_path": staged,
            "metadata": {"source_path": source_path}
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    drop(stdin);
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "exit: {:?}, stderr: {}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!stdout.contains(password), "password leaked to stdout");
    assert!(!stderr.contains(password), "password leaked to stderr");
    stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn authenticated_ooxml_recovers_restricted_copy_without_leaking_password() {
    let dir = tempfile::tempdir().unwrap();
    let staged = dir.path().join("encrypted.docx");
    let out = dir.path().join("output");
    fs::create_dir(&out).unwrap();
    let mut payload = b"PK\x03\x04".to_vec();
    payload.extend_from_slice(&[0x41; 4200]);
    let secret = "DOC_SECRET_PASSWORD_123";
    fs::write(&staged, build_agile_docx(secret, &payload, true, false)).unwrap();

    let frames = run_protocol(&staged, &out, secret, "evidence/case-report.docx");
    assert_eq!(frames[0]["type"], "ready");
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    let derived = frames.iter().find(|f| f["type"] == "derived_file").unwrap();
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(artifact["artifact"]["type"], "file.decrypted");
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(derived["relationship"], "decrypted_copy");
    assert_eq!(derived["name"], "recovered.docx");
    assert_eq!(fs::read(derived["path"].as_str().unwrap()).unwrap(), payload);
    assert_eq!(complete["stats"]["derived_files"], 1);
    assert_eq!(complete["stats"]["output_bytes"], payload.len() as u64);
}

#[test]
fn wrong_password_tampered_hmac_and_missing_integrity_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut payload = b"PK\x03\x04".to_vec();
    payload.extend_from_slice(&[0x42; 2048]);

    // Wrong password
    let staged = dir.path().join("encrypted.xlsx");
    fs::write(&staged, build_agile_docx("TRUE_PASS", &payload, true, false)).unwrap();
    let out1 = dir.path().join("out1");
    fs::create_dir(&out1).unwrap();
    let frames = run_protocol(&staged, &out1, "WRONG_SECRET_PASS_999", "evidence/sheet.xlsx");
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "RECOVERY_FAILED"));
    assert!(!frames.iter().any(|f| f["type"] == "derived_file" || f["type"] == "artifact"));
    assert_eq!(fs::read_dir(&out1).unwrap().count(), 0);

    // Tampered HMAC
    let tampered = dir.path().join("tampered.docx");
    fs::write(&tampered, build_agile_docx("TRUE_PASS", &payload, true, true)).unwrap();
    let out2 = dir.path().join("out2");
    fs::create_dir(&out2).unwrap();
    let frames = run_protocol(&tampered, &out2, "TRUE_PASS", "evidence/tampered.docx");
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "RECOVERY_FAILED"));
    assert!(!frames.iter().any(|f| f["type"] == "derived_file" || f["type"] == "artifact"));
    assert_eq!(fs::read_dir(&out2).unwrap().count(), 0);

    // Missing <dataIntegrity>
    let unauth = dir.path().join("unauth.docx");
    fs::write(&unauth, build_agile_docx("TRUE_PASS", &payload, false, false)).unwrap();
    let out3 = dir.path().join("out3");
    fs::create_dir(&out3).unwrap();
    let frames = run_protocol(&unauth, &out3, "TRUE_PASS", "evidence/unauth.docx");
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "RECOVERY_FAILED"));
    assert!(!frames.iter().any(|f| f["type"] == "derived_file" || f["type"] == "artifact"));
    assert_eq!(fs::read_dir(&out3).unwrap().count(), 0);
}

#[test]
fn invalid_start_config_rejects_without_reflecting_password() {
    let secret = "CONFIG_SECRET_MUST_NOT_APPEAR";
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-document-password-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "bad-cfg",
            "config": {"password": secret, "outputDirectory": "relative/not-abs"}
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains(secret));
    let frames: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
}
