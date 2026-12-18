use aes::{Aes128, Aes256};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::AeadInPlace};
use argon2::{Config as Argon2Config, ThreadMode, Variant, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use ctr::cipher::StreamCipher;
use hmac::{Hmac, Mac};
use martyrdom_ssh_pgp_key_audit::{
    AuditConfig, CollectingSink, InputMessage, audit_input,
    openssh::{
        BEGIN_OPENSSH_PRIVATE_KEY, END_OPENSSH_PRIVATE_KEY, MAX_BCRYPT_ROUNDS, OPENSSH_MAGIC,
        bcrypt_pbkdf, ssh_fingerprint_sha256,
    },
    pgp::BEGIN_PGP_PRIVATE_KEY,
    pgp::END_PGP_PRIVATE_KEY,
};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_martyrdom-ssh-pgp-key-audit")
}

fn run_protocol(frames: &[Value]) -> (Vec<Value>, String, String, i32) {
    let mut input = String::new();
    for frame in frames {
        input.push_str(&serde_json::to_string(frame).unwrap());
        input.push('\n');
    }

    let mut child = Command::new(bin_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("wait binary");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    let parsed: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonl frame"))
        .collect();
    (parsed, stdout, stderr, output.status.code().unwrap_or(-1))
}

fn push_ssh(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

const SECRET_SCALAR_SENTINEL: [u8; 32] = [
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x13, 0x37, 0x42, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0x08,
];

fn synth_openssh(
    cipher: &str,
    passphrase: Option<&[u8]>,
    rounds: u32,
    comment: &str,
) -> (Vec<u8>, String) {
    let pub_key = [0x33u8; 32];
    let mut pub_blob = Vec::new();
    push_ssh(&mut pub_blob, b"ssh-ed25519");
    push_ssh(&mut pub_blob, &pub_key);
    let fp = ssh_fingerprint_sha256(&pub_blob);

    let mut priv_plain = Vec::new();
    let checkint = 0x5566_7788u32;
    priv_plain.extend_from_slice(&checkint.to_be_bytes());
    priv_plain.extend_from_slice(&checkint.to_be_bytes());
    push_ssh(&mut priv_plain, b"ssh-ed25519");
    push_ssh(&mut priv_plain, &pub_key);
    let mut sk = [0u8; 64];
    sk[..32].copy_from_slice(&SECRET_SCALAR_SENTINEL);
    sk[32..].copy_from_slice(&pub_key);
    push_ssh(&mut priv_plain, &sk);
    push_ssh(&mut priv_plain, comment.as_bytes());

    let block_size = if cipher == "none" { 8 } else { 16 };
    let mut pad = 1u8;
    while priv_plain.len() % block_size != 0 {
        priv_plain.push(pad);
        pad += 1;
    }

    let mut wire = Vec::new();
    wire.extend_from_slice(OPENSSH_MAGIC);
    push_ssh(&mut wire, cipher.as_bytes());

    let cancelled = AtomicBool::new(false);
    let mut gcm_tag = Vec::new();
    let enc_priv = if cipher == "none" {
        push_ssh(&mut wire, b"none");
        push_ssh(&mut wire, b"");
        priv_plain
    } else {
        let salt = [0x21u8; 16];
        let mut kdf_opts = Vec::new();
        push_ssh(&mut kdf_opts, &salt);
        kdf_opts.extend_from_slice(&rounds.to_be_bytes());
        push_ssh(&mut wire, b"bcrypt");
        push_ssh(&mut wire, &kdf_opts);

        let (klen, ilen) = match cipher {
            "aes128-ctr" => (16, 16),
            "aes256-ctr" | "aes256-cbc" => (32, 16),
            "aes256-gcm@openssh.com" => (32, 12),
            _ => panic!("unsupported test cipher"),
        };

        let mut buf = priv_plain;
        if rounds <= MAX_BCRYPT_ROUNDS {
            let mut key_iv = vec![0u8; klen + ilen];
            bcrypt_pbkdf(passphrase.unwrap(), &salt, rounds, &mut key_iv, &cancelled).unwrap();
            let key = &key_iv[..klen];
            let iv = &key_iv[klen..];
            match cipher {
                "aes256-ctr" => {
                    let mut s = ctr::Ctr128BE::<Aes256>::new_from_slices(key, iv).unwrap();
                    s.apply_keystream(&mut buf);
                }
                "aes128-ctr" => {
                    let mut s = ctr::Ctr128BE::<Aes128>::new_from_slices(key, iv).unwrap();
                    s.apply_keystream(&mut buf);
                }
                "aes256-cbc" => {
                    let len = buf.len();
                    let enc = cbc::Encryptor::<Aes256>::new_from_slices(key, iv).unwrap();
                    enc.encrypt_padded_mut::<NoPadding>(&mut buf, len).unwrap();
                }
                "aes256-gcm@openssh.com" => {
                    let aead = Aes256Gcm::new_from_slice(key).unwrap();
                    let tag = aead
                        .encrypt_in_place_detached(Nonce::from_slice(iv), &[], &mut buf)
                        .unwrap();
                    gcm_tag.extend_from_slice(tag.as_slice());
                }
                _ => unreachable!(),
            }
        }
        buf
    };

    wire.extend_from_slice(&1u32.to_be_bytes());
    push_ssh(&mut wire, &pub_blob);
    push_ssh(&mut wire, &enc_priv);
    wire.extend_from_slice(&gcm_tag);

    let b64 = BASE64_STD.encode(&wire);
    let mut pem = format!("{BEGIN_OPENSSH_PRIVATE_KEY}\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(END_OPENSSH_PRIVATE_KEY);
    pem.push('\n');
    (pem.into_bytes(), fp)
}

fn synth_ppk_v2(passphrase: Option<&[u8]>, comment: &str) -> (Vec<u8>, String) {
    let mut pub_blob = Vec::new();
    push_ssh(&mut pub_blob, b"ssh-ed25519");
    push_ssh(&mut pub_blob, &[0x44u8; 32]);
    let fp = ssh_fingerprint_sha256(&pub_blob);

    let mut priv_plain = Vec::new();
    push_ssh(&mut priv_plain, &SECRET_SCALAR_SENTINEL);
    priv_plain.resize(48, 0x0C);

    let algorithm = "ssh-ed25519";
    let encryption = if passphrase.is_some() {
        "aes256-cbc"
    } else {
        "none"
    };

    let mut mac_data = Vec::new();
    push_ssh(&mut mac_data, algorithm.as_bytes());
    push_ssh(&mut mac_data, encryption.as_bytes());
    push_ssh(&mut mac_data, comment.as_bytes());
    push_ssh(&mut mac_data, &pub_blob);
    push_ssh(&mut mac_data, &priv_plain);

    let mut kh = Sha1::new();
    kh.update(b"putty-private-key-file-mac-key");
    kh.update(passphrase.unwrap_or(b""));
    let mut mac = <HmacSha1 as Mac>::new_from_slice(&kh.finalize()).unwrap();
    mac.update(&mac_data);
    let mac_hex = hex::encode(mac.finalize().into_bytes());

    let priv_stored = if let Some(pass) = passphrase {
        let mut h0 = Sha1::new();
        h0.update(0u32.to_be_bytes());
        h0.update(pass);
        let d0 = h0.finalize();
        let mut h1 = Sha1::new();
        h1.update(1u32.to_be_bytes());
        h1.update(pass);
        let d1 = h1.finalize();
        let mut key = [0u8; 32];
        key[..20].copy_from_slice(&d0);
        key[20..].copy_from_slice(&d1[..12]);
        let mut buf = priv_plain;
        let len = buf.len();
        let enc = cbc::Encryptor::<Aes256>::new_from_slices(&key, &[0u8; 16]).unwrap();
        enc.encrypt_padded_mut::<NoPadding>(&mut buf, len).unwrap();
        buf
    } else {
        priv_plain
    };

    let text = format!(
        "PuTTY-User-Key-File-2: {algorithm}\r\n\
         Encryption: {encryption}\r\n\
         Comment: {comment}\r\n\
         Public-Lines: 1\r\n\
         {}\r\n\
         Private-Lines: 1\r\n\
         {}\r\n\
         Private-MAC: {mac_hex}\r\n",
        BASE64_STD.encode(&pub_blob),
        BASE64_STD.encode(&priv_stored),
    );
    (text.into_bytes(), fp)
}

fn synth_ppk_v3(
    passphrase: Option<&[u8]>,
    comment: &str,
    memory_kib: u32,
    passes: u32,
) -> (Vec<u8>, String) {
    let mut pub_blob = Vec::new();
    push_ssh(&mut pub_blob, b"ssh-ed25519");
    push_ssh(&mut pub_blob, &[0x55u8; 32]);
    let fp = ssh_fingerprint_sha256(&pub_blob);

    let mut priv_plain = Vec::new();
    push_ssh(&mut priv_plain, &SECRET_SCALAR_SENTINEL);
    priv_plain.resize(48, 0x0C);

    let algorithm = "ssh-ed25519";
    let encryption = if passphrase.is_some() {
        "aes256-cbc"
    } else {
        "none"
    };

    let mut mac_data = Vec::new();
    push_ssh(&mut mac_data, algorithm.as_bytes());
    push_ssh(&mut mac_data, encryption.as_bytes());
    push_ssh(&mut mac_data, comment.as_bytes());
    push_ssh(&mut mac_data, &pub_blob);
    push_ssh(&mut mac_data, &priv_plain);

    let (kdf_hdr, priv_stored, mac_hex) = if let Some(pass) = passphrase {
        let salt = [0x66u8; 16];
        let hdr = format!(
            "Key-Derivation: Argon2id\r\n\
             Argon2-Memory: {memory_kib}\r\n\
             Argon2-Passes: {passes}\r\n\
             Argon2-Parallelism: 1\r\n\
             Argon2-Salt: {}\r\n",
            hex::encode(salt)
        );
        if memory_kib <= 256 * 1024 && passes <= 64 {
            let cfg = Argon2Config {
                variant: Variant::Argon2id,
                version: Version::Version13,
                mem_cost: memory_kib,
                time_cost: passes,
                lanes: 1,
                thread_mode: ThreadMode::Sequential,
                secret: &[],
                ad: &[],
                hash_length: 80,
            };
            let derived = argon2::hash_raw(pass, &salt, &cfg).unwrap();
            let mut buf = priv_plain;
            let len = buf.len();
            let enc =
                cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..48]).unwrap();
            enc.encrypt_padded_mut::<NoPadding>(&mut buf, len).unwrap();
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&derived[48..80]).unwrap();
            mac.update(&mac_data);
            (hdr, buf, hex::encode(mac.finalize().into_bytes()))
        } else {
            (hdr, priv_plain, hex::encode([0u8; 32]))
        }
    } else {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(b"").unwrap();
        mac.update(&mac_data);
        (String::new(), priv_plain, hex::encode(mac.finalize().into_bytes()))
    };

    let text = format!(
        "PuTTY-User-Key-File-3: {algorithm}\r\n\
         Encryption: {encryption}\r\n\
         Comment: {comment}\r\n\
         Public-Lines: 1\r\n\
         {}\r\n\
         {kdf_hdr}\
         Private-Lines: 1\r\n\
         {}\r\n\
         Private-MAC: {mac_hex}\r\n",
        BASE64_STD.encode(&pub_blob),
        BASE64_STD.encode(&priv_stored),
    );
    (text.into_bytes(), fp)
}

fn synth_secring_gpg() -> (Vec<u8>, String) {
    let mut key_body = Vec::new();
    key_body.push(4); // v4
    key_body.extend_from_slice(&1_705_320_000u32.to_be_bytes()); // 2024-01-15T12:00:00Z
    key_body.push(1); // RSA
    // MPI n (64-bit dummy modulus)
    key_body.extend_from_slice(&64u16.to_be_bytes());
    key_body.extend_from_slice(&[0xC1, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09]);
    // MPI e (65537 = 0x010001, 17 bits)
    key_body.extend_from_slice(&17u16.to_be_bytes());
    key_body.extend_from_slice(&[0x01, 0x00, 0x01]);
    let pub_body = key_body.clone();

    // S2K encrypted (AES-256, iterated+salted)
    key_body.push(254);
    key_body.push(9); // AES-256
    key_body.push(3); // Iterated and Salted S2K
    key_body.push(8); // SHA-256
    key_body.extend_from_slice(&[0xABu8; 8]);
    key_body.push(0x60);
    key_body.extend_from_slice(&[0xCDu8; 16]);
    key_body.extend_from_slice(&SECRET_SCALAR_SENTINEL);

    let mut sha1 = Sha1::new();
    sha1.update([0x99u8]);
    sha1.update((pub_body.len() as u16).to_be_bytes());
    sha1.update(&pub_body);
    let expected_fp = hex::encode_upper(sha1.finalize());

    let mut stream = Vec::new();
    // Old format packet: tag 5 (Secret-Key), 1-byte length
    stream.push(0x80 | (5 << 2));
    stream.push(key_body.len() as u8);
    stream.extend_from_slice(&key_body);

    // New format packet: tag 13 (User ID)
    let uid = b"Jane Examiner <jane@forensics.test>";
    stream.push(0xC0 | 13);
    stream.push(uid.len() as u8);
    stream.extend_from_slice(uid);

    (stream, expected_fp)
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let p = dir.join(name);
    fs::write(&p, bytes).unwrap();
    p
}

#[test]
fn protocol_end_to_end_openssh_putty_pem_pgp_and_secret_non_reflection() {
    let dir = TempDir::new().unwrap();
    let passphrase = "examiner-ephemeral-passphrase-9942";

    let (openssh_plain, fp_plain) = synth_openssh("none", None, 0, "plain@host");
    let (openssh_ctr, fp_ctr) =
        synth_openssh("aes256-ctr", Some(passphrase.as_bytes()), 2, "ctr@host");
    let (openssh_gcm, fp_gcm) = synth_openssh(
        "aes256-gcm@openssh.com",
        Some(passphrase.as_bytes()),
        2,
        "gcm@host",
    );
    let (openssh_other, fp_other) =
        synth_openssh("aes256-cbc", Some(b"different-passphrase"), 2, "other@host");

    let (ppk2_plain, fp_ppk2_plain) = synth_ppk_v2(None, "ppk2-plain");
    let (ppk2_enc, fp_ppk2_enc) = synth_ppk_v2(Some(passphrase.as_bytes()), "ppk2-enc");
    let (ppk3_plain, fp_ppk3_plain) = synth_ppk_v3(None, "ppk3-plain", 64, 1);
    let (ppk3_enc, fp_ppk3_enc) = synth_ppk_v3(Some(passphrase.as_bytes()), "ppk3-enc", 64, 2);
    let (ppk3_wrong, fp_ppk3_wrong) = synth_ppk_v3(Some(b"nope"), "ppk3-wrong", 64, 2);

    let pem_pkcs8_plain = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        BASE64_STD.encode([
            0x30u8, 0x0e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x02,
            0x04, 0x00
        ])
    );
    let pem_pkcs8_enc = format!(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n",
        BASE64_STD.encode([
            0x30u8, 0x11, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05,
            0x0d, 0x04, 0x02, 0xaa, 0xbb
        ])
    );

    let (secring_bytes, pgp_fp) = synth_secring_gpg();
    let secring_asc = format!(
        "{BEGIN_PGP_PRIVATE_KEY}\nVersion: Test\n\n{}\n=ABCD\n{END_PGP_PRIVATE_KEY}\n",
        BASE64_STD.encode(&secring_bytes)
    );

    let p_plain = write_file(dir.path(), "id_ed25519_plain", &openssh_plain);
    let p_ctr = write_file(dir.path(), "id_ed25519_ctr", &openssh_ctr);
    let p_gcm = write_file(dir.path(), "id_ed25519_gcm", &openssh_gcm);
    let p_other = write_file(dir.path(), "id_ed25519_other", &openssh_other);
    let p_ppk2_p = write_file(dir.path(), "v2_plain.ppk", &ppk2_plain);
    let p_ppk2_e = write_file(dir.path(), "v2_enc.ppk", &ppk2_enc);
    let p_ppk3_p = write_file(dir.path(), "v3_plain.ppk", &ppk3_plain);
    let p_ppk3_e = write_file(dir.path(), "v3_enc.ppk", &ppk3_enc);
    let p_ppk3_w = write_file(dir.path(), "v3_wrong.ppk", &ppk3_wrong);
    let p_pem_p = write_file(dir.path(), "pkcs8_plain.pem", pem_pkcs8_plain.as_bytes());
    let p_pem_e = write_file(dir.path(), "pkcs8_enc.pem", pem_pkcs8_enc.as_bytes());
    let p_gpg = write_file(dir.path(), "secring.gpg", &secring_bytes);
    let p_asc = write_file(dir.path(), "secret.asc", secring_asc.as_bytes());

    let frames = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-e2e-1",
            "config": { "keyPassphrase": passphrase }
        }),
        json!({"type": "input", "input_id": "in-1", "staged_path": p_plain, "metadata": {"source_path": "/home/u/.ssh/id_ed25519"}}),
        json!({"type": "input", "input_id": "in-2", "staged_path": p_ctr, "metadata": {"source_path": "/home/u/.ssh/id_ed25519"}}),
        json!({"type": "input", "input_id": "in-3", "staged_path": p_gcm, "metadata": {"source_path": "/home/u/.ssh/id_ed25519"}}),
        json!({"type": "input", "input_id": "in-4", "staged_path": p_other, "metadata": {"source_path": "/home/u/.ssh/id_ed25519"}}),
        json!({"type": "input", "input_id": "in-5", "staged_path": p_ppk2_p, "metadata": {"source_path": "C:\\Users\\u\\v2_plain.ppk"}}),
        json!({"type": "input", "input_id": "in-6", "staged_path": p_ppk2_e, "metadata": {"source_path": "C:\\Users\\u\\v2_enc.ppk"}}),
        json!({"type": "input", "input_id": "in-7", "staged_path": p_ppk3_p, "metadata": {"source_path": "C:\\Users\\u\\v3_plain.ppk"}}),
        json!({"type": "input", "input_id": "in-8", "staged_path": p_ppk3_e, "metadata": {"source_path": "C:\\Users\\u\\v3_enc.ppk"}}),
        json!({"type": "input", "input_id": "in-9", "staged_path": p_ppk3_w, "metadata": {"source_path": "C:\\Users\\u\\v3_wrong.ppk"}}),
        json!({"type": "input", "input_id": "in-10", "staged_path": p_pem_p, "metadata": {"source_path": "/home/u/.ssh/key.pem"}}),
        json!({"type": "input", "input_id": "in-11", "staged_path": p_pem_e, "metadata": {"source_path": "/home/u/.ssh/enc.pem"}}),
        json!({"type": "input", "input_id": "in-12", "staged_path": p_gpg, "metadata": {"source_path": "/home/u/.gnupg/secring.gpg"}}),
        json!({"type": "input", "input_id": "in-13", "staged_path": p_asc, "metadata": {"source_path": "/home/u/.gnupg/secret.asc"}}),
        json!({"type": "finish"}),
    ];

    let (out_frames, stdout, stderr, code) = run_protocol(&frames);
    assert_eq!(code, 0, "stderr: {stderr}");

    // Secret non-reflection: NEVER emit passphrase or raw private scalar bytes!
    assert!(!stdout.contains(passphrase));
    assert!(!stderr.contains(passphrase));
    let sentinel_hex = hex::encode(SECRET_SCALAR_SENTINEL);
    let sentinel_b64 = BASE64_STD.encode(SECRET_SCALAR_SENTINEL);
    assert!(!stdout.to_ascii_lowercase().contains(&sentinel_hex));
    assert!(!stdout.contains(&sentinel_b64));
    assert!(!stderr.to_ascii_lowercase().contains(&sentinel_hex));

    // Ready frame check
    assert_eq!(out_frames[0]["type"], "ready");
    assert_eq!(
        out_frames[0]["capabilities"]["emits_private_key_material"],
        false
    );

    let artifact_for = |id: &str| -> &Value {
        &out_frames
            .iter()
            .find(|f| f["type"] == "artifact" && f["input_id"] == id)
            .expect("artifact frame")["artifact"]
    };

    // Check every artifact has category=credential-access, sensitivity=restricted, type=crypto.private_key
    for i in 1..=13 {
        let id = format!("in-{i}");
        let art = artifact_for(&id);
        assert_eq!(art["type"], "crypto.private_key");
        assert_eq!(art["category"], "credential-access");
        assert_eq!(art["sensitivity"], "restricted");
        assert_eq!(art["provenance"]["parser"], "org.martyrdom.crypto.ssh-pgp-keys");
        assert_eq!(art["provenance"]["input_id"], id);
        assert_eq!(art["provenance"]["sha256"].as_str().unwrap().len(), 64);
    }

    // OpenSSH assertions
    let a1 = artifact_for("in-1");
    assert_eq!(a1["attributes"]["fingerprint_sha256"], fp_plain);
    assert_eq!(a1["attributes"]["passphrase_status"], "unencrypted");
    assert_eq!(a1["attributes"]["comment"], "plain@host");

    let a2 = artifact_for("in-2");
    assert_eq!(a2["attributes"]["fingerprint_sha256"], fp_ctr);
    assert_eq!(a2["attributes"]["passphrase_status"], "verified");
    assert_eq!(a2["attributes"]["comment"], "ctr@host");

    let a3 = artifact_for("in-3");
    assert_eq!(a3["attributes"]["fingerprint_sha256"], fp_gcm);
    assert_eq!(a3["attributes"]["passphrase_status"], "verified");
    assert_eq!(a3["attributes"]["comment"], "gcm@host");

    let a4 = artifact_for("in-4");
    assert_eq!(a4["attributes"]["fingerprint_sha256"], fp_other);
    assert_eq!(a4["attributes"]["passphrase_status"], "verification_failed");
    assert!(a4["attributes"]["comment"].is_null());

    // PuTTY assertions
    let a5 = artifact_for("in-5");
    assert_eq!(a5["attributes"]["key_format"], "putty-ppk-v2");
    assert_eq!(a5["attributes"]["fingerprint_sha256"], fp_ppk2_plain);
    assert_eq!(a5["attributes"]["mac_verified"], true);
    assert_eq!(a5["attributes"]["passphrase_status"], "unencrypted");

    let a6 = artifact_for("in-6");
    assert_eq!(a6["attributes"]["fingerprint_sha256"], fp_ppk2_enc);
    assert_eq!(a6["attributes"]["mac_verified"], true);
    assert_eq!(a6["attributes"]["passphrase_status"], "verified");

    let a7 = artifact_for("in-7");
    assert_eq!(a7["attributes"]["key_format"], "putty-ppk-v3");
    assert_eq!(a7["attributes"]["fingerprint_sha256"], fp_ppk3_plain);
    assert_eq!(a7["attributes"]["mac_verified"], true);
    assert_eq!(a7["attributes"]["passphrase_status"], "unencrypted");

    let a8 = artifact_for("in-8");
    assert_eq!(a8["attributes"]["fingerprint_sha256"], fp_ppk3_enc);
    assert_eq!(a8["attributes"]["kdf"], "argon2id");
    assert_eq!(a8["attributes"]["mac_verified"], true);
    assert_eq!(a8["attributes"]["passphrase_status"], "verified");

    let a9 = artifact_for("in-9");
    assert_eq!(a9["attributes"]["fingerprint_sha256"], fp_ppk3_wrong);
    assert_eq!(a9["attributes"]["mac_verified"], false);
    assert_eq!(a9["attributes"]["passphrase_status"], "verification_failed");

    // PEM assertions
    let a10 = artifact_for("in-10");
    assert_eq!(a10["attributes"]["key_format"], "pem-pkcs8");
    assert_eq!(a10["attributes"]["key_type"], "ed25519");
    assert_eq!(a10["attributes"]["encrypted"], false);
    assert_eq!(a10["attributes"]["passphrase_status"], "unencrypted");

    let a11 = artifact_for("in-11");
    assert_eq!(a11["attributes"]["key_format"], "pem-pkcs8-encrypted");
    assert_eq!(a11["attributes"]["encrypted"], true);
    assert_eq!(a11["attributes"]["passphrase_status"], "secret_required");

    // OpenPGP binary & armor assertions
    for id in ["in-12", "in-13"] {
        let a = artifact_for(id);
        assert_eq!(a["attributes"]["key_format"], "openpgp-secret-key");
        assert_eq!(a["attributes"]["key_type"], "RSA");
        assert_eq!(a["attributes"]["pgp_version"], 4);
        assert_eq!(a["attributes"]["pgp_fingerprint"], pgp_fp);
        assert_eq!(a["attributes"]["created_at"], "2024-01-15T12:00:00Z");
        assert_eq!(a["timestamp"], "2024-01-15T12:00:00Z");
        assert_eq!(
            a["attributes"]["user_ids"],
            json!(["Jane Examiner <jane@forensics.test>"])
        );
        assert_eq!(a["attributes"]["encrypted"], true);
        assert_eq!(a["attributes"]["cipher"], "aes256");
        assert_eq!(a["attributes"]["passphrase_status"], "secret_required");
    }
}

#[test]
fn rejects_symlinks_and_work_factor_limits() {
    let dir = TempDir::new().unwrap();
    let (plain, _) = synth_openssh("none", None, 0, "target");
    let target = write_file(dir.path(), "real_id_ed25519", &plain);

    #[cfg(unix)]
    let link = {
        let p = dir.path().join("symlink_id_ed25519");
        std::os::unix::fs::symlink(&target, &p).unwrap();
        p
    };

    let (huge_bcrypt, _) = synth_openssh("aes256-ctr", Some(b"pw"), MAX_BCRYPT_ROUNDS + 1, "dos");
    let p_bcrypt = write_file(dir.path(), "huge_bcrypt", &huge_bcrypt);

    let (huge_argon2, _) = synth_ppk_v3(Some(b"pw"), "dos", 300 * 1024, 2);
    let p_argon2 = write_file(dir.path(), "huge_argon2.ppk", &huge_argon2);

    let mut frames = vec![json!({
        "type": "start",
        "protocol": "martyrdom.plugin/v1",
        "run_id": "run-sec-1",
        "config": {"keyPassphrase": "pw"}
    })];
    #[cfg(unix)]
    frames.push(json!({
        "type": "input",
        "input_id": "sym-1",
        "staged_path": link,
        "metadata": {"source_path": "/home/u/.ssh/id_ed25519"}
    }));
    frames.push(json!({
        "type": "input",
        "input_id": "dos-bcrypt",
        "staged_path": p_bcrypt,
        "metadata": {"source_path": "/home/u/.ssh/id_ed25519"}
    }));
    frames.push(json!({
        "type": "input",
        "input_id": "dos-argon2",
        "staged_path": p_argon2,
        "metadata": {"source_path": "/home/u/key.ppk"}
    }));
    frames.push(json!({"type": "finish"}));

    let (out, _, _, code) = run_protocol(&frames);
    assert_eq!(code, 0);

    #[cfg(unix)]
    {
        let sym_err = out
            .iter()
            .find(|f| f["type"] == "error" && f["input_id"] == "sym-1")
            .expect("symlink error frame");
        assert_eq!(sym_err["code"], "INPUT_LIMIT");
    }

    let bcrypt_err = out
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "dos-bcrypt")
        .expect("bcrypt work factor error");
    assert_eq!(bcrypt_err["code"], "WORK_FACTOR_LIMIT");

    let argon2_err = out
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "dos-argon2")
        .expect("argon2 work factor error");
    assert_eq!(argon2_err["code"], "WORK_FACTOR_LIMIT");
}

#[test]
fn cancellation_stops_audit_and_reports_cancelled() {
    let dir = TempDir::new().unwrap();
    let (plain, _) = synth_openssh("none", None, 0, "cancel-test");
    let path = write_file(dir.path(), "id_ed25519", &plain);

    // Direct library cancellation check
    let cancelled = Arc::new(AtomicBool::new(true));
    let config = AuditConfig::from_json(&json!({})).unwrap();
    let input = InputMessage {
        input_id: "cancel-lib".into(),
        object_id: None,
        staged_path: path.clone(),
        companions: vec![],
        metadata: serde_json::Map::new(),
    };
    let mut sink = CollectingSink::default();
    let err = audit_input(&input, &config, cancelled, &mut sink).unwrap_err();
    assert_eq!(err.code(), "CANCELLED");
    assert!(sink.artifacts.is_empty());

    // Protocol Cancel frame before Input
    let frames = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-cancel",
            "config": {}
        }),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "cancel-1",
            "staged_path": path,
            "metadata": {"source_path": "/home/u/.ssh/id_ed25519"}
        }),
        json!({"type": "finish"}),
    ];
    let (out, _, _, code) = run_protocol(&frames);
    assert_eq!(code, 0);
    let err_frame = out
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "cancel-1")
        .expect("cancel error");
    assert_eq!(err_frame["code"], "CANCELLED");
    let complete = out
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "cancel-1")
        .expect("complete frame");
    assert_eq!(complete["stats"]["cancelled"], true);
}

#[test]
fn protocol_error_handling_and_secret_non_reflection_on_invalid_config() {
    let secret = "do-not-reflect-this-secret-888";
    let frames = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad-cfg",
            "config": {"unknownKey": secret}
        }),
        json!({
            "type": "start",
            "protocol": "wrong.protocol/v99",
            "run_id": "run-bad-proto",
            "config": {}
        }),
        json!({"type": "finish"}),
    ];
    let (out, stdout, stderr, code) = run_protocol(&frames);
    assert_eq!(code, 0);
    assert!(!stdout.contains(secret));
    assert!(!stderr.contains(secret));
    assert_eq!(out[0]["type"], "error");
    assert_eq!(out[0]["code"], "INVALID_CONFIG");
    assert_eq!(out[1]["type"], "error");
    assert_eq!(out[1]["code"], "PROTOCOL_ERROR");
}
