use hmac::{Hmac, Mac};
use martyrdom_pwsafe_recovery::{
    CollectingSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, PluginError, RecoveryConfig,
    crypto::{HEADER_LEN, MAX_ITERATIONS, PWS3_EOF, PWS3_TAG},
    recover_input,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;
use twofish::{
    Twofish,
    cipher::{Block, BlockCipherEncrypt, KeyInit},
};

type HmacSha256 = Hmac<Sha256>;

struct TestEntry<'a> {
    uuid: [u8; 16],
    group: Option<&'a str>,
    title: &'a str,
    username: Option<&'a str>,
    password: Option<&'a str>,
    url: Option<&'a str>,
    email: Option<&'a str>,
    notes: Option<&'a str>,
    ctime: Option<u32>,
    pmtime: Option<u32>,
    atime: Option<u32>,
    xtime: Option<u32>,
    rmtime: Option<u32>,
    protected: Option<bool>,
}

fn push_tlv_field(body: &mut Vec<u8>, mac: &mut HmacSha256, field_type: u8, value: &[u8]) {
    let len = value.len() as u32;
    body.extend_from_slice(&len.to_le_bytes());
    body.push(field_type);
    body.extend_from_slice(value);
    if field_type != 0xFF {
        mac.update(value);
    }
    let raw = 5 + value.len();
    let padded = raw.next_multiple_of(16);
    // Fill padding with deterministic non-zero bytes to prove padding is ignored.
    for i in raw..padded {
        body.push((0xA5u8).wrapping_add(i as u8));
    }
}

fn build_synthetic_psafe3(password: &str, iterations: u32, entries: &[TestEntry<'_>]) -> Vec<u8> {
    let salt: [u8; 32] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
        0xf0, 0x02,
    ];
    let key_k: [u8; 32] = [
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
        0x5f, 0x60,
    ];
    let key_l: [u8; 32] = [
        0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90,
    ];
    let iv: [u8; 16] = [
        0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1,
        0xf0,
    ];

    // 1. Key stretching: X_0 = SHA256(pw || SALT), X_{i+1} = SHA256(X_i) for i in 0..iterations
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update(salt);
    let mut p_prime: [u8; 32] = h.finalize().into();
    for _ in 0..iterations {
        p_prime = Sha256::digest(p_prime).into();
    }
    let h_p_prime: [u8; 32] = Sha256::digest(p_prime).into();

    // 2. Wrap K and L with Twofish-ECB(P')
    let wrap_cipher = Twofish::new_from_slice(&p_prime).unwrap();
    let encrypt_ecb = |chunk: &[u8]| -> [u8; 16] {
        let arr: [u8; 16] = chunk.try_into().unwrap();
        let mut block = Block::<Twofish>::from(arr);
        wrap_cipher.encrypt_block(&mut block);
        block.as_slice().try_into().unwrap()
    };
    let b1 = encrypt_ecb(&key_k[0..16]);
    let b2 = encrypt_ecb(&key_k[16..32]);
    let b3 = encrypt_ecb(&key_l[0..16]);
    let b4 = encrypt_ecb(&key_l[16..32]);

    // 3. Build plaintext TLV stream + compute HMAC-SHA256(L, field_values)
    let mut body = Vec::new();
    let mut mac = HmacSha256::new_from_slice(&key_l).unwrap();

    // Header fields
    push_tlv_field(&mut body, &mut mac, 0x00, &0x030eu16.to_le_bytes()); // v3.14
    let db_uuid: [u8; 16] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa,
        0xbb,
    ];
    push_tlv_field(&mut body, &mut mac, 0x01, &db_uuid);
    push_tlv_field(&mut body, &mut mac, 0x04, &1_709_210_096u32.to_le_bytes());
    push_tlv_field(&mut body, &mut mac, 0x06, b"Password Safe V3.64");
    push_tlv_field(&mut body, &mut mac, 0x09, b"Incident Response Vault");
    push_tlv_field(&mut body, &mut mac, 0xFF, &[]);

    // Record fields
    for entry in entries {
        push_tlv_field(&mut body, &mut mac, 0x01, &entry.uuid);
        if let Some(group) = entry.group {
            push_tlv_field(&mut body, &mut mac, 0x02, group.as_bytes());
        }
        push_tlv_field(&mut body, &mut mac, 0x03, entry.title.as_bytes());
        if let Some(user) = entry.username {
            push_tlv_field(&mut body, &mut mac, 0x04, user.as_bytes());
        }
        if let Some(notes) = entry.notes {
            push_tlv_field(&mut body, &mut mac, 0x05, notes.as_bytes());
        }
        if let Some(pw) = entry.password {
            push_tlv_field(&mut body, &mut mac, 0x06, pw.as_bytes());
        }
        if let Some(ts) = entry.ctime {
            push_tlv_field(&mut body, &mut mac, 0x07, &ts.to_le_bytes());
        }
        if let Some(ts) = entry.pmtime {
            push_tlv_field(&mut body, &mut mac, 0x08, &ts.to_le_bytes());
        }
        if let Some(ts) = entry.atime {
            push_tlv_field(&mut body, &mut mac, 0x09, &ts.to_le_bytes());
        }
        if let Some(ts) = entry.xtime {
            push_tlv_field(&mut body, &mut mac, 0x0A, &ts.to_le_bytes());
        }
        if let Some(ts) = entry.rmtime {
            push_tlv_field(&mut body, &mut mac, 0x0C, &ts.to_le_bytes());
        }
        if let Some(url) = entry.url {
            push_tlv_field(&mut body, &mut mac, 0x0D, url.as_bytes());
        }
        if let Some(email) = entry.email {
            push_tlv_field(&mut body, &mut mac, 0x14, email.as_bytes());
        }
        if let Some(prot) = entry.protected {
            push_tlv_field(&mut body, &mut mac, 0x15, &[u8::from(prot)]);
        }
        push_tlv_field(&mut body, &mut mac, 0xFF, &[]);
    }

    let hmac_tag: [u8; 32] = mac.finalize().into_bytes().into();

    // 4. Encrypt body with Twofish-CBC(K, IV)
    assert_eq!(body.len() % 16, 0);
    let body_cipher = Twofish::new_from_slice(&key_k).unwrap();
    let mut ciphertext = Vec::with_capacity(body.len());
    let mut prev = iv;
    for chunk in body.chunks_exact(16) {
        let mut xored = [0u8; 16];
        for i in 0..16 {
            xored[i] = chunk[i] ^ prev[i];
        }
        let mut block = Block::<Twofish>::from(xored);
        body_cipher.encrypt_block(&mut block);
        let ct: [u8; 16] = block.as_slice().try_into().unwrap();
        ciphertext.extend_from_slice(&ct);
        prev = ct;
    }

    // 5. Assemble full .psafe3 file
    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len() + 16 + 32);
    out.extend_from_slice(PWS3_TAG);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iterations.to_le_bytes());
    out.extend_from_slice(&h_p_prime);
    out.extend_from_slice(&b1);
    out.extend_from_slice(&b2);
    out.extend_from_slice(&b3);
    out.extend_from_slice(&b4);
    out.extend_from_slice(&iv);
    assert_eq!(out.len(), HEADER_LEN);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(PWS3_EOF);
    out.extend_from_slice(&hmac_tag);
    out
}

fn sample_entries() -> Vec<TestEntry<'static>> {
    vec![
        TestEntry {
            uuid: [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x47, 0x08, 0x89, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10,
            ],
            group: Some("Infrastructure.Prod"),
            title: "Core Bastion SSH",
            username: Some("ops-admin"),
            password: Some("Tr0ub4dor&3-long-secret-passphrase!"),
            url: Some("https://bastion.internal.example:8443/login"),
            email: Some("ops-admin@example.com"),
            notes: Some("Line 1: primary jump host\nLine 2: rotate quarterly"),
            ctime: Some(1_700_000_000),  // 2023-11-14T22:13:20Z
            pmtime: Some(1_709_210_096), // 2024-02-29T12:34:56Z
            atime: Some(1_710_000_000),  // 2024-03-09T16:00:00Z
            xtime: Some(1_767_225_599),  // 2025-12-31T23:59:59Z
            rmtime: Some(1_711_000_000), // 2024-03-21T05:46:40Z
            protected: Some(true),
        },
        TestEntry {
            // Exact 11-byte title and password boundary test, plus notes omitted
            uuid: [
                0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x47, 0x18, 0x89, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
                0x1f, 0x20,
            ],
            group: Some("Finance"),
            title: "11ByteTitle",
            username: Some("acct"),
            password: Some("11BytePass!"),
            url: None,
            email: None,
            notes: None,
            ctime: Some(1_600_000_000), // 2020-09-13T12:26:40Z
            pmtime: None,
            atime: None,
            xtime: Some(0), // 0 => unset
            rmtime: None,
            protected: Some(false),
        },
        TestEntry {
            // Entry with neither password nor notes => sensitivity: "private", secret_fields: []
            uuid: [
                0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x47, 0x28, 0x89, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
                0x2f, 0x30,
            ],
            group: None,
            title: "Bookmark Only Entry",
            username: Some("readonly"),
            password: None,
            url: Some("https://status.example.org"),
            email: None,
            notes: None,
            ctime: None,
            pmtime: None,
            atime: None,
            xtime: None,
            rmtime: None,
            protected: None,
        },
    ]
}

fn make_input(path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: "input-001".into(),
        object_id: Some(json!("obj-001")),
        staged_path: path,
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn decrypts_multi_entry_vault_with_full_fields_and_timestamps() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("corp.psafe3");
    let vault_bytes = build_synthetic_psafe3("MasterVaultPass#2026", 2048, &sample_entries());
    let expected_sha256 = hex::encode(Sha256::digest(&vault_bytes));
    fs::write(&vault_path, &vault_bytes).unwrap();

    let cfg = RecoveryConfig::from_json(&json!({
        "pwsafePassword": "MasterVaultPass#2026"
    }))
    .unwrap();
    let input = make_input(vault_path, "Users/alice/Documents/corp.psafe3");
    let mut sink = CollectingSink::default();
    let stats = recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();

    assert_eq!(stats.artifacts, 3);
    assert_eq!(stats.entries, 3);
    assert_eq!(stats.recovered, 2);
    assert_eq!(stats.bytes_read, vault_bytes.len() as u64);
    assert!(!stats.cancelled);
    assert_eq!(sink.artifacts.len(), 3);

    // Entry 0: full secret fields + all 5 timestamps
    let e0 = &sink.artifacts[0];
    assert_eq!(e0.artifact_type, "vault.entry");
    assert_eq!(e0.category, "credential-access");
    assert_eq!(e0.sensitivity, "secret");
    assert_eq!(e0.timestamp.as_deref(), Some("2024-03-21T05:46:40Z"));
    assert_eq!(e0.attributes.vault_format, "pwsafe_v3");
    assert_eq!(e0.attributes.decryption_state, "decrypted");
    assert!(e0.attributes.decryption_authenticated);
    assert_eq!(e0.attributes.iterations, 2048);
    assert_eq!(e0.attributes.database_version.as_deref(), Some("3.14"));
    assert_eq!(
        e0.attributes.database_uuid.as_deref(),
        Some("aabbccdd-1122-3344-5566-77889900aabb")
    );
    assert_eq!(
        e0.attributes.database_name.as_deref(),
        Some("Incident Response Vault")
    );
    assert_eq!(
        e0.attributes.last_saved_at.as_deref(),
        Some("2024-02-29T12:34:56Z")
    );
    assert_eq!(
        e0.attributes.last_saved_by_app.as_deref(),
        Some("Password Safe V3.64")
    );
    assert_eq!(
        e0.attributes.uuid.as_deref(),
        Some("01020304-0506-4708-890a-0b0c0d0e0f10")
    );
    assert_eq!(e0.attributes.group.as_deref(), Some("Infrastructure.Prod"));
    assert_eq!(e0.attributes.title.as_deref(), Some("Core Bastion SSH"));
    assert_eq!(e0.attributes.username.as_deref(), Some("ops-admin"));
    assert_eq!(
        e0.attributes.password.as_ref().map(|s| s.as_str()),
        Some("Tr0ub4dor&3-long-secret-passphrase!")
    );
    assert_eq!(
        e0.attributes.url.as_deref(),
        Some("https://bastion.internal.example:8443/login")
    );
    assert_eq!(
        e0.attributes.email.as_deref(),
        Some("ops-admin@example.com")
    );
    assert_eq!(
        e0.attributes.notes.as_ref().map(|s| s.as_str()),
        Some("Line 1: primary jump host\nLine 2: rotate quarterly")
    );
    assert_eq!(
        e0.attributes.ctime.as_deref(),
        Some("2023-11-14T22:13:20Z")
    );
    assert_eq!(
        e0.attributes.pmtime.as_deref(),
        Some("2024-02-29T12:34:56Z")
    );
    assert_eq!(
        e0.attributes.atime.as_deref(),
        Some("2024-03-09T16:00:00Z")
    );
    assert_eq!(
        e0.attributes.xtime.as_deref(),
        Some("2025-12-31T23:59:59Z")
    );
    assert_eq!(
        e0.attributes.rmtime.as_deref(),
        Some("2024-03-21T05:46:40Z")
    );
    assert_eq!(e0.attributes.protected_entry, Some(true));
    assert_eq!(e0.attributes.secret_fields, vec!["password", "notes"]);
    assert_eq!(e0.provenance.parser, PLUGIN_ID);
    assert_eq!(e0.provenance.parser_version, PLUGIN_VERSION);
    assert_eq!(e0.provenance.sha256, expected_sha256);
    assert_eq!(e0.provenance.source, "Users/alice/Documents/corp.psafe3");
    assert_eq!(e0.provenance.input_id, "input-001");

    // Entry 1: password only (exact 11-byte boundary), xtime=0 omitted
    let e1 = &sink.artifacts[1];
    assert_eq!(e1.sensitivity, "secret");
    assert_eq!(e1.attributes.title.as_deref(), Some("11ByteTitle"));
    assert_eq!(
        e1.attributes.password.as_ref().map(|s| s.as_str()),
        Some("11BytePass!")
    );
    assert!(e1.attributes.notes.is_none());
    assert!(e1.attributes.xtime.is_none());
    assert_eq!(
        e1.attributes.ctime.as_deref(),
        Some("2020-09-13T12:26:40Z")
    );
    assert_eq!(e1.attributes.secret_fields, vec!["password"]);

    // Entry 2: no password or notes => private, empty secret_fields
    let e2 = &sink.artifacts[2];
    assert_eq!(e2.sensitivity, "private");
    assert!(e2.attributes.secret_fields.is_empty());
    assert_eq!(e2.attributes.title.as_deref(), Some("Bookmark Only Entry"));
}

#[test]
fn decrypts_empty_vault_cleanly() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("empty.psafe3");
    let vault_bytes = build_synthetic_psafe3("empty-vault-pass", 64, &[]);
    fs::write(&vault_path, &vault_bytes).unwrap();

    let cfg = RecoveryConfig::from_json(&json!({"pwsafePassword": "empty-vault-pass"})).unwrap();
    let input = make_input(vault_path, "empty.psafe3");
    let mut sink = CollectingSink::default();
    let stats = recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();

    assert_eq!(stats.artifacts, 0);
    assert_eq!(stats.entries, 0);
    assert!(sink.artifacts.is_empty());
}

#[test]
fn rejects_wrong_password_fail_closed() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.psafe3");
    fs::write(
        &vault_path,
        build_synthetic_psafe3("CorrectPassphrase!", 128, &sample_entries()),
    )
    .unwrap();

    let wrong_pw = "WrongSecretSentinel-9999";
    let cfg = RecoveryConfig::from_json(&json!({"pwsafePassword": wrong_pw})).unwrap();
    let input = make_input(vault_path, "vault.psafe3");
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink)
        .err()
        .unwrap();

    assert!(matches!(err, PluginError::AuthenticationFailed));
    assert_eq!(err.code(), "AUTHENTICATION_FAILED");
    assert!(!err.to_string().contains(wrong_pw));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn rejects_tampered_hmac_before_emitting_any_entry() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("tampered-hmac.psafe3");
    let mut bytes = build_synthetic_psafe3("ValidPass", 128, &sample_entries());
    // Flip 1 bit in the trailing 32-byte HMAC.
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&vault_path, &bytes).unwrap();

    let cfg = RecoveryConfig::from_json(&json!({"pwsafePassword": "ValidPass"})).unwrap();
    let input = make_input(vault_path, "tampered-hmac.psafe3");
    let mut sink = CollectingSink::default();
    let err = recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink)
        .err()
        .unwrap();

    assert!(matches!(err, PluginError::AuthenticationFailed));
    assert!(
        sink.artifacts.is_empty(),
        "HMAC must be verified BEFORE emitting any entries"
    );
}

#[test]
fn rejects_tampered_ciphertext_before_emitting_any_entry() {
    let dir = tempdir().unwrap();
    let entries = sample_entries();

    // Case A: flip a bit inside the last encrypted block (entry data / padding).
    let mut bytes_a = build_synthetic_psafe3("ValidPass", 128, &entries);
    let body_end = bytes_a.len() - 32 - 16;
    bytes_a[body_end - 20] ^= 0x80;
    let path_a = dir.path().join("tampered-ct-a.psafe3");
    fs::write(&path_a, &bytes_a).unwrap();

    let cfg = RecoveryConfig::from_json(&json!({"pwsafePassword": "ValidPass"})).unwrap();
    let mut sink_a = CollectingSink::default();
    let err_a = recover_input(
        &make_input(path_a, "tampered-ct-a.psafe3"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink_a,
    )
    .err()
    .unwrap();
    assert!(matches!(err_a, PluginError::AuthenticationFailed));
    assert!(sink_a.artifacts.is_empty());

    // Case B: flip a bit in the first body block (corrupting header TLV length).
    let mut bytes_b = build_synthetic_psafe3("ValidPass", 128, &entries);
    bytes_b[HEADER_LEN + 2] ^= 0x40;
    let path_b = dir.path().join("tampered-ct-b.psafe3");
    fs::write(&path_b, &bytes_b).unwrap();

    let mut sink_b = CollectingSink::default();
    let err_b = recover_input(
        &make_input(path_b, "tampered-ct-b.psafe3"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink_b,
    )
    .err()
    .unwrap();
    assert!(matches!(err_b, PluginError::AuthenticationFailed));
    assert!(sink_b.artifacts.is_empty());
}

#[test]
fn rejects_excessive_and_zero_iterations_dos_guard() {
    let dir = tempdir().unwrap();
    let base = build_synthetic_psafe3("ValidPass", 16, &sample_entries());
    let cfg = RecoveryConfig::from_json(&json!({"pwsafePassword": "ValidPass"})).unwrap();

    // ITER = MAX_ITERATIONS + 1 (5_000_001)
    let mut over = base.clone();
    over[36..40].copy_from_slice(&(MAX_ITERATIONS + 1).to_le_bytes());
    let over_path = dir.path().join("dos-over.psafe3");
    fs::write(&over_path, &over).unwrap();

    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input(over_path, "dos-over.psafe3"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .err()
    .unwrap();
    assert!(matches!(err, PluginError::WorkFactor));
    assert_eq!(err.code(), "WORK_FACTOR_LIMIT");
    assert!(sink.artifacts.is_empty());

    // ITER = 0
    let mut zero = base;
    zero[36..40].copy_from_slice(&0u32.to_le_bytes());
    let zero_path = dir.path().join("dos-zero.psafe3");
    fs::write(&zero_path, &zero).unwrap();

    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input(zero_path, "dos-zero.psafe3"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .err()
    .unwrap();
    assert!(matches!(err, PluginError::WorkFactor));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn missing_password_emits_secret_required_metadata_artifact() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("locked.psafe3");
    let vault_bytes = build_synthetic_psafe3("HiddenSecret", 4096, &sample_entries());
    fs::write(&vault_path, &vault_bytes).unwrap();

    let cfg = RecoveryConfig::from_json(&json!({})).unwrap();
    let input = make_input(vault_path, "Users/bob/locked.psafe3");
    let mut sink = CollectingSink::default();
    let stats = recover_input(&input, &cfg, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.entries, 0);
    assert_eq!(stats.recovered, 0);
    assert_eq!(sink.artifacts.len(), 1);

    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "vault.entry");
    assert_eq!(art.category, "credential-access");
    assert_eq!(art.sensitivity, "restricted");
    assert_eq!(art.attributes.vault_format, "pwsafe_v3");
    assert_eq!(art.attributes.decryption_state, "secret_required");
    assert!(!art.attributes.decryption_authenticated);
    assert_eq!(art.attributes.iterations, 4096);
    assert!(art.attributes.secret_fields.is_empty());
    assert!(art.attributes.password.is_none());
    assert!(art.attributes.notes.is_none());
}

#[test]
fn rejects_symlinks_and_oversized_inputs() {
    let dir = tempdir().unwrap();
    let real_path = dir.path().join("real.psafe3");
    let bytes = build_synthetic_psafe3("Pass123", 16, &sample_entries());
    fs::write(&real_path, &bytes).unwrap();

    #[cfg(unix)]
    {
        let link_path = dir.path().join("link.psafe3");
        std::os::unix::fs::symlink(&real_path, &link_path).unwrap();
        let cfg = RecoveryConfig::from_json(&json!({"pwsafePassword": "Pass123"})).unwrap();
        let mut sink = CollectingSink::default();
        let err = recover_input(
            &make_input(link_path, "link.psafe3"),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .err()
        .unwrap();
        assert!(matches!(err, PluginError::UnsupportedInput));
        assert_eq!(err.code(), "UNSUPPORTED_INPUT");
        assert!(sink.artifacts.is_empty());
    }

    // Oversized input relative to configured maxInputBytes
    let cfg = RecoveryConfig::from_json(&json!({
        "pwsafePassword": "Pass123",
        "maxInputBytes": 128
    }))
    .unwrap();
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input(real_path, "real.psafe3"),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .err()
    .unwrap();
    assert!(matches!(err, PluginError::InputLimit));
    assert_eq!(err.code(), "INPUT_LIMIT");
    assert!(sink.artifacts.is_empty());
}

#[test]
fn rejects_malformed_vault_structures() {
    let dir = tempdir().unwrap();
    let cfg = RecoveryConfig::from_json(&json!({"pwsafePassword": "Pass123"})).unwrap();
    let base = build_synthetic_psafe3("Pass123", 16, &sample_entries());

    // Bad magic
    let mut bad_magic = base.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    let p1 = dir.path().join("bad-magic.psafe3");
    fs::write(&p1, &bad_magic).unwrap();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        recover_input(
            &make_input(p1, "bad-magic.psafe3"),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::Malformed)
    ));

    // Corrupted EOF marker
    let mut bad_eof = base.clone();
    let eof_pos = bad_eof.len() - 32 - 16;
    bad_eof[eof_pos] ^= 0xFF;
    let p2 = dir.path().join("bad-eof.psafe3");
    fs::write(&p2, &bad_eof).unwrap();
    assert!(matches!(
        recover_input(
            &make_input(p2, "bad-eof.psafe3"),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::Malformed)
    ));

    // Unaligned ciphertext (1 extra byte before EOF)
    let mut unaligned = Vec::new();
    unaligned.extend_from_slice(&base[..eof_pos]);
    unaligned.push(0x00);
    unaligned.extend_from_slice(&base[eof_pos..]);
    let p3 = dir.path().join("unaligned.psafe3");
    fs::write(&p3, &unaligned).unwrap();
    assert!(matches!(
        recover_input(
            &make_input(p3, "unaligned.psafe3"),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::Malformed)
    ));

    // Truncated file
    let p4 = dir.path().join("truncated.psafe3");
    fs::write(&p4, &base[..100]).unwrap();
    assert!(matches!(
        recover_input(
            &make_input(p4, "truncated.psafe3"),
            &cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::Malformed)
    ));
}

#[test]
fn cooperative_cancellation_aborts_cleanly() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("cancel.psafe3");
    fs::write(
        &vault_path,
        build_synthetic_psafe3("CancelPass", 2048, &sample_entries()),
    )
    .unwrap();

    let cfg = RecoveryConfig::from_json(&json!({"pwsafePassword": "CancelPass"})).unwrap();
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = recover_input(&make_input(vault_path, "cancel.psafe3"), &cfg, cancelled, &mut sink)
        .err()
        .unwrap();

    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");
    assert!(sink.artifacts.is_empty());
}

fn run_plugin_jsonl(lines: &[Value]) -> (Vec<Value>, String, i32) {
    let bin = env!("CARGO_BIN_EXE_martyrdom-pwsafe-recovery");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        for line in lines {
            writeln!(stdin, "{}", serde_json::to_string(line).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let frames = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    (frames, stderr, output.status.code().unwrap_or(-1))
}

#[test]
fn protocol_jsonl_end_to_end_and_secret_non_reflection() {
    let dir = tempdir().unwrap();
    let good_vault = dir.path().join("good.psafe3");
    let other_vault = dir.path().join("other.psafe3");
    let sentinel_pw = "UniqueProtocolSentinel-XyZ987!";
    fs::write(
        &good_vault,
        build_synthetic_psafe3(sentinel_pw, 128, &sample_entries()),
    )
    .unwrap();
    fs::write(
        &other_vault,
        build_synthetic_psafe3("DifferentPassword", 128, &sample_entries()),
    )
    .unwrap();

    // 1. Authenticated run across two inputs (1 succeeds, 1 fails auth)
    let (frames, stderr, code) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-01",
            "config": {"pwsafePassword": sentinel_pw}
        }),
        json!({
            "type": "input",
            "input_id": "in-good",
            "staged_path": good_vault,
            "metadata": {"source_path": "Users/alice/good.psafe3"}
        }),
        json!({
            "type": "input",
            "input_id": "in-wrong",
            "staged_path": other_vault,
            "metadata": {"source_path": "Users/alice/other.psafe3"}
        }),
        json!({"type": "finish"}),
    ]);

    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(!stderr.contains(sentinel_pw));
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["plugin_version"], PLUGIN_VERSION);

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);
    assert!(artifacts.iter().all(|a| a["input_id"] == "in-good"));
    assert_eq!(artifacts[0]["artifact"]["type"], "vault.entry");
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["decryption_authenticated"],
        true
    );

    let errors: Vec<&Value> = frames.iter().filter(|f| f["type"] == "error").collect();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0]["input_id"], "in-wrong");
    assert_eq!(errors[0]["code"], "AUTHENTICATION_FAILED");
    assert_eq!(errors[0]["recoverable"], true);

    // Ensure the supplied master password never appears in any frame or stderr.
    for frame in &frames {
        let serialized = serde_json::to_string(frame).unwrap();
        assert!(!serialized.contains(sentinel_pw));
    }

    // 2. Missing password run => emits secret_required artifact
    let (locked_frames, locked_stderr, locked_code) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-02",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-locked",
            "staged_path": good_vault,
            "metadata": {"source_path": "Users/alice/good.psafe3"}
        }),
        json!({"type": "finish"}),
    ]);
    assert_eq!(locked_code, 0, "stderr: {locked_stderr}");
    assert_eq!(locked_frames[0]["type"], "ready");
    let locked_arts: Vec<&Value> = locked_frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(locked_arts.len(), 1);
    assert_eq!(
        locked_arts[0]["artifact"]["attributes"]["decryption_state"],
        "secret_required"
    );
    assert_eq!(locked_arts[0]["artifact"]["attributes"]["iterations"], 128);

    // 3. Invalid config secret non-reflection + Cancel frame handling
    let bad_secret = "NeverReflectThisSecret\0nul";
    let (err_frames, err_stderr, err_code) = run_plugin_jsonl(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-03",
            "config": {"pwsafePassword": bad_secret}
        }),
        json!({"type": "cancel"}),
    ]);
    assert_eq!(err_code, 0, "stderr: {err_stderr}");
    assert!(!err_stderr.contains("NeverReflectThisSecret"));
    assert_eq!(err_frames[0]["type"], "error");
    assert_eq!(err_frames[0]["code"], "INVALID_CONFIG");
    for frame in &err_frames {
        assert!(!serde_json::to_string(frame).unwrap().contains("NeverReflectThisSecret"));
    }
    assert!(
        err_frames
            .iter()
            .any(|f| f["type"] == "error" && f["code"] == "CANCELLED")
    );
}
