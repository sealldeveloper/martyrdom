use aes::{
    Aes256,
    cipher::{BlockEncrypt as AesBlockEncrypt, KeyInit as AesKeyInit},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hmac::{Hmac, Mac};
use martyrdom_password_managers_tier2_recovery::{
    CollectingSink, InputMessage, PLUGIN_ID, RecoveryConfig, recover_input,
};
use pbkdf2::pbkdf2_hmac;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;
use twofish::{
    Twofish,
    cipher::{Block as TwofishBlock, BlockCipherEncrypt as TwofishBlockEncrypt, KeyInit as TwofishKeyInit},
};

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

// ---------------------------------------------------------------------------
// Synthetic fixture builders (independent cryptographic construction)
// ---------------------------------------------------------------------------

fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad_len = 16 - (data.len() % 16);
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.resize(data.len() + pad_len, pad_len as u8);
    out
}

fn aes256_cbc_encrypt_nopad(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    assert_eq!(plaintext.len() % 16, 0);
    let cipher = Aes256::new_from_slice(key).unwrap();
    let mut out = Vec::with_capacity(plaintext.len());
    let mut prev = *iv;
    for chunk in plaintext.chunks_exact(16) {
        let mut xored = [0u8; 16];
        for i in 0..16 {
            xored[i] = chunk[i] ^ prev[i];
        }
        let mut block = aes::Block::from(xored);
        cipher.encrypt_block(&mut block);
        prev.copy_from_slice(block.as_slice());
        out.extend_from_slice(&prev);
    }
    out
}

fn aes256_cbc_encrypt_pkcs7(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let padded = pkcs7_pad(plaintext);
    aes256_cbc_encrypt_nopad(key, iv, &padded)
}

fn aes256_ecb_encrypt_pkcs7(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let padded = pkcs7_pad(plaintext);
    let cipher = Aes256::new_from_slice(key).unwrap();
    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(16) {
        let mut block = aes::Block::clone_from_slice(chunk);
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(block.as_slice());
    }
    out
}

fn twofish256_cbc_encrypt_pkcs7(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let padded = pkcs7_pad(plaintext);
    let cipher = Twofish::new_from_slice(key).unwrap();
    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    for chunk in padded.chunks_exact(16) {
        let mut xored = [0u8; 16];
        for i in 0..16 {
            xored[i] = chunk[i] ^ prev[i];
        }
        let mut block = TwofishBlock::<Twofish>::from(xored);
        cipher.encrypt_block(&mut block);
        prev.copy_from_slice(block.as_slice());
        out.extend_from_slice(&prev);
    }
    out
}

fn encode_kdb_date(year: u32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> [u8; 5] {
    let b0 = ((year >> 6) & 0xFF) as u8;
    let b1 = (((year & 0x3F) << 2) | ((month >> 2) & 0x03)) as u8;
    let b2 = (((month & 0x03) << 6) | ((day & 0x1F) << 1) | ((hour >> 4) & 0x01)) as u8;
    let b3 = (((hour & 0x0F) << 4) | ((min >> 2) & 0x0F)) as u8;
    let b4 = (((min & 0x03) << 6) | (sec & 0x3F)) as u8;
    [b0, b1, b2, b3, b4]
}

fn push_kdb_tlv(buf: &mut Vec<u8>, field_type: u16, data: &[u8]) {
    buf.extend_from_slice(&field_type.to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

fn build_synthetic_kdb1(
    password: &str,
    keyfile_32: Option<&[u8; 32]>,
    use_twofish: bool,
    rounds: u32,
    corrupt_contents_hash: bool,
) -> Vec<u8> {
    let mut payload = Vec::new();

    // Group 1: Root ("Corporate", level 0)
    push_kdb_tlv(&mut payload, 0x0001, &1u32.to_le_bytes());
    push_kdb_tlv(&mut payload, 0x0002, b"Corporate\0");
    push_kdb_tlv(&mut payload, 0x0008, &0u16.to_le_bytes());
    push_kdb_tlv(&mut payload, 0xFFFF, &[]);

    // Group 2: Child ("Production", level 1)
    push_kdb_tlv(&mut payload, 0x0001, &2u32.to_le_bytes());
    push_kdb_tlv(&mut payload, 0x0002, b"Production\0");
    push_kdb_tlv(&mut payload, 0x0008, &1u16.to_le_bytes());
    push_kdb_tlv(&mut payload, 0xFFFF, &[]);

    // Entry 1
    push_kdb_tlv(&mut payload, 0x0001, &[0xAAu8; 16]);
    push_kdb_tlv(&mut payload, 0x0002, &2u32.to_le_bytes());
    push_kdb_tlv(&mut payload, 0x0004, b"Bastion SSH\0");
    push_kdb_tlv(&mut payload, 0x0005, b"https://bastion.example.internal\0");
    push_kdb_tlv(&mut payload, 0x0006, b"ops-admin\0");
    push_kdb_tlv(&mut payload, 0x0007, b"kdb1-super-secret-pass!\0");
    push_kdb_tlv(&mut payload, 0x0008, b"Rotate every 90 days\0");
    push_kdb_tlv(
        &mut payload,
        0x0009,
        &encode_kdb_date(2025, 1, 15, 10, 30, 0),
    );
    push_kdb_tlv(
        &mut payload,
        0x000A,
        &encode_kdb_date(2025, 6, 20, 14, 45, 12),
    );
    push_kdb_tlv(
        &mut payload,
        0x000C,
        &encode_kdb_date(2027, 1, 15, 0, 0, 0),
    );
    push_kdb_tlv(&mut payload, 0xFFFF, &[]);

    let mut contents_hash: [u8; 32] = Sha256::digest(&payload).into();
    if corrupt_contents_hash {
        contents_hash[0] ^= 0xFF;
    }

    let master_seed = [0x11u8; 16];
    let encryption_iv = [0x22u8; 16];
    let transform_seed = [0x33u8; 32];

    let composite: [u8; 32] = match keyfile_32 {
        None => Sha256::digest(password.as_bytes()).into(),
        Some(kf) => {
            let pw_hash = Sha256::digest(password.as_bytes());
            let mut h = Sha256::new();
            h.update(pw_hash);
            h.update(kf);
            h.finalize().into()
        }
    };

    let aes_tx = Aes256::new_from_slice(&transform_seed).unwrap();
    let mut left = aes::Block::clone_from_slice(&composite[0..16]);
    let mut right = aes::Block::clone_from_slice(&composite[16..32]);
    for _ in 0..rounds {
        aes_tx.encrypt_block(&mut left);
        aes_tx.encrypt_block(&mut right);
    }
    let mut t_hasher = Sha256::new();
    t_hasher.update(left.as_slice());
    t_hasher.update(right.as_slice());
    let transformed = t_hasher.finalize();

    let mut f_hasher = Sha256::new();
    f_hasher.update(master_seed);
    f_hasher.update(transformed);
    let final_key: [u8; 32] = f_hasher.finalize().into();

    let ciphertext = if use_twofish {
        twofish256_cbc_encrypt_pkcs7(&final_key, &encryption_iv, &payload)
    } else {
        aes256_cbc_encrypt_pkcs7(&final_key, &encryption_iv, &payload)
    };

    let flags: u32 = 0x01 | if use_twofish { 0x08 } else { 0x02 };
    let mut out = Vec::with_capacity(124 + ciphertext.len());
    out.extend_from_slice(&0x9AA2_D903u32.to_le_bytes());
    out.extend_from_slice(&0xB54B_FB65u32.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0x0003_0003u32.to_le_bytes());
    out.extend_from_slice(&master_seed);
    out.extend_from_slice(&encryption_iv);
    out.extend_from_slice(&2u32.to_le_bytes()); // num_groups
    out.extend_from_slice(&1u32.to_le_bytes()); // num_entries
    out.extend_from_slice(&contents_hash);
    out.extend_from_slice(&transform_seed);
    out.extend_from_slice(&rounds.to_le_bytes());
    assert_eq!(out.len(), 124);
    out.extend_from_slice(&ciphertext);
    out
}

fn lp_push_chunk(buf: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    buf.extend_from_slice(tag);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
}

fn lp_push_item(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn lp_enc_cbc_pipe(key: &[u8; 32], iv: &[u8; 16], plaintext: &str) -> Vec<u8> {
    let ct = aes256_cbc_encrypt_pkcs7(key, iv, plaintext.as_bytes());
    let mut out = Vec::with_capacity(1 + 16 + 1 + ct.len());
    out.push(b'!');
    out.extend_from_slice(iv);
    out.push(b'|');
    out.extend_from_slice(&ct);
    out
}

fn lp_enc_cbc_binary(key: &[u8; 32], iv: &[u8; 16], plaintext: &str) -> Vec<u8> {
    let ct = aes256_cbc_encrypt_pkcs7(key, iv, plaintext.as_bytes());
    let mut out = Vec::with_capacity(1 + 16 + ct.len());
    out.push(b'!');
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out
}

fn build_synthetic_lastpass_lpav(password: &str, email: &str, iterations: u32) -> Vec<u8> {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        email.to_ascii_lowercase().as_bytes(),
        iterations,
        &mut key,
    );

    let mut blob = Vec::new();
    lp_push_chunk(&mut blob, b"LPAV", b"42100");
    lp_push_chunk(&mut blob, b"ITER", &iterations.to_be_bytes());

    // SHAR chunk
    let mut shar = Vec::new();
    lp_push_item(&mut shar, b"share-99");
    lp_push_item(&mut shar, b"deadbeef");
    lp_push_item(&mut shar, &lp_enc_cbc_pipe(&key, &[0x41; 16], "Shared-Ops"));
    lp_push_chunk(&mut blob, b"SHAR", &shar);

    // ACCT chunk (38 fields including created_gmt, last_modified_gmt, totp)
    let mut acct = Vec::new();
    lp_push_item(&mut acct, b"10001"); // 0 id
    lp_push_item(
        &mut acct,
        &lp_enc_cbc_pipe(&key, &[0x51; 16], "GitLab Production"),
    ); // 1 name (!IV|CT)
    lp_push_item(
        &mut acct,
        &lp_enc_cbc_binary(&key, &[0x52; 16], "Engineering"),
    ); // 2 group (!IV||CT)
    lp_push_item(
        &mut acct,
        hex::encode("https://gitlab.example.com").as_bytes(),
    ); // 3 url (hex)
    lp_push_item(
        &mut acct,
        &aes256_ecb_encrypt_pkcs7(&key, b"Backup recovery codes stored offline"),
    ); // 4 notes (legacy AES-256-ECB!)
    lp_push_item(&mut acct, b"0"); // 5 fav
    lp_push_item(&mut acct, b""); // 6 sharedfromaid
    lp_push_item(&mut acct, &lp_enc_cbc_pipe(&key, &[0x53; 16], "dev-alice")); // 7 username
    lp_push_item(
        &mut acct,
        &lp_enc_cbc_pipe(&key, &[0x54; 16], "lp-vault-secret-789!"),
    ); // 8 password
    for idx in 9..38 {
        match idx {
            31 => lp_push_item(&mut acct, b"1700000000"), // last_modified_gmt
            34 => lp_push_item(&mut acct, b"1690000000"), // created_gmt
            37 => lp_push_item(
                &mut acct,
                &lp_enc_cbc_pipe(&key, &[0x55; 16], "JBSWY3DPEHPK3PXP"),
            ), // totp
            _ => lp_push_item(&mut acct, b""),
        }
    }
    lp_push_chunk(&mut blob, b"ACCT", &acct);
    blob
}

fn build_synthetic_dashlane_dash(password: &str, use_argon2: bool, tamper_hmac: bool) -> Vec<u8> {
    let salt = [0x77u8; 32];
    let iv = [0x88u8; 16];

    let payload_json = if use_argon2 {
        json!({
            "credentials": [
                {
                    "title": "Cloud Console",
                    "url": "https://console.cloud.example",
                    "username": "cloud-ops",
                    "email": "ops@cloud.example",
                    "password": "dash-argon2-password-456",
                    "note": "Primary billing console",
                    "otpSecret": "NB2HI4DTHIXS653XO4XHS",
                    "category": "Infrastructure",
                    "createdAt": "2025-02-01T08:00:00Z",
                    "modifiedAt": "2025-03-01T09:30:00Z"
                }
            ]
        })
    } else {
        json!({
            "AUTHENTIFIANT": [
                {
                    "title": "Corporate Email",
                    "domain": "https://mail.example.org",
                    "login": "jdoe",
                    "email": "jdoe@example.org",
                    "password": "dash-pbkdf2-secret-123!",
                    "note": "SSO enabled",
                    "otpSecret": "MZXW6YTBOI======",
                    "category": "Work",
                    "creationDatetime": "1700000000",
                    "lastModifiedDatetime": "1700500000"
                }
            ]
        })
    };

    let plaintext = serde_json::to_vec(&payload_json).unwrap();
    let mut master_key = [0u8; 32];
    if use_argon2 {
        let cfg = argon2::Config {
            variant: argon2::Variant::Argon2id,
            version: argon2::Version::Version13,
            mem_cost: 64,
            time_cost: 1,
            lanes: 1,
            thread_mode: argon2::ThreadMode::Sequential,
            secret: &[],
            ad: &[],
            hash_length: 32,
        };
        let raw = argon2::hash_raw(password.as_bytes(), &salt, &cfg).unwrap();
        master_key.copy_from_slice(&raw);
    } else {
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 1000, &mut master_key);
    }

    let expanded = Sha512::digest(master_key);
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&expanded[0..32]);
    mac_key.copy_from_slice(&expanded[32..64]);

    let ciphertext = aes256_cbc_encrypt_pkcs7(&enc_key, &iv, &plaintext);

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&mac_key).unwrap();
    mac.update(&iv);
    mac.update(&ciphertext);
    let mut tag = mac.finalize().into_bytes().to_vec();
    if tamper_hmac {
        tag[0] ^= 0x01;
    }

    let encryption = if use_argon2 {
        json!({
            "kdf": "argon2id",
            "iterations": 1,
            "memoryKib": 64,
            "parallelism": 1,
            "salt": BASE64.encode(salt),
            "iv": BASE64.encode(iv),
            "hmac": BASE64.encode(&tag)
        })
    } else {
        json!({
            "kdf": "pbkdf2-sha256",
            "iterations": 1000,
            "salt": BASE64.encode(salt),
            "iv": BASE64.encode(iv),
            "hmac": BASE64.encode(&tag)
        })
    };

    let doc = json!({
        "format": "dash",
        "encryption": encryption,
        "data": BASE64.encode(&ciphertext)
    });
    serde_json::to_vec(&doc).unwrap()
}

fn build_synthetic_enpass_sqlcipher(
    password: &str,
    iterations: u32,
    page_size: usize,
    tamper_page2: bool,
    embed_literal_sqlite_magic: bool,
) -> Vec<u8> {
    let salt = [0x9Au8; 16];
    let mut enc_key = [0u8; 32];
    pbkdf2_hmac::<Sha512>(password.as_bytes(), &salt, iterations, &mut enc_key);
    let mut mac_salt = [0u8; 16];
    for i in 0..16 {
        mac_salt[i] = salt[i] ^ 0x3a;
    }
    let mut hmac_key = [0u8; 32];
    pbkdf2_hmac::<Sha512>(&enc_key, &mac_salt, 2, &mut hmac_key);

    let reserve = 80usize; // 16B IV + 64B HMAC-SHA512
    let mut db = Vec::with_capacity(page_size * 2);

    // Page 1
    let body1_len = page_size - 16 - reserve;
    let mut pt1 = vec![0u8; body1_len];
    if embed_literal_sqlite_magic {
        pt1[0..16].copy_from_slice(b"SQLite format 3\0");
    } else {
        // Real SQLCipher layout: bytes 0..8 of encrypted body correspond to SQLite bytes 16..24
        let ps_be = (page_size as u16).to_be_bytes();
        pt1[0] = ps_be[0];
        pt1[1] = ps_be[1];
        pt1[2] = 1; // write version
        pt1[3] = 1; // read version
        pt1[4] = reserve as u8;
        pt1[5] = 64;
        pt1[6] = 32;
        pt1[7] = 32;
    }
    let iv1 = [0xA1u8; 16];
    let ct1 = aes256_cbc_encrypt_nopad(&enc_key, &iv1, &pt1);
    let mut mac1 = <HmacSha512 as Mac>::new_from_slice(&hmac_key).unwrap();
    mac1.update(&ct1);
    mac1.update(&iv1);
    mac1.update(&1u32.to_le_bytes());
    let tag1 = mac1.finalize().into_bytes();

    db.extend_from_slice(&salt);
    db.extend_from_slice(&ct1);
    db.extend_from_slice(&iv1);
    db.extend_from_slice(&tag1);
    assert_eq!(db.len(), page_size);

    // Page 2
    let body2_len = page_size - reserve;
    let pt2 = vec![0x0Du8; body2_len];
    let iv2 = [0xA2u8; 16];
    let ct2 = aes256_cbc_encrypt_nopad(&enc_key, &iv2, &pt2);
    let mut mac2 = <HmacSha512 as Mac>::new_from_slice(&hmac_key).unwrap();
    mac2.update(&ct2);
    mac2.update(&iv2);
    mac2.update(&2u32.to_le_bytes());
    let mut tag2 = mac2.finalize().into_bytes().to_vec();
    if tamper_page2 {
        tag2[63] ^= 0x80;
    }

    db.extend_from_slice(&ct2);
    db.extend_from_slice(&iv2);
    db.extend_from_slice(&tag2);
    assert_eq!(db.len(), page_size * 2);

    db
}

fn make_input(id: &str, staged: PathBuf, source_path: &str, companions: Vec<PathBuf>) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path: staged,
        companions,
        metadata,
    }
}

// ---------------------------------------------------------------------------
// 1. KeePass 1.x (.kdb) tests
// ---------------------------------------------------------------------------

#[test]
fn keepass1_aes256_and_twofish256_roundtrip_and_auth() {
    let dir = TempDir::new().unwrap();

    // AES-256 .kdb
    let kdb_aes = dir.path().join("corp.kdb");
    fs::write(
        &kdb_aes,
        build_synthetic_kdb1("master-aes-pass", None, false, 64, false),
    )
    .unwrap();

    // Inventory-only without password
    let mut locked_sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("kdb-locked", kdb_aes.clone(), "/case/corp.kdb", vec![]),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut locked_sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 0);
    let locked = &locked_sink.artifacts[0];
    assert_eq!(locked.attributes.vault_type, "keepass_kdb1");
    assert_eq!(locked.attributes.decryption_status, "locked");
    assert_eq!(locked.sensitivity, "private");
    assert!(locked.attributes.secret_fields.is_empty());
    assert!(locked.attributes.password.is_none());

    // Correct password AES-256
    let cfg = RecoveryConfig::from_json(&json!({"vaultPassword": "master-aes-pass"})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("kdb-aes", kdb_aes.clone(), "/case/corp.kdb", vec![]),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 1);
    let entry = &sink.artifacts[0];
    assert_eq!(entry.artifact_type, "vault.entry");
    assert_eq!(entry.category, "credential-access");
    assert_eq!(entry.sensitivity, "secret");
    assert_eq!(entry.attributes.vault_type, "keepass_kdb1");
    assert_eq!(entry.attributes.decryption_status, "decrypted");
    assert_eq!(entry.attributes.title.as_deref(), Some("Bastion SSH"));
    assert_eq!(
        entry.attributes.url.as_deref(),
        Some("https://bastion.example.internal")
    );
    assert_eq!(entry.attributes.username.as_deref(), Some("ops-admin"));
    assert_eq!(
        entry.attributes.group_or_folder.as_deref(),
        Some("Corporate/Production")
    );
    assert_eq!(
        entry.attributes.password.as_ref().unwrap().as_str(),
        "kdb1-super-secret-pass!"
    );
    assert_eq!(
        entry.attributes.notes.as_ref().unwrap().as_str(),
        "Rotate every 90 days"
    );
    assert_eq!(
        entry.attributes.created_at.as_deref(),
        Some("2025-01-15T10:30:00Z")
    );
    assert_eq!(
        entry.attributes.modified_at.as_deref(),
        Some("2025-06-20T14:45:12Z")
    );
    assert_eq!(
        entry.attributes.expires_at.as_deref(),
        Some("2027-01-15T00:00:00Z")
    );
    assert_eq!(entry.attributes.secret_fields, vec!["password", "notes"]);
    assert_eq!(entry.provenance.parser, PLUGIN_ID);
    assert_eq!(entry.provenance.sha256.len(), 64);

    // Wrong password -> fail closed, no secret leak!
    let wrong_sentinel = "WRONG-SENTINEL-PASSWORD-9911";
    let wrong_cfg = RecoveryConfig::from_json(&json!({"vaultPassword": wrong_sentinel})).unwrap();
    let mut wrong_sink = CollectingSink::default();
    let err = recover_input(
        &make_input("kdb-wrong", kdb_aes.clone(), "/case/corp.kdb", vec![]),
        &wrong_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut wrong_sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "AUTHENTICATION_FAILED");
    assert!(!err.to_string().contains(wrong_sentinel));
    assert_eq!(wrong_sink.artifacts.len(), 1);
    assert_eq!(wrong_sink.artifacts[0].attributes.decryption_status, "wrong_password");
    assert_eq!(wrong_sink.artifacts[0].sensitivity, "private");
    let serialized = serde_json::to_string(&wrong_sink.artifacts[0]).unwrap();
    assert!(!serialized.contains(wrong_sentinel));
    assert!(!serialized.contains("kdb1-super-secret-pass!"));

    // Tampered contents_hash with CORRECT password -> fail closed!
    let kdb_tampered = dir.path().join("tampered.kdb");
    fs::write(
        &kdb_tampered,
        build_synthetic_kdb1("master-aes-pass", None, false, 64, true),
    )
    .unwrap();
    let mut tampered_sink = CollectingSink::default();
    let err = recover_input(
        &make_input("kdb-tampered", kdb_tampered, "/case/tampered.kdb", vec![]),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut tampered_sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "AUTHENTICATION_FAILED");
    assert_eq!(tampered_sink.artifacts[0].attributes.decryption_status, "wrong_password");

    // Twofish-256 .kdb with password + 32-byte keyfileHex
    let keyfile = [0x5Cu8; 32];
    let kdb_tf = dir.path().join("twofish.kdb");
    fs::write(
        &kdb_tf,
        build_synthetic_kdb1("master-twofish-pass", Some(&keyfile), true, 32, false),
    )
    .unwrap();
    let tf_cfg = RecoveryConfig::from_json(&json!({
        "vaultPassword": "master-twofish-pass",
        "keyfileHex": hex::encode(keyfile)
    }))
    .unwrap();
    let mut tf_sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("kdb-twofish", kdb_tf, "/case/twofish.kdb", vec![]),
        &tf_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut tf_sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    assert_eq!(tf_sink.artifacts[0].attributes.decryption_status, "decrypted");
    assert!(tf_sink.artifacts[0].attributes.kdf_summary.contains("twofish-256-cbc"));
    assert_eq!(
        tf_sink.artifacts[0].attributes.password.as_ref().unwrap().as_str(),
        "kdb1-super-secret-pass!"
    );
}

// ---------------------------------------------------------------------------
// 2. LastPass LPAV tests
// ---------------------------------------------------------------------------

#[test]
fn lastpass_lpav_binary_and_base64_roundtrip_and_wrong_password() {
    let dir = TempDir::new().unwrap();
    let blob = build_synthetic_lastpass_lpav("lp-master-pass!", "Alice@Example.com", 500);

    let lp_bin = dir.path().join("lastpass_vault.dat");
    fs::write(&lp_bin, &blob).unwrap();

    // Locked / inventory-only
    let mut locked_sink = CollectingSink::default();
    recover_input(
        &make_input("lp-locked", lp_bin.clone(), "/case/lastpass_vault.dat", vec![]),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut locked_sink,
    )
    .unwrap();
    assert_eq!(locked_sink.artifacts[0].attributes.vault_type, "lastpass");
    assert_eq!(locked_sink.artifacts[0].attributes.decryption_status, "locked");
    assert_eq!(locked_sink.artifacts[0].sensitivity, "private");
    assert!(locked_sink.artifacts[0].attributes.kdf_summary.contains("shared_folders=1"));

    // Correct password + email (case-insensitive normalization!)
    let cfg = RecoveryConfig::from_json(&json!({
        "vaultPassword": "lp-master-pass!",
        "vaultEmail": "alice@example.com",
        "lastpassIterations": 500
    }))
    .unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("lp-ok", lp_bin.clone(), "/case/lastpass_vault.dat", vec![]),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 1);
    let e = &sink.artifacts[0];
    assert_eq!(e.sensitivity, "secret");
    assert_eq!(e.attributes.decryption_status, "decrypted");
    assert_eq!(e.attributes.title.as_deref(), Some("GitLab Production"));
    assert_eq!(e.attributes.group_or_folder.as_deref(), Some("Engineering"));
    assert_eq!(e.attributes.url.as_deref(), Some("https://gitlab.example.com"));
    assert_eq!(e.attributes.username.as_deref(), Some("dev-alice"));
    assert_eq!(
        e.attributes.password.as_ref().unwrap().as_str(),
        "lp-vault-secret-789!"
    );
    assert_eq!(
        e.attributes.totp_secret.as_ref().unwrap().as_str(),
        "JBSWY3DPEHPK3PXP"
    );
    assert_eq!(
        e.attributes.notes.as_ref().unwrap().as_str(),
        "Backup recovery codes stored offline"
    );
    assert_eq!(
        e.attributes.secret_fields,
        vec!["password", "totp_secret", "notes"]
    );

    // Base64-encoded LPAV blob
    let lp_b64 = dir.path().join("lpsession_cache.bin");
    fs::write(&lp_b64, BASE64.encode(&blob)).unwrap();
    let mut b64_sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("lp-b64", lp_b64, "/case/lpsession_cache.bin", vec![]),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut b64_sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    assert_eq!(
        b64_sink.artifacts[0].attributes.password.as_ref().unwrap().as_str(),
        "lp-vault-secret-789!"
    );

    // Wrong password -> fail closed cleanly without emitting garbage entries
    let wrong_cfg = RecoveryConfig::from_json(&json!({
        "vaultPassword": "WRONG-LP-PASSWORD-SENTINEL",
        "vaultEmail": "alice@example.com",
        "lastpassIterations": 500
    }))
    .unwrap();
    let mut wrong_sink = CollectingSink::default();
    let err = recover_input(
        &make_input("lp-wrong", lp_bin, "/case/lastpass_vault.dat", vec![]),
        &wrong_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut wrong_sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "AUTHENTICATION_FAILED");
    assert_eq!(wrong_sink.artifacts.len(), 1);
    assert_eq!(wrong_sink.artifacts[0].attributes.decryption_status, "wrong_password");
    let dumped = serde_json::to_string(&wrong_sink.artifacts[0]).unwrap();
    assert!(!dumped.contains("WRONG-LP-PASSWORD-SENTINEL"));
    assert!(!dumped.contains("lp-vault-secret-789!"));
}

// ---------------------------------------------------------------------------
// 3. Dashlane .dash tests
// ---------------------------------------------------------------------------

#[test]
fn dashlane_dash_hmac_verified_pbkdf2_and_argon2id() {
    let dir = TempDir::new().unwrap();

    // PBKDF2-HMAC-SHA256 .dash
    let dash_pbkdf2 = dir.path().join("backup.dash");
    fs::write(
        &dash_pbkdf2,
        build_synthetic_dashlane_dash("dash-master-pw", false, false),
    )
    .unwrap();

    // Locked
    let mut locked_sink = CollectingSink::default();
    recover_input(
        &make_input("dash-locked", dash_pbkdf2.clone(), "/case/backup.dash", vec![]),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut locked_sink,
    )
    .unwrap();
    assert_eq!(locked_sink.artifacts[0].attributes.vault_type, "dashlane");
    assert_eq!(locked_sink.artifacts[0].attributes.decryption_status, "locked");

    // Unlocked PBKDF2
    let cfg = RecoveryConfig::from_json(&json!({"vaultPassword": "dash-master-pw"})).unwrap();
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("dash-ok", dash_pbkdf2.clone(), "/case/backup.dash", vec![]),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let e = &sink.artifacts[0];
    assert_eq!(e.sensitivity, "secret");
    assert_eq!(e.attributes.title.as_deref(), Some("Corporate Email"));
    assert_eq!(e.attributes.url.as_deref(), Some("https://mail.example.org"));
    assert_eq!(e.attributes.username.as_deref(), Some("jdoe"));
    assert_eq!(e.attributes.email.as_deref(), Some("jdoe@example.org"));
    assert_eq!(
        e.attributes.password.as_ref().unwrap().as_str(),
        "dash-pbkdf2-secret-123!"
    );
    assert_eq!(
        e.attributes.totp_secret.as_ref().unwrap().as_str(),
        "MZXW6YTBOI======"
    );
    assert_eq!(e.attributes.notes.as_ref().unwrap().as_str(), "SSO enabled");

    // Tampered HMAC -> fail closed BEFORE decrypting!
    let dash_tampered = dir.path().join("tampered.dash");
    fs::write(
        &dash_tampered,
        build_synthetic_dashlane_dash("dash-master-pw", false, true),
    )
    .unwrap();
    let mut tampered_sink = CollectingSink::default();
    let err = recover_input(
        &make_input("dash-tampered", dash_tampered, "/case/tampered.dash", vec![]),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut tampered_sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "AUTHENTICATION_FAILED");
    assert_eq!(
        tampered_sink.artifacts[0].attributes.decryption_status,
        "wrong_password"
    );

    // Argon2id .dash
    let dash_a2 = dir.path().join("dashlane_export.json");
    fs::write(
        &dash_a2,
        build_synthetic_dashlane_dash("dash-a2-pw", true, false),
    )
    .unwrap();
    let a2_cfg = RecoveryConfig::from_json(&json!({"vaultPassword": "dash-a2-pw"})).unwrap();
    let mut a2_sink = CollectingSink::default();
    recover_input(
        &make_input("dash-a2", dash_a2, "/case/dashlane_export.json", vec![]),
        &a2_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut a2_sink,
    )
    .unwrap();
    assert_eq!(
        a2_sink.artifacts[0].attributes.password.as_ref().unwrap().as_str(),
        "dash-argon2-password-456"
    );
    assert!(a2_sink.artifacts[0].attributes.kdf_summary.contains("argon2id"));
}

// ---------------------------------------------------------------------------
// 4. Enpass vault.json + SQLCipher vault.enpassdb tests
// ---------------------------------------------------------------------------

#[test]
fn enpass_vault_json_and_sqlcipher_page_hmac_verification() {
    let dir = TempDir::new().unwrap();

    // Enpass vault.json
    let vault_json_path = dir.path().join("vault.json");
    let vault_json = json!({
        "vault_name": "Primary Enpass Vault",
        "vault_uuid": "12345678-1234-4321-8765-abcdef012345",
        "version": 6,
        "kdf_iter": 1000,
        "items": 37,
        "sync_provider": "icloud",
        "last_sync": 1700000000,
        "have_keyfile": 0
    });
    fs::write(&vault_json_path, serde_json::to_vec(&vault_json).unwrap()).unwrap();

    let mut meta_sink = CollectingSink::default();
    recover_input(
        &make_input(
            "enpass-json",
            vault_json_path.clone(),
            "/case/Enpass/vault.json",
            vec![],
        ),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut meta_sink,
    )
    .unwrap();
    assert_eq!(meta_sink.artifacts[0].attributes.vault_type, "enpass");
    assert_eq!(meta_sink.artifacts[0].attributes.decryption_status, "locked");
    assert_eq!(meta_sink.artifacts[0].sensitivity, "private");
    assert!(meta_sink.artifacts[0].attributes.kdf_summary.contains("items=37"));
    assert!(meta_sink.artifacts[0].attributes.kdf_summary.contains("sync=icloud"));

    // Enpass vault.enpassdb (1024-byte pages, SQLCipher standard header + Page 2 HMAC)
    let db_1024 = dir.path().join("vault.enpassdb");
    fs::write(
        &db_1024,
        build_synthetic_enpass_sqlcipher("enpass-master-pw!", 1000, 1024, false, false),
    )
    .unwrap();

    let cfg = RecoveryConfig::from_json(&json!({"vaultPassword": "enpass-master-pw!"})).unwrap();
    let mut db_sink = CollectingSink::default();
    let stats = recover_input(
        &make_input(
            "enpass-db-ok",
            db_1024.clone(),
            "/case/Enpass/vault.enpassdb",
            vec![vault_json_path.clone()],
        ),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut db_sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let art = &db_sink.artifacts[0];
    assert_eq!(art.attributes.vault_type, "enpass");
    assert_eq!(art.attributes.decryption_status, "decrypted");
    assert!(art.attributes.kdf_summary.contains("page_size=1024"));
    assert!(art.attributes.kdf_summary.contains("pages_verified=2"));
    assert!(art.attributes.kdf_summary.contains("sqlite_header=verified"));
    // Must never leak password or keys in output!
    let art_json = serde_json::to_string(art).unwrap();
    assert!(!art_json.contains("enpass-master-pw!"));

    // 4096-byte page SQLCipher with literal "SQLite format 3\0" magic in Page 1
    let db_4096 = dir.path().join("vault4096.enpassdb");
    fs::write(
        &db_4096,
        build_synthetic_enpass_sqlcipher("enpass-master-pw!", 1000, 4096, false, true),
    )
    .unwrap();
    let mut db4_sink = CollectingSink::default();
    recover_input(
        &make_input(
            "enpass-db-4096",
            db_4096,
            "/case/Enpass/vault.enpassdb",
            vec![vault_json_path.clone()],
        ),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut db4_sink,
    )
    .unwrap();
    assert_eq!(db4_sink.artifacts[0].attributes.decryption_status, "decrypted");
    assert!(db4_sink.artifacts[0].attributes.kdf_summary.contains("page_size=4096"));

    // Tampered Page 2 HMAC -> fails closed!
    let db_tampered = dir.path().join("tampered.enpassdb");
    fs::write(
        &db_tampered,
        build_synthetic_enpass_sqlcipher("enpass-master-pw!", 1000, 1024, true, false),
    )
    .unwrap();
    let mut tampered_sink = CollectingSink::default();
    let err = recover_input(
        &make_input(
            "enpass-tampered",
            db_tampered,
            "/case/Enpass/vault.enpassdb",
            vec![vault_json_path],
        ),
        &cfg,
        Arc::new(AtomicBool::new(false)),
        &mut tampered_sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "AUTHENTICATION_FAILED");
    assert_eq!(
        tampered_sink.artifacts[0].attributes.decryption_status,
        "wrong_password"
    );
}

// ---------------------------------------------------------------------------
// 5. Security hygiene: symlink rejection & cancellation
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_handles_cancellation() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let target = dir.path().join("real.kdb");
    fs::write(
        &target,
        build_synthetic_kdb1("pw", None, false, 16, false),
    )
    .unwrap();
    let link = dir.path().join("symlink.kdb");
    symlink(&target, &link).unwrap();

    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input("sym-1", link, "/case/symlink.kdb", vec![]),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "UNSUPPORTED_INPUT");
    assert!(sink.artifacts.is_empty());

    // Pre-cancelled flag aborts cleanly before reading
    let cancelled = Arc::new(AtomicBool::new(true));
    let err = recover_input(
        &make_input("cancel-1", target, "/case/real.kdb", vec![]),
        &RecoveryConfig::default(),
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "CANCELLED");
}

// ---------------------------------------------------------------------------
// 6. Full martyrdom.plugin/v1 JSONL subprocess protocol test
// ---------------------------------------------------------------------------

fn binary_path() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_martyrdom-password-managers-tier2-recovery"))
}

#[test]
fn protocol_subprocess_roundtrip_all_formats_and_zero_secret_leak() {
    let dir = TempDir::new().unwrap();
    let shared_pw = "SUBPROCESS-SENTINEL-PW-7741!";

    let kdb_path = dir.path().join("vault.kdb");
    fs::write(
        &kdb_path,
        build_synthetic_kdb1(shared_pw, None, false, 32, false),
    )
    .unwrap();

    let lp_path = dir.path().join("lastpass_export.dat");
    fs::write(
        &lp_path,
        build_synthetic_lastpass_lpav(shared_pw, "user@example.com", 200),
    )
    .unwrap();

    let dash_path = dir.path().join("archive.dash");
    fs::write(
        &dash_path,
        build_synthetic_dashlane_dash(shared_pw, false, false),
    )
    .unwrap();

    let enpass_json = dir.path().join("vault.json");
    fs::write(
        &enpass_json,
        serde_json::to_vec(&json!({
            "vault_name": "Subprocess Enpass",
            "vault_uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "version": 6,
            "kdf_iter": 500,
            "items": 5
        }))
        .unwrap(),
    )
    .unwrap();

    let enpass_db = dir.path().join("vault.enpassdb");
    fs::write(
        &enpass_db,
        build_synthetic_enpass_sqlcipher(shared_pw, 500, 1024, false, false),
    )
    .unwrap();

    // Also include a tampered Dashlane vault to confirm recoverable error continues cleanly
    let bad_dash = dir.path().join("bad.dash");
    fs::write(
        &bad_dash,
        build_synthetic_dashlane_dash(shared_pw, false, true),
    )
    .unwrap();

    let mut child = Command::new(binary_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let frames = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-tier2-001",
            "config": {
                "vaultPassword": shared_pw,
                "vaultEmail": "user@example.com",
                "lastpassIterations": 200
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-kdb",
            "staged_path": kdb_path,
            "metadata": { "source_path": "/evidence/vault.kdb" }
        }),
        json!({
            "type": "input",
            "input_id": "in-lp",
            "staged_path": lp_path,
            "metadata": { "source_path": "/evidence/lastpass_export.dat" }
        }),
        json!({
            "type": "input",
            "input_id": "in-bad-dash",
            "staged_path": bad_dash,
            "metadata": { "source_path": "/evidence/bad.dash" }
        }),
        json!({
            "type": "input",
            "input_id": "in-dash",
            "staged_path": dash_path,
            "metadata": { "source_path": "/evidence/archive.dash" }
        }),
        json!({
            "type": "input",
            "input_id": "in-enpass",
            "staged_path": enpass_db,
            "companions": [enpass_json],
            "metadata": { "source_path": "/evidence/Enpass/vault.enpassdb" }
        }),
        json!({ "type": "finish" }),
    ];

    for frame in frames {
        writeln!(stdin, "{}", serde_json::to_string(&frame).unwrap()).unwrap();
    }
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr_str.contains(shared_pw));

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<Value> = stdout_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(lines[0]["type"], "ready");
    assert_eq!(lines[0]["capabilities"]["authenticated_vault_decryption"], true);
    assert_eq!(lines[0]["capabilities"]["persistent_key_material"], false);

    // Collect artifacts by input_id
    let artifacts: Vec<&Value> = lines.iter().filter(|v| v["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 5);

    let find_art = |id: &str| {
        artifacts
            .iter()
            .find(|a| a["input_id"] == id)
            .unwrap()["artifact"]
            .clone()
    };

    assert_eq!(find_art("in-kdb")["attributes"]["vault_type"], "keepass_kdb1");
    assert_eq!(find_art("in-kdb")["attributes"]["decryption_status"], "decrypted");
    assert_eq!(find_art("in-lp")["attributes"]["vault_type"], "lastpass");
    assert_eq!(find_art("in-lp")["attributes"]["decryption_status"], "decrypted");
    assert_eq!(find_art("in-bad-dash")["attributes"]["decryption_status"], "wrong_password");
    assert_eq!(find_art("in-dash")["attributes"]["vault_type"], "dashlane");
    assert_eq!(find_art("in-dash")["attributes"]["decryption_status"], "decrypted");
    assert_eq!(find_art("in-enpass")["attributes"]["vault_type"], "enpass");
    assert_eq!(find_art("in-enpass")["attributes"]["decryption_status"], "decrypted");

    // Verify error frame for tampered dashlane does NOT leak master password
    let err_frames: Vec<&Value> = lines.iter().filter(|v| v["type"] == "error").collect();
    assert_eq!(err_frames.len(), 1);
    assert_eq!(err_frames[0]["input_id"], "in-bad-dash");
    assert_eq!(err_frames[0]["code"], "AUTHENTICATION_FAILED");
    assert_eq!(err_frames[0]["recoverable"], true);
    assert!(!serde_json::to_string(err_frames[0]).unwrap().contains(shared_pw));

    // Verify all 5 inputs completed
    let complete_count = lines.iter().filter(|v| v["type"] == "complete").count();
    assert_eq!(complete_count, 5);
}

#[test]
fn protocol_subprocess_cancel_stops_cleanly() {
    let mut child = Command::new(binary_path())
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
            "run_id": "run-cancel-001",
            "config": {}
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({ "type": "cancel" })).unwrap();
    drop(stdin);

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<Value> = stdout_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["type"], "ready");
    assert_eq!(lines[1]["type"], "error");
    assert_eq!(lines[1]["code"], "CANCELLED");
}

#[test]
fn work_factor_bounds_and_extra_container_variants() {
    let dir = TempDir::new().unwrap();

    // 1. KeePass 1.x excessive transform_rounds (> 10_000_000) rejected before KDF
    let mut kdb_huge = build_synthetic_kdb1("pw", None, false, 16, false);
    kdb_huge[120..124].copy_from_slice(&10_000_001u32.to_le_bytes());
    let kdb_huge_path = dir.path().join("huge.kdb");
    fs::write(&kdb_huge_path, &kdb_huge).unwrap();
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &make_input("wf-kdb", kdb_huge_path, "/case/huge.kdb", vec![]),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "WORK_FACTOR_LIMIT");

    // 2. LastPass JSON session wrapper (lpsession*) + base64 '!b64iv|b64ct' field
    let blob = build_synthetic_lastpass_lpav("session-pw", "bob@example.org", 100);
    let lpsession = dir.path().join("lpsession_01.json");
    fs::write(
        &lpsession,
        serde_json::to_vec(&json!({
            "email": "bob@example.org",
            "iterations": 100,
            "blob": BASE64.encode(&blob)
        }))
        .unwrap(),
    )
    .unwrap();
    let lp_cfg = RecoveryConfig::from_json(&json!({"vaultPassword": "session-pw"})).unwrap();
    let mut lp_sink = CollectingSink::default();
    let stats = recover_input(
        &make_input("lp-sess", lpsession, "/case/lpsession_01.json", vec![]),
        &lp_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut lp_sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    assert_eq!(lp_sink.artifacts[0].attributes.email.as_deref(), Some("bob@example.org"));

    // 3. Dashlane excessive PBKDF2 iterations (> 2_000_000) rejected
    let dash_huge = dir.path().join("huge.dash");
    fs::write(
        &dash_huge,
        serde_json::to_vec(&json!({
            "format": "dash",
            "encryption": {
                "kdf": "pbkdf2-sha256",
                "iterations": 2_000_001,
                "salt": BASE64.encode([1u8; 16]),
                "iv": BASE64.encode([2u8; 16]),
                "hmac": BASE64.encode([3u8; 32])
            },
            "data": BASE64.encode([4u8; 16])
        }))
        .unwrap(),
    )
    .unwrap();
    let err = recover_input(
        &make_input("wf-dash", dash_huge, "/case/huge.dash", vec![]),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "WORK_FACTOR_LIMIT");

    // 4. Enpass vault.json excessive kdf_iter (> 1_000_000) rejected
    let enpass_huge = dir.path().join("vault.json");
    fs::write(
        &enpass_huge,
        serde_json::to_vec(&json!({
            "vault_uuid": "11111111-2222-3333-4444-555555555555",
            "kdf_iter": 1_000_001
        }))
        .unwrap(),
    )
    .unwrap();
    let err = recover_input(
        &make_input("wf-enpass", enpass_huge, "/case/Enpass/vault.json", vec![]),
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "WORK_FACTOR_LIMIT");

    // 5. Enpass vault.enpassdb default 100,000 rounds PBKDF2-HMAC-SHA512 WITHOUT companion vault.json
    let enpass_default_db = dir.path().join("default.enpassdb");
    fs::write(
        &enpass_default_db,
        build_synthetic_enpass_sqlcipher("enpass-default-100k", 100_000, 1024, false, false),
    )
    .unwrap();
    let enpass_cfg =
        RecoveryConfig::from_json(&json!({"vaultPassword": "enpass-default-100k"})).unwrap();
    let mut enpass_sink = CollectingSink::default();
    let stats = recover_input(
        &make_input(
            "enpass-100k",
            enpass_default_db,
            "/case/Enpass/vault.enpassdb",
            vec![],
        ),
        &enpass_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut enpass_sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    assert_eq!(enpass_sink.artifacts[0].attributes.decryption_status, "decrypted");
    assert!(
        enpass_sink.artifacts[0]
            .attributes
            .kdf_summary
            .contains("iterations=100000")
    );
}
