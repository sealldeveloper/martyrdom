use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};

use aes::{Aes128, Aes256};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use flate2::{
    Compression,
    write::{GzEncoder, ZlibEncoder},
};
use martyrdom_desktop_crypto_wallet_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    crypto::{
        aes_128_ctr_apply, evp_bytes_to_key_sha512, hmac_sha256, keccak256, keccak256_two,
        pbkdf2_hmac_sha256, scrypt, secp256k1_ecdh_compressed, secp256k1_pubkey_from_privkey,
        sha256d,
    },
    recover_input,
};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256, Sha512};
use tempfile::TempDir;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;

fn encrypt_aes256_cbc_pkcs7(key: &[u8; 32], iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; pt.len() + 16];
    buf[..pt.len()].copy_from_slice(pt);
    let ct_len = Aes256CbcEnc::new(key.into(), iv.into())
        .encrypt_padded_mut::<Pkcs7>(&mut buf, pt.len())
        .unwrap()
        .len();
    buf.truncate(ct_len);
    buf
}

fn encrypt_aes128_cbc_pkcs7(key: &[u8; 16], iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; pt.len() + 16];
    buf[..pt.len()].copy_from_slice(pt);
    let ct_len = Aes128CbcEnc::new(key.into(), iv.into())
        .encrypt_padded_mut::<Pkcs7>(&mut buf, pt.len())
        .unwrap()
        .len();
    buf.truncate(ct_len);
    buf
}

fn build_eth_keystore_v3_scrypt(
    password: &str,
    priv_key: &[u8; 32],
    n: usize,
    r: usize,
    p: usize,
) -> Value {
    let salt = [0x11u8; 32];
    let iv = [0x22u8; 16];
    let mut dk = [0u8; 32];
    scrypt(password.as_bytes(), &salt, n, r, p, &mut dk, None).unwrap();

    let aes_key: [u8; 16] = dk[0..16].try_into().unwrap();
    let ciphertext = aes_128_ctr_apply(&aes_key, &iv, priv_key);
    let mac = keccak256_two(&dk[16..32], &ciphertext);

    json!({
        "version": 3,
        "id": "b7c9c210-1234-4a5b-8c9d-0123456789ab",
        "address": "008aeeda4d805471df9b2a5b0f38a0c3bcba786b",
        "crypto": {
            "cipher": "aes-128-ctr",
            "ciphertext": hex::encode(&*ciphertext),
            "cipherparams": { "iv": hex::encode(iv) },
            "kdf": "scrypt",
            "kdfparams": {
                "dklen": 32,
                "n": n,
                "r": r,
                "p": p,
                "salt": hex::encode(salt)
            },
            "mac": hex::encode(mac)
        }
    })
}

fn build_eth_keystore_v3_pbkdf2(password: &str, priv_key: &[u8; 32], c: u32) -> Value {
    let salt = [0x33u8; 32];
    let iv = [0x44u8; 16];
    let mut dk = [0u8; 32];
    pbkdf2_hmac_sha256(password.as_bytes(), &salt, c, &mut dk, None).unwrap();

    let aes_key: [u8; 16] = dk[0..16].try_into().unwrap();
    let ciphertext = aes_128_ctr_apply(&aes_key, &iv, priv_key);
    let mac = keccak256_two(&dk[16..32], &ciphertext);

    // Intentionally use uppercase "Crypto" key (MyEtherWallet / legacy Geth style)
    json!({
        "version": 3,
        "id": "e1f2a3b4-5678-4def-9012-abcdef012345",
        "address": "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01",
        "Crypto": {
            "cipher": "aes-128-ctr",
            "ciphertext": hex::encode(&*ciphertext),
            "cipherparams": { "iv": hex::encode(iv) },
            "kdf": "pbkdf2",
            "kdfparams": {
                "dklen": 32,
                "c": c,
                "prf": "hmac-sha256",
                "salt": hex::encode(salt)
            },
            "mac": hex::encode(mac)
        }
    })
}

fn build_electrum_field_encrypted_json(password: &str, seed: &str, xprv: &str) -> Value {
    let key = sha256d(password.as_bytes());
    let iv_seed = [0x51u8; 16];
    let iv_xprv = [0x52u8; 16];
    let mut seed_blob = iv_seed.to_vec();
    seed_blob.extend_from_slice(&encrypt_aes256_cbc_pkcs7(&key, &iv_seed, seed.as_bytes()));
    let mut xprv_blob = iv_xprv.to_vec();
    xprv_blob.extend_from_slice(&encrypt_aes256_cbc_pkcs7(&key, &iv_xprv, xprv.as_bytes()));

    json!({
        "wallet_type": "standard",
        "seed_version": 18,
        "use_encryption": true,
        "keystore": {
            "type": "bip32",
            "pw_hash_version": 2,
            "xpub": "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs",
            "xprv": STANDARD.encode(xprv_blob),
            "seed": STANDARD.encode(seed_blob)
        },
        "addresses": {
            "receiving": ["bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"],
            "change": ["bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"]
        },
        "labels": {
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu": "Cold storage deposit"
        }
    })
}

fn build_electrum_bie1_wallet(password: &str, inner_json: &Value, compress_zlib: bool) -> String {
    let recipient_priv = sha256d(password.as_bytes());
    let recipient_pub = secp256k1_pubkey_from_privkey(&recipient_priv).unwrap();

    // Deterministic synthetic ephemeral scalar
    let eph_priv = sha256d(b"synthetic-ephemeral-nonce-key-1");
    let eph_pub = secp256k1_pubkey_from_privkey(&eph_priv).unwrap();
    let shared = secp256k1_ecdh_compressed(&eph_priv, &recipient_pub).unwrap();

    let derived = Sha512::digest(&*shared);
    let iv: [u8; 16] = derived[0..16].try_into().unwrap();
    let key_e: [u8; 16] = derived[16..32].try_into().unwrap();
    let key_m: [u8; 32] = derived[32..64].try_into().unwrap();

    let raw_json = serde_json::to_vec(inner_json).unwrap();
    let payload = if compress_zlib {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw_json).unwrap();
        enc.finish().unwrap()
    } else {
        raw_json
    };

    let ciphertext = encrypt_aes128_cbc_pkcs7(&key_e, &iv, &payload);
    let mut envelope = Vec::new();
    envelope.extend_from_slice(b"BIE1");
    envelope.extend_from_slice(&*eph_pub);
    envelope.extend_from_slice(&ciphertext);
    let mac = hmac_sha256(&key_m, &envelope);
    envelope.extend_from_slice(&*mac);
    STANDARD.encode(envelope)
}

fn build_exodus_seco(
    password: &str,
    app_name: &str,
    app_version: &str,
    payload_json: &Value,
    gzip_payload: bool,
) -> Vec<u8> {
    let salt = [0x77u8; 32];
    let n = 1024usize;
    let r = 8usize;
    let p = 1usize;

    let mut kek = [0u8; 32];
    scrypt(password.as_bytes(), &salt, n, r, p, &mut kek, None).unwrap();

    let blob_key = [0x88u8; 32];
    let blob_key_iv = [0x91u8; 12];
    let blob_iv = [0x92u8; 12];

    let kek_cipher = Aes256Gcm::new_from_slice(&kek).unwrap();
    let wrapped_with_tag = kek_cipher
        .encrypt(Nonce::from_slice(&blob_key_iv), blob_key.as_slice())
        .unwrap();
    let (wrapped_blob_key, blob_key_tag) = wrapped_with_tag.split_at(32);

    let raw_json = serde_json::to_vec(payload_json).unwrap();
    let inner_bytes = if gzip_payload {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&raw_json).unwrap();
        gz.finish().unwrap()
    } else {
        raw_json
    };

    let blob_cipher = Aes256Gcm::new_from_slice(&blob_key).unwrap();
    let enc_with_tag = blob_cipher
        .encrypt(Nonce::from_slice(&blob_iv), inner_bytes.as_slice())
        .unwrap();
    let (enc_payload, blob_tag) = enc_with_tag.split_at(enc_with_tag.len() - 16);

    // Header (224 bytes)
    let mut header = vec![0u8; 224];
    header[0..4].copy_from_slice(b"SECO");
    header[4..8].copy_from_slice(&0u32.to_be_bytes());
    let mut cur = 8usize;
    // Empty versionTag (length 0), then appName, then appVersion
    header[cur..cur + 4].copy_from_slice(&0u32.to_be_bytes());
    cur += 4;
    header[cur..cur + 4].copy_from_slice(&(app_name.len() as u32).to_be_bytes());
    cur += 4;
    header[cur..cur + app_name.len()].copy_from_slice(app_name.as_bytes());
    cur += app_name.len();
    header[cur..cur + 4].copy_from_slice(&(app_version.len() as u32).to_be_bytes());
    cur += 4;
    header[cur..cur + app_version.len()].copy_from_slice(app_version.as_bytes());

    // Metadata (256 bytes)
    let mut meta = vec![0u8; 256];
    meta[0..32].copy_from_slice(&salt);
    meta[32..36].copy_from_slice(&(n as u32).to_be_bytes());
    meta[36..40].copy_from_slice(&(r as u32).to_be_bytes());
    meta[40..44].copy_from_slice(&(p as u32).to_be_bytes());
    meta[44..44 + 11].copy_from_slice(b"aes-256-gcm");
    meta[76..88].copy_from_slice(&blob_key_iv);
    meta[88..104].copy_from_slice(blob_key_tag);
    meta[104..136].copy_from_slice(wrapped_blob_key);
    meta[136..148].copy_from_slice(&blob_iv);
    meta[148..164].copy_from_slice(blob_tag);

    let mut body = Vec::new();
    body.extend_from_slice(&meta);
    body.extend_from_slice(&(enc_payload.len() as u32).to_be_bytes());
    body.extend_from_slice(enc_payload);

    let checksum = Sha256::digest(&body);

    let mut out = Vec::with_capacity(224 + 32 + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&checksum);
    out.extend_from_slice(&body);
    out
}

fn push_compact_bytes(out: &mut Vec<u8>, data: &[u8]) {
    assert!(data.len() < 0xfd);
    out.push(data.len() as u8);
    out.extend_from_slice(data);
}

fn build_bitcoin_kv_records(
    password: &str,
    master_key: &[u8; 32],
    iterations: u32,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let salt = [0xau8, 0xbu8, 0xcu8, 0xdu8, 0x1u8, 0x2u8, 0x3u8, 0x4u8];
    let (aes_key, iv) =
        evp_bytes_to_key_sha512(password.as_bytes(), &salt, iterations, None).unwrap();
    let enc_mkey = encrypt_aes256_cbc_pkcs7(&aes_key, &iv, master_key);

    let mut mkey_k = Vec::new();
    push_compact_bytes(&mut mkey_k, b"mkey");
    mkey_k.extend_from_slice(&1u32.to_le_bytes());

    let mut mkey_v = Vec::new();
    push_compact_bytes(&mut mkey_v, &enc_mkey);
    push_compact_bytes(&mut mkey_v, &salt);
    mkey_v.extend_from_slice(&0u32.to_le_bytes()); // derivation_method = 0 (SHA-512)
    mkey_v.extend_from_slice(&iterations.to_le_bytes());
    mkey_v.push(0); // empty vchOtherDerivationParameters

    // Two encrypted ckey records verified with master_key
    let mut records = vec![(mkey_k, mkey_v)];
    for idx in 1u8..=2u8 {
        let mut pubkey = [0x02u8; 33];
        pubkey[32] = idx;
        let priv_secret = [idx.wrapping_mul(0x31); 32];
        let hash = sha256d(&pubkey);
        let ckey_iv: [u8; 16] = hash[0..16].try_into().unwrap();
        let enc_priv = encrypt_aes256_cbc_pkcs7(master_key, &ckey_iv, &priv_secret);

        let mut ck_k = Vec::new();
        push_compact_bytes(&mut ck_k, b"ckey");
        push_compact_bytes(&mut ck_k, &pubkey);
        let mut ck_v = Vec::new();
        push_compact_bytes(&mut ck_v, &enc_priv);
        records.push((ck_k, ck_v));
    }

    // Address `name` record
    let mut name_k = Vec::new();
    push_compact_bytes(&mut name_k, b"name");
    push_compact_bytes(&mut name_k, b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    let mut name_v = Vec::new();
    push_compact_bytes(&mut name_v, b"Main receiving");
    records.push((name_k, name_v));

    // `minversion` record
    let mut minver_k = Vec::new();
    push_compact_bytes(&mut minver_k, b"minversion");
    records.push((minver_k, 169_900u32.to_le_bytes().to_vec()));

    // `walletdescriptor` record containing an xpub
    let mut desc_k = Vec::new();
    push_compact_bytes(&mut desc_k, b"walletdescriptor");
    desc_k.extend_from_slice(&[0x42u8; 32]);
    let desc_str = "wpkh([d34db33f/84h/0h/0h]xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz/0/*)#abcd1234";
    let mut desc_v = Vec::new();
    push_compact_bytes(&mut desc_v, desc_str.as_bytes());
    records.push((desc_k, desc_v));

    records
}

fn build_bitcoin_sqlite_wallet(
    path: &Path,
    password: &str,
    master_key: &[u8; 32],
    iterations: u32,
    use_wal: bool,
) {
    let conn = Connection::open(path).unwrap();
    if use_wal {
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    }
    conn.execute(
        "CREATE TABLE main (key BLOB PRIMARY KEY, value BLOB)",
        [],
    )
    .unwrap();
    for (k, v) in build_bitcoin_kv_records(password, master_key, iterations) {
        conn.execute("INSERT INTO main (key, value) VALUES (?1, ?2)", (k, v))
            .unwrap();
    }
}

fn build_bitcoin_bdb_wallet(
    password: &str,
    master_key: &[u8; 32],
    iterations: u32,
) -> Vec<u8> {
    const PAGE_SIZE: usize = 4096;
    let mut page0 = vec![0u8; PAGE_SIZE];
    // Little-endian BDB B-tree meta page
    page0[12..16].copy_from_slice(&0x0005_3162u32.to_le_bytes());
    page0[16..20].copy_from_slice(&9u32.to_le_bytes()); // BDB version 9
    page0[20..24].copy_from_slice(&(PAGE_SIZE as u32).to_le_bytes());
    page0[25] = 9; // P_BTREEMETA

    let mut page1 = vec![0u8; PAGE_SIZE];
    page1[8..12].copy_from_slice(&1u32.to_le_bytes()); // pgno = 1
    page1[24] = 1; // leaf level
    page1[25] = 5; // P_LBTREE

    let records = build_bitcoin_kv_records(password, master_key, iterations);
    // Include one extra deleted (B_DELETE) pair to verify it is ignored
    let mut items: Vec<(Vec<u8>, Vec<u8>, bool)> = records
        .into_iter()
        .map(|(k, v)| (k, v, false))
        .collect();
    let mut del_k = Vec::new();
    push_compact_bytes(&mut del_k, b"name");
    push_compact_bytes(&mut del_k, b"1DeletedAddressShouldNotAppear");
    items.push((del_k, vec![0], true));

    let total_entries = (items.len() * 2) as u16;
    page1[20..22].copy_from_slice(&total_entries.to_le_bytes());

    let mut data_cursor = PAGE_SIZE;
    let mut inp_idx = 0usize;
    for (k, v, deleted) in items {
        for blob in [k, v] {
            let item_len = 3 + blob.len();
            data_cursor -= item_len;
            page1[data_cursor..data_cursor + 2]
                .copy_from_slice(&(blob.len() as u16).to_le_bytes());
            page1[data_cursor + 2] = if deleted { 0x81 } else { 0x01 };
            page1[data_cursor + 3..data_cursor + 3 + blob.len()].copy_from_slice(&blob);

            let inp_pos = 26 + inp_idx * 2;
            page1[inp_pos..inp_pos + 2].copy_from_slice(&(data_cursor as u16).to_le_bytes());
            inp_idx += 1;
        }
    }
    page1[22..24].copy_from_slice(&(data_cursor as u16).to_le_bytes());

    let mut file = Vec::with_capacity(PAGE_SIZE * 2);
    file.extend_from_slice(&page0);
    file.extend_from_slice(&page1);
    file
}

fn make_input(id: &str, path: &Path, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path: path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn ethereum_keccak256_vector_and_keystore_v3_scrypt_and_pbkdf2_roundtrip() {
    // Verify official pre-NIST Ethereum Keccak-256 empty string vector
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );

    let dir = TempDir::new().unwrap();
    let priv_key: [u8; 32] = [
        0x4c, 0x08, 0x83, 0xa6, 0x91, 0x02, 0x93, 0x7d, 0x62, 0x31, 0x47, 0x1b, 0x5d, 0xbb, 0x62,
        0x04, 0xfe, 0x51, 0x29, 0x61, 0x70, 0x82, 0x79, 0x2a, 0xe4, 0x68, 0xd0, 0x1a, 0x3f, 0x36,
        0x23, 0x18,
    ];
    let priv_hex = hex::encode(priv_key);
    let pw = "EthVaultPassphrase!42";

    // 1. Scrypt keystore
    let scrypt_path = dir.path().join("UTC--2025-01-01T00-00-00.0Z--008aeeda4d805471df9b2a5b0f38a0c3bcba786b");
    let scrypt_json = build_eth_keystore_v3_scrypt(pw, &priv_key, 1024, 8, 1);
    fs::write(&scrypt_path, serde_json::to_vec_pretty(&scrypt_json).unwrap()).unwrap();

    // Locked inventory (no password)
    let input = make_input("eth-1", &scrypt_path, "/home/alice/.ethereum/keystore/UTC--1");
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 0);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "crypto.wallet_vault");
    assert_eq!(art.category, "credential-access");
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["wallet_app"], "Ethereum Keystore V3");
    assert_eq!(art.attributes["decryption_status"], "locked");
    assert_eq!(
        art.attributes["addresses"],
        json!(["0x008aeeda4d805471df9b2a5b0f38a0c3bcba786b"])
    );
    assert_eq!(art.attributes["secret_fields"], json!([]));
    assert!(!art.attributes.contains_key("private_key"));

    // Correct password decryption
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input,
        &RecoveryConfig::default().with_password(pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "secret");
    assert_eq!(art.attributes["decryption_status"], "decrypted");
    assert_eq!(art.attributes["private_key"], priv_hex);
    assert_eq!(art.attributes["secret_fields"], json!(["private_key"]));

    // Wrong password MAC rejection + zero secret leak
    let wrong_pw = "WrongEthPassphrase!999";
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input,
        &RecoveryConfig::default().with_password(wrong_pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 0);
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "MAC_VERIFICATION_FAILED");
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["decryption_status"], "wrong_password");
    assert_eq!(art.attributes["secret_fields"], json!([]));
    let serialized = serde_json::to_string(&art).unwrap();
    assert!(!serialized.contains(wrong_pw));
    assert!(!serialized.contains(&priv_hex));

    // 2. PBKDF2 keystore with uppercase "Crypto"
    let pbkdf2_path = dir.path().join("UTC--2025-02-02.json");
    let pbkdf2_json = build_eth_keystore_v3_pbkdf2(pw, &priv_key, 2048);
    fs::write(&pbkdf2_path, serde_json::to_vec(&pbkdf2_json).unwrap()).unwrap();
    let pbkdf2_input = make_input("eth-2", &pbkdf2_path, "/keystore/UTC--2025-02-02.json");
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &pbkdf2_input,
        &RecoveryConfig::default().with_password(pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    assert_eq!(sink.artifacts[0].attributes["private_key"], priv_hex);
    assert_eq!(
        sink.artifacts[0].attributes["kdf_summary"],
        "pbkdf2-hmac-sha256(c=2048,dklen=32)"
    );
}

#[test]
fn electrum_plaintext_field_encrypted_and_bie1_roundtrip() {
    let dir = TempDir::new().unwrap();
    let seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let xprv = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
    let pw = "ElectrumSecretPass#7";

    // 1. Plaintext JSON wallet
    let plain_path = dir.path().join("default_wallet");
    let plain_json = json!({
        "wallet_type": "standard",
        "seed_version": 18,
        "use_encryption": false,
        "keystore": {
            "type": "bip32",
            "xpub": "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs",
            "xprv": xprv,
            "seed": seed
        },
        "addresses": {
            "receiving": ["bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"]
        },
        "labels": {
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu": "Salary"
        }
    });
    fs::write(&plain_path, serde_json::to_vec(&plain_json).unwrap()).unwrap();
    let plain_input = make_input("el-plain", &plain_path, "/home/bob/.electrum/wallets/default_wallet");
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &plain_input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "secret");
    assert_eq!(art.attributes["wallet_app"], "Electrum");
    assert_eq!(art.attributes["decryption_status"], "plaintext");
    assert_eq!(art.attributes["seed_phrase"], seed);
    assert_eq!(art.attributes["private_key"], xprv);
    assert_eq!(
        art.attributes["secret_fields"],
        json!(["seed_phrase", "private_key"])
    );
    assert_eq!(
        art.attributes["labels"]["bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"],
        "Salary"
    );

    // 2. Field-encrypted JSON wallet (AES-256-CBC)
    let enc_path = dir.path().join("enc_wallet");
    let enc_json = build_electrum_field_encrypted_json(pw, seed, xprv);
    fs::write(&enc_path, serde_json::to_vec(&enc_json).unwrap()).unwrap();
    let enc_input = make_input("el-enc", &enc_path, "/home/bob/.electrum/wallets/enc_wallet");

    // Locked without password
    let mut sink = CollectingSink::default();
    recover_input(
        &enc_input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "private");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "locked");
    assert_eq!(sink.artifacts[0].attributes["xpubs"].as_array().unwrap().len(), 1);

    // Decrypted with password
    let mut sink = CollectingSink::default();
    recover_input(
        &enc_input,
        &RecoveryConfig::default().with_password(pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "secret");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "decrypted");
    assert_eq!(sink.artifacts[0].attributes["seed_phrase"], seed);
    assert_eq!(sink.artifacts[0].attributes["private_key"], xprv);

    // Wrong password fails closed
    let bad_pw = "TotallyWrongElectrumPass!";
    let mut sink = CollectingSink::default();
    recover_input(
        &enc_input,
        &RecoveryConfig::default().with_password(bad_pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "private");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "wrong_password");
    let serialized = serde_json::to_string(&sink.artifacts[0]).unwrap();
    assert!(!serialized.contains(bad_pw));
    assert!(!serialized.contains(seed));

    // 3. Whole-file Base64 BIE1 ECIES encrypted wallet (with zlib compression!)
    let bie1_path = dir.path().join("bie1_wallet");
    let bie1_b64 = build_electrum_bie1_wallet(pw, &plain_json, true);
    fs::write(&bie1_path, bie1_b64.as_bytes()).unwrap();
    let bie1_input = make_input("el-bie1", &bie1_path, "/Users/bob/Electrum/wallets/bie1_wallet");

    // Locked inventory
    let mut sink = CollectingSink::default();
    recover_input(
        &bie1_input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "locked");
    assert_eq!(sink.artifacts[0].attributes["envelope_format"], "BIE1");

    // Authenticated BIE1 decrypt
    let mut sink = CollectingSink::default();
    recover_input(
        &bie1_input,
        &RecoveryConfig::default().with_password(pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "secret");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "decrypted");
    assert_eq!(sink.artifacts[0].attributes["seed_phrase"], seed);
    assert_eq!(sink.artifacts[0].attributes["private_key"], xprv);

    // Wrong password BIE1 HMAC failure
    let mut sink = CollectingSink::default();
    recover_input(
        &bie1_input,
        &RecoveryConfig::default().with_password(bad_pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "private");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "wrong_password");
    assert_eq!(sink.warnings[0].code, "MAC_VERIFICATION_FAILED");
}

#[test]
fn exodus_seco_full_roundtrip_gzip_and_wrong_password() {
    let dir = TempDir::new().unwrap();
    let pw = "ExodusVaultPass#2025";
    let mnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
    let entropy = "ffffffffffffffffffffffffffffffff";
    let payload = json!({
        "walletId": "exodus-wallet-001",
        "mnemonic": mnemonic,
        "entropy": entropy
    });

    let seco_bytes = build_exodus_seco(pw, "Exodus", "24.12.0", &payload, true);
    let seco_path = dir.path().join("seed.seco");
    fs::write(&seco_path, &seco_bytes).unwrap();

    let input = make_input(
        "exodus-1",
        &seco_path,
        "/Users/carol/AppData/Roaming/Exodus/exodus.wallet/seed.seco",
    );

    // Without password -> locked inventory
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 0);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["wallet_app"], "Exodus");
    assert_eq!(art.attributes["decryption_status"], "locked");
    assert_eq!(art.attributes["app_name"], "Exodus");
    assert_eq!(art.attributes["app_version"], "24.12.0");
    assert_eq!(
        art.attributes["kdf_summary"],
        "scrypt(N=1024,r=8,p=1)+aes-256-gcm"
    );

    // With correct password -> scrypt + dual AES-256-GCM + gunzip + JSON extract
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input,
        &RecoveryConfig::default().with_password(pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "secret");
    assert_eq!(art.attributes["decryption_status"], "decrypted");
    assert_eq!(art.attributes["wallet_id"], "exodus-wallet-001");
    assert_eq!(art.attributes["seed_phrase"], mnemonic);
    assert_eq!(art.attributes["entropy"], entropy);
    assert_eq!(
        art.attributes["secret_fields"],
        json!(["seed_phrase", "entropy"])
    );

    // With wrong password -> AES-256-GCM authentication failure, zero leak
    let wrong_pw = "WrongExodusPass!99";
    let mut sink = CollectingSink::default();
    recover_input(
        &input,
        &RecoveryConfig::default().with_password(wrong_pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "private");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "wrong_password");
    assert_eq!(sink.warnings[0].code, "AEAD_AUTH_FAILED");
    let serialized = serde_json::to_string(&sink.artifacts[0]).unwrap();
    assert!(!serialized.contains(wrong_pw));
    assert!(!serialized.contains(mnemonic));
    assert!(!serialized.contains(entropy));
}

#[test]
fn bitcoin_core_sqlite_descriptor_and_bdb_roundtrip() {
    let dir = TempDir::new().unwrap();
    let pw = "BitcoinCoreMasterPass#88";
    let master_key: [u8; 32] = [0xab; 32];
    let master_key_hex = hex::encode(master_key);

    // 1. SQLite descriptor wallet.dat (with WAL mode!)
    let sqlite_path = dir.path().join("wallet.dat");
    build_bitcoin_sqlite_wallet(&sqlite_path, pw, &master_key, 2500, true);
    let mut input = make_input("btc-sql", &sqlite_path, "/home/dave/.bitcoin/wallets/main/wallet.dat");
    let wal_path = dir.path().join("wallet.dat-wal");
    if wal_path.exists() {
        input.companions.push(wal_path);
    }

    // Locked without password
    let mut sink = CollectingSink::default();
    recover_input(
        &input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "private");
    assert_eq!(art.attributes["wallet_app"], "Bitcoin Core");
    assert_eq!(art.attributes["storage_format"], "sqlite");
    assert_eq!(art.attributes["decryption_status"], "locked");
    assert_eq!(art.attributes["master_key_verified"], false);
    assert_eq!(art.attributes["minversion"], 169_900);
    assert_eq!(art.attributes["ckey_count"], 2);
    assert!(
        art.attributes["addresses"]
            .as_array()
            .unwrap()
            .contains(&json!("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"))
    );
    assert_eq!(art.attributes["xpubs"].as_array().unwrap().len(), 1);

    // Unlocked with password
    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &input,
        &RecoveryConfig::default().with_password(pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "secret");
    assert_eq!(art.attributes["decryption_status"], "decrypted");
    assert_eq!(art.attributes["master_key_verified"], true);
    assert_eq!(art.attributes["master_key_hex"], master_key_hex);
    assert_eq!(art.attributes["decrypted_ckey_count"], 2);
    assert_eq!(art.attributes["secret_fields"], json!(["master_key_hex"]));

    // Wrong password
    let wrong_pw = "WrongBtcPass#000";
    let mut sink = CollectingSink::default();
    recover_input(
        &input,
        &RecoveryConfig::default().with_password(wrong_pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].sensitivity, "private");
    assert_eq!(sink.artifacts[0].attributes["decryption_status"], "wrong_password");
    assert_eq!(sink.artifacts[0].attributes["master_key_verified"], false);
    assert_eq!(sink.warnings[0].code, "MASTER_KEY_DECRYPTION_FAILED");
    let serialized = serde_json::to_string(&sink.artifacts[0]).unwrap();
    assert!(!serialized.contains(wrong_pw));
    assert!(!serialized.contains(&master_key_hex));

    // 2. Berkeley DB wallet.dat
    let bdb_path = dir.path().join("bdb_wallet.dat");
    let bdb_bytes = build_bitcoin_bdb_wallet(pw, &master_key, 1500);
    fs::write(&bdb_path, &bdb_bytes).unwrap();
    let bdb_input = make_input("btc-bdb", &bdb_path, "/home/dave/.litecoin/wallet.dat");

    let mut sink = CollectingSink::default();
    let stats = recover_input(
        &bdb_input,
        &RecoveryConfig::default().with_password(pw),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.sensitivity, "secret");
    assert_eq!(art.attributes["storage_format"], "berkeley_db");
    assert_eq!(art.attributes["decryption_status"], "decrypted");
    assert_eq!(art.attributes["master_key_verified"], true);
    assert_eq!(art.attributes["master_key_hex"], master_key_hex);
    assert_eq!(art.attributes["decrypted_ckey_count"], 2);
    assert_eq!(art.attributes["minversion"], 169_900);
    // Deleted BDB record must NOT appear
    assert!(
        !art.attributes["addresses"]
            .as_array()
            .unwrap()
            .contains(&json!("1DeletedAddressShouldNotAppear"))
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_handles_cancellation() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real = dir.path().join("UTC--real.json");
    let ks = build_eth_keystore_v3_scrypt("pw", &[0x55; 32], 16, 1, 1);
    fs::write(&real, serde_json::to_vec(&ks).unwrap()).unwrap();

    let link = dir.path().join("UTC--link.json");
    symlink(&real, &link).unwrap();

    let input = make_input("sym-1", &link, "/keystore/UTC--link.json");
    let mut sink = CollectingSink::default();
    let err = recover_input(
        &input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::InputLimit));

    // Pre-cancelled flag returns Cancelled immediately
    let real_input = make_input("cancel-1", &real, "/keystore/UTC--real.json");
    let err = recover_input(
        &real_input,
        &RecoveryConfig::default().with_password("pw"),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));

    // SQLite companion symlink rejection
    let db_path = dir.path().join("wallet.dat");
    build_bitcoin_sqlite_wallet(&db_path, "pw", &[0x11; 32], 100, false);
    let real_wal = dir.path().join("other.wal");
    fs::write(&real_wal, b"dummy").unwrap();
    let wal_link = dir.path().join("wallet.dat-wal");
    symlink(&real_wal, &wal_link).unwrap();
    let mut sql_input = make_input("sym-wal", &db_path, "/.bitcoin/wallet.dat");
    sql_input.companions.push(wal_link);
    let err = recover_input(
        &sql_input,
        &RecoveryConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsafeCompanions(_)));
}

#[test]
fn subprocess_wrong_password_and_invalid_config_never_leak_secrets() {
    let dir = TempDir::new().unwrap();
    let real_pw = "RealEthSecretPass#1";
    let wrong_pw = "SentinelWrongPassXYZ987";
    let eth_priv = [0x7bu8; 32];
    let eth_priv_hex = hex::encode(eth_priv);

    let eth_path = dir.path().join("UTC--leakcheck.json");
    fs::write(
        &eth_path,
        serde_json::to_vec(&build_eth_keystore_v3_scrypt(real_pw, &eth_priv, 256, 8, 1)).unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-desktop-crypto-wallet-recovery");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    use std::io::{BufRead, BufReader};

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout_reader = BufReader::new(child.stdout.take().unwrap());
    let mut all_stdout = String::new();
    let mut frames: Vec<Value> = Vec::new();

    let read_next_frame = |reader: &mut BufReader<std::process::ChildStdout>,
                               acc_raw: &mut String,
                               acc_frames: &mut Vec<Value>|
     -> Value {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF on plugin stdout");
        acc_raw.push_str(&line);
        let v: Value = serde_json::from_str(&line).unwrap();
        acc_frames.push(v.clone());
        v
    };

    // 1. Unknown config key with secret sentinel must be rejected without leaking sentinel
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-bad-cfg",
            "config": { "bogusKey": "SecretSentinelConfigLeak" }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let f0 = read_next_frame(&mut stdout_reader, &mut all_stdout, &mut frames);
    assert_eq!(f0["type"], "error");
    assert_eq!(f0["code"], "INVALID_CONFIG");

    // 2. Valid start with wrong password
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-wrong-pw",
            "config": { "walletPassword": wrong_pw }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let f1 = read_next_frame(&mut stdout_reader, &mut all_stdout, &mut frames);
    assert_eq!(f1["type"], "ready");

    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "in-wrong",
            "staged_path": eth_path,
            "metadata": { "source_path": "/keystore/UTC--leakcheck.json" }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    loop {
        let f = read_next_frame(&mut stdout_reader, &mut all_stdout, &mut frames);
        if f["type"] == "complete" && f["input_id"] == "in-wrong" {
            break;
        }
    }

    // 3. Cancel followed by another input should fail cleanly with CANCELLED
    writeln!(stdin, "{}", json!({"type": "cancel"})).unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "type": "input",
            "input_id": "in-cancelled",
            "staged_path": eth_path,
            "metadata": { "source_path": "/keystore/UTC--leakcheck.json" }
        })
    )
    .unwrap();
    writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    drop(stdin);

    loop {
        let mut line = String::new();
        if stdout_reader.read_line(&mut line).unwrap() == 0 {
            break;
        }
        all_stdout.push_str(&line);
        frames.push(serde_json::from_str(&line).unwrap());
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(!all_stdout.contains("SecretSentinelConfigLeak"));
    assert!(!all_stdout.contains(wrong_pw));
    assert!(!all_stdout.contains(real_pw));
    assert!(!all_stdout.contains(&eth_priv_hex));

    let wrong_art = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "in-wrong")
        .unwrap();
    assert_eq!(wrong_art["artifact"]["sensitivity"], "private");
    assert_eq!(
        wrong_art["artifact"]["attributes"]["decryption_status"],
        "wrong_password"
    );

    let cancel_err = frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "in-cancelled")
        .unwrap();
    assert_eq!(cancel_err["code"], "CANCELLED");
}

#[test]
fn subprocess_martyrdom_plugin_v1_jsonl_protocol_end_to_end() {
    let dir = TempDir::new().unwrap();
    let pw = "SubprocessSharedPass#2025";
    let eth_priv = [0x9au8; 32];
    let eth_priv_hex = hex::encode(eth_priv);

    let eth_path = dir.path().join("UTC--sub.json");
    fs::write(
        &eth_path,
        serde_json::to_vec(&build_eth_keystore_v3_scrypt(pw, &eth_priv, 512, 8, 1)).unwrap(),
    )
    .unwrap();

    let seco_path = dir.path().join("seed.seco");
    let mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    fs::write(
        &seco_path,
        build_exodus_seco(pw, "Exodus", "24.12.0", &json!({"mnemonic": mnemonic}), true),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-desktop-crypto-wallet-recovery");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-test-1",
                "config": { "walletPassword": pw }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "in-eth",
                "staged_path": eth_path,
                "metadata": { "source_path": "/home/user/.ethereum/keystore/UTC--sub.json" }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "in-exodus",
                "staged_path": seco_path,
                "metadata": { "source_path": "/home/user/exodus.wallet/seed.seco" }
            })
        )
        .unwrap();
        writeln!(stdin, "{}", json!({"type": "finish"})).unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert!(!stderr.contains(pw));

    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["offline_only"], true);
    assert_eq!(frames[0]["capabilities"]["persistent_key_material"], false);

    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert_eq!(artifacts.len(), 2);

    assert_eq!(artifacts[0]["input_id"], "in-eth");
    assert_eq!(artifacts[0]["artifact"]["type"], "crypto.wallet_vault");
    assert_eq!(artifacts[0]["artifact"]["sensitivity"], "secret");
    assert_eq!(
        artifacts[0]["artifact"]["attributes"]["private_key"],
        eth_priv_hex
    );

    assert_eq!(artifacts[1]["input_id"], "in-exodus");
    assert_eq!(artifacts[1]["artifact"]["type"], "crypto.wallet_vault");
    assert_eq!(artifacts[1]["artifact"]["sensitivity"], "secret");
    assert_eq!(
        artifacts[1]["artifact"]["attributes"]["seed_phrase"],
        mnemonic
    );

    let completes: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "complete")
        .collect();
    assert_eq!(completes.len(), 2);
    assert_eq!(completes[0]["stats"]["recovered"], 1);
    assert_eq!(completes[1]["stats"]["recovered"], 1);
}
