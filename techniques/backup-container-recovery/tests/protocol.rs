//! Comprehensive synthetic round-trip, security, and `martyrdom.plugin/v1` JSONL subprocess tests
//! for `martyrdom-backup-container-recovery`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;

use aes::Aes256;
use aes::cipher::{BlockEncryptMut, KeyIvInit, generic_array::GenericArray};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD},
};
use cbc::Encryptor;
use ctr::Ctr128BE;
use ctr::cipher::StreamCipher;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use martyrdom_backup_container_recovery::crypto::{
    aescrypt_v2_kdf, blake2sp_hash, chacha20_poly1305_seal, hkdf_sha256_32, hmac_sha256,
    pbkdf2_hmac_sha256_32, poly1305_aes_mac, rar5_crc32_mac, rar5_hash_mac, rar5_kdf,
    scrypt_derive,
};
use martyrdom_backup_container_recovery::msgpack::{MsgPackValue, encode as msgpack_encode};
use martyrdom_backup_container_recovery::{Config, Error, Input, recover};

type Aes256CbcEnc = Encryptor<Aes256>;
type Aes256Ctr = Ctr128BE<Aes256>;

// ---------------------------------------------------------------------------
// Synthetic Container Builders
// ---------------------------------------------------------------------------

fn encode_vint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

fn wrap_rar5_plain_block(body: &[u8]) -> Vec<u8> {
    let mut size_vint = Vec::new();
    encode_vint(body.len() as u64, &mut size_vint);
    let mut crc = crc32fast::Hasher::new();
    crc.update(&size_vint);
    crc.update(body);
    let mut out = Vec::new();
    out.extend_from_slice(&crc.finalize().to_le_bytes());
    out.extend_from_slice(&size_vint);
    out.extend_from_slice(body);
    out
}

fn wrap_rar5_encrypted_block(body: &[u8], header_key: &[u8; 32], iv: &[u8; 16]) -> Vec<u8> {
    let mut plain = wrap_rar5_plain_block(body);
    let pad_rem = plain.len() % 16;
    if pad_rem != 0 {
        plain.resize(plain.len() + (16 - pad_rem), 0);
    }
    let mut enc = Aes256CbcEnc::new_from_slices(header_key, iv).unwrap();
    for block in plain.chunks_exact_mut(16) {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    let mut out = Vec::with_capacity(16 + plain.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&plain);
    out
}

struct Rar5MemberSpec<'a> {
    name: &'a str,
    plaintext: &'a [u8],
    method: u8,
    use_hashmac: bool,
    include_blake2sp: bool,
    include_pswcheck: bool,
    kdf_count: u8,
    salt: [u8; 16],
    iv: [u8; 16],
}

fn build_rar5_archive(
    password: &str,
    encrypt_headers: bool,
    header_kdf_count: u8,
    members: &[Rar5MemberSpec<'_>],
) -> Vec<u8> {
    let cancel = AtomicBool::new(false);
    let mut archive = Vec::new();
    archive.extend_from_slice(b"Rar!\x1a\x07\x01\x00");

    let header_salt = [0x11u8; 16];
    let header_keys = if encrypt_headers {
        let keys = rar5_kdf(password.as_bytes(), &header_salt, header_kdf_count, &cancel).unwrap();
        let mut body = Vec::new();
        encode_vint(4, &mut body); // HEAD_CRYPT
        encode_vint(0, &mut body); // header_flags
        encode_vint(0, &mut body); // enc_version = AES-256
        encode_vint(0x0001, &mut body); // CHFL_CRYPT_PSWCHECK
        body.push(header_kdf_count);
        body.extend_from_slice(&header_salt);
        body.extend_from_slice(&*keys.pswcheck);
        let csum = Sha256::digest(&*keys.pswcheck);
        body.extend_from_slice(&csum[..4]);
        archive.extend_from_slice(&wrap_rar5_plain_block(&body));
        Some(keys)
    } else {
        None
    };

    let emit_block = |out: &mut Vec<u8>, body: &[u8], iv_seed: u8| {
        if let Some(ref hk) = header_keys {
            let iv = [iv_seed; 16];
            out.extend_from_slice(&wrap_rar5_encrypted_block(body, &hk.aes_key, &iv));
        } else {
            out.extend_from_slice(&wrap_rar5_plain_block(body));
        }
    };

    // HEAD_MAIN
    let mut main_body = Vec::new();
    encode_vint(1, &mut main_body); // HEAD_MAIN
    encode_vint(0, &mut main_body); // header_flags
    encode_vint(0, &mut main_body); // archive_flags
    emit_block(&mut archive, &main_body, 0x20);

    // HEAD_FILE entries
    for (idx, m) in members.iter().enumerate() {
        let keys = rar5_kdf(password.as_bytes(), &m.salt, m.kdf_count, &cancel).unwrap();
        let mut ct = m.plaintext.to_vec();
        let pad_rem = ct.len() % 16;
        if pad_rem != 0 {
            ct.resize(ct.len() + (16 - pad_rem), 0);
        }
        let mut enc = Aes256CbcEnc::new_from_slices(&*keys.aes_key, &m.iv).unwrap();
        for block in ct.chunks_exact_mut(16) {
            enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
        }

        // Build extra records
        let mut extra = Vec::new();
        {
            let mut rec = Vec::new();
            encode_vint(0x01, &mut rec); // FHEXTRA_CRYPT
            encode_vint(0, &mut rec); // enc_version
            let mut eflags = 0u64;
            if m.include_pswcheck {
                eflags |= 0x0001;
            }
            if m.use_hashmac {
                eflags |= 0x0002;
            }
            encode_vint(eflags, &mut rec);
            rec.push(m.kdf_count);
            rec.extend_from_slice(&m.salt);
            rec.extend_from_slice(&m.iv);
            if m.include_pswcheck {
                rec.extend_from_slice(&*keys.pswcheck);
                let csum = Sha256::digest(&*keys.pswcheck);
                rec.extend_from_slice(&csum[..4]);
            }
            encode_vint(rec.len() as u64, &mut extra);
            extra.extend_from_slice(&rec);
        }
        if m.include_blake2sp {
            let mut rec = Vec::new();
            encode_vint(0x02, &mut rec); // FHEXTRA_HASH
            encode_vint(0x00, &mut rec); // BLAKE2sp
            let raw_digest = blake2sp_hash(m.plaintext);
            let stored = if m.use_hashmac {
                rar5_hash_mac(&keys.hash_key, &raw_digest)
            } else {
                raw_digest
            };
            rec.extend_from_slice(&stored);
            encode_vint(rec.len() as u64, &mut extra);
            extra.extend_from_slice(&rec);
        }

        let raw_crc = crc32fast::hash(m.plaintext);
        let stored_crc = if m.use_hashmac {
            rar5_crc32_mac(&keys.hash_key, raw_crc)
        } else {
            raw_crc
        };

        let mut fbody = Vec::new();
        encode_vint(2, &mut fbody); // HEAD_FILE
        encode_vint(0x0001 | 0x0002, &mut fbody); // HFL_EXTRA | HFL_DATA
        encode_vint(extra.len() as u64, &mut fbody);
        encode_vint(ct.len() as u64, &mut fbody);
        encode_vint(0x0004, &mut fbody); // FHFL_CRC32
        encode_vint(m.plaintext.len() as u64, &mut fbody);
        encode_vint(0x20, &mut fbody); // attributes
        fbody.extend_from_slice(&stored_crc.to_le_bytes());
        let comp_info = u64::from(m.method) << 7;
        encode_vint(comp_info, &mut fbody);
        encode_vint(1, &mut fbody); // Unix
        encode_vint(m.name.len() as u64, &mut fbody);
        fbody.extend_from_slice(m.name.as_bytes());
        fbody.extend_from_slice(&extra);

        emit_block(&mut archive, &fbody, 0x30 + idx as u8);
        archive.extend_from_slice(&ct);
    }

    // HEAD_ENDARC
    let mut end_body = Vec::new();
    encode_vint(5, &mut end_body);
    encode_vint(0, &mut end_body);
    encode_vint(0, &mut end_body);
    emit_block(&mut archive, &end_body, 0x7f);

    archive
}

fn build_age_scrypt_file(password: &str, log_n: u8, plaintext: &[u8]) -> Vec<u8> {
    let cancel = AtomicBool::new(false);
    let salt = [0x42u8; 16];
    let file_key = [0x7au8; 16];
    let stream_nonce = [0x99u8; 16];

    let mut labeled_salt = b"age-encryption.org/v1/scrypt".to_vec();
    labeled_salt.extend_from_slice(&salt);
    let wrap_key_vec = scrypt_derive(
        password.as_bytes(),
        &labeled_salt,
        1usize << log_n,
        8,
        1,
        32,
        &cancel,
    )
    .unwrap();
    let wrap_key: [u8; 32] = wrap_key_vec.as_slice().try_into().unwrap();
    let wrapped = chacha20_poly1305_seal(&wrap_key, &[0u8; 12], b"", &file_key);

    let mut header_for_mac = String::new();
    header_for_mac.push_str("age-encryption.org/v1\n");
    header_for_mac.push_str(&format!("-> scrypt {} {}\n", B64_NO_PAD.encode(salt), log_n));
    header_for_mac.push_str(&format!("{}\n", B64_NO_PAD.encode(&wrapped)));
    header_for_mac.push_str("---");

    let hmac_key = hkdf_sha256_32(&file_key, b"", b"header");
    let mac = hmac_sha256(&*hmac_key, header_for_mac.as_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(header_for_mac.as_bytes());
    out.extend_from_slice(format!(" {}\n", B64_NO_PAD.encode(mac)).as_bytes());
    out.extend_from_slice(&stream_nonce);

    let payload_key = hkdf_sha256_32(&file_key, &stream_nonce, b"payload");
    let chunk_size = 64 * 1024;
    if plaintext.is_empty() {
        let mut nonce = [0u8; 12];
        nonce[11] = 1;
        out.extend_from_slice(&chacha20_poly1305_seal(&payload_key, &nonce, b"", b""));
    } else {
        let total_chunks = plaintext.len().div_ceil(chunk_size);
        for (idx, chunk) in plaintext.chunks(chunk_size).enumerate() {
            let is_final = idx + 1 == total_chunks;
            let mut nonce = [0u8; 12];
            nonce[3..11].copy_from_slice(&(idx as u64).to_be_bytes());
            nonce[11] = u8::from(is_final);
            out.extend_from_slice(&chacha20_poly1305_seal(&payload_key, &nonce, b"", chunk));
        }
    }
    out
}

fn build_aescrypt_v2_file(password: &str, creator: &str, plaintext: &[u8]) -> Vec<u8> {
    let cancel = AtomicBool::new(false);
    let init_iv = [0x33u8; 16];
    let payload_iv = [0x55u8; 16];
    let payload_key = [0x66u8; 32];

    let wrapping_key = aescrypt_v2_kdf(password, &init_iv, &cancel).unwrap();
    let mut enc_iv_and_key = [0u8; 48];
    enc_iv_and_key[..16].copy_from_slice(&payload_iv);
    enc_iv_and_key[16..48].copy_from_slice(&payload_key);
    let mut hdr_enc = Aes256CbcEnc::new_from_slices(&*wrapping_key, &init_iv).unwrap();
    for block in enc_iv_and_key.chunks_exact_mut(16) {
        hdr_enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    let header_hmac = hmac_sha256(&*wrapping_key, &enc_iv_and_key);

    let mut payload_ct = plaintext.to_vec();
    let rem = payload_ct.len() % 16;
    if rem != 0 {
        payload_ct.resize(payload_ct.len() + (16 - rem), 0);
    }
    let mut body_enc = Aes256CbcEnc::new_from_slices(&payload_key, &payload_iv).unwrap();
    for block in payload_ct.chunks_exact_mut(16) {
        body_enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    let payload_hmac = hmac_sha256(&payload_key, &payload_ct);
    let last_block_mod16 = (plaintext.len() % 16) as u8;

    let mut out = Vec::new();
    out.extend_from_slice(b"AES\x02\x00");
    let mut ext = b"CREATED_BY\0".to_vec();
    ext.extend_from_slice(creator.as_bytes());
    out.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    out.extend_from_slice(&ext);
    out.extend_from_slice(&0u16.to_be_bytes()); // end of extensions
    out.extend_from_slice(&init_iv);
    out.extend_from_slice(&enc_iv_and_key);
    out.extend_from_slice(&header_hmac);
    out.extend_from_slice(&payload_ct);
    out.push(last_block_mod16);
    out.extend_from_slice(&payload_hmac);
    out
}

fn build_restic_keyfile(password: &str, hostname: &str, username: &str, created: &str) -> Vec<u8> {
    let cancel = AtomicBool::new(false);
    let salt = [0x88u8; 64];
    let iv = [0x22u8; 16];
    let n = 1024usize;
    let r = 8usize;
    let p = 1usize;

    let dk = scrypt_derive(password.as_bytes(), &salt, n, r, p, 64, &cancel).unwrap();
    let enc_key: [u8; 32] = dk[..32].try_into().unwrap();
    let mac_k: [u8; 16] = dk[32..48].try_into().unwrap();
    let mac_r: [u8; 16] = dk[48..64].try_into().unwrap();

    let inner_json = json!({
        "mac": {
            "k": B64.encode([0xAAu8; 16]),
            "r": B64.encode([0xBBu8; 16]),
        },
        "encrypt": B64.encode([0xCCu8; 32]),
    });
    let mut ct = serde_json::to_vec(&inner_json).unwrap();
    let mut cipher = Aes256Ctr::new_from_slices(&enc_key, &iv).unwrap();
    cipher.apply_keystream(&mut ct);
    let tag = poly1305_aes_mac(&mac_k, &mac_r, &iv, &ct);

    let mut data = Vec::with_capacity(16 + ct.len() + 16);
    data.extend_from_slice(&iv);
    data.extend_from_slice(&ct);
    data.extend_from_slice(&tag);

    let outer = json!({
        "created": created,
        "username": username,
        "hostname": hostname,
        "kdf": "scrypt",
        "N": n,
        "r": r,
        "p": p,
        "salt": B64.encode(salt),
        "data": B64.encode(&data),
    });
    serde_json::to_vec_pretty(&outer).unwrap()
}

fn build_borg_msgpack(password: &str, algorithm: &str, iterations: u32, repo_id_bytes: &[u8]) -> Vec<u8> {
    let cancel = AtomicBool::new(false);
    let salt = [0x77u8; 32];
    let kek = pbkdf2_hmac_sha256_32(password.as_bytes(), &salt, iterations, &cancel).unwrap();

    let mut inner_map = BTreeMap::new();
    inner_map.insert(
        "repository_id".into(),
        MsgPackValue::Bin(repo_id_bytes.to_vec()),
    );
    inner_map.insert("enc_key".into(), MsgPackValue::Bin(vec![0xDE; 32]));
    inner_map.insert("enc_hmac_key".into(), MsgPackValue::Bin(vec![0xAD; 32]));
    inner_map.insert("id_key".into(), MsgPackValue::Bin(vec![0xBE; 32]));
    inner_map.insert("chunk_seed".into(), MsgPackValue::Uint(123_456));

    let mut inner_bytes = Vec::new();
    msgpack_encode(&MsgPackValue::Map(inner_map), &mut inner_bytes);

    let digest: Vec<u8> = if algorithm == "blake2b" {
        blake2b_simd::Params::new()
            .hash_length(32)
            .key(&*kek)
            .hash(&inner_bytes)
            .as_bytes()
            .to_vec()
    } else {
        hmac_sha256(&*kek, &inner_bytes).to_vec()
    };

    let mut enc_data = inner_bytes;
    let mut cipher = Aes256Ctr::new_from_slices(&*kek, &[0u8; 16]).unwrap();
    cipher.apply_keystream(&mut enc_data);

    let mut outer_map = BTreeMap::new();
    outer_map.insert("version".into(), MsgPackValue::Uint(1));
    outer_map.insert("algorithm".into(), MsgPackValue::Str(algorithm.into()));
    outer_map.insert("iterations".into(), MsgPackValue::Uint(u64::from(iterations)));
    outer_map.insert("salt".into(), MsgPackValue::Bin(salt.to_vec()));
    outer_map.insert("hash".into(), MsgPackValue::Bin(digest));
    outer_map.insert("data".into(), MsgPackValue::Bin(enc_data));

    let mut out = Vec::new();
    msgpack_encode(&MsgPackValue::Map(outer_map), &mut out);
    out
}

fn build_borg_keyfile(password: &str, algorithm: &str, iterations: u32) -> Vec<u8> {
    let repo_id = [0x0au8; 32];
    let msgpack = build_borg_msgpack(password, algorithm, iterations, &repo_id);
    format!("BORG_KEY {}\n{}\n", hex::encode(repo_id), hex::encode(msgpack)).into_bytes()
}

fn build_borg_config(password: &str, iterations: u32) -> Vec<u8> {
    let repo_id = [0x0bu8; 32];
    let msgpack = build_borg_msgpack(password, "sha256", iterations, &repo_id);
    format!(
        "[repository]\nversion = 1\nid = {}\nkey = {}\n",
        hex::encode(repo_id),
        B64.encode(msgpack)
    )
    .into_bytes()
}

fn make_input(id: &str, path: PathBuf, source_path: &str) -> Input {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    Input {
        input_id: id.into(),
        object_id: None,
        staged_path: path,
        companions: Vec::new(),
        metadata,
    }
}

// ---------------------------------------------------------------------------
// Format Round-Trip & Security Tests
// ---------------------------------------------------------------------------

#[test]
fn rar5_encrypted_header_and_stored_member_roundtrip_and_wrong_password() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("out");
    fs::create_dir(&out_dir).unwrap();

    let payload_a = b"Forensic RAR5 stored payload with BLAKE2sp and HASHMAC verification!";
    let rar_bytes = build_rar5_archive(
        "rar5-secret-pass",
        true,
        6,
        &[
            Rar5MemberSpec {
                name: "evidence/report.txt",
                plaintext: payload_a,
                method: 0, // Store
                use_hashmac: true,
                include_blake2sp: true,
                include_pswcheck: true,
                kdf_count: 6,
                salt: [0x21; 16],
                iv: [0x31; 16],
            },
            Rar5MemberSpec {
                name: "evidence/compressed.bin",
                plaintext: b"pretend-lz-stream",
                method: 3, // RAR5 LZ compressed (should report metadata without corrupt file)
                use_hashmac: false,
                include_blake2sp: false,
                include_pswcheck: true,
                kdf_count: 6,
                salt: [0x22; 16],
                iv: [0x32; 16],
            },
        ],
    );
    let rar_path = tmp.path().join("backup.rar");
    fs::write(&rar_path, &rar_bytes).unwrap();

    // 1. Locked inspection mode (no password)
    let locked_cfg = Config::from_json(json!({})).unwrap();
    let locked = recover(
        &make_input("rar-locked", rar_path.clone(), "/case/backup.rar"),
        &locked_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(locked.artifacts.len(), 1);
    assert_eq!(locked.derived_files.len(), 0);
    assert_eq!(locked.artifacts[0]["attributes"]["container_format"], "rar5");
    assert_eq!(locked.artifacts[0]["attributes"]["decryption_status"], "locked");

    // 2. Wrong password rejected by pswcheck with zero derived files left on disk
    let wrong_cfg = Config::from_json(json!({
        "backupPassword": "wrong-password",
        "outputDirectory": out_dir
    }))
    .unwrap();
    let wrong = recover(
        &make_input("rar-wrong", rar_path.clone(), "/case/backup.rar"),
        &wrong_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(wrong.artifacts[0]["attributes"]["decryption_status"], "wrong_password");
    assert_eq!(wrong.derived_files.len(), 0);
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // 3. Correct password decrypts header + stored member, verifies CRC32+BLAKE2sp, reports LZ member
    let ok_cfg = Config::from_json(json!({
        "backupPassword": "rar5-secret-pass",
        "outputDirectory": out_dir
    }))
    .unwrap();
    let ok = recover(
        &make_input("rar-ok", rar_path, "/case/backup.rar"),
        &ok_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(ok.artifacts.len(), 1);
    let attrs = &ok.artifacts[0]["attributes"];
    assert_eq!(attrs["container_format"], "rar5");
    assert_eq!(attrs["decryption_status"], "decrypted");
    assert_eq!(attrs["extracted_count"], 1);
    assert_eq!(attrs["compressed_members_not_extracted"], 1);
    assert_eq!(
        attrs["member_names"],
        json!(["evidence/report.txt", "evidence/compressed.bin"])
    );
    assert_eq!(ok.derived_files.len(), 1);
    assert_eq!(ok.derived_files[0].relationship, "decrypted_archive_member");
    assert_eq!(ok.derived_files[0].name, "report.txt");
    let extracted = fs::read(&ok.derived_files[0].path).unwrap();
    assert_eq!(extracted, payload_a);
}

#[test]
fn rar5_rejects_path_traversal_member() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("out");
    fs::create_dir(&out_dir).unwrap();

    let rar_bytes = build_rar5_archive(
        "pw",
        false,
        5,
        &[Rar5MemberSpec {
            name: "../../etc/evil.txt",
            plaintext: b"evil",
            method: 0,
            use_hashmac: false,
            include_blake2sp: false,
            include_pswcheck: true,
            kdf_count: 5,
            salt: [0x12; 16],
            iv: [0x13; 16],
        }],
    );
    let rar_path = tmp.path().join("traversal.rar");
    fs::write(&rar_path, &rar_bytes).unwrap();

    let cfg = Config::from_json(json!({
        "backupPassword": "pw",
        "outputDirectory": out_dir
    }))
    .unwrap();
    let err = recover(
        &make_input("rar-trav", rar_path, "/case/traversal.rar"),
        &cfg,
        &AtomicBool::new(false),
    )
    .err()
    .unwrap();
    assert_eq!(err, Error::Input);
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
}

#[test]
fn age_scrypt_multi_chunk_stream_roundtrip_and_wrong_password() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("out");
    fs::create_dir(&out_dir).unwrap();

    // Multi-chunk payload: 2 full 64 KiB chunks + 517 bytes = 131,589 bytes
    let mut plaintext = Vec::with_capacity(65536 * 2 + 517);
    for i in 0..(65536 * 2 + 517) {
        plaintext.push(((i * 31 + 7) & 0xff) as u8);
    }

    let age_bytes = build_age_scrypt_file("age-passphrase-123", 10, &plaintext);
    let age_path = tmp.path().join("archive.tar.age");
    fs::write(&age_path, &age_bytes).unwrap();

    // Wrong password -> wrong_password, zero derived files
    let wrong_cfg = Config::from_json(json!({
        "backupPassword": "nope",
        "outputDirectory": out_dir
    }))
    .unwrap();
    let wrong = recover(
        &make_input("age-wrong", age_path.clone(), "/backups/archive.tar.age"),
        &wrong_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(wrong.artifacts[0]["attributes"]["decryption_status"], "wrong_password");
    assert_eq!(wrong.derived_files.len(), 0);
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // Correct password -> full multi-chunk STREAM decrypt, .age stripped
    let ok_cfg = Config::from_json(json!({
        "backupPassword": "age-passphrase-123",
        "outputDirectory": out_dir
    }))
    .unwrap();
    let ok = recover(
        &make_input("age-ok", age_path, "/backups/archive.tar.age"),
        &ok_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(ok.artifacts[0]["attributes"]["container_format"], "age");
    assert_eq!(ok.artifacts[0]["attributes"]["decryption_status"], "decrypted");
    assert_eq!(ok.artifacts[0]["attributes"]["extracted_count"], 1);
    assert_eq!(ok.artifacts[0]["attributes"]["stream_chunks"], 3);
    assert_eq!(ok.derived_files.len(), 1);
    assert_eq!(ok.derived_files[0].relationship, "decrypted_copy");
    assert_eq!(ok.derived_files[0].name, "archive.tar");
    assert_eq!(fs::read(&ok.derived_files[0].path).unwrap(), plaintext);
}

#[test]
fn aescrypt_v2_roundtrip_and_wrong_password_and_tamper() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("out");
    fs::create_dir(&out_dir).unwrap();

    let plaintext = b"Duplicati AESCrypt v2 authenticated payload with non-block-aligned length 77!";
    let aes_bytes = build_aescrypt_v2_file("duplicati-pass", "Duplicati 2.0.8.1", plaintext);
    let aes_path = tmp.path().join("duplicati-b123.dblock.zip.aes");
    fs::write(&aes_path, &aes_bytes).unwrap();

    // Wrong password
    let wrong_cfg = Config::from_json(json!({
        "backupPassword": "wrong",
        "outputDirectory": out_dir
    }))
    .unwrap();
    let wrong = recover(
        &make_input(
            "aes-wrong",
            aes_path.clone(),
            "/backups/duplicati-b123.dblock.zip.aes",
        ),
        &wrong_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(
        wrong.artifacts[0]["attributes"]["decryption_status"],
        "wrong_password"
    );
    assert_eq!(
        wrong.artifacts[0]["attributes"]["creator_tool"],
        "Duplicati 2.0.8.1"
    );
    assert_eq!(wrong.derived_files.len(), 0);

    // Correct password
    let ok_cfg = Config::from_json(json!({
        "backupPassword": "duplicati-pass",
        "outputDirectory": out_dir
    }))
    .unwrap();
    let ok = recover(
        &make_input(
            "aes-ok",
            aes_path,
            "/backups/duplicati-b123.dblock.zip.aes",
        ),
        &ok_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(ok.artifacts[0]["attributes"]["container_format"], "aescrypt_v2");
    assert_eq!(ok.artifacts[0]["attributes"]["decryption_status"], "decrypted");
    assert_eq!(
        ok.artifacts[0]["attributes"]["creator_tool"],
        "Duplicati 2.0.8.1"
    );
    assert_eq!(ok.derived_files.len(), 1);
    assert_eq!(ok.derived_files[0].relationship, "decrypted_copy");
    assert_eq!(ok.derived_files[0].name, "duplicati-b123.dblock.zip");
    assert_eq!(fs::read(&ok.derived_files[0].path).unwrap(), plaintext);

    // Tampered payload HMAC must fail authentication without writing output
    let mut tampered = aes_bytes;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    let tampered_path = tmp.path().join("tampered.aes");
    fs::write(&tampered_path, &tampered).unwrap();
    let err = recover(
        &make_input("aes-tamper", tampered_path, "/backups/tampered.aes"),
        &ok_cfg,
        &AtomicBool::new(false),
    )
    .err()
    .unwrap();
    assert_eq!(err, Error::Authentication);
}

#[test]
fn restic_keyfile_verification_without_leaking_master_key() {
    let tmp = TempDir::new().unwrap();
    let restic_bytes = build_restic_keyfile(
        "restic-repo-pw",
        "workstation-01",
        "alice",
        "2026-01-15T10:20:30Z",
    );
    let key_path = tmp.path().join("keys_abc123");
    fs::write(&key_path, &restic_bytes).unwrap();

    let ok_cfg = Config::from_json(json!({ "backupPassword": "restic-repo-pw" })).unwrap();
    let ok = recover(
        &make_input("restic-ok", key_path.clone(), "/repo/keys/abc123"),
        &ok_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    let attrs = &ok.artifacts[0]["attributes"];
    assert_eq!(attrs["container_format"], "restic_key");
    assert_eq!(attrs["decryption_status"], "decrypted");
    assert_eq!(attrs["hostname"], "workstation-01");
    assert_eq!(attrs["username"], "alice");
    assert_eq!(attrs["created_at"], "2026-01-15T10:20:30Z");
    assert_eq!(ok.derived_files.len(), 0);

    // Ensure raw master key bytes and password never appear in serialized artifact
    let serialized = serde_json::to_string(&ok.artifacts[0]).unwrap();
    assert!(!serialized.contains("restic-repo-pw"));
    assert!(!serialized.contains(&B64.encode([0xCCu8; 32])));
    assert!(!serialized.contains(&B64.encode([0xAAu8; 16])));

    // Wrong password
    let bad_cfg = Config::from_json(json!({ "backupPassword": "bad-pw" })).unwrap();
    let bad = recover(
        &make_input("restic-bad", key_path, "/repo/keys/abc123"),
        &bad_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(
        bad.artifacts[0]["attributes"]["decryption_status"],
        "wrong_password"
    );
}

#[test]
fn borg_keyfile_and_repokey_verification_without_leaking_keys() {
    let tmp = TempDir::new().unwrap();

    // 1. Standalone BORG_KEY with HMAC-SHA256
    let borg_sha = build_borg_keyfile("borg-secret", "sha256", 2000);
    let sha_path = tmp.path().join("borg_key_sha");
    fs::write(&sha_path, &borg_sha).unwrap();

    let ok_cfg = Config::from_json(json!({ "backupPassword": "borg-secret" })).unwrap();
    let ok = recover(
        &make_input("borg-sha", sha_path.clone(), "/home/u/.config/borg/keys/repo"),
        &ok_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(ok.artifacts[0]["attributes"]["container_format"], "borg_key");
    assert_eq!(ok.artifacts[0]["attributes"]["decryption_status"], "decrypted");
    assert_eq!(ok.derived_files.len(), 0);
    let serialized = serde_json::to_string(&ok.artifacts[0]).unwrap();
    assert!(!serialized.contains("borg-secret"));
    assert!(!serialized.contains("dededede"));

    // Wrong password on BORG_KEY
    let bad_cfg = Config::from_json(json!({ "backupPassword": "wrong" })).unwrap();
    let bad = recover(
        &make_input("borg-bad", sha_path, "/home/u/.config/borg/keys/repo"),
        &bad_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(
        bad.artifacts[0]["attributes"]["decryption_status"],
        "wrong_password"
    );

    // 2. Standalone BORG_KEY with BLAKE2b MAC
    let borg_b2 = build_borg_keyfile("borg-blake-pw", "blake2b", 1000);
    let b2_path = tmp.path().join("borg_key_b2");
    fs::write(&b2_path, &borg_b2).unwrap();
    let b2_cfg = Config::from_json(json!({ "backupPassword": "borg-blake-pw" })).unwrap();
    let b2 = recover(
        &make_input("borg-b2", b2_path, "/home/u/.config/borg/keys/repo2"),
        &b2_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(b2.artifacts[0]["attributes"]["decryption_status"], "decrypted");

    // 3. Repokey inside Borg `config`
    let borg_cfg_bytes = build_borg_config("repokey-pw", 1500);
    let cfg_path = tmp.path().join("config");
    fs::write(&cfg_path, &borg_cfg_bytes).unwrap();
    let repo_cfg = Config::from_json(json!({ "backupPassword": "repokey-pw" })).unwrap();
    let repokey = recover(
        &make_input("borg-repo", cfg_path, "/srv/borg/repo/config"),
        &repo_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(
        repokey.artifacts[0]["attributes"]["container_format"],
        "borg_key"
    );
    assert_eq!(
        repokey.artifacts[0]["attributes"]["decryption_status"],
        "decrypted"
    );
    assert_eq!(repokey.artifacts[0]["attributes"]["key_storage"], "repokey");
}

#[test]
fn rejects_symlinks_config_violations_and_handles_cancellation() {
    let tmp = TempDir::new().unwrap();
    let real_file = tmp.path().join("real.aes");
    fs::write(&real_file, build_aescrypt_v2_file("pw", "test", b"hello")).unwrap();

    #[cfg(unix)]
    {
        let link_path = tmp.path().join("link.aes");
        std::os::unix::fs::symlink(&real_file, &link_path).unwrap();
        let cfg = Config::from_json(json!({ "backupPassword": "pw" })).unwrap();
        let err = recover(
            &make_input("sym", link_path, "/case/link.aes"),
            &cfg,
            &AtomicBool::new(false),
        )
        .err()
        .unwrap();
        assert_eq!(err, Error::Input);
    }

    // Strict start.config allowlist validation
    assert_eq!(
        Config::from_json(json!({ "unknownKey": 123 })).err(),
        Some(Error::Config)
    );
    assert_eq!(
        Config::from_json(json!({ "backupPassword": "" })).err(),
        Some(Error::Config)
    );
    assert_eq!(
        Config::from_json(json!({ "outputDirectory": "relative/path" })).err(),
        Some(Error::Config)
    );
    assert_eq!(
        Config::from_json(json!({ "maxDerivedBytes": 0 })).err(),
        Some(Error::Config)
    );

    // Pre-cancelled flag stops immediately
    let cfg = Config::from_json(json!({ "backupPassword": "pw" })).unwrap();
    let err = recover(
        &make_input("cancelled", real_file, "/case/real.aes"),
        &cfg,
        &AtomicBool::new(true),
    )
    .err()
    .unwrap();
    assert_eq!(err, Error::Cancelled);
}

#[test]
fn jsonl_subprocess_protocol_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("derived");
    fs::create_dir(&out_dir).unwrap();

    let age_path = tmp.path().join("secret.txt.age");
    let expected_pt = b"End-to-end JSONL protocol verified Age STREAM content!";
    fs::write(&age_path, build_age_scrypt_file("proto-pass", 10, expected_pt)).unwrap();

    let restic_path = tmp.path().join("restic_key");
    fs::write(
        &restic_path,
        build_restic_keyfile("proto-pass", "host-e2e", "bob", "2026-02-01T00:00:00Z"),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-backup-container-recovery");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");

    {
        let mut stdin = child.stdin.take().unwrap();
        let frames = [
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-e2e-1",
                "config": {
                    "backupPassword": "proto-pass",
                    "outputDirectory": out_dir,
                    "maxDerivedBytes": 1048576,
                    "maxDerivedFiles": 16
                }
            }),
            json!({
                "type": "input",
                "input_id": "in-age",
                "staged_path": age_path,
                "metadata": { "source_path": "/evidence/secret.txt.age" }
            }),
            json!({
                "type": "input",
                "input_id": "in-restic",
                "staged_path": restic_path,
                "metadata": { "source_path": "/evidence/repo/keys/k1" }
            }),
            json!({ "type": "finish" }),
        ];
        for frame in &frames {
            writeln!(stdin, "{}", serde_json::to_string(frame).unwrap()).unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("proto-pass"), "password leaked in stdout!");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("proto-pass"),
        "password leaked in stderr!"
    );

    let frames: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSONL frame"))
        .collect();

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["derived_file"], true);
    assert_eq!(frames[0]["capabilities"]["emits_raw_key_material"], false);

    // Age input -> artifact + derived_file + complete
    assert_eq!(frames[1]["type"], "artifact");
    assert_eq!(frames[1]["input_id"], "in-age");
    assert_eq!(frames[1]["artifact"]["type"], "crypto.backup_container");
    assert_eq!(frames[1]["artifact"]["category"], "encryption");
    assert_eq!(frames[1]["artifact"]["sensitivity"], "private");
    assert_eq!(frames[1]["artifact"]["attributes"]["container_format"], "age");
    assert_eq!(frames[1]["artifact"]["attributes"]["decryption_status"], "decrypted");

    assert_eq!(frames[2]["type"], "derived_file");
    assert_eq!(frames[2]["input_id"], "in-age");
    assert_eq!(frames[2]["relationship"], "decrypted_copy");
    assert_eq!(frames[2]["name"], "secret.txt");
    let derived_path = PathBuf::from(frames[2]["path"].as_str().unwrap());
    assert_eq!(fs::read(&derived_path).unwrap(), expected_pt);

    assert_eq!(frames[3]["type"], "complete");
    assert_eq!(frames[3]["input_id"], "in-age");
    assert_eq!(frames[3]["stats"]["derived_files"], 1);

    // Restic input -> artifact + complete (no derived_file)
    assert_eq!(frames[4]["type"], "artifact");
    assert_eq!(frames[4]["input_id"], "in-restic");
    assert_eq!(frames[4]["artifact"]["attributes"]["container_format"], "restic_key");
    assert_eq!(frames[4]["artifact"]["attributes"]["decryption_status"], "decrypted");
    assert_eq!(frames[4]["artifact"]["attributes"]["hostname"], "host-e2e");

    assert_eq!(frames[5]["type"], "complete");
    assert_eq!(frames[5]["input_id"], "in-restic");
    assert_eq!(frames[5]["stats"]["derived_files"], 0);
}

#[test]
fn enforces_kdf_bounds_derived_byte_limits_and_ignores_unrelated_config() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("out");
    fs::create_dir(&out_dir).unwrap();

    // 1. maxDerivedBytes enforcement cleans up partial output
    let aes_path = tmp.path().join("big.aes");
    let big_pt = vec![0x41u8; 4096];
    fs::write(&aes_path, build_aescrypt_v2_file("pw", "test", &big_pt)).unwrap();
    let tight_cfg = Config::from_json(json!({
        "backupPassword": "pw",
        "outputDirectory": out_dir,
        "maxDerivedBytes": 1024
    }))
    .unwrap();
    let err = recover(
        &make_input("limit-derived", aes_path, "/case/big.aes"),
        &tight_cfg,
        &AtomicBool::new(false),
    )
    .err()
    .unwrap();
    assert_eq!(err, Error::Limit);
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // 2. Age scrypt logN > 20 rejected
    let bad_age_path = tmp.path().join("bad.age");
    let bad_age = format!(
        "age-encryption.org/v1\n-> scrypt {} 21\n{}\n--- {}\n{}",
        B64_NO_PAD.encode([0u8; 16]),
        B64_NO_PAD.encode([0u8; 32]),
        B64_NO_PAD.encode([0u8; 32]),
        "x".repeat(40)
    );
    fs::write(&bad_age_path, bad_age).unwrap();
    let base_cfg = Config::from_json(json!({})).unwrap();
    let err = recover(
        &make_input("age-logn", bad_age_path, "/case/bad.age"),
        &base_cfg,
        &AtomicBool::new(false),
    )
    .err()
    .unwrap();
    assert_eq!(err, Error::Limit);

    // 3. Borg iterations > 2_000_000 rejected
    let mut bad_borg_map = BTreeMap::new();
    bad_borg_map.insert("algorithm".into(), MsgPackValue::Str("sha256".into()));
    bad_borg_map.insert("iterations".into(), MsgPackValue::Uint(2_000_001));
    bad_borg_map.insert("salt".into(), MsgPackValue::Bin(vec![1u8; 32]));
    bad_borg_map.insert("hash".into(), MsgPackValue::Bin(vec![2u8; 32]));
    bad_borg_map.insert("data".into(), MsgPackValue::Bin(vec![3u8; 32]));
    let mut bad_borg_mp = Vec::new();
    msgpack_encode(&MsgPackValue::Map(bad_borg_map), &mut bad_borg_mp);
    let bad_borg_path = tmp.path().join("borg_high_iter");
    fs::write(
        &bad_borg_path,
        format!("BORG_KEY {}\n{}\n", "aa".repeat(32), hex::encode(bad_borg_mp)),
    )
    .unwrap();
    let err = recover(
        &make_input("borg-iter", bad_borg_path, "/borg/keys/high"),
        &base_cfg,
        &AtomicBool::new(false),
    )
    .err()
    .unwrap();
    assert_eq!(err, Error::Limit);

    // 4. Unrelated `config` file produces 0 artifacts and 0 errors
    let git_cfg = tmp.path().join("config");
    fs::write(&git_cfg, "[core]\n\trepositoryformatversion = 0\n").unwrap();
    let res = recover(
        &make_input("git-cfg", git_cfg, "/repo/.git/config"),
        &base_cfg,
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(res.artifacts.is_empty());
    assert!(res.derived_files.is_empty());
}
