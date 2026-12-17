use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use flate2::{Compression, write::ZlibEncoder};
use martyrdom_whatsapp_crypt_recovery::{
    Config, Failure, Input, SQLITE_MIME_TYPE, derive_crypt15_aes_key, parse_backup_header, process,
    validate_config,
};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, json};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Minimal protobuf wire encoder helpers for synthetic test fixtures
// ---------------------------------------------------------------------------

fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

fn pb_field_varint(out: &mut Vec<u8>, field: u32, v: u64) {
    pb_varint(out, u64::from(field << 3));
    pb_varint(out, v);
}

fn pb_field_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_varint(out, u64::from((field << 3) | 2));
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn build_backup_metadata(app_version: &str, jid_suffix: &str, backup_version: u64) -> Vec<u8> {
    let mut meta = Vec::new();
    pb_field_bytes(&mut meta, 1, app_version.as_bytes());
    pb_field_bytes(&mut meta, 2, jid_suffix.as_bytes());
    pb_field_varint(&mut meta, 3, backup_version);
    // Include an extra unknown boolean flag (field 6) like real WhatsApp backups.
    pb_field_varint(&mut meta, 6, 1);
    meta
}

fn build_c14_prefix(
    iv: &[u8],
    include_key_type: bool,
    app_version: &str,
    jid_suffix: &str,
    backup_version: u64,
) -> Vec<u8> {
    let mut c14 = Vec::new();
    pb_field_bytes(&mut c14, 1, b"\x00\x01");
    pb_field_bytes(&mut c14, 2, b"1");
    pb_field_bytes(&mut c14, 3, &[0xAA; 32]);
    pb_field_bytes(&mut c14, 4, &[0xBB; 16]);
    pb_field_bytes(&mut c14, 5, iv);

    let meta = build_backup_metadata(app_version, jid_suffix, backup_version);

    let mut prefix = Vec::new();
    if include_key_type {
        pb_field_varint(&mut prefix, 1, 0);
    }
    pb_field_bytes(&mut prefix, 2, &c14);
    pb_field_bytes(&mut prefix, 4, &meta);
    prefix
}

fn build_c15_prefix(
    iv: &[u8],
    app_version: &str,
    jid_suffix: &str,
    backup_version: u64,
) -> Vec<u8> {
    let mut c15 = Vec::new();
    pb_field_bytes(&mut c15, 1, iv);

    let meta = build_backup_metadata(app_version, jid_suffix, backup_version);

    let mut prefix = Vec::new();
    pb_field_varint(&mut prefix, 1, 1);
    pb_field_bytes(&mut prefix, 3, &c15);
    pb_field_bytes(&mut prefix, 4, &meta);
    prefix
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn encrypt_backup_blob(
    prefix_proto: &[u8],
    with_feature_flag: bool,
    aes_key: &[u8; 32],
    iv: &[u8; 16],
    compressed_payload: &[u8],
    trailing_footer: &[u8],
) -> Vec<u8> {
    assert!(prefix_proto.len() <= 255);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(aes_key));
    let nonce = Nonce::from_slice(&iv[..12]);
    let ciphertext = cipher.encrypt(nonce, compressed_payload).unwrap();

    let mut blob = Vec::new();
    blob.push(prefix_proto.len() as u8);
    if with_feature_flag {
        blob.push(0x01);
    }
    blob.extend_from_slice(prefix_proto);
    blob.extend_from_slice(&ciphertext);
    blob.extend_from_slice(trailing_footer);
    blob
}

fn create_synthetic_whatsapp_sqlite(dir: &Path) -> Vec<u8> {
    let db_path = dir.join("source_msgstore.db");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE chat (
            _id INTEGER PRIMARY KEY,
            raw_string_jid TEXT NOT NULL,
            subject TEXT
        );
        CREATE TABLE message (
            _id INTEGER PRIMARY KEY,
            chat_row_id INTEGER NOT NULL,
            from_me INTEGER NOT NULL,
            timestamp INTEGER NOT NULL,
            text_data TEXT
        );
        INSERT INTO chat VALUES (1, '15551234567@s.whatsapp.net', 'Alice');
        INSERT INTO chat VALUES (2, '15559876543-1700000000@g.us', 'Incident Response');
        INSERT INTO message VALUES (101, 1, 0, 1730000001000, 'Meet at the north entrance at 14:00.');
        INSERT INTO message VALUES (102, 1, 1, 1730000060000, 'Confirmed, bringing the signed manifest.');
        INSERT INTO message VALUES (103, 2, 0, 1730000120000, 'Backup archive checksum verified: 9f86d08188.');",
    )
    .unwrap();
    drop(conn);
    fs::read(&db_path).unwrap()
}

fn make_android_158_keyfile(final_32: &[u8; 32]) -> Vec<u8> {
    let mut keyfile = vec![0x42u8; 158];
    keyfile[..30].copy_from_slice(b"WhatsAppAndroidKeyHeader000000");
    keyfile[126..158].copy_from_slice(final_32);
    keyfile
}

fn assert_dir_empty(dir: &Path) {
    let entries: Vec<_> = fs::read_dir(dir).unwrap().collect();
    assert!(
        entries.is_empty(),
        "expected output directory to have zero leftover files/dirs, found: {entries:?}"
    );
}

fn cfg(
    decrypt: bool,
    e2ee_hex: Option<String>,
    key_hex: Option<String>,
    out_dir: Option<PathBuf>,
) -> Config {
    Config {
        whatsapp_decrypt: decrypt,
        max_input_bytes: None,
        whatsapp_e2ee_key_hex: e2ee_hex,
        whatsapp_key_hex: key_hex,
        output_directory: out_dir,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn hkdf_sha256_crypt15_backup_encryption_test_vector() {
    let root_key: [u8; 32] = hex::decode(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    )
    .unwrap()
    .try_into()
    .unwrap();

    let derived = derive_crypt15_aes_key(&root_key);
    assert_eq!(
        hex::encode(derived.as_slice()),
        "4e54c0777a7214dfdf0af5b6e153acfa2fbdac603fea6fd1630b824e5c29eef5"
    );
}

#[test]
fn crypt14_with_feature_flag_and_md5_footer_recovers_via_android_keyfile_and_direct_hex() {
    let tmp = tempfile::tempdir().unwrap();
    let sqlite_bytes = create_synthetic_whatsapp_sqlite(tmp.path());
    let expected_sha256 = hex::encode(Sha256::digest(&sqlite_bytes));
    let compressed = zlib_compress(&sqlite_bytes);

    let aes_key = [0x3Au8; 32];
    let iv = [0x11u8; 16];
    let prefix = build_c14_prefix(&iv, true, "2.24.18.78", "42", 1);
    let md5_footer = [0xDEu8; 16];
    let blob = encrypt_backup_blob(&prefix, true, &aes_key, &iv, &compressed, &md5_footer);

    let staged_dir = tmp.path().join("stage1");
    let out_dir1 = tmp.path().join("out1");
    fs::create_dir(&staged_dir).unwrap();
    fs::create_dir(&out_dir1).unwrap();

    let backup_path = staged_dir.join("msgstore.db.crypt14");
    let keyfile_path = staged_dir.join("key");
    fs::write(&backup_path, &blob).unwrap();
    fs::write(&keyfile_path, make_android_158_keyfile(&aes_key)).unwrap();

    // 1. Decrypt via staged 158-byte Android `key` companion
    let input = Input {
        input_id: "c14-keyfile-input".into(),
        object_id: None,
        staged_path: backup_path.clone(),
        companions: vec![keyfile_path],
        metadata: Map::from_iter([
            (
                "source_path".into(),
                json!("Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt14"),
            ),
            (
                "companion_source_paths".into(),
                json!({"key": "data/data/com.whatsapp/files/key"}),
            ),
        ]),
    };
    let config = cfg(true, None, None, Some(out_dir1.clone()));

    let res = process(&input, &config, &AtomicBool::new(false)).unwrap();
    assert_eq!(res.artifact.kind, "file.decrypted");
    assert_eq!(res.artifact.sensitivity, "restricted");
    assert_eq!(res.artifact.attributes["decryption_state"], "recovered");
    assert_eq!(res.artifact.attributes["decryption_authenticated"], true);
    assert_eq!(res.artifact.attributes["crypt_version"], 14);
    assert_eq!(res.artifact.attributes["key_type"], 0);
    assert_eq!(res.artifact.attributes["app_version"], "2.24.18.78");
    assert_eq!(res.artifact.attributes["jid_suffix"], "42");
    assert_eq!(res.artifact.attributes["backup_version"], 1);
    assert_eq!(res.artifact.attributes["footer_bytes_trimmed"], 16);
    assert_eq!(res.artifact.attributes["tables"], json!(["chat", "message"]));
    assert_eq!(res.artifact.attributes["sha256"], expected_sha256);
    assert_eq!(res.artifact.attributes["size"], sqlite_bytes.len() as u64);
    assert_eq!(res.artifact.attributes["materialized"], true);
    assert_eq!(
        res.artifact.attributes["key_recovery_method"],
        "android_keyfile_companion"
    );

    let derived = res.derived.expect("derived file must be emitted");
    assert_eq!(derived.name, "msgstore.db");
    assert_eq!(derived.relationship, "decrypted_copy");
    assert_eq!(derived.sensitivity, "restricted");
    assert_eq!(derived.mime_type, SQLITE_MIME_TYPE);
    assert_eq!(derived.sha256, expected_sha256);
    assert_eq!(derived.size, sqlite_bytes.len() as u64);
    assert!(derived.relative_path.ends_with("/msgstore.db"));

    // Verify exported SQLite file is a real readable database with expected rows
    let conn = Connection::open_with_flags(&derived.path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let msg_count: i64 = conn
        .query_row("SELECT count(*) FROM message", [], |r| r.get(0))
        .unwrap();
    let first_text: String = conn
        .query_row("SELECT text_data FROM message WHERE _id = 101", [], |r| {
            r.get(0)
        })
        .unwrap();
    let chat_subject: String = conn
        .query_row("SELECT subject FROM chat WHERE _id = 2", [], |r| r.get(0))
        .unwrap();
    assert_eq!(msg_count, 3);
    assert_eq!(first_text, "Meet at the north entrance at 14:00.");
    assert_eq!(chat_subject, "Incident Response");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = fs::symlink_metadata(&derived.path).unwrap().permissions().mode() & 0o777;
        let dir_mode = fs::symlink_metadata(derived.path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    // 2. Decrypt the exact same backup via direct `whatsappKeyHex` (without companion)
    let out_dir2 = tmp.path().join("out2");
    fs::create_dir(&out_dir2).unwrap();
    let direct_input = Input {
        input_id: "c14-direct-hex".into(),
        object_id: None,
        staged_path: backup_path,
        companions: vec![],
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("WhatsApp/Databases/msgstore.db.crypt14"),
        )]),
    };
    let direct_config = cfg(true, None, Some(hex::encode(aes_key)), Some(out_dir2));
    let res2 = process(&direct_input, &direct_config, &AtomicBool::new(false)).unwrap();
    assert_eq!(
        res2.artifact.attributes["key_recovery_method"],
        "whatsapp_key_hex"
    );
    assert_eq!(res2.derived.unwrap().sha256, expected_sha256);
}

#[test]
fn crypt14_without_feature_flag_byte_and_without_key_type_recovers_wa_db() {
    let tmp = tempfile::tempdir().unwrap();
    let sqlite_bytes = create_synthetic_whatsapp_sqlite(tmp.path());
    let compressed = zlib_compress(&sqlite_bytes);

    let aes_key = [0x55u8; 32];
    let iv = [0x22u8; 16];
    // Older crypt14 layout: no 0x01 feature flag byte and proto3 omitted default key_type=0
    let prefix = build_c14_prefix(&iv, false, "2.21.11.17", "99", 1);
    let blob = encrypt_backup_blob(&prefix, false, &aes_key, &iv, &compressed, &[]);

    let backup_path = tmp.path().join("wa.db.crypt14");
    let out_dir = tmp.path().join("out");
    fs::create_dir(&out_dir).unwrap();
    fs::write(&backup_path, &blob).unwrap();

    let parsed = parse_backup_header(&blob, Some(14)).unwrap();
    assert_eq!(parsed.crypt_version, 14);
    assert_eq!(parsed.key_type, 0);
    assert!(!parsed.has_feature_flag);
    assert_eq!(parsed.app_version.as_deref(), Some("2.21.11.17"));
    assert_eq!(parsed.jid_suffix.as_deref(), Some("99"));

    let input = Input {
        input_id: "wa-c14-legacy".into(),
        object_id: None,
        staged_path: backup_path,
        companions: vec![],
        metadata: Map::new(),
    };
    let config = cfg(true, None, Some(hex::encode(aes_key)), Some(out_dir));
    let res = process(&input, &config, &AtomicBool::new(false)).unwrap();
    assert_eq!(res.artifact.attributes["has_feature_flag"], false);
    assert_eq!(res.artifact.attributes["footer_bytes_trimmed"], 0);
    let derived = res.derived.unwrap();
    assert_eq!(derived.name, "wa.db");
}

#[test]
fn crypt15_recovers_via_e2ee_hex_and_staged_encrypted_backup_key_158_and_32_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let sqlite_bytes = create_synthetic_whatsapp_sqlite(tmp.path());
    let expected_sha256 = hex::encode(Sha256::digest(&sqlite_bytes));
    let compressed = zlib_compress(&sqlite_bytes);

    let root_key: [u8; 32] = [0x7Eu8; 32];
    let derived_aes_key = derive_crypt15_aes_key(&root_key);
    let iv = [0x99u8; 16];
    let prefix = build_c15_prefix(&iv, "2.25.3.82", "07", 2);
    let blob = encrypt_backup_blob(&prefix, true, &derived_aes_key, &iv, &compressed, &[]);

    let stage = tmp.path().join("stage");
    fs::create_dir(&stage).unwrap();
    let backup_path = stage.join("msgstore.db.crypt15");
    fs::write(&backup_path, &blob).unwrap();

    // 1. 64-hex whatsappE2eeKeyHex
    let out1 = tmp.path().join("out_e2ee");
    fs::create_dir(&out1).unwrap();
    let res1 = process(
        &Input {
            input_id: "c15-e2ee-hex".into(),
            object_id: None,
            staged_path: backup_path.clone(),
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt15"),
            )]),
        },
        &cfg(true, Some(hex::encode(root_key)), None, Some(out1)),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(res1.artifact.attributes["crypt_version"], 15);
    assert_eq!(res1.artifact.attributes["key_type"], 1);
    assert_eq!(res1.artifact.attributes["app_version"], "2.25.3.82");
    assert_eq!(res1.artifact.attributes["jid_suffix"], "07");
    assert_eq!(res1.artifact.attributes["backup_version"], 2);
    assert_eq!(
        res1.artifact.attributes["key_recovery_method"],
        "whatsapp_e2ee_key_hex"
    );
    let derived1 = res1.derived.unwrap();
    assert_eq!(derived1.name, "msgstore.db");
    assert_eq!(derived1.sha256, expected_sha256);

    // 2. Staged 158-byte `encrypted_backup.key` companion
    let keyfile_path = stage.join("encrypted_backup.key");
    fs::write(&keyfile_path, make_android_158_keyfile(&root_key)).unwrap();
    let out2 = tmp.path().join("out_158");
    fs::create_dir(&out2).unwrap();
    let res2 = process(
        &Input {
            input_id: "c15-keyfile-158".into(),
            object_id: None,
            staged_path: backup_path.clone(),
            companions: vec![keyfile_path.clone()],
            metadata: Map::new(),
        },
        &cfg(true, None, None, Some(out2)),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(
        res2.artifact.attributes["key_recovery_method"],
        "android_encrypted_backup_key_companion"
    );
    assert_eq!(res2.derived.unwrap().sha256, expected_sha256);

    // 3. Staged 32-byte raw `encrypted_backup.key` companion
    fs::write(&keyfile_path, root_key).unwrap();
    let out3 = tmp.path().join("out_32");
    fs::create_dir(&out3).unwrap();
    let res3 = process(
        &Input {
            input_id: "c15-keyfile-32".into(),
            object_id: None,
            staged_path: backup_path.clone(),
            companions: vec![keyfile_path],
            metadata: Map::new(),
        },
        &cfg(true, None, None, Some(out3)),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(res3.derived.unwrap().sha256, expected_sha256);

    // 4. Pre-derived 64-hex `whatsappKeyHex` on crypt15
    let out4 = tmp.path().join("out_prederived");
    fs::create_dir(&out4).unwrap();
    let res4 = process(
        &Input {
            input_id: "c15-prederived".into(),
            object_id: None,
            staged_path: backup_path,
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg(
            true,
            None,
            Some(hex::encode(derived_aes_key.as_slice())),
            Some(out4),
        ),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(res4.derived.unwrap().sha256, expected_sha256);
}

#[test]
fn inventory_mode_extracts_header_metadata_without_decrypting_and_rejects_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let iv = [0x44u8; 16];
    let prefix = build_c15_prefix(&iv, "2.24.22.79", "55", 2);
    // Append opaque ciphertext bytes; inventory mode must never attempt decryption.
    let mut blob = Vec::new();
    blob.push(prefix.len() as u8);
    blob.push(0x01);
    blob.extend_from_slice(&prefix);
    blob.extend_from_slice(&vec![0xCCu8; 8192]);

    let backup_path = tmp.path().join("msgstore.db.crypt15");
    fs::write(&backup_path, &blob).unwrap();

    // Inventory mode rejects any supplied secret in config
    assert_eq!(
        validate_config(&cfg(false, Some(hex::encode([0x11u8; 32])), None, None)),
        Err(Failure::InvalidConfig)
    );
    assert_eq!(
        validate_config(&cfg(false, None, Some(hex::encode([0x11u8; 32])), None)),
        Err(Failure::InvalidConfig)
    );

    let res = process(
        &Input {
            input_id: "inv-c15".into(),
            object_id: None,
            staged_path: backup_path,
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("WhatsApp/Databases/msgstore.db.crypt15"),
            )]),
        },
        &Config::default(),
        &AtomicBool::new(false),
    )
    .unwrap();

    assert!(res.derived.is_none());
    assert_eq!(res.stats.derived_files, 0);
    assert_eq!(res.stats.bytes_read, 4096); // Bounded 4 KiB header read!
    assert_eq!(res.artifact.sensitivity, "restricted");
    assert_eq!(
        res.artifact.attributes["decryption_state"],
        "decryption_disabled"
    );
    assert_eq!(res.artifact.attributes["crypt_version"], 15);
    assert_eq!(res.artifact.attributes["key_type"], 1);
    assert_eq!(res.artifact.attributes["app_version"], "2.24.22.79");
    assert_eq!(res.artifact.attributes["jid_suffix"], "55");
    assert_eq!(res.artifact.attributes["backup_version"], 2);
    assert_eq!(res.artifact.attributes["has_iv"], true);
    assert_eq!(res.artifact.attributes["materialized"], false);
}

#[test]
fn wrong_key_tampered_tag_non_sqlite_corrupt_sqlite_empty_db_and_zip_bomb_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let sqlite_bytes = create_synthetic_whatsapp_sqlite(tmp.path());
    let compressed_sqlite = zlib_compress(&sqlite_bytes);

    let aes_key = [0x61u8; 32];
    let wrong_key = [0x62u8; 32];
    let iv = [0x33u8; 16];
    let prefix = build_c14_prefix(&iv, true, "2.24.10.1", "11", 1);

    // 1. Wrong key -> DecryptionFailed, no exported file
    let out_wrong = tmp.path().join("out_wrong");
    fs::create_dir(&out_wrong).unwrap();
    let good_blob = encrypt_backup_blob(&prefix, true, &aes_key, &iv, &compressed_sqlite, &[]);
    let p_good = tmp.path().join("msgstore.db.crypt14");
    fs::write(&p_good, &good_blob).unwrap();

    let err = process(
        &Input {
            input_id: "wrong-key".into(),
            object_id: None,
            staged_path: p_good.clone(),
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg(true, None, Some(hex::encode(wrong_key)), Some(out_wrong.clone())),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::DecryptionFailed));
    assert_dir_empty(&out_wrong);

    // 2. Tampered GCM tag -> DecryptionFailed, no exported file
    let mut tampered_blob = good_blob.clone();
    let last = tampered_blob.len() - 1;
    tampered_blob[last] ^= 0x01;
    let p_tampered = tmp.path().join("tampered.db.crypt14");
    fs::write(&p_tampered, &tampered_blob).unwrap();
    let out_tampered = tmp.path().join("out_tampered");
    fs::create_dir(&out_tampered).unwrap();

    let err = process(
        &Input {
            input_id: "tampered-tag".into(),
            object_id: None,
            staged_path: p_tampered,
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg(true, None, Some(hex::encode(aes_key)), Some(out_tampered.clone())),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::DecryptionFailed));
    assert_dir_empty(&out_tampered);

    // 3. Authenticated zlib-compressed non-SQLite payload -> InvalidSqlite, no exported file
    let non_sqlite_blob = encrypt_backup_blob(
        &prefix,
        true,
        &aes_key,
        &iv,
        &zlib_compress(b"This is definitely not a SQLite database payload."),
        &[],
    );
    let p_non_sqlite = tmp.path().join("nonsqlite.db.crypt14");
    fs::write(&p_non_sqlite, &non_sqlite_blob).unwrap();
    let out_non_sqlite = tmp.path().join("out_non_sqlite");
    fs::create_dir(&out_non_sqlite).unwrap();

    let err = process(
        &Input {
            input_id: "non-sqlite".into(),
            object_id: None,
            staged_path: p_non_sqlite,
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg(true, None, Some(hex::encode(aes_key)), Some(out_non_sqlite.clone())),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::InvalidSqlite));
    assert_dir_empty(&out_non_sqlite);

    // 4. Authenticated SQLite magic + corrupt pages -> VerificationFailed, temp file deleted
    let mut corrupt_sqlite = Vec::from(&b"SQLite format 3\0"[..]);
    corrupt_sqlite.extend_from_slice(&[0xFFu8; 4080]);
    let corrupt_blob = encrypt_backup_blob(
        &prefix,
        true,
        &aes_key,
        &iv,
        &zlib_compress(&corrupt_sqlite),
        &[],
    );
    let p_corrupt = tmp.path().join("corrupt.db.crypt14");
    fs::write(&p_corrupt, &corrupt_blob).unwrap();
    let out_corrupt = tmp.path().join("out_corrupt");
    fs::create_dir(&out_corrupt).unwrap();

    let err = process(
        &Input {
            input_id: "corrupt-sqlite".into(),
            object_id: None,
            staged_path: p_corrupt,
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg(true, None, Some(hex::encode(aes_key)), Some(out_corrupt.clone())),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::VerificationFailed));
    assert_dir_empty(&out_corrupt);

    // 5. Valid SQLite DB with ZERO user tables -> VerificationFailed, temp file deleted
    let empty_db_path = tmp.path().join("empty_schema.db");
    let empty_conn = Connection::open(&empty_db_path).unwrap();
    empty_conn
        .execute_batch("CREATE TABLE temp_marker(id INT); DROP TABLE temp_marker;")
        .unwrap();
    drop(empty_conn);
    let empty_db_bytes = fs::read(&empty_db_path).unwrap();
    let empty_blob = encrypt_backup_blob(
        &prefix,
        true,
        &aes_key,
        &iv,
        &zlib_compress(&empty_db_bytes),
        &[],
    );
    let p_empty = tmp.path().join("empty.db.crypt14");
    fs::write(&p_empty, &empty_blob).unwrap();
    let out_empty = tmp.path().join("out_empty");
    fs::create_dir(&out_empty).unwrap();

    let err = process(
        &Input {
            input_id: "empty-sqlite".into(),
            object_id: None,
            staged_path: p_empty,
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg(true, None, Some(hex::encode(aes_key)), Some(out_empty.clone())),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::VerificationFailed));
    assert_dir_empty(&out_empty);

    // 6. Zip-bomb expansion limit (> 100:1 over ciphertext size) -> ExpansionLimitExceeded, no file
    let mut bomb = Vec::with_capacity(2 * 1024 * 1024);
    bomb.extend_from_slice(b"SQLite format 3\0");
    bomb.resize(2 * 1024 * 1024, 0u8);
    let compressed_bomb = zlib_compress(&bomb);
    assert!(
        (bomb.len() as u64) > (compressed_bomb.len() as u64 + 16) * 100,
        "fixture must exceed 100:1 ratio"
    );
    let bomb_blob = encrypt_backup_blob(&prefix, true, &aes_key, &iv, &compressed_bomb, &[]);
    let p_bomb = tmp.path().join("bomb.db.crypt14");
    fs::write(&p_bomb, &bomb_blob).unwrap();
    let out_bomb = tmp.path().join("out_bomb");
    fs::create_dir(&out_bomb).unwrap();

    let err = process(
        &Input {
            input_id: "zip-bomb".into(),
            object_id: None,
            staged_path: p_bomb,
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg(true, None, Some(hex::encode(aes_key)), Some(out_bomb.clone())),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::ExpansionLimitExceeded));
    assert_dir_empty(&out_bomb);
}

#[test]
fn mutual_exclusivity_invalid_keyfile_plaintext_rejection_and_cancellation() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    fs::create_dir(&out).unwrap();

    // Both hex keys supplied simultaneously -> InvalidConfig
    assert_eq!(
        validate_config(&cfg(
            true,
            Some(hex::encode([0x11u8; 32])),
            Some(hex::encode([0x22u8; 32])),
            Some(out.clone()),
        )),
        Err(Failure::InvalidConfig)
    );

    // Config key + staged keyfile companion -> UnsafeCompanions
    let iv = [0x12u8; 16];
    let prefix = build_c14_prefix(&iv, true, "2.24.1.1", "01", 1);
    let blob = encrypt_backup_blob(&prefix, true, &[0x11u8; 32], &iv, b"placeholder", &[]);
    let backup_path = tmp.path().join("msgstore.db.crypt14");
    let key_path = tmp.path().join("key");
    fs::write(&backup_path, &blob).unwrap();
    fs::write(&key_path, make_android_158_keyfile(&[0x11u8; 32])).unwrap();

    let err = process(
        &Input {
            input_id: "mutually-exclusive".into(),
            object_id: None,
            staged_path: backup_path.clone(),
            companions: vec![key_path.clone()],
            metadata: Map::new(),
        },
        &cfg(true, None, Some(hex::encode([0x11u8; 32])), Some(out.clone())),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::UnsafeCompanions));

    // Wrong keyfile length (not 158 bytes for `key`) -> InvalidKeyfile
    fs::write(&key_path, vec![0xAAu8; 64]).unwrap();
    let err = process(
        &Input {
            input_id: "bad-keyfile-len".into(),
            object_id: None,
            staged_path: backup_path.clone(),
            companions: vec![key_path.clone()],
            metadata: Map::new(),
        },
        &cfg(true, None, None, Some(out.clone())),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::InvalidKeyfile));

    // Plaintext SQLite file masquerading as .crypt14 -> InvalidHeader
    let sqlite_bytes = create_synthetic_whatsapp_sqlite(tmp.path());
    let fake_c14 = tmp.path().join("plaintext.db.crypt14");
    fs::write(&fake_c14, &sqlite_bytes).unwrap();
    let err = process(
        &Input {
            input_id: "plaintext-masquerade".into(),
            object_id: None,
            staged_path: fake_c14,
            companions: vec![],
            metadata: Map::new(),
        },
        &Config::default(),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::InvalidHeader));

    // Cancellation stops before work begins
    let err = process(
        &Input {
            input_id: "cancelled-run".into(),
            object_id: None,
            staged_path: backup_path,
            companions: vec![],
            metadata: Map::new(),
        },
        &cfg(true, None, Some(hex::encode([0x11u8; 32])), Some(out.clone())),
        &AtomicBool::new(true),
    )
    .err();
    assert_eq!(err, Some(Failure::Cancelled));
    assert_dir_empty(&out);
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_for_staged_backup_keyfile_and_output_directory() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let real_out = tmp.path().join("real_out");
    let link_out = tmp.path().join("link_out");
    fs::create_dir(&real_out).unwrap();
    symlink(&real_out, &link_out).unwrap();

    // Symlinked outputDirectory -> InvalidConfig
    assert_eq!(
        validate_config(&cfg(
            true,
            None,
            Some(hex::encode([0x33u8; 32])),
            Some(link_out),
        )),
        Err(Failure::InvalidConfig)
    );

    // Symlinked staged backup -> UnsafeCompanions
    let iv = [0x44u8; 16];
    let prefix = build_c14_prefix(&iv, true, "2.24.5.1", "88", 1);
    let blob = encrypt_backup_blob(&prefix, true, &[0x33u8; 32], &iv, b"data", &[]);
    let real_backup = tmp.path().join("real.db.crypt14");
    let link_backup = tmp.path().join("msgstore.db.crypt14");
    fs::write(&real_backup, &blob).unwrap();
    symlink(&real_backup, &link_backup).unwrap();

    let err = process(
        &Input {
            input_id: "symlink-backup".into(),
            object_id: None,
            staged_path: link_backup,
            companions: vec![],
            metadata: Map::new(),
        },
        &Config::default(),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::UnsafeCompanions));

    // Symlinked keyfile companion -> UnsafeCompanions
    let real_key = tmp.path().join("outside_key");
    let link_key = tmp.path().join("key");
    fs::write(&real_key, make_android_158_keyfile(&[0x33u8; 32])).unwrap();
    symlink(&real_key, &link_key).unwrap();

    let err = process(
        &Input {
            input_id: "symlink-keyfile".into(),
            object_id: None,
            staged_path: real_backup,
            companions: vec![link_key],
            metadata: Map::new(),
        },
        &cfg(true, None, None, Some(real_out)),
        &AtomicBool::new(false),
    )
    .err();
    assert_eq!(err, Some(Failure::UnsafeCompanions));
}

#[test]
fn rejects_relative_output_dir_and_oversized_keyfile_and_companion_outside_stage() {
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(
        validate_config(&cfg(
            true,
            None,
            Some(hex::encode([0x11u8; 32])),
            Some(PathBuf::from("relative/output")),
        )),
        Err(Failure::InvalidConfig)
    );

    let stage_a = tmp.path().join("stage_a");
    let stage_b = tmp.path().join("stage_b");
    let out = tmp.path().join("out");
    fs::create_dir(&stage_a).unwrap();
    fs::create_dir(&stage_b).unwrap();
    fs::create_dir(&out).unwrap();

    let iv = [0x10u8; 16];
    let prefix = build_c14_prefix(&iv, true, "2.24.1.1", "01", 1);
    let blob = encrypt_backup_blob(&prefix, true, &[0x11u8; 32], &iv, b"data", &[]);
    let backup = stage_a.join("msgstore.db.crypt14");
    fs::write(&backup, &blob).unwrap();

    // Companion in a different directory -> UnsafeCompanions
    let outside_key = stage_b.join("key");
    fs::write(&outside_key, make_android_158_keyfile(&[0x11u8; 32])).unwrap();
    assert_eq!(
        process(
            &Input {
                input_id: "outside-companion".into(),
                object_id: None,
                staged_path: backup.clone(),
                companions: vec![outside_key],
                metadata: Map::new(),
            },
            &cfg(true, None, None, Some(out.clone())),
            &AtomicBool::new(false),
        )
        .err(),
        Some(Failure::UnsafeCompanions)
    );

    // Oversized keyfile (> 1 KiB) -> InputTooLarge
    let huge_key = stage_a.join("key");
    fs::write(&huge_key, vec![0xAAu8; 2048]).unwrap();
    assert_eq!(
        process(
            &Input {
                input_id: "huge-key".into(),
                object_id: None,
                staged_path: backup,
                companions: vec![huge_key],
                metadata: Map::new(),
            },
            &cfg(true, None, None, Some(out)),
            &AtomicBool::new(false),
        )
        .err(),
        Some(Failure::InputTooLarge)
    );
}
