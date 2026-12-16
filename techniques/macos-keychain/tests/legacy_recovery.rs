use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use des::TdesEde3;
use martyrdom_macos_keychain::{
    CollectingSink, InputMessage, ParseConfig, PluginError, RecoveryConfig, parse_input,
    parse_input_with_recovery,
};
use pbkdf2::pbkdf2_hmac;
use serde_json::{Map, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

const PASSWORD: &str = "fixture-password";
const SALT: [u8; 20] = [0x31; 20];
const DB_KEY: [u8; 24] = [0x42; 24];
const RECORD_KEY: [u8; 24] = [0x53; 24];
const DB_IV: [u8; 8] = [0x64; 8];
const KEY_IV: [u8; 8] = [0x75; 8];
const SECRET_IV: [u8; 8] = [0x86; 8];
const MAGIC_IV: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];
const LABEL: [u8; 16] = [0x97; 16];

fn encrypt(key: &[u8], iv: &[u8], plain: &[u8]) -> Vec<u8> {
    cbc::Encryptor::<TdesEde3>::new_from_slices(key, iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plain)
}
fn put32(out: &mut [u8], at: usize, value: u32) {
    out[at..at + 4].copy_from_slice(&value.to_be_bytes())
}
fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn metadata_table(master: &[u8]) -> Vec<u8> {
    let mut plain = vec![0u8; 40];
    plain[..24].copy_from_slice(&DB_KEY);
    plain[24..].fill(0xa1);
    let cipher = encrypt(master, &DB_IV, &plain);
    assert_eq!(cipher.len(), 48);
    let mut table = vec![0u8; 56 + 92 + cipher.len()];
    let table_len = table.len() as u32;
    put32(&mut table, 0, table_len);
    put32(&mut table, 4, 0x8000_8000);
    let b = 56;
    put32(&mut table, b, 0xfade0711);
    put32(&mut table, b + 4, 1);
    put32(&mut table, b + 8, 92);
    put32(&mut table, b + 12, (92 + cipher.len()) as u32);
    table[b + 44..b + 64].copy_from_slice(&SALT);
    table[b + 64..b + 72].copy_from_slice(&DB_IV);
    table[b + 92..].copy_from_slice(&cipher);
    table
}
fn symmetric_table() -> Vec<u8> {
    let inner = encrypt(
        &DB_KEY,
        &KEY_IV,
        &[vec![0u8; 4], RECORD_KEY.to_vec()].concat(),
    );
    assert_eq!(inner.len(), 32);
    let first_plain = inner.into_iter().rev().collect::<Vec<_>>();
    let wrapped = encrypt(&DB_KEY, &MAGIC_IV, &first_plain);
    assert_eq!(wrapped.len(), 40);
    let total = 24 + wrapped.len();
    let mut body = vec![0u8; total + 28];
    put32(&mut body, 0, 0xfade0711);
    put32(&mut body, 4, 1);
    put32(&mut body, 8, 24);
    put32(&mut body, 12, total as u32);
    body[16..24].copy_from_slice(&KEY_IV);
    body[24..total].copy_from_slice(&wrapped);
    body[total + 8..total + 12].copy_from_slice(b"ssgp");
    body[total + 12..total + 28].copy_from_slice(&LABEL);
    let record_size = 132 + body.len();
    let mut table = vec![0u8; 32 + record_size];
    let table_len = table.len() as u32;
    put32(&mut table, 0, table_len);
    put32(&mut table, 4, 17);
    put32(&mut table, 8, 1);
    put32(&mut table, 28, 32);
    put32(&mut table, 32, record_size as u32);
    put32(&mut table, 36, 1);
    table[32 + 132..].copy_from_slice(&body);
    table
}
fn password_table(internet: bool, secret: &[u8]) -> Vec<u8> {
    let header = if internet { 104 } else { 88 };
    let encrypted = encrypt(&RECORD_KEY, &SECRET_IV, secret);
    let mut ssgp = Vec::new();
    ssgp.extend_from_slice(b"ssgp");
    ssgp.extend_from_slice(&LABEL);
    ssgp.extend_from_slice(&SECRET_IV);
    ssgp.extend_from_slice(&encrypted);
    let mut record = vec![0u8; header + ssgp.len()];
    record[header..].copy_from_slice(&ssgp);
    let account_offset = align4(record.len());
    record.resize(account_offset, 0);
    record.extend_from_slice(&7u32.to_be_bytes());
    record.extend_from_slice(b"analyst");
    while !record.len().is_multiple_of(4) {
        record.push(0)
    }
    let second_offset = record.len();
    let second = if internet {
        b"example.test".as_slice()
    } else {
        b"Chrome Safe Storage".as_slice()
    };
    record.extend_from_slice(&(second.len() as u32).to_be_bytes());
    record.extend_from_slice(second);
    while !record.len().is_multiple_of(4) {
        record.push(0)
    }
    let record_len = record.len();
    put32(&mut record, 0, record_len as u32);
    put32(&mut record, 4, if internet { 22 } else { 11 });
    put32(&mut record, 16, ssgp.len() as u32);
    put32(&mut record, 76, account_offset as u32);
    if internet {
        put32(&mut record, 84, second_offset as u32);
        put32(&mut record, 88, u32::from_be_bytes(*b"htps"));
        put32(&mut record, 96, 443)
    } else {
        put32(&mut record, 80, second_offset as u32)
    }
    let id = if internet { 0x8000_0001 } else { 0x8000_0000 };
    let mut table = vec![0u8; 32 + record.len()];
    let table_len = table.len() as u32;
    put32(&mut table, 0, table_len);
    put32(&mut table, 4, id);
    put32(&mut table, 8, 1);
    put32(&mut table, 28, 32);
    table[32..].copy_from_slice(&record);
    table
}
fn fixture(secret: &[u8]) -> (Vec<u8>, [u8; 24]) {
    let mut master = [0u8; 24];
    pbkdf2_hmac::<Sha1>(PASSWORD.as_bytes(), &SALT, 1000, &mut master);
    let tables = [
        metadata_table(&master),
        symmetric_table(),
        password_table(false, secret),
        password_table(true, b"internet-secret"),
    ];
    let schema_size = 8 + tables.len() * 4;
    let mut offsets = Vec::new();
    let mut relative = schema_size;
    for table in &tables {
        offsets.push(relative as u32);
        relative += table.len();
    }
    let mut file = vec![0u8; 20 + schema_size];
    file[..4].copy_from_slice(b"kych");
    put32(&mut file, 4, 1);
    put32(&mut file, 8, 16);
    put32(&mut file, 12, 20);
    put32(&mut file, 20, schema_size as u32);
    put32(&mut file, 24, tables.len() as u32);
    for (i, offset) in offsets.iter().enumerate() {
        put32(&mut file, 28 + i * 4, *offset)
    }
    for table in tables {
        file.extend(table)
    }
    (file, master)
}
fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(Sha256::digest(bytes))
}

fn export_fixture(directory: &Path) {
    let (bytes, master_key) = fixture(b"safe-storage-secret");
    let relative_path = Path::new("Users/Alice/Library/Keychains/login.keychain-db");
    let keychain_path = directory.join(relative_path);
    fs::create_dir_all(keychain_path.parent().unwrap()).unwrap();
    fs::write(&keychain_path, &bytes).unwrap();
    let manifest = json!({
        "files": {
            "Users/Alice/Library/Keychains/login.keychain-db": {
                "bytes": bytes.len(),
                "sha256": sha256_hex(&bytes),
            }
        },
        "password": PASSWORD,
        "masterKeyHex": hex_encode(master_key),
        "expectedArtifacts": [
            {
                "type": "os.keychain_item",
                "account": "analyst",
                "service": "Chrome Safe Storage",
                "secret": "safe-storage-secret",
            },
            {
                "type": "os.keychain_item",
                "account": "analyst",
                "server": "example.test",
                "protocolCode": "htps",
                "port": "443",
                "secret": "internet-secret",
            }
        ]
    });
    fs::write(
        directory.join("fixture.json"),
        format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap()),
    )
    .unwrap();
}

fn input(path: &Path) -> InputMessage {
    InputMessage {
        input_id: "legacy".into(),
        object_id: Some(json!("f")),
        staged_path: path.into(),
        companions: vec![],
        metadata: Map::from_iter([
            ("basename".into(), json!("login.keychain-db")),
            (
                "source_path".into(),
                json!("/Users/a/Library/Keychains/login.keychain-db"),
            ),
        ]),
    }
}

#[test]
#[ignore = "writes the deterministic coordinator fixture named by MARTYRDOM_EXPORT_MACOS_KEYCHAIN_FIXTURE_DIR"]
fn export_deterministic_fixture() {
    let directory = env::var_os("MARTYRDOM_EXPORT_MACOS_KEYCHAIN_FIXTURE_DIR")
        .expect("set MARTYRDOM_EXPORT_MACOS_KEYCHAIN_FIXTURE_DIR");
    export_fixture(Path::new(&directory));
}

#[test]
fn deterministic_fixture_bytes_are_stable() {
    let (bytes, master_key) = fixture(b"safe-storage-secret");
    assert_eq!(bytes.len(), 912);
    assert_eq!(
        sha256_hex(&bytes),
        "26d69b38a070778e7d85da63cad94808c517b704905c686b0b823c6ff344bb69"
    );
    assert_eq!(
        hex_encode(master_key),
        "b2f645a3e502e4d4bfdf09d0de820e8f99c0d6036211f55b"
    );
}

#[test]
fn password_and_master_key_recover_bounded_records() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("login.keychain-db");
    let (bytes, master) = fixture(b"safe-storage-secret");
    std::fs::write(&p, bytes).unwrap();
    for recovery in [
        RecoveryConfig {
            password: Some(PASSWORD),
            master_key: None,
        },
        RecoveryConfig {
            password: None,
            master_key: Some(&master),
        },
    ] {
        let mut sink = CollectingSink::default();
        let stats = parse_input_with_recovery(
            &input(&p),
            ParseConfig::default(),
            recovery,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 2);
        assert_eq!(
            sink.artifacts[0].attributes["secret"],
            "safe-storage-secret"
        );
        assert_eq!(
            sink.artifacts[0].attributes["service"],
            "Chrome Safe Storage"
        );
        assert_eq!(sink.artifacts[0].sensitivity, "highly_sensitive");
        assert_eq!(sink.artifacts[1].attributes["server"], "example.test");
        assert_eq!(sink.artifacts[1].attributes["secret"], "internet-secret");
    }
}
#[test]
fn no_secret_inventories_and_wrong_secret_fails_closed() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("login.keychain");
    let (bytes, _) = fixture(b"secret");
    std::fs::write(&p, bytes).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &input(&p),
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        sink.artifacts[0].attributes["decryption_state"],
        "requires_secret"
    );
    assert!(!sink.artifacts[0].attributes.contains_key("secret"));
    assert!(!sink.artifacts[0].attributes.contains_key("secretBase64"));
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input_with_recovery(
            &input(&p),
            ParseConfig::default(),
            RecoveryConfig {
                password: Some("wrong"),
                master_key: None
            },
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::KeychainLocked)
    ));
    assert!(sink.artifacts.is_empty());
}
#[test]
fn non_utf8_is_base64_and_cancellation_is_honoured() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("login.keychain-db");
    let (bytes, _) = fixture(&[0xff, 0, 1]);
    std::fs::write(&p, bytes).unwrap();
    let mut sink = CollectingSink::default();
    parse_input_with_recovery(
        &input(&p),
        ParseConfig::default(),
        RecoveryConfig {
            password: Some(PASSWORD),
            master_key: None,
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts[0].attributes["secretBase64"], "/wAB");
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input(&p),
            ParseConfig::default(),
            Arc::new(AtomicBool::new(true)),
            &mut sink
        ),
        Err(PluginError::Cancelled)
    ));
}
#[test]
fn malformed_offsets_and_dual_unlock_material_are_rejected() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("login.keychain-db");
    let (mut bytes, master) = fixture(b"secret");
    put32(&mut bytes, 28, u32::MAX);
    std::fs::write(&p, &bytes).unwrap();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input(&p),
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::Malformed(_))
    ));
    let (good, _) = fixture(b"secret");
    std::fs::write(&p, good).unwrap();
    assert!(matches!(
        parse_input_with_recovery(
            &input(&p),
            ParseConfig::default(),
            RecoveryConfig {
                password: Some(PASSWORD),
                master_key: Some(&master)
            },
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::InvalidConfig(_))
    ));
}
