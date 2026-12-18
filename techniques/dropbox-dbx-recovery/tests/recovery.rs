use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use aes::Aes256;
use cbc::cipher::{
    BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use hmac::{Hmac, Mac};
use martyrdom_dropbox_dbx_recovery::{
    Config, DROPBOX_DBX_FIXED_SALT, DROPBOX_DBX_PEPPER, DROPBOX_KS_DPAPI_ENTROPY,
    DROPBOX_KS_DV0_ENTROPY, Failure, Input, KsEnvelopeKind, derive_dbx_key_pbkdf2_sha1,
    derive_dbx_key_pbkdf2_sha512, parse_dropbox_ks_envelope, process,
};
use martyrdom_windows_dpapi::{
    decrypt_classic_dpapi_blob, derive_dpapi_prekeys_from_nt_hash,
    derive_dpapi_prekeys_from_password,
};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, json};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use tempfile::TempDir;

const TEST_SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const TEST_GUID: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const TEST_GUID_BYTES: [u8; 16] = [
    0x33, 0xF1, 0x9F, 0x5E, 0xE3, 0x40, 0xBE, 0x4A, 0x8A, 0x2E, 0x2B, 0x4E, 0x62, 0xBD, 0x0C, 0xC6,
];
const DPAPI_PROVIDER_GUID: [u8; 16] = [
    0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB,
];

fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn ms_derive_sha512(prekey: &[u8], salt: &[u8], rounds: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 1u32;
    while out.len() < n {
        let mut first = salt.to_vec();
        first.extend_from_slice(&counter.to_be_bytes());
        counter += 1;
        let mut block = hmac_sha512(prekey, &first);
        for _ in 1..rounds {
            let actual = hmac_sha512(prekey, &block);
            for (a, b) in block.iter_mut().zip(&actual) {
                *a ^= *b;
            }
        }
        out.extend_from_slice(&block);
    }
    out.truncate(n);
    out
}

fn build_synthetic_masterkey(guid: &str, prekey: &[u8; 20], master_key: &[u8; 64]) -> Vec<u8> {
    let salt = [0x31u8; 16];
    let hmac_salt = [0x42u8; 16];
    let first = hmac_sha512(prekey, &hmac_salt);
    let stored = hmac_sha512(&first, master_key);
    let mut clear = Vec::with_capacity(16 + 64 + 64);
    clear.extend_from_slice(&hmac_salt);
    clear.extend_from_slice(&stored);
    clear.extend_from_slice(master_key);

    let derived = ms_derive_sha512(prekey, &salt, 4000, 48);
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..48])
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&clear);

    let mut sub = Vec::new();
    sub.extend_from_slice(&2u32.to_le_bytes());
    sub.extend_from_slice(&salt);
    sub.extend_from_slice(&4000u32.to_le_bytes());
    sub.extend_from_slice(&0x800Eu32.to_le_bytes());
    sub.extend_from_slice(&0x6610u32.to_le_bytes());
    sub.extend_from_slice(&ciphertext);

    let mut file = vec![0u8; 128];
    file[0..4].copy_from_slice(&2u32.to_le_bytes());
    let utf: Vec<u8> = guid
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    file[12..12 + utf.len()].copy_from_slice(&utf);
    file[96..104].copy_from_slice(&(sub.len() as u64).to_le_bytes());
    file.extend_from_slice(&sub);
    file
}

fn build_synthetic_dpapi_blob(
    master_key: &[u8; 64],
    plaintext: &[u8],
    entropy: Option<&[u8]>,
) -> Vec<u8> {
    let salt = [0x17u8; 32];
    let hmac2_salt = [0x29u8; 32];
    let mk_sha1: [u8; 20] = Sha1::digest(master_key).into();

    let mut enc_input = salt.to_vec();
    if let Some(e) = entropy {
        enc_input.extend_from_slice(e);
    }
    let session_key = hmac_sha512(&mk_sha1, &enc_input);
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&session_key[..32], &[0u8; 16])
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut blob = Vec::new();
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&DPAPI_PROVIDER_GUID);
    let to_sign_start = blob.len();

    blob.extend_from_slice(&1u32.to_le_bytes()); // masterkey version
    blob.extend_from_slice(&TEST_GUID_BYTES);
    blob.extend_from_slice(&0u32.to_le_bytes()); // flags
    blob.extend_from_slice(&2u32.to_le_bytes()); // desc len
    blob.extend_from_slice(&[0u8, 0u8]); // empty UTF-16LE description
    blob.extend_from_slice(&0x6610u32.to_le_bytes()); // CALG_AES_256
    blob.extend_from_slice(&256u32.to_le_bytes());
    blob.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&0u32.to_le_bytes()); // hmac_key len
    blob.extend_from_slice(&0x800Eu32.to_le_bytes()); // CALG_SHA_512
    blob.extend_from_slice(&512u32.to_le_bytes());
    blob.extend_from_slice(&(hmac2_salt.len() as u32).to_le_bytes());
    blob.extend_from_slice(&hmac2_salt);
    blob.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    blob.extend_from_slice(&ciphertext);

    let to_sign = &blob[to_sign_start..];
    let mut sig_msg = hmac2_salt.to_vec();
    if let Some(e) = entropy {
        sig_msg.extend_from_slice(e);
    }
    sig_msg.extend_from_slice(to_sign);
    let signature = hmac_sha512(&mk_sha1, &sig_msg);

    blob.extend_from_slice(&(signature.len() as u32).to_le_bytes());
    blob.extend_from_slice(&signature);
    blob
}

/// Build a minimal valid Windows Registry hive (`regf`/`hbin`) containing
/// `Software\Dropbox\ks` with REG_BINARY value `Client = ks_bytes`.
fn build_synthetic_ntuser_hive(ks_bytes: &[u8]) -> Vec<u8> {
    const STAMP: u64 = 133_486_382_450_000_000;
    const HBIN_SIZE: usize = 8192;

    fn aligned(n: usize) -> usize {
        (n + 7) & !7
    }

    struct Builder {
        hbin: Vec<u8>,
        cursor: usize,
    }

    impl Builder {
        fn new() -> Self {
            let mut hbin = vec![0u8; HBIN_SIZE];
            hbin[0..4].copy_from_slice(b"hbin");
            hbin[4..8].copy_from_slice(&0u32.to_le_bytes());
            hbin[8..12].copy_from_slice(&(HBIN_SIZE as u32).to_le_bytes());
            hbin[20..28].copy_from_slice(&STAMP.to_le_bytes());
            Self { hbin, cursor: 32 }
        }

        fn alloc(&mut self, size: usize) -> usize {
            let off = self.cursor;
            self.cursor += aligned(size);
            assert!(self.cursor <= HBIN_SIZE - 8);
            off
        }

        fn put(&mut self, offset: usize, data: &[u8]) {
            self.hbin[offset..offset + data.len()].copy_from_slice(data);
        }

        fn add_nk(
            &mut self,
            name: &str,
            parent: i32,
            root: bool,
            children: &[usize],
            values: &[(&str, &[u8])],
        ) -> usize {
            let name_bytes = name.as_bytes();
            let key_size = aligned(80 + name_bytes.len());
            let offset = self.alloc(key_size);

            let child_list = if !children.is_empty() {
                let sz = aligned(8 + children.len() * 4);
                let off = self.alloc(sz);
                let mut cell = Vec::with_capacity(sz);
                cell.extend_from_slice(&(-(sz as i32)).to_le_bytes());
                cell.extend_from_slice(b"li");
                cell.extend_from_slice(&(children.len() as u16).to_le_bytes());
                for &child_off in children {
                    cell.extend_from_slice(&(child_off as u32).to_le_bytes());
                }
                self.put(off, &cell);
                Some(off as u32)
            } else {
                None
            };

            let value_list = if !values.is_empty() {
                let mut value_offsets = Vec::with_capacity(values.len());
                for &(vname, vdata) in values {
                    let vn = vname.as_bytes();
                    let vk_size = aligned(24 + vn.len());
                    let vk_off = self.alloc(vk_size);
                    let data_size = aligned(4 + vdata.len());
                    let data_off = self.alloc(data_size);

                    let mut vk = Vec::with_capacity(vk_size);
                    vk.extend_from_slice(&(-(vk_size as i32)).to_le_bytes());
                    vk.extend_from_slice(b"vk");
                    vk.extend_from_slice(&(vn.len() as u16).to_le_bytes());
                    vk.extend_from_slice(&(vdata.len() as u32).to_le_bytes());
                    vk.extend_from_slice(&(data_off as u32).to_le_bytes());
                    vk.extend_from_slice(&3u32.to_le_bytes()); // REG_BINARY
                    vk.extend_from_slice(&1u16.to_le_bytes()); // ASCII name flag
                    vk.extend_from_slice(&0u16.to_le_bytes());
                    vk.extend_from_slice(vn);
                    self.put(vk_off, &vk);

                    let mut dc = Vec::with_capacity(data_size);
                    dc.extend_from_slice(&(-(data_size as i32)).to_le_bytes());
                    dc.extend_from_slice(vdata);
                    self.put(data_off, &dc);

                    value_offsets.push(vk_off as u32);
                }
                let vl_size = aligned(4 + value_offsets.len() * 4);
                let vl_off = self.alloc(vl_size);
                let mut vl = Vec::with_capacity(vl_size);
                vl.extend_from_slice(&(-(vl_size as i32)).to_le_bytes());
                for vo in value_offsets {
                    vl.extend_from_slice(&vo.to_le_bytes());
                }
                self.put(vl_off, &vl);
                Some(vl_off as i32)
            } else {
                None
            };

            let flags: u16 = 0x20 | if root { 0x04 } else { 0 };
            let mut nk = Vec::with_capacity(key_size);
            nk.extend_from_slice(&(-(key_size as i32)).to_le_bytes());
            nk.extend_from_slice(b"nk");
            nk.extend_from_slice(&flags.to_le_bytes());
            nk.extend_from_slice(&STAMP.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&parent.to_le_bytes());
            nk.extend_from_slice(&(children.len() as u32).to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&child_list.unwrap_or(0xFFFF_FFFF).to_le_bytes());
            nk.extend_from_slice(&(-1i32).to_le_bytes());
            nk.extend_from_slice(&(values.len() as u32).to_le_bytes());
            nk.extend_from_slice(&value_list.unwrap_or(-1).to_le_bytes());
            nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            nk.extend_from_slice(&(-1i32).to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&0u32.to_le_bytes());
            nk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            nk.extend_from_slice(&0u16.to_le_bytes());
            nk.extend_from_slice(name_bytes);
            self.put(offset, &nk);
            offset
        }
    }

    // Build bottom-up so child offsets are known; patch parent pointers afterward.
    let mut b = Builder::new();
    let ks_off = b.add_nk("ks", 0, false, &[], &[("Client", ks_bytes)]);
    let dropbox_off = b.add_nk("Dropbox", 0, false, &[ks_off], &[]);
    let software_off = b.add_nk("Software", 0, false, &[dropbox_off], &[]);
    let root_off = b.add_nk("NTUSER", -1, true, &[software_off], &[]);

    // Patch parent offsets (offset + 20 within each nk cell).
    b.put(software_off + 20, &(root_off as i32).to_le_bytes());
    b.put(dropbox_off + 20, &(software_off as i32).to_le_bytes());
    b.put(ks_off + 20, &(dropbox_off as i32).to_le_bytes());

    let rem = (HBIN_SIZE - b.cursor) as i32;
    b.put(b.cursor, &rem.to_le_bytes());

    let mut base = vec![0u8; 4096];
    base[0..4].copy_from_slice(b"regf");
    base[4..8].copy_from_slice(&1u32.to_le_bytes());
    base[8..12].copy_from_slice(&1u32.to_le_bytes());
    base[12..20].copy_from_slice(&STAMP.to_le_bytes());
    base[20..24].copy_from_slice(&1u32.to_le_bytes());
    base[24..28].copy_from_slice(&5u32.to_le_bytes());
    base[28..32].copy_from_slice(&0u32.to_le_bytes());
    base[32..36].copy_from_slice(&1u32.to_le_bytes());
    base[36..40].copy_from_slice(&(root_off as i32).to_le_bytes());
    base[40..44].copy_from_slice(&(HBIN_SIZE as u32).to_le_bytes());
    base[44..48].copy_from_slice(&1u32.to_le_bytes());

    let mut checksum = 0u32;
    for chunk in base[0..508].chunks_exact(4) {
        checksum ^= u32::from_le_bytes(chunk.try_into().unwrap());
    }
    checksum = match checksum {
        0 => 1,
        0xFFFF_FFFF => 0xFFFF_FFFE,
        v => v,
    };
    base[508..512].copy_from_slice(&checksum.to_le_bytes());

    base.extend_from_slice(&b.hbin);
    base
}

fn create_encrypted_dbx(
    path: &Path,
    key: &[u8; 32],
    compatibility: i32,
    page_size: u32,
    kdf_iter: u32,
    wal: bool,
    populate: bool,
) -> Option<Connection> {
    let key_hex = hex::encode(key);
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA key = \"x'{key_hex}'\"; \
         PRAGMA cipher_compatibility = {compatibility}; \
         PRAGMA cipher_page_size = {page_size}; \
         PRAGMA kdf_iter = {kdf_iter}; \
         CREATE TABLE file_journal(id INTEGER PRIMARY KEY, server_path TEXT, local_size INTEGER); \
         CREATE TABLE config(key TEXT PRIMARY KEY, value TEXT);"
    ))
    .unwrap();
    if populate {
        conn.execute_batch(
            "INSERT INTO file_journal VALUES(1, '/Work/quarterly-report.pdf', 4096); \
             INSERT INTO config VALUES('host_id', 'synthetic-host-01');",
        )
        .unwrap();
    }
    if wal {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; \
             PRAGMA wal_autocheckpoint=0; \
             PRAGMA wal_checkpoint(TRUNCATE); \
             INSERT INTO file_journal VALUES(2, '/Work/wal-only-note.txt', 512);",
        )
        .unwrap();
        Some(conn)
    } else {
        drop(conn);
        None
    }
}

fn run(input: &Input, config: &Config) -> Result<martyrdom_dropbox_dbx_recovery::ResultFrames, Failure> {
    process(input, config, &AtomicBool::new(false))
}

fn setup_direct(
    name: &str,
    compatibility: i32,
    page_size: u32,
    kdf_iter: u32,
    wal: bool,
    populate: bool,
) -> (TempDir, Input, Config, [u8; 32], Option<Connection>) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join(name);
    let output = dir.path().join("output");
    fs::create_dir(&output).unwrap();
    let key = [0x5Au8; 32];
    let held = create_encrypted_dbx(&db, &key, compatibility, page_size, kdf_iter, wal, populate);
    let source = format!("Users/Alice/AppData/Local/Dropbox/instance1/{name}");
    let mut comp_paths = Map::new();
    let mut companions = Vec::new();
    if wal {
        for suffix in ["-wal", "-shm"] {
            let sidecar_name = format!("{name}{suffix}");
            let sidecar = dir.path().join(&sidecar_name);
            assert!(sidecar.exists());
            comp_paths.insert(
                sidecar_name.clone(),
                json!(format!(
                    "Users/Alice/AppData/Local/Dropbox/instance1/{sidecar_name}"
                )),
            );
            companions.push(sidecar);
        }
    }
    let input = Input {
        input_id: format!("dropbox-direct-{name}"),
        object_id: None,
        staged_path: db,
        companions,
        metadata: Map::from_iter([
            ("source_path".into(), json!(source)),
            ("companion_source_paths".into(), json!(comp_paths)),
        ]),
    };
    let config = Config {
        dropbox_decrypt: true,
        max_input_bytes: None,
        dropbox_dbx_key_hex: Some(hex::encode(key)),
        dropbox_ks_blob_hex: None,
        dpapi_password: None,
        dpapi_nt_hash_hex: None,
        dpapi_prekey_hex: None,
        output_directory: Some(output),
    };
    (dir, input, config, key, held)
}

#[test]
fn synthetic_dpapi_blob_builder_roundtrips_with_and_without_entropy() {
    let mk = [0xABu8; 64];
    let payload = [0x12u8; 16];
    let blob_entropy = build_synthetic_dpapi_blob(&mk, &payload, Some(&DROPBOX_KS_DPAPI_ENTROPY));
    let clear = decrypt_classic_dpapi_blob(&blob_entropy, &mk, Some(&DROPBOX_KS_DPAPI_ENTROPY))
        .unwrap();
    assert_eq!(clear.as_slice(), &payload);
    assert!(decrypt_classic_dpapi_blob(&blob_entropy, &mk, None).is_err());

    let blob_plain = build_synthetic_dpapi_blob(&mk, &payload, None);
    let clear_plain = decrypt_classic_dpapi_blob(&blob_plain, &mk, None).unwrap();
    assert_eq!(clear_plain.as_slice(), &payload);
}

#[test]
fn direct_hex_key_decrypts_filecache_sqlcipher4_and_sqlcipher3() {
    // SQLCipher 4 default (page 4096, kdf 256000)
    let (_dir, input, config, key, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    let result = run(&input, &config).unwrap();
    let derived = result.derived.unwrap();
    let artifact_json = serde_json::to_string(&result.artifact).unwrap();
    assert_eq!(result.artifact.sensitivity, "restricted");
    assert_eq!(result.artifact.attributes["decryption_state"], "decrypted");
    assert_eq!(result.artifact.attributes["database_family"], "filecache.dbx");
    assert_eq!(result.artifact.attributes["sqlcipher_compatibility"], 4);
    assert_eq!(
        result.artifact.attributes["table_names"],
        json!(["config", "file_journal"])
    );
    assert_eq!(derived.relationship, "decrypted_copy");
    assert!(!artifact_json.contains(&hex::encode(key)));
    assert!(!derived.relative_path.contains("Alice"));
    let exported_bytes = fs::read(&derived.path).unwrap();
    assert!(exported_bytes.starts_with(b"SQLite format 3\0"));
    assert_eq!(derived.size, exported_bytes.len() as u64);
    assert_eq!(derived.sha256, hex::encode(Sha256::digest(&exported_bytes)));

    let plain = Connection::open_with_flags(&derived.path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let path_val: String = plain
        .query_row(
            "SELECT server_path FROM file_journal WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(path_val, "/Work/quarterly-report.pdf");

    // SQLCipher 3 with Dropbox page size 1024 and kdf_iter 4000
    let (_dir3, input3, config3, _, _held3) =
        setup_direct("filecache.dbx", 3, 1024, 4000, false, true);
    let res3 = run(&input3, &config3).unwrap();
    assert_eq!(res3.artifact.attributes["sqlcipher_compatibility"], 3);
    assert_eq!(res3.artifact.attributes["sqlcipher_page_size"], 1024);
    assert!(fs::read(res3.derived.unwrap().path).unwrap().starts_with(b"SQLite format 3\0"));
}

#[test]
fn dpapi_ntuser_ks_v10_length_prefixed_with_password_decrypts_filecache() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output");
    fs::create_dir(&output).unwrap();

    let password = "ExaminerSyntheticPassword!42";
    let prekeys = derive_dpapi_prekeys_from_password(password, TEST_SID).unwrap();
    let master_key = [0xCDu8; 64];
    let mk_file = build_synthetic_masterkey(TEST_GUID, &prekeys.local, &master_key);

    let user_key: [u8; 16] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];
    let db_key = derive_dbx_key_pbkdf2_sha512(&user_key, DROPBOX_DBX_PEPPER);

    let dpapi_blob =
        build_synthetic_dpapi_blob(&master_key, &user_key, Some(&DROPBOX_KS_DPAPI_ENTROPY));
    let mut ks_blob = Vec::with_capacity(5 + dpapi_blob.len());
    ks_blob.push(0x0A);
    ks_blob.extend_from_slice(&(dpapi_blob.len() as u32).to_le_bytes());
    ks_blob.extend_from_slice(&dpapi_blob);

    let (_, envelope) = parse_dropbox_ks_envelope(&ks_blob).unwrap();
    assert_eq!(envelope, KsEnvelopeKind::Version10LengthPrefixed);

    let ntuser_bytes = build_synthetic_ntuser_hive(&ks_blob);

    let db_path = dir.path().join("filecache.dbx");
    let ntuser_path = dir.path().join("NTUSER.DAT");
    let mk_path = dir.path().join(TEST_GUID);
    create_encrypted_dbx(&db_path, &db_key, 4, 1024, 4000, false, true);
    fs::write(&ntuser_path, &ntuser_bytes).unwrap();
    fs::write(&mk_path, &mk_file).unwrap();

    let input = Input {
        input_id: "dpapi-ntuser-v10".into(),
        object_id: None,
        staged_path: db_path,
        companions: vec![ntuser_path, mk_path],
        metadata: Map::from_iter([
            (
                "source_path".into(),
                json!("C:/Users/Alice/AppData/Local/Dropbox/instance1/filecache.dbx"),
            ),
            (
                "companion_source_paths".into(),
                json!({
                    "NTUSER.DAT": "C:/Users/Alice/NTUSER.DAT",
                    (TEST_GUID): format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{TEST_SID}/{TEST_GUID}"),
                }),
            ),
        ]),
    };

    let config = Config {
        dropbox_decrypt: true,
        max_input_bytes: None,
        dropbox_dbx_key_hex: None,
        dropbox_ks_blob_hex: None,
        dpapi_password: Some(password.into()),
        dpapi_nt_hash_hex: None,
        dpapi_prekey_hex: None,
        output_directory: Some(output),
    };

    let result = run(&input, &config).unwrap();
    let artifact_json = serde_json::to_string(&result.artifact).unwrap();
    assert_eq!(result.artifact.sensitivity, "restricted");
    assert_eq!(result.artifact.attributes["key_recovery_method"], "windows_dpapi_ntuser_ks");
    assert_eq!(result.artifact.attributes["key_derivation"], "pbkdf2_hmac_sha512_1066_dbx");
    assert_eq!(result.artifact.attributes["ks_envelope"], "ks_v10_length_prefixed");
    assert!(!artifact_json.contains(password));
    assert!(!artifact_json.contains(&hex::encode(user_key)));
    assert!(!artifact_json.contains(&hex::encode(*db_key)));

    let derived = result.derived.unwrap();
    let plain = Connection::open_with_flags(&derived.path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let host: String = plain
        .query_row("SELECT value FROM config WHERE key = 'host_id'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(host, "synthetic-host-01");
}

#[test]
fn dpapi_ntuser_ks_v11_direct_with_nt_hash_and_fixed_salt_decrypts_config_dbx() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output");
    fs::create_dir(&output).unwrap();

    let nt_hash = [0x33u8; 16];
    let prekeys = derive_dpapi_prekeys_from_nt_hash(&nt_hash, TEST_SID).unwrap();
    let master_key = [0x77u8; 64];
    let mk_file = build_synthetic_masterkey(TEST_GUID, &prekeys.domain, &master_key);

    let user_key = [0x44u8; 16];
    let db_key = derive_dbx_key_pbkdf2_sha512(&user_key, &DROPBOX_DBX_FIXED_SALT);

    let dpapi_blob =
        build_synthetic_dpapi_blob(&master_key, &user_key, Some(&DROPBOX_KS_DV0_ENTROPY));
    let mut ks_blob = Vec::with_capacity(1 + dpapi_blob.len());
    ks_blob.push(0x0B); // v11 direct DPAPI
    ks_blob.extend_from_slice(&dpapi_blob);

    let (_, envelope) = parse_dropbox_ks_envelope(&ks_blob).unwrap();
    assert_eq!(envelope, KsEnvelopeKind::Version11Direct);

    let ntuser_bytes = build_synthetic_ntuser_hive(&ks_blob);
    let db_path = dir.path().join("config.dbx");
    let ntuser_path = dir.path().join("NTUSER.DAT");
    let mk_path = dir.path().join(TEST_GUID);
    create_encrypted_dbx(&db_path, &db_key, 3, 1024, 64000, false, true);
    fs::write(&ntuser_path, &ntuser_bytes).unwrap();
    fs::write(&mk_path, &mk_file).unwrap();

    let input = Input {
        input_id: "dpapi-nt-hash-v11".into(),
        object_id: None,
        staged_path: db_path,
        companions: vec![ntuser_path, mk_path],
        metadata: Map::from_iter([
            (
                "source_path".into(),
                json!("Users/Bob/AppData/Roaming/Dropbox/instance1/config.dbx"),
            ),
            (
                "companion_source_paths".into(),
                json!({
                    "NTUSER.DAT": "Users/Bob/NTUSER.DAT",
                    (TEST_GUID): format!("Users/Bob/AppData/Roaming/Microsoft/Protect/{TEST_SID}/{TEST_GUID}"),
                }),
            ),
        ]),
    };
    let config = Config {
        dropbox_decrypt: true,
        max_input_bytes: None,
        dropbox_dbx_key_hex: None,
        dropbox_ks_blob_hex: None,
        dpapi_password: None,
        dpapi_nt_hash_hex: Some(hex::encode(nt_hash)),
        dpapi_prekey_hex: None,
        output_directory: Some(output),
    };

    let result = run(&input, &config).unwrap();
    assert_eq!(result.artifact.attributes["database_family"], "config.dbx");
    assert_eq!(
        result.artifact.attributes["key_derivation"],
        "pbkdf2_hmac_sha512_1066_fixed_salt"
    );
    assert_eq!(result.artifact.attributes["ks_envelope"], "ks_v11_direct_dpapi");
    assert!(result.derived.is_some());
}

#[test]
fn dpapi_ks_blob_hex_and_staged_ks_companion_with_direct_32byte_key_work() {
    let dir = tempfile::tempdir().unwrap();
    let output1 = dir.path().join("out1");
    let output2 = dir.path().join("out2");
    fs::create_dir(&output1).unwrap();
    fs::create_dir(&output2).unwrap();

    let prekey = [0x99u8; 20];
    let master_key = [0xEEu8; 64];
    let mk_file = build_synthetic_masterkey(TEST_GUID, &prekey, &master_key);
    let raw_db_key = [0x22u8; 32];
    let dpapi_blob = build_synthetic_dpapi_blob(&master_key, &raw_db_key, None);

    // 1. Direct triage directory + dropboxKsBlobHex
    let db_path = dir.path().join("sigstore.dbx");
    let mk_path = dir.path().join(TEST_GUID);
    create_encrypted_dbx(&db_path, &raw_db_key, 4, 4096, 256000, false, true);
    fs::write(&mk_path, &mk_file).unwrap();

    let input_hex = Input {
        input_id: "triage-ks-hex".into(),
        object_id: None,
        staged_path: db_path.clone(),
        companions: vec![mk_path.clone()],
        metadata: Map::from_iter([
            ("source_path".into(), json!("sigstore.dbx")),
            (
                "companion_source_paths".into(),
                json!({
                    (TEST_GUID): format!("Microsoft/Protect/{TEST_SID}/{TEST_GUID}")
                }),
            ),
        ]),
    };
    let config_hex = Config {
        dropbox_decrypt: true,
        max_input_bytes: None,
        dropbox_dbx_key_hex: None,
        dropbox_ks_blob_hex: Some(hex::encode(&dpapi_blob)),
        dpapi_password: None,
        dpapi_nt_hash_hex: None,
        dpapi_prekey_hex: Some(hex::encode(prekey)),
        output_directory: Some(output1),
    };
    let res1 = run(&input_hex, &config_hex).unwrap();
    assert_eq!(res1.artifact.attributes["key_recovery_method"], "windows_dpapi_ks_blob_hex");
    assert_eq!(res1.artifact.attributes["key_derivation"], "dpapi_direct_32byte_key");
    assert_eq!(res1.artifact.attributes["ks_envelope"], "raw_dpapi_blob");

    // 2. Staged ks raw blob companion (`ks_Client`)
    let ks_path = dir.path().join("ks_Client");
    let mut ks_v10 = vec![0x0A];
    ks_v10.extend_from_slice(&dpapi_blob);
    fs::write(&ks_path, &ks_v10).unwrap();

    let input_comp = Input {
        input_id: "triage-ks-companion".into(),
        object_id: None,
        staged_path: db_path,
        companions: vec![ks_path, mk_path],
        metadata: Map::from_iter([
            ("source_path".into(), json!("Dropbox/sigstore.dbx")),
            (
                "companion_source_paths".into(),
                json!({
                    "ks_Client": "Dropbox/ks_Client",
                    (TEST_GUID): format!("Microsoft/Protect/{TEST_SID}/{TEST_GUID}")
                }),
            ),
        ]),
    };
    let config_comp = Config {
        dropbox_decrypt: true,
        max_input_bytes: None,
        dropbox_dbx_key_hex: None,
        dropbox_ks_blob_hex: None,
        dpapi_password: None,
        dpapi_nt_hash_hex: None,
        dpapi_prekey_hex: Some(hex::encode(prekey)),
        output_directory: Some(output2),
    };
    let res2 = run(&input_comp, &config_comp).unwrap();
    assert_eq!(res2.artifact.attributes["key_recovery_method"], "windows_dpapi_ks_companion");
    assert_eq!(res2.artifact.attributes["ks_envelope"], "ks_v10_direct_dpapi");
}

#[test]
fn wal_companion_rows_exported_without_modifying_evidence() {
    let (_dir, input, config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, true, true);
    let before_sha = hex::encode(Sha256::digest(fs::read(&input.staged_path).unwrap()));
    let result = run(&input, &config).unwrap();
    let after_sha = hex::encode(Sha256::digest(fs::read(&input.staged_path).unwrap()));
    assert_eq!(before_sha, after_sha);

    let plain = Connection::open_with_flags(
        result.derived.unwrap().path,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let wal_row: String = plain
        .query_row(
            "SELECT server_path FROM file_journal WHERE id = 2",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(wal_row, "/Work/wal-only-note.txt");
}

#[test]
fn all_five_dropbox_dbx_families_and_uppercase_basenames_accepted() {
    for name in [
        "FILECACHE.DBX",
        "config.dbx",
        "aggregation.dbx",
        "deleted.dbx",
        "sigstore.dbx",
    ] {
        let (_dir, input, config, _, _held) = setup_direct(name, 4, 4096, 256000, false, true);
        let res = run(&input, &config).unwrap();
        assert_eq!(
            res.artifact.attributes["database_family"],
            name.to_ascii_lowercase()
        );
        assert!(res.derived.is_some());
    }
}

#[test]
fn wrong_key_tampered_db_empty_schema_and_plaintext_leave_no_exported_file() {
    // Wrong key
    let (_dir, input, mut config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    config.dropbox_dbx_key_hex = Some(hex::encode([0x11u8; 32]));
    assert_eq!(run(&input, &config).err(), Some(Failure::VerificationFailed));
    assert!(
        fs::read_dir(config.output_directory.as_ref().unwrap())
            .unwrap()
            .next()
            .is_none()
    );

    // Tampered ciphertext
    let (_dir, input, config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    let mut bytes = fs::read(&input.staged_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&input.staged_path, bytes).unwrap();
    assert_eq!(run(&input, &config).err(), Some(Failure::VerificationFailed));
    assert!(
        fs::read_dir(config.output_directory.as_ref().unwrap())
            .unwrap()
            .next()
            .is_none()
    );

    // Authenticated SQLCipher DB with only empty user tables -> UnsupportedSchema
    let (_dir, input, config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, false);
    assert_eq!(run(&input, &config).err(), Some(Failure::UnsupportedSchema));
    assert!(
        fs::read_dir(config.output_directory.as_ref().unwrap())
            .unwrap()
            .next()
            .is_none()
    );

    // Unencrypted plaintext SQLite database refused
    let (_dir, input, config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    fs::remove_file(&input.staged_path).unwrap();
    let plain = Connection::open(&input.staged_path).unwrap();
    plain
        .execute_batch("CREATE TABLE file_journal(id INTEGER); INSERT INTO file_journal VALUES(1);")
        .unwrap();
    drop(plain);
    assert_eq!(run(&input, &config).err(), Some(Failure::VerificationFailed));

    // Existing output never overwritten
    let (_dir, input, config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    let first = run(&input, &config).unwrap().derived.unwrap();
    let first_bytes = fs::read(&first.path).unwrap();
    assert_eq!(run(&input, &config).err(), Some(Failure::ExportFailed));
    assert_eq!(fs::read(&first.path).unwrap(), first_bytes);
}

#[test]
fn inventory_only_mode_emits_bounded_restricted_artifact_without_secrets() {
    let (_dir, input, mut config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);

    // Secrets must be rejected when dropboxDecrypt is false.
    config.dropbox_decrypt = false;
    assert_eq!(run(&input, &config).err(), Some(Failure::InvalidConfig));

    config.dropbox_dbx_key_hex = None;
    config.output_directory = None;
    let res = run(&input, &config).unwrap();
    assert!(res.derived.is_none());
    assert_eq!(res.artifact.sensitivity, "restricted");
    assert_eq!(res.artifact.attributes["application"], "Dropbox");
    assert_eq!(
        res.artifact.attributes["decryption_state"],
        "decryption_disabled"
    );
    assert_eq!(res.artifact.attributes["encrypted_header"], true);
    assert_eq!(res.artifact.attributes["materialized"], false);
}

#[test]
fn symlink_path_traversal_unknown_ks_and_cross_user_companions_fail_closed() {
    // Path traversal in source_path
    let (_dir, mut input, config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    input.metadata.insert(
        "source_path".into(),
        json!("Users/Alice/../../etc/Dropbox/filecache.dbx"),
    );
    assert_eq!(run(&input, &config).err(), Some(Failure::UnsupportedInput));

    // Path traversal in companion_source_paths
    let (_dir, mut input, config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, true, true);
    input
        .metadata
        .get_mut("companion_source_paths")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(
            "filecache.dbx-wal".into(),
            json!("Users/Alice/AppData/Local/Dropbox/../filecache.dbx-wal"),
        );
    assert_eq!(run(&input, &config).err(), Some(Failure::UnsafeCompanions));

    // Cross-user NTUSER.DAT rejected
    let (_dir, mut input, mut config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    let nt_path = input.staged_path.parent().unwrap().join("NTUSER.DAT");
    fs::write(&nt_path, b"regf-placeholder").unwrap();
    input.companions.push(nt_path);
    input
        .metadata
        .get_mut("companion_source_paths")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert("NTUSER.DAT".into(), json!("Users/Bob/NTUSER.DAT"));
    config.dropbox_dbx_key_hex = None;
    config.dpapi_password = Some("pw".into());
    assert_eq!(run(&input, &config).err(), Some(Failure::UnsafeCompanions));

    // Cross-user masterkey rejected
    let (_dir, mut input, mut config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    let mk_path = input.staged_path.parent().unwrap().join(TEST_GUID);
    fs::write(&mk_path, b"placeholder").unwrap();
    input.companions.push(mk_path);
    input
        .metadata
        .get_mut("companion_source_paths")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(
            TEST_GUID.into(),
            json!(format!(
                "Users/Bob/AppData/Roaming/Microsoft/Protect/{TEST_SID}/{TEST_GUID}"
            )),
        );
    config.dropbox_dbx_key_hex = None;
    config.dpapi_password = Some("pw".into());
    assert_eq!(run(&input, &config).err(), Some(Failure::UnsafeCompanions));

    // Direct key + staged masterkey companion rejected
    let (_dir, mut input, config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    let mk_path = input.staged_path.parent().unwrap().join(TEST_GUID);
    fs::write(&mk_path, b"placeholder").unwrap();
    input.companions.push(mk_path);
    input
        .metadata
        .get_mut("companion_source_paths")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(
            TEST_GUID.into(),
            json!(format!(
                "Users/Alice/AppData/Roaming/Microsoft/Protect/{TEST_SID}/{TEST_GUID}"
            )),
        );
    assert_eq!(run(&input, &config).err(), Some(Failure::UnsafeCompanions));

    // Unknown ks envelope fails closed
    assert_eq!(
        parse_dropbox_ks_envelope(&[0x99; 64]).err(),
        Some(Failure::InvalidKeystore)
    );

    // Mutually exclusive direct key and DPAPI password rejected
    let (_dir, input, mut config, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    config.dpapi_password = Some("pw".into());
    assert_eq!(run(&input, &config).err(), Some(Failure::InvalidConfig));

    // Relative output_directory rejected
    config.dpapi_password = None;
    config.output_directory = Some(PathBuf::from("relative/out"));
    assert_eq!(run(&input, &config).err(), Some(Failure::InvalidConfig));

    // Unix symlink checks
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let (dir, mut input, mut config, _, _held) =
            setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
        let link_db = dir.path().join("config.dbx");
        symlink(&input.staged_path, &link_db).unwrap();
        input.staged_path = link_db;
        input.metadata.insert(
            "source_path".into(),
            json!("Users/Alice/AppData/Local/Dropbox/instance1/config.dbx"),
        );
        assert_eq!(run(&input, &config).err(), Some(Failure::UnsafeCompanions));

        // Symlink output directory rejected
        let (dir2, input2, mut config2, _, _held2) =
            setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
        let link_out = dir2.path().join("out-link");
        symlink(config2.output_directory.as_ref().unwrap(), &link_out).unwrap();
        config2.output_directory = Some(link_out);
        assert_eq!(run(&input2, &config2).err(), Some(Failure::InvalidConfig));

        // Symlink companion rejected
        let (dir3, mut input3, config3, _, _held3) =
            setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
        let target_wal = dir3.path().join("real.wal");
        fs::write(&target_wal, b"placeholder").unwrap();
        let link_wal = dir3.path().join("filecache.dbx-wal");
        symlink(&target_wal, &link_wal).unwrap();
        input3.companions.push(link_wal);
        input3
            .metadata
            .get_mut("companion_source_paths")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                "filecache.dbx-wal".into(),
                json!("Users/Alice/AppData/Local/Dropbox/instance1/filecache.dbx-wal"),
            );
        assert_eq!(run(&input3, &config3).err(), Some(Failure::UnsafeCompanions));
        let _ = &mut config;
    }
}

#[test]
fn dpapi_wrong_password_missing_masterkey_shm_without_wal_and_cancelled_fail_closed() {
    // Wrong DPAPI password leaves output empty
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output");
    fs::create_dir(&output).unwrap();
    let prekeys = derive_dpapi_prekeys_from_password("CorrectPassword", TEST_SID).unwrap();
    let master_key = [0xABu8; 64];
    let mk_file = build_synthetic_masterkey(TEST_GUID, &prekeys.local, &master_key);
    let user_key = [0x11u8; 16];
    let db_key = derive_dbx_key_pbkdf2_sha1(&user_key, &DROPBOX_DBX_FIXED_SALT);
    let dpapi_blob =
        build_synthetic_dpapi_blob(&master_key, &user_key, Some(&DROPBOX_KS_DPAPI_ENTROPY));
    let mut ks_blob = vec![0x0A];
    ks_blob.extend_from_slice(&(dpapi_blob.len() as u32).to_le_bytes());
    ks_blob.extend_from_slice(&dpapi_blob);
    let db_path = dir.path().join("deleted.dbx");
    let mk_path = dir.path().join(TEST_GUID);
    create_encrypted_dbx(&db_path, &db_key, 3, 1024, 4000, false, true);
    fs::write(&mk_path, &mk_file).unwrap();

    let input = Input {
        input_id: "dpapi-fail-test".into(),
        object_id: None,
        staged_path: db_path.clone(),
        companions: vec![mk_path],
        metadata: Map::from_iter([
            ("source_path".into(), json!("deleted.dbx")),
            (
                "companion_source_paths".into(),
                json!({
                    (TEST_GUID): format!("Microsoft/Protect/{TEST_SID}/{TEST_GUID}")
                }),
            ),
        ]),
    };

    let bad_pw_config = Config {
        dropbox_decrypt: true,
        max_input_bytes: None,
        dropbox_dbx_key_hex: None,
        dropbox_ks_blob_hex: Some(hex::encode(&ks_blob)),
        dpapi_password: Some("WrongPassword".into()),
        dpapi_nt_hash_hex: None,
        dpapi_prekey_hex: None,
        output_directory: Some(output.clone()),
    };
    assert_eq!(run(&input, &bad_pw_config).err(), Some(Failure::RecoveryFailed));
    assert!(fs::read_dir(&output).unwrap().next().is_none());

    // Correct password succeeds with PBKDF2-HMAC-SHA1 fallback derivation
    let good_pw_config = Config {
        dropbox_decrypt: true,
        max_input_bytes: None,
        dropbox_dbx_key_hex: None,
        dropbox_ks_blob_hex: Some(hex::encode(&ks_blob)),
        dpapi_password: Some("CorrectPassword".into()),
        dpapi_nt_hash_hex: None,
        dpapi_prekey_hex: None,
        output_directory: Some(output.clone()),
    };
    let res = run(&input, &good_pw_config).unwrap();
    assert_eq!(
        res.artifact.attributes["key_derivation"],
        "pbkdf2_hmac_sha1_1066_fixed_salt"
    );

    // Missing masterkey companion -> MissingKey
    let no_mk_input = Input {
        input_id: "missing-mk".into(),
        object_id: None,
        staged_path: db_path,
        companions: vec![],
        metadata: Map::from_iter([
            ("source_path".into(), json!("deleted.dbx")),
            ("companion_source_paths".into(), json!({})),
        ]),
    };
    assert_eq!(run(&no_mk_input, &good_pw_config).err(), Some(Failure::MissingKey));

    // Malformed ks length prefix fails closed
    let mut bad_len_ks = ks_blob.clone();
    bad_len_ks[1] ^= 0x01;
    assert_eq!(
        parse_dropbox_ks_envelope(&bad_len_ks).err(),
        Some(Failure::InvalidKeystore)
    );

    // SHM without WAL rejected
    let (dir_shm, mut input_shm, config_shm, _, _held) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    let shm_path = dir_shm.path().join("filecache.dbx-shm");
    fs::write(&shm_path, vec![0u8; 32]).unwrap();
    input_shm.companions.push(shm_path);
    input_shm
        .metadata
        .get_mut("companion_source_paths")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(
            "filecache.dbx-shm".into(),
            json!("Users/Alice/AppData/Local/Dropbox/instance1/filecache.dbx-shm"),
        );
    assert_eq!(run(&input_shm, &config_shm).err(), Some(Failure::UnsafeCompanions));

    // Cancelled execution fails cleanly with Failure::Cancelled
    let (_dir_c, input_c, config_c, _, _held_c) =
        setup_direct("filecache.dbx", 4, 4096, 256000, false, true);
    assert_eq!(
        process(&input_c, &config_c, &AtomicBool::new(true)).err(),
        Some(Failure::Cancelled)
    );
    assert!(
        fs::read_dir(config_c.output_directory.as_ref().unwrap())
            .unwrap()
            .next()
            .is_none()
    );
}
