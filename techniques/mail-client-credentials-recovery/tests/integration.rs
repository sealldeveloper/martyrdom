use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{
    BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use martyrdom_mail_client_credentials_recovery::{
    CollectingSink, InputMessage, PluginError, RecoveryConfig,
    nss::{
        NSS_CKA_ID, OID_AES256_CBC, OID_DES_EDE3_CBC, OID_HMAC_SHA256, OID_PBE_SHA1_3DES,
        OID_PBES2, OID_PBKDF2,
    },
    outlook::strip_outlook_dpapi_prefix,
    recover_input,
};
use martyrdom_windows_dpapi::derive_dpapi_prekeys_from_password;
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use sha1::{Digest as _, Sha1};
use sha2::Sha512;
use tempfile::tempdir;

const SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";
const GUID_USER: &str = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
const GUID_MACHINE: &str = "11223344-5566-7788-99aa-bbccddeeff00";
const USER_PASSWORD: &str = "AliceSyntheticPass#2026";
const MACHINE_PREKEY_HEX: &str = "e71d3b00909db78ad315f60171cf4f0873ecb9fe";
const MASTER_KEY_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";

// ============================================================================
// Synthetic ASN.1 DER & NSS key4.db builders
// ============================================================================

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xff {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_octets(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_uint(val: u32) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let first = raw.iter().position(|&b| b != 0).unwrap_or(3);
    let mut bytes = raw[first..].to_vec();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der_tlv(0x02, &bytes)
}

fn build_pbes2_item(
    global_salt: &[u8],
    password: &[u8],
    entry_salt: &[u8],
    iterations: u32,
    iv14: &[u8; 14],
    plaintext_aligned: &[u8],
) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(global_salt);
    hasher.update(password);
    let base = hasher.finalize();
    let key = pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(&base, entry_salt, iterations);
    let mut full_iv = [0u8; 16];
    full_iv[0] = 0x04;
    full_iv[1] = 0x0e;
    full_iv[2..].copy_from_slice(iv14);

    let ct = cbc::Encryptor::<Aes256>::new_from_slices(&key, &full_iv)
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(plaintext_aligned);

    let prf = der_seq(&[der_oid(OID_HMAC_SHA256)]);
    let kdf_params = der_seq(&[
        der_octets(entry_salt),
        der_uint(iterations),
        der_uint(32),
        prf,
    ]);
    let kdf = der_seq(&[der_oid(OID_PBKDF2), kdf_params]);
    let enc = der_seq(&[der_oid(OID_AES256_CBC), der_octets(iv14)]);
    let pbes2_params = der_seq(&[kdf, enc]);
    let alg = der_seq(&[der_oid(OID_PBES2), pbes2_params]);
    der_seq(&[alg, der_octets(&ct)])
}

fn hmac_sha1_test(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut mac = <Hmac<Sha1> as hmac::digest::KeyInit>::new_from_slice(key).unwrap();
    for p in parts {
        mac.update(p);
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    out
}

fn moz_3des_key_iv_test(global_salt: &[u8], password: &[u8], entry_salt: &[u8]) -> ([u8; 24], [u8; 8]) {
    let mut h = Sha1::new();
    h.update(global_salt);
    h.update(password);
    let hp = h.finalize();
    let mut padded = [0u8; 20];
    let n = entry_salt.len().min(20);
    padded[..n].copy_from_slice(&entry_salt[..n]);
    let mut h2 = Sha1::new();
    h2.update(hp);
    h2.update(entry_salt);
    let chp = h2.finalize();
    let k1 = hmac_sha1_test(&chp, &[&padded, entry_salt]);
    let tmp = hmac_sha1_test(&chp, &[&padded]);
    let k2 = hmac_sha1_test(&chp, &[&tmp, entry_salt]);
    let mut combined = [0u8; 40];
    combined[..20].copy_from_slice(&k1);
    combined[20..].copy_from_slice(&k2);
    let mut key = [0u8; 24];
    key.copy_from_slice(&combined[..24]);
    let mut iv = [0u8; 8];
    iv.copy_from_slice(&combined[32..]);
    (key, iv)
}

fn build_3des_pbe_item(
    global_salt: &[u8],
    password: &[u8],
    entry_salt: &[u8],
    plaintext_aligned: &[u8],
) -> Vec<u8> {
    let (key, iv) = moz_3des_key_iv_test(global_salt, password, entry_salt);
    let ct = cbc::Encryptor::<TdesEde3>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(plaintext_aligned);
    let params = der_seq(&[der_octets(entry_salt), der_uint(1)]);
    let alg = der_seq(&[der_oid(OID_PBE_SHA1_3DES), params]);
    der_seq(&[alg, der_octets(&ct)])
}

fn encrypt_sdr_3des(master_key: &[u8], iv: &[u8; 8], plaintext: &str) -> String {
    let ct = cbc::Encryptor::<TdesEde3>::new_from_slices(&master_key[..24], iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
    let alg = der_seq(&[der_oid(OID_DES_EDE3_CBC), der_octets(iv)]);
    let blob = der_seq(&[der_octets(NSS_CKA_ID), alg, der_octets(&ct)]);
    BASE64.encode(blob)
}

fn encrypt_sdr_aes256(master_key: &[u8; 32], iv: &[u8; 16], plaintext: &str) -> String {
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(master_key, iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
    let alg = der_seq(&[der_oid(OID_AES256_CBC), der_octets(iv)]);
    let blob = der_seq(&[der_octets(NSS_CKA_ID), alg, der_octets(&ct)]);
    BASE64.encode(blob)
}

fn create_synthetic_key4_pbes2(path: &Path, primary_password: &str, sdr_key: &[u8; 32]) {
    let global_salt = [0x11u8; 20];
    let check_salt = [0x22u8; 32];
    let key_salt = [0x33u8; 32];
    let iv1 = [0x44u8; 14];
    let iv2 = [0x55u8; 14];

    let check_item = build_pbes2_item(
        &global_salt,
        primary_password.as_bytes(),
        &check_salt,
        10,
        &iv1,
        b"password-check\x02\x02",
    );
    let key_item = build_pbes2_item(
        &global_salt,
        primary_password.as_bytes(),
        &key_salt,
        10,
        &iv2,
        sdr_key,
    );

    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE metadata (id TEXT PRIMARY KEY, item1 BLOB, item2 BLOB);
         CREATE TABLE nssPrivate (id INTEGER PRIMARY KEY, a11 BLOB, a102 BLOB);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO metadata (id, item1, item2) VALUES ('password', ?1, ?2)",
        rusqlite::params![global_salt.as_slice(), check_item.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO nssPrivate (a11, a102) VALUES (?1, ?2)",
        rusqlite::params![key_item.as_slice(), NSS_CKA_ID.as_slice()],
    )
    .unwrap();
}

fn create_synthetic_key4_legacy_3des(path: &Path, primary_password: &str, sdr_key: &[u8; 24]) {
    let global_salt = [0x77u8; 20];
    let check_salt = [0x88u8; 20];
    let key_salt = [0x99u8; 20];

    let check_item = build_3des_pbe_item(
        &global_salt,
        primary_password.as_bytes(),
        &check_salt,
        b"password-check\x02\x02",
    );
    let key_item = build_3des_pbe_item(
        &global_salt,
        primary_password.as_bytes(),
        &key_salt,
        sdr_key,
    );

    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE metadata (id TEXT PRIMARY KEY, item1 BLOB, item2 BLOB);
         CREATE TABLE nssPrivate (id INTEGER PRIMARY KEY, a11 BLOB, a102 BLOB);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO metadata (id, item1, item2) VALUES ('password', ?1, ?2)",
        rusqlite::params![global_salt.as_slice(), check_item.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO nssPrivate (a11, a102) VALUES (?1, ?2)",
        rusqlite::params![key_item.as_slice(), NSS_CKA_ID.as_slice()],
    )
    .unwrap();
}

// ============================================================================
// Synthetic DPAPI masterkey & blob builders
// ============================================================================

fn master_key_bytes() -> [u8; 64] {
    hex::decode(MASTER_KEY_HEX).unwrap().try_into().unwrap()
}

fn hmac_sha512(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn derive_mk_key(prekey: &[u8], salt: &[u8], rounds: u32, out_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut first = salt.to_vec();
        first.extend(counter.to_be_bytes());
        counter += 1;
        let mut block = hmac_sha512(prekey, &first);
        for _ in 1..rounds {
            let next = hmac_sha512(prekey, &block);
            for (a, b) in block.iter_mut().zip(&next) {
                *a ^= *b;
            }
        }
        out.extend(block);
    }
    out.truncate(out_len);
    out
}

fn build_synthetic_masterkey(guid: &str, prekey: &[u8; 20], master_key: &[u8; 64]) -> Vec<u8> {
    let salt = [0x31u8; 16];
    let hmac_salt = [0x42u8; 16];
    let first = hmac_sha512(prekey, &hmac_salt);
    let stored = hmac_sha512(&first, master_key);
    let mut clear = hmac_salt.to_vec();
    clear.extend(stored);
    clear.extend(master_key);

    let derived = derive_mk_key(prekey, &salt, 100, 48);
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..])
        .unwrap()
        .encrypt_padded_vec_mut::<NoPadding>(&clear);

    let mut sub = Vec::new();
    sub.extend(2u32.to_le_bytes());
    sub.extend(salt);
    sub.extend(100u32.to_le_bytes());
    sub.extend(0x800eu32.to_le_bytes());
    sub.extend(0x6610u32.to_le_bytes());
    sub.extend(ciphertext);

    let mut file = vec![0u8; 128];
    file[0..4].copy_from_slice(&2u32.to_le_bytes());
    let utf16_guid: Vec<u8> = guid.encode_utf16().flat_map(u16::to_le_bytes).collect();
    file[12..12 + utf16_guid.len()].copy_from_slice(&utf16_guid);
    file[96..104].copy_from_slice(&(sub.len() as u64).to_le_bytes());
    file.extend(sub);
    file
}

fn guid_to_mixed_endian(guid: &str) -> [u8; 16] {
    let parts: Vec<&str> = guid.split('-').collect();
    let d1 = u32::from_str_radix(parts[0], 16).unwrap();
    let d2 = u16::from_str_radix(parts[1], 16).unwrap();
    let d3 = u16::from_str_radix(parts[2], 16).unwrap();
    let d4 = hex::decode(parts[3]).unwrap();
    let d5 = hex::decode(parts[4]).unwrap();
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4);
    out[10..16].copy_from_slice(&d5);
    out
}

fn build_synthetic_dpapi_blob(
    guid: &str,
    master_key: &[u8; 64],
    plaintext_bytes: &[u8],
    seed: u8,
) -> Vec<u8> {
    let mk_sha1 = Sha1::digest(master_key);
    let salt = [seed; 32];
    let hmac_salt = [seed.wrapping_add(1); 32];
    let session_key = hmac_sha512(&mk_sha1, &salt);
    let iv = [0u8; 16];
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&session_key[..32], &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext_bytes);

    let mut blob = Vec::new();
    blob.extend(1u32.to_le_bytes());
    blob.extend(hex::decode("d08c9ddf0115d1118c7a00c04fc297eb").unwrap());
    let to_sign_start = blob.len();
    blob.extend(1u32.to_le_bytes());
    blob.extend(guid_to_mixed_endian(guid));
    blob.extend(0u32.to_le_bytes());
    blob.extend(2u32.to_le_bytes());
    blob.extend([0u8, 0u8]);
    blob.extend(0x6610u32.to_le_bytes());
    blob.extend(256u32.to_le_bytes());
    blob.extend((salt.len() as u32).to_le_bytes());
    blob.extend(salt);
    blob.extend(0u32.to_le_bytes());
    blob.extend(0x800eu32.to_le_bytes());
    blob.extend(512u32.to_le_bytes());
    blob.extend((hmac_salt.len() as u32).to_le_bytes());
    blob.extend(hmac_salt);
    blob.extend((ciphertext.len() as u32).to_le_bytes());
    blob.extend(&ciphertext);

    let mut sign_msg = hmac_salt.to_vec();
    sign_msg.extend_from_slice(&blob[to_sign_start..]);
    let signature = hmac_sha512(&mk_sha1, &sign_msg);
    blob.extend((signature.len() as u32).to_le_bytes());
    blob.extend(signature);
    blob
}

fn utf16le_nul(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0u16))
        .flat_map(u16::to_le_bytes)
        .collect()
}

// ============================================================================
// Minimal synthetic Windows Registry hive builder (REG_SZ, REG_BINARY, REG_DWORD)
// ============================================================================

enum RegVal {
    Sz(String),
    Bin(Vec<u8>),
    Dword(u32),
}

struct KeySpec {
    name: String,
    timestamp_filetime: u64,
    values: Vec<(String, RegVal)>,
    subkeys: Vec<KeySpec>,
}

impl KeySpec {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            timestamp_filetime: 134_129_466_000_000_000, // 2026-01-15T10:30:00Z
            values: Vec::new(),
            subkeys: Vec::new(),
        }
    }
}

struct HiveBuilder {
    cells: Vec<u8>,
}

impl HiveBuilder {
    fn new() -> Self {
        Self { cells: Vec::new() }
    }

    fn alloc_cell(&mut self, payload: &[u8]) -> u32 {
        let rel_offset = (0x20 + self.cells.len()) as u32;
        let raw_size = 4 + payload.len();
        let padded_size = (raw_size + 7) & !7;
        let neg_size = -(padded_size as i32);
        self.cells.extend_from_slice(&neg_size.to_le_bytes());
        self.cells.extend_from_slice(payload);
        self.cells
            .resize(self.cells.len() + (padded_size - raw_size), 0);
        rel_offset
    }

    fn write_value(&mut self, name: &str, val: &RegVal) -> u32 {
        let (data_type, data_size_field, data_offset_field) = match val {
            RegVal::Dword(n) => (4u32, 0x8000_0004u32, *n),
            RegVal::Sz(s) => {
                let utf16 = utf16le_nul(s);
                let data_off = self.alloc_cell(&utf16);
                (1u32, utf16.len() as u32, data_off)
            }
            RegVal::Bin(bytes) => {
                let data_off = self.alloc_cell(bytes);
                (3u32, bytes.len() as u32, data_off)
            }
        };

        let name_bytes = name.as_bytes();
        let mut vk = Vec::with_capacity(20 + name_bytes.len());
        vk.extend_from_slice(b"vk");
        vk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        vk.extend_from_slice(&data_size_field.to_le_bytes());
        vk.extend_from_slice(&data_offset_field.to_le_bytes());
        vk.extend_from_slice(&data_type.to_le_bytes());
        vk.extend_from_slice(&0x0001u16.to_le_bytes());
        vk.extend_from_slice(&0u16.to_le_bytes());
        vk.extend_from_slice(name_bytes);
        self.alloc_cell(&vk)
    }

    fn write_key(&mut self, spec: &KeySpec, parent_offset: u32, is_root: bool) -> u32 {
        let name_bytes = spec.name.as_bytes();
        let flags: u16 = if is_root { 0x002C } else { 0x0020 };
        let mut nk = Vec::with_capacity(76 + name_bytes.len());
        nk.extend_from_slice(b"nk");
        nk.extend_from_slice(&flags.to_le_bytes());
        nk.extend_from_slice(&spec.timestamp_filetime.to_le_bytes());
        nk.extend_from_slice(&0u32.to_le_bytes());
        nk.extend_from_slice(&parent_offset.to_le_bytes());
        nk.extend_from_slice(&(spec.subkeys.len() as u32).to_le_bytes());
        nk.extend_from_slice(&0u32.to_le_bytes());
        nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        nk.extend_from_slice(&(spec.values.len() as u32).to_le_bytes());
        nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        nk.extend_from_slice(&0u32.to_le_bytes());
        nk.extend_from_slice(&0u32.to_le_bytes());
        nk.extend_from_slice(&0u32.to_le_bytes());
        nk.extend_from_slice(&0u32.to_le_bytes());
        nk.extend_from_slice(&0u32.to_le_bytes());
        nk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        nk.extend_from_slice(&0u16.to_le_bytes());
        nk.extend_from_slice(name_bytes);
        let my_offset = self.alloc_cell(&nk);
        let cell_payload_start = (my_offset as usize - 0x20) + 4;

        let subkey_offsets: Vec<u32> = spec
            .subkeys
            .iter()
            .map(|c| self.write_key(c, my_offset, false))
            .collect();
        if !subkey_offsets.is_empty() {
            let mut li = Vec::with_capacity(4 + subkey_offsets.len() * 4);
            li.extend_from_slice(b"li");
            li.extend_from_slice(&(subkey_offsets.len() as u16).to_le_bytes());
            for off in &subkey_offsets {
                li.extend_from_slice(&off.to_le_bytes());
            }
            let subkey_list_offset = self.alloc_cell(&li);
            self.cells[cell_payload_start + 28..cell_payload_start + 32]
                .copy_from_slice(&subkey_list_offset.to_le_bytes());
        }

        let value_offsets: Vec<u32> = spec
            .values
            .iter()
            .map(|(k, v)| self.write_value(k, v))
            .collect();
        if !value_offsets.is_empty() {
            let mut vl = Vec::with_capacity(value_offsets.len() * 4);
            for off in &value_offsets {
                vl.extend_from_slice(&off.to_le_bytes());
            }
            let value_list_offset = self.alloc_cell(&vl);
            self.cells[cell_payload_start + 40..cell_payload_start + 44]
                .copy_from_slice(&value_list_offset.to_le_bytes());
        }

        my_offset
    }

    fn build(root: &KeySpec) -> Vec<u8> {
        let mut builder = Self::new();
        let root_offset = builder.write_key(root, 0xFFFF_FFFF, true);
        let raw_hbin_len = 0x20 + builder.cells.len();
        let hbin_size = raw_hbin_len.div_ceil(4096) * 4096;
        let free_bytes = hbin_size - raw_hbin_len;

        let mut hbin = Vec::with_capacity(hbin_size);
        hbin.extend_from_slice(b"hbin");
        hbin.extend_from_slice(&0u32.to_le_bytes());
        hbin.extend_from_slice(&(hbin_size as u32).to_le_bytes());
        hbin.extend_from_slice(&0u32.to_le_bytes());
        hbin.extend_from_slice(&0u32.to_le_bytes());
        hbin.extend_from_slice(&root.timestamp_filetime.to_le_bytes());
        hbin.extend_from_slice(&0u32.to_le_bytes());
        hbin.extend_from_slice(&builder.cells);
        if free_bytes >= 4 {
            hbin.extend_from_slice(&(free_bytes as i32).to_le_bytes());
        }
        hbin.resize(hbin_size, 0);

        let mut base = vec![0u8; 4096];
        base[0..4].copy_from_slice(b"regf");
        base[4..8].copy_from_slice(&1u32.to_le_bytes());
        base[8..12].copy_from_slice(&1u32.to_le_bytes());
        base[12..20].copy_from_slice(&root.timestamp_filetime.to_le_bytes());
        base[20..24].copy_from_slice(&1u32.to_le_bytes());
        base[24..28].copy_from_slice(&5u32.to_le_bytes());
        base[32..36].copy_from_slice(&1u32.to_le_bytes());
        base[36..40].copy_from_slice(&(root_offset as i32).to_le_bytes());
        base[40..44].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        base[44..48].copy_from_slice(&1u32.to_le_bytes());
        let mut xsum = 0u32;
        for chunk in base[..508].chunks_exact(4) {
            xsum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let checksum = match xsum {
            0 => 1,
            0xFFFF_FFFF => 0xFFFF_FFFE,
            v => v,
        };
        base[508..512].copy_from_slice(&checksum.to_le_bytes());

        let mut hive = Vec::with_capacity(4096 + hbin.len());
        hive.extend_from_slice(&base);
        hive.extend_from_slice(&hbin);
        hive
    }
}

fn build_synthetic_outlook_hive(imap_pw_blob: &[u8], smtp_pw_blob: &[u8]) -> Vec<u8> {
    let mut acct_office = KeySpec::new("00000002");
    acct_office.values = vec![
        ("Account Name".into(), RegVal::Bin(utf16le_nul("Work Mail"))),
        ("Email".into(), RegVal::Bin(utf16le_nul("alice@corp.example"))),
        (
            "IMAP Server".into(),
            RegVal::Bin(utf16le_nul("imap.corp.example")),
        ),
        ("IMAP Port".into(), RegVal::Dword(993)),
        ("IMAP User".into(), RegVal::Bin(utf16le_nul("alice"))),
        ("IMAP Password".into(), RegVal::Bin(imap_pw_blob.to_vec())),
        (
            "SMTP Server".into(),
            RegVal::Sz("smtp.corp.example".into()),
        ),
        ("SMTP Port".into(), RegVal::Dword(587)),
        ("SMTP User".into(), RegVal::Sz("alice@corp.example".into())),
        ("SMTP Password".into(), RegVal::Bin(smtp_pw_blob.to_vec())),
    ];

    let mut guid_office = KeySpec::new("9375CFF0413111d3B88A00104B2A6676");
    guid_office.subkeys.push(acct_office);

    let mut profile_office = KeySpec::new("Outlook");
    profile_office.subkeys.push(guid_office);

    let mut profiles_office = KeySpec::new("Profiles");
    profiles_office.subkeys.push(profile_office);

    let mut outlook_key = KeySpec::new("Outlook");
    outlook_key.subkeys.push(profiles_office);

    let mut ver_key = KeySpec::new("16.0");
    ver_key.subkeys.push(outlook_key);

    let mut office_key = KeySpec::new("Office");
    office_key.subkeys.push(ver_key);

    // Also include legacy Windows Messaging Subsystem profile
    let mut acct_wms = KeySpec::new("00000001");
    acct_wms.values = vec![
        ("Account Name".into(), RegVal::Sz("Legacy POP".into())),
        ("Email".into(), RegVal::Sz("legacy@corp.example".into())),
        ("POP3 Server".into(), RegVal::Sz("pop.corp.example".into())),
        ("POP3 Port".into(), RegVal::Dword(995)),
        ("POP3 User".into(), RegVal::Sz("legacy".into())),
    ];
    let mut guid_wms = KeySpec::new("9375CFF0413111d3B88A00104B2A6676");
    guid_wms.subkeys.push(acct_wms);
    let mut profile_wms = KeySpec::new("DefaultProfile");
    profile_wms.subkeys.push(guid_wms);
    let mut profiles_wms = KeySpec::new("Profiles");
    profiles_wms.subkeys.push(profile_wms);
    let mut wms = KeySpec::new("Windows Messaging Subsystem");
    wms.subkeys.push(profiles_wms);
    let mut cur_ver = KeySpec::new("CurrentVersion");
    cur_ver.subkeys.push(wms);
    let mut win_nt = KeySpec::new("Windows NT");
    win_nt.subkeys.push(cur_ver);

    let mut ms = KeySpec::new("Microsoft");
    ms.subkeys.push(office_key);
    ms.subkeys.push(win_nt);

    let mut software = KeySpec::new("Software");
    software.subkeys.push(ms);

    let mut root = KeySpec::new("ROOT");
    root.subkeys.push(software);

    HiveBuilder::build(&root)
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn thunderbird_pbes2_empty_password_auto_unlock_and_prefs_correlation() {
    let dir = tempdir().unwrap();
    let sdr_key = [0xA5u8; 32];
    let key4 = dir.path().join("key4.db");
    create_synthetic_key4_pbes2(&key4, "", &sdr_key);

    let prefs = dir.path().join("prefs.js");
    fs::write(
        &prefs,
        r#"
user_pref("mail.accountmanager.accounts", "account1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.account.account1.identities", "id1");
user_pref("mail.identity.id1.useremail", "analyst@example.org");
user_pref("mail.identity.id1.smtpServer", "smtp1");
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.hostname", "imap.example.org");
user_pref("mail.server.server1.port", 993);
user_pref("mail.server.server1.userName", "analyst@example.org");
user_pref("mail.server.server1.authMethod", 3);
user_pref("mail.server.server1.socketType", 3);
user_pref("mail.smtpserver.smtp1.hostname", "smtp.example.org");
user_pref("mail.smtpserver.smtp1.port", 587);
user_pref("mail.smtpserver.smtp1.username", "analyst@example.org");
user_pref("mail.smtpserver.smtp1.authMethod", 3);
user_pref("mail.smtpserver.smtp1.try_ssl", 2);
"#,
    )
    .unwrap();

    let enc_user = encrypt_sdr_3des(&sdr_key, &[1, 2, 3, 4, 5, 6, 7, 8], "analyst@example.org");
    let enc_pass = encrypt_sdr_aes256(&sdr_key, &[9u8; 16], "TbAutoUnlock!2026");

    let logins = dir.path().join("logins.json");
    fs::write(
        &logins,
        serde_json::to_vec(&json!({
            "logins": [
                {
                    "hostname": "imap://imap.example.org",
                    "encryptedUsername": enc_user,
                    "encryptedPassword": enc_pass,
                    "timeCreated": 1735689600000i64,
                    "timeLastUsed": 1735776000000i64,
                    "timePasswordChanged": 1735700000000i64
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!("C:/Users/Alice/AppData/Roaming/Thunderbird/Profiles/xyz123.default-release/logins.json"),
    );

    let input = InputMessage {
        input_id: "tb-1".into(),
        staged_path: logins,
        companions: vec![key4, prefs],
        metadata,
    };

    // Empty config {} must auto-unlock empty Primary Password
    let config = RecoveryConfig::from_json(&json!({})).unwrap();
    let cancelled = AtomicBool::new(false);
    let mut sink = CollectingSink::default();
    let stats = recover_input(&input, &config, &cancelled, &mut sink).unwrap();

    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.recovered, 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "mail.credential");
    assert_eq!(art.category, "credential-access");
    assert_eq!(art.sensitivity, "secret");
    assert_eq!(art.attributes["client"], "Thunderbird");
    assert_eq!(art.attributes["decryption_status"], "decrypted");
    assert_eq!(art.attributes["protocol"], "imap");
    assert_eq!(art.attributes["server_host"], "imap.example.org");
    assert_eq!(art.attributes["server_port"], 993);
    assert_eq!(art.attributes["email"], "analyst@example.org");
    assert_eq!(art.attributes["username"], "analyst@example.org");
    assert_eq!(art.attributes["password"], "TbAutoUnlock!2026");
    assert_eq!(art.attributes["secret_fields"], json!(["password"]));
    assert_eq!(art.attributes["profile_name"], "xyz123.default-release");
    assert_eq!(art.attributes["has_saved_password"], true);
    assert_eq!(art.attributes["auth_method"], "password_cleartext");
    assert_eq!(art.attributes["socket_type"], "ssl_tls");
    assert_eq!(art.attributes["created_at"], "2025-01-01T00:00:00Z");
    assert_eq!(art.attributes["last_used_at"], "2025-01-02T00:00:00Z");
    assert_eq!(art.timestamp.as_deref(), Some("2025-01-02T00:00:00Z"));
}

#[test]
fn thunderbird_primary_password_unlock_locked_and_wrong_password_no_leak() {
    let dir = tempdir().unwrap();
    let sdr_key = [0x5Au8; 32];
    let primary_pw = "VaultMasterSecret#99";
    let wrong_pw = "WrongGuessSecret#00";
    let key4 = dir.path().join("key4.db");
    create_synthetic_key4_pbes2(&key4, primary_pw, &sdr_key);

    let enc_user = encrypt_sdr_3des(&sdr_key, &[2u8; 8], "bob@mail.test");
    let enc_pass = encrypt_sdr_3des(&sdr_key, &[3u8; 8], "BobMailPass!42");
    let logins = dir.path().join("logins.json");
    fs::write(
        &logins,
        serde_json::to_vec(&json!({
            "logins": [{
                "hostname": "smtp://smtp.mail.test:587",
                "encryptedUsername": enc_user,
                "encryptedPassword": enc_pass
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!("/home/bob/.thunderbird/bob.default/logins.json"),
    );
    let input = InputMessage {
        input_id: "tb-2".into(),
        staged_path: logins,
        companions: vec![key4],
        metadata,
    };
    let cancelled = AtomicBool::new(false);

    // 1. Without primaryPassword -> locked, sensitivity=private, no password field
    let mut locked_sink = CollectingSink::default();
    let cfg_empty = RecoveryConfig::from_json(&json!({})).unwrap();
    let stats_locked = recover_input(&input, &cfg_empty, &cancelled, &mut locked_sink).unwrap();
    assert_eq!(stats_locked.recovered, 0);
    assert_eq!(locked_sink.artifacts[0].sensitivity, "private");
    assert_eq!(
        locked_sink.artifacts[0].attributes["decryption_status"],
        "locked"
    );
    assert!(!locked_sink.artifacts[0].attributes.contains_key("password"));
    assert!(!locked_sink.artifacts[0].attributes.contains_key("secret_fields"));

    // 2. With wrong primaryPassword -> wrong_password, zero secret leak
    let mut wrong_sink = CollectingSink::default();
    let cfg_wrong = RecoveryConfig::from_json(&json!({ "primaryPassword": wrong_pw })).unwrap();
    let stats_wrong = recover_input(&input, &cfg_wrong, &cancelled, &mut wrong_sink).unwrap();
    assert_eq!(stats_wrong.recovered, 0);
    let wrong_json = serde_json::to_string(&wrong_sink.artifacts[0]).unwrap();
    assert_eq!(wrong_sink.artifacts[0].sensitivity, "private");
    assert_eq!(
        wrong_sink.artifacts[0].attributes["decryption_status"],
        "wrong_password"
    );
    assert!(!wrong_json.contains(wrong_pw));
    assert!(!wrong_json.contains("BobMailPass!42"));

    // 3. With correct primaryPassword -> decrypted
    let mut ok_sink = CollectingSink::default();
    let cfg_ok = RecoveryConfig::from_json(&json!({ "primaryPassword": primary_pw })).unwrap();
    let stats_ok = recover_input(&input, &cfg_ok, &cancelled, &mut ok_sink).unwrap();
    assert_eq!(stats_ok.recovered, 1);
    assert_eq!(ok_sink.artifacts[0].sensitivity, "secret");
    assert_eq!(ok_sink.artifacts[0].attributes["decryption_status"], "decrypted");
    assert_eq!(ok_sink.artifacts[0].attributes["protocol"], "smtp");
    assert_eq!(ok_sink.artifacts[0].attributes["server_port"], 587);
    assert_eq!(ok_sink.artifacts[0].attributes["password"], "BobMailPass!42");
    assert_eq!(ok_sink.artifacts[0].attributes["secret_fields"], json!(["password"]));
}

#[test]
fn seamonkey_legacy_3des_key4_roundtrip() {
    let dir = tempdir().unwrap();
    let sdr_key = [0x3Cu8; 24];
    let key4 = dir.path().join("key4.db");
    create_synthetic_key4_legacy_3des(&key4, "SeaPass123", &sdr_key);

    let enc_user = encrypt_sdr_3des(&sdr_key, &[7u8; 8], "seauser");
    let enc_pass = encrypt_sdr_3des(&sdr_key, &[8u8; 8], "SeaLegacySecret!");
    let logins = dir.path().join("logins.json");
    fs::write(
        &logins,
        serde_json::to_vec(&json!({
            "logins": [{
                "hostname": "mailbox://pop.seamonkey.test",
                "encryptedUsername": enc_user,
                "encryptedPassword": enc_pass
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut metadata = Map::new();
    metadata.insert(
        "source_path".into(),
        json!("C:/Users/Carol/AppData/Roaming/Mozilla/SeaMonkey/Profiles/sm1.default/logins.json"),
    );
    let input = InputMessage {
        input_id: "sm-1".into(),
        staged_path: logins,
        companions: vec![key4],
        metadata,
    };
    let cfg = RecoveryConfig::from_json(&json!({ "primaryPassword": "SeaPass123" })).unwrap();
    let mut sink = CollectingSink::default();
    recover_input(&input, &cfg, &AtomicBool::new(false), &mut sink).unwrap();

    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["client"], "SeaMonkey");
    assert_eq!(sink.artifacts[0].attributes["protocol"], "pop3");
    assert_eq!(sink.artifacts[0].attributes["profile_name"], "sm1.default");
    assert_eq!(sink.artifacts[0].attributes["password"], "SeaLegacySecret!");
}

#[test]
fn thunderbird_prefs_js_and_openpgp_sqlite() {
    let dir = tempdir().unwrap();

    // 1. prefs.js
    let prefs = dir.path().join("prefs.js");
    fs::write(
        &prefs,
        r#"
// Thunderbird prefs
user_pref("mail.accountmanager.accounts", "account1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.account.account1.identities", "id1");
user_pref("mail.identity.id1.useremail", "ops@example.net");
user_pref("mail.identity.id1.smtpServer", "smtp1");
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.hostname", "mail.example.net");
user_pref("mail.server.server1.port", 993);
user_pref("mail.server.server1.userName", "ops");
user_pref("mail.server.server1.authMethod", 10);
user_pref("mail.server.server1.socketType", 3);
user_pref("mail.server.server2.type", "none");
user_pref("mail.server.server2.hostname", "Local Folders");
user_pref("mail.smtpserver.smtp1.hostname", "smtp.example.net");
user_pref("mail.smtpserver.smtp1.port", 465);
user_pref("mail.smtpserver.smtp1.username", "ops@example.net");
user_pref("mail.smtpserver.smtp1.try_ssl", 3);
"#,
    )
    .unwrap();

    let mut meta = Map::new();
    meta.insert(
        "source_path".into(),
        json!("/home/ops/.thunderbird/ops.default/prefs.js"),
    );
    let input = InputMessage {
        input_id: "prefs-1".into(),
        staged_path: prefs,
        companions: vec![],
        metadata: meta,
    };
    let mut sink = CollectingSink::default();
    recover_input(
        &input,
        &RecoveryConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 2);
    assert!(sink.artifacts.iter().all(|a| a.sensitivity == "private"));
    assert!(
        sink.artifacts
            .iter()
            .all(|a| a.attributes["decryption_status"] == "metadata_only")
    );
    assert!(sink.artifacts.iter().any(|a| {
        a.attributes["protocol"] == "imap"
            && a.attributes["server_host"] == "mail.example.net"
            && a.attributes["auth_method"] == "oauth2"
            && a.attributes["email"] == "ops@example.net"
    }));
    assert!(sink.artifacts.iter().any(|a| {
        a.attributes["protocol"] == "smtp"
            && a.attributes["server_host"] == "smtp.example.net"
            && a.attributes["server_port"] == 465
    }));

    // 2. openpgp.sqlite
    let pgp_path = dir.path().join("openpgp.sqlite");
    {
        let conn = Connection::open(&pgp_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE acceptance_email (fpr TEXT NOT NULL, email TEXT NOT NULL);
             CREATE TABLE acceptance_decision (fpr TEXT NOT NULL, decision TEXT NOT NULL);
             INSERT INTO acceptance_email VALUES ('0123456789ABCDEF0123456789ABCDEF01234567', 'pgp@example.net');
             INSERT INTO acceptance_decision VALUES ('0123456789ABCDEF0123456789ABCDEF01234567', 'verified');",
        )
        .unwrap();
    }
    let mut pgp_meta = Map::new();
    pgp_meta.insert(
        "source_path".into(),
        json!("/home/ops/.thunderbird/ops.default/openpgp.sqlite"),
    );
    let pgp_input = InputMessage {
        input_id: "pgp-1".into(),
        staged_path: pgp_path,
        companions: vec![],
        metadata: pgp_meta,
    };
    let mut pgp_sink = CollectingSink::default();
    recover_input(
        &pgp_input,
        &RecoveryConfig::default(),
        &AtomicBool::new(false),
        &mut pgp_sink,
    )
    .unwrap();
    assert_eq!(pgp_sink.artifacts.len(), 1);
    assert_eq!(pgp_sink.artifacts[0].sensitivity, "private");
    assert_eq!(pgp_sink.artifacts[0].attributes["protocol"], "openpgp");
    assert_eq!(pgp_sink.artifacts[0].attributes["email"], "pgp@example.net");
    assert_eq!(
        pgp_sink.artifacts[0].attributes["openpgp_fingerprint"],
        "0123456789ABCDEF0123456789ABCDEF01234567"
    );
    assert_eq!(
        pgp_sink.artifacts[0].attributes["openpgp_decision"],
        "verified"
    );
}

#[test]
fn outlook_ntuser_dpapi_prefix_locked_decrypted_wrong_and_cross_user_rejected() {
    let dir = tempdir().unwrap();
    let mk = master_key_bytes();
    let prekeys = derive_dpapi_prekeys_from_password(USER_PASSWORD, SID).unwrap();
    let mk_file_bytes = build_synthetic_masterkey(GUID_USER, &prekeys.local, &mk);

    let imap_dpapi = build_synthetic_dpapi_blob(GUID_USER, &mk, &utf16le_nul("OutlookImap#2026"), 0x10);
    let mut outlook_imap_blob = vec![0x02u8];
    outlook_imap_blob.extend_from_slice(&imap_dpapi);
    assert_eq!(strip_outlook_dpapi_prefix(&outlook_imap_blob), Some(imap_dpapi.as_slice()));

    let smtp_dpapi = build_synthetic_dpapi_blob(GUID_USER, &mk, b"OutlookSmtpUtf8!", 0x20);
    let mut outlook_smtp_blob = vec![0x02u8];
    outlook_smtp_blob.extend_from_slice(&smtp_dpapi);

    let hive_bytes = build_synthetic_outlook_hive(&outlook_imap_blob, &outlook_smtp_blob);
    let ntuser_path = dir.path().join("NTUSER.DAT");
    fs::write(&ntuser_path, &hive_bytes).unwrap();

    let mk_path = dir.path().join(GUID_USER);
    fs::write(&mk_path, &mk_file_bytes).unwrap();

    // 1. Locked mode (no DPAPI credentials)
    let mut locked_meta = Map::new();
    locked_meta.insert("source_path".into(), json!("C:/Users/Alice/NTUSER.DAT"));
    let locked_input = InputMessage {
        input_id: "outlook-locked".into(),
        staged_path: ntuser_path.clone(),
        companions: vec![],
        metadata: locked_meta,
    };
    let mut locked_sink = CollectingSink::default();
    recover_input(
        &locked_input,
        &RecoveryConfig::default(),
        &AtomicBool::new(false),
        &mut locked_sink,
    )
    .unwrap();
    // 2 Office slots (IMAP, SMTP) + 1 WMS slot (POP3) = 3
    assert_eq!(locked_sink.artifacts.len(), 3);
    let imap_locked = locked_sink
        .artifacts
        .iter()
        .find(|a| a.attributes["protocol"] == "imap")
        .unwrap();
    assert_eq!(imap_locked.sensitivity, "private");
    assert_eq!(imap_locked.attributes["client"], "Outlook");
    assert_eq!(imap_locked.attributes["decryption_status"], "locked");
    assert_eq!(imap_locked.attributes["has_saved_password"], true);
    assert_eq!(imap_locked.attributes["master_key_guid"], GUID_USER);
    assert!(!imap_locked.attributes.contains_key("password"));

    // 2. Decrypted mode with same-user master-key companion + dpapiPassword
    let mut unlock_meta = Map::new();
    unlock_meta.insert("source_path".into(), json!("C:/Users/Alice/NTUSER.DAT"));
    unlock_meta.insert(
        "companion_source_paths".into(),
        json!([format!(
            "C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_USER}"
        )]),
    );
    let unlock_input = InputMessage {
        input_id: "outlook-unlock".into(),
        staged_path: ntuser_path.clone(),
        companions: vec![mk_path.clone()],
        metadata: unlock_meta,
    };
    let cfg = RecoveryConfig::from_json(&json!({ "dpapiPassword": USER_PASSWORD })).unwrap();
    let mut ok_sink = CollectingSink::default();
    let stats = recover_input(&unlock_input, &cfg, &AtomicBool::new(false), &mut ok_sink).unwrap();
    assert_eq!(stats.artifacts, 3);
    assert_eq!(stats.recovered, 2);

    let imap_ok = ok_sink
        .artifacts
        .iter()
        .find(|a| a.attributes["protocol"] == "imap")
        .unwrap();
    assert_eq!(imap_ok.sensitivity, "secret");
    assert_eq!(imap_ok.attributes["decryption_status"], "decrypted");
    assert_eq!(imap_ok.attributes["password"], "OutlookImap#2026");
    assert_eq!(imap_ok.attributes["secret_fields"], json!(["password"]));
    assert_eq!(imap_ok.attributes["email"], "alice@corp.example");
    assert_eq!(imap_ok.attributes["server_host"], "imap.corp.example");
    assert_eq!(imap_ok.attributes["server_port"], 993);

    let smtp_ok = ok_sink
        .artifacts
        .iter()
        .find(|a| a.attributes["protocol"] == "smtp")
        .unwrap();
    assert_eq!(smtp_ok.sensitivity, "secret");
    assert_eq!(smtp_ok.attributes["password"], "OutlookSmtpUtf8!");

    // 3. Wrong DPAPI password -> wrong_password + zero leak
    let bad_pw = "TotallyWrongDpapi#999";
    let cfg_wrong = RecoveryConfig::from_json(&json!({ "dpapiPassword": bad_pw })).unwrap();
    let mut wrong_sink = CollectingSink::default();
    recover_input(
        &unlock_input,
        &cfg_wrong,
        &AtomicBool::new(false),
        &mut wrong_sink,
    )
    .unwrap();
    let imap_wrong = wrong_sink
        .artifacts
        .iter()
        .find(|a| a.attributes["protocol"] == "imap")
        .unwrap();
    assert_eq!(imap_wrong.sensitivity, "private");
    assert_eq!(imap_wrong.attributes["decryption_status"], "wrong_password");
    let serialized = serde_json::to_string(&wrong_sink.artifacts).unwrap();
    assert!(!serialized.contains(bad_pw));
    assert!(!serialized.contains("OutlookImap#2026"));

    // 4. Cross-user master key must be rejected with InvalidContext
    let mut cross_meta = Map::new();
    cross_meta.insert("source_path".into(), json!("C:/Users/Alice/NTUSER.DAT"));
    cross_meta.insert(
        "companion_source_paths".into(),
        json!([format!(
            "C:/Users/Bob/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_USER}"
        )]),
    );
    let cross_input = InputMessage {
        input_id: "outlook-cross".into(),
        staged_path: ntuser_path,
        companions: vec![mk_path],
        metadata: cross_meta,
    };
    let mut cross_sink = CollectingSink::default();
    let err = recover_input(&cross_input, &cfg, &AtomicBool::new(false), &mut cross_sink)
        .err()
        .unwrap();
    assert!(matches!(err, PluginError::InvalidContext));
}

#[test]
fn emclient_accounts_dat_sqlite_locked_and_dpapi_unlocked() {
    let dir = tempdir().unwrap();
    let mk = master_key_bytes();
    let prekey: [u8; 20] = hex::decode(MACHINE_PREKEY_HEX).unwrap().try_into().unwrap();
    let mk_file = build_synthetic_masterkey(GUID_MACHINE, &prekey, &mk);

    let dpapi_blob = build_synthetic_dpapi_blob(GUID_MACHINE, &mk, b"EmClientSecret!77", 0x33);

    let db_path = dir.path().join("accounts.dat");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE AccountAddresses (parentId TEXT, address TEXT);
             CREATE TABLE AccountData (parentId TEXT, name TEXT, value BLOB);
             INSERT INTO AccountAddresses VALUES ('acct-1', 'dana@em.example');
             INSERT INTO AccountData VALUES ('acct-1', 'protocol', 'imap');
             INSERT INTO AccountData VALUES ('acct-1', 'host', 'imap.em.example');
             INSERT INTO AccountData VALUES ('acct-1', 'port', '993');
             INSERT INTO AccountData VALUES ('acct-1', 'username', 'dana');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO AccountData VALUES ('acct-1', 'password', ?1)",
            [dpapi_blob.as_slice()],
        )
        .unwrap();
    }

    let mk_path = dir.path().join(GUID_MACHINE);
    fs::write(&mk_path, &mk_file).unwrap();

    let mut meta = Map::new();
    meta.insert(
        "source_path".into(),
        json!("C:/Users/Dana/AppData/Roaming/eM Client/profile-1/accounts.dat"),
    );
    meta.insert(
        "companion_source_paths".into(),
        json!([format!(
            "C:/Windows/System32/Microsoft/Protect/S-1-5-18/{GUID_MACHINE}"
        )]),
    );

    // 1. Locked without DPAPI material
    let input_locked = InputMessage {
        input_id: "em-1".into(),
        staged_path: db_path.clone(),
        companions: vec![],
        metadata: meta.clone(),
    };
    let mut locked_sink = CollectingSink::default();
    recover_input(
        &input_locked,
        &RecoveryConfig::default(),
        &AtomicBool::new(false),
        &mut locked_sink,
    )
    .unwrap();
    assert_eq!(locked_sink.artifacts.len(), 1);
    assert_eq!(locked_sink.artifacts[0].sensitivity, "private");
    assert_eq!(locked_sink.artifacts[0].attributes["client"], "eM Client");
    assert_eq!(
        locked_sink.artifacts[0].attributes["decryption_status"],
        "locked"
    );
    assert_eq!(
        locked_sink.artifacts[0].attributes["master_key_guid"],
        GUID_MACHINE
    );
    assert_eq!(locked_sink.artifacts[0].attributes["email"], "dana@em.example");
    assert_eq!(locked_sink.artifacts[0].attributes["profile_name"], "profile-1");

    // 2. Decrypted with LocalMachine prekey
    let input_unlock = InputMessage {
        input_id: "em-2".into(),
        staged_path: db_path,
        companions: vec![mk_path],
        metadata: meta,
    };
    let cfg = RecoveryConfig::from_json(&json!({ "dpapiPrekeyHex": MACHINE_PREKEY_HEX })).unwrap();
    let mut ok_sink = CollectingSink::default();
    let stats = recover_input(&input_unlock, &cfg, &AtomicBool::new(false), &mut ok_sink).unwrap();
    assert_eq!(stats.recovered, 1);
    assert_eq!(ok_sink.artifacts[0].sensitivity, "secret");
    assert_eq!(
        ok_sink.artifacts[0].attributes["decryption_status"],
        "decrypted"
    );
    assert_eq!(ok_sink.artifacts[0].attributes["password"], "EmClientSecret!77");
    assert_eq!(
        ok_sink.artifacts[0].attributes["secret_fields"],
        json!(["password"])
    );
}

#[test]
fn config_allowlist_symlink_rejection_and_cancellation() {
    // Unknown config key rejected
    assert!(RecoveryConfig::from_json(&json!({ "unknownKey": true })).is_err());
    // Invalid hex rejected
    assert!(RecoveryConfig::from_json(&json!({ "dpapiPrekeyHex": "zzzz" })).is_err());
    assert!(RecoveryConfig::from_json(&json!({ "dpapiNtHashHex": "abcd" })).is_err());
    // Zero maxRecords rejected
    assert!(RecoveryConfig::from_json(&json!({ "maxRecords": 0 })).is_err());

    let dir = tempdir().unwrap();
    let real_logins = dir.path().join("real_logins.json");
    fs::write(&real_logins, r#"{"logins":[]}"#).unwrap();

    // Pre-cancelled returns Cancelled
    let cancelled = AtomicBool::new(true);
    let cancel_input = InputMessage {
        input_id: "cancel-1".into(),
        staged_path: real_logins.clone(),
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let err = recover_input(&cancel_input, &RecoveryConfig::default(), &cancelled, &mut sink)
        .err()
        .unwrap();
    assert!(matches!(err, PluginError::Cancelled));

    // Symlink rejection on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_primary = dir.path().join("logins.json");
        symlink(&real_logins, &sym_primary).unwrap();
        let sym_input = InputMessage {
            input_id: "sym-primary".into(),
            staged_path: sym_primary,
            companions: vec![],
            metadata: Map::new(),
        };
        let err = recover_input(
            &sym_input,
            &RecoveryConfig::default(),
            &AtomicBool::new(false),
            &mut CollectingSink::default(),
        )
        .err()
        .unwrap();
        assert!(matches!(err, PluginError::InputLimit));

        let real_key = dir.path().join("real_key4.db");
        fs::write(&real_key, b"dummy").unwrap();
        let sym_comp = dir.path().join("key4.db");
        symlink(&real_key, &sym_comp).unwrap();
        let valid_primary = dir.path().join("valid_logins.json");
        fs::write(&valid_primary, r#"{"logins":[]}"#).unwrap();
        let comp_sym_input = InputMessage {
            input_id: "sym-comp".into(),
            staged_path: valid_primary,
            companions: vec![sym_comp],
            metadata: Map::new(),
        };
        let err = recover_input(
            &comp_sym_input,
            &RecoveryConfig::default(),
            &AtomicBool::new(false),
            &mut CollectingSink::default(),
        )
        .err()
        .unwrap();
        assert!(matches!(err, PluginError::InputLimit));
    }
}

#[test]
fn subprocess_martyrdom_plugin_v1_jsonl_protocol_roundtrip() {
    let dir = tempdir().unwrap();

    // Prepare synthetic Thunderbird logins.json + key4.db (empty password auto-unlock)
    let sdr_key = [0x66u8; 32];
    let key4 = dir.path().join("key4.db");
    create_synthetic_key4_pbes2(&key4, "", &sdr_key);
    let enc_user = encrypt_sdr_3des(&sdr_key, &[4u8; 8], "proto@example.com");
    let enc_pass = encrypt_sdr_3des(&sdr_key, &[5u8; 8], "ProtoSecret#2026");
    let logins = dir.path().join("logins.json");
    fs::write(
        &logins,
        serde_json::to_vec(&json!({
            "logins": [{
                "hostname": "imap://imap.example.com:993",
                "encryptedUsername": enc_user,
                "encryptedPassword": enc_pass
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-mail-client-credentials-recovery");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        // 1. Invalid config should emit INVALID_CONFIG error without leaking secret
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-bad",
                "config": { "bogus": "NeverLeakThisSecret!" }
            })
        )
        .unwrap();

        // 2. Valid start
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-ok",
                "config": {}
            })
        )
        .unwrap();

        // 3. Valid input
        writeln!(
            stdin,
            "{}",
            json!({
                "type": "input",
                "input_id": "in-tb-1",
                "staged_path": logins,
                "companions": [key4],
                "metadata": {
                    "source_path": "/home/u/.thunderbird/p1.default/logins.json"
                }
            })
        )
        .unwrap();

        // 4. Finish
        writeln!(stdin, "{}", json!({ "type": "finish" })).unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let stderr_str = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout_str.contains("NeverLeakThisSecret!"));
    assert!(!stderr_str.contains("NeverLeakThisSecret!"));
    assert!(!stderr_str.contains("ProtoSecret#2026"));

    let frames: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");

    assert_eq!(frames[1]["type"], "ready");
    assert_eq!(frames[1]["plugin_version"], "0.1.0");

    let artifact_frame = frames
        .iter()
        .find(|f| f["type"] == "artifact")
        .expect("expected artifact frame");
    assert_eq!(artifact_frame["input_id"], "in-tb-1");
    assert_eq!(artifact_frame["artifact"]["type"], "mail.credential");
    assert_eq!(artifact_frame["artifact"]["sensitivity"], "secret");
    assert_eq!(
        artifact_frame["artifact"]["attributes"]["password"],
        "ProtoSecret#2026"
    );
    assert_eq!(
        artifact_frame["artifact"]["attributes"]["secret_fields"],
        json!(["password"])
    );

    let complete_frame = frames
        .iter()
        .find(|f| f["type"] == "complete")
        .expect("expected complete frame");
    assert_eq!(complete_frame["stats"]["artifacts"], 1);
    assert_eq!(complete_frame["stats"]["recovered"], 1);
}

#[test]
fn outlook_nt_hash_unlock_and_thunderbird_oauth2_and_emclient_wal_relational() {
    let dir = tempdir().unwrap();

    // 1. Thunderbird oauth:// token entry
    let sdr_key = [0x44u8; 32];
    let key4 = dir.path().join("key4.db");
    create_synthetic_key4_pbes2(&key4, "", &sdr_key);
    let enc_user = encrypt_sdr_3des(&sdr_key, &[1u8; 8], "oauth.user@example.com");
    let enc_tok = encrypt_sdr_aes256(&sdr_key, &[2u8; 16], "1//refresh-token-synthetic");
    let logins = dir.path().join("logins.json");
    fs::write(
        &logins,
        serde_json::to_vec(&json!({
            "logins": [{
                "hostname": "oauth://accounts.google.com",
                "encryptedUsername": enc_user,
                "encryptedPassword": enc_tok
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut tb_sink = CollectingSink::default();
    recover_input(
        &InputMessage {
            input_id: "tb-oauth".into(),
            staged_path: logins,
            companions: vec![key4],
            metadata: Map::new(),
        },
        &RecoveryConfig::default(),
        &AtomicBool::new(false),
        &mut tb_sink,
    )
    .unwrap();
    assert_eq!(tb_sink.artifacts.len(), 1);
    assert_eq!(tb_sink.artifacts[0].attributes["protocol"], "oauth2");
    assert_eq!(tb_sink.artifacts[0].attributes["server_host"], "accounts.google.com");
    assert_eq!(tb_sink.artifacts[0].attributes["password"], "1//refresh-token-synthetic");

    // 2. Outlook unlock via dpapiNtHashHex (domain prekey derived from NT hash)
    let nt_hash_hex = "31d6cfe0d16ae931b73c59d7e0c089c0";
    let nt_hash: [u8; 16] = hex::decode(nt_hash_hex).unwrap().try_into().unwrap();
    let nt_prekeys =
        martyrdom_windows_dpapi::derive_dpapi_prekeys_from_nt_hash(&nt_hash, SID).unwrap();
    let mk = master_key_bytes();
    let mk_bytes = build_synthetic_masterkey(GUID_USER, &nt_prekeys.domain, &mk);
    let imap_dpapi = build_synthetic_dpapi_blob(GUID_USER, &mk, &utf16le_nul("NtHashImapPass!"), 0x51);
    let mut outlook_imap = vec![0x02u8];
    outlook_imap.extend_from_slice(&imap_dpapi);
    let hive = build_synthetic_outlook_hive(&outlook_imap, &[]);
    let ntuser = dir.path().join("NTUSER.DAT");
    fs::write(&ntuser, &hive).unwrap();
    let mk_path = dir.path().join(GUID_USER);
    fs::write(&mk_path, &mk_bytes).unwrap();

    let mut meta = Map::new();
    meta.insert("source_path".into(), json!("C:/Users/Alice/NTUSER.DAT"));
    meta.insert(
        "companion_source_paths".into(),
        json!([format!(
            "C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_USER}"
        )]),
    );
    let cfg_nt = RecoveryConfig::from_json(&json!({ "dpapiNtHashHex": nt_hash_hex })).unwrap();
    let mut nt_sink = CollectingSink::default();
    recover_input(
        &InputMessage {
            input_id: "outlook-nthash".into(),
            staged_path: ntuser,
            companions: vec![mk_path.clone()],
            metadata: meta,
        },
        &cfg_nt,
        &AtomicBool::new(false),
        &mut nt_sink,
    )
    .unwrap();
    let imap_rec = nt_sink
        .artifacts
        .iter()
        .find(|a| a.attributes["protocol"] == "imap")
        .unwrap();
    assert_eq!(imap_rec.attributes["decryption_status"], "decrypted");
    assert_eq!(imap_rec.attributes["password"], "NtHashImapPass!");

    // 3. eM Client relational AccountData with WAL journal + CurrentUser DPAPI password
    let user_prekeys = derive_dpapi_prekeys_from_password(USER_PASSWORD, SID).unwrap();
    let user_mk_bytes = build_synthetic_masterkey(GUID_USER, &user_prekeys.local, &mk);
    let em_dir = tempdir().unwrap();
    let em_mk_path = em_dir.path().join(GUID_USER);
    fs::write(&em_mk_path, &user_mk_bytes).unwrap();

    let em_dpapi = build_synthetic_dpapi_blob(GUID_USER, &mk, b"EmWalPassword!2026", 0x62);
    let em_b64 = format!("dpapi:{}", BASE64.encode(&em_dpapi));
    let em_db = em_dir.path().join("accounts.dat");
    let conn = Connection::open(&em_db).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE AccountData (id TEXT, protocol TEXT, host TEXT, port INTEGER, username TEXT, email TEXT, password TEXT);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO AccountData VALUES ('1', 'smtp', 'smtp.em.local', 587, 'eve', 'eve@em.local', ?1)",
        [em_b64.as_str()],
    )
    .unwrap();
    // Keep connection open so WAL file stays populated alongside accounts.dat
    let wal_path = em_dir.path().join("accounts.dat-wal");
    let shm_path = em_dir.path().join("accounts.dat-shm");
    let mut companions = vec![em_mk_path];
    let mut comp_sources = vec![format!(
        "C:/Users/Eve/AppData/Roaming/Microsoft/Protect/{SID}/{GUID_USER}"
    )];
    if wal_path.is_file() {
        companions.push(wal_path);
        comp_sources.push("C:/Users/Eve/AppData/Roaming/eM Client/accounts.dat-wal".into());
    }
    if shm_path.is_file() {
        companions.push(shm_path);
        comp_sources.push("C:/Users/Eve/AppData/Roaming/eM Client/accounts.dat-shm".into());
    }

    let mut em_meta = Map::new();
    em_meta.insert(
        "source_path".into(),
        json!("C:/Users/Eve/AppData/Roaming/eM Client/accounts.dat"),
    );
    em_meta.insert("companion_source_paths".into(), json!(comp_sources));
    let em_cfg = RecoveryConfig::from_json(&json!({ "dpapiPassword": USER_PASSWORD })).unwrap();
    let mut em_sink = CollectingSink::default();
    recover_input(
        &InputMessage {
            input_id: "em-wal".into(),
            staged_path: em_db,
            companions,
            metadata: em_meta,
        },
        &em_cfg,
        &AtomicBool::new(false),
        &mut em_sink,
    )
    .unwrap();
    drop(conn);

    assert_eq!(em_sink.artifacts.len(), 1);
    assert_eq!(em_sink.artifacts[0].attributes["client"], "eM Client");
    assert_eq!(em_sink.artifacts[0].attributes["protocol"], "smtp");
    assert_eq!(em_sink.artifacts[0].attributes["server_host"], "smtp.em.local");
    assert_eq!(em_sink.artifacts[0].attributes["server_port"], 587);
    assert_eq!(em_sink.artifacts[0].attributes["password"], "EmWalPassword!2026");
}
