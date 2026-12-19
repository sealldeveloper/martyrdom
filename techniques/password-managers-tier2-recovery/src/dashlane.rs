//! Pure-Rust Dashlane `.dash` and encrypted JSON export parser & authenticated decryptor.
//!
//! Enforces Encrypt-then-MAC: HMAC-SHA256 is verified in constant time BEFORE any
//! AES-256-CBC decryption occurs. Supports PBKDF2-HMAC-SHA1, PBKDF2-HMAC-SHA256, and
//! Argon2id key derivation with bounded work factors and SHA-512 key separation.

use aes::Aes256;
use argon2::{Config as Argon2Config, ThreadMode, Variant, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde_json::{Map, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
pub const MAX_ARGON2_ITERATIONS: u32 = 100;
pub const MAX_ARGON2_MEMORY_KIB: u32 = 512 * 1024;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashlaneError {
    Malformed,
    WorkFactorLimit,
    AuthenticationFailed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashlaneKdf {
    Pbkdf2Sha1 {
        iterations: u32,
    },
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_kib: u32,
        parallelism: u32,
    },
}

impl DashlaneKdf {
    pub fn validate(&self) -> Result<(), DashlaneError> {
        match *self {
            Self::Pbkdf2Sha1 { iterations } | Self::Pbkdf2Sha256 { iterations } => {
                if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
                    return Err(DashlaneError::WorkFactorLimit);
                }
                Ok(())
            }
            Self::Argon2id {
                iterations,
                memory_kib,
                parallelism,
            } => {
                if iterations == 0
                    || iterations > MAX_ARGON2_ITERATIONS
                    || memory_kib < 8
                    || memory_kib > MAX_ARGON2_MEMORY_KIB
                    || parallelism == 0
                    || parallelism > MAX_ARGON2_PARALLELISM
                {
                    return Err(DashlaneError::WorkFactorLimit);
                }
                let min_mem = parallelism
                    .checked_mul(8)
                    .ok_or(DashlaneError::WorkFactorLimit)?;
                if memory_kib < min_mem {
                    return Err(DashlaneError::WorkFactorLimit);
                }
                Ok(())
            }
        }
    }

    pub fn summary(&self) -> String {
        match *self {
            Self::Pbkdf2Sha1 { iterations } => {
                format!("dashlane_pbkdf2_hmac_sha1(iterations={iterations}, cipher=aes-256-cbc+hmac-sha256)")
            }
            Self::Pbkdf2Sha256 { iterations } => {
                format!("dashlane_pbkdf2_hmac_sha256(iterations={iterations}, cipher=aes-256-cbc+hmac-sha256)")
            }
            Self::Argon2id {
                iterations,
                memory_kib,
                parallelism,
            } => {
                format!(
                    "dashlane_argon2id(t={iterations}, m_kib={memory_kib}, p={parallelism}, cipher=aes-256-cbc+hmac-sha256)"
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacScope {
    IvCiphertext,
    SaltIvCiphertext,
}

#[derive(Debug, Clone)]
pub struct EncryptedDashlaneContainer {
    pub kdf: DashlaneKdf,
    pub salt: Vec<u8>,
    pub iv: [u8; 16],
    pub hmac: [u8; 32],
    pub hmac_scope: HmacScope,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum DashlaneDocument {
    Encrypted(EncryptedDashlaneContainer),
    Plaintext(Value),
}

#[derive(Debug, Clone)]
pub struct DashlaneEntry {
    pub title: Option<String>,
    pub url: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub group_or_folder: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub totp_secret: Option<Zeroizing<String>>,
    pub notes: Option<Zeroizing<String>>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
}

pub fn has_kwc3_magic(data: &[u8]) -> bool {
    data.len() >= 36 && &data[32..36] == b"KWC3"
}

pub fn is_dashlane_json(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    obj.get("format")
        .and_then(Value::as_str)
        .is_some_and(|f| f.eq_ignore_ascii_case("dash") || f.eq_ignore_ascii_case("dashlane"))
        || obj.contains_key("AUTHENTIFIANT")
        || obj.contains_key("credentials")
        || obj.contains_key("kwc")
        || obj.contains_key("encryption")
}

pub fn parse_document(raw: &[u8]) -> Result<DashlaneDocument, DashlaneError> {
    if has_kwc3_magic(raw) {
        return parse_kwc3_binary(raw).map(DashlaneDocument::Encrypted);
    }

    let val: Value = serde_json::from_slice(raw).map_err(|_| DashlaneError::Malformed)?;
    let obj = val.as_object().ok_or(DashlaneError::Malformed)?;

    if obj.contains_key("encryption")
        || obj.contains_key("kwc")
        || (obj.contains_key("salt") && obj.contains_key("iv") && obj.contains_key("hmac"))
    {
        let container = parse_encrypted_json(obj)?;
        return Ok(DashlaneDocument::Encrypted(container));
    }

    if obj.contains_key("AUTHENTIFIANT")
        || obj.contains_key("credentials")
        || obj.contains_key("SECURE_NOTE")
    {
        return Ok(DashlaneDocument::Plaintext(val));
    }

    Err(DashlaneError::Malformed)
}

fn parse_kwc3_binary(raw: &[u8]) -> Result<EncryptedDashlaneContainer, DashlaneError> {
    // Layout: salt(32) || "KWC3"(4) || kdf_id(1) || iterations(4 BE) || iv(16) || hmac(32) || ciphertext(>=16)
    const HEADER_LEN: usize = 32 + 4 + 1 + 4 + 16 + 32;
    if raw.len() < HEADER_LEN + 16 {
        return Err(DashlaneError::Malformed);
    }
    let salt = raw[0..32].to_vec();
    if &raw[32..36] != b"KWC3" {
        return Err(DashlaneError::Malformed);
    }
    let kdf_id = raw[36];
    let iterations = u32::from_be_bytes([raw[37], raw[38], raw[39], raw[40]]);
    let kdf = match kdf_id {
        1 => DashlaneKdf::Pbkdf2Sha1 { iterations },
        2 => DashlaneKdf::Pbkdf2Sha256 { iterations },
        _ => return Err(DashlaneError::Malformed),
    };
    kdf.validate()?;

    let mut iv = [0u8; 16];
    iv.copy_from_slice(&raw[41..57]);
    let mut hmac = [0u8; 32];
    hmac.copy_from_slice(&raw[57..89]);
    let ciphertext = raw[89..].to_vec();
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(DashlaneError::Malformed);
    }

    Ok(EncryptedDashlaneContainer {
        kdf,
        salt,
        iv,
        hmac,
        hmac_scope: HmacScope::IvCiphertext,
        ciphertext,
    })
}

fn parse_encrypted_json(
    root: &Map<String, Value>,
) -> Result<EncryptedDashlaneContainer, DashlaneError> {
    // Support either {"encryption": {...}, "data": "..."}, {"kwc": {...}}, or flat root.
    let enc_obj = root
        .get("encryption")
        .and_then(Value::as_object)
        .or_else(|| root.get("kwc").and_then(Value::as_object))
        .unwrap_or(root);

    let kdf_name = enc_obj
        .get("kdf")
        .or_else(|| enc_obj.get("algorithm"))
        .and_then(Value::as_str)
        .unwrap_or("pbkdf2-sha256")
        .to_ascii_lowercase();

    let kdf = match kdf_name.as_str() {
        "pbkdf2-sha1" | "pbkdf2_sha1" | "pbkdf2-hmac-sha1" => {
            let iterations = read_u32_field(enc_obj, &["iterations", "cost", "timeCost"])
                .unwrap_or(10_204);
            DashlaneKdf::Pbkdf2Sha1 { iterations }
        }
        "pbkdf2-sha256" | "pbkdf2_sha256" | "pbkdf2-hmac-sha256" | "pbkdf2" => {
            let iterations = read_u32_field(enc_obj, &["iterations", "cost", "timeCost"])
                .unwrap_or(100_000);
            DashlaneKdf::Pbkdf2Sha256 { iterations }
        }
        "argon2id" => {
            let iterations = read_u32_field(enc_obj, &["iterations", "timeCost", "t"])
                .ok_or(DashlaneError::Malformed)?;
            let memory_kib = if let Some(mib) = read_u32_field(enc_obj, &["memoryMib", "memory_mib"])
            {
                mib.checked_mul(1024).ok_or(DashlaneError::WorkFactorLimit)?
            } else {
                read_u32_field(enc_obj, &["memoryKib", "memory_kib", "memory", "m"])
                    .ok_or(DashlaneError::Malformed)?
            };
            let parallelism = read_u32_field(enc_obj, &["parallelism", "lanes", "p"]).unwrap_or(1);
            DashlaneKdf::Argon2id {
                iterations,
                memory_kib,
                parallelism,
            }
        }
        _ => return Err(DashlaneError::Malformed),
    };
    kdf.validate()?;

    let salt_str = find_str(enc_obj, root, &["salt"]).ok_or(DashlaneError::Malformed)?;
    let salt = decode_b64_or_hex(salt_str)?;
    if salt.len() < 8 || salt.len() > 128 {
        return Err(DashlaneError::Malformed);
    }

    let iv_str = find_str(enc_obj, root, &["iv"]).ok_or(DashlaneError::Malformed)?;
    let iv_vec = decode_b64_or_hex(iv_str)?;
    if iv_vec.len() != 16 {
        return Err(DashlaneError::Malformed);
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_vec);

    let hmac_str =
        find_str(enc_obj, root, &["hmac", "mac", "tag"]).ok_or(DashlaneError::Malformed)?;
    let hmac_vec = decode_b64_or_hex(hmac_str)?;
    if hmac_vec.len() != 32 {
        return Err(DashlaneError::Malformed);
    }
    let mut hmac = [0u8; 32];
    hmac.copy_from_slice(&hmac_vec);

    let ct_str = find_str(
        root,
        enc_obj,
        &["data", "ciphertext", "payload", "kwc", "encryptedPayload"],
    )
    .ok_or(DashlaneError::Malformed)?;
    let ciphertext = decode_b64_or_hex(ct_str)?;
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(DashlaneError::Malformed);
    }

    let hmac_scope = match find_str(enc_obj, root, &["hmacScope", "hmac_scope"]) {
        Some("salt_iv_ciphertext") => HmacScope::SaltIvCiphertext,
        Some("iv_ciphertext") | None => HmacScope::IvCiphertext,
        Some(_) => return Err(DashlaneError::Malformed),
    };

    Ok(EncryptedDashlaneContainer {
        kdf,
        salt,
        iv,
        hmac,
        hmac_scope,
        ciphertext,
    })
}

pub fn derive_keys(
    password: &str,
    salt: &[u8],
    kdf: DashlaneKdf,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), DashlaneError> {
    kdf.validate()?;
    let mut master_key = Zeroizing::new([0u8; 32]);

    match kdf {
        DashlaneKdf::Pbkdf2Sha1 { iterations } => {
            pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, iterations, &mut *master_key);
        }
        DashlaneKdf::Pbkdf2Sha256 { iterations } => {
            pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut *master_key);
        }
        DashlaneKdf::Argon2id {
            iterations,
            memory_kib,
            parallelism,
        } => {
            let cfg = Argon2Config {
                variant: Variant::Argon2id,
                version: Version::Version13,
                mem_cost: memory_kib,
                time_cost: iterations,
                lanes: parallelism,
                thread_mode: ThreadMode::Sequential,
                secret: &[],
                ad: &[],
                hash_length: 32,
            };
            let mut raw = argon2::hash_raw(password.as_bytes(), salt, &cfg)
                .map_err(|_| DashlaneError::WorkFactorLimit)?;
            if raw.len() != 32 {
                raw.zeroize();
                return Err(DashlaneError::Malformed);
            }
            master_key.copy_from_slice(&raw);
            raw.zeroize();
        }
    }

    // Dashlane key separation: SHA-512(master_key) -> enc_key[0..32] || mac_key[32..64].
    let mut expanded = Sha512::digest(&*master_key);
    drop(master_key);

    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&expanded[0..32]);
    mac_key.copy_from_slice(&expanded[32..64]);
    expanded.as_mut_slice().zeroize();

    Ok((enc_key, mac_key))
}

pub fn decrypt_and_parse(
    container: &EncryptedDashlaneContainer,
    password: &str,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<DashlaneEntry>, DashlaneError> {
    check_cancelled(cancelled)?;
    let (enc_key, mac_key) = derive_keys(password, &container.salt, container.kdf)?;
    check_cancelled(cancelled)?;

    // Encrypt-then-MAC: authenticate HMAC-SHA256 in constant time BEFORE decrypting!
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(&*mac_key).map_err(|_| DashlaneError::Malformed)?;
    if container.hmac_scope == HmacScope::SaltIvCiphertext {
        mac.update(&container.salt);
    }
    mac.update(&container.iv);
    mac.update(&container.ciphertext);
    mac.verify_slice(&container.hmac)
        .map_err(|_| DashlaneError::AuthenticationFailed)?;
    drop(mac_key);
    check_cancelled(cancelled)?;

    // HMAC authenticated — now decrypt AES-256-CBC with PKCS#7 unpadding.
    let mut buf = Zeroizing::new(container.ciphertext.clone());
    let decrypted = Aes256CbcDec::new_from_slices(&*enc_key, &container.iv)
        .map_err(|_| DashlaneError::Malformed)?
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| DashlaneError::AuthenticationFailed)?;
    let plaintext = Zeroizing::new(decrypted.to_vec());
    drop(buf);
    drop(enc_key);
    check_cancelled(cancelled)?;

    let payload: Value =
        serde_json::from_slice(&plaintext).map_err(|_| DashlaneError::Malformed)?;
    drop(plaintext);

    parse_entries_from_json(&payload, max_records, cancelled)
}

pub fn parse_entries_from_json(
    payload: &Value,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<DashlaneEntry>, DashlaneError> {
    let obj = payload.as_object().ok_or(DashlaneError::Malformed)?;
    let mut entries = Vec::new();

    for key in ["AUTHENTIFIANT", "credentials"] {
        if let Some(items) = obj.get(key).and_then(Value::as_array) {
            for item in items {
                check_cancelled(cancelled)?;
                if entries.len() >= max_records {
                    return Ok(entries);
                }
                let Some(map) = item.as_object() else {
                    continue;
                };
                let title = non_empty_str(map, &["title", "name"]);
                let url = non_empty_str(map, &["domain", "url"]);
                let username = non_empty_str(map, &["username", "login"]);
                let email = non_empty_str(map, &["email", "secondaryLogin"]);
                let group_or_folder = non_empty_str(map, &["category", "folder", "group"]);
                let password = non_empty_secret(map, &["password"]);
                let totp_secret = non_empty_secret(map, &["otpSecret", "otp_secret", "totp"]);
                let notes = non_empty_secret(map, &["note", "notes", "content"]);
                let created_at =
                    non_empty_timestamp(map, &["creationDatetime", "createdAt", "created_at"]);
                let modified_at = non_empty_timestamp(
                    map,
                    &["lastModifiedDatetime", "modifiedAt", "modified_at"],
                );

                entries.push(DashlaneEntry {
                    title,
                    url,
                    username,
                    email,
                    group_or_folder,
                    password,
                    totp_secret,
                    notes,
                    created_at,
                    modified_at,
                });
            }
        }
    }

    for key in ["SECURE_NOTE", "notes"] {
        if let Some(items) = obj.get(key).and_then(Value::as_array) {
            for item in items {
                check_cancelled(cancelled)?;
                if entries.len() >= max_records {
                    return Ok(entries);
                }
                let Some(map) = item.as_object() else {
                    continue;
                };
                let title = non_empty_str(map, &["title", "name"]);
                let group_or_folder = non_empty_str(map, &["category", "folder", "group"]);
                let notes = non_empty_secret(map, &["content", "note", "notes"]);
                let created_at =
                    non_empty_timestamp(map, &["creationDatetime", "createdAt", "created_at"]);
                let modified_at = non_empty_timestamp(
                    map,
                    &["lastModifiedDatetime", "modifiedAt", "modified_at"],
                );
                entries.push(DashlaneEntry {
                    title,
                    url: None,
                    username: None,
                    email: None,
                    group_or_folder,
                    password: None,
                    totp_secret: None,
                    notes,
                    created_at,
                    modified_at,
                });
            }
        }
    }

    Ok(entries)
}

fn non_empty_str(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = map.get(*key).and_then(Value::as_str) {
            if !s.is_empty() {
                return Some(s.to_owned());
            }
        }
    }
    None
}

fn non_empty_secret(map: &Map<String, Value>, keys: &[&str]) -> Option<Zeroizing<String>> {
    for key in keys {
        if let Some(s) = map.get(*key).and_then(Value::as_str) {
            if !s.is_empty() {
                return Some(Zeroizing::new(s.to_owned()));
            }
        }
    }
    None
}

fn non_empty_timestamp(map: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = map.get(*key) {
            if let Some(s) = val.as_str() {
                if !s.is_empty() {
                    if let Ok(ts) = s.parse::<i64>() {
                        if let Some(iso) = crate::format_unix_timestamp(ts) {
                            return Some(iso);
                        }
                    }
                    return Some(s.to_owned());
                }
            } else if let Some(n) = val.as_i64() {
                if let Some(iso) = crate::format_unix_timestamp(n) {
                    return Some(iso);
                }
            }
        }
    }
    None
}

fn find_str<'a>(
    primary: &'a Map<String, Value>,
    fallback: &'a Map<String, Value>,
    keys: &[&str],
) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = primary.get(*key).and_then(Value::as_str) {
            return Some(s);
        }
    }
    for key in keys {
        if let Some(s) = fallback.get(*key).and_then(Value::as_str) {
            return Some(s);
        }
    }
    None
}

fn read_u32_field(map: &Map<String, Value>, keys: &[&str]) -> Option<u32> {
    for key in keys {
        if let Some(n) = map.get(*key).and_then(Value::as_u64) {
            return u32::try_from(n).ok();
        }
    }
    None
}

fn decode_b64_or_hex(s: &str) -> Result<Vec<u8>, DashlaneError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(DashlaneError::Malformed);
    }
    if let Ok(decoded) = BASE64.decode(trimmed) {
        return Ok(decoded);
    }
    if trimmed.len().is_multiple_of(2) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(decoded) = hex::decode(trimmed) {
            return Ok(decoded);
        }
    }
    Err(DashlaneError::Malformed)
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), DashlaneError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(DashlaneError::Cancelled)
    } else {
        Ok(())
    }
}
