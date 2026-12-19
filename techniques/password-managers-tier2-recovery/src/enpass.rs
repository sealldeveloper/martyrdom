//! Pure-Rust Enpass `vault.json` metadata parser and `vault.enpassdb` SQLCipher 3/4
//! per-page HMAC-SHA512 / HMAC-SHA1 and AES-256-CBC Page-1 header verifier.

use aes::{
    Aes256,
    cipher::{BlockDecrypt, KeyInit},
};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde_json::Value;
use sha1::Sha1;
use sha2::Sha512;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;
type HmacSha1 = Hmac<Sha1>;

pub const MAX_ENPASS_ITERATIONS: u32 = 1_000_000;
pub const SQLCIPHER_FAST_PBKDF2_ITER: u32 = 2;
pub const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const HMAC_SALT_MASK: u8 = 0x3a;
const CANCEL_CHECK_INTERVAL_PAGES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnpassError {
    Malformed,
    WorkFactorLimit,
    AuthenticationFailed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnpassVaultMetadata {
    pub vault_name: Option<String>,
    pub vault_uuid: Option<String>,
    pub version: Option<String>,
    pub kdf_iterations: Option<u32>,
    pub item_count: Option<u64>,
    pub sync_provider: Option<String>,
    pub last_sync: Option<String>,
    pub has_keyfile: Option<bool>,
}

impl EnpassVaultMetadata {
    pub fn kdf_summary(&self) -> String {
        let ver = self.version.as_deref().unwrap_or("unknown");
        let iters = self
            .kdf_iterations
            .map(|n| n.to_string())
            .unwrap_or_else(|| "default(100000/320000)".to_owned());
        let uuid = self.vault_uuid.as_deref().unwrap_or("unknown");
        let items = self
            .item_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let sync = self.sync_provider.as_deref().unwrap_or("none");
        let keyfile = self
            .has_keyfile
            .map(|b| if b { "true" } else { "false" })
            .unwrap_or("unknown");
        format!(
            "enpass_vault_json(version={ver}, kdf_iter={iters}, uuid={uuid}, items={items}, sync={sync}, keyfile={keyfile})"
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlCipherHash {
    Sha512,
    Sha1,
}

impl SqlCipherHash {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha512 => "sha512",
            Self::Sha1 => "sha1",
        }
    }

    pub fn hmac_len(self) -> usize {
        match self {
            Self::Sha512 => 64,
            Self::Sha1 => 20,
        }
    }

    pub fn reserve_len(self) -> usize {
        // Reserve = ceil_to_16(16B IV + hmac_len)
        match self {
            Self::Sha512 => 80, // 16 + 64 = 80
            Self::Sha1 => 48,   // 16 + 20 = 36 -> 48
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnpassDbInventory {
    pub total_bytes: usize,
    pub pages_1024: usize,
    pub pages_4096: Option<usize>,
    pub salt_hex_prefix: String,
    pub companion_kdf_iter: Option<u32>,
}

impl EnpassDbInventory {
    pub fn kdf_summary(&self) -> String {
        let p4096 = self
            .pages_4096
            .map(|n| n.to_string())
            .unwrap_or_else(|| "n/a".to_owned());
        let iter_hint = self
            .companion_kdf_iter
            .map(|n| n.to_string())
            .unwrap_or_else(|| "100000/320000".to_owned());
        format!(
            "enpass_sqlcipher(bytes={}, pages_1024={}, pages_4096={}, kdf_iter_hint={}, salt_prefix={})",
            self.total_bytes, self.pages_1024, p4096, iter_hint, self.salt_hex_prefix
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnpassDb {
    pub kdf_hash: SqlCipherHash,
    pub iterations: u32,
    pub page_size: usize,
    pub hmac_hash: SqlCipherHash,
    pub total_pages: usize,
    pub sqlite_header_verified: bool,
    pub all_pages_hmac_verified: bool,
}

impl VerifiedEnpassDb {
    pub fn kdf_summary(&self) -> String {
        format!(
            "enpass_sqlcipher_pbkdf2_hmac_{}(iterations={}, page_size={}, hmac=hmac-{}, pages_verified={}, sqlite_header=verified)",
            self.kdf_hash.as_str(),
            self.iterations,
            self.page_size,
            self.hmac_hash.as_str(),
            self.total_pages
        )
    }
}

pub fn is_enpass_vault_json(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    obj.contains_key("vault_uuid")
        || obj.contains_key("kdf_iter")
        || obj.contains_key("kdf_iterations")
        || obj.contains_key("have_keyfile")
        || obj.contains_key("vault_name")
        || obj.contains_key("sync_provider")
        || (obj.contains_key("version") && obj.contains_key("items"))
}

pub fn parse_vault_json(raw: &[u8]) -> Result<EnpassVaultMetadata, EnpassError> {
    let value: Value = serde_json::from_slice(raw).map_err(|_| EnpassError::Malformed)?;
    if !is_enpass_vault_json(&value) {
        return Err(EnpassError::Malformed);
    }
    let obj = value.as_object().ok_or(EnpassError::Malformed)?;

    let kdf_iterations = obj
        .get("kdf_iter")
        .or_else(|| obj.get("kdf_iterations"))
        .or_else(|| obj.get("kdfIter"))
        .and_then(Value::as_u64)
        .map(|n| {
            let iters = u32::try_from(n).map_err(|_| EnpassError::WorkFactorLimit)?;
            if iters == 0 || iters > MAX_ENPASS_ITERATIONS {
                return Err(EnpassError::WorkFactorLimit);
            }
            Ok(iters)
        })
        .transpose()?;

    let vault_name = obj
        .get("vault_name")
        .or_else(|| obj.get("name"))
        .and_then(Value::as_str)
        .map(|s| s.to_owned())
        .filter(|s| !s.is_empty());

    let vault_uuid = obj
        .get("vault_uuid")
        .or_else(|| obj.get("uuid"))
        .or_else(|| obj.get("id"))
        .and_then(Value::as_str)
        .map(|s| s.to_owned())
        .filter(|s| !s.is_empty());

    let version = obj.get("version").and_then(|v| match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    });

    let item_count = obj
        .get("items")
        .or_else(|| obj.get("item_count"))
        .or_else(|| obj.get("itemCount"))
        .and_then(Value::as_u64);

    let sync_provider = obj
        .get("sync_provider")
        .or_else(|| obj.get("syncProvider"))
        .and_then(Value::as_str)
        .map(|s| s.to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            obj.get("sync")
                .or_else(|| obj.get("syncInfo"))
                .and_then(Value::as_object)
                .and_then(|m| m.get("provider").and_then(Value::as_str))
                .map(|s| s.to_owned())
                .filter(|s| !s.is_empty())
        });

    let last_sync = obj
        .get("last_sync")
        .or_else(|| obj.get("lastSync"))
        .and_then(|v| match v {
            Value::Number(n) => n.as_i64().and_then(crate::format_unix_timestamp),
            Value::String(s) if !s.is_empty() => {
                if let Ok(ts) = s.parse::<i64>() {
                    crate::format_unix_timestamp(ts)
                } else {
                    Some(s.clone())
                }
            }
            _ => None,
        });

    let has_keyfile = obj
        .get("have_keyfile")
        .or_else(|| obj.get("has_keyfile"))
        .or_else(|| obj.get("keyfile"))
        .and_then(|v| match v {
            Value::Bool(b) => Some(*b),
            Value::Number(n) => n.as_u64().map(|x| x != 0),
            _ => None,
        });

    Ok(EnpassVaultMetadata {
        vault_name,
        vault_uuid,
        version,
        kdf_iterations,
        item_count,
        sync_provider,
        last_sync,
        has_keyfile,
    })
}

pub fn inspect_enpassdb(
    raw: &[u8],
    companion_kdf_iter: Option<u32>,
) -> Result<EnpassDbInventory, EnpassError> {
    if raw.len() < 1024 || !raw.len().is_multiple_of(1024) {
        return Err(EnpassError::Malformed);
    }
    if raw.starts_with(SQLITE_HEADER_MAGIC) {
        // Plaintext unencrypted SQLite is not an encrypted SQLCipher vault.enpassdb.
        return Err(EnpassError::Malformed);
    }
    if let Some(iters) = companion_kdf_iter {
        if iters == 0 || iters > MAX_ENPASS_ITERATIONS {
            return Err(EnpassError::WorkFactorLimit);
        }
    }
    Ok(EnpassDbInventory {
        total_bytes: raw.len(),
        pages_1024: raw.len() / 1024,
        pages_4096: if raw.len().is_multiple_of(4096) {
            Some(raw.len() / 4096)
        } else {
            None
        },
        salt_hex_prefix: hex::encode(&raw[0..4]),
        companion_kdf_iter,
    })
}

pub fn verify_and_decrypt_enpassdb(
    raw: &[u8],
    password: &str,
    companion_kdf_iter: Option<u32>,
    cancelled: Option<&AtomicBool>,
) -> Result<VerifiedEnpassDb, EnpassError> {
    check_cancelled(cancelled)?;
    let _inv = inspect_enpassdb(raw, companion_kdf_iter)?;

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[0..16]);

    // Build deduplicated KDF candidate list.
    let mut kdf_candidates: Vec<(SqlCipherHash, u32)> = Vec::new();
    if let Some(iters) = companion_kdf_iter {
        kdf_candidates.push((SqlCipherHash::Sha512, iters));
        kdf_candidates.push((SqlCipherHash::Sha1, iters));
    } else {
        kdf_candidates.push((SqlCipherHash::Sha512, 100_000));
        kdf_candidates.push((SqlCipherHash::Sha512, 320_000));
        kdf_candidates.push((SqlCipherHash::Sha1, 64_000));
    }

    let mut page_sizes = vec![1024usize];
    if raw.len().is_multiple_of(4096) {
        page_sizes.push(4096usize);
    }

    for (kdf_hash, iterations) in kdf_candidates {
        check_cancelled(cancelled)?;
        let (enc_key, hmac_key) = derive_sqlcipher_keys(password, &salt, kdf_hash, iterations)?;
        check_cancelled(cancelled)?;

        let hmac_order = match kdf_hash {
            SqlCipherHash::Sha512 => [SqlCipherHash::Sha512, SqlCipherHash::Sha1],
            SqlCipherHash::Sha1 => [SqlCipherHash::Sha1, SqlCipherHash::Sha512],
        };

        for &page_size in &page_sizes {
            for hmac_hash in hmac_order {
                check_cancelled(cancelled)?;
                if !verify_page_hmac(&raw[..page_size], 1, true, hmac_hash, &hmac_key) {
                    continue;
                }

                // Page 1 HMAC matched in constant time! Decrypt Page 1 and verify SQLite header.
                let reserve = hmac_hash.reserve_len();
                let ct_end = page_size - reserve;
                let iv_start = ct_end;
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&raw[iv_start..iv_start + 16]);
                let pt1 = decrypt_aes256_cbc_nopad(&enc_key, &iv, &raw[16..ct_end])?;
                let header_ok = verify_sqlite_page1_header(&pt1, page_size, reserve);
                drop(pt1);

                if !header_ok {
                    continue;
                }

                // Verify HMAC on ALL remaining pages 2..=total_pages in constant time.
                let total_pages = raw.len() / page_size;
                for page_idx in 1..total_pages {
                    if page_idx.is_multiple_of(CANCEL_CHECK_INTERVAL_PAGES) {
                        check_cancelled(cancelled)?;
                    }
                    let start = page_idx * page_size;
                    let page_num = (page_idx + 1) as u32;
                    if !verify_page_hmac(
                        &raw[start..start + page_size],
                        page_num,
                        false,
                        hmac_hash,
                        &hmac_key,
                    ) {
                        drop(enc_key);
                        drop(hmac_key);
                        return Err(EnpassError::AuthenticationFailed);
                    }
                }

                drop(enc_key);
                drop(hmac_key);
                return Ok(VerifiedEnpassDb {
                    kdf_hash,
                    iterations,
                    page_size,
                    hmac_hash,
                    total_pages,
                    sqlite_header_verified: true,
                    all_pages_hmac_verified: true,
                });
            }
        }
        drop(enc_key);
        drop(hmac_key);
    }

    Err(EnpassError::AuthenticationFailed)
}

pub fn derive_sqlcipher_keys(
    password: &str,
    salt: &[u8; 16],
    hash: SqlCipherHash,
    iterations: u32,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), EnpassError> {
    if iterations == 0 || iterations > MAX_ENPASS_ITERATIONS {
        return Err(EnpassError::WorkFactorLimit);
    }
    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_salt = [0u8; 16];
    for i in 0..16 {
        mac_salt[i] = salt[i] ^ HMAC_SALT_MASK;
    }
    let mut hmac_key = Zeroizing::new([0u8; 32]);

    match hash {
        SqlCipherHash::Sha512 => {
            pbkdf2_hmac::<Sha512>(password.as_bytes(), salt, iterations, &mut *enc_key);
            pbkdf2_hmac::<Sha512>(
                &*enc_key,
                &mac_salt,
                SQLCIPHER_FAST_PBKDF2_ITER,
                &mut *hmac_key,
            );
        }
        SqlCipherHash::Sha1 => {
            pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, iterations, &mut *enc_key);
            pbkdf2_hmac::<Sha1>(
                &*enc_key,
                &mac_salt,
                SQLCIPHER_FAST_PBKDF2_ITER,
                &mut *hmac_key,
            );
        }
    }

    Ok((enc_key, hmac_key))
}

fn verify_page_hmac(
    page: &[u8],
    page_num: u32,
    is_page_1: bool,
    hmac_hash: SqlCipherHash,
    hmac_key: &[u8; 32],
) -> bool {
    let reserve = hmac_hash.reserve_len();
    let hmac_len = hmac_hash.hmac_len();
    if page.len() <= reserve + 16 {
        return false;
    }
    let ct_start = if is_page_1 { 16 } else { 0 };
    let ct_end = page.len() - reserve;
    let iv_start = ct_end;
    let iv_end = iv_start + 16;
    let hmac_start = iv_end;
    let hmac_end = hmac_start + hmac_len;

    let ct_and_iv = &page[ct_start..iv_end];
    let stored_hmac = &page[hmac_start..hmac_end];
    let page_num_le = page_num.to_le_bytes();

    match hmac_hash {
        SqlCipherHash::Sha512 => {
            let Ok(mut mac) = <HmacSha512 as Mac>::new_from_slice(hmac_key) else {
                return false;
            };
            mac.update(ct_and_iv);
            mac.update(&page_num_le);
            mac.verify_slice(stored_hmac).is_ok()
        }
        SqlCipherHash::Sha1 => {
            let Ok(mut mac) = <HmacSha1 as Mac>::new_from_slice(hmac_key) else {
                return false;
            };
            mac.update(ct_and_iv);
            mac.update(&page_num_le);
            mac.verify_slice(stored_hmac).is_ok()
        }
    }
}

fn decrypt_aes256_cbc_nopad(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EnpassError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(EnpassError::Malformed);
    }
    let cipher = Aes256::new_from_slice(key).map_err(|_| EnpassError::Malformed)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut prev = Zeroizing::new(*iv);
    let mut block_buf = Zeroizing::new([0u8; 16]);

    for chunk in ciphertext.chunks_exact(16) {
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);

        let mut block = aes::Block::from(ct);
        cipher.decrypt_block(&mut block);
        block_buf.copy_from_slice(block.as_slice());
        block.as_mut_slice().zeroize();

        for i in 0..16 {
            block_buf[i] ^= prev[i];
        }
        plaintext.extend_from_slice(&*block_buf);
        prev.copy_from_slice(&ct);
    }

    Ok(plaintext)
}

fn verify_sqlite_page1_header(pt: &[u8], page_size: usize, reserve_len: usize) -> bool {
    if pt.len() < 16 {
        return false;
    }
    // Form A: verbatim "SQLite format 3\0" at start of decrypted Page 1 ciphertext.
    if &pt[0..16] == SQLITE_HEADER_MAGIC {
        return true;
    }
    // Form B: standard SQLCipher layout where disk bytes 0..16 are the salt (replacing
    // "SQLite format 3\0") and decrypted bytes 0..8 correspond to SQLite header bytes 16..24:
    //   [page_size_be: u16, write_ver: 1|2, read_ver: 1|2, reserved: reserve_len, 64, 32, 32]
    let hdr_page_size = u16::from_be_bytes([pt[0], pt[1]]) as usize;
    let effective_page_size = if hdr_page_size == 1 { 65536 } else { hdr_page_size };
    effective_page_size == page_size
        && matches!(pt[2], 1 | 2)
        && matches!(pt[3], 1 | 2)
        && pt[4] as usize == reserve_len
        && pt[5] == 64
        && pt[6] == 32
        && pt[7] == 32
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), EnpassError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(EnpassError::Cancelled)
    } else {
        Ok(())
    }
}
