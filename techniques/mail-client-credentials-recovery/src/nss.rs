//! Bounded offline Mozilla NSS `key4.db` & SDR decryption for Thunderbird/SeaMonkey.
//!
//! Supports both modern NSS PBES2 (`PBKDF2-HMAC-SHA256` + `AES-256-CBC`) and legacy
//! `pbeWithSHA1And3-KeyTripleDES-CBC` PBE containers, constant-time `password-check`
//! sentinel verification, automatic empty Primary Password probing, and SDR ASN.1
//! blob decryption (`3DES-CBC` and `AES-256-CBC`).

use std::path::{Path, PathBuf};

use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{
    BlockDecryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use sha1::{Digest as _, Sha1};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::stage_sqlite_readonly_copy;

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type TDesCbcDec = cbc::Decryptor<TdesEde3>;
type HmacSha1 = Hmac<Sha1>;

pub const OID_PBE_SHA1_3DES: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
];
pub const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
pub const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
pub const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
pub const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
pub const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

pub const NSS_CKA_ID: &[u8; 16] = &[
    0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

const PASSWORD_CHECK_PADDED: &[u8; 16] = b"password-check\x02\x02";
const PASSWORD_CHECK_RAW: &[u8; 14] = b"password-check";

const MAX_DER_DEPTH: usize = 16;
const MAX_KEY_DB_FIELD_BYTES: usize = 1024 * 1024;
const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;
const MAX_SDR_ENCODED_BYTES: usize = 1024 * 1024;
const MAX_SDR_DER_BYTES: usize = 1024 * 1024;
const MAX_SDR_PLAINTEXT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum NssError {
    #[error("NSS key database exceeded bounded limits or was not a regular file")]
    InputLimit,
    #[error("NSS key database or DER structure was malformed")]
    Malformed,
    #[error("unsupported NSS cryptographic algorithm or parameter")]
    Unsupported,
    #[error("NSS decryption failed")]
    Decryption,
    #[error("NSS SQLite read error")]
    Sqlite,
    #[error("NSS I/O error")]
    Io,
}

pub enum NssUnlockResult {
    Unlocked(NssKey4Vault),
    Locked,
    WrongPassword,
}

pub struct NssKey4Vault {
    master_key: Zeroizing<Vec<u8>>,
}

impl NssKey4Vault {
    /// Unlock a staged `key4.db` in a private read-only temporary copy.
    ///
    /// Always probes the empty Primary Password `""` automatically first. If that fails,
    /// attempts the caller-supplied ephemeral `primary_password` (if any).
    pub fn unlock(
        key4_path: &Path,
        companions: &[PathBuf],
        primary_password: Option<&str>,
        max_db_bytes: u64,
    ) -> Result<NssUnlockResult, NssError> {
        let (_temp_dir, staged_db) =
            stage_sqlite_readonly_copy(key4_path, companions, max_db_bytes)
                .map_err(|e| match e {
                    crate::PluginError::InputLimit | crate::PluginError::InvalidContext => {
                        NssError::InputLimit
                    }
                    _ => NssError::Io,
                })?;

        let conn = Connection::open_with_flags(
            &staged_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| NssError::Sqlite)?;
        conn.pragma_update(None, "query_only", true)
            .map_err(|_| NssError::Sqlite)?;

        let (global_salt, salt_len, password_item, item_len): (
            Option<Vec<u8>>,
            i64,
            Option<Vec<u8>>,
            i64,
        ) = conn
            .query_row(
                "SELECT CASE WHEN length(item1)<=?1 THEN item1 END, length(item1), \
                        CASE WHEN length(item2)<=?1 THEN item2 END, length(item2) \
                 FROM metadata WHERE id='password' LIMIT 1",
                [MAX_KEY_DB_FIELD_BYTES as i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .map_err(|_| NssError::Malformed)?;

        if salt_len < 0
            || item_len < 0
            || salt_len as usize > MAX_KEY_DB_FIELD_BYTES
            || item_len as usize > MAX_KEY_DB_FIELD_BYTES
        {
            return Err(NssError::InputLimit);
        }
        let global_salt = global_salt.ok_or(NssError::Malformed)?;
        let password_item = password_item.ok_or(NssError::Malformed)?;
        let parsed_check = decode_pbe_item(&password_item)?;

        let authenticated_password: Option<Zeroizing<Vec<u8>>> =
            if verify_password_check(&parsed_check, b"", &global_salt)? {
                Some(Zeroizing::new(Vec::new()))
            } else if let Some(supplied) = primary_password {
                if supplied.is_empty() {
                    return Ok(NssUnlockResult::Locked);
                }
                if verify_password_check(&parsed_check, supplied.as_bytes(), &global_salt)? {
                    Some(Zeroizing::new(supplied.as_bytes().to_vec()))
                } else {
                    return Ok(NssUnlockResult::WrongPassword);
                }
            } else {
                return Ok(NssUnlockResult::Locked);
            };

        let active_password = authenticated_password.ok_or(NssError::Decryption)?;

        let (wrapped, wrapped_len): (Option<Vec<u8>>, i64) = conn
            .query_row(
                "SELECT CASE WHEN length(a11)<=?2 THEN a11 END, length(a11) \
                 FROM nssPrivate WHERE a102=?1 AND a11 IS NOT NULL LIMIT 1",
                rusqlite::params![NSS_CKA_ID.as_slice(), MAX_KEY_DB_FIELD_BYTES as i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| NssError::Sqlite)?
            .ok_or(NssError::Malformed)?;

        if wrapped_len < 0 || wrapped_len as usize > MAX_KEY_DB_FIELD_BYTES {
            return Err(NssError::InputLimit);
        }
        let wrapped = wrapped.ok_or(NssError::Malformed)?;
        let parsed_key = decode_pbe_item(&wrapped)?;
        let master_key = decrypt_pbe(&parsed_key, &active_password, &global_salt)?;

        Ok(NssUnlockResult::Unlocked(Self { master_key }))
    }

    pub fn decrypt_sdr_field(&self, encrypted_b64: &str) -> Result<Zeroizing<String>, NssError> {
        let trimmed = encrypted_b64.trim();
        if trimmed.is_empty() {
            return Ok(Zeroizing::new(String::new()));
        }
        if trimmed.len() > MAX_SDR_ENCODED_BYTES {
            return Err(NssError::InputLimit);
        }
        let der = Zeroizing::new(BASE64.decode(trimmed).map_err(|_| NssError::Malformed)?);
        if der.len() > MAX_SDR_DER_BYTES {
            return Err(NssError::InputLimit);
        }
        let blob = decode_sdr_blob(&der)?;
        if blob.ciphertext.len() > MAX_SDR_PLAINTEXT_BYTES {
            return Err(NssError::InputLimit);
        }

        let plaintext = match blob.cipher_oid.as_slice() {
            OID_DES_EDE3_CBC => {
                let key = self.master_key.get(..24).ok_or(NssError::Decryption)?;
                cbc_pkcs7::<TDesCbcDec>(key, &blob.iv, &blob.ciphertext)?
            }
            OID_AES256_CBC => {
                let key = self.master_key.get(..32).ok_or(NssError::Decryption)?;
                cbc_pkcs7::<Aes256CbcDec>(key, &blob.iv, &blob.ciphertext)?
            }
            _ => return Err(NssError::Unsupported),
        };

        if plaintext.len() > MAX_SDR_PLAINTEXT_BYTES {
            return Err(NssError::InputLimit);
        }

        let text = std::str::from_utf8(&plaintext)
            .map_err(|_| NssError::Decryption)?
            .to_owned();
        Ok(Zeroizing::new(text))
    }
}

fn verify_password_check(
    item: &PbeItem,
    password: &[u8],
    global_salt: &[u8],
) -> Result<bool, NssError> {
    let clear = match decrypt_pbe(item, password, global_salt) {
        Ok(bytes) => bytes,
        Err(NssError::Decryption) => return Ok(false),
        Err(err) => return Err(err),
    };
    let matches_padded = clear.len() >= PASSWORD_CHECK_PADDED.len()
        && bool::from(clear[..PASSWORD_CHECK_PADDED.len()].ct_eq(PASSWORD_CHECK_PADDED));
    let matches_raw = clear.len() == PASSWORD_CHECK_RAW.len()
        && bool::from(clear.as_slice().ct_eq(PASSWORD_CHECK_RAW));
    Ok(matches_padded || matches_raw)
}

#[derive(Debug)]
enum PbeItem {
    TripleDes {
        entry_salt: Vec<u8>,
        ciphertext: Vec<u8>,
    },
    Pbes2 {
        entry_salt: Vec<u8>,
        iteration_count: u32,
        key_length: u32,
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
    },
}

struct SdrBlob {
    cipher_oid: Vec<u8>,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn decrypt_pbe(
    item: &PbeItem,
    password: &[u8],
    global_salt: &[u8],
) -> Result<Zeroizing<Vec<u8>>, NssError> {
    match item {
        PbeItem::TripleDes {
            entry_salt,
            ciphertext,
        } => {
            let (mut key, mut iv) = moz_3des_key_iv(global_salt, password, entry_salt);
            let result = cbc_nopad::<TDesCbcDec>(&key, &iv, ciphertext);
            key.zeroize();
            iv.zeroize();
            result
        }
        PbeItem::Pbes2 {
            entry_salt,
            iteration_count,
            key_length,
            iv,
            ciphertext,
        } => {
            if *key_length != 32 {
                return Err(NssError::Unsupported);
            }
            if *iteration_count == 0 || *iteration_count > MAX_PBKDF2_ITERATIONS {
                return Err(NssError::Unsupported);
            }
            let mut hasher = Sha1::new();
            hasher.update(global_salt);
            hasher.update(password);
            let mut base = Zeroizing::new(hasher.finalize().to_vec());
            let mut key = Zeroizing::new(pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(
                &base,
                entry_salt,
                *iteration_count,
            ));
            base.zeroize();

            let mut real_iv = Zeroizing::new(Vec::with_capacity(16));
            match iv.len() {
                14 => {
                    real_iv.extend_from_slice(&[0x04, 0x0e]);
                    real_iv.extend_from_slice(iv);
                }
                16 => real_iv.extend_from_slice(iv),
                _ => return Err(NssError::Unsupported),
            }
            let result = cbc_nopad::<Aes256CbcDec>(key.as_slice(), real_iv.as_slice(), ciphertext);
            key.zeroize();
            real_iv.zeroize();
            result
        }
    }
}

fn moz_3des_key_iv(global_salt: &[u8], password: &[u8], entry_salt: &[u8]) -> ([u8; 24], [u8; 8]) {
    let mut hasher = Sha1::new();
    hasher.update(global_salt);
    hasher.update(password);
    let hp = Zeroizing::new(<[u8; 20]>::from(hasher.finalize()));

    let mut padded_salt = [0_u8; 20];
    let salt_len = entry_salt.len().min(20);
    padded_salt[..salt_len].copy_from_slice(&entry_salt[..salt_len]);

    let mut hasher = Sha1::new();
    hasher.update(hp.as_slice());
    hasher.update(entry_salt);
    let chp = Zeroizing::new(<[u8; 20]>::from(hasher.finalize()));

    let k1 = Zeroizing::new(hmac_sha1(chp.as_slice(), &[&padded_salt, entry_salt]));
    let temporary = Zeroizing::new(hmac_sha1(chp.as_slice(), &[&padded_salt]));
    let k2 = Zeroizing::new(hmac_sha1(chp.as_slice(), &[temporary.as_slice(), entry_salt]));

    let mut combined = Zeroizing::new([0_u8; 40]);
    combined[..20].copy_from_slice(k1.as_slice());
    combined[20..].copy_from_slice(k2.as_slice());

    let mut key = [0_u8; 24];
    key.copy_from_slice(&combined[..24]);
    let mut iv = [0_u8; 8];
    iv.copy_from_slice(&combined[32..]);
    (key, iv)
}

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut mac = <HmacSha1 as hmac::digest::KeyInit>::new_from_slice(key)
        .expect("HMAC-SHA1 accepts any key length");
    for part in parts {
        mac.update(part);
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0_u8; 20];
    out.copy_from_slice(&bytes);
    out
}

fn cbc_pkcs7<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, NssError>
where
    C: KeyIvInit + BlockDecryptMut,
{
    let dec = C::new_from_slices(key, iv).map_err(|_| NssError::Decryption)?;
    let out = dec
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| NssError::Decryption)?;
    Ok(Zeroizing::new(out))
}

fn cbc_nopad<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, NssError>
where
    C: KeyIvInit + BlockDecryptMut,
{
    let dec = C::new_from_slices(key, iv).map_err(|_| NssError::Decryption)?;
    let out = dec
        .decrypt_padded_vec_mut::<NoPadding>(ciphertext)
        .map_err(|_| NssError::Decryption)?;
    Ok(Zeroizing::new(out))
}

// --- Bounded ASN.1 DER parser ---

enum DerNode<'a> {
    Sequence(Vec<DerNode<'a>>),
    OctetString(&'a [u8]),
    Oid(&'a [u8]),
    Integer(&'a [u8]),
    Other,
}

impl<'a> DerNode<'a> {
    fn as_sequence(&self) -> Result<&[DerNode<'a>], NssError> {
        match self {
            Self::Sequence(items) => Ok(items),
            _ => Err(NssError::Malformed),
        }
    }

    fn as_octets(&self) -> Result<&'a [u8], NssError> {
        match self {
            Self::OctetString(bytes) => Ok(bytes),
            _ => Err(NssError::Malformed),
        }
    }

    fn as_oid(&self) -> Result<&'a [u8], NssError> {
        match self {
            Self::Oid(bytes) => Ok(bytes),
            _ => Err(NssError::Malformed),
        }
    }

    fn as_u32(&self) -> Result<u32, NssError> {
        let Self::Integer(bytes) = self else {
            return Err(NssError::Malformed);
        };
        if bytes.is_empty() || bytes[0] & 0x80 != 0 {
            return Err(NssError::Malformed);
        }
        let trimmed = if bytes.len() > 1 && bytes[0] == 0 {
            &bytes[1..]
        } else {
            bytes
        };
        if trimmed.len() > 4 {
            return Err(NssError::Malformed);
        }
        let mut value = 0u32;
        for &b in trimmed {
            value = (value << 8) | u32::from(b);
        }
        Ok(value)
    }
}

fn parse_der(bytes: &[u8]) -> Result<DerNode<'_>, NssError> {
    let (node, rest) = parse_der_node(bytes, 0)?;
    if !rest.is_empty() {
        return Err(NssError::Malformed);
    }
    Ok(node)
}

fn parse_der_node(input: &[u8], depth: usize) -> Result<(DerNode<'_>, &[u8]), NssError> {
    if depth >= MAX_DER_DEPTH || input.len() < 2 {
        return Err(NssError::Malformed);
    }
    let tag = input[0];
    let (len, header_len) = parse_der_length(&input[1..])?;
    let body_start = 1 + header_len;
    let body_end = body_start.checked_add(len).ok_or(NssError::Malformed)?;
    if body_end > input.len() {
        return Err(NssError::Malformed);
    }
    let body = &input[body_start..body_end];
    let rest = &input[body_end..];

    let node = match tag {
        0x30 => {
            let mut items = Vec::new();
            let mut cursor = body;
            while !cursor.is_empty() {
                let (child, next) = parse_der_node(cursor, depth + 1)?;
                items.push(child);
                cursor = next;
            }
            DerNode::Sequence(items)
        }
        0x04 => DerNode::OctetString(body),
        0x06 => DerNode::Oid(body),
        0x02 => DerNode::Integer(body),
        _ => DerNode::Other,
    };
    Ok((node, rest))
}

fn parse_der_length(input: &[u8]) -> Result<(usize, usize), NssError> {
    let first = *input.first().ok_or(NssError::Malformed)?;
    if first & 0x80 == 0 {
        return Ok((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 || input.len() < 1 + count {
        return Err(NssError::Malformed);
    }
    let mut len = 0usize;
    for &b in &input[1..=count] {
        len = (len << 8) | usize::from(b);
    }
    Ok((len, 1 + count))
}

fn decode_pbe_item(bytes: &[u8]) -> Result<PbeItem, NssError> {
    let top = parse_der(bytes)?;
    let seq = top.as_sequence()?;
    if seq.len() < 2 {
        return Err(NssError::Malformed);
    }
    let alg = seq[0].as_sequence()?;
    if alg.len() < 2 {
        return Err(NssError::Malformed);
    }
    let oid = alg[0].as_oid()?;
    let ciphertext = seq[1].as_octets()?.to_vec();

    if oid == OID_PBE_SHA1_3DES {
        let params = alg[1].as_sequence()?;
        if params.is_empty() {
            return Err(NssError::Malformed);
        }
        return Ok(PbeItem::TripleDes {
            entry_salt: params[0].as_octets()?.to_vec(),
            ciphertext,
        });
    }

    if oid == OID_PBES2 {
        let pbes2 = alg[1].as_sequence()?;
        if pbes2.len() < 2 {
            return Err(NssError::Malformed);
        }
        let kdf = pbes2[0].as_sequence()?;
        if kdf.len() < 2 || kdf[0].as_oid()? != OID_PBKDF2 {
            return Err(NssError::Unsupported);
        }
        let kdf_params = kdf[1].as_sequence()?;
        if kdf_params.len() < 2 {
            return Err(NssError::Malformed);
        }
        let entry_salt = kdf_params[0].as_octets()?.to_vec();
        let iteration_count = kdf_params[1].as_u32()?;

        // RFC 8018: keyLength (INTEGER) is optional before prf (SEQUENCE).
        let (key_length, prf_idx) = if let Some(DerNode::Integer(_)) = kdf_params.get(2) {
            (kdf_params[2].as_u32()?, 3)
        } else {
            (32, 2)
        };
        if let Some(prf_node) = kdf_params.get(prf_idx) {
            let prf = prf_node.as_sequence()?;
            if prf.is_empty() || prf[0].as_oid()? != OID_HMAC_SHA256 {
                return Err(NssError::Unsupported);
            }
        } else {
            return Err(NssError::Unsupported);
        }

        let enc = pbes2[1].as_sequence()?;
        if enc.len() < 2 || enc[0].as_oid()? != OID_AES256_CBC {
            return Err(NssError::Unsupported);
        }
        let iv = enc[1].as_octets()?.to_vec();

        return Ok(PbeItem::Pbes2 {
            entry_salt,
            iteration_count,
            key_length,
            iv,
            ciphertext,
        });
    }

    Err(NssError::Unsupported)
}

fn decode_sdr_blob(bytes: &[u8]) -> Result<SdrBlob, NssError> {
    let top = parse_der(bytes)?;
    let seq = top.as_sequence()?;
    if seq.len() < 3 {
        return Err(NssError::Malformed);
    }
    let alg = seq[1].as_sequence()?;
    if alg.len() < 2 {
        return Err(NssError::Malformed);
    }
    Ok(SdrBlob {
        cipher_oid: alg[0].as_oid()?.to_vec(),
        iv: alg[1].as_octets()?.to_vec(),
        ciphertext: seq[2].as_octets()?.to_vec(),
    })
}
