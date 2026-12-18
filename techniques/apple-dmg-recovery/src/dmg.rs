//! macOS encrypted DMG (`encrcdsa` v2 and `cdsaencr` v1) header parsing,
//! PBKDF2-HMAC-SHA1 key derivation, 3DES-EDE-CBC / RFC 3217 CMS key unwrapping,
//! AES-128/256-CBC chunk decryption, and inner filesystem signature verification.

use std::sync::atomic::{AtomicBool, Ordering};

use aes::{
    Aes128, Aes256,
    cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, generic_array::GenericArray},
};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha1::{Digest as Sha1Digest, Sha1};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;
type TdesCbcDec = cbc::Decryptor<TdesEde3>;
type TdesCbcEnc = cbc::Encryptor<TdesEde3>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;

pub const V2_MAGIC: &[u8; 8] = b"encrcdsa";
pub const V1_MAGIC: &[u8; 8] = b"cdsaencr";
pub const KOLY_MAGIC: &[u8; 4] = b"koly";

pub const V2_HEADER_PROBE_BYTES: usize = 4096;
pub const V2_HEADER_MAX_BYTES: usize = 65536;
pub const V1_TRAILER_SIZE: usize = 512;
pub const V1_LEGACY_TRAILER_SIZE: usize = 1276;
pub const KOLY_TRAILER_SIZE: usize = 512;

pub const MAX_KDF_ITERATIONS: u32 = 5_000_000;
pub const MIN_BLOCK_SIZE: u32 = 512;
pub const MAX_BLOCK_SIZE: u32 = 1_048_576;

pub const KDF_ALG_PBKDF2: u32 = 103;
pub const BLOB_ENC_ALG_3DES_EDE: u32 = 17;
pub const BLOB_ENC_PADDING_PKCS7: u32 = 7;
pub const BLOB_ENC_MODE_CBC: u32 = 6;

pub const RFC3217_IV: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmgFormat {
    V2,
    V1,
}

impl DmgFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V2 => "apple_dmg_v2",
            Self::V1 => "apple_dmg_v1",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerFormat {
    UdifKoly,
    Apfs,
    HfsPlus,
    Gpt,
    Unknown,
}

impl InnerFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UdifKoly => "udif_koly",
            Self::Apfs => "apfs",
            Self::HfsPlus => "hfs_plus",
            Self::Gpt => "gpt",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InnerSignatureCheck {
    pub inner_format: InnerFormat,
    pub chunk0_signature: &'static str,
    pub confirmed: bool,
}

#[derive(Clone)]
pub enum DmgWrappedKeys {
    V2 {
        blob_enc_iv: [u8; 8],
        encrypted_keyblob: Vec<u8>,
    },
    V1 {
        unwrap_iv: [u8; 8],
        wrapped_aes_key: Vec<u8>,
        wrapped_hmac_sha1_key: Vec<u8>,
    },
}

#[derive(Clone)]
pub struct DmgHeader {
    pub format: DmgFormat,
    pub version: u32,
    pub enc_iv_size: u32,
    pub enc_algorithm: u32,
    pub enc_mode: u32,
    pub key_bits: u32,
    pub uuid: String,
    pub block_size: u32,
    pub data_size: u64,
    pub data_offset: u64,
    pub kdf_iterations: u32,
    pub kdf_salt: Vec<u8>,
    pub key_material: DmgWrappedKeys,
}

impl DmgHeader {
    pub fn cipher_name(&self) -> &'static str {
        match self.key_bits {
            256 => "AES-256-CBC",
            _ => "AES-128-CBC",
        }
    }
}

/// Unwrapped data encryption and chunk-IV HMAC keys.
/// Automatically zeroized on drop and intentionally omits Debug/Display to avoid leaking key material.
pub struct UnwrappedKeys {
    aes_key: Zeroizing<Vec<u8>>,
    hmac_key: Zeroizing<[u8; 20]>,
}

impl UnwrappedKeys {
    pub fn aes_key(&self) -> &[u8] {
        &self.aes_key
    }

    pub fn hmac_key(&self) -> &[u8; 20] {
        &self.hmac_key
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DmgError {
    #[error("malformed Apple DMG header: {0}")]
    Malformed(&'static str),
    #[error("unsupported Apple DMG encryption parameters: {0}")]
    Unsupported(&'static str),
    #[error("KDF iteration count exceeds safety bound")]
    WorkFactorLimit,
    #[error("passphrase did not unwrap or verify DMG volume keys")]
    WrongPassphrase,
    #[error("operation cancelled")]
    Cancelled,
}

pub fn is_plain_udif_koly_trailer(trailer: &[u8]) -> bool {
    if trailer.len() < KOLY_TRAILER_SIZE {
        return false;
    }
    if &trailer[0..4] != KOLY_MAGIC {
        return false;
    }
    let version = read_be_u32(trailer, 4).unwrap_or(0);
    let header_size = read_be_u32(trailer, 8).unwrap_or(0);
    version == 4 && header_size == 512
}

/// Parse an Apple DMG v2 (`encrcdsa`) header starting at offset 0.
pub fn parse_v2_header(buf: &[u8]) -> Result<DmgHeader, DmgError> {
    if buf.len() < 0x64 || &buf[0..8] != V2_MAGIC {
        return Err(DmgError::Malformed("missing encrcdsa v2 signature"));
    }
    let version = read_be_u32(buf, 0x08)?;
    if version != 2 {
        return Err(DmgError::Unsupported("only encrcdsa version 2 is supported"));
    }
    let enc_iv_size = read_be_u32(buf, 0x0C)?;
    if enc_iv_size != 16 {
        return Err(DmgError::Unsupported("expected 16-byte AES IV size"));
    }

    let f10 = read_be_u32(buf, 0x10)?;
    let f14 = read_be_u32(buf, 0x14)?;
    let f18 = read_be_u32(buf, 0x18)?;
    let f1c = read_be_u32(buf, 0x1C)?;
    let f20 = read_be_u32(buf, 0x20)?;

    let (enc_algorithm, enc_mode, header_key_bits) = if matches!(f1c, 128 | 256) {
        (f14, f18, Some(f1c))
    } else if matches!(f20, 128 | 256) {
        (f1c, f10, Some(f20))
    } else {
        (f14, f18, None)
    };

    if enc_algorithm != 0 && !matches!(enc_algorithm, 2 | 16 | 0x8000_0001) {
        return Err(DmgError::Unsupported("unsupported data cipher algorithm"));
    }
    if enc_mode != 0 && !matches!(enc_mode, 1 | 6) {
        return Err(DmgError::Unsupported("unsupported data cipher mode"));
    }

    let mut uuid_raw = [0u8; 16];
    uuid_raw.copy_from_slice(&buf[0x24..0x34]);
    let uuid = format_uuid(&uuid_raw);

    let block_size = read_be_u32(buf, 0x34)?;
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || block_size % 16 != 0 {
        return Err(DmgError::Malformed("invalid blocksize"));
    }
    let data_size = read_be_u64(buf, 0x38)?;
    let data_offset = read_be_u64(buf, 0x40)?;

    let kdf_blob = locate_v2_kdf_blob(buf)?;
    let parsed_kdf = parse_v2_kdf_blob(kdf_blob)?;

    let key_bits = match header_key_bits {
        Some(bits @ (128 | 256)) => bits,
        Some(_) => return Err(DmgError::Unsupported("only AES-128 and AES-256 are supported")),
        None => {
            if parsed_kdf.encrypted_keyblob.len() >= 56 {
                256
            } else {
                128
            }
        }
    };

    let min_blob = if key_bits == 256 { 56 } else { 40 };
    if parsed_kdf.encrypted_keyblob.len() < min_blob {
        return Err(DmgError::Malformed(
            "encrypted keyblob shorter than required key material",
        ));
    }

    Ok(DmgHeader {
        format: DmgFormat::V2,
        version,
        enc_iv_size,
        enc_algorithm: if enc_algorithm == 0 { 2 } else { enc_algorithm },
        enc_mode: if enc_mode == 0 { 1 } else { enc_mode },
        key_bits,
        uuid,
        block_size,
        data_size,
        data_offset,
        kdf_iterations: parsed_kdf.kdf_iteration_count,
        kdf_salt: parsed_kdf.kdf_salt,
        key_material: DmgWrappedKeys::V2 {
            blob_enc_iv: parsed_kdf.blob_enc_iv,
            encrypted_keyblob: parsed_kdf.encrypted_keyblob,
        },
    })
}

struct ParsedV2KdfBlob {
    kdf_iteration_count: u32,
    kdf_salt: Vec<u8>,
    blob_enc_iv: [u8; 8],
    encrypted_keyblob: Vec<u8>,
}

fn locate_v2_kdf_blob(buf: &[u8]) -> Result<&[u8], DmgError> {
    // Primary path: standard encrcdsa keycount at 0x60 followed by 12-byte descriptors
    // (key_type: u32, key_offset: u32, key_length: u32).
    if buf.len() >= 0x64 {
        let keycount = read_be_u32(buf, 0x60)? as usize;
        if (1..=16).contains(&keycount) {
            let table_end = 0x64usize
                .checked_add(keycount.saturating_mul(12))
                .ok_or(DmgError::Malformed("key descriptor table overflow"))?;
            if table_end <= buf.len() {
                for idx in 0..keycount {
                    let desc_off = 0x64 + idx * 12;
                    let key_type = read_be_u32(buf, desc_off)?;
                    let key_offset = read_be_u32(buf, desc_off + 4)? as usize;
                    let key_length = read_be_u32(buf, desc_off + 8)? as usize;
                    if key_type == 1 {
                        if key_offset < table_end || key_length < 0x68 {
                            return Err(DmgError::Malformed("invalid passphrase key descriptor"));
                        }
                        let end = key_offset
                            .checked_add(key_length)
                            .ok_or(DmgError::Malformed("key descriptor bounds overflow"))?;
                        if end > buf.len() {
                            return Err(DmgError::Malformed(
                                "passphrase key descriptor exceeds header buffer",
                            ));
                        }
                        return Ok(&buf[key_offset..end]);
                    }
                }
            }
        }
    }

    // Fallback path: legacy flat vfdecrypt v2 header offsets (0x2A8, 0x60, 0x48).
    for &candidate_off in &[0x2A8usize, 0x60usize, 0x48usize] {
        if buf.len() >= candidate_off + 0x68
            && read_be_u32(buf, candidate_off).ok() == Some(KDF_ALG_PBKDF2)
            && read_be_u32(buf, candidate_off + 0x58).ok() == Some(BLOB_ENC_ALG_3DES_EDE)
        {
            return Ok(&buf[candidate_off..]);
        }
    }

    Err(DmgError::Malformed("no passphrase KDF blob found in v2 header"))
}

fn parse_v2_kdf_blob(blob: &[u8]) -> Result<ParsedV2KdfBlob, DmgError> {
    if blob.len() < 0x68 {
        return Err(DmgError::Malformed("truncated v2 KDF blob"));
    }
    let kdf_algorithm = read_be_u32(blob, 0x00)?;
    if kdf_algorithm != KDF_ALG_PBKDF2 {
        return Err(DmgError::Unsupported("only PBKDF2 (103) KDF is supported"));
    }
    let kdf_prng_algorithm = read_be_u32(blob, 0x04)?;
    if !matches!(kdf_prng_algorithm, 0 | 10) {
        return Err(DmgError::Unsupported("unsupported KDF PRNG algorithm"));
    }
    let kdf_iteration_count = read_be_u32(blob, 0x08)?;
    if kdf_iteration_count == 0 {
        return Err(DmgError::Malformed("zero KDF iteration count"));
    }
    if kdf_iteration_count > MAX_KDF_ITERATIONS {
        return Err(DmgError::WorkFactorLimit);
    }

    let kdf_salt_len = read_be_u32(blob, 0x0C)? as usize;
    if kdf_salt_len == 0 || kdf_salt_len > 32 {
        return Err(DmgError::Malformed("invalid KDF salt length"));
    }
    let kdf_salt = blob[0x10..0x10 + kdf_salt_len].to_vec();

    let blob_enc_iv_size = read_be_u32(blob, 0x30)? as usize;
    if blob_enc_iv_size != 8 {
        return Err(DmgError::Unsupported("expected 8-byte 3DES blob IV"));
    }
    let mut blob_enc_iv = [0u8; 8];
    blob_enc_iv.copy_from_slice(&blob[0x34..0x3C]);

    let blob_enc_key_bits = read_be_u32(blob, 0x54)?;
    if blob_enc_key_bits != 192 {
        return Err(DmgError::Unsupported("expected 192-bit 3DES blob key"));
    }
    let blob_enc_algorithm = read_be_u32(blob, 0x58)?;
    if blob_enc_algorithm != BLOB_ENC_ALG_3DES_EDE {
        return Err(DmgError::Unsupported("expected 3DES-EDE (17) blob cipher"));
    }
    let blob_enc_padding = read_be_u32(blob, 0x5C)?;
    if blob_enc_padding != BLOB_ENC_PADDING_PKCS7 {
        return Err(DmgError::Unsupported("expected PKCS#7 (7) blob padding"));
    }
    let blob_enc_mode = read_be_u32(blob, 0x60)?;
    if blob_enc_mode != BLOB_ENC_MODE_CBC {
        return Err(DmgError::Unsupported("expected CBC (6) blob mode"));
    }

    let encrypted_keyblob_size = read_be_u32(blob, 0x64)? as usize;
    if encrypted_keyblob_size < 40
        || encrypted_keyblob_size > 128
        || encrypted_keyblob_size % 8 != 0
    {
        return Err(DmgError::Malformed("invalid encrypted keyblob size"));
    }
    let blob_end = 0x68usize
        .checked_add(encrypted_keyblob_size)
        .ok_or(DmgError::Malformed("keyblob size overflow"))?;
    if blob_end > blob.len() {
        return Err(DmgError::Malformed("encrypted keyblob truncated"));
    }
    let encrypted_keyblob = blob[0x68..blob_end].to_vec();

    Ok(ParsedV2KdfBlob {
        kdf_iteration_count,
        kdf_salt,
        blob_enc_iv,
        encrypted_keyblob,
    })
}

/// Parse an Apple DMG v1 (`cdsaencr`) 512-byte trailer at `file_len - 512`
/// (or legacy 1276-byte trailer at `file_len - 1276`).
pub fn parse_v1_trailer(trailer: &[u8], file_size: u64) -> Result<DmgHeader, DmgError> {
    if trailer.len() < V1_TRAILER_SIZE || &trailer[0..8] != V1_MAGIC {
        return Err(DmgError::Malformed("missing cdsaencr v1 signature"));
    }

    let is_legacy_1276 = trailer.len() >= V1_LEGACY_TRAILER_SIZE
        && read_be_u32(trailer, 0x1B4).ok().is_some_and(|n| (24..=300).contains(&n))
        && read_be_u32(trailer, 0xCC).ok().unwrap_or(0) == 0;

    let version_raw = read_be_u32(trailer, 0x08)?;
    let version = if version_raw == 0 { 1 } else { version_raw };
    if version != 1 {
        return Err(DmgError::Unsupported("only cdsaencr version 1 is supported"));
    }

    let raw_blocksize = read_be_u32(trailer, 0x0C)?;
    let block_size = if raw_blocksize == 0 { 4096 } else { raw_blocksize };
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || block_size % 16 != 0 {
        return Err(DmgError::Malformed("invalid v1 blocksize"));
    }

    let raw_datasize = read_be_u64(trailer, 0x10)?;
    let trailer_len = if is_legacy_1276 {
        V1_LEGACY_TRAILER_SIZE as u64
    } else {
        V1_TRAILER_SIZE as u64
    };
    let max_payload = file_size.saturating_sub(trailer_len);
    let data_size = if raw_datasize == 0 {
        max_payload
    } else {
        raw_datasize
    };

    let mut uuid_raw = [0u8; 16];
    uuid_raw.copy_from_slice(&trailer[0x18..0x28]);
    let uuid = format_uuid(&uuid_raw);

    let kdf_iteration_count = read_be_u32(trailer, 0x30)?;
    if kdf_iteration_count == 0 {
        return Err(DmgError::Malformed("zero v1 KDF iteration count"));
    }
    if kdf_iteration_count > MAX_KDF_ITERATIONS {
        return Err(DmgError::WorkFactorLimit);
    }

    let kdf_salt_len = read_be_u32(trailer, 0x34)? as usize;
    if kdf_salt_len == 0 || kdf_salt_len > 48 {
        return Err(DmgError::Malformed("invalid v1 KDF salt length"));
    }
    let kdf_salt = trailer[0x38..0x38 + kdf_salt_len].to_vec();

    let mut unwrap_iv = [0u8; 8];
    unwrap_iv.copy_from_slice(&trailer[0x68..0x70]);

    let len_wrapped_aes = read_be_u32(trailer, 0x88)? as usize;
    if !(24..=64).contains(&len_wrapped_aes) || len_wrapped_aes % 8 != 0 {
        return Err(DmgError::Malformed("invalid v1 wrapped AES key length"));
    }
    let wrapped_aes_key = trailer[0x8C..0x8C + len_wrapped_aes].to_vec();

    let (hmac_len_off, hmac_data_off, hmac_max) = if is_legacy_1276 {
        (0x1B4usize, 0x1B8usize, 64usize)
    } else {
        (0xCCusize, 0xD0usize, 64usize)
    };
    let len_wrapped_hmac = read_be_u32(trailer, hmac_len_off)? as usize;
    if !(24..=hmac_max).contains(&len_wrapped_hmac) || len_wrapped_hmac % 8 != 0 {
        return Err(DmgError::Malformed("invalid v1 wrapped HMAC key length"));
    }
    let wrapped_hmac_sha1_key = trailer[hmac_data_off..hmac_data_off + len_wrapped_hmac].to_vec();

    Ok(DmgHeader {
        format: DmgFormat::V1,
        version: 1,
        enc_iv_size: 16,
        enc_algorithm: 2,
        enc_mode: 1,
        key_bits: 128,
        uuid,
        block_size,
        data_size,
        data_offset: 0,
        kdf_iterations: kdf_iteration_count,
        kdf_salt,
        key_material: DmgWrappedKeys::V1 {
            unwrap_iv,
            wrapped_aes_key,
            wrapped_hmac_sha1_key,
        },
    })
}

/// Derive a 24-byte 3DES-EDE key using PBKDF2-HMAC-SHA1, checking cancellation periodically.
pub fn derive_tdes_key(
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<[u8; 24]>, DmgError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(DmgError::Cancelled);
    }
    if iterations == 0 {
        return Err(DmgError::Malformed("zero KDF iterations"));
    }
    if iterations > MAX_KDF_ITERATIONS {
        return Err(DmgError::WorkFactorLimit);
    }

    let mut dk = Zeroizing::new([0u8; 24]);
    if iterations <= 4_096 {
        pbkdf2_hmac::<Sha1>(passphrase, salt, iterations, &mut *dk);
        if cancelled.load(Ordering::Relaxed) {
            return Err(DmgError::Cancelled);
        }
        return Ok(dk);
    }

    // Cancellable PBKDF2-HMAC-SHA1 for high iteration counts (2 SHA-1 blocks -> 40 bytes, take 24).
    let base_mac = HmacSha1::new_from_slice(passphrase)
        .map_err(|_| DmgError::Malformed("invalid HMAC-SHA1 key"))?;
    let mut blocks = Zeroizing::new([0u8; 40]);

    for block_idx in 1u32..=2 {
        let mut mac = base_mac.clone();
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u = Zeroizing::new([0u8; 20]);
        u.copy_from_slice(&mac.finalize().into_bytes());

        let mut acc = Zeroizing::new([0u8; 20]);
        acc.copy_from_slice(&*u);

        for iter in 1..iterations {
            if iter & 0x0FFF == 0 && cancelled.load(Ordering::Relaxed) {
                return Err(DmgError::Cancelled);
            }
            let mut next_mac = base_mac.clone();
            next_mac.update(&*u);
            u.copy_from_slice(&next_mac.finalize().into_bytes());
            for (dst, src) in acc.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }
        let start = ((block_idx - 1) as usize) * 20;
        blocks[start..start + 20].copy_from_slice(&*acc);
    }

    dk.copy_from_slice(&blocks[..24]);
    Ok(dk)
}

/// Unwrap AES and HMAC-SHA1 keys from a v2 or v1 DMG header using the supplied passphrase.
pub fn unwrap_keys(
    header: &DmgHeader,
    passphrase: &[u8],
    cancelled: &AtomicBool,
) -> Result<UnwrappedKeys, DmgError> {
    let tdes_key = derive_tdes_key(passphrase, &header.kdf_salt, header.kdf_iterations, cancelled)?;
    match &header.key_material {
        DmgWrappedKeys::V2 {
            blob_enc_iv,
            encrypted_keyblob,
        } => unwrap_v2_keyblob(&tdes_key, blob_enc_iv, encrypted_keyblob, header.key_bits),
        DmgWrappedKeys::V1 {
            unwrap_iv: _,
            wrapped_aes_key,
            wrapped_hmac_sha1_key,
        } => {
            let aes_key = rfc3217_tdes_unwrap(&tdes_key, wrapped_aes_key, 16)?;
            let hmac_vec = rfc3217_tdes_unwrap(&tdes_key, wrapped_hmac_sha1_key, 20)?;
            let mut hmac_key = Zeroizing::new([0u8; 20]);
            hmac_key.copy_from_slice(&hmac_vec);
            Ok(UnwrappedKeys { aes_key, hmac_key })
        }
    }
}

fn unwrap_v2_keyblob(
    tdes_key: &[u8; 24],
    iv: &[u8; 8],
    ciphertext: &[u8],
    key_bits: u32,
) -> Result<UnwrappedKeys, DmgError> {
    if ciphertext.len() < 40 || ciphertext.len() % 8 != 0 {
        return Err(DmgError::Malformed("invalid v2 encrypted keyblob length"));
    }
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    tdes_cbc_decrypt_in_place(tdes_key, iv, &mut plain)?;

    let unpadded_len = validate_pkcs7_8_ct(&plain).ok_or(DmgError::WrongPassphrase)?;
    let aes_len = match key_bits {
        128 => 16usize,
        256 => 32usize,
        _ => return Err(DmgError::Unsupported("unsupported AES key size")),
    };
    let min_plain = aes_len + 20;
    let max_plain = aes_len + 28;
    if unpadded_len < min_plain || unpadded_len > max_plain {
        return Err(DmgError::WrongPassphrase);
    }

    let mut aes_key = Zeroizing::new(vec![0u8; aes_len]);
    aes_key.copy_from_slice(&plain[..aes_len]);

    let mut hmac_key = Zeroizing::new([0u8; 20]);
    hmac_key.copy_from_slice(&plain[aes_len..aes_len + 20]);

    Ok(UnwrappedKeys { aes_key, hmac_key })
}

/// Constant-time PKCS#7 padding validation for 8-byte blocks (3DES).
/// Returns the unpadded plaintext length on valid padding, or `None` otherwise.
fn validate_pkcs7_8_ct(buf: &[u8]) -> Option<usize> {
    if buf.len() < 8 || buf.len() % 8 != 0 {
        return None;
    }
    let pad = buf[buf.len() - 1];
    let ge_one = Choice::from(u8::from(pad >= 1));
    let le_eight = Choice::from(u8::from(pad <= 8));
    let mut valid = ge_one & le_eight;

    let tail = &buf[buf.len() - 8..];
    for i in 0u8..8 {
        let byte = tail[7 - i as usize];
        let in_pad = Choice::from(u8::from(i < pad));
        let matches = byte.ct_eq(&pad);
        let ok = Choice::conditional_select(&Choice::from(1u8), &matches, in_pad);
        valid &= ok;
    }

    if bool::from(valid) {
        Some(buf.len() - pad as usize)
    } else {
        None
    }
}

/// RFC 3217 Section 3.2.2 CMS Triple-DES Key Unwrap with constant-time SHA-1 ICV verification.
/// Supports pure RFC 3217 keys (16B exact or 20B with 4-byte PKCS#7 pad) as well as Apple CDSA
/// 4-byte prefixed wrapped blobs.
pub fn rfc3217_tdes_unwrap(
    kek: &[u8; 24],
    wrapped: &[u8],
    expected_key_len: usize,
) -> Result<Zeroizing<Vec<u8>>, DmgError> {
    if wrapped.len() < 24 || wrapped.len() > 64 || wrapped.len() % 8 != 0 {
        return Err(DmgError::Malformed("invalid RFC 3217 wrapped key length"));
    }

    // Step 1: Decrypt wrapped key with KEK and RFC 3217 constant IV.
    let mut temp1 = Zeroizing::new(wrapped.to_vec());
    tdes_cbc_decrypt_in_place(kek, &RFC3217_IV, &mut temp1)?;

    // Step 2: Reverse byte order to obtain TEMP2 = IV (8B) || TEMP3.
    let mut temp2 = Zeroizing::new(vec![0u8; temp1.len()]);
    for (dst, src) in temp2.iter_mut().zip(temp1.iter().rev()) {
        *dst = *src;
    }

    // Step 3: Split IV and TEMP3.
    let mut iv = Zeroizing::new([0u8; 8]);
    iv.copy_from_slice(&temp2[..8]);
    let mut cekicv = Zeroizing::new(temp2[8..].to_vec());

    // Step 4: Decrypt TEMP3 with KEK and extracted IV.
    tdes_cbc_decrypt_in_place(kek, &iv, &mut cekicv)?;

    // Step 5: Constant-time SHA-1 ICV check (first 8 bytes of SHA-1(CEK)).
    if cekicv.len() < 16 {
        return Err(DmgError::WrongPassphrase);
    }
    let payload_len = cekicv.len() - 8;
    let payload = &cekicv[..payload_len];
    let icv = &cekicv[payload_len..];
    let digest = Sha1::digest(payload);
    if !bool::from(digest[..8].ct_eq(icv)) {
        return Err(DmgError::WrongPassphrase);
    }

    // Step 6: Extract expected key bytes.
    if payload.len() == expected_key_len {
        return Ok(Zeroizing::new(payload.to_vec()));
    }

    // PKCS#7 padded payload (e.g., 20-byte HMAC-SHA1 key padded with [4, 4, 4, 4] to 24 bytes).
    if payload.len() > expected_key_len && payload.len() - expected_key_len <= 8 {
        if let Some(unpadded) = validate_pkcs7_8_ct(payload) {
            if unpadded == expected_key_len {
                return Ok(Zeroizing::new(payload[..expected_key_len].to_vec()));
            }
        }
    }

    // Apple CDSA 4-byte leading prefix + key + PKCS#7 padding.
    if payload.len() >= 4 + expected_key_len && payload.len() <= 4 + expected_key_len + 8 {
        if let Some(unpadded) = validate_pkcs7_8_ct(payload) {
            if unpadded == 4 + expected_key_len {
                return Ok(Zeroizing::new(payload[4..4 + expected_key_len].to_vec()));
            }
        }
    }

    Err(DmgError::WrongPassphrase)
}

/// RFC 3217 Section 3.2.1 CMS Triple-DES Key Wrap (used for synthetic test fixtures).
/// Pads non-8-byte-aligned keys (such as 20-byte HMAC-SHA1 keys) using PKCS#7 to an 8-byte multiple.
pub fn rfc3217_tdes_wrap(kek: &[u8; 24], iv: &[u8; 8], key_bytes: &[u8]) -> Vec<u8> {
    let mut payload = key_bytes.to_vec();
    if payload.len() % 8 != 0 {
        let pad = 8 - (payload.len() % 8);
        payload.extend(std::iter::repeat_n(pad as u8, pad));
    }

    let icv = Sha1::digest(&payload);
    let mut cekicv = payload;
    cekicv.extend_from_slice(&icv[..8]);

    tdes_cbc_encrypt_in_place(kek, iv, &mut cekicv).expect("valid 3DES CBC wrap");

    let mut temp2 = Vec::with_capacity(8 + cekicv.len());
    temp2.extend_from_slice(iv);
    temp2.extend_from_slice(&cekicv);

    let mut temp3: Vec<u8> = temp2.into_iter().rev().collect();
    tdes_cbc_encrypt_in_place(kek, &RFC3217_IV, &mut temp3).expect("valid 3DES CBC wrap outer");
    temp3
}

fn tdes_cbc_decrypt_in_place(key: &[u8; 24], iv: &[u8; 8], buf: &mut [u8]) -> Result<(), DmgError> {
    if buf.is_empty() || buf.len() % 8 != 0 {
        return Err(DmgError::Malformed("3DES buffer not aligned to 8-byte blocks"));
    }
    let mut dec = TdesCbcDec::new_from_slices(key, iv)
        .map_err(|_| DmgError::Malformed("invalid 3DES key or IV"))?;
    for block in buf.chunks_exact_mut(8) {
        dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    Ok(())
}

fn tdes_cbc_encrypt_in_place(key: &[u8; 24], iv: &[u8; 8], buf: &mut [u8]) -> Result<(), DmgError> {
    if buf.is_empty() || buf.len() % 8 != 0 {
        return Err(DmgError::Malformed("3DES buffer not aligned to 8-byte blocks"));
    }
    let mut enc = TdesCbcEnc::new_from_slices(key, iv)
        .map_err(|_| DmgError::Malformed("invalid 3DES key or IV"))?;
    for block in buf.chunks_exact_mut(8) {
        enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
    }
    Ok(())
}

/// Compute the 16-byte chunk IV: `HMAC-SHA1(hmac_key, BE32(chunk_idx))[0..16]`.
pub fn compute_chunk_iv(hmac_key: &[u8; 20], chunk_idx: u32) -> [u8; 16] {
    let mut mac = HmacSha1::new_from_slice(hmac_key).expect("HMAC-SHA1 accepts 20-byte key");
    mac.update(&chunk_idx.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&digest[..16]);
    iv
}

/// Decrypt an AES-128-CBC or AES-256-CBC DMG chunk in place (16-byte block aligned, no padding).
pub fn decrypt_chunk_in_place(
    aes_key: &[u8],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), DmgError> {
    if buf.is_empty() || buf.len() % 16 != 0 {
        return Err(DmgError::Malformed("AES chunk not aligned to 16-byte blocks"));
    }
    match aes_key.len() {
        16 => {
            let mut dec = Aes128CbcDec::new_from_slices(aes_key, iv)
                .map_err(|_| DmgError::Malformed("invalid AES-128 key/IV"))?;
            for block in buf.chunks_exact_mut(16) {
                dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
            }
            Ok(())
        }
        32 => {
            let mut dec = Aes256CbcDec::new_from_slices(aes_key, iv)
                .map_err(|_| DmgError::Malformed("invalid AES-256 key/IV"))?;
            for block in buf.chunks_exact_mut(16) {
                dec.decrypt_block_mut(GenericArray::from_mut_slice(block));
            }
            Ok(())
        }
        _ => Err(DmgError::Unsupported("unsupported AES key length")),
    }
}

/// Encrypt an AES-128-CBC or AES-256-CBC DMG chunk in place (used for synthetic test fixtures).
pub fn encrypt_chunk_in_place(
    aes_key: &[u8],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), DmgError> {
    if buf.is_empty() || buf.len() % 16 != 0 {
        return Err(DmgError::Malformed("AES chunk not aligned to 16-byte blocks"));
    }
    match aes_key.len() {
        16 => {
            let mut enc = Aes128CbcEnc::new_from_slices(aes_key, iv)
                .map_err(|_| DmgError::Malformed("invalid AES-128 key/IV"))?;
            for block in buf.chunks_exact_mut(16) {
                enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
            }
            Ok(())
        }
        32 => {
            let mut enc = Aes256CbcEnc::new_from_slices(aes_key, iv)
                .map_err(|_| DmgError::Malformed("invalid AES-256 key/IV"))?;
            for block in buf.chunks_exact_mut(16) {
                enc.encrypt_block_mut(GenericArray::from_mut_slice(block));
            }
            Ok(())
        }
        _ => Err(DmgError::Unsupported("unsupported AES key length")),
    }
}

/// Inspect decrypted chunk 0 and optional final 512-byte tail for recognized macOS disk image
/// and filesystem signatures (`koly` UDIF trailer, GPT `EFI PART`, HFS+/HFSX `H+`/`HX`,
/// APFS `NXSB`, or UDIF `bzip2`/`zlib` blocks).
pub fn detect_inner_format(chunk0: &[u8], tail_512: Option<&[u8]>) -> InnerSignatureCheck {
    let chunk0_sig = sniff_chunk0_signature(chunk0);

    if let Some(tail) = tail_512 {
        if is_plain_udif_koly_trailer(tail) || (tail.len() >= 4 && &tail[0..4] == KOLY_MAGIC) {
            return InnerSignatureCheck {
                inner_format: InnerFormat::UdifKoly,
                chunk0_signature: if chunk0_sig == "none" {
                    "udif_koly"
                } else {
                    chunk0_sig
                },
                confirmed: true,
            };
        }
    }

    if let Some(fmt) = sniff_chunk0_filesystem(chunk0) {
        return InnerSignatureCheck {
            inner_format: fmt,
            chunk0_signature: chunk0_sig,
            confirmed: true,
        };
    }

    if matches!(chunk0_sig, "bzip2" | "zlib") {
        return InnerSignatureCheck {
            inner_format: InnerFormat::Unknown,
            chunk0_signature: chunk0_sig,
            confirmed: true,
        };
    }

    InnerSignatureCheck {
        inner_format: InnerFormat::Unknown,
        chunk0_signature: "none",
        confirmed: false,
    }
}

fn sniff_chunk0_filesystem(chunk0: &[u8]) -> Option<InnerFormat> {
    if (chunk0.len() >= 520 && &chunk0[512..520] == b"EFI PART")
        || (chunk0.len() >= 8 && &chunk0[0..8] == b"EFI PART")
    {
        return Some(InnerFormat::Gpt);
    }
    if chunk0.len() >= 36 && &chunk0[32..36] == b"NXSB" {
        return Some(InnerFormat::Apfs);
    }
    if chunk0.len() >= 1028
        && (&chunk0[1024..1026] == b"H+" || &chunk0[1024..1026] == b"HX")
    {
        return Some(InnerFormat::HfsPlus);
    }
    None
}

fn sniff_chunk0_signature(chunk0: &[u8]) -> &'static str {
    if let Some(fmt) = sniff_chunk0_filesystem(chunk0) {
        return fmt.as_str();
    }
    // bzip2 block stream: "BZh[1-9]" + 6-byte block magic 0x314159265359 (pi digits)
    if chunk0.len() >= 10
        && &chunk0[0..3] == b"BZh"
        && matches!(chunk0[3], b'1'..=b'9')
        && &chunk0[4..10] == b"\x31\x41\x59\x26\x53\x59"
    {
        return "bzip2";
    }
    // zlib stream header (CMF=0x78, valid FLG where (CMF*256+FLG) % 31 == 0)
    if chunk0.len() >= 2
        && chunk0[0] == 0x78
        && matches!(chunk0[1], 0x01 | 0x5E | 0x9C | 0xDA)
    {
        return "zlib";
    }
    "none"
}

fn read_be_u32(buf: &[u8], offset: usize) -> Result<u32, DmgError> {
    let bytes: [u8; 4] = buf
        .get(offset..offset + 4)
        .ok_or(DmgError::Malformed("unexpected end of header"))?
        .try_into()
        .map_err(|_| DmgError::Malformed("u32 slice mismatch"))?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_be_u64(buf: &[u8], offset: usize) -> Result<u64, DmgError> {
    let bytes: [u8; 8] = buf
        .get(offset..offset + 8)
        .ok_or(DmgError::Malformed("unexpected end of header"))?
        .try_into()
        .map_err(|_| DmgError::Malformed("u64 slice mismatch"))?;
    Ok(u64::from_be_bytes(bytes))
}

pub fn format_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// Build a valid 512-byte UDIF `koly` trailer for synthetic DMG fixtures.
pub fn build_synthetic_koly_trailer(data_length: u64) -> [u8; 512] {
    let mut trailer = [0u8; 512];
    trailer[0..4].copy_from_slice(KOLY_MAGIC);
    trailer[4..8].copy_from_slice(&4u32.to_be_bytes()); // version 4
    trailer[8..12].copy_from_slice(&512u32.to_be_bytes()); // header size 512
    trailer[12..16].copy_from_slice(&1u32.to_be_bytes()); // flags
    trailer[24..32].copy_from_slice(&0u64.to_be_bytes()); // data fork offset
    trailer[32..40].copy_from_slice(&data_length.to_be_bytes()); // data fork length
    trailer[492..500].copy_from_slice(&(data_length / 512).max(1).to_be_bytes()); // sector count
    trailer
}

/// Build a plain (unencrypted) UDIF `.dmg` fixture ending with a `koly` trailer.
pub fn build_synthetic_plain_udif_dmg(payload_size: usize) -> Vec<u8> {
    let size = payload_size.max(512);
    let mut out = vec![0u8; size + KOLY_TRAILER_SIZE];
    // Put a zlib block signature at offset 0 for realism.
    out[0] = 0x78;
    out[1] = 0x9C;
    let trailer = build_synthetic_koly_trailer(size as u64);
    out[size..].copy_from_slice(&trailer);
    out
}

/// Build a synthetic macOS encrypted DMG v2 (`encrcdsa`) image with AES-128-CBC or AES-256-CBC.
pub fn build_synthetic_v2_dmg(
    passphrase: &[u8],
    key_bits: u32,
    iterations: u32,
    block_size: u32,
    uuid: [u8; 16],
    plaintext_payload: &[u8],
) -> Vec<u8> {
    assert!(matches!(key_bits, 128 | 256));
    assert!(block_size >= 512 && block_size % 16 == 0);

    let aes_key_len = (key_bits / 8) as usize;
    let aes_key: Vec<u8> = (0..aes_key_len)
        .map(|i| 0xA1u8.wrapping_add((i as u8).wrapping_mul(13)))
        .collect();
    let mut hmac_key = [0u8; 20];
    for (i, b) in hmac_key.iter_mut().enumerate() {
        *b = 0x3Cu8.wrapping_add((i as u8).wrapping_mul(7));
    }
    let salt: [u8; 20] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x10, 0x20, 0x30, 0x40, 0x50,
    ];
    let blob_iv: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];

    let mut tdes_key = [0u8; 24];
    pbkdf2_hmac::<Sha1>(passphrase, &salt, iterations, &mut tdes_key);

    // Keyblob plaintext: AES key (16 or 32) + HMAC-SHA1 key (20), PKCS#7 padded to 8-byte blocks.
    let mut keyblob = Vec::with_capacity(aes_key_len + 20 + 8);
    keyblob.extend_from_slice(&aes_key);
    keyblob.extend_from_slice(&hmac_key);
    let pad = 8 - (keyblob.len() % 8);
    keyblob.extend(std::iter::repeat_n(pad as u8, pad));
    tdes_cbc_encrypt_in_place(&tdes_key, &blob_iv, &mut keyblob).expect("encrypt v2 keyblob");

    let data_offset = 4096u64;
    let data_size = plaintext_payload.len() as u64;

    let mut header = vec![0u8; data_offset as usize];
    header[0x00..0x08].copy_from_slice(V2_MAGIC);
    header[0x08..0x0C].copy_from_slice(&2u32.to_be_bytes());
    header[0x0C..0x10].copy_from_slice(&16u32.to_be_bytes()); // enc_iv_size
    header[0x10..0x14].copy_from_slice(&1u32.to_be_bytes()); // enc_unk1
    header[0x14..0x18].copy_from_slice(&2u32.to_be_bytes()); // enc_algorithm = AES
    header[0x18..0x1C].copy_from_slice(&1u32.to_be_bytes()); // enc_mode = CBC
    header[0x1C..0x20].copy_from_slice(&key_bits.to_be_bytes()); // enc_key_bits
    header[0x20..0x24].copy_from_slice(&0u32.to_be_bytes());
    header[0x24..0x34].copy_from_slice(&uuid);
    header[0x34..0x38].copy_from_slice(&block_size.to_be_bytes());
    header[0x38..0x40].copy_from_slice(&data_size.to_be_bytes());
    header[0x40..0x48].copy_from_slice(&data_offset.to_be_bytes());

    // Key descriptor table at 0x60: 1 passphrase key descriptor pointing to 0x2A8.
    let kdf_off = 0x2A8usize;
    let kdf_len = 0x68 + keyblob.len();
    header[0x60..0x64].copy_from_slice(&1u32.to_be_bytes()); // keycount = 1
    header[0x64..0x68].copy_from_slice(&1u32.to_be_bytes()); // key_type = 1 (passphrase)
    header[0x68..0x6C].copy_from_slice(&(kdf_off as u32).to_be_bytes());
    header[0x6C..0x70].copy_from_slice(&(kdf_len as u32).to_be_bytes());

    let kdf = &mut header[kdf_off..kdf_off + kdf_len];
    kdf[0x00..0x04].copy_from_slice(&KDF_ALG_PBKDF2.to_be_bytes());
    kdf[0x04..0x08].copy_from_slice(&0u32.to_be_bytes());
    kdf[0x08..0x0C].copy_from_slice(&iterations.to_be_bytes());
    kdf[0x0C..0x10].copy_from_slice(&(salt.len() as u32).to_be_bytes());
    kdf[0x10..0x10 + salt.len()].copy_from_slice(&salt);
    kdf[0x30..0x34].copy_from_slice(&8u32.to_be_bytes());
    kdf[0x34..0x3C].copy_from_slice(&blob_iv);
    kdf[0x54..0x58].copy_from_slice(&192u32.to_be_bytes());
    kdf[0x58..0x5C].copy_from_slice(&BLOB_ENC_ALG_3DES_EDE.to_be_bytes());
    kdf[0x5C..0x60].copy_from_slice(&BLOB_ENC_PADDING_PKCS7.to_be_bytes());
    kdf[0x60..0x64].copy_from_slice(&BLOB_ENC_MODE_CBC.to_be_bytes());
    kdf[0x64..0x68].copy_from_slice(&(keyblob.len() as u32).to_be_bytes());
    kdf[0x68..0x68 + keyblob.len()].copy_from_slice(&keyblob);

    let encrypted_payload = encrypt_dmg_payload(&aes_key, &hmac_key, block_size, plaintext_payload);

    let mut image = Vec::with_capacity(header.len() + encrypted_payload.len());
    image.extend_from_slice(&header);
    image.extend_from_slice(&encrypted_payload);
    image
}

/// Build a synthetic macOS encrypted DMG v1 (`cdsaencr`) image with RFC 3217 CMS 3DES key wrap.
pub fn build_synthetic_v1_dmg(
    passphrase: &[u8],
    iterations: u32,
    block_size: u32,
    uuid: [u8; 16],
    plaintext_payload: &[u8],
) -> Vec<u8> {
    assert!(block_size >= 512 && block_size % 16 == 0);

    let aes_key: [u8; 16] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];
    let hmac_key: [u8; 20] = [
        0x5A, 0x4B, 0x3C, 0x2D, 0x1E, 0x0F, 0xA5, 0xB4, 0xC3, 0xD2, 0xE1, 0xF0, 0x12, 0x34, 0x56,
        0x78, 0x9A, 0xBC, 0xDE, 0xF1,
    ];
    let salt: [u8; 20] = [
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD,
        0xEF, 0x13, 0x57, 0x9B, 0xDF,
    ];
    let unwrap_iv: [u8; 8] = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let wrap_iv_aes: [u8; 8] = [0x21, 0x43, 0x65, 0x87, 0xA9, 0xCB, 0xED, 0x0F];
    let wrap_iv_hmac: [u8; 8] = [0x0F, 0xED, 0xCB, 0xA9, 0x87, 0x65, 0x43, 0x21];

    let mut tdes_key = [0u8; 24];
    pbkdf2_hmac::<Sha1>(passphrase, &salt, iterations, &mut tdes_key);

    let wrapped_aes = rfc3217_tdes_wrap(&tdes_key, &wrap_iv_aes, &aes_key);
    let wrapped_hmac = rfc3217_tdes_wrap(&tdes_key, &wrap_iv_hmac, &hmac_key);

    let encrypted_payload = encrypt_dmg_payload(&aes_key, &hmac_key, block_size, plaintext_payload);

    let mut trailer = [0u8; V1_TRAILER_SIZE];
    trailer[0x00..0x08].copy_from_slice(V1_MAGIC);
    trailer[0x08..0x0C].copy_from_slice(&1u32.to_be_bytes());
    trailer[0x0C..0x10].copy_from_slice(&block_size.to_be_bytes());
    trailer[0x10..0x18].copy_from_slice(&(plaintext_payload.len() as u64).to_be_bytes());
    trailer[0x18..0x28].copy_from_slice(&uuid);
    trailer[0x30..0x34].copy_from_slice(&iterations.to_be_bytes());
    trailer[0x34..0x38].copy_from_slice(&(salt.len() as u32).to_be_bytes());
    trailer[0x38..0x38 + salt.len()].copy_from_slice(&salt);
    trailer[0x68..0x70].copy_from_slice(&unwrap_iv);
    trailer[0x88..0x8C].copy_from_slice(&(wrapped_aes.len() as u32).to_be_bytes());
    trailer[0x8C..0x8C + wrapped_aes.len()].copy_from_slice(&wrapped_aes);
    trailer[0xCC..0xD0].copy_from_slice(&(wrapped_hmac.len() as u32).to_be_bytes());
    trailer[0xD0..0xD0 + wrapped_hmac.len()].copy_from_slice(&wrapped_hmac);

    let mut image = Vec::with_capacity(encrypted_payload.len() + trailer.len());
    image.extend_from_slice(&encrypted_payload);
    image.extend_from_slice(&trailer);
    image
}

fn encrypt_dmg_payload(
    aes_key: &[u8],
    hmac_key: &[u8; 20],
    block_size: u32,
    plaintext: &[u8],
) -> Vec<u8> {
    let chunk_size = block_size as usize;
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    for (idx, chunk) in plaintext.chunks(chunk_size).enumerate() {
        let padded_len = chunk.len().div_ceil(16) * 16;
        let mut buf = vec![0u8; padded_len];
        buf[..chunk.len()].copy_from_slice(chunk);
        let iv = compute_chunk_iv(hmac_key, idx as u32);
        encrypt_chunk_in_place(aes_key, &iv, &mut buf).expect("encrypt DMG chunk");
        out.extend_from_slice(&buf);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellable_pbkdf2_matches_crate_implementation() {
        let cancel = AtomicBool::new(false);
        let salt = b"0123456789abcdefghij";
        let pass = b"correct-horse-battery-staple";

        let mut expected = [0u8; 24];
        pbkdf2_hmac::<Sha1>(pass, salt, 5_000, &mut expected);

        let actual = derive_tdes_key(pass, salt, 5_000, &cancel).unwrap();
        assert_eq!(&*actual, &expected);
    }

    #[test]
    fn rfc3217_wrap_unwrap_round_trip_and_wrong_key_rejection() {
        let kek = [0x42u8; 24];
        // Note: DES ignores the LSB parity bit of each byte, so flip bit 1 (0x44 != 0x42).
        let wrong_kek = [0x44u8; 24];
        let iv = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        let aes_key = [0xABu8; 16];
        let wrapped_aes = rfc3217_tdes_wrap(&kek, &iv, &aes_key);
        assert_eq!(wrapped_aes.len(), 32);
        let unwrapped_aes = rfc3217_tdes_unwrap(&kek, &wrapped_aes, 16).unwrap();
        assert_eq!(&*unwrapped_aes, &aes_key);
        assert_eq!(
            rfc3217_tdes_unwrap(&wrong_kek, &wrapped_aes, 16).unwrap_err(),
            DmgError::WrongPassphrase
        );

        let hmac_key = [0xCDu8; 20];
        let wrapped_hmac = rfc3217_tdes_wrap(&kek, &iv, &hmac_key);
        assert_eq!(wrapped_hmac.len(), 40);
        let unwrapped_hmac = rfc3217_tdes_unwrap(&kek, &wrapped_hmac, 20).unwrap();
        assert_eq!(&*unwrapped_hmac, &hmac_key);
        assert_eq!(
            rfc3217_tdes_unwrap(&wrong_kek, &wrapped_hmac, 20).unwrap_err(),
            DmgError::WrongPassphrase
        );
    }

    #[test]
    fn v2_header_rejects_excessive_kdf_iterations() {
        let payload = build_synthetic_plain_udif_dmg(4096);
        let mut dmg = build_synthetic_v2_dmg(
            b"pass",
            128,
            100,
            4096,
            [0x55; 16],
            &payload,
        );
        // Overwrite kdf_iteration_count at 0x2A8 + 0x08 with 5_000_001.
        dmg[0x2B0..0x2B4].copy_from_slice(&(MAX_KDF_ITERATIONS + 1).to_be_bytes());
        assert_eq!(
            parse_v2_header(&dmg[..4096]).err(),
            Some(DmgError::WorkFactorLimit)
        );
    }

    #[test]
    fn detects_all_supported_inner_formats() {
        let mut gpt = vec![0u8; 4096];
        gpt[512..520].copy_from_slice(b"EFI PART");
        let check = detect_inner_format(&gpt, None);
        assert!(check.confirmed);
        assert_eq!(check.inner_format, InnerFormat::Gpt);

        let mut apfs = vec![0u8; 4096];
        apfs[32..36].copy_from_slice(b"NXSB");
        let check = detect_inner_format(&apfs, None);
        assert!(check.confirmed);
        assert_eq!(check.inner_format, InnerFormat::Apfs);

        let mut hfs = vec![0u8; 4096];
        hfs[1024..1026].copy_from_slice(b"H+");
        let check = detect_inner_format(&hfs, None);
        assert!(check.confirmed);
        assert_eq!(check.inner_format, InnerFormat::HfsPlus);

        let koly = build_synthetic_koly_trailer(8192);
        let check = detect_inner_format(&vec![0u8; 4096], Some(&koly));
        assert!(check.confirmed);
        assert_eq!(check.inner_format, InnerFormat::UdifKoly);

        let mut bz2 = vec![0u8; 4096];
        bz2[..10].copy_from_slice(b"BZh9\x31\x41\x59\x26\x53\x59");
        let check = detect_inner_format(&bz2, None);
        assert!(check.confirmed);
        assert_eq!(check.chunk0_signature, "bzip2");
    }
}
