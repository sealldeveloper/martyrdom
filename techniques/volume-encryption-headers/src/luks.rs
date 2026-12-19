//! Offline LUKS1 and LUKS2 volume encryption header parser and passphrase verifier.
//!
//! Strictly read-only and bounded: operates on a bounded header/keyslot prefix
//! (up to 16 MiB) without ever reading multi-gigabyte volume payloads into RAM.
//! All derived keys, decrypted anti-forensic split material, candidate master keys,
//! and digests are wrapped in `Zeroizing` and zeroized immediately upon drop.

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
};

use argon2::{Config as Argon2Config, ThreadMode, Variant, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::xts::{LuksCipherMode, decrypt_luks_keyslot_area};

pub const LUKS_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
pub const LUKS1_HEADER_SIZE: usize = 592;
pub const LUKS1_KEYSLOT_COUNT: usize = 8;
pub const LUKS1_KEY_ENABLED: u32 = 0x00AC_71F3;
pub const LUKS1_KEY_DISABLED: u32 = 0x0000_DEAD;

pub const LUKS2_BINARY_HEADER_SIZE: usize = 4096;
pub const LUKS2_MIN_HDR_SIZE: usize = 16 * 1024;
pub const LUKS2_MAX_HDR_SIZE: usize = 4 * 1024 * 1024;

pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;
pub const MAX_AF_STRIPES: u32 = 4096;
pub const MAX_ARGON2_MEMORY_KIB: u32 = 512 * 1024; // 512 MiB
pub const MAX_ARGON2_TIME: u32 = 100;
pub const MAX_ARGON2_CPUS: u32 = 16;
pub const MAX_LUKS2_KEYSLOTS: usize = 64;
pub const MAX_LUKS2_SEGMENTS: usize = 32;
pub const MAX_LUKS2_DIGESTS: usize = 32;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LuksError {
    #[error("input does not have a valid LUKS header magic")]
    NotLuks,
    #[error("LUKS header is truncated or malformed")]
    Malformed,
    #[error("unsupported LUKS version")]
    UnsupportedVersion,
    #[error("LUKS KDF or anti-forensic work factor exceeds safety limits")]
    WorkFactorLimit,
    #[error("LUKS keyslot material lies outside the bounded header prefix")]
    KeyslotOutOfBounds,
    #[error("KDF derivation failed")]
    KdfFailed,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    pub fn parse(spec: &str) -> Option<Self> {
        match spec.trim().to_ascii_lowercase().as_str() {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    pub fn pbkdf2(self, password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
        match self {
            Self::Sha1 => pbkdf2_hmac::<Sha1>(password, salt, iterations, out),
            Self::Sha256 => pbkdf2_hmac::<Sha256>(password, salt, iterations, out),
            Self::Sha512 => pbkdf2_hmac::<Sha512>(password, salt, iterations, out),
        }
    }

    fn hash_indexed_block(self, idx: u32, data: &[u8], out: &mut [u8]) {
        let idx_be = idx.to_be_bytes();
        match self {
            Self::Sha1 => {
                let mut h = Sha1::new();
                h.update(idx_be);
                h.update(data);
                let digest = h.finalize();
                out.copy_from_slice(&digest[..out.len()]);
            }
            Self::Sha256 => {
                let mut h = Sha256::new();
                h.update(idx_be);
                h.update(data);
                let digest = h.finalize();
                out.copy_from_slice(&digest[..out.len()]);
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                h.update(idx_be);
                h.update(data);
                let digest = h.finalize();
                out.copy_from_slice(&digest[..out.len()]);
            }
        }
    }
}

/// LUKS1 anti-forensic diffuse step (LUKS1 On-Disk Format Spec section 5).
fn af_diffuse(src: &[u8], dst: &mut [u8], hash: HashAlg) {
    debug_assert_eq!(src.len(), dst.len());
    let dlen = hash.digest_len();
    let full_blocks = src.len() / dlen;
    let rem = src.len() % dlen;

    for i in 0..full_blocks {
        let start = i * dlen;
        let end = start + dlen;
        hash.hash_indexed_block(i as u32, &src[start..end], &mut dst[start..end]);
    }
    if rem > 0 {
        let start = full_blocks * dlen;
        hash.hash_indexed_block(full_blocks as u32, &src[start..], &mut dst[start..]);
    }
}

/// Reconstruct a candidate master key from LUKS anti-forensic split material.
pub fn af_merge(
    split_data: &[u8],
    key_bytes: usize,
    stripes: u32,
    hash: HashAlg,
) -> Result<Zeroizing<Vec<u8>>, LuksError> {
    if key_bytes == 0 || stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(LuksError::WorkFactorLimit);
    }
    let expected_len = key_bytes
        .checked_mul(stripes as usize)
        .ok_or(LuksError::WorkFactorLimit)?;
    if split_data.len() < expected_len {
        return Err(LuksError::Malformed);
    }

    let mut d = Zeroizing::new(vec![0u8; key_bytes]);
    let mut diffused = Zeroizing::new(vec![0u8; key_bytes]);

    for stripe_idx in 0..(stripes as usize - 1) {
        let stripe = &split_data[stripe_idx * key_bytes..(stripe_idx + 1) * key_bytes];
        for (acc, b) in d.iter_mut().zip(stripe.iter()) {
            *acc ^= *b;
        }
        af_diffuse(&d, &mut diffused, hash);
        d.copy_from_slice(&diffused);
    }

    let last = &split_data[(stripes as usize - 1) * key_bytes..expected_len];
    for (acc, b) in d.iter_mut().zip(last.iter()) {
        *acc ^= *b;
    }

    Ok(d)
}

/// Anti-forensic split of `master_key` into `stripes` stripes using caller-supplied
/// deterministic or random bytes for the first `stripes - 1` stripes (used in tests).
pub fn af_split(
    master_key: &[u8],
    stripes: u32,
    hash: HashAlg,
    random_prefix: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LuksError> {
    let key_bytes = master_key.len();
    if key_bytes == 0 || stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(LuksError::WorkFactorLimit);
    }
    let total_len = key_bytes
        .checked_mul(stripes as usize)
        .ok_or(LuksError::WorkFactorLimit)?;
    let prefix_len = key_bytes * (stripes as usize - 1);
    if random_prefix.len() < prefix_len {
        return Err(LuksError::Malformed);
    }

    let mut out = Zeroizing::new(vec![0u8; total_len]);
    let mut d = Zeroizing::new(vec![0u8; key_bytes]);
    let mut diffused = Zeroizing::new(vec![0u8; key_bytes]);

    for stripe_idx in 0..(stripes as usize - 1) {
        let start = stripe_idx * key_bytes;
        let end = start + key_bytes;
        out[start..end].copy_from_slice(&random_prefix[start..end]);
        for (acc, b) in d.iter_mut().zip(out[start..end].iter()) {
            *acc ^= *b;
        }
        af_diffuse(&d, &mut diffused, hash);
        d.copy_from_slice(&diffused);
    }

    let last_start = (stripes as usize - 1) * key_bytes;
    for i in 0..key_bytes {
        out[last_start + i] = d[i] ^ master_key[i];
    }
    Ok(out)
}

/// Parsed LUKS1 keyslot descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks1Keyslot {
    pub slot_index: usize,
    pub active: bool,
    pub raw_state: u32,
    pub iterations: u32,
    pub salt: [u8; 32],
    pub key_material_offset_sectors: u32,
    pub stripes: u32,
}

/// Parsed LUKS1 592-byte header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks1Header {
    pub version: u16,
    pub cipher_name: String,
    pub cipher_mode: String,
    pub hash_spec: String,
    pub payload_offset_sectors: u32,
    pub key_bytes: u32,
    pub mk_digest: [u8; 20],
    pub mk_digest_salt: [u8; 32],
    pub mk_digest_iter: u32,
    pub uuid: String,
    pub keyslots: Vec<Luks1Keyslot>,
}

impl Luks1Header {
    pub fn cipher_spec(&self) -> String {
        format!("{}-{}", self.cipher_name, self.cipher_mode)
    }

    pub fn active_keyslots(&self) -> impl Iterator<Item = &Luks1Keyslot> {
        self.keyslots.iter().filter(|k| k.active)
    }

    /// Compute the maximum byte offset required to read all active keyslot material
    /// (capped by the caller against `max_header_bytes`).
    pub fn max_active_keyslot_end_bytes(&self) -> Option<u64> {
        let mut max_end = LUKS1_HEADER_SIZE as u64;
        for slot in self.active_keyslots() {
            if slot.stripes == 0 || slot.stripes > MAX_AF_STRIPES || self.key_bytes > 128 {
                continue;
            }
            let start = (slot.key_material_offset_sectors as u64).checked_mul(512)?;
            let split_len = (self.key_bytes as u64).checked_mul(slot.stripes as u64)?;
            let aligned_len = split_len.div_ceil(512).checked_mul(512)?;
            let end = start.checked_add(aligned_len)?;
            if end > max_end {
                max_end = end;
            }
        }
        Some(max_end)
    }
}

/// Inspect the LUKS magic and version from the first 8 bytes.
pub fn sniff_luks_version(prefix: &[u8]) -> Option<u16> {
    if prefix.len() < 8 || &prefix[..6] != LUKS_MAGIC {
        return None;
    }
    Some(u16::from_be_bytes([prefix[6], prefix[7]]))
}

/// Parse a LUKS1 592-byte binary header.
pub fn parse_luks1_header(data: &[u8]) -> Result<Luks1Header, LuksError> {
    if data.len() < 8 || &data[..6] != LUKS_MAGIC {
        return Err(LuksError::NotLuks);
    }
    let version = u16::from_be_bytes([data[6], data[7]]);
    if version != 1 {
        return Err(LuksError::UnsupportedVersion);
    }
    if data.len() < LUKS1_HEADER_SIZE {
        return Err(LuksError::Malformed);
    }

    let cipher_name = parse_c_string(&data[8..40])?;
    let cipher_mode = parse_c_string(&data[40..72])?;
    let hash_spec = parse_c_string(&data[72..104])?;
    let payload_offset_sectors = read_be_u32(data, 104);
    let key_bytes = read_be_u32(data, 108);
    if cipher_name.is_empty() || cipher_mode.is_empty() || hash_spec.is_empty() || key_bytes == 0 {
        return Err(LuksError::Malformed);
    }

    let mut mk_digest = [0u8; 20];
    mk_digest.copy_from_slice(&data[112..132]);
    let mut mk_digest_salt = [0u8; 32];
    mk_digest_salt.copy_from_slice(&data[132..164]);
    let mk_digest_iter = read_be_u32(data, 164);
    let uuid = parse_c_string(&data[168..208])?;

    let mut keyslots = Vec::with_capacity(LUKS1_KEYSLOT_COUNT);
    for slot_index in 0..LUKS1_KEYSLOT_COUNT {
        let base = 208 + slot_index * 48;
        let raw_state = read_be_u32(data, base);
        let active = raw_state == LUKS1_KEY_ENABLED;
        let iterations = read_be_u32(data, base + 4);
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&data[base + 8..base + 40]);
        let key_material_offset_sectors = read_be_u32(data, base + 40);
        let stripes = read_be_u32(data, base + 44);
        keyslots.push(Luks1Keyslot {
            slot_index,
            active,
            raw_state,
            iterations,
            salt,
            key_material_offset_sectors,
            stripes,
        });
    }

    Ok(Luks1Header {
        version,
        cipher_name,
        cipher_mode,
        hash_spec,
        payload_offset_sectors,
        key_bytes,
        mk_digest,
        mk_digest_salt,
        mk_digest_iter,
        uuid,
        keyslots,
    })
}

/// Outcome of attempting passphrase verification against a LUKS1/LUKS2 volume header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcome {
    pub verified_keyslot: Option<String>,
    pub tested_keyslots: usize,
    pub skipped_unsupported: usize,
}

/// Verify an examiner-supplied passphrase against active LUKS1 keyslots.
pub fn verify_luks1_passphrase(
    header: &Luks1Header,
    prefix: &[u8],
    passphrase: &[u8],
    cancelled: &AtomicBool,
) -> Result<VerificationOutcome, LuksError> {
    check_cancelled(cancelled)?;

    let Some(hash) = HashAlg::parse(&header.hash_spec) else {
        return Ok(VerificationOutcome {
            verified_keyslot: None,
            tested_keyslots: 0,
            skipped_unsupported: header.active_keyslots().count(),
        });
    };
    let Some(cipher_mode) = LuksCipherMode::parse(&header.cipher_spec()) else {
        return Ok(VerificationOutcome {
            verified_keyslot: None,
            tested_keyslots: 0,
            skipped_unsupported: header.active_keyslots().count(),
        });
    };

    if header.mk_digest_iter == 0 || header.mk_digest_iter > MAX_PBKDF2_ITERATIONS {
        return Err(LuksError::WorkFactorLimit);
    }
    let key_bytes = header.key_bytes as usize;
    if !matches!(key_bytes, 16 | 32 | 64) {
        return Ok(VerificationOutcome {
            verified_keyslot: None,
            tested_keyslots: 0,
            skipped_unsupported: header.active_keyslots().count(),
        });
    }

    let mut tested = 0usize;
    let mut skipped_unsupported = 0usize;
    let mut hit_work_factor_limit = false;

    for slot in header.active_keyslots() {
        check_cancelled(cancelled)?;
        if slot.iterations == 0
            || slot.iterations > MAX_PBKDF2_ITERATIONS
            || slot.stripes == 0
            || slot.stripes > MAX_AF_STRIPES
        {
            hit_work_factor_limit = true;
            continue;
        }

        let offset_bytes = (slot.key_material_offset_sectors as usize)
            .checked_mul(512)
            .ok_or(LuksError::KeyslotOutOfBounds)?;
        let split_len = key_bytes
            .checked_mul(slot.stripes as usize)
            .ok_or(LuksError::WorkFactorLimit)?;
        let end_bytes = offset_bytes
            .checked_add(split_len)
            .ok_or(LuksError::KeyslotOutOfBounds)?;
        if end_bytes > prefix.len() {
            return Err(LuksError::KeyslotOutOfBounds);
        }

        let mut slot_key = Zeroizing::new(vec![0u8; key_bytes]);
        hash.pbkdf2(passphrase, &slot.salt, slot.iterations, &mut slot_key);
        check_cancelled(cancelled)?;

        let mut decrypted_split = Zeroizing::new(prefix[offset_bytes..end_bytes].to_vec());
        if decrypt_luks_keyslot_area(cipher_mode, &slot_key, &mut decrypted_split).is_err() {
            skipped_unsupported += 1;
            continue;
        }

        let candidate_mk = af_merge(&decrypted_split, key_bytes, slot.stripes, hash)?;
        drop(decrypted_split);
        drop(slot_key);
        check_cancelled(cancelled)?;

        let mut candidate_digest = Zeroizing::new([0u8; 20]);
        hash.pbkdf2(
            &candidate_mk,
            &header.mk_digest_salt,
            header.mk_digest_iter,
            &mut *candidate_digest,
        );
        drop(candidate_mk);

        tested += 1;
        let matched = bool::from(candidate_digest.ct_eq(&header.mk_digest));
        drop(candidate_digest);

        if matched {
            return Ok(VerificationOutcome {
                verified_keyslot: Some(slot.slot_index.to_string()),
                tested_keyslots: tested,
                skipped_unsupported,
            });
        }
    }

    if tested == 0 && hit_work_factor_limit {
        return Err(LuksError::WorkFactorLimit);
    }

    Ok(VerificationOutcome {
        verified_keyslot: None,
        tested_keyslots: tested,
        skipped_unsupported,
    })
}

/// Parsed LUKS2 binary header (first 4096 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2BinaryHeader {
    pub version: u16,
    pub hdr_size: u64,
    pub seqid: u64,
    pub label: String,
    pub csum_alg: String,
    pub salt: [u8; 64],
    pub uuid: String,
    pub subsystem: String,
    pub hdr_offset: u64,
    pub csum: [u8; 64],
}

/// Parsed LUKS2 keyslot KDF metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Luks2Kdf {
    Pbkdf2 {
        hash: String,
        iterations: u32,
        salt: Vec<u8>,
    },
    Argon2id {
        time: u32,
        memory_kib: u32,
        cpus: u32,
        salt: Vec<u8>,
    },
    Argon2i {
        time: u32,
        memory_kib: u32,
        cpus: u32,
        salt: Vec<u8>,
    },
    Other {
        kdf_type: String,
    },
}

impl Luks2Kdf {
    pub fn type_name(&self) -> &str {
        match self {
            Self::Pbkdf2 { .. } => "pbkdf2",
            Self::Argon2id { .. } => "argon2id",
            Self::Argon2i { .. } => "argon2i",
            Self::Other { kdf_type } => kdf_type.as_str(),
        }
    }
}

/// Parsed LUKS2 keyslot metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2Keyslot {
    pub id: String,
    pub slot_type: String,
    pub key_size: u32,
    pub af_type: String,
    pub af_stripes: u32,
    pub af_hash: String,
    pub area_type: String,
    pub area_offset: u64,
    pub area_size: u64,
    pub area_encryption: String,
    pub area_key_size: u32,
    pub kdf: Luks2Kdf,
}

/// Parsed LUKS2 segment metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2Segment {
    pub id: String,
    pub segment_type: String,
    pub offset: u64,
    pub size: Option<u64>,
    pub dynamic_size: bool,
    pub encryption: String,
    pub sector_size: u32,
}

/// Parsed LUKS2 digest metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2Digest {
    pub id: String,
    pub digest_type: String,
    pub keyslots: Vec<String>,
    pub segments: Vec<String>,
    pub hash: String,
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
}

/// Full parsed LUKS2 header + JSON metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2Header {
    pub binary: Luks2BinaryHeader,
    pub checksum_valid: bool,
    pub keyslots: Vec<Luks2Keyslot>,
    pub segments: Vec<Luks2Segment>,
    pub digests: Vec<Luks2Digest>,
    pub config_json_size: Option<u64>,
    pub config_keyslots_size: Option<u64>,
}

impl Luks2Header {
    /// Compute the maximum byte offset needed to verify active LUKS2 keyslots.
    pub fn max_keyslot_end_bytes(&self) -> u64 {
        let mut max_end = self.binary.hdr_size;
        for slot in &self.keyslots {
            if let Some(end) = slot.area_offset.checked_add(slot.area_size)
                && end > max_end
            {
                max_end = end;
            }
        }
        max_end
    }
}

/// Parse the first 4096 bytes of a LUKS2 binary header to determine `hdr_size`.
pub fn parse_luks2_binary_header(data: &[u8]) -> Result<Luks2BinaryHeader, LuksError> {
    if data.len() < 8 || &data[..6] != LUKS_MAGIC {
        return Err(LuksError::NotLuks);
    }
    let version = u16::from_be_bytes([data[6], data[7]]);
    if version != 2 {
        return Err(LuksError::UnsupportedVersion);
    }
    if data.len() < LUKS2_BINARY_HEADER_SIZE {
        return Err(LuksError::Malformed);
    }

    let hdr_size = read_be_u64(data, 8);
    if !is_valid_luks2_hdr_size(hdr_size) {
        return Err(LuksError::Malformed);
    }
    let seqid = read_be_u64(data, 16);
    let label = parse_c_string(&data[24..72])?;
    let csum_alg = parse_c_string(&data[72..104])?;
    if csum_alg.is_empty() {
        return Err(LuksError::Malformed);
    }

    let mut salt = [0u8; 64];
    salt.copy_from_slice(&data[104..168]);
    let uuid = parse_c_string(&data[168..208])?;
    let subsystem = parse_c_string(&data[208..256])?;
    let hdr_offset = read_be_u64(data, 256);

    let mut csum = [0u8; 64];
    csum.copy_from_slice(&data[448..512]);

    Ok(Luks2BinaryHeader {
        version,
        hdr_size,
        seqid,
        label,
        csum_alg,
        salt,
        uuid,
        subsystem,
        hdr_offset,
        csum,
    })
}

/// Verify the LUKS2 binary header + JSON metadata area checksum.
pub fn verify_luks2_checksum(binary: &Luks2BinaryHeader, header_bytes: &[u8]) -> bool {
    let hdr_size = binary.hdr_size as usize;
    if header_bytes.len() < hdr_size || hdr_size < LUKS2_MIN_HDR_SIZE {
        return false;
    }
    let Some(alg) = HashAlg::parse(&binary.csum_alg) else {
        return false;
    };

    let zeros = [0u8; 64];
    let mut computed = [0u8; 64];
    let dlen = alg.digest_len();
    match alg {
        HashAlg::Sha1 => {
            let mut h = Sha1::new();
            h.update(&header_bytes[..448]);
            h.update(zeros);
            h.update(&header_bytes[512..hdr_size]);
            computed[..20].copy_from_slice(&h.finalize());
        }
        HashAlg::Sha256 => {
            let mut h = Sha256::new();
            h.update(&header_bytes[..448]);
            h.update(zeros);
            h.update(&header_bytes[512..hdr_size]);
            computed[..32].copy_from_slice(&h.finalize());
        }
        HashAlg::Sha512 => {
            let mut h = Sha512::new();
            h.update(&header_bytes[..448]);
            h.update(zeros);
            h.update(&header_bytes[512..hdr_size]);
            computed[..64].copy_from_slice(&h.finalize());
        }
    }

    let digest_match = bool::from(computed[..dlen].ct_eq(&binary.csum[..dlen]));
    let padding_zero = binary.csum[dlen..].iter().all(|b| *b == 0);
    digest_match && padding_zero
}

#[derive(Deserialize)]
struct RawLuks2Metadata {
    #[serde(default)]
    keyslots: BTreeMap<String, RawLuks2Keyslot>,
    #[serde(default)]
    segments: BTreeMap<String, RawLuks2Segment>,
    #[serde(default)]
    digests: BTreeMap<String, RawLuks2Digest>,
    #[serde(default)]
    config: Option<RawLuks2Config>,
}

#[derive(Deserialize)]
struct RawLuks2Keyslot {
    #[serde(rename = "type")]
    slot_type: String,
    key_size: u32,
    af: RawLuks2Af,
    area: RawLuks2Area,
    kdf: RawLuks2Kdf,
}

#[derive(Deserialize)]
struct RawLuks2Af {
    #[serde(rename = "type")]
    af_type: String,
    #[serde(default)]
    stripes: u32,
    #[serde(default)]
    hash: String,
}

#[derive(Deserialize)]
struct RawLuks2Area {
    #[serde(rename = "type")]
    area_type: String,
    offset: serde_json::Value,
    size: serde_json::Value,
    #[serde(default)]
    encryption: String,
    #[serde(default)]
    key_size: u32,
}

#[derive(Deserialize)]
struct RawLuks2Kdf {
    #[serde(rename = "type")]
    kdf_type: String,
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    iterations: Option<u32>,
    #[serde(default)]
    time: Option<u32>,
    #[serde(default)]
    memory: Option<u32>,
    #[serde(default)]
    cpus: Option<u32>,
    #[serde(default)]
    salt: Option<String>,
}

#[derive(Deserialize)]
struct RawLuks2Segment {
    #[serde(rename = "type")]
    segment_type: String,
    offset: serde_json::Value,
    size: serde_json::Value,
    #[serde(default)]
    encryption: String,
    #[serde(default)]
    sector_size: u32,
}

#[derive(Deserialize)]
struct RawLuks2Digest {
    #[serde(rename = "type")]
    digest_type: String,
    #[serde(default)]
    keyslots: Vec<String>,
    #[serde(default)]
    segments: Vec<String>,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    iterations: u32,
    #[serde(default)]
    salt: String,
    #[serde(default)]
    digest: String,
}

#[derive(Deserialize)]
struct RawLuks2Config {
    #[serde(default)]
    json_size: Option<serde_json::Value>,
    #[serde(default)]
    keyslots_size: Option<serde_json::Value>,
}

/// Parse a full LUKS2 header (4096-byte binary header + bounded JSON area).
pub fn parse_luks2_header(data: &[u8]) -> Result<Luks2Header, LuksError> {
    let binary = parse_luks2_binary_header(data)?;
    let hdr_size = binary.hdr_size as usize;
    if data.len() < hdr_size {
        return Err(LuksError::Malformed);
    }

    let checksum_valid = verify_luks2_checksum(&binary, &data[..hdr_size]);

    let json_area = &data[LUKS2_BINARY_HEADER_SIZE..hdr_size];
    let json_end = json_area
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(json_area.len());
    let json_slice = &json_area[..json_end];
    let raw: RawLuks2Metadata =
        serde_json::from_slice(json_slice).map_err(|_| LuksError::Malformed)?;

    if raw.keyslots.len() > MAX_LUKS2_KEYSLOTS
        || raw.segments.len() > MAX_LUKS2_SEGMENTS
        || raw.digests.len() > MAX_LUKS2_DIGESTS
    {
        return Err(LuksError::Malformed);
    }

    let mut keyslots = Vec::with_capacity(raw.keyslots.len());
    for (id, slot) in raw.keyslots {
        let area_offset = parse_luks2_u64(&slot.area.offset).ok_or(LuksError::Malformed)?;
        let area_size = parse_luks2_u64(&slot.area.size).ok_or(LuksError::Malformed)?;
        let kdf = match slot.kdf.kdf_type.as_str() {
            "pbkdf2" => {
                let hash = slot.kdf.hash.ok_or(LuksError::Malformed)?;
                let iterations = slot.kdf.iterations.ok_or(LuksError::Malformed)?;
                let salt_b64 = slot.kdf.salt.ok_or(LuksError::Malformed)?;
                let salt = BASE64
                    .decode(salt_b64.as_bytes())
                    .map_err(|_| LuksError::Malformed)?;
                Luks2Kdf::Pbkdf2 {
                    hash,
                    iterations,
                    salt,
                }
            }
            "argon2id" | "argon2i" => {
                let time = slot.kdf.time.ok_or(LuksError::Malformed)?;
                let memory_kib = slot.kdf.memory.ok_or(LuksError::Malformed)?;
                let cpus = slot.kdf.cpus.ok_or(LuksError::Malformed)?;
                let salt_b64 = slot.kdf.salt.ok_or(LuksError::Malformed)?;
                let salt = BASE64
                    .decode(salt_b64.as_bytes())
                    .map_err(|_| LuksError::Malformed)?;
                if slot.kdf.kdf_type == "argon2id" {
                    Luks2Kdf::Argon2id {
                        time,
                        memory_kib,
                        cpus,
                        salt,
                    }
                } else {
                    Luks2Kdf::Argon2i {
                        time,
                        memory_kib,
                        cpus,
                        salt,
                    }
                }
            }
            other => Luks2Kdf::Other {
                kdf_type: other.to_owned(),
            },
        };

        keyslots.push(Luks2Keyslot {
            id,
            slot_type: slot.slot_type,
            key_size: slot.key_size,
            af_type: slot.af.af_type,
            af_stripes: slot.af.stripes,
            af_hash: slot.af.hash,
            area_type: slot.area.area_type,
            area_offset,
            area_size,
            area_encryption: slot.area.encryption,
            area_key_size: slot.area.key_size,
            kdf,
        });
    }
    keyslots.sort_by(|a, b| sort_numeric_id(&a.id, &b.id));

    let mut segments = Vec::with_capacity(raw.segments.len());
    for (id, seg) in raw.segments {
        let offset = parse_luks2_u64(&seg.offset).ok_or(LuksError::Malformed)?;
        let (size, dynamic_size) = if seg.size.as_str() == Some("dynamic") {
            (None, true)
        } else {
            (
                Some(parse_luks2_u64(&seg.size).ok_or(LuksError::Malformed)?),
                false,
            )
        };
        segments.push(Luks2Segment {
            id,
            segment_type: seg.segment_type,
            offset,
            size,
            dynamic_size,
            encryption: seg.encryption,
            sector_size: seg.sector_size,
        });
    }
    segments.sort_by(|a, b| sort_numeric_id(&a.id, &b.id));

    let mut digests = Vec::with_capacity(raw.digests.len());
    for (id, dig) in raw.digests {
        let salt = if dig.salt.is_empty() {
            Vec::new()
        } else {
            BASE64
                .decode(dig.salt.as_bytes())
                .map_err(|_| LuksError::Malformed)?
        };
        let digest = if dig.digest.is_empty() {
            Vec::new()
        } else {
            BASE64
                .decode(dig.digest.as_bytes())
                .map_err(|_| LuksError::Malformed)?
        };
        digests.push(Luks2Digest {
            id,
            digest_type: dig.digest_type,
            keyslots: dig.keyslots,
            segments: dig.segments,
            hash: dig.hash,
            iterations: dig.iterations,
            salt,
            digest,
        });
    }
    digests.sort_by(|a, b| sort_numeric_id(&a.id, &b.id));

    let config_json_size = raw
        .config
        .as_ref()
        .and_then(|c| c.json_size.as_ref())
        .and_then(parse_luks2_u64);
    let config_keyslots_size = raw
        .config
        .as_ref()
        .and_then(|c| c.keyslots_size.as_ref())
        .and_then(parse_luks2_u64);

    Ok(Luks2Header {
        binary,
        checksum_valid,
        keyslots,
        segments,
        digests,
        config_json_size,
        config_keyslots_size,
    })
}

/// Verify an examiner-supplied passphrase against active LUKS2 keyslots and PBKDF2 digests.
pub fn verify_luks2_passphrase(
    header: &Luks2Header,
    prefix: &[u8],
    passphrase: &[u8],
    cancelled: &AtomicBool,
) -> Result<VerificationOutcome, LuksError> {
    check_cancelled(cancelled)?;

    let mut tested = 0usize;
    let mut skipped_unsupported = 0usize;
    let mut hit_work_factor_limit = false;

    for slot in &header.keyslots {
        check_cancelled(cancelled)?;

        if slot.slot_type != "luks2" || slot.area_type != "raw" || slot.af_type != "luks1" {
            skipped_unsupported += 1;
            continue;
        }
        let Some(cipher_mode) = LuksCipherMode::parse(&slot.area_encryption) else {
            skipped_unsupported += 1;
            continue;
        };
        let Some(af_hash) = HashAlg::parse(&slot.af_hash) else {
            skipped_unsupported += 1;
            continue;
        };

        let matching_digests: Vec<&Luks2Digest> = header
            .digests
            .iter()
            .filter(|d| d.digest_type == "pbkdf2" && d.keyslots.iter().any(|k| k == &slot.id))
            .collect();
        if matching_digests.is_empty() {
            skipped_unsupported += 1;
            continue;
        }

        let key_size = slot.key_size as usize;
        let area_key_size = slot.area_key_size as usize;
        if !matches!(key_size, 16 | 32 | 64) || !matches!(area_key_size, 16 | 32 | 64) {
            skipped_unsupported += 1;
            continue;
        }
        if slot.af_stripes == 0 || slot.af_stripes > MAX_AF_STRIPES {
            hit_work_factor_limit = true;
            continue;
        }

        let split_len = key_size
            .checked_mul(slot.af_stripes as usize)
            .ok_or(LuksError::WorkFactorLimit)?;
        if (split_len as u64) > slot.area_size {
            return Err(LuksError::Malformed);
        }
        let area_offset = usize::try_from(slot.area_offset).map_err(|_| LuksError::KeyslotOutOfBounds)?;
        let area_end = area_offset
            .checked_add(split_len)
            .ok_or(LuksError::KeyslotOutOfBounds)?;
        if area_end > prefix.len() {
            return Err(LuksError::KeyslotOutOfBounds);
        }

        let slot_key = match derive_luks2_slot_key(&slot.kdf, passphrase, area_key_size) {
            Ok(key) => key,
            Err(LuksError::WorkFactorLimit) => {
                hit_work_factor_limit = true;
                continue;
            }
            Err(LuksError::UnsupportedVersion) => {
                skipped_unsupported += 1;
                continue;
            }
            Err(e) => return Err(e),
        };
        check_cancelled(cancelled)?;

        let mut decrypted_split = Zeroizing::new(prefix[area_offset..area_end].to_vec());
        if decrypt_luks_keyslot_area(cipher_mode, &slot_key, &mut decrypted_split).is_err() {
            skipped_unsupported += 1;
            continue;
        }
        drop(slot_key);

        let candidate_mk = af_merge(&decrypted_split, key_size, slot.af_stripes, af_hash)?;
        drop(decrypted_split);
        check_cancelled(cancelled)?;

        let mut verified_this_slot = false;
        let mut tested_this_slot = false;
        for dig in matching_digests {
            let Some(dig_hash) = HashAlg::parse(&dig.hash) else {
                continue;
            };
            if dig.iterations == 0 || dig.iterations > MAX_PBKDF2_ITERATIONS {
                hit_work_factor_limit = true;
                continue;
            }
            if dig.digest.is_empty() || dig.digest.len() > 64 {
                continue;
            }

            let mut candidate_digest = Zeroizing::new(vec![0u8; dig.digest.len()]);
            dig_hash.pbkdf2(&candidate_mk, &dig.salt, dig.iterations, &mut candidate_digest);
            tested_this_slot = true;
            if bool::from(candidate_digest.as_slice().ct_eq(dig.digest.as_slice())) {
                verified_this_slot = true;
                break;
            }
        }
        drop(candidate_mk);

        if tested_this_slot {
            tested += 1;
        } else {
            skipped_unsupported += 1;
        }

        if verified_this_slot {
            return Ok(VerificationOutcome {
                verified_keyslot: Some(slot.id.clone()),
                tested_keyslots: tested,
                skipped_unsupported,
            });
        }
    }

    if tested == 0 && hit_work_factor_limit {
        return Err(LuksError::WorkFactorLimit);
    }

    Ok(VerificationOutcome {
        verified_keyslot: None,
        tested_keyslots: tested,
        skipped_unsupported,
    })
}

fn derive_luks2_slot_key(
    kdf: &Luks2Kdf,
    passphrase: &[u8],
    key_len: usize,
) -> Result<Zeroizing<Vec<u8>>, LuksError> {
    match kdf {
        Luks2Kdf::Pbkdf2 {
            hash,
            iterations,
            salt,
        } => {
            let Some(alg) = HashAlg::parse(hash) else {
                return Err(LuksError::UnsupportedVersion);
            };
            if *iterations == 0 || *iterations > MAX_PBKDF2_ITERATIONS {
                return Err(LuksError::WorkFactorLimit);
            }
            let mut key = Zeroizing::new(vec![0u8; key_len]);
            alg.pbkdf2(passphrase, salt, *iterations, &mut key);
            Ok(key)
        }
        Luks2Kdf::Argon2id {
            time,
            memory_kib,
            cpus,
            salt,
        }
        | Luks2Kdf::Argon2i {
            time,
            memory_kib,
            cpus,
            salt,
        } => {
            if *time == 0
                || *time > MAX_ARGON2_TIME
                || *memory_kib == 0
                || *memory_kib > MAX_ARGON2_MEMORY_KIB
                || *cpus == 0
                || *cpus > MAX_ARGON2_CPUS
            {
                return Err(LuksError::WorkFactorLimit);
            }
            let min_mem = cpus.checked_mul(8).ok_or(LuksError::WorkFactorLimit)?;
            if *memory_kib < min_mem || salt.len() < 8 {
                return Err(LuksError::Malformed);
            }
            let variant = match kdf {
                Luks2Kdf::Argon2id { .. } => Variant::Argon2id,
                Luks2Kdf::Argon2i { .. } => Variant::Argon2i,
                _ => unreachable!(),
            };
            let cfg = Argon2Config {
                variant,
                version: Version::Version13,
                mem_cost: *memory_kib,
                time_cost: *time,
                lanes: *cpus,
                thread_mode: ThreadMode::Sequential,
                secret: &[],
                ad: &[],
                hash_length: key_len as u32,
            };
            let mut raw = argon2::hash_raw(passphrase, salt, &cfg).map_err(|_| LuksError::KdfFailed)?;
            if raw.len() != key_len {
                raw.zeroize();
                return Err(LuksError::KdfFailed);
            }
            Ok(Zeroizing::new(raw))
        }
        Luks2Kdf::Other { .. } => Err(LuksError::UnsupportedVersion),
    }
}

fn is_valid_luks2_hdr_size(size: u64) -> bool {
    let min = LUKS2_MIN_HDR_SIZE as u64;
    let max = LUKS2_MAX_HDR_SIZE as u64;
    size >= min && size <= max && size.is_power_of_two()
}

fn parse_c_string(slice: &[u8]) -> Result<String, LuksError> {
    let end = slice.iter().position(|b| *b == 0).unwrap_or(slice.len());
    let text = std::str::from_utf8(&slice[..end]).map_err(|_| LuksError::Malformed)?;
    if text.chars().any(char::is_control) {
        return Err(LuksError::Malformed);
    }
    Ok(text.to_owned())
}

fn parse_luks2_u64(val: &serde_json::Value) -> Option<u64> {
    if let Some(s) = val.as_str() {
        s.parse::<u64>().ok()
    } else {
        val.as_u64()
    }
}

fn sort_numeric_id(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        _ => a.cmp(b),
    }
}

fn read_be_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn read_be_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), LuksError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(LuksError::Cancelled)
    } else {
        Ok(())
    }
}

/// Build a synthetic LUKS1 container header + keyslot image for testing.
pub fn build_synthetic_luks1_image(
    passphrase: &[u8],
    cipher_name: &str,
    cipher_mode: &str,
    hash_spec: &str,
    key_bytes: usize,
    stripes: u32,
    slot_iterations: u32,
    mk_digest_iter: u32,
    uuid: &str,
) -> Vec<u8> {
    use crate::xts::encrypt_luks_keyslot_area;

    let hash = HashAlg::parse(hash_spec).expect("valid hash_spec");
    let full_cipher = format!("{cipher_name}-{cipher_mode}");
    let mode = LuksCipherMode::parse(&full_cipher).expect("valid cipher mode");

    let master_key: Vec<u8> = (0..key_bytes).map(|i| ((i * 19 + 5) & 0xff) as u8).collect();
    let mk_digest_salt = [0x33u8; 32];
    let mut mk_digest = [0u8; 20];
    hash.pbkdf2(&master_key, &mk_digest_salt, mk_digest_iter, &mut mk_digest);

    let slot_salt = [0x77u8; 32];
    let mut slot_key = vec![0u8; key_bytes];
    hash.pbkdf2(passphrase, &slot_salt, slot_iterations, &mut slot_key);

    let random_prefix: Vec<u8> = (0..(key_bytes * (stripes as usize - 1)))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let mut split = af_split(&master_key, stripes, hash, &random_prefix).unwrap();
    encrypt_luks_keyslot_area(mode, &slot_key, &mut split).unwrap();

    let key_material_offset_sectors: u32 = 8; // byte 4096
    let key_material_offset_bytes = (key_material_offset_sectors as usize) * 512;
    let payload_offset_sectors: u32 =
        key_material_offset_sectors + (split.len().div_ceil(512) as u32) + 8;
    let total_size = (payload_offset_sectors as usize) * 512 + 4096;

    let mut image = vec![0u8; total_size];
    image[0..6].copy_from_slice(LUKS_MAGIC);
    image[6..8].copy_from_slice(&1u16.to_be_bytes());
    image[8..8 + cipher_name.len()].copy_from_slice(cipher_name.as_bytes());
    image[40..40 + cipher_mode.len()].copy_from_slice(cipher_mode.as_bytes());
    image[72..72 + hash_spec.len()].copy_from_slice(hash_spec.as_bytes());
    image[104..108].copy_from_slice(&payload_offset_sectors.to_be_bytes());
    image[108..112].copy_from_slice(&(key_bytes as u32).to_be_bytes());
    image[112..132].copy_from_slice(&mk_digest);
    image[132..164].copy_from_slice(&mk_digest_salt);
    image[164..168].copy_from_slice(&mk_digest_iter.to_be_bytes());
    image[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());

    // Slot 0 active
    let slot0 = 208;
    image[slot0..slot0 + 4].copy_from_slice(&LUKS1_KEY_ENABLED.to_be_bytes());
    image[slot0 + 4..slot0 + 8].copy_from_slice(&slot_iterations.to_be_bytes());
    image[slot0 + 8..slot0 + 40].copy_from_slice(&slot_salt);
    image[slot0 + 40..slot0 + 44].copy_from_slice(&key_material_offset_sectors.to_be_bytes());
    image[slot0 + 44..slot0 + 48].copy_from_slice(&stripes.to_be_bytes());

    // Slots 1..8 disabled
    for idx in 1..LUKS1_KEYSLOT_COUNT {
        let base = 208 + idx * 48;
        image[base..base + 4].copy_from_slice(&LUKS1_KEY_DISABLED.to_be_bytes());
    }

    image[key_material_offset_bytes..key_material_offset_bytes + split.len()]
        .copy_from_slice(&split);
    image
}

/// Build a synthetic LUKS2 container header + JSON metadata + keyslot image for testing.
#[allow(clippy::too_many_arguments)]
pub fn build_synthetic_luks2_image(
    passphrase: &[u8],
    use_argon2id: bool,
    uuid: &str,
    label: &str,
    subsystem: &str,
    stripes: u32,
) -> Vec<u8> {
    use crate::xts::encrypt_luks_keyslot_area;

    let hdr_size: usize = 16 * 1024;
    let key_size: usize = 64;
    let area_offset: usize = 32 * 1024;
    let split_len = key_size * (stripes as usize);
    let area_size = split_len.div_ceil(4096) * 4096;
    let segment_offset = area_offset + area_size;
    let total_size = segment_offset + 8192;

    let master_key: Vec<u8> = (0..key_size).map(|i| ((i * 23 + 9) & 0xff) as u8).collect();
    let kdf_salt = [0x55u8; 32];
    let digest_salt = [0x99u8; 32];
    let digest_iter: u32 = 100;
    let mut digest_val = [0u8; 32];
    HashAlg::Sha256.pbkdf2(&master_key, &digest_salt, digest_iter, &mut digest_val);

    let (slot_key, kdf_json) = if use_argon2id {
        let cfg = Argon2Config {
            variant: Variant::Argon2id,
            version: Version::Version13,
            mem_cost: 128, // 128 KiB for fast synthetic test
            time_cost: 2,
            lanes: 1,
            thread_mode: ThreadMode::Sequential,
            secret: &[],
            ad: &[],
            hash_length: key_size as u32,
        };
        let key = argon2::hash_raw(passphrase, &kdf_salt, &cfg).unwrap();
        let json = serde_json::json!({
            "type": "argon2id",
            "time": 2,
            "memory": 128,
            "cpus": 1,
            "salt": BASE64.encode(kdf_salt)
        });
        (key, json)
    } else {
        let mut key = vec![0u8; key_size];
        HashAlg::Sha256.pbkdf2(passphrase, &kdf_salt, 200, &mut key);
        let json = serde_json::json!({
            "type": "pbkdf2",
            "hash": "sha256",
            "iterations": 200,
            "salt": BASE64.encode(kdf_salt)
        });
        (key, json)
    };

    let random_prefix: Vec<u8> = (0..(key_size * (stripes as usize - 1)))
        .map(|i| ((i * 13 + 3) & 0xff) as u8)
        .collect();
    let mut split = af_split(&master_key, stripes, HashAlg::Sha256, &random_prefix).unwrap();
    encrypt_luks_keyslot_area(LuksCipherMode::AesXtsPlain64, &slot_key, &mut split).unwrap();

    let metadata = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": key_size,
                "af": {
                    "type": "luks1",
                    "stripes": stripes,
                    "hash": "sha256"
                },
                "area": {
                    "type": "raw",
                    "offset": area_offset.to_string(),
                    "size": area_size.to_string(),
                    "encryption": "aes-xts-plain64",
                    "key_size": key_size
                },
                "kdf": kdf_json
            }
        },
        "tokens": {},
        "segments": {
            "0": {
                "type": "crypt",
                "offset": segment_offset.to_string(),
                "size": "dynamic",
                "iv_tweak": "0",
                "encryption": "aes-xts-plain64",
                "sector_size": 4096
            }
        },
        "digests": {
            "0": {
                "type": "pbkdf2",
                "keyslots": ["0"],
                "segments": ["0"],
                "hash": "sha256",
                "iterations": digest_iter,
                "salt": BASE64.encode(digest_salt),
                "digest": BASE64.encode(digest_val)
            }
        },
        "config": {
            "json_size": (hdr_size - LUKS2_BINARY_HEADER_SIZE).to_string(),
            "keyslots_size": area_size.to_string()
        }
    });
    let json_bytes = serde_json::to_vec(&metadata).unwrap();

    let mut image = vec![0u8; total_size];
    image[0..6].copy_from_slice(LUKS_MAGIC);
    image[6..8].copy_from_slice(&2u16.to_be_bytes());
    image[8..16].copy_from_slice(&(hdr_size as u64).to_be_bytes());
    image[16..24].copy_from_slice(&1u64.to_be_bytes()); // seqid
    image[24..24 + label.len()].copy_from_slice(label.as_bytes());
    image[72..78].copy_from_slice(b"sha256");
    image[104..168].copy_from_slice(&[0x11u8; 64]); // header salt
    image[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
    image[208..208 + subsystem.len()].copy_from_slice(subsystem.as_bytes());
    image[256..264].copy_from_slice(&0u64.to_be_bytes()); // hdr_offset

    image[LUKS2_BINARY_HEADER_SIZE..LUKS2_BINARY_HEADER_SIZE + json_bytes.len()]
        .copy_from_slice(&json_bytes);

    // Compute SHA-256 checksum over [0..hdr_size] with csum field [448..512] zeroed
    let digest = Sha256::digest(&image[..hdr_size]);
    image[448..480].copy_from_slice(&digest);

    // Write encrypted keyslot material
    image[area_offset..area_offset + split.len()].copy_from_slice(&split);

    image
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn af_split_and_merge_roundtrip() {
        let mk: Vec<u8> = (0..64).map(|i| (i * 3 + 1) as u8).collect();
        let rand: Vec<u8> = (0..(64 * 31)).map(|i| ((i * 7) & 0xff) as u8).collect();
        let split = af_split(&mk, 32, HashAlg::Sha256, &rand).unwrap();
        let merged = af_merge(&split, 64, 32, HashAlg::Sha256).unwrap();
        assert_eq!(merged.as_slice(), mk.as_slice());
    }

    #[test]
    fn synthetic_luks1_xts_and_cbc_essiv_verification() {
        let cancel = AtomicBool::new(false);
        let uuid = "12345678-1234-4321-8765-123456789abc";

        // AES-256-XTS
        let img = build_synthetic_luks1_image(
            b"correct-luks1-pass",
            "aes",
            "xts-plain64",
            "sha256",
            64,
            32,
            250,
            100,
            uuid,
        );
        let hdr = parse_luks1_header(&img).unwrap();
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.uuid, uuid);
        assert_eq!(hdr.cipher_spec(), "aes-xts-plain64");
        assert_eq!(hdr.active_keyslots().count(), 1);

        let ok = verify_luks1_passphrase(&hdr, &img, b"correct-luks1-pass", &cancel).unwrap();
        assert_eq!(ok.verified_keyslot.as_deref(), Some("0"));
        assert_eq!(ok.tested_keyslots, 1);

        let bad = verify_luks1_passphrase(&hdr, &img, b"wrong-pass", &cancel).unwrap();
        assert_eq!(bad.verified_keyslot, None);
        assert_eq!(bad.tested_keyslots, 1);

        // AES-256-CBC-ESSIV
        let img_cbc = build_synthetic_luks1_image(
            b"cbc-passphrase",
            "aes",
            "cbc-essiv:sha256",
            "sha1",
            32,
            16,
            200,
            100,
            uuid,
        );
        let hdr_cbc = parse_luks1_header(&img_cbc).unwrap();
        let ok_cbc = verify_luks1_passphrase(&hdr_cbc, &img_cbc, b"cbc-passphrase", &cancel).unwrap();
        assert_eq!(ok_cbc.verified_keyslot.as_deref(), Some("0"));
    }

    #[test]
    fn synthetic_luks2_argon2id_and_pbkdf2_verification() {
        let cancel = AtomicBool::new(false);
        let uuid = "abcdef01-2345-4678-9abc-def012345678";

        // Argon2id
        let img_argon = build_synthetic_luks2_image(
            b"luks2-argon2id-secret",
            true,
            uuid,
            "EVIDENCE_VOL",
            "martyrdom-test",
            16,
        );
        let hdr = parse_luks2_header(&img_argon).unwrap();
        assert!(hdr.checksum_valid);
        assert_eq!(hdr.binary.uuid, uuid);
        assert_eq!(hdr.binary.label, "EVIDENCE_VOL");
        assert_eq!(hdr.binary.subsystem, "martyrdom-test");
        assert_eq!(hdr.keyslots.len(), 1);
        assert_eq!(hdr.segments.len(), 1);
        assert_eq!(hdr.segments[0].sector_size, 4096);

        let ok = verify_luks2_passphrase(&hdr, &img_argon, b"luks2-argon2id-secret", &cancel).unwrap();
        assert_eq!(ok.verified_keyslot.as_deref(), Some("0"));

        let bad = verify_luks2_passphrase(&hdr, &img_argon, b"wrong-secret", &cancel).unwrap();
        assert_eq!(bad.verified_keyslot, None);

        // Tampered header checksum detection
        let mut tampered = img_argon.clone();
        tampered[24] ^= 0x01;
        let hdr_tampered = parse_luks2_header(&tampered).unwrap();
        assert!(!hdr_tampered.checksum_valid);

        // PBKDF2
        let img_pbkdf2 = build_synthetic_luks2_image(
            b"luks2-pbkdf2-secret",
            false,
            uuid,
            "PBKDF2_VOL",
            "",
            16,
        );
        let hdr2 = parse_luks2_header(&img_pbkdf2).unwrap();
        assert!(hdr2.checksum_valid);
        let ok2 =
            verify_luks2_passphrase(&hdr2, &img_pbkdf2, b"luks2-pbkdf2-secret", &cancel).unwrap();
        assert_eq!(ok2.verified_keyslot.as_deref(), Some("0"));
    }
}
