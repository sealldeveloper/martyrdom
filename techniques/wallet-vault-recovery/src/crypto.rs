//! Offline cryptographic primitives for browser cryptocurrency wallet vault decryption:
//! - PBKDF2-HMAC-SHA256 / PBKDF2-HMAC-SHA512 with strict DoS iteration bounds (`1..=2_000_000`)
//! - AES-256-GCM supporting both 16-byte WebCrypto IV (`AesGcm<Aes256, U16>`) and 12-byte IV (`Aes256Gcm`)
//! - Pure-Rust RFC 7914 `scrypt` with strict memory/work bounds and cooperative cancellation
//! - Pure-Rust authenticated NaCl `crypto_secretbox` (`XSalsa20-Poly1305`)
//! - Pure-Rust Base58 decoder/validator for Phantom vaults and Solana public keys

use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes256;
use aes_gcm::{
    Aes256Gcm, AesGcm, Nonce,
    aead::{Aead, KeyInit, consts::U16},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

pub type Aes256Gcm16 = AesGcm<Aes256, U16>;

pub const MIN_PBKDF2_ITERATIONS: u32 = 1;
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
pub const DEFAULT_METAMASK_LEGACY_ITERATIONS: u32 = 10_000;

pub const MAX_SCRYPT_N: usize = 131_072; // 2^17
pub const MAX_SCRYPT_R: usize = 16;
pub const MAX_SCRYPT_P: usize = 8;
/// Cap `N * r` at 524_288 (64 MiB working buffer: `128 * N * r`), well within the 256 MiB worker limit.
pub const MAX_SCRYPT_WORK: usize = 524_288;

pub const MAX_VAULT_CIPHERTEXT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SALT_BYTES: usize = 1024;
pub const SECRETBOX_OVERHEAD: usize = 16;

const SALSA20_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PbKdf2Digest {
    Sha256,
    Sha512,
}

impl PbKdf2Digest {
    pub fn as_kdf_name(self) -> &'static str {
        match self {
            Self::Sha256 => "PBKDF2-HMAC-SHA256",
            Self::Sha512 => "PBKDF2-HMAC-SHA512",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhantomCipher {
    SecretBox,
    Aes256Gcm,
}

impl PhantomCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecretBox => "XSalsa20-Poly1305",
            Self::Aes256Gcm => "AES-256-GCM",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhantomKdf {
    Pbkdf2 {
        iterations: u32,
        digest: PbKdf2Digest,
    },
    Scrypt {
        n: usize,
        r: usize,
        p: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    IterationLimitExceeded(u64),
    UnsupportedKdf(String),
    UnsupportedVersion(String),
    InvalidParameters(String),
    AuthenticationFailed,
    Cancelled,
}

impl CryptoError {
    pub fn warning_code(&self) -> &'static str {
        match self {
            Self::IterationLimitExceeded(_) => "KDF_ITERATION_LIMIT",
            Self::UnsupportedKdf(_) => "UNSUPPORTED_KDF",
            Self::UnsupportedVersion(_) => "UNSUPPORTED_VAULT_VERSION",
            Self::InvalidParameters(_) => "INVALID_VAULT_PARAMETERS",
            Self::AuthenticationFailed => "VAULT_DECRYPTION_FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn safe_summary(&self) -> String {
        match self {
            Self::IterationLimitExceeded(n) => format!(
                "PBKDF2 iteration count {n} is outside allowed bounds ({MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS})"
            ),
            Self::UnsupportedKdf(msg) => format!("unsupported vault KDF: {msg}"),
            Self::UnsupportedVersion(msg) => format!("unsupported vault version: {msg}"),
            Self::InvalidParameters(msg) => format!("invalid vault parameters: {msg}"),
            Self::AuthenticationFailed => {
                "supplied wallet password did not authenticate the encrypted vault".to_owned()
            }
            Self::Cancelled => "vault decryption cancelled".to_owned(),
        }
    }
}

/// MetaMask / Rabby / Coinbase WebCrypto vault envelope.
#[derive(Debug, Clone)]
pub struct WebCryptoVault {
    pub data: Vec<u8>,
    pub iv: Vec<u8>,
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub digest: PbKdf2Digest,
}

/// Optional inner encrypted payload for 2-layer Phantom vaults (`encryptionKey` -> `seed`/`accounts`).
#[derive(Debug, Clone)]
pub struct PhantomInnerBox {
    pub encrypted: Vec<u8>,
    pub nonce: Vec<u8>,
    pub cipher: PhantomCipher,
}

/// Phantom encrypted seed/key vault envelope.
#[derive(Debug, Clone)]
pub struct PhantomVault {
    pub encrypted: Vec<u8>,
    pub nonce: Vec<u8>,
    pub salt: Vec<u8>,
    pub kdf: PhantomKdf,
    pub cipher: PhantomCipher,
    pub inner_boxes: Vec<PhantomInnerBox>,
}

/// Validate PBKDF2 iteration count against strict DoS bounds (`1..=2_000_000`).
pub fn validate_pbkdf2_iterations(iterations: u64) -> Result<u32, CryptoError> {
    if iterations < u64::from(MIN_PBKDF2_ITERATIONS)
        || iterations > u64::from(MAX_PBKDF2_ITERATIONS)
    {
        return Err(CryptoError::IterationLimitExceeded(iterations));
    }
    Ok(iterations as u32)
}

/// Validate scrypt parameters against strict bounded memory/CPU limits.
pub fn validate_scrypt_params(n: u64, r: u64, p: u64) -> Result<(usize, usize, usize), CryptoError> {
    let n = usize::try_from(n).map_err(|_| CryptoError::InvalidParameters("scrypt N overflow".into()))?;
    let r = usize::try_from(r).map_err(|_| CryptoError::InvalidParameters("scrypt r overflow".into()))?;
    let p = usize::try_from(p).map_err(|_| CryptoError::InvalidParameters("scrypt p overflow".into()))?;
    if n < 2 || !n.is_power_of_two() || n > MAX_SCRYPT_N {
        return Err(CryptoError::InvalidParameters(format!(
            "scrypt N ({n}) must be a power of two in 2..={MAX_SCRYPT_N}"
        )));
    }
    if r == 0 || r > MAX_SCRYPT_R {
        return Err(CryptoError::InvalidParameters(format!(
            "scrypt r ({r}) must be in 1..={MAX_SCRYPT_R}"
        )));
    }
    if p == 0 || p > MAX_SCRYPT_P {
        return Err(CryptoError::InvalidParameters(format!(
            "scrypt p ({p}) must be in 1..={MAX_SCRYPT_P}"
        )));
    }
    let work = n
        .checked_mul(r)
        .ok_or_else(|| CryptoError::InvalidParameters("scrypt N*r overflow".into()))?;
    if work > MAX_SCRYPT_WORK {
        return Err(CryptoError::InvalidParameters(format!(
            "scrypt work N*r ({work}) exceeds limit {MAX_SCRYPT_WORK}"
        )));
    }
    Ok((n, r, p))
}

/// Derive a 32-byte key via PBKDF2-HMAC-SHA256 or PBKDF2-HMAC-SHA512.
pub fn derive_pbkdf2_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    digest: PbKdf2Digest,
    cancelled: Option<&AtomicBool>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    validate_pbkdf2_iterations(u64::from(iterations))?;
    if salt.is_empty() || salt.len() > MAX_SALT_BYTES {
        return Err(CryptoError::InvalidParameters("invalid salt length".into()));
    }
    check_cancelled(cancelled)?;
    let mut key = Zeroizing::new([0u8; 32]);
    match digest {
        PbKdf2Digest::Sha256 => pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut *key),
        PbKdf2Digest::Sha512 => pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut *key),
    }
    check_cancelled(cancelled)?;
    Ok(key)
}

/// Authenticated AES-256-GCM decryption supporting both 16-byte WebCrypto IV and 12-byte standard IV.
pub fn aes_256_gcm_decrypt(
    key: &[u8; 32],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.len() < 16 || ciphertext.len() > MAX_VAULT_CIPHERTEXT_BYTES {
        return Err(CryptoError::InvalidParameters(
            "invalid AES-GCM ciphertext length".into(),
        ));
    }
    match iv.len() {
        16 => {
            let cipher = Aes256Gcm16::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidParameters("invalid AES-256 key".into()))?;
            let nonce = Nonce::<U16>::from_slice(iv);
            cipher
                .decrypt(nonce, ciphertext)
                .map(Zeroizing::new)
                .map_err(|_| CryptoError::AuthenticationFailed)
        }
        12 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidParameters("invalid AES-256 key".into()))?;
            let nonce = Nonce::from_slice(iv);
            cipher
                .decrypt(nonce, ciphertext)
                .map(Zeroizing::new)
                .map_err(|_| CryptoError::AuthenticationFailed)
        }
        other => Err(CryptoError::InvalidParameters(format!(
            "unsupported AES-256-GCM IV length {other} (expected 12 or 16)"
        ))),
    }
}

/// Authenticated AES-256-GCM encryption (12-byte or 16-byte IV) for synthetic test vector generation.
#[doc(hidden)]
pub fn aes_256_gcm_encrypt(
    key: &[u8; 32],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match iv.len() {
        16 => {
            let cipher = Aes256Gcm16::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidParameters("invalid AES-256 key".into()))?;
            let nonce = Nonce::<U16>::from_slice(iv);
            cipher
                .encrypt(nonce, plaintext)
                .map_err(|_| CryptoError::InvalidParameters("AES-GCM encrypt failed".into()))
        }
        12 => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidParameters("invalid AES-256 key".into()))?;
            let nonce = Nonce::from_slice(iv);
            cipher
                .encrypt(nonce, plaintext)
                .map_err(|_| CryptoError::InvalidParameters("AES-GCM encrypt failed".into()))
        }
        other => Err(CryptoError::InvalidParameters(format!(
            "unsupported AES-256-GCM IV length {other}"
        ))),
    }
}

/// Decrypt a MetaMask / Rabby / Coinbase WebCrypto AES-256-GCM vault.
pub fn decrypt_webcrypto_vault(
    vault: &WebCryptoVault,
    password: &str,
    cancelled: Option<&AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key = derive_pbkdf2_key(
        password.as_bytes(),
        &vault.salt,
        vault.iterations,
        vault.digest,
        cancelled,
    )?;
    aes_256_gcm_decrypt(&key, &vault.iv, &vault.data)
}

/// Decrypt a Phantom encrypted vault (single-envelope or 2-layer `encryptionKey` + inner boxes).
///
/// Returns one or more authenticated plaintext buffers (all wrapped in `Zeroizing`).
pub fn decrypt_phantom_vault(
    vault: &PhantomVault,
    password: &str,
    cancelled: Option<&AtomicBool>,
) -> Result<Vec<Zeroizing<Vec<u8>>>, CryptoError> {
    if vault.salt.is_empty() || vault.salt.len() > MAX_SALT_BYTES {
        return Err(CryptoError::InvalidParameters("invalid Phantom salt length".into()));
    }
    check_cancelled(cancelled)?;

    let mut key = Zeroizing::new([0u8; 32]);
    match vault.kdf {
        PhantomKdf::Pbkdf2 { iterations, digest } => {
            let derived = derive_pbkdf2_key(
                password.as_bytes(),
                &vault.salt,
                iterations,
                digest,
                cancelled,
            )?;
            key.copy_from_slice(&*derived);
        }
        PhantomKdf::Scrypt { n, r, p } => {
            validate_scrypt_params(n as u64, r as u64, p as u64)?;
            scrypt(password.as_bytes(), &vault.salt, n, r, p, &mut *key, cancelled)?;
        }
    }

    let outer_plaintext = decrypt_phantom_box(&key, &vault.nonce, &vault.encrypted, vault.cipher)?;
    if vault.inner_boxes.is_empty() {
        return Ok(vec![outer_plaintext]);
    }

    // 2-layer Phantom: `outer_plaintext` holds a 32-byte master key (raw 32B, base64, base58, or JSON).
    let master_key = extract_32_byte_key(&outer_plaintext).ok_or_else(|| {
        CryptoError::InvalidParameters("decrypted Phantom encryptionKey was not a 32-byte key".into())
    })?;

    let mut plaintexts = Vec::with_capacity(vault.inner_boxes.len());
    for inner in &vault.inner_boxes {
        check_cancelled(cancelled)?;
        let pt = decrypt_phantom_box(&master_key, &inner.nonce, &inner.encrypted, inner.cipher)?;
        plaintexts.push(pt);
    }
    Ok(plaintexts)
}

fn decrypt_phantom_box(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
    cipher: PhantomCipher,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.len() > MAX_VAULT_CIPHERTEXT_BYTES {
        return Err(CryptoError::InvalidParameters(
            "Phantom ciphertext exceeds maximum size".into(),
        ));
    }
    match cipher {
        PhantomCipher::SecretBox => {
            let nonce24: &[u8; 24] = nonce.try_into().map_err(|_| {
                CryptoError::InvalidParameters("NaCl secretbox nonce must be 24 bytes".into())
            })?;
            crypto_secretbox_open(ciphertext, nonce24, key)
        }
        PhantomCipher::Aes256Gcm => aes_256_gcm_decrypt(key, nonce, ciphertext),
    }
}

fn extract_32_byte_key(plaintext: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    if plaintext.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(plaintext);
        return Some(out);
    }
    let text = std::str::from_utf8(plaintext).ok()?.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(arr) = value.as_array()
            && arr.len() == 32
        {
            let mut out = Zeroizing::new([0u8; 32]);
            for (i, item) in arr.iter().enumerate() {
                let b = item.as_u64()?;
                out[i] = u8::try_from(b).ok()?;
            }
            return Some(out);
        }
        if let Some(obj) = value.as_object() {
            for field in ["key", "encryptionKey", "secretKey"] {
                if let Some(v) = obj.get(field) {
                    if let Some(s) = v.as_str()
                        && let Some(k) = decode_32_byte_str(s)
                    {
                        return Some(k);
                    }
                    if let Some(arr) = v.as_array()
                        && arr.len() == 32
                    {
                        let mut out = Zeroizing::new([0u8; 32]);
                        let mut ok = true;
                        for (i, item) in arr.iter().enumerate() {
                            if let Some(b) = item.as_u64().and_then(|n| u8::try_from(n).ok()) {
                                out[i] = b;
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            return Some(out);
                        }
                    }
                }
            }
        }
        if let Some(s) = value.as_str()
            && let Some(k) = decode_32_byte_str(s)
        {
            return Some(k);
        }
    }
    decode_32_byte_str(text)
}

fn decode_32_byte_str(s: &str) -> Option<Zeroizing<[u8; 32]>> {
    if let Ok(mut raw) = BASE64_STANDARD.decode(s)
        && raw.len() == 32
    {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        raw.zeroize();
        return Some(out);
    }
    if let Ok(mut raw) = base58_decode(s)
        && raw.len() == 32
    {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        raw.zeroize();
        return Some(out);
    }
    if s.len() == 64
        && let Ok(mut raw) = hex::decode(s)
        && raw.len() == 32
    {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        raw.zeroize();
        return Some(out);
    }
    None
}

// ============================================================================
// Pure-Rust RFC 7914 scrypt + NaCl crypto_secretbox (XSalsa20-Poly1305)
// ============================================================================

#[inline]
fn salsa20_double_round(x: &mut [u32; 16]) {
    // Column round
    x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
    x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
    x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
    x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);

    x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
    x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
    x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
    x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);

    x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
    x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
    x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
    x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);

    x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
    x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
    x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
    x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);

    // Row round
    x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
    x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
    x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
    x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);

    x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
    x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
    x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
    x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);

    x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
    x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
    x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
    x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);

    x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
    x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
    x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
    x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
}

fn salsa20_8_core(block: &mut [u8; 64]) {
    let mut orig = [0u32; 16];
    for (i, chunk) in block.chunks_exact(4).enumerate() {
        orig[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let mut x = orig;
    for _ in 0..4 {
        salsa20_double_round(&mut x);
    }
    for i in 0..16 {
        let word = x[i].wrapping_add(orig[i]).to_le_bytes();
        block[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    orig.zeroize();
    x.zeroize();
}

fn scrypt_block_mix(input: &[u8], output: &mut [u8], r: usize) {
    let blocks = 2 * r;
    let mut x = [0u8; 64];
    x.copy_from_slice(&input[(blocks - 1) * 64..blocks * 64]);
    for i in 0..blocks {
        let src = &input[i * 64..(i + 1) * 64];
        for (dst_b, src_b) in x.iter_mut().zip(src.iter()) {
            *dst_b ^= *src_b;
        }
        salsa20_8_core(&mut x);
        let dest_idx = if i % 2 == 0 { i / 2 } else { r + i / 2 };
        output[dest_idx * 64..(dest_idx + 1) * 64].copy_from_slice(&x);
    }
    x.zeroize();
}

#[inline]
fn scrypt_integerify(block: &[u8], r: usize) -> u64 {
    let offset = (2 * r - 1) * 64;
    u64::from_le_bytes([
        block[offset],
        block[offset + 1],
        block[offset + 2],
        block[offset + 3],
        block[offset + 4],
        block[offset + 5],
        block[offset + 6],
        block[offset + 7],
    ])
}

fn scrypt_romix(
    block: &mut [u8],
    n: usize,
    r: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    let block_size = 128 * r;
    let mut v = Zeroizing::new(vec![0u8; n * block_size]);
    let mut x = Zeroizing::new(block.to_vec());
    let mut y = Zeroizing::new(vec![0u8; block_size]);

    for i in 0..n {
        if i & 0xff == 0 {
            check_cancelled(cancelled)?;
        }
        v[i * block_size..(i + 1) * block_size].copy_from_slice(&x);
        scrypt_block_mix(&x, &mut y, r);
        std::mem::swap(&mut *x, &mut *y);
    }

    let mask = (n - 1) as u64;
    for i in 0..n {
        if i & 0xff == 0 {
            check_cancelled(cancelled)?;
        }
        let j = (scrypt_integerify(&x, r) & mask) as usize;
        let vj = &v[j * block_size..(j + 1) * block_size];
        for (xb, vb) in x.iter_mut().zip(vj.iter()) {
            *xb ^= *vb;
        }
        scrypt_block_mix(&x, &mut y, r);
        std::mem::swap(&mut *x, &mut *y);
    }

    block.copy_from_slice(&x);
    Ok(())
}

/// Pure-Rust RFC 7914 scrypt key derivation with bounded memory and zeroized intermediates.
pub fn scrypt(
    password: &[u8],
    salt: &[u8],
    n: usize,
    r: usize,
    p: usize,
    output: &mut [u8],
    cancelled: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    validate_scrypt_params(n as u64, r as u64, p as u64)?;
    if output.is_empty() {
        return Err(CryptoError::InvalidParameters("empty scrypt output".into()));
    }
    let block_size = 128 * r;
    let total_b = block_size
        .checked_mul(p)
        .ok_or_else(|| CryptoError::InvalidParameters("scrypt total_b overflow".into()))?;
    if total_b > 16 * 1024 * 1024 {
        return Err(CryptoError::InvalidParameters(
            "scrypt p*r exceeds working buffer limit".into(),
        ));
    }

    let mut b = Zeroizing::new(vec![0u8; total_b]);
    pbkdf2_hmac::<Sha256>(password, salt, 1, &mut b);

    for chunk in b.chunks_exact_mut(block_size) {
        scrypt_romix(chunk, n, r, cancelled)?;
    }

    pbkdf2_hmac::<Sha256>(password, &b, 1, output);
    Ok(())
}

fn hsalsa20(key: &[u8; 32], nonce16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut state = [0u32; 16];
    state[0] = SALSA20_SIGMA[0];
    for i in 0..4 {
        state[1 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[5] = SALSA20_SIGMA[1];
    for i in 0..4 {
        state[6 + i] = u32::from_le_bytes(nonce16[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[10] = SALSA20_SIGMA[2];
    for i in 0..4 {
        state[11 + i] = u32::from_le_bytes(key[16 + i * 4..20 + i * 4].try_into().unwrap());
    }
    state[15] = SALSA20_SIGMA[3];

    for _ in 0..10 {
        salsa20_double_round(&mut state);
    }

    let mut out = Zeroizing::new([0u8; 32]);
    let pick = [0usize, 5, 10, 15, 6, 7, 8, 9];
    for (i, &idx) in pick.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[idx].to_le_bytes());
    }
    state.zeroize();
    out
}

fn salsa20_block(key: &[u8; 32], nonce8: &[u8; 8], counter: u64) -> Zeroizing<[u8; 64]> {
    let mut orig = [0u32; 16];
    orig[0] = SALSA20_SIGMA[0];
    for i in 0..4 {
        orig[1 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    orig[5] = SALSA20_SIGMA[1];
    orig[6] = u32::from_le_bytes(nonce8[0..4].try_into().unwrap());
    orig[7] = u32::from_le_bytes(nonce8[4..8].try_into().unwrap());
    orig[8] = counter as u32;
    orig[9] = (counter >> 32) as u32;
    orig[10] = SALSA20_SIGMA[2];
    for i in 0..4 {
        orig[11 + i] = u32::from_le_bytes(key[16 + i * 4..20 + i * 4].try_into().unwrap());
    }
    orig[15] = SALSA20_SIGMA[3];

    let mut x = orig;
    for _ in 0..10 {
        salsa20_double_round(&mut x);
    }

    let mut out = Zeroizing::new([0u8; 64]);
    for i in 0..16 {
        let word = x[i].wrapping_add(orig[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    orig.zeroize();
    x.zeroize();
    out
}

fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r0 = (u32::from_le_bytes(key[0..4].try_into().unwrap()) & 0x03ff_ffff) as u64;
    let mut r1 = ((u32::from_le_bytes(key[3..7].try_into().unwrap()) >> 2) & 0x03ff_ff03) as u64;
    let mut r2 = ((u32::from_le_bytes(key[6..10].try_into().unwrap()) >> 4) & 0x03ff_c0ff) as u64;
    let mut r3 = ((u32::from_le_bytes(key[9..13].try_into().unwrap()) >> 6) & 0x03f0_3fff) as u64;
    let mut r4 = ((u32::from_le_bytes(key[12..16].try_into().unwrap()) >> 8) & 0x000f_ffff) as u64;

    let mut s1 = r1 * 5;
    let mut s2 = r2 * 5;
    let mut s3 = r3 * 5;
    let mut s4 = r4 * 5;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 16];
        let hibits = if chunk.len() == 16 {
            blk.copy_from_slice(chunk);
            1u64 << 24
        } else {
            blk[..chunk.len()].copy_from_slice(chunk);
            blk[chunk.len()] = 1;
            0u64
        };

        h0 += (u32::from_le_bytes(blk[0..4].try_into().unwrap()) & 0x03ff_ffff) as u64;
        h1 += ((u32::from_le_bytes(blk[3..7].try_into().unwrap()) >> 2) & 0x03ff_ffff) as u64;
        h2 += ((u32::from_le_bytes(blk[6..10].try_into().unwrap()) >> 4) & 0x03ff_ffff) as u64;
        h3 += ((u32::from_le_bytes(blk[9..13].try_into().unwrap()) >> 6) & 0x03ff_ffff) as u64;
        h4 += (u32::from_le_bytes(blk[12..16].try_into().unwrap()) >> 8) as u64 | hibits;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        blk.zeroize();
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    let mut f0 = (h0 | (h1 << 26)) & 0xffff_ffff;
    let mut f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
    let mut f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
    let mut f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

    f0 += u32::from_le_bytes(key[16..20].try_into().unwrap()) as u64;
    f1 += u32::from_le_bytes(key[20..24].try_into().unwrap()) as u64 + (f0 >> 32);
    f2 += u32::from_le_bytes(key[24..28].try_into().unwrap()) as u64 + (f1 >> 32);
    f3 += u32::from_le_bytes(key[28..32].try_into().unwrap()) as u64 + (f2 >> 32);

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());

    r0.zeroize();
    r1.zeroize();
    r2.zeroize();
    r3.zeroize();
    r4.zeroize();
    s1.zeroize();
    s2.zeroize();
    s3.zeroize();
    s4.zeroize();
    h0.zeroize();
    h1.zeroize();
    h2.zeroize();
    h3.zeroize();
    h4.zeroize();

    tag
}

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Authenticated NaCl `crypto_secretbox_open` (`XSalsa20-Poly1305`).
pub fn crypto_secretbox_open(
    box_bytes: &[u8],
    nonce: &[u8; 24],
    key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if box_bytes.len() < SECRETBOX_OVERHEAD {
        return Err(CryptoError::AuthenticationFailed);
    }
    let tag: [u8; 16] = box_bytes[..16].try_into().unwrap();
    let ciphertext = &box_bytes[16..];

    let nonce16: [u8; 16] = nonce[0..16].try_into().unwrap();
    let nonce8: [u8; 8] = nonce[16..24].try_into().unwrap();
    let subkey = hsalsa20(key, &nonce16);
    let block0 = salsa20_block(&subkey, &nonce8, 0);

    let mut poly_key = Zeroizing::new([0u8; 32]);
    poly_key.copy_from_slice(&block0[0..32]);
    let expected_tag = poly1305_mac(&poly_key, ciphertext);
    if !ct_eq_16(&expected_tag, &tag) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let mut plaintext = Zeroizing::new(vec![0u8; ciphertext.len()]);
    let first_len = ciphertext.len().min(32);
    for i in 0..first_len {
        plaintext[i] = ciphertext[i] ^ block0[32 + i];
    }
    let mut offset = first_len;
    let mut counter = 1u64;
    while offset < ciphertext.len() {
        let block = salsa20_block(&subkey, &nonce8, counter);
        let take = (ciphertext.len() - offset).min(64);
        for i in 0..take {
            plaintext[offset + i] = ciphertext[offset + i] ^ block[i];
        }
        offset += take;
        counter += 1;
    }
    Ok(plaintext)
}

/// Authenticated NaCl `crypto_secretbox_seal` (`XSalsa20-Poly1305`) for test fixture generation.
#[doc(hidden)]
pub fn crypto_secretbox_seal(plaintext: &[u8], nonce: &[u8; 24], key: &[u8; 32]) -> Vec<u8> {
    let nonce16: [u8; 16] = nonce[0..16].try_into().unwrap();
    let nonce8: [u8; 8] = nonce[16..24].try_into().unwrap();
    let subkey = hsalsa20(key, &nonce16);
    let block0 = salsa20_block(&subkey, &nonce8, 0);

    let mut ciphertext = vec![0u8; plaintext.len()];
    let first_len = plaintext.len().min(32);
    for i in 0..first_len {
        ciphertext[i] = plaintext[i] ^ block0[32 + i];
    }
    let mut offset = first_len;
    let mut counter = 1u64;
    while offset < plaintext.len() {
        let block = salsa20_block(&subkey, &nonce8, counter);
        let take = (plaintext.len() - offset).min(64);
        for i in 0..take {
            ciphertext[offset + i] = plaintext[offset + i] ^ block[i];
        }
        offset += take;
        counter += 1;
    }

    let mut poly_key = Zeroizing::new([0u8; 32]);
    poly_key.copy_from_slice(&block0[0..32]);
    let tag = poly1305_mac(&poly_key, &ciphertext);

    let mut out = Vec::with_capacity(16 + ciphertext.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decode a Bitcoin/Solana Base58 string (bounded input length <= 16 MiB).
pub fn base58_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    if input.is_empty() || input.len() > MAX_VAULT_CIPHERTEXT_BYTES * 2 {
        return Err(CryptoError::InvalidParameters("invalid base58 length".into()));
    }
    let mut leading_zeros = 0usize;
    for &b in input.as_bytes() {
        if b == b'1' {
            leading_zeros += 1;
        } else {
            break;
        }
    }
    // Upper bound on decoded bytes: len * log(58)/log(256) + 1
    let capacity = input.len() * 733 / 1000 + 2;
    let mut bytes = vec![0u8; capacity];
    let mut length = 0usize;
    for &ch in input.as_bytes() {
        let val = base58_digit(ch)
            .ok_or_else(|| CryptoError::InvalidParameters("invalid base58 character".into()))?;
        let mut carry = u32::from(val);
        let mut i = 0usize;
        for slot in bytes.iter_mut().rev() {
            if carry == 0 && i >= length {
                break;
            }
            carry += 58 * u32::from(*slot);
            *slot = (carry & 0xff) as u8;
            carry >>= 8;
            i += 1;
        }
        if carry != 0 {
            return Err(CryptoError::InvalidParameters("base58 decode overflow".into()));
        }
        length = i;
    }
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let mut out = Vec::with_capacity(leading_zeros + (bytes.len() - first_non_zero));
    out.resize(leading_zeros, 0);
    out.extend_from_slice(&bytes[first_non_zero..]);
    Ok(out)
}

fn base58_digit(ch: u8) -> Option<u8> {
    BASE58_ALPHABET.iter().position(|&c| c == ch).map(|i| i as u8)
}

/// Encode bytes to Base58 (used for synthetic test fixtures).
#[doc(hidden)]
pub fn base58_encode(input: &[u8]) -> String {
    let leading_zeros = input.iter().take_while(|&&b| b == 0).count();
    let capacity = input.len() * 138 / 100 + 2;
    let mut digits = vec![0u8; capacity];
    let mut length = 0usize;
    for &byte in input {
        let mut carry = u32::from(byte);
        let mut i = 0usize;
        for slot in digits.iter_mut().rev() {
            if carry == 0 && i >= length {
                break;
            }
            carry += 256 * u32::from(*slot);
            *slot = (carry % 58) as u8;
            carry /= 58;
            i += 1;
        }
        length = i;
    }
    let first_non_zero = digits.iter().position(|&d| d != 0).unwrap_or(digits.len());
    let mut out = String::with_capacity(leading_zeros + (digits.len() - first_non_zero));
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in &digits[first_non_zero..] {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}

/// Helper to build a synthetic MetaMask / Rabby / Coinbase WebCrypto vault JSON object for tests.
#[doc(hidden)]
pub fn build_synthetic_webcrypto_vault_json(
    plaintext: &[u8],
    password: &str,
    salt: &[u8],
    iv: &[u8],
    iterations: Option<u32>,
) -> serde_json::Value {
    let iter = iterations.unwrap_or(DEFAULT_METAMASK_LEGACY_ITERATIONS);
    let key = derive_pbkdf2_key(password.as_bytes(), salt, iter, PbKdf2Digest::Sha256, None)
        .expect("valid synthetic pbkdf2 params");
    let ciphertext = aes_256_gcm_encrypt(&key, iv, plaintext).expect("valid synthetic aes-gcm");
    let mut obj = serde_json::Map::new();
    obj.insert("data".into(), serde_json::json!(BASE64_STANDARD.encode(ciphertext)));
    obj.insert("iv".into(), serde_json::json!(BASE64_STANDARD.encode(iv)));
    obj.insert("salt".into(), serde_json::json!(BASE64_STANDARD.encode(salt)));
    if let Some(explicit_iter) = iterations {
        obj.insert(
            "keyMetadata".into(),
            serde_json::json!({
                "algorithm": "PBKDF2",
                "params": {
                    "iterations": explicit_iter
                }
            }),
        );
    }
    serde_json::Value::Object(obj)
}

/// Helper to build a synthetic Phantom encrypted vault JSON object (scrypt + NaCl secretbox) for tests.
#[doc(hidden)]
pub fn build_synthetic_phantom_scrypt_vault_json(
    plaintext: &[u8],
    password: &str,
    salt: &[u8],
    nonce: &[u8; 24],
    n: usize,
    r: usize,
    p: usize,
) -> serde_json::Value {
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt(password.as_bytes(), salt, n, r, p, &mut *key, None).expect("valid synthetic scrypt");
    let sealed = crypto_secretbox_seal(plaintext, nonce, &key);
    serde_json::json!({
        "encrypted": BASE64_STANDARD.encode(sealed),
        "nonce": BASE64_STANDARD.encode(nonce),
        "salt": BASE64_STANDARD.encode(salt),
        "kdf": "scrypt",
        "n": n,
        "r": r,
        "p": p,
        "version": 1
    })
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), CryptoError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(CryptoError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_256_gcm_16_byte_and_12_byte_iv_roundtrip_and_tamper() {
        let key = [0x42u8; 32];
        let pt = b"metamask-secret-keyring-payload";

        // 16-byte WebCrypto IV
        let iv16 = [0x11u8; 16];
        let mut ct16 = aes_256_gcm_encrypt(&key, &iv16, pt).unwrap();
        let dec16 = aes_256_gcm_decrypt(&key, &iv16, &ct16).unwrap();
        assert_eq!(&*dec16, pt);
        // Tamper GCM tag
        let last = ct16.len() - 1;
        ct16[last] ^= 0x01;
        assert_eq!(
            aes_256_gcm_decrypt(&key, &iv16, &ct16).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // 12-byte standard IV
        let iv12 = [0x22u8; 12];
        let ct12 = aes_256_gcm_encrypt(&key, &iv12, pt).unwrap();
        let dec12 = aes_256_gcm_decrypt(&key, &iv12, &ct12).unwrap();
        assert_eq!(&*dec12, pt);
    }

    #[test]
    fn scrypt_rfc7914_test_vector() {
        // RFC 7914 §12 vector 1: P="", S="", N=16, r=1, p=1, dkLen=64
        let mut out = [0u8; 64];
        scrypt(b"", b"", 16, 1, 1, &mut out, None).unwrap();
        assert_eq!(
            hex::encode(out),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );
    }

    #[test]
    fn secretbox_roundtrip_and_tamper() {
        let key = [0x99u8; 32];
        let nonce = [0x33u8; 24];
        let pt = b"{\"mnemonic\":\"abandon abandon abandon\"}";
        let mut sealed = crypto_secretbox_seal(pt, &nonce, &key);
        let opened = crypto_secretbox_open(&sealed, &nonce, &key).unwrap();
        assert_eq!(&*opened, pt);

        sealed[0] ^= 0x80;
        assert_eq!(
            crypto_secretbox_open(&sealed, &nonce, &key).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn pbkdf2_iteration_bounds_enforced() {
        assert_eq!(
            validate_pbkdf2_iterations(0),
            Err(CryptoError::IterationLimitExceeded(0))
        );
        assert_eq!(
            validate_pbkdf2_iterations(2_000_001),
            Err(CryptoError::IterationLimitExceeded(2_000_001))
        );
        assert_eq!(validate_pbkdf2_iterations(10_000), Ok(10_000));
        assert_eq!(validate_pbkdf2_iterations(2_000_000), Ok(2_000_000));
    }

    #[test]
    fn base58_roundtrip_for_solana_pubkey() {
        let raw = [0xabu8; 32];
        let encoded = base58_encode(&raw);
        assert_eq!(base58_decode(&encoded).unwrap(), raw);
    }
}
