//! Pure-Rust bounded cryptographic primitives for authenticator backup recovery:
//! - RFC 7914 scrypt (bounded `N <= 2^20`, `r <= 16`, `p <= 8`) with cooperative cancellation
//! - Argon2id (bounded `memLimit <= 256 MiB`, `opsLimit <= 16`)
//! - PBKDF2-HMAC-SHA256 and PBKDF2-HMAC-SHA1 (bounded `iterations <= 5_000_000`)
//! - AES-256-GCM authenticated decryption and encryption
//! - NaCl `crypto_secretbox` (`XSalsa20-Poly1305`)
//! - IETF `XChaCha20-Poly1305` AEAD (`HChaCha20` + `ChaCha20` + RFC 8439 Poly1305)
//! - RFC 4648 Base32 secret encoding

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Config as Argon2Config, ThreadMode, Variant, Version};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Strict scrypt bounds matching Aegis requirement (`N <= 2^20`, `r <= 16`, `p <= 8`).
pub const MAX_SCRYPT_N: usize = 1 << 20;
pub const MAX_SCRYPT_R: usize = 16;
pub const MAX_SCRYPT_P: usize = 8;
/// Memory cap for scrypt ROMix working table `V` (`128 * r * N <= 384 MiB`).
pub const MAX_SCRYPT_MEM_BYTES: usize = 384 * 1024 * 1024;

/// Strict Argon2id bounds matching Ente Auth requirement (`memLimit <= 256 MiB`, `opsLimit <= 16`).
pub const MAX_ARGON2_MEM_BYTES: u64 = 256 * 1024 * 1024;
pub const MIN_ARGON2_MEM_BYTES: u64 = 8 * 1024;
pub const MAX_ARGON2_OPS: u32 = 16;
pub const MAX_ARGON2_LANES: u32 = 16;

/// Strict PBKDF2 iteration bound matching andOTP / 2FAS requirement (`<= 5_000_000`).
pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;

/// Poly1305 / AES-GCM authentication tag size in bytes.
pub const TAG_LEN: usize = 16;
/// Salsa20/ChaCha20 `"expand 32-byte k"` sigma constants as 4 little-endian u32 words.
const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidParameters,
    WorkFactorLimit,
    KdfFailed,
    AuthenticationFailed,
    Cancelled,
}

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
        if i & 0xff == 0 && cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(CryptoError::Cancelled);
        }
        v[i * block_size..(i + 1) * block_size].copy_from_slice(&x);
        scrypt_block_mix(&x, &mut y, r);
        std::mem::swap(&mut *x, &mut *y);
    }

    let mask = (n - 1) as u64;
    for i in 0..n {
        if i & 0xff == 0 && cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(CryptoError::Cancelled);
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

/// Validate scrypt parameters against strict DoS bounds before allocation or execution.
pub fn validate_scrypt_params(n: usize, r: usize, p: usize) -> Result<(), CryptoError> {
    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
        return Err(CryptoError::InvalidParameters);
    }
    if n > MAX_SCRYPT_N || r > MAX_SCRYPT_R || p > MAX_SCRYPT_P {
        return Err(CryptoError::WorkFactorLimit);
    }
    let block_size = 128usize
        .checked_mul(r)
        .ok_or(CryptoError::WorkFactorLimit)?;
    let romix_bytes = block_size
        .checked_mul(n)
        .ok_or(CryptoError::WorkFactorLimit)?;
    if romix_bytes > MAX_SCRYPT_MEM_BYTES {
        return Err(CryptoError::WorkFactorLimit);
    }
    let total_b = block_size
        .checked_mul(p)
        .ok_or(CryptoError::WorkFactorLimit)?;
    if total_b > 16 * 1024 * 1024 {
        return Err(CryptoError::WorkFactorLimit);
    }
    Ok(())
}

/// Pure-Rust RFC 7914 scrypt key derivation with strict bounds and cooperative cancellation.
pub fn scrypt_derive(
    password: &[u8],
    salt: &[u8],
    n: usize,
    r: usize,
    p: usize,
    output: &mut [u8],
    cancelled: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    if output.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    validate_scrypt_params(n, r, p)?;
    let block_size = 128 * r;
    let total_b = block_size * p;

    let mut b = Zeroizing::new(vec![0u8; total_b]);
    pbkdf2_hmac::<Sha256>(password, salt, 1, &mut b);

    for chunk in b.chunks_exact_mut(block_size) {
        scrypt_romix(chunk, n, r, cancelled)?;
    }

    pbkdf2_hmac::<Sha256>(password, &b, 1, output);
    Ok(())
}

/// Validate Argon2id parameters (`memLimit` in bytes `<= 256 MiB`, `opsLimit <= 16`).
pub fn validate_argon2_params(
    mem_limit_bytes: u64,
    ops_limit: u32,
    lanes: u32,
) -> Result<u32, CryptoError> {
    if ops_limit == 0 || ops_limit > MAX_ARGON2_OPS || lanes == 0 || lanes > MAX_ARGON2_LANES {
        return Err(CryptoError::WorkFactorLimit);
    }
    if !(MIN_ARGON2_MEM_BYTES..=MAX_ARGON2_MEM_BYTES).contains(&mem_limit_bytes) {
        return Err(CryptoError::WorkFactorLimit);
    }
    let mem_kib = (mem_limit_bytes / 1024) as u32;
    let min_kib = lanes
        .checked_mul(8)
        .ok_or(CryptoError::WorkFactorLimit)?;
    if mem_kib < min_kib {
        return Err(CryptoError::WorkFactorLimit);
    }
    Ok(mem_kib)
}

/// Derive a 32-byte key with Argon2id v1.3 (libsodium-compatible `crypto_pwhash_ALG_ARGON2ID13`).
pub fn argon2id_derive_key(
    password: &[u8],
    salt: &[u8],
    mem_limit_bytes: u64,
    ops_limit: u32,
    lanes: u32,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if salt.len() < 8 || salt.len() > 64 {
        return Err(CryptoError::InvalidParameters);
    }
    let mem_kib = validate_argon2_params(mem_limit_bytes, ops_limit, lanes)?;
    let cfg = Argon2Config {
        variant: Variant::Argon2id,
        version: Version::Version13,
        mem_cost: mem_kib,
        time_cost: ops_limit,
        lanes,
        thread_mode: ThreadMode::Sequential,
        secret: &[],
        ad: &[],
        hash_length: 32,
    };
    let mut raw = argon2::hash_raw(password, salt, &cfg).map_err(|_| CryptoError::KdfFailed)?;
    if raw.len() != 32 {
        raw.zeroize();
        return Err(CryptoError::KdfFailed);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    raw.zeroize();
    Ok(key)
}

/// Bounded PBKDF2-HMAC-SHA256 32-byte key derivation.
pub fn pbkdf2_sha256_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(CryptoError::WorkFactorLimit);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut *key);
    Ok(key)
}

/// Bounded PBKDF2-HMAC-SHA1 32-byte key derivation.
pub fn pbkdf2_sha1_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(CryptoError::WorkFactorLimit);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha1>(password, salt, iterations, &mut *key);
    Ok(key)
}

/// Authenticated AES-256-GCM decryption where `ciphertext_with_tag = ciphertext || tag[16]`.
pub fn aes_256_gcm_decrypt_combined(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext_with_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce.len() != 12 || ciphertext_with_tag.len() < TAG_LEN {
        return Err(CryptoError::InvalidParameters);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext_with_tag,
                aad: &[],
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Authenticated AES-256-GCM decryption with separate ciphertext and 16-byte tag (Aegis layout).
pub fn aes_256_gcm_decrypt_detached(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if nonce.len() != 12 || tag.len() != TAG_LEN {
        return Err(CryptoError::InvalidParameters);
    }
    let mut combined = Vec::with_capacity(ciphertext.len() + TAG_LEN);
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(tag);
    aes_256_gcm_decrypt_combined(key, nonce, &combined)
}

/// Authenticated AES-256-GCM encryption returning `ciphertext || tag[16]`.
pub fn aes_256_gcm_encrypt_combined(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &[],
            },
        )
        .map_err(|_| CryptoError::InvalidParameters)
}

/// HSalsa20 key-derivation core (20 rounds, no final feedforward addition).
fn hsalsa20(key: &[u8; 32], nonce16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut state = [0u32; 16];
    state[0] = SIGMA[0];
    for i in 0..4 {
        state[1 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[5] = SIGMA[1];
    for i in 0..4 {
        state[6 + i] = u32::from_le_bytes(nonce16[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[10] = SIGMA[2];
    for i in 0..4 {
        state[11 + i] = u32::from_le_bytes(key[16 + i * 4..20 + i * 4].try_into().unwrap());
    }
    state[15] = SIGMA[3];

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

/// Salsa20/20 64-byte keystream block.
fn salsa20_block(key: &[u8; 32], nonce8: &[u8; 8], counter: u64) -> Zeroizing<[u8; 64]> {
    let mut orig = [0u32; 16];
    orig[0] = SIGMA[0];
    for i in 0..4 {
        orig[1 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    orig[5] = SIGMA[1];
    orig[6] = u32::from_le_bytes(nonce8[0..4].try_into().unwrap());
    orig[7] = u32::from_le_bytes(nonce8[4..8].try_into().unwrap());
    orig[8] = counter as u32;
    orig[9] = (counter >> 32) as u32;
    orig[10] = SIGMA[2];
    for i in 0..4 {
        orig[11 + i] = u32::from_le_bytes(key[16 + i * 4..20 + i * 4].try_into().unwrap());
    }
    orig[15] = SIGMA[3];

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

#[inline]
fn chacha_quarter_round(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] ^= x[a];
    x[d] = x[d].rotate_left(16);

    x[c] = x[c].wrapping_add(x[d]);
    x[b] ^= x[c];
    x[b] = x[b].rotate_left(12);

    x[a] = x[a].wrapping_add(x[b]);
    x[d] ^= x[a];
    x[d] = x[d].rotate_left(8);

    x[c] = x[c].wrapping_add(x[d]);
    x[b] ^= x[c];
    x[b] = x[b].rotate_left(7);
}

fn chacha20_double_round(x: &mut [u32; 16]) {
    chacha_quarter_round(x, 0, 4, 8, 12);
    chacha_quarter_round(x, 1, 5, 9, 13);
    chacha_quarter_round(x, 2, 6, 10, 14);
    chacha_quarter_round(x, 3, 7, 11, 15);

    chacha_quarter_round(x, 0, 5, 10, 15);
    chacha_quarter_round(x, 1, 6, 11, 12);
    chacha_quarter_round(x, 2, 7, 8, 13);
    chacha_quarter_round(x, 3, 4, 9, 14);
}

/// HChaCha20 key-derivation core (draft-irtf-cfrg-xchacha §2.2).
fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 0..4 {
        state[12 + i] = u32::from_le_bytes(nonce16[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for _ in 0..10 {
        chacha20_double_round(&mut state);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    for i in 0..4 {
        out[16 + i * 4..20 + i * 4].copy_from_slice(&state[12 + i].to_le_bytes());
    }
    state.zeroize();
    out
}

/// RFC 8439 ChaCha20 64-byte keystream block (32-bit block counter, 96-bit nonce).
fn chacha20_block(key: &[u8; 32], counter: u32, nonce12: &[u8; 12]) -> Zeroizing<[u8; 64]> {
    let mut orig = [0u32; 16];
    orig[0..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        orig[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    orig[12] = counter;
    for i in 0..3 {
        orig[13 + i] = u32::from_le_bytes(nonce12[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut x = orig;
    for _ in 0..10 {
        chacha20_double_round(&mut x);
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

/// Constant-time Poly1305 one-time authenticator (radix-2^26).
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

/// Authenticated NaCl `crypto_secretbox_open` (`XSalsa20-Poly1305`).
///
/// Expects `box_bytes = tag[16] || ciphertext`. Verifies Poly1305 MAC in constant time
/// before decrypting.
pub fn crypto_secretbox_open(
    box_bytes: &[u8],
    nonce: &[u8; 24],
    key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if box_bytes.len() < TAG_LEN {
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
    if !bool::from(expected_tag.ct_eq(&tag)) {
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
        let ks = salsa20_block(&subkey, &nonce8, counter);
        let chunk_len = (ciphertext.len() - offset).min(64);
        for i in 0..chunk_len {
            plaintext[offset + i] = ciphertext[offset + i] ^ ks[i];
        }
        offset += chunk_len;
        counter = counter
            .checked_add(1)
            .ok_or(CryptoError::InvalidParameters)?;
    }

    Ok(plaintext)
}

/// NaCl `crypto_secretbox_seal` (`XSalsa20-Poly1305`), returning `tag[16] || ciphertext`.
pub fn crypto_secretbox_seal(plaintext: &[u8], nonce: &[u8; 24], key: &[u8; 32]) -> Vec<u8> {
    let nonce16: [u8; 16] = nonce[0..16].try_into().unwrap();
    let nonce8: [u8; 8] = nonce[16..24].try_into().unwrap();
    let subkey = hsalsa20(key, &nonce16);
    let block0 = salsa20_block(&subkey, &nonce8, 0);

    let mut poly_key = Zeroizing::new([0u8; 32]);
    poly_key.copy_from_slice(&block0[0..32]);

    let mut out = vec![0u8; TAG_LEN + plaintext.len()];
    let ciphertext = &mut out[TAG_LEN..];

    let first_len = plaintext.len().min(32);
    for i in 0..first_len {
        ciphertext[i] = plaintext[i] ^ block0[32 + i];
    }

    let mut offset = first_len;
    let mut counter = 1u64;
    while offset < plaintext.len() {
        let ks = salsa20_block(&subkey, &nonce8, counter);
        let chunk_len = (plaintext.len() - offset).min(64);
        for i in 0..chunk_len {
            ciphertext[offset + i] = plaintext[offset + i] ^ ks[i];
        }
        offset += chunk_len;
        counter += 1;
    }

    let tag = poly1305_mac(&poly_key, ciphertext);
    out[..TAG_LEN].copy_from_slice(&tag);
    out
}

fn build_aead_poly1305_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac_data
}

/// Authenticated `XChaCha20-Poly1305` decryption (`ciphertext || tag[16]`).
pub fn xchacha20_poly1305_decrypt(
    ciphertext_with_tag: &[u8],
    nonce: &[u8; 24],
    key: &[u8; 32],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext_with_tag.len() < TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let ct_len = ciphertext_with_tag.len() - TAG_LEN;
    let ciphertext = &ciphertext_with_tag[..ct_len];
    let tag: [u8; 16] = ciphertext_with_tag[ct_len..].try_into().unwrap();

    let nonce16: [u8; 16] = nonce[0..16].try_into().unwrap();
    let subkey = hchacha20(key, &nonce16);
    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);

    let block0 = chacha20_block(&subkey, 0, &ietf_nonce);
    let mut poly_key = Zeroizing::new([0u8; 32]);
    poly_key.copy_from_slice(&block0[0..32]);

    let mac_data = build_aead_poly1305_input(aad, ciphertext);
    let expected_tag = poly1305_mac(&poly_key, &mac_data);
    if !bool::from(expected_tag.ct_eq(&tag)) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let mut plaintext = Zeroizing::new(vec![0u8; ct_len]);
    let mut offset = 0usize;
    let mut counter = 1u32;
    while offset < ct_len {
        let ks = chacha20_block(&subkey, counter, &ietf_nonce);
        let chunk_len = (ct_len - offset).min(64);
        for i in 0..chunk_len {
            plaintext[offset + i] = ciphertext[offset + i] ^ ks[i];
        }
        offset += chunk_len;
        counter = counter
            .checked_add(1)
            .ok_or(CryptoError::InvalidParameters)?;
    }

    Ok(plaintext)
}

/// Authenticated `XChaCha20-Poly1305` encryption returning `ciphertext || tag[16]`.
pub fn xchacha20_poly1305_encrypt(
    plaintext: &[u8],
    nonce: &[u8; 24],
    key: &[u8; 32],
    aad: &[u8],
) -> Vec<u8> {
    let nonce16: [u8; 16] = nonce[0..16].try_into().unwrap();
    let subkey = hchacha20(key, &nonce16);
    let mut ietf_nonce = [0u8; 12];
    ietf_nonce[4..12].copy_from_slice(&nonce[16..24]);

    let block0 = chacha20_block(&subkey, 0, &ietf_nonce);
    let mut poly_key = Zeroizing::new([0u8; 32]);
    poly_key.copy_from_slice(&block0[0..32]);

    let mut out = vec![0u8; plaintext.len() + TAG_LEN];
    let ciphertext = &mut out[..plaintext.len()];

    let mut offset = 0usize;
    let mut counter = 1u32;
    while offset < plaintext.len() {
        let ks = chacha20_block(&subkey, counter, &ietf_nonce);
        let chunk_len = (plaintext.len() - offset).min(64);
        for i in 0..chunk_len {
            ciphertext[offset + i] = plaintext[offset + i] ^ ks[i];
        }
        offset += chunk_len;
        counter += 1;
    }

    let mac_data = build_aead_poly1305_input(aad, ciphertext);
    let tag = poly1305_mac(&poly_key, &mac_data);
    out[plaintext.len()..].copy_from_slice(&tag);
    out
}

/// Encode raw secret bytes using RFC 4648 Base32 (uppercase, no padding, zeroized output).
pub fn encode_base32_nopad(data: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::with_capacity((data.len() * 8).div_ceil(5)));
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    buffer.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7914_scrypt_vectors_and_bounds() {
        let mut dk = [0u8; 64];
        scrypt_derive(b"", b"", 16, 1, 1, &mut dk, None).unwrap();
        assert_eq!(
            hex::encode(dk),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        assert_eq!(
            validate_scrypt_params(1 << 21, 8, 1),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            validate_scrypt_params(16384, 17, 1),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            validate_scrypt_params(16384, 8, 9),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            validate_scrypt_params(15, 8, 1),
            Err(CryptoError::InvalidParameters)
        );
    }

    #[test]
    fn xchacha20_poly1305_draft_irtf_vector() {
        // draft-irtf-cfrg-xchacha Section A.3.1 test vector
        let key: [u8; 32] = hex::decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let nonce: [u8; 24] = hex::decode("404142434445464748494a4b4c4d4e4f5051525354555657")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52e",
        )
        .unwrap();
        let expected_tag = hex::decode("c0875924c1c7987947deafd8780acf49").unwrap();

        let sealed = xchacha20_poly1305_encrypt(plaintext, &nonce, &key, &aad);
        assert_eq!(&sealed[..plaintext.len()], expected_ct.as_slice());
        assert_eq!(&sealed[plaintext.len()..], expected_tag.as_slice());

        let opened = xchacha20_poly1305_decrypt(&sealed, &nonce, &key, &aad).unwrap();
        assert_eq!(opened.as_slice(), plaintext);

        let mut tampered = sealed.clone();
        tampered[0] ^= 0x01;
        assert_eq!(
            xchacha20_poly1305_decrypt(&tampered, &nonce, &key, &aad),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn xsalsa20_poly1305_roundtrip_and_tamper() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 24];
        let msg = b"otpauth://totp/GitHub:alice@example.test?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        let boxed = crypto_secretbox_seal(msg, &nonce, &key);
        let opened = crypto_secretbox_open(&boxed, &nonce, &key).unwrap();
        assert_eq!(opened.as_slice(), msg);

        let mut tampered = boxed;
        tampered[0] ^= 0x80;
        assert_eq!(
            crypto_secretbox_open(&tampered, &nonce, &key),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn rfc4648_base32_vectors() {
        assert_eq!(encode_base32_nopad(b"").as_str(), "");
        assert_eq!(encode_base32_nopad(b"f").as_str(), "MY");
        assert_eq!(encode_base32_nopad(b"fo").as_str(), "MZXQ");
        assert_eq!(encode_base32_nopad(b"foo").as_str(), "MZXW6");
        assert_eq!(encode_base32_nopad(b"foob").as_str(), "MZXW6YQ");
        assert_eq!(encode_base32_nopad(b"fooba").as_str(), "MZXW6YTB");
        assert_eq!(encode_base32_nopad(b"foobar").as_str(), "MZXW6YTBOI");
        assert_eq!(
            encode_base32_nopad(&[0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef])
                .as_str(),
            "JBSWY3DPEHPK3PXP"
        );
    }

    #[test]
    fn argon2_and_pbkdf2_bounds() {
        assert_eq!(
            validate_argon2_params(257 * 1024 * 1024, 3, 1),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            validate_argon2_params(64 * 1024 * 1024, 17, 1),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            pbkdf2_sha1_key(b"pw", b"salt", MAX_PBKDF2_ITERATIONS + 1),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            pbkdf2_sha256_key(b"pw", b"salt", 0),
            Err(CryptoError::WorkFactorLimit)
        );
    }
}
