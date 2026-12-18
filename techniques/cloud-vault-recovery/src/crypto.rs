//! Pure-Rust offline cryptographic primitives for cloud vault forensic recovery:
//! - RFC 7914 scrypt (bounded `N <= 1 << 20`, `r <= 16`, `p <= 8`, cooperative cancellation)
//! - RFC 3394 AES-256 Key Wrap / Unwrap (constant-time `0xA6A6A6A6A6A6A6A6` IV verification)
//! - RFC 4493 AES-CMAC (AES-128 and AES-256)
//! - RFC 5297 AES-SIV (AES-SIV-256 and AES-SIV-512, constant-time V verification)
//! - RFC 4648 Base32 uppercase encoding
//! - Full-block CFB-128 (AES-128/192/256) and CFB-64 (Blowfish) for EncFS stream mode

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use blowfish::Blowfish;
use ctr::cipher::{KeyIvInit, StreamCipher};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Maximum allowed scrypt cost parameter `N` (`2^20 = 1_048_576`).
pub const MAX_SCRYPT_N: usize = 1 << 20;
/// Maximum allowed scrypt block size `r`.
pub const MAX_SCRYPT_R: usize = 16;
/// Maximum allowed scrypt parallelization `p`.
pub const MAX_SCRYPT_P: usize = 8;
/// Maximum scrypt ROMix scratchpad bytes (256 MiB, within the 512 MiB plugin memory limit).
pub const MAX_SCRYPT_MEMORY_BYTES: usize = 256 * 1024 * 1024;
/// Maximum associated data components permitted by RFC 5297 Section 2.4 (`127 - 1`).
pub const MAX_SIV_AD_COMPONENTS: usize = 126;

/// RFC 3394 default integrity register value (`0xA6A6A6A6A6A6A6A6`).
const RFC3394_DEFAULT_IV: [u8; 8] = [0xA6; 8];

type Aes128Ctr = ctr::Ctr32BE<Aes128>;
type Aes256Ctr = ctr::Ctr32BE<Aes256>;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    #[error("cryptographic parameters are invalid or exceed safety bounds")]
    InvalidParameters,
    #[error("RFC 3394 AES-256 key unwrap integrity verification failed")]
    KeyUnwrapFailed,
    #[error("authenticated decryption failed")]
    AuthenticationFailed,
    #[error("cryptographic operation cancelled")]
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

/// RFC 7914 Section 3 `Salsa20/8` core.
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

/// RFC 7914 Section 4 `scryptBlockMix`.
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

/// RFC 7914 Section 5 `scryptROMix` with zeroized working memory and cooperative cancellation.
fn scrypt_romix(
    block: &mut [u8],
    n: usize,
    r: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    let block_size = 128 * r;
    let v_len = n
        .checked_mul(block_size)
        .filter(|&bytes| bytes <= MAX_SCRYPT_MEMORY_BYTES)
        .ok_or(CryptoError::InvalidParameters)?;

    let mut v = Zeroizing::new(vec![0u8; v_len]);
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

/// Bounded pure-Rust RFC 7914 `scrypt` key derivation (`N <= 1 << 20`, `r <= 16`, `p <= 8`).
pub fn scrypt_derive(
    password: &[u8],
    salt: &[u8],
    n: usize,
    r: usize,
    p: usize,
    output: &mut [u8],
    cancelled: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    if n < 2
        || !n.is_power_of_two()
        || n > MAX_SCRYPT_N
        || r == 0
        || r > MAX_SCRYPT_R
        || p == 0
        || p > MAX_SCRYPT_P
        || output.is_empty()
        || output.len() > 1024
    {
        return Err(CryptoError::InvalidParameters);
    }
    let block_size = 128usize
        .checked_mul(r)
        .ok_or(CryptoError::InvalidParameters)?;
    let romix_bytes = n
        .checked_mul(block_size)
        .ok_or(CryptoError::InvalidParameters)?;
    if romix_bytes > MAX_SCRYPT_MEMORY_BYTES {
        return Err(CryptoError::InvalidParameters);
    }
    let total_b = block_size
        .checked_mul(p)
        .ok_or(CryptoError::InvalidParameters)?;
    if total_b > 16 * 1024 * 1024 {
        return Err(CryptoError::InvalidParameters);
    }
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(CryptoError::Cancelled);
    }

    let mut b = Zeroizing::new(vec![0u8; total_b]);
    pbkdf2_hmac::<Sha256>(password, salt, 1, &mut b);

    for chunk in b.chunks_exact_mut(block_size) {
        scrypt_romix(chunk, n, r, cancelled)?;
    }

    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(CryptoError::Cancelled);
    }
    pbkdf2_hmac::<Sha256>(password, &b, 1, output);
    Ok(())
}

/// RFC 3394 AES-256 Key Wrap for any key data length that is a multiple of 8 bytes (`>= 16` bytes).
pub fn aes256_key_wrap(kek: &[u8; 32], plaintext_key: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if plaintext_key.len() < 16 || !plaintext_key.len().is_multiple_of(8) {
        return Err(CryptoError::InvalidParameters);
    }
    let n = plaintext_key.len() / 8;
    let cipher = Aes256::new(GenericArray::from_slice(kek));

    let mut a = RFC3394_DEFAULT_IV;
    let mut r = Zeroizing::new(plaintext_key.to_vec());
    let mut block = [0u8; 16];

    for j in 0..=5u64 {
        for i in 1..=n {
            let offset = (i - 1) * 8;
            block[0..8].copy_from_slice(&a);
            block[8..16].copy_from_slice(&r[offset..offset + 8]);
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
            let t = (n as u64) * j + (i as u64);
            let mut b_hi = [0u8; 8];
            b_hi.copy_from_slice(&block[0..8]);
            a = (u64::from_be_bytes(b_hi) ^ t).to_be_bytes();
            r[offset..offset + 8].copy_from_slice(&block[8..16]);
        }
    }
    block.zeroize();

    let mut out = Vec::with_capacity(plaintext_key.len() + 8);
    out.extend_from_slice(&a);
    out.extend_from_slice(&r);
    a.zeroize();
    Ok(out)
}

/// RFC 3394 AES-256 Key Unwrap with constant-time `0xA6A6A6A6A6A6A6A6` IV verification.
pub fn aes256_key_unwrap(
    kek: &[u8; 32],
    wrapped: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(CryptoError::InvalidParameters);
    }
    let n = (wrapped.len() / 8) - 1;
    let cipher = Aes256::new(GenericArray::from_slice(kek));

    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[0..8]);
    let mut r = Zeroizing::new(wrapped[8..].to_vec());
    let mut block = [0u8; 16];

    for j in (0..=5u64).rev() {
        for i in (1..=n).rev() {
            let offset = (i - 1) * 8;
            let t = (n as u64) * j + (i as u64);
            let a_xor_t = u64::from_be_bytes(a) ^ t;
            block[0..8].copy_from_slice(&a_xor_t.to_be_bytes());
            block[8..16].copy_from_slice(&r[offset..offset + 8]);
            cipher.decrypt_block(GenericArray::from_mut_slice(&mut block));
            a.copy_from_slice(&block[0..8]);
            r[offset..offset + 8].copy_from_slice(&block[8..16]);
        }
    }
    block.zeroize();

    let ok = a.ct_eq(&RFC3394_DEFAULT_IV);
    a.zeroize();
    if !bool::from(ok) {
        return Err(CryptoError::KeyUnwrapFailed);
    }
    Ok(r)
}

/// Convenience helper for RFC 3394 AES-256 unwrap of a 40-byte wrapped 32-byte key.
pub fn aes256_key_unwrap_32(
    kek: &[u8; 32],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if wrapped.len() != 40 {
        return Err(CryptoError::InvalidParameters);
    }
    let unwrapped = aes256_key_unwrap(kek, wrapped)?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&unwrapped);
    Ok(out)
}

/// GF(2^128) doubling `dbl(S)` per RFC 4493 and RFC 5297 Section 2.3.
#[inline]
fn gf128_dbl(input: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let b = input[i];
        out[i] = (b << 1) | carry;
        carry = b >> 7;
    }
    // Constant-time conditional XOR with Rb = 0x87 when MSB of input was 1.
    let mask = 0u8.wrapping_sub(carry);
    out[15] ^= 0x87 & mask;
    out
}

#[inline]
fn xor_block(dst: &mut [u8; 16], src: &[u8; 16]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

/// Generic RFC 4493 AES-CMAC over any 16-byte block cipher (`Aes128` or `Aes256`).
fn aes_cmac_with_cipher<C: BlockEncrypt>(cipher: &C, msg: &[u8]) -> [u8; 16] {
    let mut l = [0u8; 16];
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut l));
    let mut k1 = gf128_dbl(&l);
    let mut k2 = gf128_dbl(&k1);
    l.zeroize();

    let n = if msg.is_empty() {
        1
    } else {
        msg.len().div_ceil(16)
    };
    let complete = !msg.is_empty() && msg.len().is_multiple_of(16);

    let mut m_last = [0u8; 16];
    let last_offset = (n - 1) * 16;
    if complete {
        m_last.copy_from_slice(&msg[last_offset..]);
        xor_block(&mut m_last, &k1);
    } else {
        let rem = &msg[last_offset..];
        m_last[..rem.len()].copy_from_slice(rem);
        m_last[rem.len()] = 0x80;
        xor_block(&mut m_last, &k2);
    }
    k1.zeroize();
    k2.zeroize();

    let mut x = [0u8; 16];
    let mut block = [0u8; 16];
    for i in 0..(n - 1) {
        block.copy_from_slice(&msg[i * 16..(i + 1) * 16]);
        xor_block(&mut x, &block);
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut x));
    }
    xor_block(&mut x, &m_last);
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut x));

    block.zeroize();
    m_last.zeroize();
    x
}

/// RFC 5297 Section 2.4 `S2V` using the provided AES cipher for `K1`.
fn s2v_with_cipher<C: BlockEncrypt>(
    cipher_k1: &C,
    associated_data: &[&[u8]],
    plaintext: &[u8],
) -> Result<[u8; 16], CryptoError> {
    if associated_data.len() > MAX_SIV_AD_COMPONENTS {
        return Err(CryptoError::InvalidParameters);
    }
    let zero_block = [0u8; 16];
    let mut d = aes_cmac_with_cipher(cipher_k1, &zero_block);
    for ad in associated_data {
        d = gf128_dbl(&d);
        let mac = aes_cmac_with_cipher(cipher_k1, ad);
        xor_block(&mut d, &mac);
    }

    let v = if plaintext.len() >= 16 {
        let mut t = Zeroizing::new(plaintext.to_vec());
        let start = t.len() - 16;
        for (tb, db) in t[start..].iter_mut().zip(d.iter()) {
            *tb ^= *db;
        }
        aes_cmac_with_cipher(cipher_k1, &t)
    } else {
        let mut t = gf128_dbl(&d);
        let mut padded = [0u8; 16];
        padded[..plaintext.len()].copy_from_slice(plaintext);
        padded[plaintext.len()] = 0x80;
        xor_block(&mut t, &padded);
        padded.zeroize();
        let out = aes_cmac_with_cipher(cipher_k1, &t);
        t.zeroize();
        out
    };
    d.zeroize();
    Ok(v)
}

#[inline]
fn siv_mask_counter(v: &[u8; 16]) -> [u8; 16] {
    let mut q = *v;
    // RFC 5297 Section 2.6: clear bit 31 (byte 12 MSB) and bit 63 (byte 8 MSB).
    q[8] &= 0x7f;
    q[12] &= 0x7f;
    q
}

/// RFC 5297 AES-SIV-256 encryption (16-byte `k1` for S2V/CMAC, 16-byte `k2` for AES-128-CTR).
/// Returns `V (16 bytes) || ciphertext`.
pub fn aes128_siv_encrypt(
    k1: &[u8; 16],
    k2: &[u8; 16],
    associated_data: &[&[u8]],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cmac_cipher = Aes128::new(GenericArray::from_slice(k1));
    let v = s2v_with_cipher(&cmac_cipher, associated_data, plaintext)?;
    let q = siv_mask_counter(&v);

    let mut out = Vec::with_capacity(16 + plaintext.len());
    out.extend_from_slice(&v);
    out.extend_from_slice(plaintext);

    let mut ctr = Aes128Ctr::new(GenericArray::from_slice(k2), GenericArray::from_slice(&q));
    ctr.apply_keystream(&mut out[16..]);
    Ok(out)
}

/// RFC 5297 AES-SIV-256 authenticated decryption (16-byte `k1` for S2V/CMAC, 16-byte `k2` for AES-128-CTR).
pub fn aes128_siv_decrypt(
    k1: &[u8; 16],
    k2: &[u8; 16],
    associated_data: &[&[u8]],
    siv_ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if siv_ciphertext.len() < 16 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut v = [0u8; 16];
    v.copy_from_slice(&siv_ciphertext[..16]);
    let q = siv_mask_counter(&v);

    let mut plaintext = Zeroizing::new(siv_ciphertext[16..].to_vec());
    let mut ctr = Aes128Ctr::new(GenericArray::from_slice(k2), GenericArray::from_slice(&q));
    ctr.apply_keystream(&mut plaintext);

    let cmac_cipher = Aes128::new(GenericArray::from_slice(k1));
    let expected_v = s2v_with_cipher(&cmac_cipher, associated_data, &plaintext)?;
    if !bool::from(v.ct_eq(&expected_v)) {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(plaintext)
}

/// RFC 5297 AES-SIV-512 encryption (32-byte `k1` for S2V/CMAC, 32-byte `k2` for AES-256-CTR).
///
/// Note for Cryptomator: `k1` is `mac_master_key` (`hmacMasterKey`), `k2` is `enc_master_key` (`primaryMasterKey`).
pub fn aes256_siv_encrypt(
    k1: &[u8; 32],
    k2: &[u8; 32],
    associated_data: &[&[u8]],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cmac_cipher = Aes256::new(GenericArray::from_slice(k1));
    let v = s2v_with_cipher(&cmac_cipher, associated_data, plaintext)?;
    let q = siv_mask_counter(&v);

    let mut out = Vec::with_capacity(16 + plaintext.len());
    out.extend_from_slice(&v);
    out.extend_from_slice(plaintext);

    let mut ctr = Aes256Ctr::new(GenericArray::from_slice(k2), GenericArray::from_slice(&q));
    ctr.apply_keystream(&mut out[16..]);
    Ok(out)
}

/// RFC 5297 AES-SIV-512 authenticated decryption (32-byte `k1` for S2V/CMAC, 32-byte `k2` for AES-256-CTR).
///
/// Note for Cryptomator: `k1` is `mac_master_key` (`hmacMasterKey`), `k2` is `enc_master_key` (`primaryMasterKey`).
pub fn aes256_siv_decrypt(
    k1: &[u8; 32],
    k2: &[u8; 32],
    associated_data: &[&[u8]],
    siv_ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if siv_ciphertext.len() < 16 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut v = [0u8; 16];
    v.copy_from_slice(&siv_ciphertext[..16]);
    let q = siv_mask_counter(&v);

    let mut plaintext = Zeroizing::new(siv_ciphertext[16..].to_vec());
    let mut ctr = Aes256Ctr::new(GenericArray::from_slice(k2), GenericArray::from_slice(&q));
    ctr.apply_keystream(&mut plaintext);

    let cmac_cipher = Aes256::new(GenericArray::from_slice(k1));
    let expected_v = s2v_with_cipher(&cmac_cipher, associated_data, &plaintext)?;
    if !bool::from(v.ct_eq(&expected_v)) {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(plaintext)
}

/// RFC 4648 Base32 uppercase encoder without padding (used for Cryptomator SHA-1 directory hashes).
pub fn base32_encode_nopad(input: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// Full-block CFB-128 in-place decryption using a 16-byte block cipher (`Aes128`/`Aes192`/`Aes256`).
fn cfb128_decrypt_with<C: BlockEncrypt>(cipher: &C, iv: &[u8; 16], data: &mut [u8]) {
    let mut feedback = *iv;
    let mut keystream = [0u8; 16];
    let mut next_feedback = [0u8; 16];
    for chunk in data.chunks_mut(16) {
        keystream.copy_from_slice(&feedback);
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut keystream));
        if chunk.len() == 16 {
            next_feedback.copy_from_slice(chunk);
        }
        for (b, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *ks;
        }
        if chunk.len() == 16 {
            feedback.copy_from_slice(&next_feedback);
        }
    }
    feedback.zeroize();
    keystream.zeroize();
    next_feedback.zeroize();
}

/// Full-block CFB-128 in-place encryption using a 16-byte block cipher (`Aes128`/`Aes192`/`Aes256`).
fn cfb128_encrypt_with<C: BlockEncrypt>(cipher: &C, iv: &[u8; 16], data: &mut [u8]) {
    let mut feedback = *iv;
    let mut keystream = [0u8; 16];
    for chunk in data.chunks_mut(16) {
        keystream.copy_from_slice(&feedback);
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut keystream));
        for (b, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *ks;
        }
        if chunk.len() == 16 {
            feedback.copy_from_slice(chunk);
        }
    }
    feedback.zeroize();
    keystream.zeroize();
}

/// AES-128/192/256 full-block CFB-128 in-place decryption (matches OpenSSL `EVP_aes_*_cfb128`).
pub fn aes_cfb128_decrypt_in_place(
    key: &[u8],
    iv: &[u8; 16],
    data: &mut [u8],
) -> Result<(), CryptoError> {
    match key.len() {
        16 => {
            let cipher = Aes128::new(GenericArray::from_slice(key));
            cfb128_decrypt_with(&cipher, iv, data);
            Ok(())
        }
        24 => {
            let cipher = Aes192::new(GenericArray::from_slice(key));
            cfb128_decrypt_with(&cipher, iv, data);
            Ok(())
        }
        32 => {
            let cipher = Aes256::new(GenericArray::from_slice(key));
            cfb128_decrypt_with(&cipher, iv, data);
            Ok(())
        }
        _ => Err(CryptoError::InvalidParameters),
    }
}

/// AES-128/192/256 full-block CFB-128 in-place encryption (matches OpenSSL `EVP_aes_*_cfb128`).
pub fn aes_cfb128_encrypt_in_place(
    key: &[u8],
    iv: &[u8; 16],
    data: &mut [u8],
) -> Result<(), CryptoError> {
    match key.len() {
        16 => {
            let cipher = Aes128::new(GenericArray::from_slice(key));
            cfb128_encrypt_with(&cipher, iv, data);
            Ok(())
        }
        24 => {
            let cipher = Aes192::new(GenericArray::from_slice(key));
            cfb128_encrypt_with(&cipher, iv, data);
            Ok(())
        }
        32 => {
            let cipher = Aes256::new(GenericArray::from_slice(key));
            cfb128_encrypt_with(&cipher, iv, data);
            Ok(())
        }
        _ => Err(CryptoError::InvalidParameters),
    }
}

/// Blowfish full-block CFB-64 in-place decryption (matches OpenSSL `EVP_bf_cfb64`).
pub fn blowfish_cfb64_decrypt_in_place(
    key: &[u8],
    iv: &[u8; 8],
    data: &mut [u8],
) -> Result<(), CryptoError> {
    let cipher: Blowfish =
        Blowfish::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
    let mut feedback = *iv;
    let mut keystream = [0u8; 8];
    let mut next_feedback = [0u8; 8];
    for chunk in data.chunks_mut(8) {
        keystream.copy_from_slice(&feedback);
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut keystream));
        if chunk.len() == 8 {
            next_feedback.copy_from_slice(chunk);
        }
        for (b, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *ks;
        }
        if chunk.len() == 8 {
            feedback.copy_from_slice(&next_feedback);
        }
    }
    feedback.zeroize();
    keystream.zeroize();
    next_feedback.zeroize();
    Ok(())
}

/// Blowfish full-block CFB-64 in-place encryption (matches OpenSSL `EVP_bf_cfb64`).
pub fn blowfish_cfb64_encrypt_in_place(
    key: &[u8],
    iv: &[u8; 8],
    data: &mut [u8],
) -> Result<(), CryptoError> {
    let cipher: Blowfish =
        Blowfish::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
    let mut feedback = *iv;
    let mut keystream = [0u8; 8];
    for chunk in data.chunks_mut(8) {
        keystream.copy_from_slice(&feedback);
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut keystream));
        for (b, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= *ks;
        }
        if chunk.len() == 8 {
            feedback.copy_from_slice(chunk);
        }
    }
    feedback.zeroize();
    keystream.zeroize();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5297_appendix_a1_aes_siv_test_vector() {
        // RFC 5297 Appendix A.1 Deterministic Authenticated Encryption Example
        let key =
            hex::decode("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
                .unwrap();
        let k1: [u8; 16] = key[0..16].try_into().unwrap();
        let k2: [u8; 16] = key[16..32].try_into().unwrap();
        let ad = hex::decode("101112131415161718191a1b1c1d1e1f2021222324252627").unwrap();
        let plaintext = hex::decode("112233445566778899aabbccddee").unwrap();
        let expected_iv = hex::decode("85632d07c6e8f37f950acd320a2ecc93").unwrap();
        let expected_ct = hex::decode("40c02b9690c4dc04daef7f6afe5c").unwrap();

        let sealed = aes128_siv_encrypt(&k1, &k2, &[&ad], &plaintext).unwrap();
        assert_eq!(&sealed[..16], expected_iv.as_slice());
        assert_eq!(&sealed[16..], expected_ct.as_slice());

        let opened = aes128_siv_decrypt(&k1, &k2, &[&ad], &sealed).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        // Tampered IV or AD must fail authentication.
        let mut tampered = sealed.clone();
        tampered[0] ^= 0x01;
        assert_eq!(
            aes128_siv_decrypt(&k1, &k2, &[&ad], &tampered).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        assert_eq!(
            aes128_siv_decrypt(&k1, &k2, &[b"wrong-ad"], &sealed).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn aes256_siv_round_trip_and_ad_binding() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        // Test both short (< 16 bytes) and long (>= 16 bytes) plaintexts, plus empty plaintext.
        for pt in [
            b"".as_slice(),
            b"notes.txt".as_slice(),
            b"a-longer-cryptomator-filename-with-more-than-16-bytes.pdf".as_slice(),
        ] {
            let sealed = aes256_siv_encrypt(&k1, &k2, &[b"dir-uuid-123"], pt).unwrap();
            let opened = aes256_siv_decrypt(&k1, &k2, &[b"dir-uuid-123"], &sealed).unwrap();
            assert_eq!(opened.as_slice(), pt);
            assert_eq!(
                aes256_siv_decrypt(&k1, &k2, &[b"other-dir"], &sealed).unwrap_err(),
                CryptoError::AuthenticationFailed
            );
        }
    }

    #[test]
    fn rfc3394_section_4_6_and_4_3_aes256_key_wrap_vectors() {
        // RFC 3394 Section 4.6: Wrap 256 bits of Key Data with a 256-bit KEK
        let kek: [u8; 32] =
            hex::decode("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
                .unwrap()
                .try_into()
                .unwrap();
        let key_data =
            hex::decode("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
                .unwrap();
        let expected_wrapped = hex::decode(
            "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
        )
        .unwrap();

        let wrapped = aes256_key_wrap(&kek, &key_data).unwrap();
        assert_eq!(wrapped, expected_wrapped);

        let unwrapped = aes256_key_unwrap_32(&kek, &expected_wrapped).unwrap();
        assert_eq!(unwrapped.as_slice(), key_data.as_slice());

        // Tampered wrapped key fails constant-time 0xA6A6A6A6A6A6A6A6 check.
        let mut tampered = expected_wrapped.clone();
        tampered[7] ^= 0x80;
        assert_eq!(
            aes256_key_unwrap_32(&kek, &tampered).unwrap_err(),
            CryptoError::KeyUnwrapFailed
        );

        // RFC 3394 Section 4.3: Wrap 128 bits of Key Data with a 256-bit KEK
        let key128 = hex::decode("00112233445566778899AABBCCDDEEFF").unwrap();
        let expected128 =
            hex::decode("64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7").unwrap();
        assert_eq!(aes256_key_wrap(&kek, &key128).unwrap(), expected128);
        assert_eq!(
            aes256_key_unwrap(&kek, &expected128).unwrap().as_slice(),
            key128.as_slice()
        );
    }

    #[test]
    fn rfc7914_scrypt_test_vector_and_bounds() {
        // RFC 7914 Section 12 test vector 1: P="", S="", N=16, r=1, p=1, dkLen=64
        let mut out = [0u8; 64];
        scrypt_derive(b"", b"", 16, 1, 1, &mut out, None).unwrap();
        let expected = hex::decode(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
             fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
        )
        .unwrap();
        assert_eq!(out.as_slice(), expected.as_slice());

        // Bounds enforcement
        let mut small = [0u8; 32];
        assert_eq!(
            scrypt_derive(b"pw", b"salt", MAX_SCRYPT_N * 2, 1, 1, &mut small, None).unwrap_err(),
            CryptoError::InvalidParameters
        );
        assert_eq!(
            scrypt_derive(b"pw", b"salt", 16, MAX_SCRYPT_R + 1, 1, &mut small, None).unwrap_err(),
            CryptoError::InvalidParameters
        );
        assert_eq!(
            scrypt_derive(b"pw", b"salt", 16, 1, MAX_SCRYPT_P + 1, &mut small, None).unwrap_err(),
            CryptoError::InvalidParameters
        );
        assert_eq!(
            scrypt_derive(b"pw", b"salt", 15, 1, 1, &mut small, None).unwrap_err(),
            CryptoError::InvalidParameters
        );

        // Cooperative cancellation
        let flag = AtomicBool::new(true);
        assert_eq!(
            scrypt_derive(b"pw", b"salt", 16, 1, 1, &mut small, Some(&flag)).unwrap_err(),
            CryptoError::Cancelled
        );
    }

    #[test]
    fn cfb_round_trip_aes_and_blowfish() {
        let pt = b"EncFS volume key material with non-block-aligned tail!";

        let aes_key = [0x33u8; 32];
        let aes_iv = [0x44u8; 16];
        let mut buf = pt.to_vec();
        aes_cfb128_encrypt_in_place(&aes_key, &aes_iv, &mut buf).unwrap();
        assert_ne!(buf.as_slice(), pt);
        aes_cfb128_decrypt_in_place(&aes_key, &aes_iv, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), pt);

        let bf_key = [0x55u8; 20];
        let bf_iv = [0x66u8; 8];
        let mut bf_buf = pt.to_vec();
        blowfish_cfb64_encrypt_in_place(&bf_key, &bf_iv, &mut bf_buf).unwrap();
        assert_ne!(bf_buf.as_slice(), pt);
        blowfish_cfb64_decrypt_in_place(&bf_key, &bf_iv, &mut bf_buf).unwrap();
        assert_eq!(bf_buf.as_slice(), pt);
    }

    #[test]
    fn base32_rfc4648_encoding() {
        assert_eq!(base32_encode_nopad(b""), "");
        assert_eq!(base32_encode_nopad(b"foobar"), "MZXW6YTBOI");
        // 20-byte SHA-1 hash encodes to exactly 32 characters.
        assert_eq!(base32_encode_nopad(&[0u8; 20]).len(), 32);
    }
}
