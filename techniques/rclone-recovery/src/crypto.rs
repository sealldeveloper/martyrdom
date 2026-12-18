//! Pure-Rust offline cryptographic primitives for Rclone recovery:
//! - RFC 7914 scrypt (`N = 16384`, `r = 8`, `p = 1`, `dkLen = 32`)
//! - NaCl `crypto_secretbox` (`XSalsa20-Poly1305`: `HSalsa20` + `Salsa20` + `Poly1305`)
//! - Rclone `RCLONE_ENCRYPT_V0:` encrypted configuration parsing & authenticated decryption
//! - Rclone `obscure` AES-256-CTR password de-obscuration

use aes::Aes256;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ctr::cipher::{KeyIvInit, StreamCipher};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

/// Magic prefix identifying Rclone V0 encrypted configuration payloads.
pub const RCLONE_ENCRYPT_V0_MAGIC: &[u8] = b"RCLONE_ENCRYPT_V0:";
/// Base64 representation of `RCLONE_ENCRYPT_V0:` (18 bytes = exact 24 base64 chars).
const RCLONE_ENCRYPT_V0_B64_PREFIX: &str = "UkNMT05FX0VOQ1JZUFRfVjA6";

/// Rclone's fixed scrypt parameters for configuration encryption.
pub const RCLONE_SCRYPT_N: usize = 16_384;
pub const RCLONE_SCRYPT_R: usize = 8;
pub const RCLONE_SCRYPT_P: usize = 1;
pub const RCLONE_SALT_LEN: usize = 16;
pub const RCLONE_NONCE_LEN: usize = 24;
pub const SECRETBOX_OVERHEAD: usize = 16;

/// Documented fixed 32-byte AES-256-CTR key used by `rclone obscure`.
pub const RCLONE_OBSCURE_KEY: [u8; 32] = [
    0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d, 0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
    0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb, 0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
];

/// Salsa20 sigma constant `"expand 32-byte k"` as 4 little-endian u32 words.
const SALSA20_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

const MAX_OBSCURED_DECODED_BYTES: usize = 64 * 1024;
const MAX_SCRYPT_WORK: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidParameters,
    MalformedEnvelope,
    AuthenticationFailed,
    InvalidObscuredValue,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptedEnvelopeFormat {
    /// Decoded base64 bytes begin with `"RCLONE_ENCRYPT_V0:"` followed by salt[16] + nonce[24] + secretbox.
    Base64Magic,
    /// Plaintext `"RCLONE_ENCRYPT_V0:"` header line followed by base64 payload.
    PlaintextHeader,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedConfigEnvelope {
    pub format: EncryptedEnvelopeFormat,
    pub salt: [u8; RCLONE_SALT_LEN],
    pub nonce: [u8; RCLONE_NONCE_LEN],
    pub secretbox: Vec<u8>,
    /// True when the payload carries the full 16B salt + 24B nonce + >=16B secretbox layout.
    pub has_scrypt_salt: bool,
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

/// Salsa20/8 core as defined in RFC 7914 §3.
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

/// RFC 7914 §4 `scryptBlockMix`.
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

/// RFC 7914 §5 `scryptROMix` with zeroized working buffers and cooperative cancellation.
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
    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 || output.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    let nr = n.checked_mul(r).ok_or(CryptoError::InvalidParameters)?;
    if nr > MAX_SCRYPT_WORK {
        return Err(CryptoError::InvalidParameters);
    }
    let block_size = 128usize
        .checked_mul(r)
        .ok_or(CryptoError::InvalidParameters)?;
    let total_b = block_size
        .checked_mul(p)
        .ok_or(CryptoError::InvalidParameters)?;
    if total_b > 16 * 1024 * 1024 {
        return Err(CryptoError::InvalidParameters);
    }

    let mut b = Zeroizing::new(vec![0u8; total_b]);
    pbkdf2_hmac::<Sha256>(password, salt, 1, &mut b);

    for chunk in b.chunks_exact_mut(block_size) {
        scrypt_romix(chunk, n, r, cancelled)?;
    }

    pbkdf2_hmac::<Sha256>(password, &b, 1, output);
    Ok(())
}

/// HSalsa20 key-derivation core (20 rounds, no final feedforward addition).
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

/// Salsa20/20 64-byte keystream block for a 32-byte key, 8-byte nonce, and 64-bit block counter.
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

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Authenticated NaCl `crypto_secretbox_open` (`XSalsa20-Poly1305`).
///
/// Expects `box_bytes = tag[16] || ciphertext`. Verifies the Poly1305 MAC in constant time
/// before decrypting any bytes and zeroizes derived HSalsa20 subkey and Poly1305 key material.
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

    let mut out = vec![0u8; SECRETBOX_OVERHEAD + plaintext.len()];
    let ciphertext = &mut out[SECRETBOX_OVERHEAD..];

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
    out[..SECRETBOX_OVERHEAD].copy_from_slice(&tag);
    out
}

/// Inspect `rclone.conf` bytes and extract an `RCLONE_ENCRYPT_V0:` encrypted envelope if present.
///
/// Returns `Ok(None)` when the file is a plaintext configuration file.
pub fn parse_encrypted_rclone_conf(
    bytes: &[u8],
) -> Result<Option<EncryptedConfigEnvelope>, CryptoError> {
    let stripped = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = std::str::from_utf8(stripped).map_err(|_| CryptoError::MalformedEnvelope)?;

    let body_lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    if body_lines.is_empty() {
        return Ok(None);
    }

    // Format 1: Plaintext "RCLONE_ENCRYPT_V0:" header line followed by base64 payload lines.
    if let Some(rest) = body_lines[0].strip_prefix("RCLONE_ENCRYPT_V0:") {
        let mut b64 = String::new();
        let rest = rest.trim();
        if !rest.is_empty() {
            b64.push_str(rest);
        }
        for line in &body_lines[1..] {
            b64.push_str(line);
        }
        let decoded = STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| CryptoError::MalformedEnvelope)?;
        if decoded.len() >= RCLONE_SALT_LEN + RCLONE_NONCE_LEN + SECRETBOX_OVERHEAD {
            let salt: [u8; RCLONE_SALT_LEN] = decoded[0..16].try_into().unwrap();
            let nonce: [u8; RCLONE_NONCE_LEN] = decoded[16..40].try_into().unwrap();
            return Ok(Some(EncryptedConfigEnvelope {
                format: EncryptedEnvelopeFormat::PlaintextHeader,
                salt,
                nonce,
                secretbox: decoded[40..].to_vec(),
                has_scrypt_salt: true,
            }));
        }
        if decoded.len() >= RCLONE_NONCE_LEN + SECRETBOX_OVERHEAD {
            let nonce: [u8; RCLONE_NONCE_LEN] = decoded[0..24].try_into().unwrap();
            return Ok(Some(EncryptedConfigEnvelope {
                format: EncryptedEnvelopeFormat::PlaintextHeader,
                salt: [0u8; RCLONE_SALT_LEN],
                nonce,
                secretbox: decoded[24..].to_vec(),
                has_scrypt_salt: false,
            }));
        }
        return Err(CryptoError::MalformedEnvelope);
    }

    // Format 2: Base64 lines whose decoded bytes begin with "RCLONE_ENCRYPT_V0:" (18 bytes)
    // followed by salt[16] + nonce[24] + NaCl secretbox (tag[16] + ciphertext).
    if body_lines[0].starts_with(RCLONE_ENCRYPT_V0_B64_PREFIX)
        || body_lines.iter().all(|line| {
            !line.contains('[')
                && !line.contains('=')
                || line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        })
    {
        let joined: String = body_lines.concat();
        if let Ok(decoded) = STANDARD.decode(joined.as_bytes())
            && let Some(payload) = decoded.strip_prefix(RCLONE_ENCRYPT_V0_MAGIC)
        {
            if payload.len() < RCLONE_SALT_LEN + RCLONE_NONCE_LEN + SECRETBOX_OVERHEAD {
                return Err(CryptoError::MalformedEnvelope);
            }
            let salt: [u8; RCLONE_SALT_LEN] = payload[0..16].try_into().unwrap();
            let nonce: [u8; RCLONE_NONCE_LEN] = payload[16..40].try_into().unwrap();
            return Ok(Some(EncryptedConfigEnvelope {
                format: EncryptedEnvelopeFormat::Base64Magic,
                salt,
                nonce,
                secretbox: payload[40..].to_vec(),
                has_scrypt_salt: true,
            }));
        }
        // If it began with the exact magic base64 prefix but failed decoding, fail closed.
        if body_lines[0].starts_with(RCLONE_ENCRYPT_V0_B64_PREFIX) {
            return Err(CryptoError::MalformedEnvelope);
        }
    }

    Ok(None)
}

/// Decrypt an `RCLONE_ENCRYPT_V0:` envelope using RFC 7914 scrypt (`N=16384, r=8, p=1, dkLen=32`)
/// and authenticated NaCl `crypto_secretbox_open`.
pub fn decrypt_rclone_conf(
    envelope: &EncryptedConfigEnvelope,
    password: &str,
    cancelled: Option<&AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if !envelope.has_scrypt_salt {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt(
        password.as_bytes(),
        &envelope.salt,
        RCLONE_SCRYPT_N,
        RCLONE_SCRYPT_R,
        RCLONE_SCRYPT_P,
        &mut *key,
        cancelled,
    )?;
    crypto_secretbox_open(&envelope.secretbox, &envelope.nonce, &key)
}

/// Encrypt plaintext INI bytes into an `RCLONE_ENCRYPT_V0:` encrypted config document.
pub fn encrypt_rclone_conf(
    plaintext: &[u8],
    salt: &[u8; RCLONE_SALT_LEN],
    nonce: &[u8; RCLONE_NONCE_LEN],
    password: &str,
) -> Result<String, CryptoError> {
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt(
        password.as_bytes(),
        salt,
        RCLONE_SCRYPT_N,
        RCLONE_SCRYPT_R,
        RCLONE_SCRYPT_P,
        &mut *key,
        None,
    )?;
    let boxed = crypto_secretbox_seal(plaintext, nonce, &key);
    let mut payload = Vec::with_capacity(
        RCLONE_ENCRYPT_V0_MAGIC.len() + RCLONE_SALT_LEN + RCLONE_NONCE_LEN + boxed.len(),
    );
    payload.extend_from_slice(RCLONE_ENCRYPT_V0_MAGIC);
    payload.extend_from_slice(salt);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&boxed);

    let encoded = STANDARD.encode(&payload);
    let mut doc = String::from("# Encrypted rclone configuration File\n\n");
    for chunk in encoded.as_bytes().chunks(76) {
        doc.push_str(std::str::from_utf8(chunk).unwrap());
        doc.push('\n');
    }
    Ok(doc)
}

/// De-obscure an `rclone obscure` value using Rclone's documented AES-256-CTR key.
///
/// Format: `URL_SAFE_NO_PAD(iv[16] || AES-256-CTR(plaintext))`.
pub fn reveal_obscured(obscured: &str) -> Result<Zeroizing<String>, CryptoError> {
    if obscured.is_empty() || obscured.len() > MAX_OBSCURED_DECODED_BYTES * 2 {
        return Err(CryptoError::InvalidObscuredValue);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(obscured.as_bytes())
        .map_err(|_| CryptoError::InvalidObscuredValue)?;
    if decoded.len() < 16 || decoded.len() > MAX_OBSCURED_DECODED_BYTES {
        return Err(CryptoError::InvalidObscuredValue);
    }
    let iv: [u8; 16] = decoded[..16].try_into().unwrap();
    let mut buf = Zeroizing::new(decoded[16..].to_vec());
    let mut cipher = ctr::Ctr128BE::<Aes256>::new(&RCLONE_OBSCURE_KEY.into(), &iv.into());
    cipher.apply_keystream(&mut buf);
    let text = std::str::from_utf8(&buf)
        .map_err(|_| CryptoError::InvalidObscuredValue)?
        .to_owned();
    if text.contains('\0') {
        return Err(CryptoError::InvalidObscuredValue);
    }
    Ok(Zeroizing::new(text))
}

/// Obscure a plaintext password deterministically with a caller-supplied 16-byte IV
/// (matches `rclone obscure` wire format).
pub fn obscure_with_iv(plaintext: &str, iv: &[u8; 16]) -> String {
    let mut buf = plaintext.as_bytes().to_vec();
    let mut cipher = ctr::Ctr128BE::<Aes256>::new(&RCLONE_OBSCURE_KEY.into(), iv.into());
    cipher.apply_keystream(&mut buf);
    let mut combined = Vec::with_capacity(16 + buf.len());
    combined.extend_from_slice(iv);
    combined.extend_from_slice(&buf);
    URL_SAFE_NO_PAD.encode(&combined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7914_section_12_scrypt_test_vectors() {
        let mut dk = [0u8; 64];

        // Vector 1: P="", S="", N=16, r=1, p=1, dkLen=64
        scrypt(b"", b"", 16, 1, 1, &mut dk, None).unwrap();
        assert_eq!(
            hex::encode(dk),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        // Vector 2: P="password", S="NaCl", N=1024, r=8, p=16, dkLen=64
        scrypt(b"password", b"NaCl", 1024, 8, 16, &mut dk, None).unwrap();
        assert_eq!(
            hex::encode(dk),
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        );

        // Vector 3 (Rclone's exact N=16384, r=8, p=1): P="pleaseletmein", S="SodiumChloride"
        scrypt(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, &mut dk, None).unwrap();
        assert_eq!(
            hex::encode(dk),
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        );
    }

    #[test]
    fn official_nacl_secretbox_test_vector_and_tamper_rejection() {
        let key: [u8; 32] = [
            0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4, 0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a,
            0x46, 0xc7, 0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2, 0x06, 0xc4, 0xee, 0x08,
            0x44, 0xf6, 0x83, 0x89,
        ];
        let nonce: [u8; 24] = [
            0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73, 0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc,
            0x73, 0xd6, 0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
        ];
        let msg: [u8; 131] = [
            0xbe, 0x07, 0x5f, 0xc5, 0x3c, 0x81, 0xf2, 0xd5, 0xcf, 0x14, 0x13, 0x16, 0xeb, 0xeb,
            0x0c, 0x7b, 0x52, 0x28, 0xc5, 0x2a, 0x4c, 0x62, 0xcb, 0xd4, 0x4b, 0x66, 0x84, 0x9b,
            0x64, 0x24, 0x4f, 0xfc, 0xe5, 0xec, 0xba, 0xaf, 0x33, 0xbd, 0x75, 0x1a, 0x1a, 0xc7,
            0x28, 0xd4, 0x5e, 0x6c, 0x61, 0x29, 0x6c, 0xdc, 0x3c, 0x01, 0x23, 0x35, 0x61, 0xf4,
            0x1d, 0xb6, 0x6c, 0xce, 0x31, 0x4a, 0xdb, 0x31, 0x0e, 0x3b, 0xe8, 0x25, 0x0c, 0x46,
            0xf0, 0x6d, 0xce, 0xea, 0x3a, 0x7f, 0xa1, 0x34, 0x80, 0x57, 0xe2, 0xf6, 0x55, 0x6a,
            0xd6, 0xb1, 0x31, 0x8a, 0x02, 0x4a, 0x83, 0x8f, 0x21, 0xaf, 0x1f, 0xde, 0x04, 0x89,
            0x77, 0xeb, 0x48, 0xf5, 0x9f, 0xfd, 0x49, 0x24, 0xca, 0x1c, 0x60, 0x90, 0x2e, 0x52,
            0xf0, 0xa0, 0x89, 0xbc, 0x76, 0x89, 0x70, 0x40, 0xe0, 0x82, 0xf9, 0x37, 0x76, 0x38,
            0x48, 0x64, 0x5e, 0x07, 0x05,
        ];
        let expected_box: [u8; 147] = [
            0xf3, 0xff, 0xc7, 0x70, 0x3f, 0x94, 0x00, 0xe5, 0x2a, 0x7d, 0xfb, 0x4b, 0x3d, 0x33,
            0x05, 0xd9, 0x8e, 0x99, 0x3b, 0x9f, 0x48, 0x68, 0x12, 0x73, 0xc2, 0x96, 0x50, 0xba,
            0x32, 0xfc, 0x76, 0xce, 0x48, 0x33, 0x2e, 0xa7, 0x16, 0x4d, 0x96, 0xa4, 0x47, 0x6f,
            0xb8, 0xc5, 0x31, 0xa1, 0x18, 0x6a, 0xc0, 0xdf, 0xc1, 0x7c, 0x98, 0xdc, 0xe8, 0x7b,
            0x4d, 0xa7, 0xf0, 0x11, 0xec, 0x48, 0xc9, 0x72, 0x71, 0xd2, 0xc2, 0x0f, 0x9b, 0x92,
            0x8f, 0xe2, 0x27, 0x0d, 0x6f, 0xb8, 0x63, 0xd5, 0x17, 0x38, 0xb4, 0x8e, 0xee, 0xe3,
            0x14, 0xa7, 0xcc, 0x8a, 0xb9, 0x32, 0x16, 0x45, 0x48, 0xe5, 0x26, 0xae, 0x90, 0x22,
            0x43, 0x68, 0x51, 0x7a, 0xcf, 0xea, 0xbd, 0x6b, 0xb3, 0x73, 0x2b, 0xc0, 0xe9, 0xda,
            0x99, 0x83, 0x2b, 0x61, 0xca, 0x01, 0xb6, 0xde, 0x56, 0x24, 0x4a, 0x9e, 0x88, 0xd5,
            0xf9, 0xb3, 0x79, 0x73, 0xf6, 0x22, 0xa4, 0x3d, 0x14, 0xa6, 0x59, 0x9b, 0x1f, 0x65,
            0x4c, 0xb4, 0x5a, 0x74, 0xe3, 0x55, 0xa5,
        ];

        let sealed = crypto_secretbox_seal(&msg, &nonce, &key);
        assert_eq!(sealed.as_slice(), &expected_box);

        let opened = crypto_secretbox_open(&expected_box, &nonce, &key).unwrap();
        assert_eq!(opened.as_slice(), &msg);

        // Tamper tag byte
        let mut tampered_tag = expected_box;
        tampered_tag[0] ^= 0x01;
        assert_eq!(
            crypto_secretbox_open(&tampered_tag, &nonce, &key).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Tamper ciphertext byte
        let mut tampered_ct = expected_box;
        tampered_ct[40] ^= 0x80;
        assert_eq!(
            crypto_secretbox_open(&tampered_ct, &nonce, &key).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Wrong key
        let mut wrong_key = key;
        wrong_key[31] ^= 0x01;
        assert_eq!(
            crypto_secretbox_open(&expected_box, &nonce, &wrong_key).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Empty plaintext roundtrip
        let empty_sealed = crypto_secretbox_seal(b"", &nonce, &key);
        assert_eq!(empty_sealed.len(), SECRETBOX_OVERHEAD);
        assert_eq!(
            crypto_secretbox_open(&empty_sealed, &nonce, &key)
                .unwrap()
                .as_slice(),
            b""
        );
    }

    #[test]
    fn rclone_obscure_real_vectors_and_roundtrip() {
        // Real vectors generated by `rclone obscure`
        assert_eq!(
            reveal_obscured("htpqi3rsUAx5IzO0Uhi4zA").unwrap().as_str(),
            ""
        );
        assert_eq!(
            reveal_obscured("KAn5T927V-CNHZKhED7QtYjiRy4_Ew")
                .unwrap()
                .as_str(),
            "potato"
        );
        assert_eq!(
            reveal_obscured("9s-VAJZZttdehPlcC-w4gxJ-UZ5hlg")
                .unwrap()
                .as_str(),
            "potato"
        );
        assert_eq!(
            reveal_obscured("HuU2DUeeA8WRLugdWZ1vmH4lF-LyDzgqgJOuJ_yEpRY6467blyfrJmr7WzyHmIEmeUU0fsaiCJjlUi60ygfX46oZhWRaWehS5A0_CxAEDMaH")
                .unwrap()
                .as_str(),
            "A-Longer-Multi-Block-Password-For-AES-256-CTR-Verification-12345!"
        );

        // Deterministic roundtrip with counter carry across block boundary
        let iv = [0xffu8; 16];
        let secret = "S3cr3t-Passphrase-Exceeding-16-Bytes-Block-Boundary!";
        let obscured = obscure_with_iv(secret, &iv);
        assert_eq!(reveal_obscured(&obscured).unwrap().as_str(), secret);

        // Malformed / too short obscured values rejected
        assert_eq!(
            reveal_obscured("short").unwrap_err(),
            CryptoError::InvalidObscuredValue
        );
        assert_eq!(
            reveal_obscured("not valid base64!!!").unwrap_err(),
            CryptoError::InvalidObscuredValue
        );
    }
}
