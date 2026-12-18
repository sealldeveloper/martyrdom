//! Pure-Rust cryptographic primitives for offline backup container verification and decryption.
//!
//! Includes:
//! - HKDF-SHA256 (RFC 5869)
//! - ChaCha20, Poly1305, and ChaCha20-Poly1305 AEAD (RFC 8439)
//! - Poly1305-AES (Restic keyfile MAC)
//! - Salsa20/8 and scrypt (RFC 7914) with cancellation support
//! - BLAKE2sp (RAR5 optional file integrity hash)
//! - RAR5 PBKDF2-HMAC-SHA256 key / hash-key / pswcheck derivation
//! - AESCrypt v2 iterated SHA-256 (UTF-16LE) key derivation
//! - Cancellable PBKDF2-HMAC-SHA256 (BorgBackup keyfile KDF)

use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Maximum RAR5 `kdf_count` exponent (`1 << 24` = 16,777,216 iterations).
pub const RAR5_MAX_KDF_COUNT: u8 = 24;
/// Maximum Age scrypt `logN` exponent (`1 << 20` = 1,048,576).
pub const AGE_MAX_SCRYPT_LOG_N: u8 = 20;
/// Maximum BorgBackup PBKDF2-HMAC-SHA256 iterations.
pub const BORG_MAX_ITERATIONS: u32 = 2_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidParams,
    AuthenticationFailed,
    Cancelled,
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), CryptoError> {
    if cancel.load(Ordering::Relaxed) {
        Err(CryptoError::Cancelled)
    } else {
        Ok(())
    }
}

/// Constant-time byte-slice equality check.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Compute HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// HKDF-SHA256 extract + expand producing 32 bytes (RFC 5869).
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    let prk = Zeroizing::new(hmac_sha256(effective_salt, ikm));
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&*prk).expect("HMAC accepts any key size");
    mac.update(info);
    mac.update(&[1u8]);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

// ---------------------------------------------------------------------------
// ChaCha20 & Poly1305 & ChaCha20-Poly1305 AEAD (RFC 8439)
// ---------------------------------------------------------------------------

#[inline]
fn chacha_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Compute a single 64-byte ChaCha20 keystream block (RFC 8439 section 2.3).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;
    for i in 0..8 {
        let o = i * 4;
        initial[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    initial[12] = counter;
    initial[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    initial[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    initial[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds
        chacha_quarter_round(&mut working, 0, 4, 8, 12);
        chacha_quarter_round(&mut working, 1, 5, 9, 13);
        chacha_quarter_round(&mut working, 2, 6, 10, 14);
        chacha_quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        chacha_quarter_round(&mut working, 0, 5, 10, 15);
        chacha_quarter_round(&mut working, 1, 6, 11, 12);
        chacha_quarter_round(&mut working, 2, 7, 8, 13);
        chacha_quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    initial.zeroize();
    working.zeroize();
    out
}

/// Apply ChaCha20 keystream XOR in place starting from `initial_counter`.
pub fn chacha20_xor_in_place(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut block = chacha20_block(key, counter, nonce);
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
        block.zeroize();
        counter = counter.wrapping_add(1);
    }
}

/// Constant-time Poly1305 authenticator (RFC 8439 section 2.5, 5x26-bit limbs).
pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
        self.h.zeroize();
        self.buf.zeroize();
        self.buf_len = 0;
    }
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        let le32 = |s: &[u8]| u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        let r0 = le32(&key[0..4]) & 0x03ff_ffff;
        let r1 = (le32(&key[3..7]) >> 2) & 0x03ff_ff03;
        let r2 = (le32(&key[6..10]) >> 4) & 0x03ff_c0ff;
        let r3 = (le32(&key[9..13]) >> 6) & 0x03f0_3fff;
        let r4 = (le32(&key[12..16]) >> 8) & 0x000f_ffff;
        let s = [
            le32(&key[16..20]),
            le32(&key[20..24]),
            le32(&key[24..28]),
            le32(&key[28..32]),
        ];
        Self {
            r: [r0, r1, r2, r3, r4],
            s,
            h: [0u32; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], is_partial: bool) {
        let le32 = |s: &[u8]| u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        let hibit = if is_partial { 0 } else { 1u32 << 24 };

        let h0 = u64::from(self.h[0] + (le32(&block[0..4]) & 0x03ff_ffff));
        let h1 = u64::from(self.h[1] + ((le32(&block[3..7]) >> 2) & 0x03ff_ffff));
        let h2 = u64::from(self.h[2] + ((le32(&block[6..10]) >> 4) & 0x03ff_ffff));
        let h3 = u64::from(self.h[3] + ((le32(&block[9..13]) >> 6) & 0x03ff_ffff));
        let h4 = u64::from(self.h[4] + ((le32(&block[12..16]) >> 8) | hibit));

        let r0 = u64::from(self.r[0]);
        let r1 = u64::from(self.r[1]);
        let r2 = u64::from(self.r[2]);
        let r3 = u64::from(self.r[3]);
        let r4 = u64::from(self.r[4]);

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = (d0 >> 26) as u32;
        self.h[0] = (d0 as u32) & 0x03ff_ffff;
        d1 += u64::from(c);
        c = (d1 >> 26) as u32;
        self.h[1] = (d1 as u32) & 0x03ff_ffff;
        d2 += u64::from(c);
        c = (d2 >> 26) as u32;
        self.h[2] = (d2 as u32) & 0x03ff_ffff;
        d3 += u64::from(c);
        c = (d3 >> 26) as u32;
        self.h[3] = (d3 as u32) & 0x03ff_ffff;
        d4 += u64::from(c);
        c = (d4 >> 26) as u32;
        self.h[4] = (d4 as u32) & 0x03ff_ffff;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= 0x03ff_ffff;
        self.h[1] += c;
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = self.buf;
                self.buf_len = 0;
                self.process_block(&block, false);
            }
        }
        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.process_block(&block, false);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            block[self.buf_len] = 1;
            self.process_block(&block, true);
        }

        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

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

        // Compute h + 5 - 2^130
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
        let mut g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // Constant-time select: if h + 5 < 2^130 then g4 has MSB=1 -> mask=0 -> select h
        let mask = (g4 >> 31).wrapping_sub(1);
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        g4 &= mask;
        let nmask = !mask;
        h0 = (h0 & nmask) | g0;
        h1 = (h1 & nmask) | g1;
        h2 = (h2 & nmask) | g2;
        h3 = (h3 & nmask) | g3;
        h4 = (h4 & nmask) | g4;

        let f0 = h0 | (h1 << 26);
        let f1 = (h1 >> 6) | (h2 << 20);
        let f2 = (h2 >> 12) | (h3 << 14);
        let f3 = (h3 >> 18) | (h4 << 8);

        let mut acc = u64::from(f0) + u64::from(self.s[0]);
        let w0 = acc as u32;
        acc = u64::from(f1) + u64::from(self.s[1]) + (acc >> 32);
        let w1 = acc as u32;
        acc = u64::from(f2) + u64::from(self.s[2]) + (acc >> 32);
        let w2 = acc as u32;
        acc = u64::from(f3) + u64::from(self.s[3]) + (acc >> 32);
        let w3 = acc as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&w0.to_le_bytes());
        tag[4..8].copy_from_slice(&w1.to_le_bytes());
        tag[8..12].copy_from_slice(&w2.to_le_bytes());
        tag[12..16].copy_from_slice(&w3.to_le_bytes());
        tag
    }
}

pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut state = Poly1305::new(key);
    state.update(msg);
    state.finalize()
}

fn poly1305_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let otk_block = Zeroizing::new(chacha20_block(key, 0, nonce));
    let mut otk = Zeroizing::new([0u8; 32]);
    otk.copy_from_slice(&otk_block[..32]);

    let zeros = [0u8; 16];
    let mut mac = Poly1305::new(&otk);
    mac.update(aad);
    let aad_rem = aad.len() % 16;
    if aad_rem != 0 {
        mac.update(&zeros[..16 - aad_rem]);
    }
    mac.update(ciphertext);
    let ct_rem = ciphertext.len() % 16;
    if ct_rem != 0 {
        mac.update(&zeros[..16 - ct_rem]);
    }
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

/// RFC 8439 ChaCha20-Poly1305 AEAD encrypt (returns `ciphertext || 16-byte tag`).
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + 16);
    out.extend_from_slice(plaintext);
    chacha20_xor_in_place(key, 1, nonce, &mut out);
    let tag = poly1305_aead_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    out
}

/// RFC 8439 ChaCha20-Poly1305 AEAD decrypt (`ct_and_tag` = `ciphertext || 16-byte tag`).
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ct_and_tag.len() < 16 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - 16);
    let expected = poly1305_aead_tag(key, nonce, aad, ct);
    if !ct_eq(&expected, tag) {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut pt = Zeroizing::new(ct.to_vec());
    chacha20_xor_in_place(key, 1, nonce, &mut pt);
    Ok(pt)
}

/// Poly1305-AES MAC as used by Restic:
/// `poly_key = mac_r[0..16] || AES-128-Encrypt(mac_k, nonce[0..16])`,
/// then `Poly1305(poly_key, msg)`.
pub fn poly1305_aes_mac(
    mac_k: &[u8; 16],
    mac_r: &[u8; 16],
    nonce: &[u8; 16],
    msg: &[u8],
) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(mac_k));
    let mut pad = Zeroizing::new(*nonce);
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut *pad));
    let mut poly_key = Zeroizing::new([0u8; 32]);
    poly_key[..16].copy_from_slice(mac_r);
    poly_key[16..32].copy_from_slice(&*pad);
    poly1305_mac(&poly_key, msg)
}

// ---------------------------------------------------------------------------
// Salsa20/8 & scrypt (RFC 7914)
// ---------------------------------------------------------------------------

#[inline]
fn salsa20_8_core(input: &[u32; 16]) -> [u32; 16] {
    let mut x = *input;
    for _ in 0..4 {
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
    for i in 0..16 {
        x[i] = x[i].wrapping_add(input[i]);
    }
    x
}

fn scrypt_block_mix(b: &[u32], y: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    let last_offset = (2 * r - 1) * 16;
    x.copy_from_slice(&b[last_offset..last_offset + 16]);

    for i in 0..(2 * r) {
        let off = i * 16;
        for k in 0..16 {
            x[k] ^= b[off + k];
        }
        x = salsa20_8_core(&x);
        let dst = if i % 2 == 0 {
            (i / 2) * 16
        } else {
            (r + i / 2) * 16
        };
        y[dst..dst + 16].copy_from_slice(&x);
    }
    x.zeroize();
}

/// Pure-Rust scrypt (RFC 7914) with bounded parameters, zeroized scratch space,
/// and periodic cancellation checks.
pub fn scrypt_derive(
    password: &[u8],
    salt: &[u8],
    n: usize,
    r: usize,
    p: usize,
    dk_len: usize,
    cancel: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 || dk_len == 0 {
        return Err(CryptoError::InvalidParams);
    }
    // Enforce reasonable safety ceilings: N <= 2^20, r <= 32, p <= 16, r*N <= 8 * 2^20
    if n > (1usize << AGE_MAX_SCRYPT_LOG_N) || r > 32 || p > 16 {
        return Err(CryptoError::InvalidParams);
    }
    let words_per_block = r
        .checked_mul(32)
        .ok_or(CryptoError::InvalidParams)?;
    let bytes_per_block = r
        .checked_mul(128)
        .ok_or(CryptoError::InvalidParams)?;
    let total_v_words = words_per_block
        .checked_mul(n)
        .ok_or(CryptoError::InvalidParams)?;
    // Cap V memory at 1 GiB (matches Age logN=20, r=8 exact ceiling)
    if (total_v_words as u64) * 4 > 1024 * 1024 * 1024 {
        return Err(CryptoError::InvalidParams);
    }
    let b_len = bytes_per_block
        .checked_mul(p)
        .ok_or(CryptoError::InvalidParams)?;

    check_cancel(cancel)?;

    let mut b = Zeroizing::new(vec![0u8; b_len]);
    pbkdf2_hmac::<Sha256>(password, salt, 1, &mut b);

    let mut v = Zeroizing::new(vec![0u32; total_v_words]);
    let mut x = Zeroizing::new(vec![0u32; words_per_block]);
    let mut y = Zeroizing::new(vec![0u32; words_per_block]);
    let mask = n - 1;
    let int_idx = (2 * r - 1) * 16;

    for block_idx in 0..p {
        let block_bytes = &mut b[block_idx * bytes_per_block..(block_idx + 1) * bytes_per_block];
        for (dst, chunk) in x.iter_mut().zip(block_bytes.chunks_exact(4)) {
            *dst = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }

        for i in 0..n {
            if (i & 1023) == 0 {
                check_cancel(cancel)?;
            }
            let v_off = i * words_per_block;
            v[v_off..v_off + words_per_block].copy_from_slice(&x);
            scrypt_block_mix(&x, &mut y, r);
            std::mem::swap(&mut *x, &mut *y);
        }

        for i in 0..n {
            if (i & 1023) == 0 {
                check_cancel(cancel)?;
            }
            let j = (x[int_idx] as usize) & mask;
            let v_off = j * words_per_block;
            for (dst, src) in x.iter_mut().zip(&v[v_off..v_off + words_per_block]) {
                *dst ^= *src;
            }
            scrypt_block_mix(&x, &mut y, r);
            std::mem::swap(&mut *x, &mut *y);
        }

        for (src, chunk) in x.iter().zip(block_bytes.chunks_exact_mut(4)) {
            chunk.copy_from_slice(&src.to_le_bytes());
        }
    }

    check_cancel(cancel)?;
    let mut dk = Zeroizing::new(vec![0u8; dk_len]);
    pbkdf2_hmac::<Sha256>(password, &b, 1, &mut dk);
    Ok(dk)
}

// ---------------------------------------------------------------------------
// RAR5 PBKDF2-HMAC-SHA256 Key / HashKey / PswCheck derivation
// ---------------------------------------------------------------------------

pub struct Rar5Keys {
    pub aes_key: Zeroizing<[u8; 32]>,
    pub hash_key: Zeroizing<[u8; 32]>,
    pub pswcheck: Zeroizing<[u8; 8]>,
}

/// Derive RAR5 AES-256 key (`1 << kdf_count`), hash key (`+16`), and 8-byte
/// `pswcheck` (`+16` more, XOR-folded from 32 bytes) in a single PBKDF2 pass.
pub fn rar5_kdf(
    password: &[u8],
    salt: &[u8; 16],
    kdf_count: u8,
    cancel: &AtomicBool,
) -> Result<Rar5Keys, CryptoError> {
    if kdf_count > RAR5_MAX_KDF_COUNT {
        return Err(CryptoError::InvalidParams);
    }
    let key_iters: u32 = 1u32 << kdf_count;
    let hash_iters: u32 = key_iters + 16;
    let check_iters: u32 = hash_iters + 16;

    let base_hmac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key");
    let mut mac = base_hmac.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = Zeroizing::new([0u8; 32]);
    u.copy_from_slice(&mac.finalize().into_bytes());

    let mut acc = Zeroizing::new(*u);
    let mut aes_key = Zeroizing::new([0u8; 32]);
    let mut hash_key = Zeroizing::new([0u8; 32]);

    if key_iters == 1 {
        aes_key.copy_from_slice(&*acc);
    }

    for iter in 2..=check_iters {
        if (iter & 1023) == 0 {
            check_cancel(cancel)?;
        }
        let mut step = base_hmac.clone();
        step.update(&*u);
        u.copy_from_slice(&step.finalize().into_bytes());
        for (a, b) in acc.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
        if iter == key_iters {
            aes_key.copy_from_slice(&*acc);
        } else if iter == hash_iters {
            hash_key.copy_from_slice(&*acc);
        }
    }

    let mut pswcheck = Zeroizing::new([0u8; 8]);
    for (i, b) in acc.iter().enumerate() {
        pswcheck[i % 8] ^= *b;
    }

    Ok(Rar5Keys {
        aes_key,
        hash_key,
        pswcheck,
    })
}

/// Convert a RAR5 CRC32 into its HMAC-SHA256 MAC form (`FHEXTRA_CRYPT_HASHMAC`).
pub fn rar5_crc32_mac(hash_key: &[u8; 32], crc32: u32) -> u32 {
    let digest = hmac_sha256(hash_key, &crc32.to_le_bytes());
    let mut res = 0u32;
    for (i, &b) in digest.iter().enumerate() {
        res ^= u32::from(b) << ((i & 3) * 8);
    }
    res
}

/// Convert a RAR5 BLAKE2sp digest into its HMAC-SHA256 MAC form (`FHEXTRA_CRYPT_HASHMAC`).
pub fn rar5_hash_mac(hash_key: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(hash_key, digest)
}

// ---------------------------------------------------------------------------
// AESCrypt v2 KDF (8,192 SHA-256 rounds over UTF-16LE password)
// ---------------------------------------------------------------------------

pub fn aescrypt_v2_kdf(
    password: &str,
    init_iv: &[u8; 16],
    cancel: &AtomicBool,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut pw_utf16le = Zeroizing::new(Vec::with_capacity(password.len() * 2));
    for unit in password.encode_utf16() {
        pw_utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key[..16].copy_from_slice(init_iv);

    for i in 0..8192u32 {
        if (i & 1023) == 0 {
            check_cancel(cancel)?;
        }
        let mut hasher = Sha256::new();
        hasher.update(&*key);
        hasher.update(&*pw_utf16le);
        key.copy_from_slice(&hasher.finalize());
    }
    Ok(key)
}

// ---------------------------------------------------------------------------
// Cancellable PBKDF2-HMAC-SHA256 (32-byte key for BorgBackup)
// ---------------------------------------------------------------------------

pub fn pbkdf2_hmac_sha256_32(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    cancel: &AtomicBool,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if iterations == 0 || iterations > BORG_MAX_ITERATIONS {
        return Err(CryptoError::InvalidParams);
    }
    let base_hmac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key");
    let mut mac = base_hmac.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = Zeroizing::new([0u8; 32]);
    u.copy_from_slice(&mac.finalize().into_bytes());
    let mut acc = Zeroizing::new(*u);

    for iter in 2..=iterations {
        if (iter & 2047) == 0 {
            check_cancel(cancel)?;
        }
        let mut step = base_hmac.clone();
        step.update(&*u);
        u.copy_from_slice(&step.finalize().into_bytes());
        for (a, b) in acc.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
    }
    Ok(acc)
}

// ---------------------------------------------------------------------------
// Pure-Rust BLAKE2sp (RFC 7693 / RAR5 file hash)
// ---------------------------------------------------------------------------

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

struct Blake2sNode {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buf_len: usize,
    last_node: bool,
}

impl Blake2sNode {
    fn new_tree(node_offset: u64, node_depth: u8, last_node: bool) -> Self {
        let mut p = [0u8; 32];
        p[0] = 32; // digest_length
        p[1] = 0; // key_length
        p[2] = 8; // fanout
        p[3] = 2; // depth
        // p[4..8] = leaf_length = 0
        let off = node_offset.to_le_bytes();
        p[8..14].copy_from_slice(&off[..6]);
        p[14] = node_depth;
        p[15] = 32; // inner_length
        let mut h = BLAKE2S_IV;
        for i in 0..8 {
            let o = i * 4;
            h[i] ^= u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]]);
        }
        Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buf_len: 0,
            last_node,
        }
    }

    fn compress(&mut self, block: &[u8; 64], is_last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            let o = i * 4;
            m[i] = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if is_last {
            v[14] = !v[14];
            if self.last_node {
                v[15] = !v[15];
            }
        }

        #[inline]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }

        for s in &BLAKE2S_SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 64 {
                self.t += 64;
                let block = self.buf;
                self.compress(&block, false);
                self.buf_len = 0;
            }
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.t += self.buf_len as u64;
        for b in &mut self.buf[self.buf_len..] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, true);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        out
    }
}

/// Streaming BLAKE2sp-256 hasher (8 parallel BLAKE2s leaves + root).
pub struct Blake2spHasher {
    leaves: [Blake2sNode; 8],
    buf: [u8; 512], // 8 * 64 bytes
    buf_len: usize,
}

impl Default for Blake2spHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2spHasher {
    pub fn new() -> Self {
        Self {
            leaves: [
                Blake2sNode::new_tree(0, 0, false),
                Blake2sNode::new_tree(1, 0, false),
                Blake2sNode::new_tree(2, 0, false),
                Blake2sNode::new_tree(3, 0, false),
                Blake2sNode::new_tree(4, 0, false),
                Blake2sNode::new_tree(5, 0, false),
                Blake2sNode::new_tree(6, 0, false),
                Blake2sNode::new_tree(7, 0, true),
            ],
            buf: [0u8; 512],
            buf_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (512 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 512 {
                for i in 0..8 {
                    self.leaves[i].update(&self.buf[i * 64..(i + 1) * 64]);
                }
                self.buf_len = 0;
            }
        }
        while data.len() >= 512 {
            for i in 0..8 {
                self.leaves[i].update(&data[i * 64..(i + 1) * 64]);
            }
            data = &data[512..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let mut offset = 0;
        for i in 0..8 {
            if offset >= self.buf_len {
                break;
            }
            let end = (offset + 64).min(self.buf_len);
            self.leaves[i].update(&self.buf[offset..end]);
            offset = end;
        }
        let mut root = Blake2sNode::new_tree(0, 1, true);
        for leaf in self.leaves {
            let digest = leaf.finalize();
            root.update(&digest);
        }
        root.finalize()
    }
}

pub fn blake2sp_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2spHasher::new();
    hasher.update(data);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_poly1305_test_vector() {
        let key = hex::decode(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        )
        .unwrap();
        let key: [u8; 32] = key.try_into().unwrap();
        let msg = b"Cryptographic Forum Research Group";
        let tag = poly1305_mac(&key, msg);
        assert_eq!(hex::encode(tag), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    #[test]
    fn rfc8439_chacha20_poly1305_aead_test_vector() {
        let key: [u8; 32] = hex::decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = hex::decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();

        let sealed = chacha20_poly1305_seal(&key, &nonce, &aad, plaintext);
        assert_eq!(&sealed[..plaintext.len()], expected_ct.as_slice());
        assert_eq!(&sealed[plaintext.len()..], expected_tag.as_slice());

        let opened = chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(opened.as_slice(), plaintext);

        // Tampered tag must fail authentication
        let mut bad = sealed.clone();
        bad[sealed.len() - 1] ^= 0x01;
        assert_eq!(
            chacha20_poly1305_open(&key, &nonce, &aad, &bad),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn rfc7914_scrypt_test_vectors() {
        let cancel = AtomicBool::new(false);
        let dk1 = scrypt_derive(b"", b"", 16, 1, 1, 64, &cancel).unwrap();
        assert_eq!(
            hex::encode(&*dk1),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
             fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        let dk2 = scrypt_derive(b"password", b"NaCl", 1024, 8, 16, 64, &cancel).unwrap();
        assert_eq!(
            hex::encode(&*dk2),
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162\
             2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        );
    }

    #[test]
    fn blake2sp_empty_kat() {
        // Official BLAKE2sp("") 256-bit KAT vector
        assert_eq!(
            hex::encode(blake2sp_hash(b"")),
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
        );
    }
}
