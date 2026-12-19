//! Pure-Rust offline cryptographic primitives for desktop cryptocurrency wallet recovery.
//!
//! Includes:
//! - Pre-NIST Keccak-256 (`0x01` domain padding, Ethereum Keystore V3 MAC)
//! - Bounded RFC 7914 scrypt with cooperative cancellation
//! - Bounded PBKDF2-HMAC-SHA256 with cooperative cancellation
//! - Bitcoin Core SHA-512 `EVP_BytesToKey` with cooperative cancellation
//! - AES-128-CTR, AES-128-CBC/AES-256-CBC (PKCS#7), AES-256-GCM, HMAC-SHA256
//! - Pure-Rust secp256k1 compressed point validation & ECDH (Electrum BIE1)

use std::sync::atomic::{AtomicBool, Ordering};

use aes::{Aes128, Aes256};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use ctr::cipher::StreamCipher;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_SCRYPT_N: usize = 1 << 20;
pub const MAX_SCRYPT_R: usize = 16;
pub const MAX_SCRYPT_P: usize = 8;
pub const MAX_SCRYPT_MEMORY_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_SCRYPT_WORK: usize = 1 << 21;
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
pub const MAX_BITCOIN_ITERATIONS: u32 = 2_000_000;

type HmacSha256 = Hmac<Sha256>;
type Aes128Ctr = ctr::Ctr128BE<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidParameters,
    AuthenticationFailed,
    PaddingError,
    InvalidCurvePoint,
    InvalidScalar,
    Cancelled,
}

impl CryptoError {
    pub fn safe_summary(self) -> &'static str {
        match self {
            Self::InvalidParameters => "cryptographic parameters are invalid or exceed safety bounds",
            Self::AuthenticationFailed => "cryptographic authentication check failed",
            Self::PaddingError => "block cipher decryption or padding verification failed",
            Self::InvalidCurvePoint => "invalid secp256k1 public key point",
            Self::InvalidScalar => "invalid secp256k1 scalar key",
            Self::Cancelled => "cryptographic operation cancelled",
        }
    }
}

/// Constant-time byte slice equality check.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Double SHA-256: `SHA256(SHA256(data))`.
pub fn sha256d(data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut first = Sha256::digest(data);
    let second = Sha256::digest(first);
    first.zeroize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&second);
    out
}

/// HMAC-SHA256 returning a zeroizing 32-byte tag.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    out
}

/// Constant-time HMAC-SHA256 verification.
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected: &[u8; 32]) -> bool {
    let computed = hmac_sha256(key, data);
    ct_eq(&*computed, expected)
}

// ---------------------------------------------------------------------------
// Pure-Rust Keccak-256 (Pre-NIST Ethereum domain padding 0x01)
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const KECCAK256_RATE: usize = 136;

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }

        // Rho + Pi
        let mut current = state[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let temp = state[j];
            state[j] = current.rotate_left(KECCAK_RHO[i]);
            current = temp;
        }

        // Chi
        for y in 0..5 {
            let row = y * 5;
            let t = [
                state[row],
                state[row + 1],
                state[row + 2],
                state[row + 3],
                state[row + 4],
            ];
            for x in 0..5 {
                state[row + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}

/// Streaming pure-Rust Keccak-256 (original Keccak `0x01` padding, NOT FIPS 202 `0x06`).
pub struct Keccak256 {
    state: [u64; 25],
    block: [u8; KECCAK256_RATE],
    pos: usize,
}

impl Default for Keccak256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Keccak256 {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
        self.pos = 0;
    }
}

impl Keccak256 {
    pub fn new() -> Self {
        Self {
            state: [0u64; 25],
            block: [0u8; KECCAK256_RATE],
            pos: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            let take = (KECCAK256_RATE - self.pos).min(input.len());
            self.block[self.pos..self.pos + take].copy_from_slice(&input[..take]);
            self.pos += take;
            input = &input[take..];
            if self.pos == KECCAK256_RATE {
                self.absorb_block();
                self.pos = 0;
            }
        }
    }

    fn absorb_block(&mut self) {
        for (i, chunk) in self.block.chunks_exact(8).enumerate() {
            self.state[i] ^= u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
        }
        keccak_f1600(&mut self.state);
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.block[self.pos..].fill(0);
        self.block[self.pos] ^= 0x01;
        self.block[KECCAK256_RATE - 1] ^= 0x80;
        self.absorb_block();

        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
        out
    }
}

/// Compute pre-NIST Keccak-256 digest of `data`.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize()
}

/// Compute pre-NIST Keccak-256 digest of `a || b`.
pub fn keccak256_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(a);
    h.update(b);
    h.finalize()
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 7914 scrypt (bounded, zeroized, cancellable)
// ---------------------------------------------------------------------------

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

/// Validate scrypt parameters against DoS and memory bounds.
pub fn validate_scrypt_params(n: usize, r: usize, p: usize) -> Result<(), CryptoError> {
    if n < 2 || !n.is_power_of_two() || n > MAX_SCRYPT_N {
        return Err(CryptoError::InvalidParameters);
    }
    if r == 0 || r > MAX_SCRYPT_R || p == 0 || p > MAX_SCRYPT_P {
        return Err(CryptoError::InvalidParameters);
    }
    let nr = n.checked_mul(r).ok_or(CryptoError::InvalidParameters)?;
    let work = nr.checked_mul(p).ok_or(CryptoError::InvalidParameters)?;
    if work > MAX_SCRYPT_WORK {
        return Err(CryptoError::InvalidParameters);
    }
    let mem = nr.checked_mul(128).ok_or(CryptoError::InvalidParameters)?;
    if mem > MAX_SCRYPT_MEMORY_BYTES {
        return Err(CryptoError::InvalidParameters);
    }
    Ok(())
}

/// Pure-Rust RFC 7914 scrypt key derivation with memory bounds, zeroization, and cancellation.
pub fn scrypt(
    password: &[u8],
    salt: &[u8],
    n: usize,
    r: usize,
    p: usize,
    output: &mut [u8],
    cancelled: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    validate_scrypt_params(n, r, p)?;
    if output.is_empty() || output.len() > 1024 {
        return Err(CryptoError::InvalidParameters);
    }
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(CryptoError::Cancelled);
    }

    let block_size = 128usize
        .checked_mul(r)
        .ok_or(CryptoError::InvalidParameters)?;
    let total_b = block_size
        .checked_mul(p)
        .ok_or(CryptoError::InvalidParameters)?;

    let mut b = Zeroizing::new(vec![0u8; total_b]);
    pbkdf2_hmac::<Sha256>(password, salt, 1, &mut b);

    for chunk in b.chunks_exact_mut(block_size) {
        scrypt_romix(chunk, n, r, cancelled)?;
    }

    pbkdf2_hmac::<Sha256>(password, &b, 1, output);
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounded PBKDF2-HMAC-SHA256 & Bitcoin Core EVP_BytesToKey (SHA-512)
// ---------------------------------------------------------------------------

/// Bounded PBKDF2-HMAC-SHA256 with cooperative cancellation.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
    cancelled: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    if iterations == 0
        || iterations > MAX_PBKDF2_ITERATIONS
        || output.is_empty()
        || output.len() > 1024
    {
        return Err(CryptoError::InvalidParameters);
    }
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(CryptoError::Cancelled);
    }

    let base_mac = <HmacSha256 as Mac>::new_from_slice(password)
        .map_err(|_| CryptoError::InvalidParameters)?;

    for (block_idx, out_chunk) in output.chunks_mut(32).enumerate() {
        let block_num = (block_idx as u32)
            .checked_add(1)
            .ok_or(CryptoError::InvalidParameters)?;

        let mut mac = base_mac.clone();
        mac.update(salt);
        mac.update(&block_num.to_be_bytes());
        let mut u = Zeroizing::new([0u8; 32]);
        u.copy_from_slice(&mac.finalize().into_bytes());
        let mut t = Zeroizing::new(*u);

        for iter in 1..iterations {
            if iter & 0x3fff == 0 && cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Err(CryptoError::Cancelled);
            }
            let mut m = base_mac.clone();
            m.update(&*u);
            u.copy_from_slice(&m.finalize().into_bytes());
            for (tb, ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= *ub;
            }
        }

        out_chunk.copy_from_slice(&t[..out_chunk.len()]);
    }
    Ok(())
}

/// Bitcoin Core `BytesToKeySHA512AES`:
/// `buf = SHA512(password || salt)`, then `buf = SHA512(buf)` repeated `iterations - 1` times.
/// Returns `(key[32], iv[16])`.
pub fn evp_bytes_to_key_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    cancelled: Option<&AtomicBool>,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 16]>), CryptoError> {
    if iterations == 0 || iterations > MAX_BITCOIN_ITERATIONS || salt.is_empty() || salt.len() > 64
    {
        return Err(CryptoError::InvalidParameters);
    }
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(CryptoError::Cancelled);
    }

    let mut hasher = Sha512::new();
    hasher.update(password);
    hasher.update(salt);
    let mut buf = Zeroizing::new([0u8; 64]);
    buf.copy_from_slice(&hasher.finalize());

    for iter in 1..iterations {
        if iter & 0x3fff == 0 && cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(CryptoError::Cancelled);
        }
        let digest = Sha512::digest(&*buf);
        buf.copy_from_slice(&digest);
    }

    let mut key = Zeroizing::new([0u8; 32]);
    let mut iv = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&buf[0..32]);
    iv.copy_from_slice(&buf[32..48]);
    Ok((key, iv))
}

// ---------------------------------------------------------------------------
// Symmetric AES Modes
// ---------------------------------------------------------------------------

/// AES-128-CTR (big-endian 128-bit counter, standard Web3 Secret Storage V3).
pub fn aes_128_ctr_apply(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(data.to_vec());
    let mut cipher = Aes128Ctr::new(key.into(), iv.into());
    cipher.apply_keystream(&mut out);
    out
}

/// AES-128-CBC decrypt with strict PKCS#7 unpadding.
pub fn aes_128_cbc_decrypt_pkcs7(
    key: &[u8; 16],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(CryptoError::PaddingError);
    }
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let pt_len = Aes128CbcDec::new(key.into(), iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::PaddingError)?
        .len();
    buf.truncate(pt_len);
    Ok(buf)
}

/// AES-256-CBC decrypt with strict PKCS#7 unpadding.
pub fn aes_256_cbc_decrypt_pkcs7(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(CryptoError::PaddingError);
    }
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let pt_len = Aes256CbcDec::new(key.into(), iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::PaddingError)?
        .len();
    buf.truncate(pt_len);
    Ok(buf)
}

/// AES-256-GCM authenticated decryption with separate 16-byte tag and no AAD.
pub fn aes_256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
    let mut combined = Zeroizing::new(Vec::with_capacity(ciphertext.len() + 16));
    combined.extend_from_slice(ciphertext);
    combined.extend_from_slice(tag);
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), combined.as_slice())
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}

// ---------------------------------------------------------------------------
// Pure-Rust secp256k1 Field & Elliptic Curve Operations (for Electrum BIE1)
// ---------------------------------------------------------------------------

/// secp256k1 prime `p = 2^256 - 2^32 - 977` (little-endian 64-bit limbs).
const SECP_P: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// secp256k1 group order `n` (little-endian 64-bit limbs).
const SECP_N: [u64; 4] = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// `2^256 - p = 2^32 + 977`.
const SECP_C: u128 = 0x1_0000_03D1;

/// secp256k1 generator point Gx (little-endian limbs).
const SECP_GX: [u64; 4] = [
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
];

/// secp256k1 generator point Gy (little-endian limbs).
const SECP_GY: [u64; 4] = [
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
];

/// `(p + 1) / 4` for square root modulo `p`.
const SECP_SQRT_EXP: [u64; 4] = [
    0xFFFF_FFFF_BFFF_FF0C,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x3FFF_FFFF_FFFF_FFFF,
];

/// `p - 2` for Fermat inversion modulo `p`.
const SECP_INV_EXP: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2D,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 4]);

impl Zeroize for Fe {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

fn limbs_from_be(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
    ]
}

fn limbs_to_be(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

fn limbs_gte(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
    }
    true
}

fn limbs_is_zero(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

fn sub_limbs_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let av = a[i] as u128;
        let bv = (b[i] as u128) + borrow;
        if av >= bv {
            out[i] = (av - bv) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + av - bv) as u64;
            borrow = 1;
        }
    }
    (out, borrow != 0)
}

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_be_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = limbs_from_be(bytes);
        if limbs_gte(&limbs, &SECP_P) {
            return None;
        }
        Some(Self(limbs))
    }

    fn to_be_bytes(self) -> [u8; 32] {
        limbs_to_be(&self.0)
    }

    fn is_zero(self) -> bool {
        limbs_is_zero(&self.0)
    }

    fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }

    fn reduce_once(limbs: [u64; 4]) -> Self {
        if limbs_gte(&limbs, &SECP_P) {
            let (sub, _) = sub_limbs_raw(&limbs, &SECP_P);
            Self(sub)
        } else {
            Self(limbs)
        }
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 {
            let mut c = SECP_C;
            for limb in &mut out {
                let sum = (*limb as u128) + c;
                *limb = sum as u64;
                c = sum >> 64;
            }
        }
        Self::reduce_once(out)
    }

    fn sub(self, rhs: Self) -> Self {
        let (diff, borrow) = sub_limbs_raw(&self.0, &rhs.0);
        if borrow {
            let mut out = [0u64; 4];
            let mut carry = 0u128;
            for i in 0..4 {
                let sum = (diff[i] as u128) + (SECP_P[i] as u128) + carry;
                out[i] = sum as u64;
                carry = sum >> 64;
            }
            Self(out)
        } else {
            Self(diff)
        }
    }

    fn neg(self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            let (diff, _) = sub_limbs_raw(&SECP_P, &self.0);
            Self(diff)
        }
    }

    fn mul(self, rhs: Self) -> Self {
        let mut wide = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let prod = (self.0[i] as u128) * (rhs.0[j] as u128)
                    + (wide[i + j] as u128)
                    + carry;
                wide[i + j] = prod as u64;
                carry = prod >> 64;
            }
            wide[i + 4] = carry as u64;
        }

        // First reduction: lower + upper * SECP_C
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let acc = (wide[i] as u128) + (wide[i + 4] as u128) * SECP_C + carry;
            r[i] = acc as u64;
            carry = acc >> 64;
        }

        // Second reduction: r + carry * SECP_C (carry <= SECP_C + 1 < 2^33)
        let mut c2 = carry * SECP_C;
        for limb in &mut r {
            let acc = (*limb as u128) + (c2 & 0xFFFF_FFFF_FFFF_FFFF);
            *limb = acc as u64;
            c2 = (c2 >> 64) + (acc >> 64);
        }
        if c2 != 0 {
            let mut c3 = c2 * SECP_C;
            for limb in &mut r {
                let acc = (*limb as u128) + c3;
                *limb = acc as u64;
                c3 = acc >> 64;
            }
        }
        Self::reduce_once(r)
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn pow(self, exp: &[u64; 4]) -> Self {
        let mut result = Self::ONE;
        let mut base = self;
        for &limb in exp {
            for bit in 0..64 {
                if ((limb >> bit) & 1) == 1 {
                    result = result.mul(base);
                }
                base = base.square();
            }
        }
        result
    }

    fn invert(self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }
        Some(self.pow(&SECP_INV_EXP))
    }

    fn sqrt(self) -> Option<Self> {
        let root = self.pow(&SECP_SQRT_EXP);
        if root.square() == self {
            Some(root)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl Zeroize for JacobianPoint {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ZERO,
    };

    fn from_affine(x: Fe, y: Fe) -> Self {
        Self { x, y, z: Fe::ONE }
    }

    fn is_infinity(self) -> bool {
        self.z.is_zero()
    }

    fn double(self) -> Self {
        if self.is_infinity() || self.y.is_zero() {
            return Self::INFINITY;
        }
        // Standard a=0 Jacobian doubling formula
        let x1 = self.x;
        let y1 = self.y;
        let z1 = self.z;

        let y1_sq = y1.square();
        let x1_sq = x1.square();
        let m = x1_sq.add(x1_sq).add(x1_sq); // 3 * X1^2
        let two_x1_y1sq = x1.mul(y1_sq);
        let s = two_x1_y1sq.add(two_x1_y1sq);
        let s = s.add(s); // 4 * X1 * Y1^2

        let x3 = m.square().sub(s.add(s));
        let y1_4 = y1_sq.square();
        let y1_4_2 = y1_4.add(y1_4);
        let y1_4_4 = y1_4_2.add(y1_4_2);
        let y1_4_8 = y1_4_4.add(y1_4_4);
        let y3 = m.mul(s.sub(x3)).sub(y1_4_8);
        let z3 = y1.mul(z1);
        let z3 = z3.add(z3);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(self, rhs: Self) -> Self {
        if self.is_infinity() {
            return rhs;
        }
        if rhs.is_infinity() {
            return self;
        }

        let z1_sq = self.z.square();
        let z2_sq = rhs.z.square();
        let u1 = self.x.mul(z2_sq);
        let u2 = rhs.x.mul(z1_sq);
        let s1 = self.y.mul(rhs.z).mul(z2_sq);
        let s2 = rhs.y.mul(self.z).mul(z1_sq);

        let h = u2.sub(u1);
        let r = s2.sub(s1);
        if h.is_zero() {
            if r.is_zero() {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }

        let h2 = h.square();
        let h3 = h2.mul(h);
        let u1_h2 = u1.mul(h2);
        let x3 = r.square().sub(h3).sub(u1_h2.add(u1_h2));
        let y3 = r.mul(u1_h2.sub(x3)).sub(s1.mul(h3));
        let z3 = h.mul(self.z).mul(rhs.z);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn to_compressed(self) -> Result<Zeroizing<[u8; 33]>, CryptoError> {
        let z_inv = self.z.invert().ok_or(CryptoError::InvalidCurvePoint)?;
        let z_inv2 = z_inv.square();
        let z_inv3 = z_inv2.mul(z_inv);
        let x = self.x.mul(z_inv2);
        let y = self.y.mul(z_inv3);

        let mut out = Zeroizing::new([0u8; 33]);
        out[0] = if y.is_odd() { 0x03 } else { 0x02 };
        out[1..33].copy_from_slice(&x.to_be_bytes());
        Ok(out)
    }

    fn scalar_mul(self, scalar: &[u8; 32]) -> Result<Self, CryptoError> {
        let limbs = limbs_from_be(scalar);
        if limbs_is_zero(&limbs) || limbs_gte(&limbs, &SECP_N) {
            return Err(CryptoError::InvalidScalar);
        }
        let mut acc = Self::INFINITY;
        for &byte in scalar {
            for bit in (0..8).rev() {
                acc = acc.double();
                if ((byte >> bit) & 1) == 1 {
                    acc = acc.add(self);
                }
            }
        }
        Ok(acc)
    }
}

fn decompress_secp256k1_point(compressed: &[u8; 33]) -> Result<JacobianPoint, CryptoError> {
    let prefix = compressed[0];
    if prefix != 0x02 && prefix != 0x03 {
        return Err(CryptoError::InvalidCurvePoint);
    }
    let mut x_bytes = [0u8; 32];
    x_bytes.copy_from_slice(&compressed[1..33]);
    let x = Fe::from_be_bytes(&x_bytes).ok_or(CryptoError::InvalidCurvePoint)?;
    // y^2 = x^3 + 7 (mod p)
    let x3 = x.square().mul(x);
    let seven = Fe([7, 0, 0, 0]);
    let rhs = x3.add(seven);
    let mut y = rhs.sqrt().ok_or(CryptoError::InvalidCurvePoint)?;
    let want_odd = prefix == 0x03;
    if y.is_odd() != want_odd {
        y = y.neg();
    }
    Ok(JacobianPoint::from_affine(x, y))
}

/// Verify that `compressed` is a valid on-curve compressed secp256k1 point.
pub fn validate_secp256k1_pubkey(compressed: &[u8; 33]) -> bool {
    decompress_secp256k1_point(compressed).is_ok()
}

/// Compute compressed secp256k1 ECDH shared point `privkey * pubkey`.
pub fn secp256k1_ecdh_compressed(
    privkey: &[u8; 32],
    compressed_pubkey: &[u8; 33],
) -> Result<Zeroizing<[u8; 33]>, CryptoError> {
    let point = decompress_secp256k1_point(compressed_pubkey)?;
    let mut shared = point.scalar_mul(privkey)?;
    let res = shared.to_compressed();
    shared.zeroize();
    res
}

/// Compute compressed secp256k1 public key `privkey * G`.
pub fn secp256k1_pubkey_from_privkey(privkey: &[u8; 32]) -> Result<Zeroizing<[u8; 33]>, CryptoError> {
    let g = JacobianPoint::from_affine(Fe(SECP_GX), Fe(SECP_GY));
    let mut pub_pt = g.scalar_mul(privkey)?;
    let res = pub_pt.to_compressed();
    pub_pt.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak256_matches_official_ethereum_vectors() {
        // Pre-NIST Keccak-256 empty string (0x01 padding, NOT SHA3-256)
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex::encode(keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        // Exact rate boundary tests (135, 136, 137 bytes)
        let b136 = vec![b'a'; 136];
        assert_eq!(keccak256(&b136), keccak256_two(&b136[..60], &b136[60..]));
        let b135 = vec![b'x'; 135];
        assert_eq!(keccak256(&b135), keccak256_two(&b135[..134], &b135[134..]));
    }

    #[test]
    fn scrypt_matches_rfc7914_vectors() {
        let mut out = [0u8; 64];
        scrypt(b"", b"", 16, 1, 1, &mut out, None).unwrap();
        assert_eq!(
            hex::encode(out),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
             fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        let mut out2 = [0u8; 64];
        scrypt(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, &mut out2, None).unwrap();
        assert_eq!(
            hex::encode(out2),
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2\
             d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        );
    }

    #[test]
    fn scrypt_rejects_excessive_params_and_respects_cancel() {
        let mut out = [0u8; 32];
        assert_eq!(
            scrypt(b"pw", b"salt", 1024, 8, 16, &mut out, None),
            Err(CryptoError::InvalidParameters)
        );
        assert_eq!(
            scrypt(b"pw", b"salt", 1 << 21, 1, 1, &mut out, None),
            Err(CryptoError::InvalidParameters)
        );
        let cancel = AtomicBool::new(true);
        assert_eq!(
            scrypt(b"pw", b"salt", 16, 1, 1, &mut out, Some(&cancel)),
            Err(CryptoError::Cancelled)
        );
    }

    #[test]
    fn pbkdf2_matches_rfc6070_sha256_vector() {
        let mut out = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut out, None).unwrap();
        assert_eq!(
            hex::encode(out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut out, None).unwrap();
        assert_eq!(
            hex::encode(out),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn secp256k1_generator_and_ecdh_symmetry() {
        let mut k1 = [0u8; 32];
        k1[31] = 1;
        let pub1 = secp256k1_pubkey_from_privkey(&k1).unwrap();
        assert_eq!(
            hex::encode(&*pub1),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );

        let mut k2 = [0u8; 32];
        k2[31] = 2;
        let pub2 = secp256k1_pubkey_from_privkey(&k2).unwrap();
        assert_eq!(
            hex::encode(&*pub2),
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
        );

        let a = *sha256d(b"alice-secret");
        let b = *sha256d(b"bob-secret");
        let pub_a = secp256k1_pubkey_from_privkey(&a).unwrap();
        let pub_b = secp256k1_pubkey_from_privkey(&b).unwrap();
        let s1 = secp256k1_ecdh_compressed(&a, &pub_b).unwrap();
        let s2 = secp256k1_ecdh_compressed(&b, &pub_a).unwrap();
        assert_eq!(&*s1, &*s2);
    }
}
