//! Pure-Rust RFC 7748 X25519 and FileZilla Client password decoding/decryption.
//!
//! Supports:
//! - Plaintext (`encoding="plain"` or absent)
//! - Base64 (`encoding="base64"`)
//! - Master-password encrypted (`encoding="crypt"`):
//!   PBKDF2-HMAC-SHA256 (100,000 iterations) -> clamped X25519 private scalar ->
//!   Curve25519 ECDH shared secret -> SHA-256 key/nonce derivation -> AES-256-GCM.

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const X25519_KEY_LEN: usize = 32;
pub const FILEZILLA_SALT_LEN: usize = 32;
pub const FILEZILLA_PBKDF2_ITERATIONS: u32 = 100_000;
pub const GCM_NONCE_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;

pub const MAX_PASSWORD_PLAINTEXT_BYTES: usize = 4096;
pub const MAX_PASSWORD_ENCODED_BYTES: usize = 16_384;
const MAX_MASTER_KEY_CACHE_ENTRIES: usize = 64;

pub const METHOD_PLAINTEXT: &str = "plaintext";
pub const METHOD_BASE64: &str = "filezilla_base64";
pub const METHOD_CRYPT: &str = "filezilla_x25519_aes256_gcm";

pub const X25519_BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidBase64,
    InvalidFormat,
    InvalidKeyLength,
    InvalidCiphertextLength,
    WeakSharedSecret,
    AuthenticationFailed,
    InvalidSecretEncoding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublicKey {
    pub recipient_pub: [u8; X25519_KEY_LEN],
    pub master_salt: Option<[u8; FILEZILLA_SALT_LEN]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCryptPayload {
    pub ephemeral_pub: [u8; X25519_KEY_LEN],
    pub ephemeral_salt: [u8; FILEZILLA_SALT_LEN],
    pub ciphertext_and_tag: Vec<u8>,
}

#[derive(Default)]
pub struct MasterKeyCache {
    entries: HashMap<[u8; 32], (Zeroizing<[u8; X25519_KEY_LEN]>, [u8; X25519_KEY_LEN])>,
}

impl MasterKeyCache {
    pub fn get_or_derive(
        &mut self,
        master_password: &str,
        salt: &[u8; FILEZILLA_SALT_LEN],
    ) -> (&[u8; X25519_KEY_LEN], [u8; X25519_KEY_LEN]) {
        let mut hasher = Sha256::new();
        hasher.update(salt);
        hasher.update((master_password.len() as u64).to_le_bytes());
        hasher.update(master_password.as_bytes());
        let cache_key: [u8; 32] = hasher.finalize().into();

        if !self.entries.contains_key(&cache_key) {
            if self.entries.len() >= MAX_MASTER_KEY_CACHE_ENTRIES {
                self.entries.clear();
            }
            let derived = derive_master_keypair(master_password, salt);
            self.entries.insert(cache_key, derived);
        }
        let (priv_key, pub_key) = self
            .entries
            .get(&cache_key)
            .expect("inserted entry must exist");
        (&**priv_key, *pub_key)
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 7748 Curve25519 (X25519) Montgomery ladder (radix 2^51)
// ---------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;
const MASK51_128: u128 = (1u128 << 51) - 1;
type Fe = [u64; 5];

#[inline]
const fn fe_zero() -> Fe {
    [0, 0, 0, 0, 0]
}

#[inline]
const fn fe_one() -> Fe {
    [1, 0, 0, 0, 0]
}

#[inline]
fn fe_carry(mut h: Fe) -> Fe {
    let c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;
    let c = h[1] >> 51;
    h[1] &= MASK51;
    h[2] += c;
    let c = h[2] >> 51;
    h[2] &= MASK51;
    h[3] += c;
    let c = h[3] >> 51;
    h[3] &= MASK51;
    h[4] += c;
    let c = h[4] >> 51;
    h[4] &= MASK51;
    h[0] += c * 19;
    let c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;
    h
}

#[inline]
fn fe_add(a: Fe, b: Fe) -> Fe {
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

#[inline]
fn fe_sub(a: Fe, b: Fe) -> Fe {
    // Add 4*p so subtraction never underflows even for unreduced sums (< 2^53).
    const P0_X4: u64 = ((1u64 << 51) - 19) * 4;
    const PI_X4: u64 = ((1u64 << 51) - 1) * 4;
    fe_carry([
        (a[0] + P0_X4) - b[0],
        (a[1] + PI_X4) - b[1],
        (a[2] + PI_X4) - b[2],
        (a[3] + PI_X4) - b[3],
        (a[4] + PI_X4) - b[4],
    ])
}

fn fe_mul(a: Fe, b: Fe) -> Fe {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;

    let b0 = b[0] as u128;
    let b1 = b[1] as u128;
    let b2 = b[2] as u128;
    let b3 = b[3] as u128;
    let b4 = b[4] as u128;

    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;

    let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mut h0 = t0 & MASK51_128;
    t1 += t0 >> 51;
    let h1 = (t1 & MASK51_128) as u64;
    t2 += t1 >> 51;
    let h2 = (t2 & MASK51_128) as u64;
    t3 += t2 >> 51;
    let h3 = (t3 & MASK51_128) as u64;
    t4 += t3 >> 51;
    let h4 = (t4 & MASK51_128) as u64;

    h0 += (t4 >> 51) * 19;
    let h1 = h1 + ((h0 >> 51) as u64);
    let h0 = (h0 & MASK51_128) as u64;

    [h0, h1, h2, h3, h4]
}

#[inline]
fn fe_sq(a: Fe) -> Fe {
    fe_mul(a, a)
}

#[inline]
fn fe_mul_a24(a: Fe) -> Fe {
    const A24: u128 = 121_665;
    let t0 = (a[0] as u128) * A24;
    let t1 = (a[1] as u128) * A24 + (t0 >> 51);
    let t2 = (a[2] as u128) * A24 + (t1 >> 51);
    let t3 = (a[3] as u128) * A24 + (t2 >> 51);
    let t4 = (a[4] as u128) * A24 + (t3 >> 51);

    let h0 = (t0 & MASK51_128) + (t4 >> 51) * 19;
    let h1 = ((t1 & MASK51_128) as u64) + ((h0 >> 51) as u64);
    [
        (h0 & MASK51_128) as u64,
        h1,
        (t2 & MASK51_128) as u64,
        (t3 & MASK51_128) as u64,
        (t4 & MASK51_128) as u64,
    ]
}

fn fe_inv(z: Fe) -> Fe {
    // Compute z^(p - 2) mod p where p - 2 = 2^255 - 21 (public constant).
    const EXP: [u8; 32] = {
        let mut e = [0xffu8; 32];
        e[0] = 0xeb; // 256 - 21 = 235 = 0xeb
        e[31] = 0x7f;
        e
    };
    let mut res = fe_one();
    for bit in (0..255).rev() {
        res = fe_sq(res);
        if ((EXP[bit >> 3] >> (bit & 7)) & 1) == 1 {
            res = fe_mul(res, z);
        }
    }
    res
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    let w0 = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let w1 = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let w2 = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    // RFC 7748 §5: mask the most significant bit of the final byte.
    let w3 = u64::from_le_bytes(bytes[24..32].try_into().unwrap()) & ((1u64 << 63) - 1);

    [
        w0 & MASK51,
        ((w0 >> 51) | (w1 << 13)) & MASK51,
        ((w1 >> 38) | (w2 << 26)) & MASK51,
        ((w2 >> 25) | (w3 << 39)) & MASK51,
        (w3 >> 12) & MASK51,
    ]
}

fn fe_to_bytes(h: Fe) -> [u8; 32] {
    let mut h = fe_carry(fe_carry(h));

    // Constant-time canonical reduction mod (2^255 - 19):
    // q = 1 iff h >= 2^255 - 19.
    let mut q = (h[0] + 19) >> 51;
    q = (h[1] + q) >> 51;
    q = (h[2] + q) >> 51;
    q = (h[3] + q) >> 51;
    q = (h[4] + q) >> 51;

    h[0] += 19 * q;
    let c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;
    let c = h[1] >> 51;
    h[1] &= MASK51;
    h[2] += c;
    let c = h[2] >> 51;
    h[2] &= MASK51;
    h[3] += c;
    let c = h[3] >> 51;
    h[3] &= MASK51;
    h[4] = (h[4] + c) & MASK51;

    let w0 = h[0] | (h[1] << 51);
    let w1 = (h[1] >> 13) | (h[2] << 38);
    let w2 = (h[2] >> 26) | (h[3] << 25);
    let w3 = (h[3] >> 39) | (h[4] << 12);

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

#[inline]
fn cswap(swap: u64, x: &mut Fe, y: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..5 {
        let diff = mask & (x[i] ^ y[i]);
        x[i] ^= diff;
        y[i] ^= diff;
    }
}

/// RFC 7748 §5 scalar clamping for Curve25519 private keys.
#[inline]
pub fn clamp_scalar(mut scalar: [u8; 32]) -> [u8; 32] {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    scalar
}

/// RFC 7748 §5 X25519 scalar multiplication on Curve25519.
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let k = Zeroizing::new(clamp_scalar(*scalar));
    let x_1 = fe_from_bytes(u_coord);

    let mut x_2 = fe_one();
    let mut z_2 = fe_zero();
    let mut x_3 = x_1;
    let mut z_3 = fe_one();
    let mut swap: u64 = 0;

    for t in (0..255).rev() {
        let k_t = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= k_t;
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = fe_add(x_2, z_2);
        let aa = fe_sq(a);
        let b = fe_sub(x_2, z_2);
        let bb = fe_sq(b);
        let e = fe_sub(aa, bb);
        let c = fe_add(x_3, z_3);
        let d = fe_sub(x_3, z_3);
        let da = fe_mul(d, a);
        let cb = fe_mul(c, b);

        x_3 = fe_sq(fe_add(da, cb));
        z_3 = fe_mul(x_1, fe_sq(fe_sub(da, cb)));
        x_2 = fe_mul(aa, bb);
        z_2 = fe_mul(e, fe_add(aa, fe_mul_a24(e)));
    }

    cswap(swap, &mut x_2, &mut x_3);
    cswap(swap, &mut z_2, &mut z_3);

    fe_to_bytes(fe_mul(x_2, fe_inv(z_2)))
}

#[inline]
pub fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    x25519(scalar, &X25519_BASEPOINT)
}

#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[inline]
fn is_all_zero_32(a: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &byte in a {
        acc |= byte;
    }
    acc == 0
}

// ---------------------------------------------------------------------------
// FileZilla password decoding & master-password X25519 + AES-256-GCM recovery
// ---------------------------------------------------------------------------

fn decode_b64_token(token: &str, max_bytes: usize) -> Result<Vec<u8>, CryptoError> {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        return Err(CryptoError::InvalidBase64);
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        let compact: String = trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if compact.is_empty() || compact.len() > max_bytes {
            return Err(CryptoError::InvalidBase64);
        }
        BASE64_STANDARD
            .decode(compact.as_bytes())
            .map_err(|_| CryptoError::InvalidBase64)
    } else {
        BASE64_STANDARD
            .decode(trimmed.as_bytes())
            .map_err(|_| CryptoError::InvalidBase64)
    }
}

pub fn decode_password_utf8(plaintext: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, CryptoError> {
    if plaintext.len() > MAX_PASSWORD_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidSecretEncoding);
    }
    let text = std::str::from_utf8(&plaintext).map_err(|_| CryptoError::InvalidSecretEncoding)?;
    if text.contains('\0') {
        return Err(CryptoError::InvalidSecretEncoding);
    }
    Ok(Zeroizing::new(text.to_owned()))
}

pub fn validate_plaintext_password(raw: &str) -> Result<Zeroizing<String>, CryptoError> {
    if raw.len() > MAX_PASSWORD_PLAINTEXT_BYTES || raw.contains('\0') {
        return Err(CryptoError::InvalidSecretEncoding);
    }
    Ok(Zeroizing::new(raw.to_owned()))
}

pub fn decode_base64_password(b64_value: &str) -> Result<Zeroizing<String>, CryptoError> {
    let raw = Zeroizing::new(decode_b64_token(b64_value, MAX_PASSWORD_ENCODED_BYTES)?);
    decode_password_utf8(raw)
}

/// Parses a FileZilla `pubkey` attribute or `Master password encryptor` setting.
///
/// Accepts:
/// - `<b64_32B_pubkey> <b64_32B_salt>` (two whitespace-delimited base64 tokens)
/// - `<b64_64B_pubkey_and_salt>` (single base64 token encoding `pubkey || salt`)
/// - `<b64_32B_pubkey>` (single base64 token encoding `pubkey` only)
pub fn parse_pubkey(raw: &str) -> Result<ParsedPublicKey, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(CryptoError::InvalidFormat);
    }
    let tokens: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    match tokens.as_slice() {
        [single] => {
            let bytes = decode_b64_token(single, 512)?;
            match bytes.len() {
                32 => Ok(ParsedPublicKey {
                    recipient_pub: bytes.try_into().map_err(|_| CryptoError::InvalidKeyLength)?,
                    master_salt: None,
                }),
                64 => Ok(ParsedPublicKey {
                    recipient_pub: bytes[..32]
                        .try_into()
                        .map_err(|_| CryptoError::InvalidKeyLength)?,
                    master_salt: Some(
                        bytes[32..64]
                            .try_into()
                            .map_err(|_| CryptoError::InvalidKeyLength)?,
                    ),
                }),
                _ => Err(CryptoError::InvalidKeyLength),
            }
        }
        [pub_tok, salt_tok] => {
            let pub_bytes = decode_b64_token(pub_tok, 256)?;
            let salt_bytes = decode_b64_token(salt_tok, 256)?;
            if pub_bytes.len() != X25519_KEY_LEN || salt_bytes.len() != FILEZILLA_SALT_LEN {
                return Err(CryptoError::InvalidKeyLength);
            }
            Ok(ParsedPublicKey {
                recipient_pub: pub_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
                master_salt: Some(
                    salt_bytes
                        .try_into()
                        .map_err(|_| CryptoError::InvalidKeyLength)?,
                ),
            })
        }
        _ => Err(CryptoError::InvalidFormat),
    }
}

/// Parses a FileZilla `<Pass encoding="crypt">` body.
///
/// Accepts:
/// - `<b64_ephemeral_pub_32B> <b64_salt_32B> <b64_ct_and_tag>` (3 space-delimited tokens)
/// - `<b64_blob>` where `blob = [ephemeral_pub: 32B][salt: 32B][ciphertext][tag: 16B]`
pub fn parse_crypt_payload(raw: &str) -> Result<ParsedCryptPayload, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PASSWORD_ENCODED_BYTES {
        return Err(CryptoError::InvalidFormat);
    }
    let tokens: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    match tokens.as_slice() {
        [eph_tok, salt_tok, ct_tok] => {
            let eph_bytes = decode_b64_token(eph_tok, 256)?;
            let salt_bytes = decode_b64_token(salt_tok, 256)?;
            let ct_bytes = decode_b64_token(ct_tok, MAX_PASSWORD_ENCODED_BYTES)?;
            if eph_bytes.len() != X25519_KEY_LEN || salt_bytes.len() != FILEZILLA_SALT_LEN {
                return Err(CryptoError::InvalidKeyLength);
            }
            if ct_bytes.len() < GCM_TAG_LEN {
                return Err(CryptoError::InvalidCiphertextLength);
            }
            Ok(ParsedCryptPayload {
                ephemeral_pub: eph_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
                ephemeral_salt: salt_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
                ciphertext_and_tag: ct_bytes,
            })
        }
        [single] => {
            let blob = decode_b64_token(single, MAX_PASSWORD_ENCODED_BYTES)?;
            if blob.len() < X25519_KEY_LEN + FILEZILLA_SALT_LEN + GCM_TAG_LEN {
                return Err(CryptoError::InvalidCiphertextLength);
            }
            Ok(ParsedCryptPayload {
                ephemeral_pub: blob[..32]
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
                ephemeral_salt: blob[32..64]
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
                ciphertext_and_tag: blob[64..].to_vec(),
            })
        }
        _ => Err(CryptoError::InvalidFormat),
    }
}

/// Derives FileZilla's master X25519 keypair from `master_password` and 32-byte `salt`
/// using `PBKDF2-HMAC-SHA256(master_password, salt, 100_000)` + RFC 7748 scalar clamping.
pub fn derive_master_keypair(
    master_password: &str,
    salt: &[u8; FILEZILLA_SALT_LEN],
) -> (Zeroizing<[u8; X25519_KEY_LEN]>, [u8; X25519_KEY_LEN]) {
    let mut priv_key = Zeroizing::new([0u8; X25519_KEY_LEN]);
    pbkdf2_hmac::<Sha256>(
        master_password.as_bytes(),
        salt,
        FILEZILLA_PBKDF2_ITERATIONS,
        &mut *priv_key,
    );
    *priv_key = clamp_scalar(*priv_key);
    let pub_key = x25519_basepoint(&priv_key);
    (priv_key, pub_key)
}

fn derive_aes_key_and_nonce(
    ephemeral_salt: &[u8; FILEZILLA_SALT_LEN],
    shared_secret: &[u8; X25519_KEY_LEN],
    ephemeral_pub: &[u8; X25519_KEY_LEN],
    recipient_pub: &[u8; X25519_KEY_LEN],
    recipient_salt: Option<&[u8; FILEZILLA_SALT_LEN]>,
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; GCM_NONCE_LEN]>) {
    let mut key_hasher = Sha256::new();
    key_hasher.update(ephemeral_salt);
    key_hasher.update([0x00u8]);
    key_hasher.update(shared_secret);
    key_hasher.update(ephemeral_pub);
    key_hasher.update(recipient_pub);
    if let Some(salt) = recipient_salt {
        key_hasher.update(salt);
    }
    let key_digest = key_hasher.finalize();
    let mut aes_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(&key_digest);

    let mut iv_hasher = Sha256::new();
    iv_hasher.update(ephemeral_salt);
    iv_hasher.update([0x02u8]);
    iv_hasher.update(shared_secret);
    iv_hasher.update(ephemeral_pub);
    iv_hasher.update(recipient_pub);
    if let Some(salt) = recipient_salt {
        iv_hasher.update(salt);
    }
    let iv_digest = iv_hasher.finalize();
    let mut nonce = Zeroizing::new([0u8; GCM_NONCE_LEN]);
    nonce.copy_from_slice(&iv_digest[..GCM_NONCE_LEN]);

    (aes_key, nonce)
}

fn try_aes_gcm_decrypt(
    aes_key: &[u8; 32],
    nonce: &[u8; GCM_NONCE_LEN],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(aes_key).ok()?;
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

/// Decrypts a FileZilla `<Pass encoding="crypt">` password with the supplied master password.
pub fn decrypt_crypt_password(
    payload_text: &str,
    pubkey_attr: Option<&str>,
    file_encryptor: Option<&ParsedPublicKey>,
    master_password: &str,
    cache: &mut MasterKeyCache,
) -> Result<Zeroizing<String>, CryptoError> {
    let payload = parse_crypt_payload(payload_text)?;

    let parsed_pubkey = match pubkey_attr.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => parse_pubkey(raw)?,
        None => file_encryptor.cloned().ok_or(CryptoError::InvalidFormat)?,
    };

    let master_salt = parsed_pubkey.master_salt.or_else(|| {
        file_encryptor.and_then(|enc| {
            if ct_eq_32(&enc.recipient_pub, &parsed_pubkey.recipient_pub) {
                enc.master_salt
            } else {
                None
            }
        })
    });

    let pbkdf2_salt = master_salt.unwrap_or(payload.ephemeral_salt);
    let (priv_key, derived_pub) = cache.get_or_derive(master_password, &pbkdf2_salt);
    if !ct_eq_32(&derived_pub, &parsed_pubkey.recipient_pub) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let shared_secret = Zeroizing::new(x25519(priv_key, &payload.ephemeral_pub));
    if is_all_zero_32(&shared_secret) {
        return Err(CryptoError::WeakSharedSecret);
    }

    let mut header_aad = [0u8; X25519_KEY_LEN + FILEZILLA_SALT_LEN];
    header_aad[..X25519_KEY_LEN].copy_from_slice(&payload.ephemeral_pub);
    header_aad[X25519_KEY_LEN..].copy_from_slice(&payload.ephemeral_salt);

    // Primary libfilezilla authenticated AES-256-GCM derivation.
    let (aes_key, nonce) = derive_aes_key_and_nonce(
        &payload.ephemeral_salt,
        &shared_secret,
        &payload.ephemeral_pub,
        &parsed_pubkey.recipient_pub,
        master_salt.as_ref(),
    );
    if let Some(pt) = try_aes_gcm_decrypt(&aes_key, &nonce, &payload.ciphertext_and_tag, &header_aad)
    {
        return decode_password_utf8(pt);
    }
    if let Some(pt) = try_aes_gcm_decrypt(&aes_key, &nonce, &payload.ciphertext_and_tag, &[]) {
        return decode_password_utf8(pt);
    }

    // Authenticated fallback when recipient salt was not included in the SHA-256 transcript.
    if master_salt.is_some() {
        let (aes_key_no_rsalt, nonce_no_rsalt) = derive_aes_key_and_nonce(
            &payload.ephemeral_salt,
            &shared_secret,
            &payload.ephemeral_pub,
            &parsed_pubkey.recipient_pub,
            None,
        );
        if let Some(pt) = try_aes_gcm_decrypt(
            &aes_key_no_rsalt,
            &nonce_no_rsalt,
            &payload.ciphertext_and_tag,
            &header_aad,
        ) {
            return decode_password_utf8(pt);
        }
        if let Some(pt) = try_aes_gcm_decrypt(
            &aes_key_no_rsalt,
            &nonce_no_rsalt,
            &payload.ciphertext_and_tag,
            &[],
        ) {
            return decode_password_utf8(pt);
        }
    }

    Err(CryptoError::AuthenticationFailed)
}

/// Encrypts a plaintext password into FileZilla's `encoding="crypt"` format for synthetic tests.
///
/// Returns `(pubkey_attribute, pass_body)` using the 3-token space-delimited format when
/// `space_delimited` is `true`, or the single base64 blob format when `false`.
pub fn encrypt_crypt_password_for_test(
    plaintext: &[u8],
    master_password: &str,
    master_salt: Option<[u8; FILEZILLA_SALT_LEN]>,
    ephemeral_priv: [u8; X25519_KEY_LEN],
    ephemeral_salt: [u8; FILEZILLA_SALT_LEN],
    space_delimited: bool,
) -> (String, String) {
    let pbkdf2_salt = master_salt.unwrap_or(ephemeral_salt);
    let (_master_priv, recipient_pub) = derive_master_keypair(master_password, &pbkdf2_salt);
    let eph_priv = Zeroizing::new(clamp_scalar(ephemeral_priv));
    let ephemeral_pub = x25519_basepoint(&eph_priv);
    let shared_secret = Zeroizing::new(x25519(&eph_priv, &recipient_pub));

    let (aes_key, nonce) = derive_aes_key_and_nonce(
        &ephemeral_salt,
        &shared_secret,
        &ephemeral_pub,
        &recipient_pub,
        master_salt.as_ref(),
    );

    let mut header_aad = [0u8; X25519_KEY_LEN + FILEZILLA_SALT_LEN];
    header_aad[..X25519_KEY_LEN].copy_from_slice(&ephemeral_pub);
    header_aad[X25519_KEY_LEN..].copy_from_slice(&ephemeral_salt);

    let cipher = Aes256Gcm::new_from_slice(&*aes_key).expect("32-byte AES key");
    let ct_and_tag = cipher
        .encrypt(
            (&*nonce).into(),
            Payload {
                msg: plaintext,
                aad: &header_aad,
            },
        )
        .expect("AES-256-GCM encryption");

    let pubkey_attr = match master_salt {
        Some(msalt) => {
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&recipient_pub);
            combined[32..64].copy_from_slice(&msalt);
            BASE64_STANDARD.encode(combined)
        }
        None => BASE64_STANDARD.encode(recipient_pub),
    };

    let pass_body = if space_delimited {
        format!(
            "{} {} {}",
            BASE64_STANDARD.encode(ephemeral_pub),
            BASE64_STANDARD.encode(ephemeral_salt),
            BASE64_STANDARD.encode(ct_and_tag)
        )
    } else {
        let mut blob = Vec::with_capacity(64 + ct_and_tag.len());
        blob.extend_from_slice(&ephemeral_pub);
        blob.extend_from_slice(&ephemeral_salt);
        blob.extend_from_slice(&ct_and_tag);
        BASE64_STANDARD.encode(blob)
    };

    (pubkey_attr, pass_body)
}
