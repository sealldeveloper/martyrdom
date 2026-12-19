//! Pure-Rust, bounded, zeroized cryptographic primitives for offline recovery of:
//! - Standard Notes Protocol `004` (Argon2id + XChaCha20-Poly1305)
//! - Standard Notes Protocol `003` (PBKDF2-HMAC-SHA512 + HMAC-SHA256 + AES-256-CBC)
//! - Joplin E2EE (`JED01` + SJCL PBKDF2-HMAC-SHA256 + AES-128/256-GCM and AES-128/256-CCM)
//! - Session Desktop SQLCipher 4 (PBKDF2-HMAC-SHA512 + HMAC-SHA512 + AES-256-CBC)

use aes::{
    Aes128, Aes256,
    cipher::{
        BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit,
        block_padding::Pkcs7, generic_array::GenericArray,
    },
};
use aes_gcm::{
    Aes128Gcm, Aes256Gcm, Nonce,
    aead::{Aead, Payload},
};
use argon2::{Config as Argon2Config, ThreadMode, Variant, Version};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Strict Argon2id bounds (`mem <= 256 MiB`, `ops <= 16`, `lanes <= 16`).
pub const MAX_ARGON2_MEM_BYTES: u64 = 256 * 1024 * 1024;
pub const MIN_ARGON2_MEM_BYTES: u64 = 8 * 1024;
pub const MAX_ARGON2_OPS: u32 = 16;
pub const MAX_ARGON2_LANES: u32 = 16;

/// Strict PBKDF2 iteration bound (`<= 2_000_000`).
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

/// Poly1305 / standard GCM tag length in bytes.
pub const TAG_LEN: usize = 16;

/// ChaCha20 `"expand 32-byte k"` sigma constants (4 little-endian u32 words).
const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidParameters,
    WorkFactorLimit,
    KdfFailed,
    AuthenticationFailed,
}

/// Validate Argon2id parameters (`8 KiB <= mem <= 256 MiB`, `1 <= ops <= 16`, `1 <= lanes <= 16`).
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

/// Derive a key of `output_len` bytes (`32` or `64`) using bounded Argon2id v1.3.
pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    mem_limit_bytes: u64,
    ops_limit: u32,
    lanes: u32,
    output_len: u32,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if salt.len() < 8 || salt.len() > 64 || output_len == 0 || output_len > 128 {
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
        hash_length: output_len,
    };
    let raw = argon2::hash_raw(password, salt, &cfg).map_err(|_| CryptoError::KdfFailed)?;
    let out = Zeroizing::new(raw);
    if out.len() != output_len as usize {
        return Err(CryptoError::KdfFailed);
    }
    Ok(out)
}

/// Bounded PBKDF2-HMAC-SHA256 derivation (`1..=2_000_000` rounds).
pub fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if out_len == 0 || out_len > 256 {
        return Err(CryptoError::InvalidParameters);
    }
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(CryptoError::WorkFactorLimit);
    }
    let mut key = Zeroizing::new(vec![0u8; out_len]);
    pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut key);
    Ok(key)
}

/// Bounded PBKDF2-HMAC-SHA512 derivation (`1..=2_000_000` rounds).
pub fn pbkdf2_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if out_len == 0 || out_len > 256 {
        return Err(CryptoError::InvalidParameters);
    }
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(CryptoError::WorkFactorLimit);
    }
    let mut key = Zeroizing::new(vec![0u8; out_len]);
    pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut key);
    Ok(key)
}

/// Compute HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], CryptoError> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|_| CryptoError::InvalidParameters)?;
    mac.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// Verify HMAC-SHA256 in constant time.
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected: &[u8]) -> Result<(), CryptoError> {
    if expected.len() != 32 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let computed = hmac_sha256(key, data)?;
    if bool::from(computed.ct_eq(expected)) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

/// Compute HMAC-SHA512 over concatenated slices.
pub fn hmac_sha512_slices(key: &[u8], chunks: &[&[u8]]) -> Result<[u8; 64], CryptoError> {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(key)
        .map_err(|_| CryptoError::InvalidParameters)?;
    for chunk in chunks {
        mac.update(chunk);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

/// Verify HMAC-SHA512 over concatenated slices in constant time.
pub fn verify_hmac_sha512_slices(
    key: &[u8],
    chunks: &[&[u8]],
    expected: &[u8],
) -> Result<(), CryptoError> {
    if expected.len() != 64 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let computed = hmac_sha512_slices(key, chunks)?;
    if bool::from(computed.ct_eq(expected)) {
        Ok(())
    } else {
        Err(CryptoError::AuthenticationFailed)
    }
}

/// Decrypt AES-256-CBC with PKCS#7 unpadding.
pub fn aes_256_cbc_decrypt_pkcs7(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let dec = Aes256CbcDec::new(key.into(), iv.into());
    let plain_len = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::AuthenticationFailed)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Encrypt AES-256-CBC with PKCS#7 padding.
pub fn aes_256_cbc_encrypt_pkcs7(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let enc = Aes256CbcEnc::new(key.into(), iv.into());
    enc.encrypt_padded_vec_mut::<Pkcs7>(plaintext)
}

/// Decrypt block-aligned AES-256-CBC without padding (used for SQLCipher Page 1).
pub fn aes_256_cbc_decrypt_nopad(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(CryptoError::InvalidParameters);
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut out = Zeroizing::new(vec![0u8; ciphertext.len()]);
    let mut prev = *iv;
    for (ct_blk, pt_blk) in ciphertext.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
        let mut block = GenericArray::clone_from_slice(ct_blk);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            pt_blk[i] = block[i] ^ prev[i];
        }
        prev.copy_from_slice(ct_blk);
        block.zeroize();
    }
    prev.zeroize();
    Ok(out)
}

/// Encrypt block-aligned AES-256-CBC without padding (used for SQLCipher tests).
pub fn aes_256_cbc_encrypt_nopad(
    key: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if plaintext.is_empty() || plaintext.len() % 16 != 0 {
        return Err(CryptoError::InvalidParameters);
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut out = vec![0u8; plaintext.len()];
    let mut prev = *iv;
    for (pt_blk, ct_blk) in plaintext.chunks_exact(16).zip(out.chunks_exact_mut(16)) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = pt_blk[i] ^ prev[i];
        }
        let mut ga = GenericArray::from(block);
        cipher.encrypt_block(&mut ga);
        ct_blk.copy_from_slice(&ga);
        prev.copy_from_slice(&ga);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust IETF XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha + RFC 8439)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// AES-128 / AES-256 GCM (standard 12-byte IV via aes-gcm + general NIST/SJCL GCM)
// ---------------------------------------------------------------------------

enum AesCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesCipher {
    fn from_key(key: &[u8]) -> Result<Self, CryptoError> {
        match key.len() {
            16 => Ok(Self::Aes128(Aes128::new(GenericArray::from_slice(key)))),
            32 => Ok(Self::Aes256(Aes256::new(GenericArray::from_slice(key)))),
            _ => Err(CryptoError::InvalidParameters),
        }
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut ga = GenericArray::clone_from_slice(block);
        match self {
            Self::Aes128(c) => c.encrypt_block(&mut ga),
            Self::Aes256(c) => c.encrypt_block(&mut ga),
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&ga);
        out
    }
}

/// GF(2^128) multiplication for NIST SP 800-38D GHASH (`x^128 + x^7 + x^2 + x + 1`).
fn gf128_mul(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
    let mut z = 0u128;
    let mut v = u128::from_be_bytes(y);
    let x_bits = u128::from_be_bytes(x);
    for i in 0..128 {
        if ((x_bits >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z.to_be_bytes()
}

fn ghash_update(h: &[u8; 16], state: &mut [u8; 16], data: &[u8]) {
    for chunk in data.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 {
            state[i] ^= blk[i];
        }
        *state = gf128_mul(*state, *h);
    }
}

fn gcm_j0(h: &[u8; 16], iv: &[u8]) -> [u8; 16] {
    if iv.len() == 12 {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        j0
    } else {
        let mut state = [0u8; 16];
        ghash_update(h, &mut state, iv);
        let mut len_block = [0u8; 16];
        len_block[8..16].copy_from_slice(&((iv.len() as u64) * 8).to_be_bytes());
        ghash_update(h, &mut state, &len_block);
        state
    }
}

fn gcm_inc32(counter: &mut [u8; 16]) {
    let val = u32::from_be_bytes(counter[12..16].try_into().unwrap()).wrapping_add(1);
    counter[12..16].copy_from_slice(&val.to_be_bytes());
}

fn gcm_compute_tag(cipher: &AesCipher, h: &[u8; 16], j0: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut s = [0u8; 16];
    ghash_update(h, &mut s, aad);
    ghash_update(h, &mut s, ct);
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    ghash_update(h, &mut s, &lens);

    let ej0 = cipher.encrypt_block(j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    tag
}

/// Authenticated AES-128-GCM / AES-256-GCM decryption supporting 12-byte or arbitrary IVs
/// and 8/12/16-byte tags (covering both standard GCM and SJCL GCM).
pub fn aes_gcm_decrypt(
    key: &[u8],
    iv: &[u8],
    ciphertext_with_tag: &[u8],
    aad: &[u8],
    tag_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if iv.is_empty() || !matches!(tag_len, 8 | 12 | 16) || ciphertext_with_tag.len() < tag_len {
        return Err(CryptoError::InvalidParameters);
    }

    // Fast path via `aes-gcm` crate for standard 12-byte nonce + 16-byte tag.
    if iv.len() == 12 && tag_len == 16 {
        let payload = Payload {
            msg: ciphertext_with_tag,
            aad,
        };
        let plain = match key.len() {
            16 => {
                let cipher =
                    Aes128Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
                cipher
                    .decrypt(Nonce::from_slice(iv), payload)
                    .map_err(|_| CryptoError::AuthenticationFailed)?
            }
            32 => {
                let cipher =
                    Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
                cipher
                    .decrypt(Nonce::from_slice(iv), payload)
                    .map_err(|_| CryptoError::AuthenticationFailed)?
            }
            _ => return Err(CryptoError::InvalidParameters),
        };
        return Ok(Zeroizing::new(plain));
    }

    let cipher = AesCipher::from_key(key)?;
    let ct_len = ciphertext_with_tag.len() - tag_len;
    let ct = &ciphertext_with_tag[..ct_len];
    let tag = &ciphertext_with_tag[ct_len..];

    let h = cipher.encrypt_block(&[0u8; 16]);
    let j0 = gcm_j0(&h, iv);
    let full_tag = gcm_compute_tag(&cipher, &h, &j0, aad, ct);
    if !bool::from(full_tag[..tag_len].ct_eq(tag)) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let mut ctr = j0;
    let mut plaintext = Zeroizing::new(vec![0u8; ct_len]);
    for (pt_chunk, ct_chunk) in plaintext.chunks_mut(16).zip(ct.chunks(16)) {
        gcm_inc32(&mut ctr);
        let ks = cipher.encrypt_block(&ctr);
        for i in 0..ct_chunk.len() {
            pt_chunk[i] = ct_chunk[i] ^ ks[i];
        }
    }
    Ok(plaintext)
}

/// Authenticated AES-128-GCM / AES-256-GCM encryption returning `ciphertext || tag[tag_len]`.
pub fn aes_gcm_encrypt(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    tag_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    if iv.is_empty() || !matches!(tag_len, 8 | 12 | 16) {
        return Err(CryptoError::InvalidParameters);
    }

    if iv.len() == 12 && tag_len == 16 {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        return match key.len() {
            16 => {
                let cipher =
                    Aes128Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
                cipher
                    .encrypt(Nonce::from_slice(iv), payload)
                    .map_err(|_| CryptoError::InvalidParameters)
            }
            32 => {
                let cipher =
                    Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::InvalidParameters)?;
                cipher
                    .encrypt(Nonce::from_slice(iv), payload)
                    .map_err(|_| CryptoError::InvalidParameters)
            }
            _ => Err(CryptoError::InvalidParameters),
        };
    }

    let cipher = AesCipher::from_key(key)?;
    let h = cipher.encrypt_block(&[0u8; 16]);
    let j0 = gcm_j0(&h, iv);
    let mut ctr = j0;
    let mut out = vec![0u8; plaintext.len() + tag_len];
    for (ct_chunk, pt_chunk) in out[..plaintext.len()].chunks_mut(16).zip(plaintext.chunks(16)) {
        gcm_inc32(&mut ctr);
        let ks = cipher.encrypt_block(&ctr);
        for i in 0..pt_chunk.len() {
            ct_chunk[i] = pt_chunk[i] ^ ks[i];
        }
    }
    let full_tag = gcm_compute_tag(&cipher, &h, &j0, aad, &out[..plaintext.len()]);
    out[plaintext.len()..].copy_from_slice(&full_tag[..tag_len]);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 3610 / SJCL AES-128-CCM & AES-256-CCM
// ---------------------------------------------------------------------------

/// Compute SJCL/RFC 3610 CCM `(L, nonce)` from a raw IV and plaintext length.
fn sjcl_ccm_nonce<'a>(iv: &'a [u8], plaintext_len: usize) -> Result<(usize, &'a [u8]), CryptoError> {
    if iv.len() < 7 {
        return Err(CryptoError::InvalidParameters);
    }
    let mut l = 2usize;
    while l < 4 && (plaintext_len >> (8 * l)) != 0 {
        l += 1;
    }
    if iv.len() < 15 && l < 15 - iv.len() {
        l = 15 - iv.len();
    }
    if !(2..=8).contains(&l) {
        return Err(CryptoError::InvalidParameters);
    }
    let nonce_len = 15 - l;
    if iv.len() < nonce_len {
        return Err(CryptoError::InvalidParameters);
    }
    Ok((l, &iv[..nonce_len]))
}

fn ccm_cbc_mac(
    cipher: &AesCipher,
    nonce: &[u8],
    l: usize,
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> [u8; 16] {
    let mut b0 = [0u8; 16];
    let has_aad = if aad.is_empty() { 0u8 } else { 0x40 };
    let m_prime = (((tag_len - 2) / 2) as u8) << 3;
    let l_prime = (l - 1) as u8;
    b0[0] = has_aad | m_prime | l_prime;
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    let plen = plaintext.len() as u64;
    for i in 0..l {
        b0[15 - i] = ((plen >> (8 * i)) & 0xff) as u8;
    }

    let mut x = cipher.encrypt_block(&b0);

    if !aad.is_empty() {
        let mut aad_buf = Vec::with_capacity(aad.len() + 6);
        if aad.len() < 0xFF00 {
            aad_buf.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        } else {
            aad_buf.extend_from_slice(&[0xFF, 0xFE]);
            aad_buf.extend_from_slice(&(aad.len() as u32).to_be_bytes());
        }
        aad_buf.extend_from_slice(aad);
        for chunk in aad_buf.chunks(16) {
            for (i, &b) in chunk.iter().enumerate() {
                x[i] ^= b;
            }
            x = cipher.encrypt_block(&x);
        }
    }

    for chunk in plaintext.chunks(16) {
        for (i, &b) in chunk.iter().enumerate() {
            x[i] ^= b;
        }
        x = cipher.encrypt_block(&x);
    }

    x
}

fn ccm_ctr_block(nonce: &[u8], l: usize, counter: u64) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = (l - 1) as u8;
    a[1..1 + nonce.len()].copy_from_slice(nonce);
    for i in 0..l {
        a[15 - i] = ((counter >> (8 * i)) & 0xff) as u8;
    }
    a
}

/// Authenticated SJCL/RFC 3610 AES-CCM decryption (`ciphertext || tag[tag_len]`).
pub fn aes_ccm_decrypt(
    key: &[u8],
    iv: &[u8],
    ciphertext_with_tag: &[u8],
    aad: &[u8],
    tag_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if !matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16) || ciphertext_with_tag.len() < tag_len {
        return Err(CryptoError::InvalidParameters);
    }
    let cipher = AesCipher::from_key(key)?;
    let pt_len = ciphertext_with_tag.len() - tag_len;
    let (l, nonce) = sjcl_ccm_nonce(iv, pt_len)?;

    let ct = &ciphertext_with_tag[..pt_len];
    let enc_tag = &ciphertext_with_tag[pt_len..];

    let s0 = cipher.encrypt_block(&ccm_ctr_block(nonce, l, 0));
    let mut expected_raw_tag = [0u8; 16];
    for i in 0..tag_len {
        expected_raw_tag[i] = enc_tag[i] ^ s0[i];
    }

    let mut plaintext = Zeroizing::new(vec![0u8; pt_len]);
    for (idx, (pt_chunk, ct_chunk)) in plaintext.chunks_mut(16).zip(ct.chunks(16)).enumerate() {
        let si = cipher.encrypt_block(&ccm_ctr_block(nonce, l, (idx as u64) + 1));
        for i in 0..ct_chunk.len() {
            pt_chunk[i] = ct_chunk[i] ^ si[i];
        }
    }

    let computed_raw_tag = ccm_cbc_mac(&cipher, nonce, l, aad, &plaintext, tag_len);
    if !bool::from(computed_raw_tag[..tag_len].ct_eq(&expected_raw_tag[..tag_len])) {
        // Zeroizing drops and wipes `plaintext`.
        return Err(CryptoError::AuthenticationFailed);
    }

    Ok(plaintext)
}

/// Authenticated SJCL/RFC 3610 AES-CCM encryption returning `ciphertext || tag[tag_len]`.
pub fn aes_ccm_encrypt(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    tag_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    if !matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16) {
        return Err(CryptoError::InvalidParameters);
    }
    let cipher = AesCipher::from_key(key)?;
    let (l, nonce) = sjcl_ccm_nonce(iv, plaintext.len())?;

    let raw_tag = ccm_cbc_mac(&cipher, nonce, l, aad, plaintext, tag_len);
    let s0 = cipher.encrypt_block(&ccm_ctr_block(nonce, l, 0));

    let mut out = vec![0u8; plaintext.len() + tag_len];
    for (idx, (ct_chunk, pt_chunk)) in out[..plaintext.len()]
        .chunks_mut(16)
        .zip(plaintext.chunks(16))
        .enumerate()
    {
        let si = cipher.encrypt_block(&ccm_ctr_block(nonce, l, (idx as u64) + 1));
        for i in 0..pt_chunk.len() {
            ct_chunk[i] = pt_chunk[i] ^ si[i];
        }
    }
    for i in 0..tag_len {
        out[plaintext.len() + i] = raw_tag[i] ^ s0[i];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xchacha20_poly1305_draft_irtf_vector() {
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

        let mut tampered = sealed;
        tampered[0] ^= 0x01;
        assert_eq!(
            xchacha20_poly1305_decrypt(&tampered, &nonce, &key, &aad),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn aes_ccm_rfc3610_vector_and_sjcl_truncation() {
        // RFC 3610 Packet Vector #1 (AES-128-CCM, 13-byte nonce, 8-byte tag)
        let key = hex::decode("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF").unwrap();
        let nonce = hex::decode("00000003020100A0A1A2A3A4A5").unwrap();
        let aad = hex::decode("0001020304050607").unwrap();
        let pt = hex::decode("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E").unwrap();
        let expected_ct_tag =
            hex::decode("588C979A61C663D2F066D0C2C0F989806D5F6B61DAC38417E8D12CFDF926E0").unwrap();

        let sealed = aes_ccm_encrypt(&key, &nonce, &pt, &aad, 8).unwrap();
        assert_eq!(sealed, expected_ct_tag);

        let opened = aes_ccm_decrypt(&key, &nonce, &sealed, &aad, 8).unwrap();
        assert_eq!(opened.as_slice(), pt.as_slice());

        // Verify SJCL 16-byte IV truncates cleanly to 13 bytes for short messages
        let mut iv16 = nonce.clone();
        iv16.extend_from_slice(&[0xDE, 0xAD, 0xBE]);
        let opened16 = aes_ccm_decrypt(&key, &iv16, &sealed, &aad, 8).unwrap();
        assert_eq!(opened16.as_slice(), pt.as_slice());

        let mut tampered = sealed;
        tampered[5] ^= 0x80;
        assert_eq!(
            aes_ccm_decrypt(&key, &nonce, &tampered, &aad, 8),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn aes_gcm_standard_and_sjcl_16byte_iv() {
        let key = [0x42u8; 32];
        let iv12 = [0x11u8; 12];
        let pt = b"Joplin secret note body";
        let sealed = aes_gcm_encrypt(&key, &iv12, pt, b"aad", 16).unwrap();
        let opened = aes_gcm_decrypt(&key, &iv12, &sealed, b"aad", 16).unwrap();
        assert_eq!(opened.as_slice(), pt);

        // Non-12-byte IV + 64-bit tag (SJCL GCM variant)
        let iv16 = [0x22u8; 16];
        let sealed16 = aes_gcm_encrypt(&key, &iv16, pt, b"", 8).unwrap();
        let opened16 = aes_gcm_decrypt(&key, &iv16, &sealed16, b"", 8).unwrap();
        assert_eq!(opened16.as_slice(), pt);

        let mut bad = sealed16;
        bad[0] ^= 0x01;
        assert_eq!(
            aes_gcm_decrypt(&key, &iv16, &bad, b"", 8),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn kdf_work_factor_bounds() {
        assert_eq!(
            validate_argon2_params(257 * 1024 * 1024, 3, 1),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            validate_argon2_params(64 * 1024 * 1024, 17, 1),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            pbkdf2_sha256(b"pw", b"salt", MAX_PBKDF2_ITERATIONS + 1, 32),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            pbkdf2_sha512(b"pw", b"salt", MAX_PBKDF2_ITERATIONS + 1, 96),
            Err(CryptoError::WorkFactorLimit)
        );
    }
}
