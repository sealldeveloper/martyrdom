//! Offline Apple Notes locked-note cryptography:
//! - PBKDF2-HMAC-SHA256 (bounded `1..=5_000_000` iterations)
//! - RFC 3394 AES-128 Key Unwrap (and Wrap helper)
//! - AES-128-GCM with 16-byte Apple IV (`AesGcm<Aes128, U16>`) or 12-byte IV (`Aes128Gcm`)

use aes::{
    Aes128,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use aes_gcm::{
    Aes128Gcm, AesGcm, Tag,
    aead::{AeadInPlace, Nonce, generic_array::typenum::U16},
};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Minimum allowed PBKDF2 iteration count.
pub const MIN_PBKDF2_ITERATIONS: u32 = 1;
/// Maximum allowed PBKDF2 iteration count (DoS protection).
pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;

/// RFC 3394 default initial value (`0xA6A6A6A6A6A6A6A6`).
const RFC3394_DEFAULT_IV: [u8; 8] = [0xA6; 8];

/// AES-128-GCM with a 16-byte nonce as used by Apple Notes.
type Aes128Gcm16 = AesGcm<Aes128, U16>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("PBKDF2 iteration count exceeds safety bounds")]
    WorkFactorLimit,
    #[error("cryptographic parameter length is invalid")]
    InvalidParameters,
    #[error("AES-128 key unwrap integrity check failed")]
    KeyUnwrapFailed,
    #[error("AES-128-GCM authentication failed")]
    GcmAuthenticationFailed,
}

/// Derive a 16-byte Key Encryption Key (KEK) via PBKDF2-HMAC-SHA256.
pub fn derive_kek(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 16]>, CryptoError> {
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err(CryptoError::WorkFactorLimit);
    }
    if salt.is_empty() || salt.len() > 64 {
        return Err(CryptoError::InvalidParameters);
    }
    let mut kek = Zeroizing::new([0u8; 16]);
    pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut *kek);
    Ok(kek)
}

/// RFC 3394 AES-128 Key Unwrap for a 24-byte wrapped key (yielding a 16-byte note key).
///
/// Verifies the 64-bit integrity register `0xA6A6A6A6A6A6A6A6` in constant time.
pub fn aes128_key_unwrap(
    kek: &[u8; 16],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; 16]>, CryptoError> {
    if wrapped.len() != 24 {
        return Err(CryptoError::InvalidParameters);
    }
    let cipher = Aes128::new(GenericArray::from_slice(kek));

    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[0..8]);
    let mut r = [[0u8; 8]; 2];
    r[0].copy_from_slice(&wrapped[8..16]);
    r[1].copy_from_slice(&wrapped[16..24]);

    let mut block = [0u8; 16];
    let n: u64 = 2;
    for j in (0..=5u64).rev() {
        for i in (1..=2usize).rev() {
            let t = n * j + (i as u64);
            let a_xor_t = u64::from_be_bytes(a) ^ t;
            block[0..8].copy_from_slice(&a_xor_t.to_be_bytes());
            block[8..16].copy_from_slice(&r[i - 1]);
            cipher.decrypt_block(GenericArray::from_mut_slice(&mut block));
            a.copy_from_slice(&block[0..8]);
            r[i - 1].copy_from_slice(&block[8..16]);
        }
    }
    block.zeroize();

    // Constant-time integrity check against 0xA6A6A6A6A6A6A6A6.
    let mut diff = 0u8;
    for (byte, expected) in a.iter().zip(RFC3394_DEFAULT_IV.iter()) {
        diff |= byte ^ expected;
    }
    a.zeroize();

    if diff != 0 {
        r[0].zeroize();
        r[1].zeroize();
        return Err(CryptoError::KeyUnwrapFailed);
    }

    let mut unwrapped = Zeroizing::new([0u8; 16]);
    unwrapped[0..8].copy_from_slice(&r[0]);
    unwrapped[8..16].copy_from_slice(&r[1]);
    r[0].zeroize();
    r[1].zeroize();
    Ok(unwrapped)
}

/// RFC 3394 AES-128 Key Wrap for a 16-byte plaintext key (producing a 24-byte wrapped key).
pub fn aes128_key_wrap(kek: &[u8; 16], plaintext_key: &[u8; 16]) -> [u8; 24] {
    let cipher = Aes128::new(GenericArray::from_slice(kek));

    let mut a = RFC3394_DEFAULT_IV;
    let mut r = [[0u8; 8]; 2];
    r[0].copy_from_slice(&plaintext_key[0..8]);
    r[1].copy_from_slice(&plaintext_key[8..16]);

    let mut block = [0u8; 16];
    let n: u64 = 2;
    for j in 0..=5u64 {
        for i in 1..=2usize {
            block[0..8].copy_from_slice(&a);
            block[8..16].copy_from_slice(&r[i - 1]);
            cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
            let t = n * j + (i as u64);
            let mut b_hi = [0u8; 8];
            b_hi.copy_from_slice(&block[0..8]);
            let a_val = u64::from_be_bytes(b_hi) ^ t;
            a = a_val.to_be_bytes();
            r[i - 1].copy_from_slice(&block[8..16]);
        }
    }
    block.zeroize();

    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&a);
    out[8..16].copy_from_slice(&r[0]);
    out[16..24].copy_from_slice(&r[1]);
    a.zeroize();
    r[0].zeroize();
    r[1].zeroize();
    out
}

/// Decrypt an Apple Notes `ZDATA` blob using AES-128-GCM with a 16-byte or 12-byte IV and 16-byte tag.
pub fn decrypt_note_gcm(
    note_key: &[u8; 16],
    iv: &[u8],
    tag: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if tag.len() != 16 {
        return Err(CryptoError::InvalidParameters);
    }
    let tag_arr = Tag::from_slice(tag);
    let mut buffer = Zeroizing::new(ciphertext.to_vec());

    match iv.len() {
        16 => {
            let cipher = Aes128Gcm16::new(GenericArray::from_slice(note_key));
            let nonce = Nonce::<Aes128Gcm16>::from_slice(iv);
            cipher
                .decrypt_in_place_detached(nonce, b"", &mut buffer, tag_arr)
                .map_err(|_| CryptoError::GcmAuthenticationFailed)?;
        }
        12 => {
            let cipher = Aes128Gcm::new(GenericArray::from_slice(note_key));
            let nonce = Nonce::<Aes128Gcm>::from_slice(iv);
            cipher
                .decrypt_in_place_detached(nonce, b"", &mut buffer, tag_arr)
                .map_err(|_| CryptoError::GcmAuthenticationFailed)?;
        }
        _ => return Err(CryptoError::InvalidParameters),
    }

    Ok(buffer)
}

/// Encrypt a plaintext payload with AES-128-GCM (16-byte or 12-byte IV), returning `(ciphertext, tag)`.
pub fn encrypt_note_gcm(
    note_key: &[u8; 16],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), CryptoError> {
    let mut buffer = plaintext.to_vec();
    let tag = match iv.len() {
        16 => {
            let cipher = Aes128Gcm16::new(GenericArray::from_slice(note_key));
            let nonce = Nonce::<Aes128Gcm16>::from_slice(iv);
            cipher
                .encrypt_in_place_detached(nonce, b"", &mut buffer)
                .map_err(|_| CryptoError::GcmAuthenticationFailed)?
        }
        12 => {
            let cipher = Aes128Gcm::new(GenericArray::from_slice(note_key));
            let nonce = Nonce::<Aes128Gcm>::from_slice(iv);
            cipher
                .encrypt_in_place_detached(nonce, b"", &mut buffer)
                .map_err(|_| CryptoError::GcmAuthenticationFailed)?
        }
        _ => return Err(CryptoError::InvalidParameters),
    };
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(&tag);
    Ok((buffer, tag_bytes))
}

/// Complete locked-note decryption parameters.
pub struct LockedNoteCrypto<'a> {
    pub salt: &'a [u8],
    pub iterations: u32,
    pub wrapped_key: &'a [u8],
    pub iv: &'a [u8],
    pub tag: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// Unlock and decrypt a password-protected Apple Note payload.
pub fn unlock_and_decrypt_note(
    password: &[u8],
    params: &LockedNoteCrypto<'_>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let kek = derive_kek(password, params.salt, params.iterations)?;
    let note_key = aes128_key_unwrap(&kek, params.wrapped_key)?;
    decrypt_note_gcm(&note_key, params.iv, params.tag, params.ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3394_section_4_1_test_vector() {
        // RFC 3394 Section 4.1: Wrap 128 bits of Key Data with a 128-bit KEK
        let kek: [u8; 16] = hex::decode("000102030405060708090A0B0C0D0E0F")
            .unwrap()
            .try_into()
            .unwrap();
        let key_data: [u8; 16] = hex::decode("00112233445566778899AABBCCDDEEFF")
            .unwrap()
            .try_into()
            .unwrap();
        let expected_wrapped =
            hex::decode("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5").unwrap();

        let wrapped = aes128_key_wrap(&kek, &key_data);
        assert_eq!(wrapped.as_slice(), expected_wrapped.as_slice());

        let unwrapped = aes128_key_unwrap(&kek, &expected_wrapped).unwrap();
        assert_eq!(*unwrapped, key_data);

        // Tampered ciphertext must fail the 0xA6A6A6A6A6A6A6A6 integrity check.
        let mut tampered = expected_wrapped.clone();
        tampered[0] ^= 0x01;
        assert_eq!(
            aes128_key_unwrap(&kek, &tampered).unwrap_err(),
            CryptoError::KeyUnwrapFailed
        );

        // Wrong KEK must fail the integrity check.
        let mut wrong_kek = kek;
        wrong_kek[15] ^= 0xFF;
        assert_eq!(
            aes128_key_unwrap(&wrong_kek, &expected_wrapped).unwrap_err(),
            CryptoError::KeyUnwrapFailed
        );
    }

    #[test]
    fn aes128_gcm_supports_16_byte_and_12_byte_iv() {
        let key = [0x42u8; 16];
        let plaintext = b"Secret Apple Note payload";

        let iv16 = [0x11u8; 16];
        let (ct16, tag16) = encrypt_note_gcm(&key, &iv16, plaintext).unwrap();
        let dec16 = decrypt_note_gcm(&key, &iv16, &tag16, &ct16).unwrap();
        assert_eq!(dec16.as_slice(), plaintext);

        // Tampered tag must fail authentication.
        let mut bad_tag = tag16;
        bad_tag[0] ^= 0x80;
        assert_eq!(
            decrypt_note_gcm(&key, &iv16, &bad_tag, &ct16).unwrap_err(),
            CryptoError::GcmAuthenticationFailed
        );

        let iv12 = [0x22u8; 12];
        let (ct12, tag12) = encrypt_note_gcm(&key, &iv12, plaintext).unwrap();
        let dec12 = decrypt_note_gcm(&key, &iv12, &tag12, &ct12).unwrap();
        assert_eq!(dec12.as_slice(), plaintext);

        // Invalid IV length rejected.
        assert_eq!(
            decrypt_note_gcm(&key, &[0u8; 8], &tag12, &ct12).unwrap_err(),
            CryptoError::InvalidParameters
        );
    }

    #[test]
    fn pbkdf2_work_factor_bounds_enforced() {
        assert_eq!(
            derive_kek(b"pw", &[1u8; 16], 0).unwrap_err(),
            CryptoError::WorkFactorLimit
        );
        assert_eq!(
            derive_kek(b"pw", &[1u8; 16], MAX_PBKDF2_ITERATIONS + 1).unwrap_err(),
            CryptoError::WorkFactorLimit
        );
        assert!(derive_kek(b"pw", &[1u8; 16], 10).is_ok());
    }
}
