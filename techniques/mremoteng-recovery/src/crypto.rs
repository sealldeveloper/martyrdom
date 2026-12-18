//! Cryptographic primitives for offline mRemoteNG `confCons.xml` decryption.
//!
//! Supports:
//! 1. Modern mRemoteNG v1.77+ (`ConfVersion >= 2.6`): AES-256-GCM with
//!    PBKDF2-HMAC-SHA1 (16-byte salt, 16-byte BouncyCastle GCM nonce with
//!    12-byte GCM nonce fallback, AAD = salt with empty-AAD fallback).
//! 2. Legacy mRemoteNG v1.76 and earlier (`ConfVersion <= 2.5`): AES-128-CBC
//!    with MD5(password) key and PKCS#7 padding (`[iv: 16B][ciphertext]`).

use aes::{Aes128, Aes256};
use aes_gcm::{
    Aes256Gcm, AesGcm, KeyInit,
    aead::{Aead, Payload, consts::U16},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use md5::{Digest as _, Md5};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use zeroize::Zeroizing;

pub const DEFAULT_MASTER_PASSWORD: &str = "mR3m";
pub const PROTECTED_CANARY: &str = "ThisIsProtected";
pub const DEFAULT_KDF_ITERATIONS: u32 = 1_000;
pub const MIN_KDF_ITERATIONS: u32 = 1;
pub const MAX_KDF_ITERATIONS: u32 = 2_000_000;

pub const SALT_LEN: usize = 16;
pub const GCM_NONCE_16_LEN: usize = 16;
pub const GCM_NONCE_12_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;
pub const CBC_IV_LEN: usize = 16;

pub const MAX_PASSWORD_PLAINTEXT_BYTES: usize = 4096;
pub const MAX_PASSWORD_B64_BYTES: usize = 65_536;
pub const MAX_FULL_FILE_B64_BYTES: usize = 48 * 1024 * 1024;

pub const METHOD_AES256_GCM: &str = "mremoteng_aes256_gcm";
pub const METHOD_LEGACY_AES128_CBC: &str = "mremoteng_legacy_aes128_cbc";

type Aes256Gcm16 = AesGcm<Aes256, U16>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    Aes256Gcm { kdf_iterations: u32 },
    LegacyAes128Cbc,
    Unsupported,
}

pub struct DecryptedBytes {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub method: &'static str,
    pub authenticated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidBase64,
    InvalidCiphertextLength,
    AuthenticationFailed,
    DecryptionFailed,
    UnsupportedCipher,
    InvalidSecretEncoding,
}

fn decode_base64_bounded(b64_value: &str, max_b64_bytes: usize) -> Result<Vec<u8>, CryptoError> {
    let trimmed = b64_value.trim();
    if trimmed.is_empty() || trimmed.len() > max_b64_bytes {
        return Err(CryptoError::InvalidBase64);
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        let compact: String = trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if compact.is_empty() || compact.len() > max_b64_bytes {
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

pub fn decrypt_modern_gcm(
    b64_value: &str,
    password: &str,
    kdf_iterations: u32,
    max_b64_bytes: usize,
) -> Result<DecryptedBytes, CryptoError> {
    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&kdf_iterations) {
        return Err(CryptoError::DecryptionFailed);
    }
    let raw = decode_base64_bounded(b64_value, max_b64_bytes)?;
    if raw.len() < SALT_LEN + GCM_NONCE_12_LEN + GCM_TAG_LEN {
        return Err(CryptoError::InvalidCiphertextLength);
    }

    let salt = &raw[..SALT_LEN];
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha1>(password.as_bytes(), salt, kdf_iterations, &mut *key);

    // Primary mRemoteNG v1.77+ layout: [salt: 16B][nonce: 16B][ciphertext][tag: 16B]
    // BouncyCastle GcmBlockCipher uses a 16-byte nonce and salt as associated data.
    if raw.len() >= SALT_LEN + GCM_NONCE_16_LEN + GCM_TAG_LEN {
        let cipher =
            Aes256Gcm16::new_from_slice(&*key).map_err(|_| CryptoError::DecryptionFailed)?;
        let nonce = &raw[SALT_LEN..SALT_LEN + GCM_NONCE_16_LEN];
        let ciphertext_and_tag = &raw[SALT_LEN + GCM_NONCE_16_LEN..];

        if let Ok(pt) = cipher.decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext_and_tag,
                aad: salt,
            },
        ) {
            return Ok(DecryptedBytes {
                plaintext: Zeroizing::new(pt),
                method: METHOD_AES256_GCM,
                authenticated: true,
            });
        }

        if let Ok(pt) = cipher.decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext_and_tag,
                aad: &[],
            },
        ) {
            return Ok(DecryptedBytes {
                plaintext: Zeroizing::new(pt),
                method: METHOD_AES256_GCM,
                authenticated: true,
            });
        }
    }

    // Fallback layout for 12-byte GCM nonces: [salt: 16B][nonce: 12B][ciphertext][tag: 16B]
    let cipher12 = Aes256Gcm::new_from_slice(&*key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce12 = &raw[SALT_LEN..SALT_LEN + GCM_NONCE_12_LEN];
    let ciphertext_and_tag12 = &raw[SALT_LEN + GCM_NONCE_12_LEN..];

    if let Ok(pt) = cipher12.decrypt(
        nonce12.into(),
        Payload {
            msg: ciphertext_and_tag12,
            aad: salt,
        },
    ) {
        return Ok(DecryptedBytes {
            plaintext: Zeroizing::new(pt),
            method: METHOD_AES256_GCM,
            authenticated: true,
        });
    }

    if let Ok(pt) = cipher12.decrypt(
        nonce12.into(),
        Payload {
            msg: ciphertext_and_tag12,
            aad: &[],
        },
    ) {
        return Ok(DecryptedBytes {
            plaintext: Zeroizing::new(pt),
            method: METHOD_AES256_GCM,
            authenticated: true,
        });
    }

    Err(CryptoError::AuthenticationFailed)
}

pub fn decrypt_legacy_cbc(
    b64_value: &str,
    password: &str,
    max_b64_bytes: usize,
) -> Result<DecryptedBytes, CryptoError> {
    let raw = decode_base64_bounded(b64_value, max_b64_bytes)?;
    if raw.len() < CBC_IV_LEN + 16 || !(raw.len() - CBC_IV_LEN).is_multiple_of(16) {
        return Err(CryptoError::InvalidCiphertextLength);
    }

    let mut key = Zeroizing::new([0u8; 16]);
    let digest = Md5::digest(password.as_bytes());
    key.copy_from_slice(&digest);

    let iv = &raw[..CBC_IV_LEN];
    let ciphertext = &raw[CBC_IV_LEN..];

    let decryptor = cbc::Decryptor::<Aes128>::new_from_slices(&*key, iv)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let pt = decryptor
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(DecryptedBytes {
        plaintext: Zeroizing::new(pt),
        method: METHOD_LEGACY_AES128_CBC,
        authenticated: false,
    })
}

pub fn decrypt_blob(
    suite: CipherSuite,
    b64_value: &str,
    password: &str,
    max_b64_bytes: usize,
) -> Result<DecryptedBytes, CryptoError> {
    match suite {
        CipherSuite::Aes256Gcm { kdf_iterations } => {
            decrypt_modern_gcm(b64_value, password, kdf_iterations, max_b64_bytes)
        }
        CipherSuite::LegacyAes128Cbc => decrypt_legacy_cbc(b64_value, password, max_b64_bytes),
        CipherSuite::Unsupported => Err(CryptoError::UnsupportedCipher),
    }
}

pub fn verify_canary(
    suite: CipherSuite,
    protected_b64: &str,
    password: &str,
) -> Result<bool, CryptoError> {
    match decrypt_blob(suite, protected_b64, password, MAX_PASSWORD_B64_BYTES) {
        Ok(decrypted) => Ok(decrypted.plaintext.as_slice() == PROTECTED_CANARY.as_bytes()),
        Err(CryptoError::AuthenticationFailed | CryptoError::DecryptionFailed) => Ok(false),
        Err(other) => Err(other),
    }
}

pub fn decode_password_utf8(plaintext: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, CryptoError> {
    if plaintext.len() > MAX_PASSWORD_PLAINTEXT_BYTES {
        return Err(CryptoError::InvalidSecretEncoding);
    }
    let text = std::str::from_utf8(&plaintext).map_err(|_| CryptoError::InvalidSecretEncoding)?;
    if text.chars().any(char::is_control) {
        return Err(CryptoError::InvalidSecretEncoding);
    }
    Ok(Zeroizing::new(text.to_owned()))
}
