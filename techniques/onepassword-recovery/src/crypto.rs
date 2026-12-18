//! 1Password OPVault cryptographic primitives:
//! - PBKDF2-HMAC-SHA512 profile key derivation (bounded iterations)
//! - OPDATA01 authenticated decryption (HMAC-SHA256-then-AES-256-CBC, left-padded)
//! - OPVault item key (`k`) authenticated decryption (HMAC-SHA256-then-AES-256-CBC)

use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;
use zeroize::Zeroizing;

pub const OPDATA01_MAGIC: &[u8; 8] = b"opdata01";
pub const OPDATA01_HEADER_LEN: usize = 8 + 8 + 16; // magic(8) + plaintext_len(8) + iv(16)
pub const OPDATA01_MAC_LEN: usize = 32;
pub const OPDATA01_MIN_LEN: usize = OPDATA01_HEADER_LEN + 16 + OPDATA01_MAC_LEN; // 80 bytes
pub const ITEM_KEY_LEN: usize = 16 + 64 + 32; // iv(16) + ciphertext(64) + hmac_sha256(32) = 112 bytes

pub const MIN_PBKDF2_ITERATIONS: u64 = 1;
pub const MAX_PBKDF2_ITERATIONS: u64 = 5_000_000;
pub const MAX_SALT_BYTES: usize = 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("PBKDF2 iteration count exceeds safe recovery bounds")]
    WorkFactorLimit,
    #[error("authenticated decryption failed")]
    AuthenticationFailed,
    #[error("malformed cryptographic envelope")]
    Malformed,
}

/// A 64-byte split key pair: 32-byte AES-256 encryption key and 32-byte HMAC-SHA256 key.
/// Automatically zeroized on drop.
pub struct KeyPair {
    pub enc: Zeroizing<[u8; 32]>,
    pub mac: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyPair([REDACTED])")
    }
}

impl KeyPair {
    pub fn from_64(bytes: &[u8; 64]) -> Self {
        let mut enc = Zeroizing::new([0u8; 32]);
        let mut mac = Zeroizing::new([0u8; 32]);
        enc.copy_from_slice(&bytes[0..32]);
        mac.copy_from_slice(&bytes[32..64]);
        Self { enc, mac }
    }
}

/// Validate PBKDF2 iteration count against DoS bounds (`1..=5_000_000`).
pub fn validate_iterations(iterations: u64) -> Result<u32, CryptoError> {
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err(CryptoError::WorkFactorLimit);
    }
    u32::try_from(iterations).map_err(|_| CryptoError::WorkFactorLimit)
}

/// Derive the 64-byte profile key via PBKDF2-HMAC-SHA512 and split into `(derived_enc, derived_mac)`.
pub fn derive_profile_keys(
    password: &str,
    salt: &[u8],
    iterations: u64,
) -> Result<KeyPair, CryptoError> {
    let rounds = validate_iterations(iterations)?;
    if salt.is_empty() || salt.len() > MAX_SALT_BYTES {
        return Err(CryptoError::Malformed);
    }
    let mut derived = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac::<Sha512>(password.as_bytes(), salt, rounds, &mut *derived);
    Ok(KeyPair::from_64(&derived))
}

/// Decode a standard base64 string (ignoring surrounding ASCII whitespace) into a zeroizing buffer.
pub fn decode_base64_zeroizing(encoded: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::Malformed);
    }
    let raw = BASE64
        .decode(trimmed)
        .map_err(|_| CryptoError::Malformed)?;
    Ok(Zeroizing::new(raw))
}

/// Authenticate and decrypt an OPDATA01 binary blob.
///
/// Format:
/// `b"opdata01" (8B) || plaintext_len: u64 LE (8B) || iv (16B) || ciphertext (N*16B) || hmac_sha256 (32B)`
///
/// HMAC-SHA256 is verified in constant time over `blob[0..len-32]` BEFORE decryption.
/// OPVault pads on the LEFT with random bytes, so the plaintext is the LAST `plaintext_len` bytes.
pub fn decrypt_opdata01(blob: &[u8], keys: &KeyPair) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() < OPDATA01_MIN_LEN {
        return Err(CryptoError::Malformed);
    }
    if &blob[0..8] != OPDATA01_MAGIC {
        return Err(CryptoError::Malformed);
    }

    let mac_offset = blob.len() - OPDATA01_MAC_LEN;
    let authenticated_data = &blob[..mac_offset];
    let tag = &blob[mac_offset..];

    // Constant-time HMAC-SHA256 verification BEFORE decryption.
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*keys.mac)
        .map_err(|_| CryptoError::Malformed)?;
    mac.update(authenticated_data);
    mac.verify_slice(tag)
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let plaintext_len = u64::from_le_bytes(
        blob[8..16]
            .try_into()
            .map_err(|_| CryptoError::Malformed)?,
    );
    let iv = &blob[16..32];
    let ciphertext = &blob[32..mac_offset];

    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(CryptoError::Malformed);
    }
    if plaintext_len > ciphertext.len() as u64 {
        return Err(CryptoError::Malformed);
    }

    let mut decrypted = Zeroizing::new(ciphertext.to_vec());
    cbc::Decryptor::<Aes256>::new_from_slices(&*keys.enc, iv)
        .map_err(|_| CryptoError::Malformed)?
        .decrypt_padded_mut::<NoPadding>(&mut decrypted)
        .map_err(|_| CryptoError::Malformed)?;

    let pt_len = plaintext_len as usize;
    let start = decrypted.len() - pt_len;
    let plaintext = Zeroizing::new(decrypted[start..].to_vec());
    Ok(plaintext)
}

/// Base64-decode and decrypt an OPDATA01 string.
pub fn decrypt_opdata01_b64(
    encoded: &str,
    keys: &KeyPair,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let blob = decode_base64_zeroizing(encoded)?;
    decrypt_opdata01(&blob, keys)
}

/// Unwrap `profile.masterKey` or `profile.overviewKey`:
/// OPDATA01 decrypt with `derived` -> `SHA-512(plaintext)` -> `(enc[0..32], mac[32..64])`.
pub fn unwrap_profile_key(opdata_b64: &str, derived: &KeyPair) -> Result<KeyPair, CryptoError> {
    let unwrapped = decrypt_opdata01_b64(opdata_b64, derived)?;
    if unwrapped.is_empty() {
        return Err(CryptoError::Malformed);
    }
    let mut hash = Zeroizing::new([0u8; 64]);
    hash.copy_from_slice(&Sha512::digest(&*unwrapped));
    Ok(KeyPair::from_64(&hash))
}

/// Authenticate and decrypt an OPVault band item key (`k`).
///
/// Format: `[iv: 16B][ciphertext: 64B][hmac_sha256: 32B]` (total 112 bytes).
/// HMAC-SHA256 is verified over `iv || ciphertext` BEFORE AES-256-CBC decryption.
pub fn decrypt_item_key(item_key_b64: &str, master: &KeyPair) -> Result<KeyPair, CryptoError> {
    let raw = decode_base64_zeroizing(item_key_b64)?;
    if raw.len() != ITEM_KEY_LEN {
        return Err(CryptoError::Malformed);
    }

    // Constant-time HMAC-SHA256 verification BEFORE decryption.
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*master.mac)
        .map_err(|_| CryptoError::Malformed)?;
    mac.update(&raw[..80]);
    mac.verify_slice(&raw[80..112])
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let iv = &raw[0..16];
    let mut decrypted = Zeroizing::new([0u8; 64]);
    decrypted.copy_from_slice(&raw[16..80]);

    cbc::Decryptor::<Aes256>::new_from_slices(&*master.enc, iv)
        .map_err(|_| CryptoError::Malformed)?
        .decrypt_padded_mut::<NoPadding>(&mut *decrypted)
        .map_err(|_| CryptoError::Malformed)?;

    Ok(KeyPair::from_64(&decrypted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockEncryptMut;

    fn encrypt_opdata01_test(plaintext: &[u8], iv: [u8; 16], keys: &KeyPair) -> Vec<u8> {
        let block_multiple = ((plaintext.len() + 16) / 16) * 16;
        let pad_len = block_multiple - plaintext.len();
        let mut padded = Vec::with_capacity(block_multiple);
        for i in 0..pad_len {
            padded.push(((i * 37 + 11) & 0xff) as u8);
        }
        padded.extend_from_slice(plaintext);

        let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&*keys.enc, &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<NoPadding>(&padded);

        let mut out = Vec::with_capacity(8 + 8 + 16 + ciphertext.len() + 32);
        out.extend_from_slice(OPDATA01_MAGIC);
        out.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*keys.mac).unwrap();
        mac.update(&out);
        out.extend_from_slice(&mac.finalize().into_bytes());
        out
    }

    fn encrypt_item_key_test(item_key_64: &[u8; 64], iv: [u8; 16], master: &KeyPair) -> String {
        let ct = cbc::Encryptor::<Aes256>::new_from_slices(&*master.enc, &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<NoPadding>(item_key_64);
        assert_eq!(ct.len(), 64);
        let mut out = Vec::with_capacity(ITEM_KEY_LEN);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*master.mac).unwrap();
        mac.update(&out);
        out.extend_from_slice(&mac.finalize().into_bytes());
        BASE64.encode(out)
    }

    #[test]
    fn opdata01_roundtrip_and_tamper_rejection() {
        let keys = derive_profile_keys("correct-horse-battery", b"0123456789abcdef", 1000).unwrap();
        let plaintext = b"{\"title\":\"Bank Login\",\"url\":\"https://bank.example\"}";
        let blob = encrypt_opdata01_test(plaintext, [0x42; 16], &keys);

        let decrypted = decrypt_opdata01(&blob, &keys).unwrap();
        assert_eq!(&*decrypted, plaintext);

        // Wrong password must fail authentication before decryption
        let wrong_keys = derive_profile_keys("wrong-pass", b"0123456789abcdef", 1000).unwrap();
        assert_eq!(
            decrypt_opdata01(&blob, &wrong_keys).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Tampered ciphertext byte must fail authentication
        let mut tampered_ct = blob.clone();
        tampered_ct[35] ^= 0x01;
        assert_eq!(
            decrypt_opdata01(&tampered_ct, &keys).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Tampered HMAC byte must fail authentication
        let mut tampered_mac = blob.clone();
        let last = tampered_mac.len() - 1;
        tampered_mac[last] ^= 0x80;
        assert_eq!(
            decrypt_opdata01(&tampered_mac, &keys).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Tampered plaintext_len must fail authentication
        let mut tampered_len = blob.clone();
        tampered_len[8] ^= 0x01;
        assert_eq!(
            decrypt_opdata01(&tampered_len, &keys).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn item_key_roundtrip_and_tamper_rejection() {
        let derived = derive_profile_keys("vault-pass", b"saltsaltsaltsalt", 100).unwrap();
        let master_blob = encrypt_opdata01_test(&[0xAB; 256], [0x11; 16], &derived);
        let master = unwrap_profile_key(&BASE64.encode(&master_blob), &derived).unwrap();

        let item_secret = [0x55u8; 64];
        let k_b64 = encrypt_item_key_test(&item_secret, [0x22; 16], &master);
        let recovered = decrypt_item_key(&k_b64, &master).unwrap();
        assert_eq!(&*recovered.enc, &item_secret[0..32]);
        assert_eq!(&*recovered.mac, &item_secret[32..64]);

        // Tampered HMAC fails
        let mut raw = BASE64.decode(&k_b64).unwrap();
        raw[100] ^= 0xFF;
        assert_eq!(
            decrypt_item_key(&BASE64.encode(&raw), &master).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn iteration_cap_enforced_before_pbkdf2() {
        assert_eq!(
            derive_profile_keys("pw", b"salt", 0).unwrap_err(),
            CryptoError::WorkFactorLimit
        );
        assert_eq!(
            derive_profile_keys("pw", b"salt", MAX_PBKDF2_ITERATIONS + 1).unwrap_err(),
            CryptoError::WorkFactorLimit
        );
        assert!(validate_iterations(MAX_PBKDF2_ITERATIONS).is_ok());
    }
}
