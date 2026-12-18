//! Offline WinSCP password de-obfuscation and master-password AES-256-CBC verification/decryption.
//!
//! All derived keys and intermediate plaintext buffers are zeroized on drop and
//! error variants never include secret material.

use aes::{
    Aes256,
    cipher::generic_array::GenericArray,
};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_HEX_BLOB_LEN: usize = 64 * 1024;
pub const MAX_PASSWORD_BYTES: usize = 4096;
pub const WINSCP_SALT_LEN: usize = 32;
pub const WINSCP_MAC_LEN: usize = 32;
pub const WINSCP_VERIFIER_DUMMY_LEN: usize = 32;
pub const WINSCP_VERIFIER_LEN: usize =
    WINSCP_SALT_LEN + WINSCP_VERIFIER_DUMMY_LEN + WINSCP_MAC_LEN;
const WINSCP_SIMPLE_MAGIC: u8 = 0xA3;
const WINSCP_SIMPLE_FLAG: u8 = 0xFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("password payload is malformed")]
    Malformed,
    #[error("decrypted password failed expected prefix verification")]
    PrefixMismatch,
    #[error("master password verification failed")]
    VerificationFailed,
    #[error("encrypted password MAC verification failed")]
    MacMismatch,
    #[error("decrypted password has an invalid encoding")]
    InvalidEncoding,
}

struct ClassicCursor {
    bytes: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl ClassicCursor {
    fn from_hex(hex_str: &str) -> Result<Self, CryptoError> {
        let trimmed = hex_str.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_HEX_BLOB_LEN
            || trimmed.len() % 2 != 0
            || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(CryptoError::Malformed);
        }
        let decoded = hex::decode(trimmed).map_err(|_| CryptoError::Malformed)?;
        Ok(Self {
            bytes: Zeroizing::new(decoded),
            pos: 0,
        })
    }

    fn next_char(&mut self) -> Result<u8, CryptoError> {
        let raw = *self.bytes.get(self.pos).ok_or(CryptoError::Malformed)?;
        self.pos += 1;
        let hi = raw >> 4;
        let lo = raw & 0x0F;
        Ok((!((hi << 4) + lo) ^ WINSCP_SIMPLE_MAGIC) & 0xFF)
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }
}

/// Decrypts a classic WinSCP obfuscated password hex string (`UseMasterPassword != 1`).
///
/// Supports both the `0xFF` flag UTF-8 format and the legacy non-`0xFF` format.
/// Verifies and strips the exact leading `"{user_name}{host_name}"` prefix;
/// fails closed if the prefix does not match.
pub fn decrypt_classic_password(
    hex_password: &str,
    user_name: &str,
    host_name: &str,
) -> Result<Zeroizing<String>, CryptoError> {
    let mut cursor = ClassicCursor::from_hex(hex_password)?;
    let flag = cursor.next_char()?;
    let length = if flag == WINSCP_SIMPLE_FLAG {
        let _version = cursor.next_char()?;
        cursor.next_char()? as usize
    } else {
        flag as usize
    };
    let skip = cursor.next_char()? as usize;
    let needed = skip.checked_add(length).ok_or(CryptoError::Malformed)?;
    if cursor.remaining() < needed {
        return Err(CryptoError::Malformed);
    }
    for _ in 0..skip {
        let _ = cursor.next_char()?;
    }
    let mut plain_bytes = Zeroizing::new(Vec::with_capacity(length));
    for _ in 0..length {
        plain_bytes.push(cursor.next_char()?);
    }
    let plain_text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *plain_bytes))
            .map_err(|_| CryptoError::InvalidEncoding)?,
    );
    strip_verified_prefix(plain_text.as_str(), user_name, host_name)
}

/// Verifies a supplied master password against WinSCP's `MasterPasswordVerifier` hex string.
///
/// Format: 96 raw bytes (`salt[32] || dummy[32] || mac[32]`).
/// Key derivation: `SHA-256(salt || master_password_utf8)`.
/// Encryption: `AES-256-CBC(key, iv = 0^16, dummy)` (no padding, 2 AES blocks).
/// Integrity tag: `SHA-256(key || ciphertext)`.
pub fn verify_master_password(
    master_password: &str,
    verifier_hex: &str,
) -> Result<(), CryptoError> {
    let bytes = decode_bounded_hex(verifier_hex)?;
    if bytes.len() != WINSCP_VERIFIER_LEN {
        return Err(CryptoError::Malformed);
    }
    let salt = &bytes[..WINSCP_SALT_LEN];
    let dummy = &bytes[WINSCP_SALT_LEN..WINSCP_SALT_LEN + WINSCP_VERIFIER_DUMMY_LEN];
    let stored_mac = &bytes[WINSCP_SALT_LEN + WINSCP_VERIFIER_DUMMY_LEN..];

    let key = derive_master_key(master_password, salt);
    let mut block = Zeroizing::new([0u8; WINSCP_VERIFIER_DUMMY_LEN]);
    block.copy_from_slice(dummy);
    let iv = [0u8; 16];
    cbc::Encryptor::<Aes256>::new(GenericArray::from_slice(&*key), (&iv).into())
        .encrypt_padded_mut::<NoPadding>(&mut *block, WINSCP_VERIFIER_DUMMY_LEN)
        .map_err(|_| CryptoError::Malformed)?;
    let expected_mac = compute_mac(&key, &*block);
    if !ct_eq(&expected_mac, stored_mac) {
        return Err(CryptoError::VerificationFailed);
    }
    Ok(())
}

/// Decrypts a master-password-protected WinSCP session password hex blob.
///
/// Format: `salt[32] || ciphertext[16*k, k >= 1] || mac[32]` (minimum 80 bytes).
/// Verifies the SHA-256 MAC in constant time before decrypting with AES-256-CBC
/// (zero IV), then verifies the exact `{user_name}{host_name}` prefix (supporting
/// either direct UTF-8 `"{user_name}{host_name}{password}"` or nested classic
/// obfuscation inside the authenticated AES payload).
pub fn decrypt_master_password_blob(
    master_password: &str,
    blob_hex: &str,
    user_name: &str,
    host_name: &str,
) -> Result<Zeroizing<String>, CryptoError> {
    let bytes = decode_bounded_hex(blob_hex)?;
    let min_len = WINSCP_SALT_LEN + 16 + WINSCP_MAC_LEN;
    if bytes.len() < min_len {
        return Err(CryptoError::Malformed);
    }
    let ciphertext_len = bytes.len() - WINSCP_SALT_LEN - WINSCP_MAC_LEN;
    if ciphertext_len % 16 != 0 {
        return Err(CryptoError::Malformed);
    }
    let salt = &bytes[..WINSCP_SALT_LEN];
    let ciphertext = &bytes[WINSCP_SALT_LEN..bytes.len() - WINSCP_MAC_LEN];
    let stored_mac = &bytes[bytes.len() - WINSCP_MAC_LEN..];

    let key = derive_master_key(master_password, salt);
    let expected_mac = compute_mac(&key, ciphertext);
    if !ct_eq(&expected_mac, stored_mac) {
        return Err(CryptoError::MacMismatch);
    }

    let mut plain = Zeroizing::new(ciphertext.to_vec());
    let iv = [0u8; 16];
    cbc::Decryptor::<Aes256>::new(GenericArray::from_slice(&*key), (&iv).into())
        .decrypt_padded_mut::<NoPadding>(&mut plain)
        .map_err(|_| CryptoError::Malformed)?;

    unpad_aes_plaintext(&mut plain);

    let plain_text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *plain)).map_err(|_| CryptoError::InvalidEncoding)?,
    );

    if let Ok(password) = strip_verified_prefix(plain_text.as_str(), user_name, host_name) {
        return Ok(password);
    }
    if let Ok(password) = decrypt_classic_password(plain_text.as_str(), user_name, host_name) {
        return Ok(password);
    }
    Err(CryptoError::PrefixMismatch)
}

fn strip_verified_prefix(
    plain_text: &str,
    user_name: &str,
    host_name: &str,
) -> Result<Zeroizing<String>, CryptoError> {
    let expected_prefix = format!("{user_name}{host_name}");
    let Some(password) = plain_text.strip_prefix(&expected_prefix) else {
        return Err(CryptoError::PrefixMismatch);
    };
    if password.len() > MAX_PASSWORD_BYTES || password.contains('\0') {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(Zeroizing::new(password.to_owned()))
}

fn unpad_aes_plaintext(buf: &mut Vec<u8>) {
    let Some(&last) = buf.last() else {
        return;
    };
    if last == 0 {
        while buf.last() == Some(&0) {
            buf.pop();
        }
        return;
    }
    let pad = last as usize;
    if (1..=16).contains(&pad)
        && buf.len() >= pad
        && buf[buf.len() - pad..].iter().all(|&b| b == last)
    {
        buf.truncate(buf.len() - pad);
    }
}

fn decode_bounded_hex(hex_str: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_HEX_BLOB_LEN
        || trimmed.len() % 2 != 0
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CryptoError::Malformed);
    }
    hex::decode(trimmed)
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Malformed)
}

fn derive_master_key(master_password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(master_password.as_bytes());
    let digest = hasher.finalize();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest);
    key
}

fn compute_mac(key: &[u8; 32], ciphertext: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(ciphertext);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;

    fn classic_encode_byte(b: u8) -> u8 {
        (!b ^ WINSCP_SIMPLE_MAGIC) & 0xFF
    }

    pub fn encrypt_classic_v2(
        user_name: &str,
        host_name: &str,
        password: &str,
        version: u8,
        skip_bytes: &[u8],
        trailing_bytes: &[u8],
    ) -> String {
        let combined = format!("{user_name}{host_name}{password}");
        let bytes = combined.as_bytes();
        assert!(bytes.len() <= 255);
        assert!(skip_bytes.len() <= 255);
        let mut raw = Vec::new();
        raw.push(classic_encode_byte(WINSCP_SIMPLE_FLAG));
        raw.push(classic_encode_byte(version));
        raw.push(classic_encode_byte(bytes.len() as u8));
        raw.push(classic_encode_byte(skip_bytes.len() as u8));
        for &b in skip_bytes {
            raw.push(classic_encode_byte(b));
        }
        for &b in bytes {
            raw.push(classic_encode_byte(b));
        }
        for &b in trailing_bytes {
            raw.push(classic_encode_byte(b));
        }
        hex::encode_upper(raw)
    }

    pub fn encrypt_classic_legacy(
        user_name: &str,
        host_name: &str,
        password: &str,
        skip_bytes: &[u8],
    ) -> String {
        let combined = format!("{user_name}{host_name}{password}");
        let bytes = combined.as_bytes();
        assert!(bytes.len() < 0xFF);
        assert!(skip_bytes.len() <= 255);
        let mut raw = Vec::new();
        raw.push(classic_encode_byte(bytes.len() as u8));
        raw.push(classic_encode_byte(skip_bytes.len() as u8));
        for &b in skip_bytes {
            raw.push(classic_encode_byte(b));
        }
        for &b in bytes {
            raw.push(classic_encode_byte(b));
        }
        hex::encode_upper(raw)
    }

    pub fn create_master_verifier(
        master_password: &str,
        salt: [u8; 32],
        dummy: [u8; 32],
    ) -> String {
        let key = derive_master_key(master_password, &salt);
        let mut block = dummy;
        let iv = [0u8; 16];
        cbc::Encryptor::<Aes256>::new(GenericArray::from_slice(&*key), (&iv).into())
            .encrypt_padded_mut::<NoPadding>(&mut block, 32)
            .unwrap();
        let mac = compute_mac(&key, &block);
        let mut out = Vec::with_capacity(WINSCP_VERIFIER_LEN);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&dummy);
        out.extend_from_slice(&mac);
        hex::encode_upper(out)
    }

    pub fn encrypt_master_blob(
        master_password: &str,
        salt: [u8; 32],
        plaintext: &[u8],
        pkcs7_pad: bool,
    ) -> String {
        let key = derive_master_key(master_password, &salt);
        let mut buf = plaintext.to_vec();
        if pkcs7_pad {
            let pad = 16 - (buf.len() % 16);
            buf.resize(buf.len() + pad, pad as u8);
        } else {
            let rem = buf.len() % 16;
            if rem != 0 {
                buf.resize(buf.len() + (16 - rem), 0);
            } else if buf.is_empty() {
                buf.resize(16, 0);
            }
        }
        let len = buf.len();
        let iv = [0u8; 16];
        cbc::Encryptor::<Aes256>::new(GenericArray::from_slice(&*key), (&iv).into())
            .encrypt_padded_mut::<NoPadding>(&mut buf, len)
            .unwrap();
        let mac = compute_mac(&key, &buf);
        let mut out = Vec::with_capacity(32 + buf.len() + 32);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&buf);
        out.extend_from_slice(&mac);
        hex::encode_upper(out)
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;

    #[test]
    fn classic_v2_known_vector_decrypts_exact_password() {
        // Known vector derived from WinSCP Security.cpp PWALG_SIMPLE_FLAG (0xFF):
        // flag=0xFF (A3), version=0x00 (5C), len=19 (4F), skip=2 (5E),
        // skip_bytes=[0x11, 0x22] (4D, 7E),
        // payload="userexample.compass" XOR 0x5C,
        // trailing padding bytes=[0xAA, 0xBB] (F6, E7).
        let known_hex = "A35C4F5E4D7E292F392E39243D312C3039723F33312C3D2F2FF6E7";
        let password = decrypt_classic_password(known_hex, "user", "example.com").unwrap();
        assert_eq!(password.as_str(), "pass");
    }

    #[test]
    fn classic_v2_roundtrip_with_utf8_and_padding() {
        let hex_pw = encrypt_classic_v2(
            "alice@corp.test",
            "sftp.corp.test",
            "S3cr3t-P@ss-é!",
            0x02,
            &[0x10, 0x20, 0x30, 0x40, 0x50],
            &[0x99; 16],
        );
        let recovered =
            decrypt_classic_password(&hex_pw, "alice@corp.test", "sftp.corp.test").unwrap();
        assert_eq!(recovered.as_str(), "S3cr3t-P@ss-é!");
    }

    #[test]
    fn classic_v2_prefix_mismatch_fails_closed() {
        let hex_pw = encrypt_classic_v2("alice", "prod.example", "TopSecret!", 0x00, &[1, 2], &[]);
        let err = decrypt_classic_password(&hex_pw, "bob", "prod.example").unwrap_err();
        assert_eq!(err, CryptoError::PrefixMismatch);
        assert!(!err.to_string().contains("TopSecret"));
    }

    #[test]
    fn classic_legacy_format_decrypts_and_verifies_prefix() {
        let hex_pw = encrypt_classic_legacy("admin", "10.0.0.5", "LegacyPass99", &[0x07, 0x08, 0x09]);
        let recovered = decrypt_classic_password(&hex_pw, "admin", "10.0.0.5").unwrap();
        assert_eq!(recovered.as_str(), "LegacyPass99");

        let err = decrypt_classic_password(&hex_pw, "admin", "10.0.0.6").unwrap_err();
        assert_eq!(err, CryptoError::PrefixMismatch);
    }

    #[test]
    fn master_password_verifier_and_aes_cbc_decrypt_roundtrip() {
        let master = "MasterVaultPhrase!2026";
        let verifier = create_master_verifier(master, [0x11; 32], [0x22; 32]);
        assert!(verify_master_password(master, &verifier).is_ok());
        assert_eq!(
            verify_master_password("WrongMasterPassword", &verifier).unwrap_err(),
            CryptoError::VerificationFailed
        );

        let blob_zero_pad =
            encrypt_master_blob(master, [0x33; 32], b"deployprod.internalSuperSecret42", false);
        let recovered =
            decrypt_master_password_blob(master, &blob_zero_pad, "deploy", "prod.internal")
                .unwrap();
        assert_eq!(recovered.as_str(), "SuperSecret42");

        let blob_pkcs7 =
            encrypt_master_blob(master, [0x44; 32], b"deployprod.internalAnotherKey#7", true);
        let recovered2 =
            decrypt_master_password_blob(master, &blob_pkcs7, "deploy", "prod.internal").unwrap();
        assert_eq!(recovered2.as_str(), "AnotherKey#7");

        // Nested classic obfuscation inside AES-256-CBC payload
        let nested_classic =
            encrypt_classic_v2("deploy", "prod.internal", "NestedSecret!", 0x00, &[5, 6], &[]);
        let blob_nested =
            encrypt_master_blob(master, [0x55; 32], nested_classic.as_bytes(), false);
        let recovered3 =
            decrypt_master_password_blob(master, &blob_nested, "deploy", "prod.internal").unwrap();
        assert_eq!(recovered3.as_str(), "NestedSecret!");

        // Wrong master password fails closed on MAC mismatch
        assert_eq!(
            decrypt_master_password_blob("WrongMaster", &blob_zero_pad, "deploy", "prod.internal")
                .unwrap_err(),
            CryptoError::MacMismatch
        );

        // Tampered ciphertext byte fails closed on MAC mismatch
        let mut tampered = hex::decode(&blob_zero_pad).unwrap();
        tampered[40] ^= 0x01;
        let tampered_hex = hex::encode(tampered);
        assert_eq!(
            decrypt_master_password_blob(master, &tampered_hex, "deploy", "prod.internal")
                .unwrap_err(),
            CryptoError::MacMismatch
        );
    }
}
