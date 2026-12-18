//! OneDrive `general.keystore` parser and AES-128-CBC (and AES-256-CBC)
//! zero-IV PKCS#7 string de-obfuscation.

use aes::{Aes128, Aes256};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use serde_json::Value;
use std::borrow::Cow;
use zeroize::Zeroizing;

pub const MAX_KEYSTORE_BYTES: u64 = 1024 * 1024;
pub const MAX_KEYSTORE_KEYS: usize = 64;
pub const MAX_CIPHERTEXT_BYTES: usize = 4096;
const ZERO_IV: [u8; 16] = [0u8; 16];

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreError {
    Malformed,
    LimitExceeded,
}

#[derive(Clone)]
pub enum KeystoreKey {
    Aes128(Zeroizing<[u8; 16]>),
    Aes256(Zeroizing<[u8; 32]>),
}

impl std::fmt::Debug for KeystoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aes128(_) => f.write_str("KeystoreKey::Aes128([REDACTED])"),
            Self::Aes256(_) => f.write_str("KeystoreKey::Aes256([REDACTED])"),
        }
    }
}

impl KeystoreKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeystoreError> {
        match bytes.len() {
            16 => {
                let mut key = Zeroizing::new([0u8; 16]);
                key.copy_from_slice(bytes);
                Ok(Self::Aes128(key))
            }
            32 => {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(bytes);
                Ok(Self::Aes256(key))
            }
            _ => Err(KeystoreError::Malformed),
        }
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, KeystoreError> {
        if (hex_str.len() != 32 && hex_str.len() != 64)
            || !hex_str.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(KeystoreError::Malformed);
        }
        let decoded = Zeroizing::new(hex::decode(hex_str).map_err(|_| KeystoreError::Malformed)?);
        Self::from_bytes(&decoded)
    }

    fn decrypt_pkcs7(&self, ciphertext: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if ciphertext.is_empty()
            || ciphertext.len() > MAX_CIPHERTEXT_BYTES
            || !ciphertext.len().is_multiple_of(16)
        {
            return None;
        }
        let mut buf = Zeroizing::new(ciphertext.to_vec());
        let plain_len = match self {
            Self::Aes128(k) => {
                let dec = Aes128CbcDec::new_from_slices(k.as_ref(), &ZERO_IV).ok()?;
                dec.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?.len()
            }
            Self::Aes256(k) => {
                let dec = Aes256CbcDec::new_from_slices(k.as_ref(), &ZERO_IV).ok()?;
                dec.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?.len()
            }
        };
        buf.truncate(plain_len);
        Some(buf)
    }
}

/// Parses OneDrive `general.keystore` JSON bytes (array of `{ "Key": "<base64>", ... }`
/// or a single `{ "Key": "<base64>", ... }` object).
pub fn parse_keystore_bytes(bytes: &[u8]) -> Result<Vec<KeystoreKey>, KeystoreError> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_KEYSTORE_BYTES {
        return Err(KeystoreError::LimitExceeded);
    }
    let text = decode_keystore_text(bytes)?;
    let value: Value = serde_json::from_str(&text).map_err(|_| KeystoreError::Malformed)?;
    let mut keys = Vec::new();
    match value {
        Value::Array(entries) => {
            if entries.is_empty() {
                return Err(KeystoreError::Malformed);
            }
            if entries.len() > MAX_KEYSTORE_KEYS {
                return Err(KeystoreError::LimitExceeded);
            }
            for entry in entries {
                keys.push(extract_key_from_object(&entry)?);
            }
        }
        Value::Object(_) => {
            keys.push(extract_key_from_object(&value)?);
        }
        _ => return Err(KeystoreError::Malformed),
    }
    Ok(keys)
}

fn extract_key_from_object(value: &Value) -> Result<KeystoreKey, KeystoreError> {
    let obj = value.as_object().ok_or(KeystoreError::Malformed)?;
    let key_b64 = obj
        .get("Key")
        .or_else(|| obj.get("key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or(KeystoreError::Malformed)?;
    let decoded = decode_base64_bounded(key_b64, 64).ok_or(KeystoreError::Malformed)?;
    KeystoreKey::from_bytes(&decoded)
}

fn decode_keystore_text(bytes: &[u8]) -> Result<Zeroizing<String>, KeystoreError> {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        if !bytes.len().is_multiple_of(2) {
            return Err(KeystoreError::Malformed);
        }
        let le = bytes[0] == 0xff;
        let payload = &bytes[2..];
        let mut out = Zeroizing::new(String::with_capacity(payload.len() / 2));
        let iter = payload.chunks_exact(2).map(|p| {
            if le {
                u16::from_le_bytes([p[0], p[1]])
            } else {
                u16::from_be_bytes([p[0], p[1]])
            }
        });
        for ch in char::decode_utf16(iter) {
            out.push(ch.map_err(|_| KeystoreError::Malformed)?);
        }
        Ok(out)
    } else {
        let stripped = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        let s = std::str::from_utf8(stripped).map_err(|_| KeystoreError::Malformed)?;
        Ok(Zeroizing::new(s.to_owned()))
    }
}

pub fn decode_base64_bounded(token: &str, max_decoded: usize) -> Option<Zeroizing<Vec<u8>>> {
    if token.is_empty() || token.len() > max_decoded.saturating_mul(2) + 8 {
        return None;
    }
    let decoded = STANDARD
        .decode(token)
        .or_else(|_| URL_SAFE.decode(token))
        .or_else(|_| STANDARD_NO_PAD.decode(token))
        .or_else(|_| URL_SAFE_NO_PAD.decode(token))
        .ok()?;
    let decoded = Zeroizing::new(decoded);
    if decoded.len() > max_decoded {
        return None;
    }
    Some(decoded)
}

/// Attempts to de-obfuscate a raw 16-byte-aligned AES-CBC ciphertext using any
/// loaded keystore key, validating PKCS#7 padding and clean printable UTF-8 or UTF-16LE text.
pub fn deobfuscate_ciphertext(ciphertext: &[u8], keys: &[KeystoreKey]) -> Option<String> {
    if ciphertext.is_empty()
        || ciphertext.len() > MAX_CIPHERTEXT_BYTES
        || !ciphertext.len().is_multiple_of(16)
    {
        return None;
    }
    for key in keys {
        if let Some(plain) = key.decrypt_pkcs7(ciphertext)
            && let Some(text) = decode_clean_plaintext(&plain)
        {
            return Some(text);
        }
    }
    None
}

/// Attempts to Base64-decode and AES-CBC de-obfuscate a candidate obfuscated token.
pub fn deobfuscate_base64_token(token: &str, keys: &[KeystoreKey]) -> Option<String> {
    if token.len() < 22 || token.len() > 8192 {
        return None;
    }
    let decoded = decode_base64_bounded(token, MAX_CIPHERTEXT_BYTES)?;
    if decoded.len() < 16 || !decoded.len().is_multiple_of(16) {
        return None;
    }
    deobfuscate_ciphertext(&decoded, keys)
}

/// Validates and decodes decrypted OneDrive ODL plaintext as either UTF-8 or UTF-16LE.
///
/// Rejects embedded NULs (in UTF-8), control characters, replacement chars,
/// private-use code points, and random binary garbage from wrong-key trials.
pub fn decode_clean_plaintext(plain: &[u8]) -> Option<String> {
    if plain.is_empty() {
        return None;
    }
    // 1. Try UTF-8 (strip at most trailing NUL terminators).
    let trimmed_utf8 = strip_trailing_nuls(plain);
    if !trimmed_utf8.is_empty()
        && !trimmed_utf8.contains(&0)
        && let Ok(s) = std::str::from_utf8(trimmed_utf8)
        && is_plausible_utf8_text(s)
    {
        return Some(s.to_owned());
    }

    // 2. Try UTF-16LE (common on Windows OneDrive clients).
    if plain.len() >= 4 && plain.len().is_multiple_of(2) {
        let mut units: Vec<u16> = plain
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        if units.is_empty() || units.contains(&0) {
            return None;
        }
        let mut s = String::with_capacity(units.len());
        for ch in char::decode_utf16(units) {
            s.push(ch.ok()?);
        }
        if is_plausible_utf16_text(&s) {
            return Some(s);
        }
    }

    None
}

fn strip_trailing_nuls(mut slice: &[u8]) -> &[u8] {
    while let Some(&0) = slice.last() {
        slice = &slice[..slice.len() - 1];
    }
    slice
}

fn is_disallowed_char(c: char) -> bool {
    let code = c as u32;
    c.is_control()
        || c == '\u{FFFD}'
        || (0xE000..=0xF8FF).contains(&code)
        || (0xF0000..=0x10FFFF).contains(&code)
        || (0xFDD0..=0xFDEF).contains(&code)
        || (code & 0xFFFF) >= 0xFFFE
}

fn is_printable_ascii(c: char) -> bool {
    (0x20..=0x7E).contains(&(c as u32))
}

fn is_plausible_utf8_text(s: &str) -> bool {
    let char_count = s.chars().count();
    if char_count == 0 || char_count > 2048 {
        return false;
    }
    if char_count == 1 {
        return s.chars().all(|c| c.is_ascii_alphanumeric());
    }
    let mut good = 0usize;
    let mut non_ws = 0usize;
    for c in s.chars() {
        if is_disallowed_char(c) {
            return false;
        }
        if !c.is_whitespace() {
            non_ws += 1;
        }
        if is_printable_ascii(c) || c.is_alphanumeric() {
            good += 1;
        }
    }
    non_ws > 0 && good * 100 >= char_count * 85
}

fn is_plausible_utf16_text(s: &str) -> bool {
    let char_count = s.chars().count();
    if char_count < 2 || char_count > 2048 {
        return false;
    }
    let mut ascii_count = 0usize;
    let mut latin_or_ascii = 0usize;
    let mut non_ws = 0usize;
    for c in s.chars() {
        if is_disallowed_char(c) {
            return false;
        }
        if !c.is_whitespace() {
            non_ws += 1;
        }
        if is_printable_ascii(c) {
            ascii_count += 1;
            latin_or_ascii += 1;
        } else if (c as u32) <= 0x024F && (c.is_alphanumeric() || c.is_ascii_punctuation()) {
            latin_or_ascii += 1;
        } else if !c.is_alphanumeric() && !matches!(c, '·' | '—' | '–' | '•' | '°') {
            return false;
        }
    }
    if non_ws == 0 {
        return false;
    }
    // Require either predominantly printable ASCII/Latin, or at least half printable ASCII
    // (covers international filenames with ASCII extensions/paths while blocking random BMP noise).
    latin_or_ascii == char_count || ascii_count * 2 >= char_count
}

/// Encrypts a UTF-8 string using OneDrive's AES-128-CBC (zero IV, PKCS#7) scheme.
/// Provided for synthetic forensic fixture generation and unit/integration tests.
pub fn encrypt_aes128_cbc_utf8(plaintext: &str, key: &[u8; 16]) -> Vec<u8> {
    encrypt_aes128_cbc_raw(plaintext.as_bytes(), key)
}

/// Encrypts a UTF-16LE string using OneDrive's AES-128-CBC (zero IV, PKCS#7) scheme.
/// Provided for synthetic forensic fixture generation and unit/integration tests.
pub fn encrypt_aes128_cbc_utf16le(plaintext: &str, key: &[u8; 16]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(plaintext.len() * 2);
    for unit in plaintext.encode_utf16() {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    encrypt_aes128_cbc_raw(&raw, key)
}

pub fn encrypt_aes128_cbc_raw(plaintext: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let enc = Aes128CbcEnc::new_from_slices(key, &ZERO_IV).expect("valid 16-byte AES-128 key");
    let padded_len = (plaintext.len() / 16 + 1) * 16;
    let mut buf = vec![0u8; padded_len];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let ct = enc
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .expect("padded buffer sized for PKCS#7");
    ct.to_vec()
}

pub fn encode_base64_standard(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn normalize_keystore_json_snippet<'a>(raw: &'a str) -> Cow<'a, str> {
    Cow::Borrowed(raw.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_array_and_single_object_keystores() {
        let key1 = [0x11u8; 16];
        let key2 = [0x22u8; 16];
        let arr_json = format!(
            r#"[{{"Key":"{}","Version":1}},{{"Key":"{}","Version":2}}]"#,
            STANDARD.encode(key1),
            STANDARD.encode(key2)
        );
        let keys = parse_keystore_bytes(arr_json.as_bytes()).unwrap();
        assert_eq!(keys.len(), 2);

        let obj_json = format!(r#"{{"Key":"{}","Version":1}}"#, STANDARD.encode(key1));
        let keys_obj = parse_keystore_bytes(obj_json.as_bytes()).unwrap();
        assert_eq!(keys_obj.len(), 1);
    }

    #[test]
    fn rejects_malformed_keystores() {
        assert_eq!(parse_keystore_bytes(b"").unwrap_err(), KeystoreError::LimitExceeded);
        assert_eq!(parse_keystore_bytes(b"[]").unwrap_err(), KeystoreError::Malformed);
        assert_eq!(parse_keystore_bytes(b"{}").unwrap_err(), KeystoreError::Malformed);
        // 8-byte key is invalid for AES-128/256
        let bad_len = format!(r#"{{"Key":"{}"}}"#, STANDARD.encode([0xAAu8; 8]));
        assert_eq!(parse_keystore_bytes(bad_len.as_bytes()).unwrap_err(), KeystoreError::Malformed);
    }

    #[test]
    fn deobfuscates_utf8_and_utf16le_and_rejects_wrong_key() {
        let key = [0x42u8; 16];
        let wrong_key = [0x99u8; 16];
        let k_good = vec![KeystoreKey::from_bytes(&key).unwrap()];
        let k_wrong = vec![KeystoreKey::from_bytes(&wrong_key).unwrap()];

        let ct_utf8 = encrypt_aes128_cbc_utf8("Quarterly_Financials_2026.xlsx", &key);
        let b64_utf8 = encode_base64_standard(&ct_utf8);
        assert_eq!(
            deobfuscate_base64_token(&b64_utf8, &k_good).as_deref(),
            Some("Quarterly_Financials_2026.xlsx")
        );
        assert_eq!(deobfuscate_base64_token(&b64_utf8, &k_wrong), None);

        let ct_utf16 = encrypt_aes128_cbc_utf16le(r"C:\Users\alice\OneDrive\Secrets\plan.pdf", &key);
        let b64_utf16 = encode_base64_standard(&ct_utf16);
        assert_eq!(
            deobfuscate_base64_token(&b64_utf16, &k_good).as_deref(),
            Some(r"C:\Users\alice\OneDrive\Secrets\plan.pdf")
        );
        assert_eq!(
            deobfuscate_ciphertext(&ct_utf16, &k_good).as_deref(),
            Some(r"C:\Users\alice\OneDrive\Secrets\plan.pdf")
        );
        assert_eq!(deobfuscate_base64_token(&b64_utf16, &k_wrong), None);
    }

    #[test]
    fn key_debug_is_redacted() {
        let key = KeystoreKey::from_bytes(&[0xAB; 16]).unwrap();
        let dbg = format!("{key:?}");
        assert!(!dbg.contains("ab") && !dbg.contains("171"));
        assert!(dbg.contains("REDACTED"));
    }
}
