//! EncFS v6 (`.encfs6.xml`) strict XML parser and offline volume-key verification:
//! - Strict `roxmltree` parsing with `allow_dtd: false`
//! - Bounded PBKDF2-HMAC-SHA1 (`1..=5_000_000` iterations)
//! - EncFS `SSL_Cipher::streamDecode` (unshuffle + CFB + flip + unshuffle + CFB) for AES-128/192/256 and Blowfish
//! - Constant-time 32-bit HMAC-SHA1 volume key checksum verification (`MAC_32`)

use crate::crypto::{
    aes_cfb128_decrypt_in_place, aes_cfb128_encrypt_in_place, blowfish_cfb64_decrypt_in_place,
    blowfish_cfb64_encrypt_in_place,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use roxmltree::{Document, Node, ParsingOptions};
use sha1::Sha1;
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

type HmacSha1 = Hmac<Sha1>;

/// Maximum allowed PBKDF2-HMAC-SHA1 iterations (DoS bound).
pub const MAX_ENCFS_KDF_ITERATIONS: u32 = 5_000_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EncfsError {
    #[error("XML document contains a disallowed DTD declaration")]
    DtdDisallowed,
    #[error("malformed EncFS XML configuration")]
    MalformedXml,
    #[error("unsupported EncFS cipher or key size")]
    UnsupportedCipher,
    #[error("EncFS KDF iteration count exceeds safety bounds")]
    InvalidKdfParameters,
    #[error("wrong EncFS vault passphrase (volume key checksum mismatch)")]
    WrongPassword,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncfsCipher {
    Aes,
    Blowfish,
}

impl EncfsCipher {
    pub fn from_name(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        if lower == "ssl/aes" || lower == "aes" || lower.ends_with("/aes") {
            Some(Self::Aes)
        } else if lower == "ssl/blowfish" || lower == "blowfish" || lower.ends_with("/blowfish") {
            Some(Self::Blowfish)
        } else {
            None
        }
    }

    pub fn iv_len(self) -> usize {
        match self {
            Self::Aes => 16,
            Self::Blowfish => 8,
        }
    }

    pub fn validate_key_size_bits(self, key_bits: u32) -> bool {
        match self {
            Self::Aes => matches!(key_bits, 128 | 192 | 256),
            Self::Blowfish => (32..=448).contains(&key_bits) && key_bits.is_multiple_of(8),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedEncfsConfig {
    pub version: Option<String>,
    pub creator: Option<String>,
    pub cipher: String,
    pub name_alg: Option<String>,
    pub key_size: u32,
    pub block_size: u32,
    pub kdf_iterations: u32,
    pub salt_data: Vec<u8>,
    pub encoded_key_data: Vec<u8>,
    pub block_mac_bytes: u32,
    pub chained_name_iv: bool,
    pub external_iv_chaining: bool,
    pub unique_iv: bool,
}

impl ParsedEncfsConfig {
    /// Strictly parse `.encfs6.xml` with `allow_dtd: false`.
    pub fn parse(bytes: &[u8]) -> Result<Self, EncfsError> {
        let text = std::str::from_utf8(bytes).map_err(|_| EncfsError::MalformedXml)?;
        let options = ParsingOptions {
            allow_dtd: false,
            ..ParsingOptions::default()
        };
        let doc = Document::parse_with_options(text, options).map_err(|err| {
            let msg = err.to_string();
            if msg.contains("DTD") {
                EncfsError::DtdDisallowed
            } else {
                EncfsError::MalformedXml
            }
        })?;

        let root = doc.root_element();
        let cfg = if root.has_tag_name("cfg") {
            root
        } else {
            root.children()
                .find(|n| n.is_element() && n.has_tag_name("cfg"))
                .ok_or(EncfsError::MalformedXml)?
        };

        let cipher = child_nested_text(cfg, "cipherAlg", "name")
            .or_else(|| child_text(cfg, "cipher"))
            .ok_or(EncfsError::MalformedXml)?
            .trim()
            .to_owned();
        if cipher.is_empty() {
            return Err(EncfsError::MalformedXml);
        }

        let name_alg = child_nested_text(cfg, "nameAlg", "name").map(|s| s.trim().to_owned());
        let version = child_text(cfg, "version").map(|s| s.trim().to_owned());
        let creator = child_text(cfg, "creator").map(|s| s.trim().to_owned());

        let key_size: u32 = child_text(cfg, "keySize")
            .ok_or(EncfsError::MalformedXml)?
            .trim()
            .parse()
            .map_err(|_| EncfsError::MalformedXml)?;
        let block_size: u32 = child_text(cfg, "blockSize")
            .ok_or(EncfsError::MalformedXml)?
            .trim()
            .parse()
            .map_err(|_| EncfsError::MalformedXml)?;
        let kdf_iterations: u32 = child_text(cfg, "kdfIterations")
            .ok_or(EncfsError::MalformedXml)?
            .trim()
            .parse()
            .map_err(|_| EncfsError::MalformedXml)?;

        let salt_b64 = child_text(cfg, "saltData").ok_or(EncfsError::MalformedXml)?;
        let encoded_key_b64 = child_text(cfg, "encodedKeyData").ok_or(EncfsError::MalformedXml)?;
        let salt_data = decode_whitespace_tolerant_b64(salt_b64).ok_or(EncfsError::MalformedXml)?;
        let encoded_key_data =
            decode_whitespace_tolerant_b64(encoded_key_b64).ok_or(EncfsError::MalformedXml)?;

        if salt_data.is_empty() || salt_data.len() > 256 || encoded_key_data.len() < 12 {
            return Err(EncfsError::MalformedXml);
        }
        if let Some(expected_salt_len) = child_text(cfg, "saltLen")
            .and_then(|s| s.trim().parse::<usize>().ok())
            && expected_salt_len != salt_data.len()
        {
            return Err(EncfsError::MalformedXml);
        }
        if let Some(expected_key_len) = child_text(cfg, "encodedKeySize")
            .and_then(|s| s.trim().parse::<usize>().ok())
            && expected_key_len != encoded_key_data.len()
        {
            return Err(EncfsError::MalformedXml);
        }

        let block_mac_bytes = child_text(cfg, "blockMACBytes")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let chained_name_iv = child_bool(cfg, "chainedNameIV").unwrap_or(false);
        let external_iv_chaining = child_bool(cfg, "externalIVChaining").unwrap_or(false);
        let unique_iv = child_bool(cfg, "uniqueIV").unwrap_or(false);

        Ok(Self {
            version,
            creator,
            cipher,
            name_alg,
            key_size,
            block_size,
            kdf_iterations,
            salt_data,
            encoded_key_data,
            block_mac_bytes,
            chained_name_iv,
            external_iv_chaining,
            unique_iv,
        })
    }

    pub fn cipher_combo_label(&self) -> String {
        format!("{}-{}-cfb", self.cipher, self.key_size)
    }

    /// Derive the user key+IV via bounded PBKDF2-HMAC-SHA1, decrypt `encodedKeyData` with
    /// EncFS stream-mode CFB, and verify the 4-byte HMAC-SHA1 checksum in constant time.
    ///
    /// Decrypted volume key material is zeroized immediately before returning.
    pub fn verify_password(
        &self,
        password: &[u8],
        cancelled: Option<&AtomicBool>,
    ) -> Result<(), EncfsError> {
        if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(EncfsError::Cancelled);
        }
        if self.kdf_iterations == 0 || self.kdf_iterations > MAX_ENCFS_KDF_ITERATIONS {
            return Err(EncfsError::InvalidKdfParameters);
        }
        let cipher = EncfsCipher::from_name(&self.cipher).ok_or(EncfsError::UnsupportedCipher)?;
        if !cipher.validate_key_size_bits(self.key_size) {
            return Err(EncfsError::UnsupportedCipher);
        }
        let key_len = (self.key_size / 8) as usize;
        let iv_len = cipher.iv_len();
        let volume_key_len = key_len + iv_len;
        if self.encoded_key_data.len() != 4 + volume_key_len {
            return Err(EncfsError::MalformedXml);
        }

        let mut user_key_buf = Zeroizing::new(vec![0u8; volume_key_len]);
        pbkdf2_hmac::<Sha1>(password, &self.salt_data, self.kdf_iterations, &mut user_key_buf);
        if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(EncfsError::Cancelled);
        }

        let (user_key, user_iv) = user_key_buf.split_at(key_len);
        let stored_checksum = u32::from_be_bytes([
            self.encoded_key_data[0],
            self.encoded_key_data[1],
            self.encoded_key_data[2],
            self.encoded_key_data[3],
        ]);

        let mut decrypted_volume_key = Zeroizing::new(self.encoded_key_data[4..].to_vec());
        stream_decode(
            cipher,
            user_key,
            user_iv,
            u64::from(stored_checksum),
            &mut decrypted_volume_key,
        )?;

        let computed_checksum = encfs_mac32(user_key, &decrypted_volume_key)?;
        let matches = stored_checksum
            .to_be_bytes()
            .ct_eq(&computed_checksum.to_be_bytes());
        if !bool::from(matches) {
            return Err(EncfsError::WrongPassword);
        }
        Ok(())
    }
}

/// EncFS `SSL_Cipher::setIVec`: `HMAC-SHA1(userKey, userIv || le64(seed))[0..iv_len]`.
fn encfs_derive_ivec(
    user_key: &[u8],
    user_iv: &[u8],
    seed: u64,
    out_iv: &mut [u8],
) -> Result<(), EncfsError> {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(user_key)
        .map_err(|_| EncfsError::UnsupportedCipher)?;
    mac.update(user_iv);
    mac.update(&seed.to_le_bytes());
    let mut digest = mac.finalize().into_bytes();
    out_iv.copy_from_slice(&digest[..out_iv.len()]);
    digest.zeroize();
    Ok(())
}

/// EncFS `SSL_Cipher::MAC_32` (folds 19 bytes of 20-byte HMAC-SHA1 into 64 bits, then XOR-folds to 32 bits).
pub fn encfs_mac32(user_key: &[u8], data: &[u8]) -> Result<u32, EncfsError> {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(user_key)
        .map_err(|_| EncfsError::UnsupportedCipher)?;
    mac.update(data);
    let mut digest = mac.finalize().into_bytes();
    let mut h = [0u8; 8];
    // Matches upstream EncFS SSL_Cipher::_MAC_64 loop (`i < mdLen - 1`, i.e. 19 bytes for SHA-1).
    for (i, &byte) in digest.iter().take(digest.len().saturating_sub(1)).enumerate() {
        h[i % 8] ^= byte;
    }
    digest.zeroize();
    let mac64 = u64::from_be_bytes(h);
    h.zeroize();
    Ok(((mac64 >> 32) as u32) ^ (mac64 as u32))
}

fn shuffle_bytes(buf: &mut [u8]) {
    for i in 0..buf.len().saturating_sub(1) {
        buf[i + 1] ^= buf[i];
    }
}

fn unshuffle_bytes(buf: &mut [u8]) {
    for i in (1..buf.len()).rev() {
        buf[i] ^= buf[i - 1];
    }
}

fn cfb_decrypt(
    cipher: EncfsCipher,
    key: &[u8],
    iv: &[u8],
    buf: &mut [u8],
) -> Result<(), EncfsError> {
    match cipher {
        EncfsCipher::Aes => {
            let iv16: &[u8; 16] = iv.try_into().map_err(|_| EncfsError::UnsupportedCipher)?;
            aes_cfb128_decrypt_in_place(key, iv16, buf).map_err(|_| EncfsError::UnsupportedCipher)
        }
        EncfsCipher::Blowfish => {
            let iv8: &[u8; 8] = iv.try_into().map_err(|_| EncfsError::UnsupportedCipher)?;
            blowfish_cfb64_decrypt_in_place(key, iv8, buf)
                .map_err(|_| EncfsError::UnsupportedCipher)
        }
    }
}

fn cfb_encrypt(
    cipher: EncfsCipher,
    key: &[u8],
    iv: &[u8],
    buf: &mut [u8],
) -> Result<(), EncfsError> {
    match cipher {
        EncfsCipher::Aes => {
            let iv16: &[u8; 16] = iv.try_into().map_err(|_| EncfsError::UnsupportedCipher)?;
            aes_cfb128_encrypt_in_place(key, iv16, buf).map_err(|_| EncfsError::UnsupportedCipher)
        }
        EncfsCipher::Blowfish => {
            let iv8: &[u8; 8] = iv.try_into().map_err(|_| EncfsError::UnsupportedCipher)?;
            blowfish_cfb64_encrypt_in_place(key, iv8, buf)
                .map_err(|_| EncfsError::UnsupportedCipher)
        }
    }
}

/// EncFS `SSL_Cipher::streamDecode`: unshuffle -> CFB(seed+1) -> flip -> unshuffle -> CFB(seed).
pub fn stream_decode(
    cipher: EncfsCipher,
    user_key: &[u8],
    user_iv: &[u8],
    seed: u64,
    buf: &mut [u8],
) -> Result<(), EncfsError> {
    let mut ivec = Zeroizing::new(vec![0u8; cipher.iv_len()]);

    unshuffle_bytes(buf);
    encfs_derive_ivec(user_key, user_iv, seed.wrapping_add(1), &mut ivec)?;
    cfb_decrypt(cipher, user_key, &ivec, buf)?;

    buf.reverse();

    unshuffle_bytes(buf);
    encfs_derive_ivec(user_key, user_iv, seed, &mut ivec)?;
    cfb_decrypt(cipher, user_key, &ivec, buf)?;
    Ok(())
}

/// EncFS `SSL_Cipher::streamEncode`: CFB(seed) -> shuffle -> flip -> CFB(seed+1) -> shuffle.
pub fn stream_encode(
    cipher: EncfsCipher,
    user_key: &[u8],
    user_iv: &[u8],
    seed: u64,
    buf: &mut [u8],
) -> Result<(), EncfsError> {
    let mut ivec = Zeroizing::new(vec![0u8; cipher.iv_len()]);

    encfs_derive_ivec(user_key, user_iv, seed, &mut ivec)?;
    cfb_encrypt(cipher, user_key, &ivec, buf)?;
    shuffle_bytes(buf);

    buf.reverse();

    encfs_derive_ivec(user_key, user_iv, seed.wrapping_add(1), &mut ivec)?;
    cfb_encrypt(cipher, user_key, &ivec, buf)?;
    shuffle_bytes(buf);
    Ok(())
}

/// Encode a synthetic EncFS volume key into `checksum[4] || stream_encode(volume_key)` (for tests).
pub fn encode_volume_key(
    cipher: EncfsCipher,
    key_size_bits: u32,
    password: &[u8],
    salt: &[u8],
    kdf_iterations: u32,
    volume_key: &[u8],
) -> Result<Vec<u8>, EncfsError> {
    let key_len = (key_size_bits / 8) as usize;
    let iv_len = cipher.iv_len();
    if volume_key.len() != key_len + iv_len {
        return Err(EncfsError::UnsupportedCipher);
    }
    let mut user_key_buf = Zeroizing::new(vec![0u8; key_len + iv_len]);
    pbkdf2_hmac::<Sha1>(password, salt, kdf_iterations, &mut user_key_buf);
    let (user_key, user_iv) = user_key_buf.split_at(key_len);

    let checksum = encfs_mac32(user_key, volume_key)?;
    let mut enc = volume_key.to_vec();
    stream_encode(cipher, user_key, user_iv, u64::from(checksum), &mut enc)?;

    let mut out = Vec::with_capacity(4 + enc.len());
    out.extend_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(&enc);
    Ok(out)
}

/// Build a synthetic `.encfs6.xml` document without DTD declarations (for tests).
pub fn build_synthetic_encfs6_xml(
    cipher_name: &str,
    key_size_bits: u32,
    block_size: u32,
    kdf_iterations: u32,
    salt: &[u8],
    encoded_key_data: &[u8],
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<boost_serialization signature="serialization::archive" version="7">
  <cfg class_id="0" tracking_level="0" version="20">
    <version>20100713</version>
    <creator>EncFS 1.9.5</creator>
    <cipherAlg class_id="1" tracking_level="0" version="0">
      <name>{cipher_name}</name>
      <major>3</major>
      <minor>0</minor>
    </cipherAlg>
    <nameAlg class_id="2" tracking_level="0" version="0">
      <name>nameio/block</name>
      <major>4</major>
      <minor>0</minor>
    </nameAlg>
    <keySize>{key_size_bits}</keySize>
    <blockSize>{block_size}</blockSize>
    <uniqueIV>1</uniqueIV>
    <chainedNameIV>1</chainedNameIV>
    <externalIVChaining>0</externalIVChaining>
    <blockMACBytes>8</blockMACBytes>
    <encodedKeySize>{}</encodedKeySize>
    <encodedKeyData>{}</encodedKeyData>
    <saltLen>{}</saltLen>
    <saltData>{}</saltData>
    <kdfIterations>{kdf_iterations}</kdfIterations>
  </cfg>
</boost_serialization>
"#,
        encoded_key_data.len(),
        STANDARD.encode(encoded_key_data),
        salt.len(),
        STANDARD.encode(salt),
    )
}

fn child_text<'a>(parent: Node<'a, 'a>, tag: &str) -> Option<&'a str> {
    parent
        .children()
        .find(|n| n.is_element() && n.has_tag_name(tag))
        .and_then(|n| n.text())
}

fn child_nested_text<'a>(parent: Node<'a, 'a>, outer: &str, inner: &str) -> Option<&'a str> {
    let outer_node = parent
        .children()
        .find(|n| n.is_element() && n.has_tag_name(outer))?;
    child_text(outer_node, inner)
}

fn child_bool(parent: Node<'_, '_>, tag: &str) -> Option<bool> {
    match child_text(parent, tag)?.trim() {
        "1" | "true" | "TRUE" => Some(true),
        "0" | "false" | "FALSE" => Some(false),
        _ => None,
    }
}

fn decode_whitespace_tolerant_b64(input: &str) -> Option<Vec<u8>> {
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD.decode(compact).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encfs_aes256_and_blowfish_round_trip_and_wrong_password() {
        let salt = [0x12u8; 20];
        let password = b"encfs-test-passphrase";

        // AES-256 (32-byte key + 16-byte IV = 48-byte volume key)
        let aes_vol_key = [0xABu8; 48];
        let encoded_aes = encode_volume_key(
            EncfsCipher::Aes,
            256,
            password,
            &salt,
            1000,
            &aes_vol_key,
        )
        .unwrap();
        let xml_aes = build_synthetic_encfs6_xml("ssl/aes", 256, 1024, 1000, &salt, &encoded_aes);
        let parsed = ParsedEncfsConfig::parse(xml_aes.as_bytes()).unwrap();
        assert_eq!(parsed.cipher, "ssl/aes");
        assert_eq!(parsed.key_size, 256);
        assert_eq!(parsed.block_size, 1024);
        assert_eq!(parsed.kdf_iterations, 1000);
        assert_eq!(parsed.block_mac_bytes, 8);
        assert!(parsed.chained_name_iv);
        assert!(!parsed.external_iv_chaining);

        parsed.verify_password(password, None).unwrap();
        assert_eq!(
            parsed.verify_password(b"wrong-password", None).unwrap_err(),
            EncfsError::WrongPassword
        );

        // Blowfish-160 (20-byte key + 8-byte IV = 28-byte volume key)
        let bf_vol_key = [0xCDu8; 28];
        let encoded_bf = encode_volume_key(
            EncfsCipher::Blowfish,
            160,
            password,
            &salt,
            500,
            &bf_vol_key,
        )
        .unwrap();
        let xml_bf =
            build_synthetic_encfs6_xml("ssl/blowfish", 160, 1024, 500, &salt, &encoded_bf);
        let parsed_bf = ParsedEncfsConfig::parse(xml_bf.as_bytes()).unwrap();
        parsed_bf.verify_password(password, None).unwrap();
        assert_eq!(
            parsed_bf.verify_password(b"wrong", None).unwrap_err(),
            EncfsError::WrongPassword
        );
    }

    #[test]
    fn encfs_rejects_xml_dtd_and_excessive_kdf_iterations() {
        let dtd_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<boost_serialization><cfg><cipher>ssl/aes</cipher></cfg></boost_serialization>"#;
        assert_eq!(
            ParsedEncfsConfig::parse(dtd_xml.as_bytes()).unwrap_err(),
            EncfsError::DtdDisallowed
        );

        let salt = [0x01u8; 20];
        let fake_encoded = vec![0u8; 52];
        let high_iter_xml = build_synthetic_encfs6_xml(
            "ssl/aes",
            256,
            1024,
            MAX_ENCFS_KDF_ITERATIONS + 1,
            &salt,
            &fake_encoded,
        );
        let parsed = ParsedEncfsConfig::parse(high_iter_xml.as_bytes()).unwrap();
        assert_eq!(
            parsed.verify_password(b"pw", None).unwrap_err(),
            EncfsError::InvalidKdfParameters
        );
    }
}
