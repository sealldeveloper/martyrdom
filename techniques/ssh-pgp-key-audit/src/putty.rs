//! Pure-Rust PuTTY `.ppk` v2 and v3 private key parser, SSH SHA-256 fingerprint
//! calculation, and optional constant-time `Private-MAC` passphrase verification.
//!
//! Reference: PuTTY User Manual Appendix C ("PPK file format").
//! Private key blobs and derived keys are kept in `Zeroizing` buffers and NEVER emitted.

use crate::openssh::{PassphraseStatus, ssh_fingerprint_sha256};
use aes::Aes256;
use argon2::{Config as Argon2Config, ThreadMode, Variant, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

/// Maximum permitted Argon2 memory in KiB (256 MiB DoS bound).
pub const MAX_ARGON2_MEMORY_KIB: u32 = 256 * 1024;
/// Maximum permitted Argon2 passes / iterations (DoS bound).
pub const MAX_ARGON2_PASSES: u32 = 64;
/// Maximum permitted Argon2 parallelism / lanes (DoS bound).
pub const MAX_ARGON2_PARALLELISM: u32 = 16;
/// Maximum permitted base64 lines in Public-Lines / Private-Lines.
const MAX_KEY_LINES: usize = 4096;
/// Maximum permitted Argon2 salt bytes.
const MAX_SALT_BYTES: usize = 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PuttyError {
    #[error("PuTTY .ppk key file is malformed")]
    Malformed,
    #[error("PuTTY .ppk version, cipher, or KDF is unsupported")]
    UnsupportedFormat,
    #[error("PuTTY Argon2 KDF work factor exceeds safety bounds")]
    WorkFactorLimit,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PpkVersion {
    V2,
    V3,
}

impl PpkVersion {
    pub fn key_format_name(self) -> &'static str {
        match self {
            Self::V2 => "putty-ppk-v2",
            Self::V3 => "putty-ppk-v3",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PuttyKeyRecord {
    pub version: PpkVersion,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub comment: Option<String>,
    pub encrypted: bool,
    pub cipher: Option<String>,
    pub kdf: Option<String>,
    pub kdf_passes: Option<u32>,
    pub kdf_memory_kib: Option<u32>,
    pub kdf_parallelism: Option<u32>,
    pub mac_verified: Option<bool>,
    pub passphrase_status: PassphraseStatus,
}

#[derive(Debug, Clone)]
struct Argon2Params {
    variant: Variant,
    kdf_name: &'static str,
    memory_kib: u32,
    passes: u32,
    parallelism: u32,
    salt: Vec<u8>,
}

/// Returns `true` if the byte slice starts with a PuTTY `.ppk` header.
pub fn looks_like_putty(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let first = text.lines().next().unwrap_or("").trim_start_matches('\u{feff}');
    first.starts_with("PuTTY-User-Key-File-2:") || first.starts_with("PuTTY-User-Key-File-3:")
}

/// Parse a PuTTY `.ppk` v2 or v3 file and verify `Private-MAC` (directly if unencrypted,
/// or after deriving key material if `passphrase` is provided).
pub fn parse_putty_private_key(
    data: &[u8],
    passphrase: Option<&[u8]>,
    cancelled: &AtomicBool,
) -> Result<PuttyKeyRecord, PuttyError> {
    check_cancelled(cancelled)?;
    let text = std::str::from_utf8(data).map_err(|_| PuttyError::Malformed)?;
    let mut lines = text.lines().peekable();

    let first_line = lines
        .next()
        .ok_or(PuttyError::Malformed)?
        .trim_start_matches('\u{feff}')
        .trim_end_matches('\r');

    let (version, algorithm) = if let Some(rest) = first_line.strip_prefix("PuTTY-User-Key-File-2:") {
        (PpkVersion::V2, rest.trim().to_owned())
    } else if let Some(rest) = first_line.strip_prefix("PuTTY-User-Key-File-3:") {
        (PpkVersion::V3, rest.trim().to_owned())
    } else {
        return Err(PuttyError::UnsupportedFormat);
    };

    if algorithm.is_empty() || algorithm.len() > 128 || algorithm.chars().any(char::is_control) {
        return Err(PuttyError::Malformed);
    }

    let encryption = read_header(&mut lines, "Encryption:")?;
    let comment_raw = read_header(&mut lines, "Comment:")?;
    if comment_raw.len() > 1024 || comment_raw.chars().any(char::is_control) {
        return Err(PuttyError::Malformed);
    }

    let pub_line_count: usize = read_header(&mut lines, "Public-Lines:")?
        .parse()
        .map_err(|_| PuttyError::Malformed)?;
    if pub_line_count == 0 || pub_line_count > MAX_KEY_LINES {
        return Err(PuttyError::Malformed);
    }
    let public_blob = read_base64_lines(&mut lines, pub_line_count)?;
    if public_blob.is_empty() {
        return Err(PuttyError::Malformed);
    }

    let encrypted = match encryption.as_str() {
        "none" => false,
        "aes256-cbc" => true,
        _ => return Err(PuttyError::UnsupportedFormat),
    };

    let argon2_params = if version == PpkVersion::V3 && encrypted {
        let kdf_raw = read_header(&mut lines, "Key-Derivation:")?;
        let (variant, kdf_name) = match kdf_raw.as_str() {
            "Argon2id" => (Variant::Argon2id, "argon2id"),
            "Argon2i" => (Variant::Argon2i, "argon2i"),
            "Argon2d" => (Variant::Argon2d, "argon2d"),
            _ => return Err(PuttyError::UnsupportedFormat),
        };
        let memory_kib: u32 = read_header(&mut lines, "Argon2-Memory:")?
            .parse()
            .map_err(|_| PuttyError::Malformed)?;
        let passes: u32 = read_header(&mut lines, "Argon2-Passes:")?
            .parse()
            .map_err(|_| PuttyError::Malformed)?;
        let parallelism: u32 = read_header(&mut lines, "Argon2-Parallelism:")?
            .parse()
            .map_err(|_| PuttyError::Malformed)?;
        let salt_hex = read_header(&mut lines, "Argon2-Salt:")?;
        let salt = hex::decode(&salt_hex).map_err(|_| PuttyError::Malformed)?;
        if salt.is_empty() || salt.len() > MAX_SALT_BYTES {
            return Err(PuttyError::Malformed);
        }

        validate_argon2_bounds(memory_kib, passes, parallelism)?;
        Some(Argon2Params {
            variant,
            kdf_name,
            memory_kib,
            passes,
            parallelism,
            salt,
        })
    } else {
        None
    };

    let priv_line_count: usize = read_header(&mut lines, "Private-Lines:")?
        .parse()
        .map_err(|_| PuttyError::Malformed)?;
    if priv_line_count == 0 || priv_line_count > MAX_KEY_LINES {
        return Err(PuttyError::Malformed);
    }
    let private_blob = Zeroizing::new(read_base64_lines(&mut lines, priv_line_count)?);
    if private_blob.is_empty() {
        return Err(PuttyError::Malformed);
    }

    let mac_hex = read_header(&mut lines, "Private-MAC:")?;
    let expected_mac = hex::decode(&mac_hex).map_err(|_| PuttyError::Malformed)?;
    let expected_mac_len = match version {
        PpkVersion::V2 => 20,
        PpkVersion::V3 => 32,
    };
    if expected_mac.len() != expected_mac_len {
        return Err(PuttyError::Malformed);
    }

    let fingerprint_sha256 = ssh_fingerprint_sha256(&public_blob);
    let comment = if comment_raw.is_empty() {
        None
    } else {
        Some(comment_raw.clone())
    };
    let cipher = if encrypted {
        Some(encryption.clone())
    } else {
        None
    };
    let kdf = if !encrypted {
        None
    } else if let Some(ref p) = argon2_params {
        Some(p.kdf_name.to_owned())
    } else {
        Some("putty-v2-sha1".to_owned())
    };
    let kdf_passes = argon2_params.as_ref().map(|p| p.passes);
    let kdf_memory_kib = argon2_params.as_ref().map(|p| p.memory_kib);
    let kdf_parallelism = argon2_params.as_ref().map(|p| p.parallelism);

    // Case 1: Unencrypted -> verify Private-MAC directly with empty passphrase
    if !encrypted {
        let mac_data = build_mac_data(
            &algorithm,
            &encryption,
            &comment_raw,
            &public_blob,
            &private_blob,
        );
        let mac_ok = match version {
            PpkVersion::V2 => verify_ppk_v2_mac(b"", &mac_data, &expected_mac),
            PpkVersion::V3 => verify_ppk_v3_mac(b"", &mac_data, &expected_mac),
        };
        return Ok(PuttyKeyRecord {
            version,
            key_type: algorithm,
            fingerprint_sha256,
            comment,
            encrypted: false,
            cipher: None,
            kdf: None,
            kdf_passes: None,
            kdf_memory_kib: None,
            kdf_parallelism: None,
            mac_verified: Some(mac_ok),
            passphrase_status: PassphraseStatus::Unencrypted,
        });
    }

    // Case 2: Encrypted, no passphrase supplied -> inventory metadata only
    let Some(pass) = passphrase else {
        return Ok(PuttyKeyRecord {
            version,
            key_type: algorithm,
            fingerprint_sha256,
            comment,
            encrypted: true,
            cipher,
            kdf,
            kdf_passes,
            kdf_memory_kib,
            kdf_parallelism,
            mac_verified: None,
            passphrase_status: PassphraseStatus::SecretRequired,
        });
    };

    // Case 3: Encrypted + passphrase supplied -> derive keys, decrypt, verify MAC in constant time
    check_cancelled(cancelled)?;
    if private_blob.len() % 16 != 0 {
        return Err(PuttyError::Malformed);
    }

    let mac_ok = match version {
        PpkVersion::V2 => {
            let cipher_key = derive_ppk_v2_aes_key(pass);
            let iv = [0u8; 16];
            let mut plain = Zeroizing::new(private_blob.to_vec());
            let dec = cbc::Decryptor::<Aes256>::new_from_slices(&*cipher_key, &iv)
                .map_err(|_| PuttyError::Malformed)?;
            dec.decrypt_padded_mut::<NoPadding>(&mut plain)
                .map_err(|_| PuttyError::Malformed)?;
            let mac_data = build_mac_data(&algorithm, &encryption, &comment_raw, &public_blob, &plain);
            verify_ppk_v2_mac(pass, &mac_data, &expected_mac)
        }
        PpkVersion::V3 => {
            let params = argon2_params.as_ref().ok_or(PuttyError::Malformed)?;
            let derived = derive_ppk_v3_keys(pass, params)?;
            let cipher_key = &derived[0..32];
            let iv = &derived[32..48];
            let mac_key = &derived[48..80];

            let mut plain = Zeroizing::new(private_blob.to_vec());
            let dec = cbc::Decryptor::<Aes256>::new_from_slices(cipher_key, iv)
                .map_err(|_| PuttyError::Malformed)?;
            dec.decrypt_padded_mut::<NoPadding>(&mut plain)
                .map_err(|_| PuttyError::Malformed)?;
            let mac_data = build_mac_data(&algorithm, &encryption, &comment_raw, &public_blob, &plain);
            verify_ppk_v3_mac(mac_key, &mac_data, &expected_mac)
        }
    };

    let passphrase_status = if mac_ok {
        PassphraseStatus::Verified
    } else {
        PassphraseStatus::VerificationFailed
    };

    Ok(PuttyKeyRecord {
        version,
        key_type: algorithm,
        fingerprint_sha256,
        comment,
        encrypted: true,
        cipher,
        kdf,
        kdf_passes,
        kdf_memory_kib,
        kdf_parallelism,
        mac_verified: Some(mac_ok),
        passphrase_status,
    })
}

fn validate_argon2_bounds(memory_kib: u32, passes: u32, parallelism: u32) -> Result<(), PuttyError> {
    if memory_kib == 0
        || memory_kib > MAX_ARGON2_MEMORY_KIB
        || passes == 0
        || passes > MAX_ARGON2_PASSES
        || parallelism == 0
        || parallelism > MAX_ARGON2_PARALLELISM
    {
        return Err(PuttyError::WorkFactorLimit);
    }
    let min_mem = parallelism
        .checked_mul(8)
        .ok_or(PuttyError::WorkFactorLimit)?;
    if memory_kib < min_mem {
        return Err(PuttyError::WorkFactorLimit);
    }
    Ok(())
}

fn derive_ppk_v2_aes_key(passphrase: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h0 = Sha1::new();
    h0.update(0u32.to_be_bytes());
    h0.update(passphrase);
    let d0: Zeroizing<[u8; 20]> = Zeroizing::new(h0.finalize().into());

    let mut h1 = Sha1::new();
    h1.update(1u32.to_be_bytes());
    h1.update(passphrase);
    let d1: Zeroizing<[u8; 20]> = Zeroizing::new(h1.finalize().into());

    let mut key = Zeroizing::new([0u8; 32]);
    key[0..20].copy_from_slice(&d0[..]);
    key[20..32].copy_from_slice(&d1[..12]);
    key
}

fn derive_ppk_v3_keys(
    passphrase: &[u8],
    params: &Argon2Params,
) -> Result<Zeroizing<[u8; 80]>, PuttyError> {
    validate_argon2_bounds(params.memory_kib, params.passes, params.parallelism)?;
    let cfg = Argon2Config {
        variant: params.variant,
        version: Version::Version13,
        mem_cost: params.memory_kib,
        time_cost: params.passes,
        lanes: params.parallelism,
        thread_mode: ThreadMode::Sequential,
        secret: &[],
        ad: &[],
        hash_length: 80,
    };
    let raw = Zeroizing::new(
        argon2::hash_raw(passphrase, &params.salt, &cfg).map_err(|_| PuttyError::Malformed)?,
    );
    if raw.len() != 80 {
        return Err(PuttyError::Malformed);
    }
    let mut out = Zeroizing::new([0u8; 80]);
    out.copy_from_slice(&raw);
    Ok(out)
}

fn verify_ppk_v2_mac(passphrase: &[u8], mac_data: &[u8], expected_mac: &[u8]) -> bool {
    let mut kh = Sha1::new();
    kh.update(b"putty-private-key-file-mac-key");
    kh.update(passphrase);
    let mac_key: Zeroizing<[u8; 20]> = Zeroizing::new(kh.finalize().into());

    let Ok(mut mac) = HmacSha1::new_from_slice(&mac_key[..]) else {
        return false;
    };
    mac.update(mac_data);
    mac.verify_slice(expected_mac).is_ok()
}

fn verify_ppk_v3_mac(mac_key: &[u8], mac_data: &[u8], expected_mac: &[u8]) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(mac_key) else {
        return false;
    };
    mac.update(mac_data);
    mac.verify_slice(expected_mac).is_ok()
}

fn build_mac_data(
    algorithm: &str,
    encryption: &str,
    comment: &str,
    public_blob: &[u8],
    private_blob: &[u8],
) -> Zeroizing<Vec<u8>> {
    let total = 20
        + algorithm.len()
        + encryption.len()
        + comment.len()
        + public_blob.len()
        + private_blob.len();
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    push_ssh_str(&mut out, algorithm.as_bytes());
    push_ssh_str(&mut out, encryption.as_bytes());
    push_ssh_str(&mut out, comment.as_bytes());
    push_ssh_str(&mut out, public_blob);
    push_ssh_str(&mut out, private_blob);
    out
}

fn push_ssh_str(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn read_header<'a, I>(lines: &mut std::iter::Peekable<I>, prefix: &str) -> Result<String, PuttyError>
where
    I: Iterator<Item = &'a str>,
{
    let line = lines
        .next()
        .ok_or(PuttyError::Malformed)?
        .trim_end_matches('\r');
    let rest = line.strip_prefix(prefix).ok_or(PuttyError::Malformed)?;
    Ok(rest.strip_prefix(' ').unwrap_or(rest).to_owned())
}

fn read_base64_lines<'a, I>(
    lines: &mut std::iter::Peekable<I>,
    count: usize,
) -> Result<Vec<u8>, PuttyError>
where
    I: Iterator<Item = &'a str>,
{
    let mut b64 = Zeroizing::new(String::new());
    for _ in 0..count {
        let line = lines
            .next()
            .ok_or(PuttyError::Malformed)?
            .trim();
        if line.is_empty() {
            return Err(PuttyError::Malformed);
        }
        b64.push_str(line);
    }
    BASE64_STD
        .decode(b64.as_bytes())
        .map_err(|_| PuttyError::Malformed)
}

fn check_cancelled(c: &AtomicBool) -> Result<(), PuttyError> {
    if c.load(Ordering::Relaxed) {
        Err(PuttyError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockEncryptMut;

    fn sample_ed25519_blobs() -> (Vec<u8>, Vec<u8>) {
        let mut pub_blob = Vec::new();
        push_ssh_str(&mut pub_blob, b"ssh-ed25519");
        push_ssh_str(&mut pub_blob, &[0x22u8; 32]);

        // Private blob padded to multiple of 16 bytes for AES-256-CBC
        let mut priv_blob = Vec::new();
        push_ssh_str(&mut priv_blob, &[0x77u8; 32]); // 36 bytes -> pad to 48
        priv_blob.resize(48, 0x0C);
        (pub_blob, priv_blob)
    }

    fn build_ppk_v2(passphrase: Option<&[u8]>, comment: &str) -> (Vec<u8>, String) {
        let (pub_blob, priv_plain) = sample_ed25519_blobs();
        let fp = ssh_fingerprint_sha256(&pub_blob);
        let algorithm = "ssh-ed25519";
        let encryption = if passphrase.is_some() {
            "aes256-cbc"
        } else {
            "none"
        };

        let mac_data = build_mac_data(algorithm, encryption, comment, &pub_blob, &priv_plain);
        let mut kh = Sha1::new();
        kh.update(b"putty-private-key-file-mac-key");
        kh.update(passphrase.unwrap_or(b""));
        let mac_key = kh.finalize();
        let mut mac = HmacSha1::new_from_slice(&mac_key[..]).unwrap();
        mac.update(&mac_data);
        let mac_hex = hex::encode(mac.finalize().into_bytes());

        let priv_stored = if let Some(pass) = passphrase {
            let key = derive_ppk_v2_aes_key(pass);
            let mut buf = priv_plain.clone();
            let buf_len = buf.len();
            let enc = cbc::Encryptor::<Aes256>::new_from_slices(&*key, &[0u8; 16]).unwrap();
            enc.encrypt_padded_mut::<NoPadding>(&mut buf, buf_len)
                .unwrap();
            buf
        } else {
            priv_plain
        };

        let pub_b64 = BASE64_STD.encode(&pub_blob);
        let priv_b64 = BASE64_STD.encode(&priv_stored);
        let text = format!(
            "PuTTY-User-Key-File-2: {algorithm}\r\n\
             Encryption: {encryption}\r\n\
             Comment: {comment}\r\n\
             Public-Lines: 1\r\n\
             {pub_b64}\r\n\
             Private-Lines: 1\r\n\
             {priv_b64}\r\n\
             Private-MAC: {mac_hex}\r\n"
        );
        (text.into_bytes(), fp)
    }

    fn build_ppk_v3(
        passphrase: Option<&[u8]>,
        comment: &str,
        memory_kib: u32,
        passes: u32,
    ) -> (Vec<u8>, String) {
        let (pub_blob, priv_plain) = sample_ed25519_blobs();
        let fp = ssh_fingerprint_sha256(&pub_blob);
        let algorithm = "ssh-ed25519";
        let encryption = if passphrase.is_some() {
            "aes256-cbc"
        } else {
            "none"
        };

        let mac_data = build_mac_data(algorithm, encryption, comment, &pub_blob, &priv_plain);

        let (kdf_headers, priv_stored, mac_hex) = if let Some(pass) = passphrase {
            let salt = [0x11u8; 16];
            let params = Argon2Params {
                variant: Variant::Argon2id,
                kdf_name: "argon2id",
                memory_kib,
                passes,
                parallelism: 1,
                salt: salt.to_vec(),
            };
            let derived = derive_ppk_v3_keys(pass, &params).unwrap();
            let mut buf = priv_plain.clone();
            let buf_len = buf.len();
            let enc = cbc::Encryptor::<Aes256>::new_from_slices(&derived[0..32], &derived[32..48])
                .unwrap();
            enc.encrypt_padded_mut::<NoPadding>(&mut buf, buf_len)
                .unwrap();
            let mut mac = HmacSha256::new_from_slice(&derived[48..80]).unwrap();
            mac.update(&mac_data);
            let mac_hex = hex::encode(mac.finalize().into_bytes());
            let headers = format!(
                "Key-Derivation: Argon2id\r\n\
                 Argon2-Memory: {memory_kib}\r\n\
                 Argon2-Passes: {passes}\r\n\
                 Argon2-Parallelism: 1\r\n\
                 Argon2-Salt: {}\r\n",
                hex::encode(salt)
            );
            (headers, buf, mac_hex)
        } else {
            let mut mac = HmacSha256::new_from_slice(b"").unwrap();
            mac.update(&mac_data);
            let mac_hex = hex::encode(mac.finalize().into_bytes());
            (String::new(), priv_plain, mac_hex)
        };

        let pub_b64 = BASE64_STD.encode(&pub_blob);
        let priv_b64 = BASE64_STD.encode(&priv_stored);
        let text = format!(
            "PuTTY-User-Key-File-3: {algorithm}\r\n\
             Encryption: {encryption}\r\n\
             Comment: {comment}\r\n\
             Public-Lines: 1\r\n\
             {pub_b64}\r\n\
             {kdf_headers}\
             Private-Lines: 1\r\n\
             {priv_b64}\r\n\
             Private-MAC: {mac_hex}\r\n"
        );
        (text.into_bytes(), fp)
    }

    #[test]
    fn ppk_v2_unencrypted_and_encrypted_verify() {
        let cancelled = AtomicBool::new(false);

        let (plain, fp) = build_ppk_v2(None, "putty-v2-plain");
        let rec = parse_putty_private_key(&plain, None, &cancelled).unwrap();
        assert_eq!(rec.version, PpkVersion::V2);
        assert_eq!(rec.fingerprint_sha256, fp);
        assert!(!rec.encrypted);
        assert_eq!(rec.mac_verified, Some(true));
        assert_eq!(rec.passphrase_status, PassphraseStatus::Unencrypted);

        let (enc, fp_enc) = build_ppk_v2(Some(b"ppk2-secret"), "putty-v2-enc");
        let r_none = parse_putty_private_key(&enc, None, &cancelled).unwrap();
        assert_eq!(r_none.fingerprint_sha256, fp_enc);
        assert_eq!(r_none.passphrase_status, PassphraseStatus::SecretRequired);
        assert_eq!(r_none.mac_verified, None);

        let r_ok = parse_putty_private_key(&enc, Some(b"ppk2-secret"), &cancelled).unwrap();
        assert_eq!(r_ok.passphrase_status, PassphraseStatus::Verified);
        assert_eq!(r_ok.mac_verified, Some(true));

        let r_bad = parse_putty_private_key(&enc, Some(b"wrong"), &cancelled).unwrap();
        assert_eq!(r_bad.passphrase_status, PassphraseStatus::VerificationFailed);
        assert_eq!(r_bad.mac_verified, Some(false));
    }

    #[test]
    fn ppk_v3_unencrypted_and_argon2id_verify() {
        let cancelled = AtomicBool::new(false);

        let (plain, fp) = build_ppk_v3(None, "putty-v3-plain", 64, 1);
        let rec = parse_putty_private_key(&plain, None, &cancelled).unwrap();
        assert_eq!(rec.version, PpkVersion::V3);
        assert_eq!(rec.fingerprint_sha256, fp);
        assert!(!rec.encrypted);
        assert_eq!(rec.mac_verified, Some(true));
        assert_eq!(rec.passphrase_status, PassphraseStatus::Unencrypted);

        let (enc, fp_enc) = build_ppk_v3(Some(b"ppk3-argon2-secret"), "putty-v3-enc", 64, 2);
        let r_none = parse_putty_private_key(&enc, None, &cancelled).unwrap();
        assert_eq!(r_none.fingerprint_sha256, fp_enc);
        assert_eq!(r_none.kdf.as_deref(), Some("argon2id"));
        assert_eq!(r_none.kdf_memory_kib, Some(64));
        assert_eq!(r_none.kdf_passes, Some(2));
        assert_eq!(r_none.passphrase_status, PassphraseStatus::SecretRequired);

        let r_ok =
            parse_putty_private_key(&enc, Some(b"ppk3-argon2-secret"), &cancelled).unwrap();
        assert_eq!(r_ok.passphrase_status, PassphraseStatus::Verified);
        assert_eq!(r_ok.mac_verified, Some(true));

        let r_bad = parse_putty_private_key(&enc, Some(b"wrong-pass"), &cancelled).unwrap();
        assert_eq!(r_bad.passphrase_status, PassphraseStatus::VerificationFailed);
        assert_eq!(r_bad.mac_verified, Some(false));
    }

    #[test]
    fn ppk_v3_rejects_excessive_argon2_memory_or_passes() {
        assert_eq!(
            validate_argon2_bounds(MAX_ARGON2_MEMORY_KIB + 1, 1, 1),
            Err(PuttyError::WorkFactorLimit)
        );
        assert_eq!(
            validate_argon2_bounds(1024, MAX_ARGON2_PASSES + 1, 1),
            Err(PuttyError::WorkFactorLimit)
        );
    }
}
