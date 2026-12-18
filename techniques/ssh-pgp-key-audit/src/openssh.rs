//! Pure-Rust OpenSSH `openssh-key-v1` private key parser, `bcrypt_pbkdf`, and
//! optional passphrase verification.
//!
//! Reference: OpenSSH `PROTOCOL.key` and `bcrypt_pbkdf.c`.
//! Private key material is always held in `Zeroizing` buffers and NEVER emitted.

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag, aead::AeadInPlace};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_NO_PAD},
};
use blowfish::Blowfish;
use cbc::cipher::{BlockDecryptMut, KeyInit, KeyIvInit, block_padding::NoPadding};
use ctr::cipher::StreamCipher;
use sha2::{Digest, Sha256, Sha512};
use std::sync::atomic::{AtomicBool, Ordering};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";
pub const BEGIN_OPENSSH_PRIVATE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
pub const END_OPENSSH_PRIVATE_KEY: &str = "-----END OPENSSH PRIVATE KEY-----";

/// Maximum permitted `bcrypt_pbkdf` rounds (DoS bound).
pub const MAX_BCRYPT_ROUNDS: u32 = 256;
/// Maximum number of keys permitted in a single `openssh-key-v1` file.
pub const MAX_KEYS_PER_FILE: usize = 64;
/// Maximum permitted bcrypt salt length in bytes.
pub const MAX_SALT_BYTES: usize = 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OpenSshError {
    #[error("OpenSSH private key file is malformed")]
    Malformed,
    #[error("OpenSSH cipher or KDF is unsupported")]
    UnsupportedFormat,
    #[error("OpenSSH KDF work factor exceeds safety bounds")]
    WorkFactorLimit,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassphraseStatus {
    Unencrypted,
    SecretRequired,
    Verified,
    VerificationFailed,
}

impl PassphraseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unencrypted => "unencrypted",
            Self::SecretRequired => "secret_required",
            Self::Verified => "verified",
            Self::VerificationFailed => "verification_failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSshKeyRecord {
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub comment: Option<String>,
    pub encrypted: bool,
    pub cipher: Option<String>,
    pub kdf: Option<String>,
    pub kdf_rounds: Option<u32>,
    pub passphrase_status: PassphraseStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherSpec {
    None,
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    Aes128Cbc,
    Aes256Cbc,
    Aes128Gcm,
    Aes256Gcm,
}

impl CipherSpec {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "none" => Some(Self::None),
            "aes128-ctr" => Some(Self::Aes128Ctr),
            "aes192-ctr" => Some(Self::Aes192Ctr),
            "aes256-ctr" => Some(Self::Aes256Ctr),
            "aes128-cbc" => Some(Self::Aes128Cbc),
            "aes256-cbc" => Some(Self::Aes256Cbc),
            "aes128-gcm@openssh.com" => Some(Self::Aes128Gcm),
            "aes256-gcm@openssh.com" => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Ctr | Self::Aes128Cbc | Self::Aes128Gcm => 16,
            Self::Aes192Ctr => 24,
            Self::Aes256Ctr | Self::Aes256Cbc | Self::Aes256Gcm => 32,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Gcm | Self::Aes256Gcm => 12,
            Self::Aes128Ctr | Self::Aes192Ctr | Self::Aes256Ctr | Self::Aes128Cbc | Self::Aes256Cbc => 16,
        }
    }

    fn block_size(self) -> usize {
        match self {
            Self::None => 8,
            _ => 16,
        }
    }

    fn is_gcm(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }
}

/// Returns `true` if the byte slice looks like an OpenSSH `openssh-key-v1` PEM block.
pub fn looks_like_openssh(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    text.contains(BEGIN_OPENSSH_PRIVATE_KEY)
}

/// Compute the exact OpenSSH SHA-256 fingerprint (`SHA256:<base64-no-pad>`) of a raw SSH public key blob.
pub fn ssh_fingerprint_sha256(public_key_blob: &[u8]) -> String {
    let digest = Sha256::digest(public_key_blob);
    format!("SHA256:{}", BASE64_NO_PAD.encode(digest))
}

/// Parse an OpenSSH `openssh-key-v1` private key file and optionally verify the supplied passphrase.
pub fn parse_openssh_private_key(
    data: &[u8],
    passphrase: Option<&[u8]>,
    cancelled: &AtomicBool,
) -> Result<Vec<OpenSshKeyRecord>, OpenSshError> {
    check_cancelled(cancelled)?;
    let text = std::str::from_utf8(data).map_err(|_| OpenSshError::Malformed)?;
    let decoded = decode_openssh_armor(text)?;
    parse_openssh_binary(&decoded, passphrase, cancelled)
}

fn decode_openssh_armor(text: &str) -> Result<Zeroizing<Vec<u8>>, OpenSshError> {
    let mut in_body = false;
    let mut found_end = false;
    let mut b64 = Zeroizing::new(String::new());

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if !in_body {
            if line == BEGIN_OPENSSH_PRIVATE_KEY {
                in_body = true;
            }
            continue;
        }
        if line == END_OPENSSH_PRIVATE_KEY {
            found_end = true;
            break;
        }
        if line.is_empty() {
            continue;
        }
        b64.push_str(line);
    }

    if !in_body || !found_end || b64.is_empty() {
        return Err(OpenSshError::Malformed);
    }
    let decoded = BASE64_STD
        .decode(b64.as_bytes())
        .map_err(|_| OpenSshError::Malformed)?;
    Ok(Zeroizing::new(decoded))
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    fn read_u8(&mut self) -> Result<u8, OpenSshError> {
        let b = *self.buf.get(self.pos).ok_or(OpenSshError::Malformed)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> Result<u32, OpenSshError> {
        let end = self.pos.checked_add(4).ok_or(OpenSshError::Malformed)?;
        let slice = self.buf.get(self.pos..end).ok_or(OpenSshError::Malformed)?;
        self.pos = end;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], OpenSshError> {
        let len = self.read_u32()? as usize;
        let end = self.pos.checked_add(len).ok_or(OpenSshError::Malformed)?;
        let slice = self.buf.get(self.pos..end).ok_or(OpenSshError::Malformed)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_utf8_string(&mut self) -> Result<String, OpenSshError> {
        let bytes = self.read_bytes()?;
        let s = std::str::from_utf8(bytes).map_err(|_| OpenSshError::Malformed)?;
        Ok(s.to_owned())
    }
}

fn parse_openssh_binary(
    raw: &[u8],
    passphrase: Option<&[u8]>,
    cancelled: &AtomicBool,
) -> Result<Vec<OpenSshKeyRecord>, OpenSshError> {
    if !raw.starts_with(OPENSSH_MAGIC) {
        return Err(OpenSshError::Malformed);
    }

    let mut r = WireReader::new(&raw[OPENSSH_MAGIC.len()..]);
    let ciphername = r.read_utf8_string()?;
    let kdfname = r.read_utf8_string()?;
    let kdfoptions = r.read_bytes()?;
    let num_keys = r.read_u32()? as usize;

    if num_keys == 0 || num_keys > MAX_KEYS_PER_FILE {
        return Err(OpenSshError::Malformed);
    }

    let mut pub_entries: Vec<(String, String)> = Vec::with_capacity(num_keys);
    for _ in 0..num_keys {
        let pub_blob = r.read_bytes()?;
        if pub_blob.is_empty() {
            return Err(OpenSshError::Malformed);
        }
        let mut pr = WireReader::new(pub_blob);
        let key_type = pr.read_utf8_string()?;
        if key_type.is_empty() || key_type.len() > 128 || key_type.chars().any(char::is_control) {
            return Err(OpenSshError::Malformed);
        }
        let fingerprint = ssh_fingerprint_sha256(pub_blob);
        pub_entries.push((key_type, fingerprint));
    }

    let enc_private = r.read_bytes()?;
    if enc_private.is_empty() {
        return Err(OpenSshError::Malformed);
    }
    let trailing = r.remaining();

    // Parse KDF options
    let (kdf_salt, kdf_rounds): (Option<&[u8]>, Option<u32>) = match kdfname.as_str() {
        "none" => {
            if !kdfoptions.is_empty() {
                return Err(OpenSshError::Malformed);
            }
            (None, None)
        }
        "bcrypt" => {
            let mut kr = WireReader::new(kdfoptions);
            let salt = kr.read_bytes()?;
            let rounds = kr.read_u32()?;
            if !kr.remaining().is_empty() || salt.is_empty() || salt.len() > MAX_SALT_BYTES {
                return Err(OpenSshError::Malformed);
            }
            if rounds == 0 || rounds > MAX_BCRYPT_ROUNDS {
                return Err(OpenSshError::WorkFactorLimit);
            }
            (Some(salt), Some(rounds))
        }
        _ => (None, None),
    };

    let encrypted = ciphername != "none";
    let cipher_opt = if encrypted {
        Some(ciphername.clone())
    } else {
        None
    };
    let kdf_opt = if kdfname == "none" {
        None
    } else {
        Some(kdfname.clone())
    };

    // Case 1: Unencrypted (`ciphername == "none"` and `kdfname == "none"`)
    if !encrypted {
        if kdfname != "none" || !trailing.is_empty() {
            return Err(OpenSshError::Malformed);
        }
        let comments = parse_private_section(enc_private, &pub_entries, 8)
            .ok_or(OpenSshError::Malformed)?;
        let records = pub_entries
            .into_iter()
            .zip(comments)
            .map(|((key_type, fingerprint_sha256), comment)| OpenSshKeyRecord {
                key_type,
                fingerprint_sha256,
                comment,
                encrypted: false,
                cipher: None,
                kdf: None,
                kdf_rounds: None,
                passphrase_status: PassphraseStatus::Unencrypted,
            })
            .collect();
        return Ok(records);
    }

    // Case 2: Encrypted key, no passphrase supplied -> return metadata without needing decryption
    let Some(pass) = passphrase else {
        let records = pub_entries
            .into_iter()
            .map(|(key_type, fingerprint_sha256)| OpenSshKeyRecord {
                key_type,
                fingerprint_sha256,
                comment: None,
                encrypted: true,
                cipher: cipher_opt.clone(),
                kdf: kdf_opt.clone(),
                kdf_rounds,
                passphrase_status: PassphraseStatus::SecretRequired,
            })
            .collect();
        return Ok(records);
    };

    // Case 3: Encrypted key + examiner passphrase supplied -> derive key & verify!
    let Some(cipher_spec) = CipherSpec::from_name(&ciphername) else {
        return Err(OpenSshError::UnsupportedFormat);
    };
    if kdfname != "bcrypt" {
        return Err(OpenSshError::UnsupportedFormat);
    }
    let salt = kdf_salt.ok_or(OpenSshError::Malformed)?;
    let rounds = kdf_rounds.ok_or(OpenSshError::Malformed)?;

    if cipher_spec.is_gcm() {
        if trailing.len() != 16 {
            return Err(OpenSshError::Malformed);
        }
    } else if !trailing.is_empty() || enc_private.len() % cipher_spec.block_size() != 0 {
        return Err(OpenSshError::Malformed);
    }

    let key_iv_len = cipher_spec.key_len() + cipher_spec.iv_len();
    let mut key_iv = Zeroizing::new(vec![0u8; key_iv_len]);
    bcrypt_pbkdf(pass, salt, rounds, &mut key_iv, cancelled)?;

    let key = &key_iv[..cipher_spec.key_len()];
    let iv = &key_iv[cipher_spec.key_len()..];

    let decrypted = decrypt_private_section(cipher_spec, key, iv, enc_private, trailing);
    let verified_comments = match decrypted {
        Some(ref plain) => parse_private_section(plain, &pub_entries, cipher_spec.block_size()),
        None => None,
    };

    match verified_comments {
        Some(comments) => Ok(pub_entries
            .into_iter()
            .zip(comments)
            .map(|((key_type, fingerprint_sha256), comment)| OpenSshKeyRecord {
                key_type,
                fingerprint_sha256,
                comment,
                encrypted: true,
                cipher: cipher_opt.clone(),
                kdf: kdf_opt.clone(),
                kdf_rounds,
                passphrase_status: PassphraseStatus::Verified,
            })
            .collect()),
        None => Ok(pub_entries
            .into_iter()
            .map(|(key_type, fingerprint_sha256)| OpenSshKeyRecord {
                key_type,
                fingerprint_sha256,
                comment: None,
                encrypted: true,
                cipher: cipher_opt.clone(),
                kdf: kdf_opt.clone(),
                kdf_rounds,
                passphrase_status: PassphraseStatus::VerificationFailed,
            })
            .collect()),
    }
}

fn decrypt_private_section(
    cipher: CipherSpec,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    gcm_tag: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    match cipher {
        CipherSpec::None => Some(buf),
        CipherSpec::Aes128Ctr => {
            let mut stream = ctr::Ctr128BE::<Aes128>::new_from_slices(key, iv).ok()?;
            stream.apply_keystream(&mut buf);
            Some(buf)
        }
        CipherSpec::Aes192Ctr => {
            let mut stream = ctr::Ctr128BE::<Aes192>::new_from_slices(key, iv).ok()?;
            stream.apply_keystream(&mut buf);
            Some(buf)
        }
        CipherSpec::Aes256Ctr => {
            let mut stream = ctr::Ctr128BE::<Aes256>::new_from_slices(key, iv).ok()?;
            stream.apply_keystream(&mut buf);
            Some(buf)
        }
        CipherSpec::Aes128Cbc => {
            let dec = cbc::Decryptor::<Aes128>::new_from_slices(key, iv).ok()?;
            dec.decrypt_padded_mut::<NoPadding>(&mut buf).ok()?;
            Some(buf)
        }
        CipherSpec::Aes256Cbc => {
            let dec = cbc::Decryptor::<Aes256>::new_from_slices(key, iv).ok()?;
            dec.decrypt_padded_mut::<NoPadding>(&mut buf).ok()?;
            Some(buf)
        }
        CipherSpec::Aes128Gcm => {
            let aead = Aes128Gcm::new_from_slice(key).ok()?;
            let nonce = Nonce::from_slice(iv);
            let tag = Tag::from_slice(gcm_tag);
            aead.decrypt_in_place_detached(nonce, &[], &mut buf, tag)
                .ok()?;
            Some(buf)
        }
        CipherSpec::Aes256Gcm => {
            let aead = Aes256Gcm::new_from_slice(key).ok()?;
            let nonce = Nonce::from_slice(iv);
            let tag = Tag::from_slice(gcm_tag);
            aead.decrypt_in_place_detached(nonce, &[], &mut buf, tag)
                .ok()?;
            Some(buf)
        }
    }
}

/// Parse the decrypted private section, checking `checkint1 == checkint2`, per-key structure,
/// comments, and sequential padding bytes `1, 2, 3, ...`.
///
/// Returns `Some(comments)` on valid decryption, `None` if checkints or padding fail.
fn parse_private_section(
    plain: &[u8],
    pub_entries: &[(String, String)],
    block_size: usize,
) -> Option<Vec<Option<String>>> {
    let mut r = WireReader::new(plain);
    let checkint1 = r.read_u32().ok()?;
    let checkint2 = r.read_u32().ok()?;
    if checkint1 != checkint2 {
        return None;
    }

    let mut comments = Vec::with_capacity(pub_entries.len());
    for (expected_type, _) in pub_entries {
        let priv_type = r.read_utf8_string().ok()?;
        if &priv_type != expected_type {
            return None;
        }
        match priv_type.as_str() {
            "ssh-ed25519" => {
                let _pk = r.read_bytes().ok()?;
                let _sk = r.read_bytes().ok()?;
            }
            "ssh-rsa" => {
                for _ in 0..6 {
                    let _ = r.read_bytes().ok()?;
                }
            }
            "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
                for _ in 0..3 {
                    let _ = r.read_bytes().ok()?;
                }
            }
            "ssh-dss" => {
                for _ in 0..5 {
                    let _ = r.read_bytes().ok()?;
                }
            }
            "sk-ssh-ed25519@openssh.com" => {
                let _pk = r.read_bytes().ok()?;
                let _app = r.read_bytes().ok()?;
                let _flags = r.read_u8().ok()?;
                let _handle = r.read_bytes().ok()?;
                let _reserved = r.read_bytes().ok()?;
            }
            "sk-ecdsa-sha2-nistp256@openssh.com" => {
                let _curve = r.read_bytes().ok()?;
                let _q = r.read_bytes().ok()?;
                let _app = r.read_bytes().ok()?;
                let _flags = r.read_u8().ok()?;
                let _handle = r.read_bytes().ok()?;
                let _reserved = r.read_bytes().ok()?;
            }
            _ => {
                // Unknown private key layout: cannot advance past private scalars reliably.
                // Require at least valid trailing padding check if single key.
                return None;
            }
        }
        let comment_bytes = r.read_bytes().ok()?;
        let comment = if comment_bytes.is_empty() {
            None
        } else {
            let s = std::str::from_utf8(comment_bytes).ok()?;
            if s.len() > 1024 || s.chars().any(char::is_control) {
                return None;
            }
            Some(s.to_owned())
        };
        comments.push(comment);
    }

    let pad = r.remaining();
    if pad.len() >= block_size {
        return None;
    }
    for (idx, &byte) in pad.iter().enumerate() {
        if byte != (idx + 1) as u8 {
            return None;
        }
    }

    Some(comments)
}

/// OpenBSD/OpenSSH `bcrypt_pbkdf` key derivation function.
///
/// Matches OpenSSH `bcrypt_pbkdf.c`:
/// - `sha2pass = SHA512(pass)`
/// - For `count` in `1..=ceil(out.len() / 32)`:
///   - `sha2salt = SHA512(salt || be32(count))`
///   - `tmp = bcrypt_hash(sha2pass, sha2salt)`, `out_block = tmp`
///   - Repeat `rounds - 1` times: `tmp = bcrypt_hash(sha2pass, SHA512(tmp))`, `out_block ^= tmp`
///   - Interleave `out_block` bytes into `output` at stride `ceil(out.len() / 32)`.
pub fn bcrypt_pbkdf(
    pass: &[u8],
    salt: &[u8],
    rounds: u32,
    output: &mut [u8],
    cancelled: &AtomicBool,
) -> Result<(), OpenSshError> {
    if rounds == 0 || rounds > MAX_BCRYPT_ROUNDS {
        return Err(OpenSshError::WorkFactorLimit);
    }
    if salt.is_empty() || salt.len() > MAX_SALT_BYTES || output.is_empty() || output.len() > 1024 {
        return Err(OpenSshError::Malformed);
    }
    check_cancelled(cancelled)?;

    let mut sha2pass = Zeroizing::new([0u8; 64]);
    sha2pass.copy_from_slice(&Sha512::digest(pass));

    let stride = output.len().div_ceil(32);
    let mut countsalt = Zeroizing::new(Vec::with_capacity(salt.len() + 4));
    countsalt.extend_from_slice(salt);
    countsalt.extend_from_slice(&[0u8; 4]);

    let mut sha2salt = Zeroizing::new([0u8; 64]);
    let mut out_block = Zeroizing::new([0u8; 32]);

    for count in 1..=(stride as u32) {
        check_cancelled(cancelled)?;
        let tail_start = salt.len();
        countsalt[tail_start..].copy_from_slice(&count.to_be_bytes());
        sha2salt.copy_from_slice(&Sha512::digest(&*countsalt));

        let mut tmp = bcrypt_hash(&sha2pass, &sha2salt);
        out_block.copy_from_slice(&*tmp);

        for _ in 1..rounds {
            check_cancelled(cancelled)?;
            sha2salt.copy_from_slice(&Sha512::digest(&*tmp));
            tmp = bcrypt_hash(&sha2pass, &sha2salt);
            for i in 0..32 {
                out_block[i] ^= tmp[i];
            }
        }

        for (i, &b) in out_block.iter().enumerate() {
            let dest = i * stride + (count as usize - 1);
            if dest >= output.len() {
                break;
            }
            output[dest] = b;
        }
    }

    Ok(())
}

/// Core OpenBSD `bcrypt_hash(sha2pass, sha2salt) -> [u8; 32]`.
fn bcrypt_hash(sha2pass: &[u8; 64], sha2salt: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    const CIPHERTEXT: &[u8; 32] = b"OxychromaticBlowfishSwatDynamite";

    let mut state = Blowfish::bc_init_state();
    state.salted_expand_key(sha2salt, sha2pass);
    for _ in 0..64 {
        state.bc_expand_key(sha2salt);
        state.bc_expand_key(sha2pass);
    }

    let mut cdata = [0u32; 8];
    for (i, chunk) in CIPHERTEXT.chunks_exact(4).enumerate() {
        cdata[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }

    for _ in 0..64 {
        for pair in 0..4 {
            let [l, r] = state.bc_encrypt([cdata[pair * 2], cdata[pair * 2 + 1]]);
            cdata[pair * 2] = l;
            cdata[pair * 2 + 1] = r;
        }
    }

    let mut out = Zeroizing::new([0u8; 32]);
    for (i, &word) in cdata.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    cdata.zeroize();
    out
}

fn check_cancelled(c: &AtomicBool) -> Result<(), OpenSshError> {
    if c.load(Ordering::Relaxed) {
        Err(OpenSshError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockEncryptMut;
    use std::sync::atomic::AtomicBool;

    fn push_ssh_bytes(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }

    fn build_synthetic_openssh_ed25519(
        cipher: &str,
        passphrase: Option<&[u8]>,
        rounds: u32,
        comment: &str,
    ) -> (Vec<u8>, String) {
        let mut pub_blob = Vec::new();
        push_ssh_bytes(&mut pub_blob, b"ssh-ed25519");
        let pub_key_bytes = [0x42u8; 32];
        push_ssh_bytes(&mut pub_blob, &pub_key_bytes);
        let expected_fp = ssh_fingerprint_sha256(&pub_blob);

        let mut priv_plain = Vec::new();
        let checkint = 0x1122_3344u32;
        priv_plain.extend_from_slice(&checkint.to_be_bytes());
        priv_plain.extend_from_slice(&checkint.to_be_bytes());
        push_ssh_bytes(&mut priv_plain, b"ssh-ed25519");
        push_ssh_bytes(&mut priv_plain, &pub_key_bytes);
        let mut sk = [0x99u8; 64];
        sk[32..].copy_from_slice(&pub_key_bytes);
        push_ssh_bytes(&mut priv_plain, &sk);
        push_ssh_bytes(&mut priv_plain, comment.as_bytes());

        let block_size = if cipher == "none" { 8 } else { 16 };
        let mut pad_byte = 1u8;
        while priv_plain.len() % block_size != 0 {
            priv_plain.push(pad_byte);
            pad_byte += 1;
        }

        let mut wire = Vec::new();
        wire.extend_from_slice(OPENSSH_MAGIC);
        push_ssh_bytes(&mut wire, cipher.as_bytes());

        let cancelled = AtomicBool::new(false);
        let mut gcm_tag = Vec::new();
        let enc_priv = if cipher == "none" {
            push_ssh_bytes(&mut wire, b"none");
            push_ssh_bytes(&mut wire, b"");
            priv_plain
        } else {
            let salt = [0xABu8; 16];
            let mut kdf_opts = Vec::new();
            push_ssh_bytes(&mut kdf_opts, &salt);
            kdf_opts.extend_from_slice(&rounds.to_be_bytes());
            push_ssh_bytes(&mut wire, b"bcrypt");
            push_ssh_bytes(&mut wire, &kdf_opts);

            let spec = CipherSpec::from_name(cipher).unwrap();
            let mut key_iv = vec![0u8; spec.key_len() + spec.iv_len()];
            bcrypt_pbkdf(passphrase.unwrap(), &salt, rounds, &mut key_iv, &cancelled).unwrap();
            let key = &key_iv[..spec.key_len()];
            let iv = &key_iv[spec.key_len()..];

            let mut buf = priv_plain;
            match spec {
                CipherSpec::Aes256Ctr => {
                    let mut stream = ctr::Ctr128BE::<Aes256>::new_from_slices(key, iv).unwrap();
                    stream.apply_keystream(&mut buf);
                }
                CipherSpec::Aes128Ctr => {
                    let mut stream = ctr::Ctr128BE::<Aes128>::new_from_slices(key, iv).unwrap();
                    stream.apply_keystream(&mut buf);
                }
                CipherSpec::Aes256Cbc => {
                    let buf_len = buf.len();
                    let enc = cbc::Encryptor::<Aes256>::new_from_slices(key, iv).unwrap();
                    enc.encrypt_padded_mut::<NoPadding>(&mut buf, buf_len)
                        .unwrap();
                }
                CipherSpec::Aes256Gcm => {
                    let aead = Aes256Gcm::new_from_slice(key).unwrap();
                    let tag = aead
                        .encrypt_in_place_detached(Nonce::from_slice(iv), &[], &mut buf)
                        .unwrap();
                    gcm_tag.extend_from_slice(tag.as_slice());
                }
                _ => unreachable!(),
            }
            buf
        };

        wire.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_bytes(&mut wire, &pub_blob);
        push_ssh_bytes(&mut wire, &enc_priv);
        wire.extend_from_slice(&gcm_tag);

        let b64 = BASE64_STD.encode(&wire);
        let mut pem = format!("{BEGIN_OPENSSH_PRIVATE_KEY}\n");
        for chunk in b64.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str(END_OPENSSH_PRIVATE_KEY);
        pem.push('\n');
        (pem.into_bytes(), expected_fp)
    }

    #[test]
    fn bcrypt_pbkdf_matches_openssh_reference_and_real_key() {
        // Verified OpenSSH bcrypt_pbkdf("password", "salt", rounds=4, out_len=32)
        let cancelled = AtomicBool::new(false);
        let mut out = [0u8; 32];
        bcrypt_pbkdf(b"password", b"salt", 4, &mut out, &cancelled).unwrap();
        assert_eq!(
            hex::encode(out),
            "5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9"
        );

        // Authentic disposable key generated with:
        // ssh-keygen -t ed25519 -a 2 -N "openssh-vector-pass" -C "openssh-vector@test"
        // ssh-keygen -lf -> 256 SHA256:t4Yd859qfDvHpU68Xk+uu0U0ZBxECVQy+U5WdcJC79M openssh-vector@test (ED25519)
        const OPENSSH_VECTOR: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDkrHTXIR
lsL2hCoLgmKH4wAAAAAgAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIDyor3uopWA0kFuQ
hBl6BV7gynknVjZGxOIN87yea/xuAAAAoKVPKe2JS2Gf/A5DftLn+YmHOwgK6IFFntXunI
BoEzSVfFmhIEs29PILK3rPTTTH6gnyXGhkTOFkme4OlCKw+WuaOxb/gVLyd3koK8x4AejD
UcRFaNV/RnkyjPqaXVH6O8zo4kyOip1o94Drl20+j3eMsYj+DnMowC1NShnJp8ATGqBWce
Lnll7UI3jv2sKWwewiGsloBO1SRqlixPeSaUA=
-----END OPENSSH PRIVATE KEY-----
";
        let recs = parse_openssh_private_key(
            OPENSSH_VECTOR.as_bytes(),
            Some(b"openssh-vector-pass"),
            &cancelled,
        )
        .unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].key_type, "ssh-ed25519");
        assert_eq!(
            recs[0].fingerprint_sha256,
            "SHA256:t4Yd859qfDvHpU68Xk+uu0U0ZBxECVQy+U5WdcJC79M"
        );
        assert_eq!(recs[0].comment.as_deref(), Some("openssh-vector@test"));
        assert_eq!(recs[0].passphrase_status, PassphraseStatus::Verified);

        let bad = parse_openssh_private_key(
            OPENSSH_VECTOR.as_bytes(),
            Some(b"wrong-vector-pass"),
            &cancelled,
        )
        .unwrap();
        assert_eq!(bad[0].passphrase_status, PassphraseStatus::VerificationFailed);
    }

    #[test]
    fn unencrypted_and_encrypted_openssh_roundtrip() {
        let cancelled = AtomicBool::new(false);

        let (plain_pem, fp) = build_synthetic_openssh_ed25519("none", None, 0, "alice@host");
        let recs = parse_openssh_private_key(&plain_pem, None, &cancelled).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].key_type, "ssh-ed25519");
        assert_eq!(recs[0].fingerprint_sha256, fp);
        assert_eq!(recs[0].comment.as_deref(), Some("alice@host"));
        assert!(!recs[0].encrypted);
        assert_eq!(recs[0].passphrase_status, PassphraseStatus::Unencrypted);

        for cipher in ["aes256-ctr", "aes128-ctr", "aes256-cbc", "aes256-gcm@openssh.com"] {
            let (enc_pem, fp_enc) =
                build_synthetic_openssh_ed25519(cipher, Some(b"correct-horse"), 2, "bob@lab");

            // Without passphrase -> metadata only, secret_required
            let r_no_pw = parse_openssh_private_key(&enc_pem, None, &cancelled).unwrap();
            assert_eq!(r_no_pw[0].fingerprint_sha256, fp_enc);
            assert!(r_no_pw[0].encrypted);
            assert_eq!(r_no_pw[0].cipher.as_deref(), Some(cipher));
            assert_eq!(r_no_pw[0].kdf.as_deref(), Some("bcrypt"));
            assert_eq!(r_no_pw[0].kdf_rounds, Some(2));
            assert_eq!(r_no_pw[0].comment, None);
            assert_eq!(r_no_pw[0].passphrase_status, PassphraseStatus::SecretRequired);

            // Correct passphrase -> verified + comment recovered
            let r_ok =
                parse_openssh_private_key(&enc_pem, Some(b"correct-horse"), &cancelled).unwrap();
            assert_eq!(r_ok[0].passphrase_status, PassphraseStatus::Verified);
            assert_eq!(r_ok[0].comment.as_deref(), Some("bob@lab"));

            // Wrong passphrase -> verification_failed
            let r_bad =
                parse_openssh_private_key(&enc_pem, Some(b"wrong-pass"), &cancelled).unwrap();
            assert_eq!(r_bad[0].passphrase_status, PassphraseStatus::VerificationFailed);
            assert_eq!(r_bad[0].comment, None);
        }
    }

    #[test]
    fn rejects_excessive_bcrypt_rounds() {
        let cancelled = AtomicBool::new(false);
        let mut out = [0u8; 32];
        assert_eq!(
            bcrypt_pbkdf(b"pw", b"salt", MAX_BCRYPT_ROUNDS + 1, &mut out, &cancelled),
            Err(OpenSshError::WorkFactorLimit)
        );
    }
}
