//! Cryptomator Vault Format 6, 7, and 8 offline parsing and authenticated decryption:
//! - `vault.cryptomator` compact JWS/JWT parsing & HS256 verification (`enc_master_key || mac_master_key`)
//! - `masterkey.cryptomator` JSON parsing, scrypt KEK derivation, RFC 3394 AES-256 KeyUnwrap, and `versionMac` verification
//! - RFC 5297 AES-SIV-512 `.c9r` filename decryption and directory-ID hashing (`d/<2>/<30>`)
//! - Format 8 `SIV_GCM` (68-byte AES-256-GCM header + 32 KiB GCM chunks)
//! - Format 7 `SIV_CTRMAC` (88-byte AES-256-CTR + HMAC-SHA256 header + 32 KiB CTR-MAC chunks)

use crate::crypto::{
    CryptoError, aes256_key_unwrap_32, aes256_key_wrap, aes256_siv_decrypt, aes256_siv_encrypt,
    base32_encode_nopad, scrypt_derive,
};
use aes::Aes256;
use aes_gcm::{
    Aes256Gcm, Tag,
    aead::{AeadInPlace, KeyInit as GcmKeyInit, Nonce, generic_array::GenericArray},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;
type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// Plaintext chunk size for Cryptomator Format 7 and 8 (32 KiB).
pub const CHUNK_PLAINTEXT_SIZE: usize = 32 * 1024;
/// Format 8 `SIV_GCM` file header length: 12B nonce + 40B payload + 16B GCM tag.
pub const SIV_GCM_HEADER_LEN: usize = 68;
/// Format 8 `SIV_GCM` chunk overhead: 12B nonce + 16B GCM tag.
pub const SIV_GCM_CHUNK_OVERHEAD: usize = 28;
/// Format 8 `SIV_GCM` maximum ciphertext chunk length.
pub const SIV_GCM_MAX_CHUNK_LEN: usize = CHUNK_PLAINTEXT_SIZE + SIV_GCM_CHUNK_OVERHEAD;
/// Format 7 `SIV_CTRMAC` file header length: 16B nonce + 40B payload + 32B HMAC-SHA256.
pub const SIV_CTRMAC_HEADER_LEN: usize = 88;
/// Format 7 `SIV_CTRMAC` chunk overhead: 16B nonce + 32B HMAC-SHA256.
pub const SIV_CTRMAC_CHUNK_OVERHEAD: usize = 48;
/// Format 7 `SIV_CTRMAC` maximum ciphertext chunk length.
pub const SIV_CTRMAC_MAX_CHUNK_LEN: usize = CHUNK_PLAINTEXT_SIZE + SIV_CTRMAC_CHUNK_OVERHEAD;

const HEADER_RESERVED: [u8; 8] = [0xFF; 8];
const MAX_FILENAME_BYTES: usize = 255;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptomatorError {
    #[error("malformed vault.cryptomator JWT")]
    MalformedVaultJwt,
    #[error("unsupported vault.cryptomator algorithm or cipher combo")]
    UnsupportedVaultFormat,
    #[error("malformed masterkey.cryptomator JSON")]
    MalformedMasterkey,
    #[error("scrypt parameters exceed safety bounds")]
    InvalidKdfParameters,
    #[error("wrong vault passphrase or masterkey integrity failure")]
    WrongPassword,
    #[error("vault.cryptomator JWT HS256 signature verification failed")]
    JwtSignatureFailed,
    #[error("filename decryption or validation failed")]
    InvalidFilename,
    #[error("file content authentication failed or malformed ciphertext")]
    ContentAuthenticationFailed,
    #[error("decrypted file exceeds configured size limit")]
    OutputLimitExceeded,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherCombo {
    SivGcm,
    SivCtrMac,
}

impl CipherCombo {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SivGcm => "SIV_GCM",
            Self::SivCtrMac => "SIV_CTRMAC",
        }
    }

    pub fn parse(s: &str) -> Result<Self, CryptomatorError> {
        match s {
            "SIV_GCM" => Ok(Self::SivGcm),
            "SIV_CTRMAC" => Ok(Self::SivCtrMac),
            _ => Err(CryptomatorError::UnsupportedVaultFormat),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct VaultJwtHeader {
    pub alg: String,
    #[serde(default)]
    pub typ: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultJwtPayload {
    #[serde(default)]
    pub jti: Option<String>,
    pub format: u32,
    pub cipher_combo: String,
    #[serde(default)]
    pub shortening_threshold: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ParsedVaultJwt {
    pub header: VaultJwtHeader,
    pub payload: VaultJwtPayload,
    pub cipher_combo: CipherCombo,
    signing_input: String,
    signature: [u8; 32],
}

impl ParsedVaultJwt {
    /// Parse a compact JWS/JWT `vault.cryptomator` document.
    pub fn parse(input: &str) -> Result<Self, CryptomatorError> {
        let trimmed = input.trim();
        let mut parts = trimmed.split('.');
        let header_b64 = parts.next().ok_or(CryptomatorError::MalformedVaultJwt)?;
        let payload_b64 = parts.next().ok_or(CryptomatorError::MalformedVaultJwt)?;
        let sig_b64 = parts.next().ok_or(CryptomatorError::MalformedVaultJwt)?;
        if parts.next().is_some()
            || header_b64.is_empty()
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            return Err(CryptomatorError::MalformedVaultJwt);
        }

        let header_bytes = decode_base64url(header_b64).ok_or(CryptomatorError::MalformedVaultJwt)?;
        let payload_bytes =
            decode_base64url(payload_b64).ok_or(CryptomatorError::MalformedVaultJwt)?;
        let sig_bytes = decode_base64url(sig_b64).ok_or(CryptomatorError::MalformedVaultJwt)?;
        if sig_bytes.len() != 32 {
            return Err(CryptomatorError::MalformedVaultJwt);
        }
        let mut signature = [0u8; 32];
        signature.copy_from_slice(&sig_bytes);

        let header: VaultJwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| CryptomatorError::MalformedVaultJwt)?;
        if header.alg != "HS256" {
            return Err(CryptomatorError::UnsupportedVaultFormat);
        }
        let payload: VaultJwtPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|_| CryptomatorError::MalformedVaultJwt)?;
        let cipher_combo = CipherCombo::parse(&payload.cipher_combo)?;

        Ok(Self {
            header,
            payload,
            cipher_combo,
            signing_input: format!("{header_b64}.{payload_b64}"),
            signature,
        })
    }

    /// Extract a safe single basename from `kid: "masterkeyfile:<filename>"` if present.
    pub fn masterkey_filename(&self) -> Option<&str> {
        let kid = self.header.kid.as_deref()?;
        let name = kid.strip_prefix("masterkeyfile:")?;
        if is_safe_filename(name) {
            Some(name)
        } else {
            None
        }
    }

    /// Verify the HS256 JWT signature against `enc_master_key || mac_master_key` in constant time.
    pub fn verify_hs256(&self, keys: &UnlockedMasterKeys) -> Result<(), CryptomatorError> {
        let mut raw_key = Zeroizing::new([0u8; 64]);
        raw_key[..32].copy_from_slice(&*keys.enc_master_key);
        raw_key[32..64].copy_from_slice(&*keys.mac_master_key);

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*raw_key)
            .map_err(|_| CryptomatorError::JwtSignatureFailed)?;
        mac.update(self.signing_input.as_bytes());
        let expected = mac.finalize().into_bytes();
        if !bool::from(expected.as_slice().ct_eq(&self.signature)) {
            return Err(CryptomatorError::JwtSignatureFailed);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RawMasterkeyJson {
    version: u32,
    scrypt_salt: String,
    scrypt_cost_param: usize,
    scrypt_block_size: usize,
    primary_master_key: String,
    hmac_master_key: String,
    version_mac: String,
}

#[derive(Debug, Clone)]
pub struct ParsedMasterkey {
    pub version: u32,
    pub scrypt_salt: Vec<u8>,
    pub scrypt_cost_param: usize,
    pub scrypt_block_size: usize,
    pub primary_master_key_wrapped: [u8; 40],
    pub hmac_master_key_wrapped: [u8; 40],
    pub version_mac: [u8; 32],
}

impl ParsedMasterkey {
    /// Parse a Cryptomator `masterkey.cryptomator` JSON file.
    pub fn parse(bytes: &[u8]) -> Result<Self, CryptomatorError> {
        let raw: RawMasterkeyJson =
            serde_json::from_slice(bytes).map_err(|_| CryptomatorError::MalformedMasterkey)?;
        let scrypt_salt = STANDARD
            .decode(raw.scrypt_salt.trim())
            .map_err(|_| CryptomatorError::MalformedMasterkey)?;
        if scrypt_salt.is_empty() || scrypt_salt.len() > 256 {
            return Err(CryptomatorError::MalformedMasterkey);
        }
        let primary = STANDARD
            .decode(raw.primary_master_key.trim())
            .map_err(|_| CryptomatorError::MalformedMasterkey)?;
        let hmac_key = STANDARD
            .decode(raw.hmac_master_key.trim())
            .map_err(|_| CryptomatorError::MalformedMasterkey)?;
        let version_mac_vec = STANDARD
            .decode(raw.version_mac.trim())
            .map_err(|_| CryptomatorError::MalformedMasterkey)?;
        if primary.len() != 40 || hmac_key.len() != 40 || version_mac_vec.len() != 32 {
            return Err(CryptomatorError::MalformedMasterkey);
        }
        let mut primary_master_key_wrapped = [0u8; 40];
        primary_master_key_wrapped.copy_from_slice(&primary);
        let mut hmac_master_key_wrapped = [0u8; 40];
        hmac_master_key_wrapped.copy_from_slice(&hmac_key);
        let mut version_mac = [0u8; 32];
        version_mac.copy_from_slice(&version_mac_vec);

        Ok(Self {
            version: raw.version,
            scrypt_salt,
            scrypt_cost_param: raw.scrypt_cost_param,
            scrypt_block_size: raw.scrypt_block_size,
            primary_master_key_wrapped,
            hmac_master_key_wrapped,
            version_mac,
        })
    }

    /// Derive the 32-byte KEK via bounded pure-Rust scrypt, unwrap both 32-byte master keys via
    /// RFC 3394 AES-256 KeyUnwrap, and verify `versionMac` in constant time.
    pub fn unlock(
        &self,
        password: &[u8],
        cancelled: Option<&AtomicBool>,
    ) -> Result<UnlockedMasterKeys, CryptomatorError> {
        let mut kek = Zeroizing::new([0u8; 32]);
        scrypt_derive(
            password,
            &self.scrypt_salt,
            self.scrypt_cost_param,
            self.scrypt_block_size,
            1,
            &mut *kek,
            cancelled,
        )
        .map_err(|e| match e {
            CryptoError::Cancelled => CryptomatorError::Cancelled,
            _ => CryptomatorError::InvalidKdfParameters,
        })?;

        let enc_master_key = aes256_key_unwrap_32(&kek, &self.primary_master_key_wrapped)
            .map_err(|_| CryptomatorError::WrongPassword)?;
        let mac_master_key = aes256_key_unwrap_32(&kek, &self.hmac_master_key_wrapped)
            .map_err(|_| CryptomatorError::WrongPassword)?;

        // Verify versionMac == HMAC-SHA256(hmacMasterKey, BE32(version)) in constant time.
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*mac_master_key)
            .map_err(|_| CryptomatorError::WrongPassword)?;
        mac.update(&self.version.to_be_bytes());
        let expected = mac.finalize().into_bytes();
        if !bool::from(expected.as_slice().ct_eq(&self.version_mac)) {
            return Err(CryptomatorError::WrongPassword);
        }

        Ok(UnlockedMasterKeys {
            enc_master_key,
            mac_master_key,
        })
    }
}

/// Zeroizing container for unlocked Cryptomator master keys. Never exposes raw key bytes in `Debug`.
pub struct UnlockedMasterKeys {
    enc_master_key: Zeroizing<[u8; 32]>,
    mac_master_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for UnlockedMasterKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedMasterKeys")
            .field("enc_master_key", &"[REDACTED]")
            .field("mac_master_key", &"[REDACTED]")
            .finish()
    }
}

impl UnlockedMasterKeys {
    /// Construct from raw key bytes (intended for synthetic round-trip testing and construction).
    pub fn from_raw(enc_master_key: [u8; 32], mac_master_key: [u8; 32]) -> Self {
        Self {
            enc_master_key: Zeroizing::new(enc_master_key),
            mac_master_key: Zeroizing::new(mac_master_key),
        }
    }

    /// Compute the Cryptomator Format 7/8 `d/<2chars>/<30chars>` directory hash components for `dir_id`.
    /// Root directory uses `dir_id = ""`.
    pub fn hash_directory_id(&self, dir_id: &str) -> Result<(String, String), CryptomatorError> {
        let encrypted = aes256_siv_encrypt(
            &self.mac_master_key,
            &self.enc_master_key,
            &[],
            dir_id.as_bytes(),
        )
        .map_err(|_| CryptomatorError::InvalidFilename)?;
        let digest = Sha1::digest(&encrypted);
        let encoded = base32_encode_nopad(&digest);
        if encoded.len() != 32 {
            return Err(CryptomatorError::InvalidFilename);
        }
        Ok((encoded[..2].to_owned(), encoded[2..].to_owned()))
    }

    /// Encrypt a cleartext filename into `<base64url(AES-SIV)>.c9r` using `parent_dir_id` as AD.
    pub fn encrypt_filename(
        &self,
        cleartext_name: &str,
        parent_dir_id: &str,
    ) -> Result<String, CryptomatorError> {
        let encrypted = aes256_siv_encrypt(
            &self.mac_master_key,
            &self.enc_master_key,
            &[parent_dir_id.as_bytes()],
            cleartext_name.as_bytes(),
        )
        .map_err(|_| CryptomatorError::InvalidFilename)?;
        Ok(format!("{}.c9r", URL_SAFE.encode(encrypted)))
    }

    /// Decrypt a Cryptomator `.c9r` filename using `parent_dir_id` as RFC 5297 associated data.
    pub fn decrypt_filename(
        &self,
        c9r_name: &str,
        parent_dir_id: &str,
    ) -> Result<String, CryptomatorError> {
        let stem = strip_c9r_suffix(c9r_name).ok_or(CryptomatorError::InvalidFilename)?;
        let ciphertext = decode_base64url(stem).ok_or(CryptomatorError::InvalidFilename)?;
        let plaintext = aes256_siv_decrypt(
            &self.mac_master_key,
            &self.enc_master_key,
            &[parent_dir_id.as_bytes()],
            &ciphertext,
        )
        .map_err(|_| CryptomatorError::InvalidFilename)?;
        String::from_utf8(plaintext.to_vec()).map_err(|_| CryptomatorError::InvalidFilename)
    }

    /// Decrypt a Cryptomator file payload according to `cipher_combo`.
    pub fn decrypt_file(
        &self,
        cipher_combo: CipherCombo,
        ciphertext: &[u8],
        max_plaintext_bytes: usize,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptomatorError> {
        match cipher_combo {
            CipherCombo::SivGcm => {
                self.decrypt_file_siv_gcm(ciphertext, max_plaintext_bytes, cancelled)
            }
            CipherCombo::SivCtrMac => {
                self.decrypt_file_siv_ctrmac(ciphertext, max_plaintext_bytes, cancelled)
            }
        }
    }

    /// Decrypt a Cryptomator Format 8 `SIV_GCM` file (68-byte AES-256-GCM header + 32 KiB GCM chunks).
    pub fn decrypt_file_siv_gcm(
        &self,
        ciphertext: &[u8],
        max_plaintext_bytes: usize,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptomatorError> {
        if ciphertext.len() < SIV_GCM_HEADER_LEN {
            return Err(CryptomatorError::ContentAuthenticationFailed);
        }
        let header_nonce: [u8; 12] = ciphertext[0..12]
            .try_into()
            .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;
        let mut header_payload = Zeroizing::new(ciphertext[12..52].to_vec());
        let header_tag = Tag::from_slice(&ciphertext[52..68]);

        let master_gcm = Aes256Gcm::new(GenericArray::from_slice(&*self.enc_master_key));
        master_gcm
            .decrypt_in_place_detached(
                Nonce::<Aes256Gcm>::from_slice(&header_nonce),
                b"",
                &mut header_payload,
                header_tag,
            )
            .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;

        if header_payload[0..8] != HEADER_RESERVED {
            return Err(CryptomatorError::ContentAuthenticationFailed);
        }
        let mut content_key = Zeroizing::new([0u8; 32]);
        content_key.copy_from_slice(&header_payload[8..40]);

        let body = &ciphertext[SIV_GCM_HEADER_LEN..];
        let mut plaintext = Zeroizing::new(Vec::new());
        if body.is_empty() {
            return Ok(plaintext);
        }

        let content_gcm = Aes256Gcm::new(GenericArray::from_slice(&*content_key));
        let mut chunk_buf = Zeroizing::new(Vec::new());
        for (chunk_idx, chunk) in body.chunks(SIV_GCM_MAX_CHUNK_LEN).enumerate() {
            if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Err(CryptomatorError::Cancelled);
            }
            if chunk.len() < SIV_GCM_CHUNK_OVERHEAD {
                return Err(CryptomatorError::ContentAuthenticationFailed);
            }
            let ct_len = chunk.len() - SIV_GCM_CHUNK_OVERHEAD;
            let next_len = plaintext
                .len()
                .checked_add(ct_len)
                .ok_or(CryptomatorError::OutputLimitExceeded)?;
            if next_len > max_plaintext_bytes {
                return Err(CryptomatorError::OutputLimitExceeded);
            }

            let chunk_nonce = Nonce::<Aes256Gcm>::from_slice(&chunk[0..12]);
            let chunk_tag = Tag::from_slice(&chunk[chunk.len() - 16..]);
            chunk_buf.clear();
            chunk_buf.extend_from_slice(&chunk[12..chunk.len() - 16]);

            let mut aad = [0u8; 20];
            aad[0..8].copy_from_slice(&(chunk_idx as u64).to_be_bytes());
            aad[8..20].copy_from_slice(&header_nonce);

            content_gcm
                .decrypt_in_place_detached(chunk_nonce, &aad, &mut chunk_buf, chunk_tag)
                .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;
            plaintext.extend_from_slice(&chunk_buf);
        }

        Ok(plaintext)
    }

    /// Decrypt a Cryptomator Format 7 `SIV_CTRMAC` file (88-byte AES-256-CTR + HMAC-SHA256 header + 32 KiB chunks).
    pub fn decrypt_file_siv_ctrmac(
        &self,
        ciphertext: &[u8],
        max_plaintext_bytes: usize,
        cancelled: Option<&AtomicBool>,
    ) -> Result<Zeroizing<Vec<u8>>, CryptomatorError> {
        if ciphertext.len() < SIV_CTRMAC_HEADER_LEN {
            return Err(CryptomatorError::ContentAuthenticationFailed);
        }
        let header_nonce = &ciphertext[0..16];
        let enc_header_payload = &ciphertext[16..56];
        let header_mac = &ciphertext[56..88];

        // Authenticate header BEFORE decrypting (Encrypt-then-MAC).
        let mut hmac = <HmacSha256 as Mac>::new_from_slice(&*self.mac_master_key)
            .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;
        hmac.update(header_nonce);
        hmac.update(enc_header_payload);
        let expected_header_mac = hmac.finalize().into_bytes();
        if !bool::from(expected_header_mac.as_slice().ct_eq(header_mac)) {
            return Err(CryptomatorError::ContentAuthenticationFailed);
        }

        let mut header_payload = Zeroizing::new(enc_header_payload.to_vec());
        let mut header_ctr = Aes256Ctr::new(
            GenericArray::from_slice(&*self.enc_master_key),
            GenericArray::from_slice(header_nonce),
        );
        header_ctr.apply_keystream(&mut header_payload);

        if header_payload[0..8] != HEADER_RESERVED {
            return Err(CryptomatorError::ContentAuthenticationFailed);
        }
        let mut content_key = Zeroizing::new([0u8; 32]);
        content_key.copy_from_slice(&header_payload[8..40]);

        let body = &ciphertext[SIV_CTRMAC_HEADER_LEN..];
        let mut plaintext = Zeroizing::new(Vec::new());
        if body.is_empty() {
            return Ok(plaintext);
        }

        let mut chunk_buf = Zeroizing::new(Vec::new());
        for (chunk_idx, chunk) in body.chunks(SIV_CTRMAC_MAX_CHUNK_LEN).enumerate() {
            if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Err(CryptomatorError::Cancelled);
            }
            if chunk.len() < SIV_CTRMAC_CHUNK_OVERHEAD {
                return Err(CryptomatorError::ContentAuthenticationFailed);
            }
            let ct_len = chunk.len() - SIV_CTRMAC_CHUNK_OVERHEAD;
            let next_len = plaintext
                .len()
                .checked_add(ct_len)
                .ok_or(CryptomatorError::OutputLimitExceeded)?;
            if next_len > max_plaintext_bytes {
                return Err(CryptomatorError::OutputLimitExceeded);
            }

            let chunk_nonce = &chunk[0..16];
            let chunk_ct = &chunk[16..chunk.len() - 32];
            let chunk_mac = &chunk[chunk.len() - 32..];

            // Authenticate chunk BEFORE decrypting: HMAC-SHA256(macKey, headerNonce || BE64(chunkNum) || chunkNonce || ct).
            let mut cmac = <HmacSha256 as Mac>::new_from_slice(&*self.mac_master_key)
                .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;
            cmac.update(header_nonce);
            cmac.update(&(chunk_idx as u64).to_be_bytes());
            cmac.update(chunk_nonce);
            cmac.update(chunk_ct);
            let expected_chunk_mac = cmac.finalize().into_bytes();
            if !bool::from(expected_chunk_mac.as_slice().ct_eq(chunk_mac)) {
                return Err(CryptomatorError::ContentAuthenticationFailed);
            }

            chunk_buf.clear();
            chunk_buf.extend_from_slice(chunk_ct);
            let mut ctr = Aes256Ctr::new(
                GenericArray::from_slice(&*content_key),
                GenericArray::from_slice(chunk_nonce),
            );
            ctr.apply_keystream(&mut chunk_buf);
            plaintext.extend_from_slice(&chunk_buf);
        }

        Ok(plaintext)
    }

    /// Encrypt a Format 8 `SIV_GCM` file (used by synthetic round-trip tests).
    pub fn encrypt_file_siv_gcm(
        &self,
        plaintext: &[u8],
        header_nonce: [u8; 12],
        content_key: [u8; 32],
        chunk_nonce_seed: u8,
    ) -> Result<Vec<u8>, CryptomatorError> {
        let mut header_payload = Zeroizing::new([0u8; 40]);
        header_payload[0..8].copy_from_slice(&HEADER_RESERVED);
        header_payload[8..40].copy_from_slice(&content_key);

        let master_gcm = Aes256Gcm::new(GenericArray::from_slice(&*self.enc_master_key));
        let header_tag = master_gcm
            .encrypt_in_place_detached(
                Nonce::<Aes256Gcm>::from_slice(&header_nonce),
                b"",
                &mut *header_payload,
            )
            .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;

        let mut out = Vec::with_capacity(
            SIV_GCM_HEADER_LEN + plaintext.len() + SIV_GCM_CHUNK_OVERHEAD * 2,
        );
        out.extend_from_slice(&header_nonce);
        out.extend_from_slice(&*header_payload);
        out.extend_from_slice(&header_tag);

        let content_gcm = Aes256Gcm::new(GenericArray::from_slice(&content_key));
        for (chunk_idx, pt_chunk) in plaintext.chunks(CHUNK_PLAINTEXT_SIZE).enumerate() {
            let mut chunk_nonce = [chunk_nonce_seed; 12];
            chunk_nonce[4..12].copy_from_slice(&(chunk_idx as u64).to_be_bytes());

            let mut aad = [0u8; 20];
            aad[0..8].copy_from_slice(&(chunk_idx as u64).to_be_bytes());
            aad[8..20].copy_from_slice(&header_nonce);

            let mut buf = pt_chunk.to_vec();
            let tag = content_gcm
                .encrypt_in_place_detached(
                    Nonce::<Aes256Gcm>::from_slice(&chunk_nonce),
                    &aad,
                    &mut buf,
                )
                .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;

            out.extend_from_slice(&chunk_nonce);
            out.extend_from_slice(&buf);
            out.extend_from_slice(&tag);
        }
        Ok(out)
    }

    /// Encrypt a Format 7 `SIV_CTRMAC` file (used by synthetic round-trip tests).
    pub fn encrypt_file_siv_ctrmac(
        &self,
        plaintext: &[u8],
        header_nonce: [u8; 16],
        content_key: [u8; 32],
        chunk_nonce_seed: u8,
    ) -> Result<Vec<u8>, CryptomatorError> {
        let mut header_payload = Zeroizing::new([0u8; 40]);
        header_payload[0..8].copy_from_slice(&HEADER_RESERVED);
        header_payload[8..40].copy_from_slice(&content_key);

        let mut header_ctr = Aes256Ctr::new(
            GenericArray::from_slice(&*self.enc_master_key),
            GenericArray::from_slice(&header_nonce),
        );
        header_ctr.apply_keystream(&mut *header_payload);

        let mut hmac = <HmacSha256 as Mac>::new_from_slice(&*self.mac_master_key)
            .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;
        hmac.update(&header_nonce);
        hmac.update(&*header_payload);
        let header_mac = hmac.finalize().into_bytes();

        let mut out = Vec::with_capacity(
            SIV_CTRMAC_HEADER_LEN + plaintext.len() + SIV_CTRMAC_CHUNK_OVERHEAD * 2,
        );
        out.extend_from_slice(&header_nonce);
        out.extend_from_slice(&*header_payload);
        out.extend_from_slice(&header_mac);

        for (chunk_idx, pt_chunk) in plaintext.chunks(CHUNK_PLAINTEXT_SIZE).enumerate() {
            let mut chunk_nonce = [chunk_nonce_seed; 16];
            chunk_nonce[8..16].copy_from_slice(&(chunk_idx as u64).to_be_bytes());

            let mut buf = pt_chunk.to_vec();
            let mut ctr = Aes256Ctr::new(
                GenericArray::from_slice(&content_key),
                GenericArray::from_slice(&chunk_nonce),
            );
            ctr.apply_keystream(&mut buf);

            let mut cmac = <HmacSha256 as Mac>::new_from_slice(&*self.mac_master_key)
                .map_err(|_| CryptomatorError::ContentAuthenticationFailed)?;
            cmac.update(&header_nonce);
            cmac.update(&(chunk_idx as u64).to_be_bytes());
            cmac.update(&chunk_nonce);
            cmac.update(&buf);
            let chunk_mac = cmac.finalize().into_bytes();

            out.extend_from_slice(&chunk_nonce);
            out.extend_from_slice(&buf);
            out.extend_from_slice(&chunk_mac);
        }
        Ok(out)
    }

    /// Build a synthetic `masterkey.cryptomator` JSON document wrapped with `password`.
    pub fn build_masterkey_json(
        &self,
        password: &[u8],
        salt: &[u8],
        scrypt_n: usize,
        scrypt_r: usize,
        version: u32,
    ) -> Result<String, CryptomatorError> {
        let mut kek = Zeroizing::new([0u8; 32]);
        scrypt_derive(password, salt, scrypt_n, scrypt_r, 1, &mut *kek, None)
            .map_err(|_| CryptomatorError::InvalidKdfParameters)?;
        let wrapped_enc = aes256_key_wrap(&kek, &*self.enc_master_key)
            .map_err(|_| CryptomatorError::InvalidKdfParameters)?;
        let wrapped_mac = aes256_key_wrap(&kek, &*self.mac_master_key)
            .map_err(|_| CryptomatorError::InvalidKdfParameters)?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*self.mac_master_key)
            .map_err(|_| CryptomatorError::InvalidKdfParameters)?;
        mac.update(&version.to_be_bytes());
        let version_mac = mac.finalize().into_bytes();

        let raw = RawMasterkeyJson {
            version,
            scrypt_salt: STANDARD.encode(salt),
            scrypt_cost_param: scrypt_n,
            scrypt_block_size: scrypt_r,
            primary_master_key: STANDARD.encode(&wrapped_enc),
            hmac_master_key: STANDARD.encode(&wrapped_mac),
            version_mac: STANDARD.encode(version_mac),
        };
        serde_json::to_string_pretty(&raw).map_err(|_| CryptomatorError::MalformedMasterkey)
    }

    /// Build a synthetic `vault.cryptomator` compact JWS/JWT signed with `enc_master_key || mac_master_key`.
    pub fn build_vault_jwt(
        &self,
        jti: &str,
        format: u32,
        cipher_combo: CipherCombo,
        shortening_threshold: u32,
        masterkey_filename: &str,
    ) -> Result<String, CryptomatorError> {
        let header = VaultJwtHeader {
            alg: "HS256".to_owned(),
            typ: Some("JWT".to_owned()),
            kid: Some(format!("masterkeyfile:{masterkey_filename}")),
        };
        let payload = VaultJwtPayload {
            jti: Some(jti.to_owned()),
            format,
            cipher_combo: cipher_combo.as_str().to_owned(),
            shortening_threshold: Some(shortening_threshold),
        };
        let header_json =
            serde_json::to_vec(&header).map_err(|_| CryptomatorError::MalformedVaultJwt)?;
        let payload_json =
            serde_json::to_vec(&payload).map_err(|_| CryptomatorError::MalformedVaultJwt)?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json),
            URL_SAFE_NO_PAD.encode(payload_json)
        );

        let mut raw_key = Zeroizing::new([0u8; 64]);
        raw_key[..32].copy_from_slice(&*self.enc_master_key);
        raw_key[32..64].copy_from_slice(&*self.mac_master_key);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*raw_key)
            .map_err(|_| CryptomatorError::JwtSignatureFailed)?;
        mac.update(signing_input.as_bytes());
        let mut sig = mac.finalize().into_bytes();
        let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig));
        sig.zeroize();
        Ok(jwt)
    }
}

/// Validate that a decrypted filename or `kid` basename cannot cause path traversal or control-char injection.
pub fn is_safe_filename(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_FILENAME_BYTES
        || name == "."
        || name == ".."
        || name.contains("..")
    {
        return false;
    }
    !name
        .bytes()
        .any(|b| b == b'/' || b == b'\\' || b == 0 || b < 0x20 || b == 0x7f)
}

fn strip_c9r_suffix(name: &str) -> Option<&str> {
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".c9r") {
        Some(&name[..name.len() - 4])
    } else {
        None
    }
}

fn decode_base64url(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    URL_SAFE
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cryptomator_format8_masterkey_jwt_filename_and_siv_gcm_round_trip() {
        let keys = UnlockedMasterKeys::from_raw([0xA1u8; 32], [0xB2u8; 32]);
        let password = b"synthetic-vault-passphrase";
        let salt = [0x09u8; 8];

        let mk_json = keys
            .build_masterkey_json(password, &salt, 16, 1, 999)
            .unwrap();
        let jwt_str = keys
            .build_vault_jwt(
                "550e8400-e29b-41d4-a716-446655440000",
                8,
                CipherCombo::SivGcm,
                220,
                "masterkey.cryptomator",
            )
            .unwrap();

        let parsed_mk = ParsedMasterkey::parse(mk_json.as_bytes()).unwrap();
        let parsed_jwt = ParsedVaultJwt::parse(&jwt_str).unwrap();
        assert_eq!(parsed_jwt.payload.format, 8);
        assert_eq!(parsed_jwt.cipher_combo, CipherCombo::SivGcm);
        assert_eq!(
            parsed_jwt.masterkey_filename(),
            Some("masterkey.cryptomator")
        );

        let unlocked = parsed_mk.unlock(password, None).unwrap();
        parsed_jwt.verify_hs256(&unlocked).unwrap();

        // Wrong password fails cleanly.
        assert_eq!(
            parsed_mk.unlock(b"wrong-password", None).unwrap_err(),
            CryptomatorError::WrongPassword
        );

        // Filename encryption & decryption with root dir_id = "" and nested dir_id.
        let enc_name = unlocked.encrypt_filename("evidence-report.txt", "").unwrap();
        assert!(enc_name.ends_with(".c9r"));
        assert_eq!(
            unlocked.decrypt_filename(&enc_name, "").unwrap(),
            "evidence-report.txt"
        );
        assert_eq!(
            unlocked.decrypt_filename(&enc_name, "other-dir-id").unwrap_err(),
            CryptomatorError::InvalidFilename
        );

        // Multi-chunk SIV_GCM payload (> 32 KiB to verify chunk index AAD chaining).
        let plaintext: Vec<u8> = (0..(CHUNK_PLAINTEXT_SIZE * 2 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let ciphertext = unlocked
            .encrypt_file_siv_gcm(&plaintext, [0x42u8; 12], [0x77u8; 32], 0x10)
            .unwrap();
        let decrypted = unlocked
            .decrypt_file(CipherCombo::SivGcm, &ciphertext, 1024 * 1024, None)
            .unwrap();
        assert_eq!(decrypted.as_slice(), plaintext.as_slice());

        // Tampered chunk fails GCM authentication.
        let mut tampered = ciphertext.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            unlocked
                .decrypt_file(CipherCombo::SivGcm, &tampered, 1024 * 1024, None)
                .unwrap_err(),
            CryptomatorError::ContentAuthenticationFailed
        );
    }

    #[test]
    fn cryptomator_format7_siv_ctrmac_multi_chunk_round_trip_and_tamper() {
        let keys = UnlockedMasterKeys::from_raw([0x33u8; 32], [0x44u8; 32]);
        let plaintext: Vec<u8> = (0..(CHUNK_PLAINTEXT_SIZE + 500))
            .map(|i| ((i * 7) % 256) as u8)
            .collect();
        let ciphertext = keys
            .encrypt_file_siv_ctrmac(&plaintext, [0x55u8; 16], [0x88u8; 32], 0x20)
            .unwrap();
        let decrypted = keys
            .decrypt_file(CipherCombo::SivCtrMac, &ciphertext, 1024 * 1024, None)
            .unwrap();
        assert_eq!(decrypted.as_slice(), plaintext.as_slice());

        // Empty file (header only) decrypts cleanly to empty plaintext.
        let empty_ct = keys
            .encrypt_file_siv_ctrmac(b"", [0x66u8; 16], [0x99u8; 32], 0x30)
            .unwrap();
        assert_eq!(empty_ct.len(), SIV_CTRMAC_HEADER_LEN);
        assert!(
            keys.decrypt_file(CipherCombo::SivCtrMac, &empty_ct, 1024, None)
                .unwrap()
                .is_empty()
        );

        // Tampered chunk HMAC fails authentication.
        let mut tampered = ciphertext.clone();
        tampered[SIV_CTRMAC_HEADER_LEN + 20] ^= 0x40;
        assert_eq!(
            keys.decrypt_file(CipherCombo::SivCtrMac, &tampered, 1024 * 1024, None)
                .unwrap_err(),
            CryptomatorError::ContentAuthenticationFailed
        );

        // Tampered header fails HMAC before decrypting.
        let mut tampered_hdr = ciphertext;
        tampered_hdr[10] ^= 0x01;
        assert_eq!(
            keys.decrypt_file(CipherCombo::SivCtrMac, &tampered_hdr, 1024 * 1024, None)
                .unwrap_err(),
            CryptomatorError::ContentAuthenticationFailed
        );
    }

    #[test]
    fn path_traversal_filenames_are_rejected() {
        assert!(is_safe_filename("report_2026.pdf"));
        assert!(!is_safe_filename(""));
        assert!(!is_safe_filename("."));
        assert!(!is_safe_filename(".."));
        assert!(!is_safe_filename("../escape.txt"));
        assert!(!is_safe_filename("a..b"));
        assert!(!is_safe_filename("sub/file.txt"));
        assert!(!is_safe_filename("sub\\file.txt"));
        assert!(!is_safe_filename("bad\0name"));
        assert!(!is_safe_filename("bad\nname"));
    }
}
