//! Pure-Rust Bitwarden cryptographic primitives:
//! - Master key derivation via PBKDF2-HMAC-SHA256 (`kdfType == 0`) or Argon2id (`kdfType == 1`)
//! - Stretched master key derivation via HKDF-Expand-SHA256 (`enc\x01`, `mac\x01`)
//! - Bitwarden `EncString` type 2 (`AesCbc256_HmacSha256_B64`, verify-then-decrypt)
//!   and legacy type 0 (`AesCbc256_B64`)
//! - Bounded KDF work factors and explicit zeroization of all key material and plaintexts

use aes::Aes256;
use argon2::{Config as Argon2Config, ThreadMode, Variant, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;

/// Maximum allowed PBKDF2-SHA256 iterations (DoS bound).
pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;
/// Maximum allowed Argon2id time cost / iterations (DoS bound).
pub const MAX_ARGON2_ITERATIONS: u32 = 100;
/// Maximum allowed Argon2id memory cost in MiB (DoS bound).
pub const MAX_ARGON2_MEMORY_MIB: u32 = 512;
/// Maximum allowed Argon2id parallelism / lanes (DoS bound).
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfParams {
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

impl KdfParams {
    pub fn kdf_type_name(&self) -> &'static str {
        match self {
            Self::Pbkdf2Sha256 { .. } => "pbkdf2_sha256",
            Self::Argon2id { .. } => "argon2id",
        }
    }

    pub fn iterations(&self) -> u32 {
        match self {
            Self::Pbkdf2Sha256 { iterations } | Self::Argon2id { iterations, .. } => *iterations,
        }
    }

    pub fn memory_mib(&self) -> Option<u32> {
        match self {
            Self::Pbkdf2Sha256 { .. } => None,
            Self::Argon2id { memory_mib, .. } => Some(*memory_mib),
        }
    }

    pub fn parallelism(&self) -> Option<u32> {
        match self {
            Self::Pbkdf2Sha256 { .. } => None,
            Self::Argon2id { parallelism, .. } => Some(*parallelism),
        }
    }

    pub fn decryption_method(&self, authenticated: bool) -> &'static str {
        match (self, authenticated) {
            (Self::Pbkdf2Sha256 { .. }, true) => "pbkdf2_sha256_hkdf_aes256_cbc_hmac_sha256",
            (Self::Pbkdf2Sha256 { .. }, false) => "pbkdf2_sha256_hkdf_aes256_cbc",
            (Self::Argon2id { .. }, true) => "argon2id_hkdf_aes256_cbc_hmac_sha256",
            (Self::Argon2id { .. }, false) => "argon2id_hkdf_aes256_cbc",
        }
    }

    /// Enforce strict DoS bounds before invoking any KDF.
    pub fn validate(&self) -> Result<(), CryptoError> {
        match *self {
            Self::Pbkdf2Sha256 { iterations } => {
                if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
                    return Err(CryptoError::WorkFactorLimit);
                }
                Ok(())
            }
            Self::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                if iterations == 0
                    || iterations > MAX_ARGON2_ITERATIONS
                    || memory_mib == 0
                    || memory_mib > MAX_ARGON2_MEMORY_MIB
                    || parallelism == 0
                    || parallelism > MAX_ARGON2_PARALLELISM
                {
                    return Err(CryptoError::WorkFactorLimit);
                }
                let mem_kb = memory_mib
                    .checked_mul(1024)
                    .ok_or(CryptoError::WorkFactorLimit)?;
                let min_mem_kb = parallelism
                    .checked_mul(8)
                    .ok_or(CryptoError::WorkFactorLimit)?;
                if mem_kb < min_mem_kb {
                    return Err(CryptoError::WorkFactorLimit);
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("KDF work factor exceeds safety bounds")]
    WorkFactorLimit,
    #[error("KDF derivation failed")]
    KdfFailed,
    #[error("malformed Bitwarden EncString")]
    MalformedEncString,
    #[error("unsupported Bitwarden EncString encryption type")]
    UnsupportedEncType,
    #[error("MAC key is required for authenticated EncString decryption")]
    MissingMacKey,
    #[error("MAC verification or authenticated decryption failed")]
    AuthenticationFailed,
    #[error("decrypted symmetric key has an invalid length")]
    InvalidKeyLength,
    #[error("decrypted string is not valid UTF-8")]
    InvalidUtf8,
}

/// 64-byte symmetric encryption + MAC key pair (zeroized on drop).
pub struct SymmetricKey {
    pub enc_key: Zeroizing<[u8; 32]>,
    pub mac_key: Option<Zeroizing<[u8; 32]>>,
    pub authenticated: bool,
}

impl SymmetricKey {
    pub fn new_authenticated(enc_key: [u8; 32], mac_key: [u8; 32]) -> Self {
        Self {
            enc_key: Zeroizing::new(enc_key),
            mac_key: Some(Zeroizing::new(mac_key)),
            authenticated: true,
        }
    }
}

/// Decrypted plaintext bytes along with whether MAC authentication was verified.
pub struct DecryptedBytes {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub authenticated: bool,
}

/// Decrypted UTF-8 string along with whether MAC authentication was verified.
pub struct DecryptedString {
    pub text: Zeroizing<String>,
    pub authenticated: bool,
}

/// Derive the 32-byte Bitwarden master key from password and salt input bytes.
///
/// For Bitwarden Desktop `data.json`, callers must pass the trimmed lowercase UTF-8 email
/// as `salt_input`. For password-protected encrypted JSON exports, callers pass the
/// UTF-8 `salt` field directly.
///
/// - PBKDF2-SHA256 (`kdfType == 0`): `PBKDF2-HMAC-SHA256(password, salt_input, iterations)`
/// - Argon2id (`kdfType == 1`): `salt = SHA256(salt_input)`, then
///   `Argon2id(password, salt, t=iterations, m=memory_mib*1024 KiB, p=parallelism, out=32)`
pub fn derive_master_key(
    password: &[u8],
    salt_input: &[u8],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    kdf.validate()?;
    let mut master_key = Zeroizing::new([0u8; 32]);
    match *kdf {
        KdfParams::Pbkdf2Sha256 { iterations } => {
            pbkdf2_hmac::<Sha256>(password, salt_input, iterations, &mut *master_key);
            Ok(master_key)
        }
        KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            let mem_kb = memory_mib
                .checked_mul(1024)
                .ok_or(CryptoError::WorkFactorLimit)?;
            let salt_hash = Sha256::digest(salt_input);
            let cfg = Argon2Config {
                variant: Variant::Argon2id,
                version: Version::Version13,
                mem_cost: mem_kb,
                time_cost: iterations,
                lanes: parallelism,
                thread_mode: ThreadMode::Sequential,
                secret: &[],
                ad: &[],
                hash_length: 32,
            };
            let mut raw = argon2::hash_raw(password, &salt_hash, &cfg)
                .map_err(|_| CryptoError::KdfFailed)?;
            if raw.len() != 32 {
                raw.zeroize();
                return Err(CryptoError::KdfFailed);
            }
            master_key.copy_from_slice(&raw);
            raw.zeroize();
            Ok(master_key)
        }
    }
}

/// Stretch a 32-byte master key into a 64-byte `(enc_key, mac_key)` pair using
/// Bitwarden's HKDF-Expand-SHA256 construction:
/// - `enc_key = HMAC-SHA256(master_key, b"enc\x01")`
/// - `mac_key = HMAC-SHA256(master_key, b"mac\x01")`
pub fn stretch_master_key(master_key: &[u8; 32]) -> SymmetricKey {
    let mut enc_hmac =
        HmacSha256::new_from_slice(master_key).expect("HMAC-SHA256 accepts 32-byte key");
    enc_hmac.update(b"enc\x01");
    let mut enc_bytes = [0u8; 32];
    enc_bytes.copy_from_slice(&enc_hmac.finalize().into_bytes());

    let mut mac_hmac =
        HmacSha256::new_from_slice(master_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac_hmac.update(b"mac\x01");
    let mut mac_bytes = [0u8; 32];
    mac_bytes.copy_from_slice(&mac_hmac.finalize().into_bytes());

    let key = SymmetricKey::new_authenticated(enc_bytes, mac_bytes);
    enc_bytes.zeroize();
    mac_bytes.zeroize();
    key
}

/// Unwrap Bitwarden's encrypted symmetric user key using the stretched master key.
pub fn unwrap_symmetric_key(
    encrypted_user_key: &str,
    stretched_master_key: &SymmetricKey,
) -> Result<SymmetricKey, CryptoError> {
    let decrypted = decrypt_enc_string(encrypted_user_key, stretched_master_key)?;
    let pt = decrypted.plaintext.as_slice();
    match (pt.len(), decrypted.authenticated) {
        (64, auth) => {
            let mut enc = [0u8; 32];
            let mut mac = [0u8; 32];
            enc.copy_from_slice(&pt[..32]);
            mac.copy_from_slice(&pt[32..64]);
            let key = SymmetricKey {
                enc_key: Zeroizing::new(enc),
                mac_key: Some(Zeroizing::new(mac)),
                authenticated: auth,
            };
            enc.zeroize();
            mac.zeroize();
            Ok(key)
        }
        (32, false) => {
            let mut enc = [0u8; 32];
            enc.copy_from_slice(pt);
            let key = SymmetricKey {
                enc_key: Zeroizing::new(enc),
                mac_key: None,
                authenticated: false,
            };
            enc.zeroize();
            Ok(key)
        }
        _ => Err(CryptoError::InvalidKeyLength),
    }
}

/// Decrypt a Bitwarden `EncString` (`2.<iv>|<ct>|<mac>` or legacy `0.<iv>|<ct>`)
/// into zeroized plaintext bytes.
///
/// For type 2 (`AesCbc256_HmacSha256_B64`), HMAC-SHA256 over `iv || ct` is verified
/// in constant time BEFORE AES-256-CBC decryption is attempted.
pub fn decrypt_enc_string(
    enc_str: &str,
    key: &SymmetricKey,
) -> Result<DecryptedBytes, CryptoError> {
    let (enc_type, body) = enc_str
        .split_once('.')
        .ok_or(CryptoError::MalformedEncString)?;

    match enc_type {
        "2" => {
            let mut parts = body.split('|');
            let iv_b64 = parts.next().ok_or(CryptoError::MalformedEncString)?;
            let ct_b64 = parts.next().ok_or(CryptoError::MalformedEncString)?;
            let mac_b64 = parts.next().ok_or(CryptoError::MalformedEncString)?;
            if parts.next().is_some() {
                return Err(CryptoError::MalformedEncString);
            }

            let iv = BASE64
                .decode(iv_b64)
                .map_err(|_| CryptoError::MalformedEncString)?;
            let ct = BASE64
                .decode(ct_b64)
                .map_err(|_| CryptoError::MalformedEncString)?;
            let mac = BASE64
                .decode(mac_b64)
                .map_err(|_| CryptoError::MalformedEncString)?;

            if iv.len() != 16 || mac.len() != 32 || ct.is_empty() || ct.len() % 16 != 0 {
                return Err(CryptoError::MalformedEncString);
            }

            let mac_key = key.mac_key.as_ref().ok_or(CryptoError::MissingMacKey)?;

            // Constant-time HMAC-SHA256 verification BEFORE decryption.
            let mut mac_ctx =
                HmacSha256::new_from_slice(&**mac_key).map_err(|_| CryptoError::MissingMacKey)?;
            mac_ctx.update(&iv);
            mac_ctx.update(&ct);
            mac_ctx
                .verify_slice(&mac)
                .map_err(|_| CryptoError::AuthenticationFailed)?;

            let plaintext = aes256_cbc_decrypt(&key.enc_key, &iv, &ct)?;
            Ok(DecryptedBytes {
                plaintext,
                authenticated: true,
            })
        }
        "0" => {
            let mut parts = body.split('|');
            let iv_b64 = parts.next().ok_or(CryptoError::MalformedEncString)?;
            let ct_b64 = parts.next().ok_or(CryptoError::MalformedEncString)?;
            if parts.next().is_some() {
                return Err(CryptoError::MalformedEncString);
            }

            let iv = BASE64
                .decode(iv_b64)
                .map_err(|_| CryptoError::MalformedEncString)?;
            let ct = BASE64
                .decode(ct_b64)
                .map_err(|_| CryptoError::MalformedEncString)?;

            if iv.len() != 16 || ct.is_empty() || ct.len() % 16 != 0 {
                return Err(CryptoError::MalformedEncString);
            }

            let plaintext = aes256_cbc_decrypt(&key.enc_key, &iv, &ct)?;
            Ok(DecryptedBytes {
                plaintext,
                authenticated: false,
            })
        }
        "1" | "3" | "4" | "5" | "6" => Err(CryptoError::UnsupportedEncType),
        _ => Err(CryptoError::MalformedEncString),
    }
}

/// Decrypt a Bitwarden `EncString` into a zeroized UTF-8 string.
pub fn decrypt_enc_string_utf8(
    enc_str: &str,
    key: &SymmetricKey,
) -> Result<DecryptedString, CryptoError> {
    let decrypted = decrypt_enc_string(enc_str, key)?;
    let raw_vec = decrypted.plaintext.to_vec();
    match String::from_utf8(raw_vec) {
        Ok(text) => Ok(DecryptedString {
            text: Zeroizing::new(text),
            authenticated: decrypted.authenticated,
        }),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            Err(CryptoError::InvalidUtf8)
        }
    }
}

fn aes256_cbc_decrypt(
    enc_key: &[u8; 32],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let decryptor =
        Aes256CbcDec::new_from_slices(enc_key, iv).map_err(|_| CryptoError::MalformedEncString)?;
    let plain_len = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::AuthenticationFailed)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Encrypt plaintext bytes as a Bitwarden type 2 (`2.<iv>|<ct>|<mac>`) `EncString`.
/// Primarily used for deterministic synthetic test fixtures.
pub fn encrypt_enc_string_type2(
    plaintext: &[u8],
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: &[u8; 16],
) -> String {
    let ct = Aes256CbcEnc::new_from_slices(enc_key, iv)
        .expect("valid key and IV lengths")
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut mac_ctx = HmacSha256::new_from_slice(mac_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac_ctx.update(iv);
    mac_ctx.update(&ct);
    let mac = mac_ctx.finalize().into_bytes();

    format!(
        "2.{}|{}|{}",
        BASE64.encode(iv),
        BASE64.encode(&ct),
        BASE64.encode(mac)
    )
}

/// Encrypt plaintext bytes as a legacy Bitwarden type 0 (`0.<iv>|<ct>`) `EncString`.
/// Primarily used for deterministic synthetic test fixtures.
pub fn encrypt_enc_string_type0(plaintext: &[u8], enc_key: &[u8; 32], iv: &[u8; 16]) -> String {
    let ct = Aes256CbcEnc::new_from_slices(enc_key, iv)
        .expect("valid key and IV lengths")
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    format!("0.{}|{}", BASE64.encode(iv), BASE64.encode(&ct))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_and_hkdf_stretch_are_deterministic() {
        let kdf = KdfParams::Pbkdf2Sha256 { iterations: 1000 };
        let mk1 = derive_master_key(b"correct horse battery staple", b"alice@example.test", &kdf)
            .unwrap();
        let mk2 = derive_master_key(b"correct horse battery staple", b"alice@example.test", &kdf)
            .unwrap();
        assert_eq!(*mk1, *mk2);

        let stretched = stretch_master_key(&mk1);
        assert!(stretched.authenticated);
        assert_ne!(&*stretched.enc_key, &**stretched.mac_key.as_ref().unwrap());
        assert_ne!(&*stretched.enc_key, &*mk1);
    }

    #[test]
    fn argon2id_uses_sha256_of_salt_input() {
        let kdf = KdfParams::Argon2id {
            iterations: 1,
            memory_mib: 1,
            parallelism: 1,
        };
        let mk = derive_master_key(b"argon-pass", b"alice@example.test", &kdf).unwrap();
        // Independently verify against direct rust-argon2 with SHA256(email).
        let expected_salt = Sha256::digest(b"alice@example.test");
        let expected = argon2::hash_raw(
            b"argon-pass",
            &expected_salt,
            &Argon2Config {
                variant: Variant::Argon2id,
                version: Version::Version13,
                mem_cost: 1024,
                time_cost: 1,
                lanes: 1,
                thread_mode: ThreadMode::Sequential,
                secret: &[],
                ad: &[],
                hash_length: 32,
            },
        )
        .unwrap();
        assert_eq!(mk.as_slice(), expected.as_slice());
    }

    #[test]
    fn enc_string_type2_roundtrip_and_tamper_rejection() {
        let enc_key = [0x11u8; 32];
        let mac_key = [0x22u8; 32];
        let iv = [0x33u8; 16];
        let key = SymmetricKey::new_authenticated(enc_key, mac_key);

        let enc = encrypt_enc_string_type2(b"super-secret-value", &enc_key, &mac_key, &iv);
        let dec = decrypt_enc_string_utf8(&enc, &key).unwrap();
        assert_eq!(dec.text.as_str(), "super-secret-value");
        assert!(dec.authenticated);

        // Tamper MAC byte
        let parts: Vec<&str> = enc.strip_prefix("2.").unwrap().split('|').collect();
        let mut bad_mac = BASE64.decode(parts[2]).unwrap();
        bad_mac[0] ^= 0xff;
        let tampered_mac = format!("2.{}|{}|{}", parts[0], parts[1], BASE64.encode(&bad_mac));
        assert_eq!(
            decrypt_enc_string(&tampered_mac, &key).err(),
            Some(CryptoError::AuthenticationFailed)
        );

        // Tamper ciphertext byte
        let mut bad_ct = BASE64.decode(parts[1]).unwrap();
        bad_ct[0] ^= 0x01;
        let tampered_ct = format!("2.{}|{}|{}", parts[0], BASE64.encode(&bad_ct), parts[2]);
        assert_eq!(
            decrypt_enc_string(&tampered_ct, &key).err(),
            Some(CryptoError::AuthenticationFailed)
        );

        // Tamper IV byte
        let mut bad_iv = BASE64.decode(parts[0]).unwrap();
        bad_iv[0] ^= 0x80;
        let tampered_iv = format!("2.{}|{}|{}", BASE64.encode(&bad_iv), parts[1], parts[2]);
        assert_eq!(
            decrypt_enc_string(&tampered_iv, &key).err(),
            Some(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn enc_string_type0_marks_unauthenticated() {
        let enc_key = [0x44u8; 32];
        let iv = [0x55u8; 16];
        let key = SymmetricKey {
            enc_key: Zeroizing::new(enc_key),
            mac_key: None,
            authenticated: false,
        };
        let enc = encrypt_enc_string_type0(b"legacy-plaintext", &enc_key, &iv);
        let dec = decrypt_enc_string_utf8(&enc, &key).unwrap();
        assert_eq!(dec.text.as_str(), "legacy-plaintext");
        assert!(!dec.authenticated);
    }

    #[test]
    fn kdf_dos_bounds_are_enforced() {
        assert_eq!(
            KdfParams::Pbkdf2Sha256 { iterations: 0 }.validate(),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            KdfParams::Pbkdf2Sha256 {
                iterations: MAX_PBKDF2_ITERATIONS + 1
            }
            .validate(),
            Err(CryptoError::WorkFactorLimit)
        );
        assert!(
            KdfParams::Pbkdf2Sha256 {
                iterations: MAX_PBKDF2_ITERATIONS
            }
            .validate()
            .is_ok()
        );

        assert_eq!(
            KdfParams::Argon2id {
                iterations: 0,
                memory_mib: 64,
                parallelism: 4
            }
            .validate(),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            KdfParams::Argon2id {
                iterations: MAX_ARGON2_ITERATIONS + 1,
                memory_mib: 64,
                parallelism: 4
            }
            .validate(),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            KdfParams::Argon2id {
                iterations: 3,
                memory_mib: MAX_ARGON2_MEMORY_MIB + 1,
                parallelism: 4
            }
            .validate(),
            Err(CryptoError::WorkFactorLimit)
        );
        assert_eq!(
            KdfParams::Argon2id {
                iterations: 3,
                memory_mib: 64,
                parallelism: MAX_ARGON2_PARALLELISM + 1
            }
            .validate(),
            Err(CryptoError::WorkFactorLimit)
        );
    }
}
