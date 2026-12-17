//! Offline Chromium secret decryption from examiner-supplied, ephemeral keys.
//!
//! This deliberately does not access a live keychain, DPAPI, or the network.
//! Linux v10 uses Chromium's documented basic-store key. Linux v11 and macOS
//! v10/v11 require the exact Safe Storage/keyring secret. Windows v10/v11
//! requires the already-unwrapped 32-byte profile key.

use std::sync::atomic::AtomicBool;

use aes::Aes128;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use serde_json::Value;
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::{
    InputMessage,
    dpapi::{
        ChromiumDpapiConfig, DpapiProfileKeyFailure, DpapiV20KeyFailure, recover_profile_key,
        recover_v20_profile_key,
    },
    linux_keyring::{ChromiumLinuxKeyringConfig, LinuxKeyringFailure, recover_safe_storage_secret},
};

const SALT: &[u8] = b"saltysalt";
const CBC_IV: [u8; 16] = [b' '; 16];
const LINUX_V10_PASSWORD: &[u8] = b"peanuts";
const LINUX_ITERATIONS: u32 = 1;
const MAC_ITERATIONS: u32 = 1_003;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChromiumPlatform {
    #[default]
    Auto,
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ChromiumDecryptConfig<'a> {
    pub enabled: bool,
    pub platform: ChromiumPlatform,
    pub safe_storage_password: Option<&'a str>,
    pub master_key: Option<&'a [u8]>,
    pub v20_master_key: Option<&'a [u8]>,
    pub abe_key: Option<&'a [u8; 32]>,
    pub dpapi: ChromiumDpapiConfig<'a>,
    pub linux_keyring: ChromiumLinuxKeyringConfig<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedPlatform {
    Linux,
    Macos,
    Windows,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecryptFailure {
    Disabled,
    PlatformUnknown,
    SecretRequired,
    UnsupportedVersion,
    AbeCngUnsupported,
    InvalidCiphertext,
    AuthenticationFailed,
    DpapiContextInvalid,
    DpapiRecoveryFailed,
    LinuxKeyringContextInvalid,
    LinuxKeyringRecoveryFailed,
}

impl DecryptFailure {
    pub fn state(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::PlatformUnknown => "platform_unknown",
            Self::SecretRequired => "secret_required",
            Self::UnsupportedVersion => "unsupported_version",
            Self::AbeCngUnsupported => "abe_cng_unsupported",
            Self::InvalidCiphertext => "invalid_ciphertext",
            Self::AuthenticationFailed => "decryption_failed",
            Self::DpapiContextInvalid => "dpapi_context_invalid",
            Self::DpapiRecoveryFailed => "dpapi_recovery_failed",
            Self::LinuxKeyringContextInvalid => "linux_keyring_context_invalid",
            Self::LinuxKeyringRecoveryFailed => "linux_keyring_recovery_failed",
        }
    }

    pub fn warning(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Disabled => None,
            Self::PlatformUnknown => Some((
                "CHROMIUM_DECRYPTION_PLATFORM_UNKNOWN",
                "Encrypted Chromium values were retained as metadata because auto platform detection could not identify Linux, macOS, or Windows; select the evidence platform explicitly",
            )),
            Self::SecretRequired => Some((
                "CHROMIUM_DECRYPTION_SECRET_REQUIRED",
                "Encrypted Chromium values were retained as metadata because the required Safe Storage/keyring secret or Windows profile/v20 key material was not supplied",
            )),
            Self::UnsupportedVersion => Some((
                "CHROMIUM_DECRYPTION_UNSUPPORTED",
                "Encrypted Chromium values use an unsupported envelope (including raw Windows DPAPI-only data or non-Windows v20 envelopes)",
            )),
            Self::AbeCngUnsupported => Some((
                "CHROMIUM_ABE_CNG_UNSUPPORTED",
                "Windows v20 App-Bound Encryption uses CNG/TPM key wrapping (flag 3), which cannot be decrypted offline from Local State and DPAPI alone; supply chromiumV20MasterKeyHex if recovered separately",
            )),
            Self::InvalidCiphertext => Some((
                "CHROMIUM_DECRYPTION_INVALID",
                "An encrypted Chromium value was malformed or outside the supported envelope bounds",
            )),
            Self::AuthenticationFailed => Some((
                "CHROMIUM_DECRYPTION_FAILED",
                "A supplied Chromium decryption secret did not decrypt one or more encrypted values",
            )),
            Self::DpapiContextInvalid => Some((
                "CHROMIUM_DPAPI_CONTEXT_INVALID",
                "Windows Local State and DPAPI master-key companions were missing, ambiguous, malformed, or not scoped to one Protect/<SID>/<GUID> context",
            )),
            Self::DpapiRecoveryFailed => Some((
                "CHROMIUM_DPAPI_RECOVERY_FAILED",
                "Supplied ephemeral DPAPI recovery material did not authenticate the referenced Windows master key or Local State profile key",
            )),
            Self::LinuxKeyringContextInvalid => Some((
                "CHROMIUM_LINUX_KEYRING_CONTEXT_INVALID",
                "The Linux keyring companion was missing, ambiguous, unsafe, or outside the same user home as the Chromium profile",
            )),
            Self::LinuxKeyringRecoveryFailed => Some((
                "CHROMIUM_LINUX_KEYRING_RECOVERY_FAILED",
                "The supplied ephemeral Linux keyring password did not authenticate an exact application Safe Storage item",
            )),
        }
    }
}

#[derive(Debug)]
pub struct DecryptedValue {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub method: &'static str,
    pub authenticated: bool,
}

pub struct PreparedDecryptor {
    enabled: bool,
    platform: ResolvedPlatform,
    safe_storage_key: Option<Zeroizing<Vec<u8>>>,
    linux_v10_key: Option<Zeroizing<Vec<u8>>>,
    gcm_cipher: Option<Aes256Gcm>,
    v20_gcm_cipher: Option<Aes256Gcm>,
    dpapi_failure: Option<DecryptFailure>,
    v20_failure: Option<DecryptFailure>,
}

impl PreparedDecryptor {
    #[cfg(test)]
    pub fn new(input: &InputMessage, config: ChromiumDecryptConfig<'_>) -> Self {
        Self::new_with_cancel(input, config, &AtomicBool::new(false))
    }

    pub fn new_with_cancel(
        input: &InputMessage,
        config: ChromiumDecryptConfig<'_>,
        cancelled: &AtomicBool,
    ) -> Self {
        let platform = match config.platform {
            ChromiumPlatform::Auto => infer_platform(input),
            ChromiumPlatform::Linux => ResolvedPlatform::Linux,
            ChromiumPlatform::Macos => ResolvedPlatform::Macos,
            ChromiumPlatform::Windows => ResolvedPlatform::Windows,
        };
        let supported_decrypt =
            !crate::model::yandex_profile_path(&crate::model::source_name(input));
        let mut linux_keyring_failure = None;
        let recovered_safe_storage = if supported_decrypt && platform == ResolvedPlatform::Linux
            && config.safe_storage_password.is_none()
            && config.linux_keyring.supplied()
        {
            match recover_safe_storage_secret(input, config.linux_keyring) {
                Ok(secret) => Some(secret),
                Err(LinuxKeyringFailure::NotConfigured) => None,
                Err(LinuxKeyringFailure::UnsafeCompanions) => {
                    linux_keyring_failure = Some(DecryptFailure::LinuxKeyringContextInvalid);
                    None
                }
                Err(LinuxKeyringFailure::RecoveryFailed) => {
                    linux_keyring_failure = Some(DecryptFailure::LinuxKeyringRecoveryFailed);
                    None
                }
            }
        } else {
            None
        };
        let safe_storage_key = match (supported_decrypt, platform) {
            (false, _) => None,
            (true, ResolvedPlatform::Linux) => config
                .safe_storage_password
                .map(|password| {
                    Zeroizing::new(derive_key(password.as_bytes(), LINUX_ITERATIONS).to_vec())
                })
                .or_else(|| {
                    recovered_safe_storage
                        .as_deref()
                        .map(|secret| Zeroizing::new(derive_key(secret, LINUX_ITERATIONS).to_vec()))
                }),
            (true, ResolvedPlatform::Macos) => config.safe_storage_password.map(|password| {
                Zeroizing::new(derive_key(password.as_bytes(), MAC_ITERATIONS).to_vec())
            }),
            (true, ResolvedPlatform::Windows | ResolvedPlatform::Unknown) => None,
        };
        let linux_v10_key = (supported_decrypt && platform == ResolvedPlatform::Linux)
            .then(|| Zeroizing::new(derive_key(LINUX_V10_PASSWORD, LINUX_ITERATIONS).to_vec()));
        let mut dpapi_failure = None;
        let master_key = config
            .master_key
            .filter(|key| supported_decrypt && key.len() == 32)
            .map(|key| Zeroizing::new(key.to_vec()))
            .or_else(|| {
                if !supported_decrypt
                    || platform != ResolvedPlatform::Windows
                    || !config.dpapi.supplied()
                {
                    return None;
                }
                match recover_profile_key(input, config.dpapi) {
                    Ok(key) => Some(Zeroizing::new(key.to_vec())),
                    Err(DpapiProfileKeyFailure::NotConfigured) => None,
                    Err(DpapiProfileKeyFailure::RecoveryFailed) => {
                        dpapi_failure = Some(DecryptFailure::DpapiRecoveryFailed);
                        None
                    }
                    Err(
                        DpapiProfileKeyFailure::UnsafeCompanions
                        | DpapiProfileKeyFailure::InvalidLocalState,
                    ) => {
                        dpapi_failure = Some(DecryptFailure::DpapiContextInvalid);
                        None
                    }
                }
            });
        let gcm_cipher = master_key
            .as_deref()
            .and_then(|key| Aes256Gcm::new_from_slice(key).ok());
        let mut v20_failure = None;
        let v20_master_key = config
            .v20_master_key
            .filter(|key| supported_decrypt && key.len() == 32)
            .map(|key| Zeroizing::new(key.to_vec()))
            .or_else(|| {
                if !supported_decrypt
                    || platform != ResolvedPlatform::Windows
                    || !config.dpapi.supplied()
                {
                    return None;
                }
                match recover_v20_profile_key(input, config.dpapi, config.abe_key, cancelled) {
                    Ok(key) => Some(Zeroizing::new(key.to_vec())),
                    Err(DpapiV20KeyFailure::NotConfigured) => None,
                    Err(DpapiV20KeyFailure::CngUnsupported) => {
                        v20_failure = Some(DecryptFailure::AbeCngUnsupported);
                        None
                    }
                    Err(DpapiV20KeyFailure::RecoveryFailed) => {
                        v20_failure = Some(DecryptFailure::DpapiRecoveryFailed);
                        None
                    }
                    Err(
                        DpapiV20KeyFailure::UnsafeCompanions
                        | DpapiV20KeyFailure::InvalidLocalState,
                    ) => {
                        v20_failure = Some(DecryptFailure::DpapiContextInvalid);
                        None
                    }
                }
            });
        let v20_gcm_cipher = v20_master_key
            .as_deref()
            .and_then(|key| Aes256Gcm::new_from_slice(key).ok());
        Self {
            // Yandex's documented profile layout does not establish compatibility
            // with Chrome's basic-store, keyring, or profile-key semantics. Retain
            // ciphertext metadata rather than claiming a fork-specific decrypt.
            enabled: config.enabled && supported_decrypt,
            platform,
            safe_storage_key,
            linux_v10_key,
            gcm_cipher,
            v20_gcm_cipher,
            dpapi_failure: dpapi_failure.or(linux_keyring_failure),
            v20_failure,
        }
    }

    pub fn decrypt(&self, encrypted: &[u8]) -> Result<DecryptedValue, DecryptFailure> {
        if !self.enabled {
            return Err(DecryptFailure::Disabled);
        }
        if encrypted.len() < 3 {
            return Err(DecryptFailure::InvalidCiphertext);
        }
        let version = &encrypted[..3];
        if version == b"v20" {
            return match self.platform {
                ResolvedPlatform::Windows => self.decrypt_v20_gcm(encrypted),
                ResolvedPlatform::Unknown => Err(DecryptFailure::PlatformUnknown),
                ResolvedPlatform::Linux | ResolvedPlatform::Macos => {
                    Err(DecryptFailure::UnsupportedVersion)
                }
            };
        }
        if version != b"v10" && version != b"v11" {
            // Raw Windows DPAPI and any future envelope fail closed.
            return Err(DecryptFailure::UnsupportedVersion);
        }
        if self.platform == ResolvedPlatform::Unknown {
            return Err(DecryptFailure::PlatformUnknown);
        }
        match self.platform {
            ResolvedPlatform::Windows => self.decrypt_gcm(encrypted),
            ResolvedPlatform::Linux => self.decrypt_linux(encrypted, version),
            ResolvedPlatform::Macos => self.decrypt_mac(encrypted),
            ResolvedPlatform::Unknown => unreachable!("handled above"),
        }
    }

    fn decrypt_gcm(&self, encrypted: &[u8]) -> Result<DecryptedValue, DecryptFailure> {
        let cipher = self
            .gcm_cipher
            .as_ref()
            .ok_or_else(|| self.dpapi_failure.unwrap_or(DecryptFailure::SecretRequired))?;
        if encrypted.len() < 3 + 12 + 16 {
            return Err(DecryptFailure::InvalidCiphertext);
        }
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&encrypted[3..15]), &encrypted[15..])
            .map_err(|_| DecryptFailure::AuthenticationFailed)?;
        Ok(DecryptedValue {
            plaintext: Zeroizing::new(plaintext),
            method: "windows_aes256_gcm_examiner_key",
            authenticated: true,
        })
    }

    fn decrypt_v20_gcm(&self, encrypted: &[u8]) -> Result<DecryptedValue, DecryptFailure> {
        let cipher = self
            .v20_gcm_cipher
            .as_ref()
            .ok_or_else(|| self.v20_failure.unwrap_or(DecryptFailure::SecretRequired))?;
        if encrypted.len() < 3 + 12 + 16 {
            return Err(DecryptFailure::InvalidCiphertext);
        }
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&encrypted[3..15]), &encrypted[15..])
            .map_err(|_| DecryptFailure::AuthenticationFailed)?;
        Ok(DecryptedValue {
            plaintext: Zeroizing::new(plaintext),
            method: "windows_v20_abe_aes_256_gcm",
            authenticated: true,
        })
    }

    fn decrypt_linux(
        &self,
        encrypted: &[u8],
        version: &[u8],
    ) -> Result<DecryptedValue, DecryptFailure> {
        if version == b"v10" {
            return decrypt_cbc(
                encrypted,
                self.linux_v10_key.as_deref().expect("Linux v10 key"),
                "linux_v10_basic_store_aes128_cbc",
            );
        }
        let key = self
            .safe_storage_key
            .as_deref()
            .ok_or_else(|| self.dpapi_failure.unwrap_or(DecryptFailure::SecretRequired))?;
        decrypt_cbc(encrypted, key, "linux_v11_keyring_secret_aes128_cbc")
    }

    fn decrypt_mac(&self, encrypted: &[u8]) -> Result<DecryptedValue, DecryptFailure> {
        let key = self
            .safe_storage_key
            .as_deref()
            .ok_or(DecryptFailure::SecretRequired)?;
        decrypt_cbc(encrypted, key, "macos_safe_storage_aes128_cbc")
    }
}

fn decrypt_cbc(
    encrypted: &[u8],
    key: &[u8],
    method: &'static str,
) -> Result<DecryptedValue, DecryptFailure> {
    if key.len() != 16 || encrypted.len() <= 3 || !(encrypted.len() - 3).is_multiple_of(16) {
        return Err(DecryptFailure::InvalidCiphertext);
    }
    let decryptor = cbc::Decryptor::<Aes128>::new_from_slices(key, &CBC_IV)
        .map_err(|_| DecryptFailure::InvalidCiphertext)?;
    let plaintext = decryptor
        .decrypt_padded_vec_mut::<Pkcs7>(&encrypted[3..])
        .map_err(|_| DecryptFailure::AuthenticationFailed)?;
    Ok(DecryptedValue {
        plaintext: Zeroizing::new(plaintext),
        method,
        // Chromium's historical CBC envelope has padding but no MAC.
        authenticated: false,
    })
}

fn derive_key(password: &[u8], iterations: u32) -> [u8; 16] {
    let mut key = [0_u8; 16];
    pbkdf2_hmac::<Sha1>(password, SALT, iterations, &mut key);
    key
}

fn infer_platform(input: &InputMessage) -> ResolvedPlatform {
    if let Some(platform) = input
        .metadata
        .get("platform")
        .and_then(Value::as_str)
        .map(|value| value.to_ascii_lowercase())
    {
        return match platform.as_str() {
            "linux" => ResolvedPlatform::Linux,
            "mac" | "macos" | "darwin" => ResolvedPlatform::Macos,
            "windows" | "win32" => ResolvedPlatform::Windows,
            _ => ResolvedPlatform::Unknown,
        };
    }
    let path = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let drive_path = path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.as_bytes().get(1..3) == Some(b":/");
    if path.contains("/appdata/") || drive_path {
        ResolvedPlatform::Windows
    } else if path.contains("/library/application support/") {
        ResolvedPlatform::Macos
    } else if path.contains("/.config/") || path.starts_with("/home/") {
        ResolvedPlatform::Linux
    } else {
        ResolvedPlatform::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use cbc::cipher::{BlockEncryptMut, block_padding::Pkcs7};
    use serde_json::{Map, json};
    use std::path::PathBuf;

    fn input(path: &str) -> InputMessage {
        InputMessage {
            input_id: "fixture".into(),
            object_id: None,
            staged_path: PathBuf::from("Cookies"),
            companions: Vec::new(),
            metadata: Map::from_iter([("source_path".into(), json!(path))]),
        }
    }

    fn cbc_ciphertext(password: &[u8], iterations: u32, plaintext: &[u8]) -> Vec<u8> {
        let key = derive_key(password, iterations);
        let mut encrypted = b"v11".to_vec();
        encrypted.extend(
            cbc::Encryptor::<Aes128>::new_from_slices(&key, &CBC_IV)
                .unwrap()
                .encrypt_padded_vec_mut::<Pkcs7>(plaintext),
        );
        encrypted
    }

    #[test]
    fn yandex_values_are_retained_encrypted_without_fork_specific_key_evidence() {
        for source in [
            "/home/a/.cache/yandex-browser/Default/Login Data",
            "C:/Users/a/AppData/Local/Yandex/YandexBrowser/User Data/Default/Login Data",
            "/Users/a/Library/Application Support/Yandex/YandexBrowser/Profile 2/Login Data",
        ] {
            let prepared = PreparedDecryptor::new(
                &input(source),
                ChromiumDecryptConfig {
                    enabled: true,
                    safe_storage_password: Some("unverified-keyring-secret"),
                    ..Default::default()
                },
            );
            assert_eq!(
                prepared.decrypt(b"v10ciphertext").unwrap_err(),
                DecryptFailure::Disabled,
                "{source}"
            );
        }
    }

    #[test]
    fn decrypts_chromiums_linux_v11_known_answer() {
        // Chromium's own OSCryptLinux EncryptDecryptKnownAnswers vector.
        let encrypted = [
            0x76, 0x31, 0x31, 0x77, 0x21, 0x00, 0x60, 0x87, 0x09, 0xe8, 0x94, 0xde, 0x63, 0x4f,
            0x80, 0x36, 0x40, 0xb7, 0xdd, 0x80, 0xe1, 0x2c, 0x6f, 0x9a, 0xb6, 0x6b, 0xba, 0x93,
            0xaf, 0xec, 0xb5, 0x89, 0xe6, 0x12, 0x28, 0xf0, 0x85, 0xa2, 0xbb, 0xf9, 0x30, 0x30,
            0x87, 0xf8, 0xd1, 0x10, 0x4e, 0x97, 0xe1, 0x75, 0x73,
        ];
        let prepared = PreparedDecryptor::new(
            &input("/home/alice/.config/chromium/Default/Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                safe_storage_password: Some("zxqfb"),
                ..Default::default()
            },
        );
        let value = prepared.decrypt(&encrypted).unwrap();
        assert_eq!(
            value.plaintext.as_slice(),
            b"Hello, World! This is a longer string."
        );
        assert_eq!(value.method, "linux_v11_keyring_secret_aes128_cbc");
        assert!(!value.authenticated);
    }

    #[test]
    fn auto_unknown_fails_closed_even_when_secrets_are_supplied() {
        let encrypted = cbc_ciphertext(b"zxqfb", LINUX_ITERATIONS, b"must-not-guess");
        let prepared = PreparedDecryptor::new(
            &input("Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                safe_storage_password: Some("zxqfb"),
                ..Default::default()
            },
        );
        assert_eq!(
            prepared.decrypt(&encrypted).unwrap_err(),
            DecryptFailure::PlatformUnknown
        );
        assert_eq!(
            prepared.decrypt(b"v20app-bound").unwrap_err(),
            DecryptFailure::PlatformUnknown
        );
        assert_eq!(
            prepared.decrypt(b"DPAPIraw-envelope").unwrap_err(),
            DecryptFailure::UnsupportedVersion
        );
    }

    #[test]
    fn explicit_linux_handles_direct_profile_root_without_guessing() {
        let encrypted = cbc_ciphertext(b"zxqfb", LINUX_ITERATIONS, b"explicit-linux");
        let prepared = PreparedDecryptor::new(
            &input("Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                platform: ChromiumPlatform::Linux,
                safe_storage_password: Some("zxqfb"),
                ..Default::default()
            },
        );
        assert_eq!(
            prepared.decrypt(&encrypted).unwrap().plaintext.as_slice(),
            b"explicit-linux"
        );
    }

    #[test]
    fn decrypts_linux_v11_with_same_user_gnome_keyring_companion() {
        const VECTOR: &[u8] =
            include_bytes!("../../../crates/martyrdom-linux-keyrings/tests/vectors/login.keyring");
        let directory = tempfile::tempdir().unwrap();
        let companion = directory.path().join("login.keyring");
        std::fs::write(&companion, VECTOR).unwrap();
        let mut evidence = input("/home/alice/.config/google-chrome/Default/Login Data");
        evidence.companions.push(companion);
        evidence.metadata.insert(
            "companion_source_paths".into(),
            json!({
                "login.keyring":"/home/alice/.local/share/keyrings/login.keyring"
            }),
        );
        let encrypted = cbc_ciphertext(
            b"raw-keyring-secret-12345",
            LINUX_ITERATIONS,
            b"keyring-recovered",
        );
        let prepared = PreparedDecryptor::new(
            &evidence,
            ChromiumDecryptConfig {
                enabled: true,
                platform: ChromiumPlatform::Linux,
                linux_keyring: ChromiumLinuxKeyringConfig {
                    password: Some("correct horse battery staple"),
                },
                ..Default::default()
            },
        );
        assert_eq!(
            prepared.decrypt(&encrypted).unwrap().plaintext.as_slice(),
            b"keyring-recovered"
        );

        let wrong = PreparedDecryptor::new(
            &evidence,
            ChromiumDecryptConfig {
                enabled: true,
                platform: ChromiumPlatform::Linux,
                linux_keyring: ChromiumLinuxKeyringConfig {
                    password: Some("unique-do-not-reflect-password"),
                },
                ..Default::default()
            },
        );
        assert_eq!(
            wrong.decrypt(&encrypted).unwrap_err(),
            DecryptFailure::LinuxKeyringRecoveryFailed
        );
    }

    #[test]
    fn decrypts_macos_1003_iteration_envelope_and_rejects_wrong_key() {
        let encrypted = cbc_ciphertext(b"mac-safe-storage", MAC_ITERATIONS, b"mac-secret");
        let prepared = PreparedDecryptor::new(
            &input("/Users/alice/Library/Application Support/Google/Chrome/Default/Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                safe_storage_password: Some("mac-safe-storage"),
                ..Default::default()
            },
        );
        assert_eq!(
            prepared.decrypt(&encrypted).unwrap().plaintext.as_slice(),
            b"mac-secret"
        );
        let wrong = PreparedDecryptor::new(
            &input("/Users/alice/Library/Application Support/Google/Chrome/Default/Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                safe_storage_password: Some("wrong"),
                ..Default::default()
            },
        );
        assert_eq!(
            wrong.decrypt(&encrypted).unwrap_err(),
            DecryptFailure::AuthenticationFailed
        );
    }

    #[test]
    fn linux_v11_never_tries_an_empty_password_fallback() {
        let encrypted = cbc_ciphertext(b"", LINUX_ITERATIONS, b"historical-empty-key");
        let prepared = PreparedDecryptor::new(
            &input("/home/alice/.config/chromium/Default/Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                safe_storage_password: Some("not-empty"),
                ..Default::default()
            },
        );
        assert_eq!(
            prepared.decrypt(&encrypted).unwrap_err(),
            DecryptFailure::AuthenticationFailed
        );
    }

    #[test]
    fn decrypts_windows_gcm_with_unwrapped_profile_key() {
        let key = [0x42_u8; 32];
        let nonce = [0x24_u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut encrypted = b"v10".to_vec();
        encrypted.extend(nonce);
        encrypted.extend(
            cipher
                .encrypt(Nonce::from_slice(&nonce), b"windows-secret".as_slice())
                .unwrap(),
        );
        let prepared = PreparedDecryptor::new(
            &input(r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                master_key: Some(&key),
                ..Default::default()
            },
        );
        let value = prepared.decrypt(&encrypted).unwrap();
        assert_eq!(value.plaintext.as_slice(), b"windows-secret");
        assert!(value.authenticated);

        let wrong_key = [0x41_u8; 32];
        let wrong = PreparedDecryptor::new(
            &input(r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                master_key: Some(&wrong_key),
                ..Default::default()
            },
        );
        assert_eq!(
            wrong.decrypt(&encrypted).unwrap_err(),
            DecryptFailure::AuthenticationFailed
        );
    }

    #[test]
    fn reports_windows_key_requirement_and_unsupported_boundaries() {
        let prepared = PreparedDecryptor::new(
            &input(r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                ..Default::default()
            },
        );
        assert_eq!(
            prepared.decrypt(b"v10not-a-valid-envelope").unwrap_err(),
            DecryptFailure::SecretRequired
        );
        assert_eq!(
            prepared.decrypt(b"v20app-bound").unwrap_err(),
            DecryptFailure::SecretRequired
        );
        assert_eq!(
            prepared.decrypt(b"DPAPIraw-envelope").unwrap_err(),
            DecryptFailure::UnsupportedVersion
        );
        let linux_prepared = PreparedDecryptor::new(
            &input("/home/alice/.config/chromium/Default/Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                ..Default::default()
            },
        );
        assert_eq!(
            linux_prepared.decrypt(b"v20app-bound").unwrap_err(),
            DecryptFailure::UnsupportedVersion
        );
    }

    #[test]
    fn decrypts_windows_v10_and_v20_independently_in_same_profile() {
        let v10_key = [0x42_u8; 32];
        let v20_key = [0x99_u8; 32];
        let nonce10 = [0x11_u8; 12];
        let nonce20 = [0x22_u8; 12];

        let mut ct10 = b"v10".to_vec();
        ct10.extend_from_slice(&nonce10);
        ct10.extend_from_slice(
            &Aes256Gcm::new_from_slice(&v10_key)
                .unwrap()
                .encrypt(Nonce::from_slice(&nonce10), b"classic-v10-secret".as_slice())
                .unwrap(),
        );

        let mut ct20 = b"v20".to_vec();
        ct20.extend_from_slice(&nonce20);
        ct20.extend_from_slice(
            &Aes256Gcm::new_from_slice(&v20_key)
                .unwrap()
                .encrypt(Nonce::from_slice(&nonce20), b"abe-v20-secret".as_slice())
                .unwrap(),
        );

        let prepared = PreparedDecryptor::new(
            &input(r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                master_key: Some(&v10_key),
                v20_master_key: Some(&v20_key),
                ..Default::default()
            },
        );

        let val10 = prepared.decrypt(&ct10).unwrap();
        assert_eq!(val10.plaintext.as_slice(), b"classic-v10-secret");
        assert_eq!(val10.method, "windows_aes256_gcm_examiner_key");
        assert!(val10.authenticated);

        let val20 = prepared.decrypt(&ct20).unwrap();
        assert_eq!(val20.plaintext.as_slice(), b"abe-v20-secret");
        assert_eq!(val20.method, "windows_v20_abe_aes_256_gcm");
        assert!(val20.authenticated);

        // Short v20 envelope fails with InvalidCiphertext when key is configured.
        assert_eq!(
            prepared.decrypt(b"v20short").unwrap_err(),
            DecryptFailure::InvalidCiphertext
        );

        // Tampered v20 ciphertext fails authentication.
        let mut tampered20 = ct20.clone();
        *tampered20.last_mut().unwrap() ^= 1;
        assert_eq!(
            prepared.decrypt(&tampered20).unwrap_err(),
            DecryptFailure::AuthenticationFailed
        );

        // v10 key alone does not decrypt v20 and vice versa.
        let v20_only = PreparedDecryptor::new(
            &input(r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"),
            ChromiumDecryptConfig {
                enabled: true,
                v20_master_key: Some(&v20_key),
                ..Default::default()
            },
        );
        assert_eq!(
            v20_only.decrypt(&ct10).unwrap_err(),
            DecryptFailure::SecretRequired
        );
        assert_eq!(
            v20_only.decrypt(&ct20).unwrap().plaintext.as_slice(),
            b"abe-v20-secret"
        );
    }
}
