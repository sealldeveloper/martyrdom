use aes::Aes128;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::{
    dpapi::{DpapiProfileKeyFailure, recover_profile_key},
    linux_keyring::{LinuxKeyringFailure, recover_safe_storage_secret},
    model::{ElectronPlatform, InputMessage, RunSecrets},
};

const SALT: &[u8] = b"saltysalt";
const CBC_IV: [u8; 16] = [b' '; 16];
const LINUX_V10_PASSWORD: &[u8] = b"peanuts";
const LINUX_ITERATIONS: u32 = 1;
const MAC_ITERATIONS: u32 = 1_003;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecryptFailure {
    Disabled,
    PlatformUnknown,
    SecretRequired,
    UnsupportedEnvelope,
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
            Self::UnsupportedEnvelope => "unsupported_envelope",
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
                "ELECTRON_PLATFORM_UNKNOWN",
                "Encrypted Electron values were withheld because the evidence platform could not be determined; select it explicitly",
            )),
            Self::SecretRequired => Some((
                "ELECTRON_SECRET_REQUIRED",
                "Encrypted Electron values were withheld because the required examiner-supplied Safe Storage secret or unwrapped profile key was not supplied",
            )),
            Self::UnsupportedEnvelope => Some((
                "ELECTRON_ENVELOPE_UNSUPPORTED",
                "An encrypted Electron value used an unsupported envelope, including raw DPAPI or app-bound data",
            )),
            Self::InvalidCiphertext => Some((
                "ELECTRON_CIPHERTEXT_INVALID",
                "An encrypted Electron value was malformed or outside supported bounds",
            )),
            Self::AuthenticationFailed => Some((
                "ELECTRON_DECRYPTION_FAILED",
                "Examiner-supplied Electron key material did not decrypt one or more encrypted values",
            )),
            Self::DpapiContextInvalid => Some((
                "ELECTRON_DPAPI_CONTEXT_INVALID",
                "Windows Electron DPAPI recovery was withheld because the Local State and Protect companions were invalid or inconsistent",
            )),
            Self::DpapiRecoveryFailed => Some((
                "ELECTRON_DPAPI_RECOVERY_FAILED",
                "The supplied DPAPI recovery material did not authenticate the referenced Windows Electron master key",
            )),
            Self::LinuxKeyringContextInvalid => Some((
                "ELECTRON_LINUX_KEYRING_CONTEXT_INVALID",
                "Linux Electron keyring recovery was withheld because the staged keyring companion or its trusted same-user source metadata was invalid or ambiguous",
            )),
            Self::LinuxKeyringRecoveryFailed => Some((
                "ELECTRON_LINUX_KEYRING_RECOVERY_FAILED",
                "The supplied Linux keyring password did not authenticate the keyring or no unique exact app Safe Storage item was present",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedPlatform {
    Linux,
    Macos,
    Windows,
    Unknown,
}

pub struct PreparedDecryptor {
    enabled: bool,
    platform: ResolvedPlatform,
    safe_storage_key: Option<Zeroizing<Vec<u8>>>,
    safe_storage_failure: Option<DecryptFailure>,
    linux_v10_key: Option<Zeroizing<Vec<u8>>>,
    master_key: Option<Zeroizing<Vec<u8>>>,
    master_key_failure: Option<DecryptFailure>,
    master_key_method: &'static str,
}

impl PreparedDecryptor {
    pub fn new(input: &InputMessage, secrets: &RunSecrets) -> Self {
        let platform = match secrets.platform {
            ElectronPlatform::Auto => infer_platform(input),
            ElectronPlatform::Linux => ResolvedPlatform::Linux,
            ElectronPlatform::Macos => ResolvedPlatform::Macos,
            ElectronPlatform::Windows => ResolvedPlatform::Windows,
        };
        let (recovered_safe_storage, safe_storage_failure) = if platform == ResolvedPlatform::Linux
            && secrets.safe_storage_password().is_none()
            && secrets.linux_keyring().supplied()
        {
            match recover_safe_storage_secret(input, secrets.linux_keyring()) {
                Ok(secret) => (Some(secret), None),
                Err(LinuxKeyringFailure::UnsafeCompanions) => {
                    (None, Some(DecryptFailure::LinuxKeyringContextInvalid))
                }
                Err(LinuxKeyringFailure::RecoveryFailed) => {
                    (None, Some(DecryptFailure::LinuxKeyringRecoveryFailed))
                }
                Err(LinuxKeyringFailure::NotConfigured) => (None, None),
            }
        } else {
            (None, None)
        };
        let safe_storage_key = match platform {
            ResolvedPlatform::Linux => secrets
                .safe_storage_password()
                .map(|password| {
                    Zeroizing::new(derive_key(password.as_bytes(), LINUX_ITERATIONS).to_vec())
                })
                .or_else(|| {
                    recovered_safe_storage
                        .as_deref()
                        .map(|secret| Zeroizing::new(derive_key(secret, LINUX_ITERATIONS).to_vec()))
                }),
            ResolvedPlatform::Macos => secrets.safe_storage_password().map(|password| {
                Zeroizing::new(derive_key(password.as_bytes(), MAC_ITERATIONS).to_vec())
            }),
            _ => None,
        };
        let linux_v10_key = (platform == ResolvedPlatform::Linux)
            .then(|| Zeroizing::new(derive_key(LINUX_V10_PASSWORD, LINUX_ITERATIONS).to_vec()));
        let (master_key, master_key_failure, master_key_method) =
            if let Some(key) = secrets.master_key().filter(|key| key.len() == 32) {
                (
                    Some(Zeroizing::new(key.to_vec())),
                    None,
                    "electron_profile_aes256_gcm_examiner_key",
                )
            } else if platform == ResolvedPlatform::Windows && secrets.dpapi().supplied() {
                match recover_profile_key(input, secrets.dpapi()) {
                    Ok(key) => (
                        Some(Zeroizing::new(key.to_vec())),
                        None,
                        "windows_dpapi_local_state_aes256_gcm",
                    ),
                    Err(
                        DpapiProfileKeyFailure::UnsafeCompanions
                        | DpapiProfileKeyFailure::InvalidLocalState,
                    ) => (
                        None,
                        Some(DecryptFailure::DpapiContextInvalid),
                        "windows_dpapi_local_state_aes256_gcm",
                    ),
                    Err(DpapiProfileKeyFailure::RecoveryFailed) => (
                        None,
                        Some(DecryptFailure::DpapiRecoveryFailed),
                        "windows_dpapi_local_state_aes256_gcm",
                    ),
                    Err(DpapiProfileKeyFailure::NotConfigured) => {
                        (None, None, "windows_dpapi_local_state_aes256_gcm")
                    }
                }
            } else {
                (None, None, "electron_profile_aes256_gcm_examiner_key")
            };
        Self {
            enabled: secrets.decrypt,
            platform,
            safe_storage_key,
            safe_storage_failure,
            linux_v10_key,
            master_key,
            master_key_failure,
            master_key_method,
        }
    }

    pub fn decrypt_oscrypt(&self, encrypted: &[u8]) -> Result<DecryptedValue, DecryptFailure> {
        if !self.enabled {
            return Err(DecryptFailure::Disabled);
        }
        if encrypted.len() < 3 {
            return Err(DecryptFailure::InvalidCiphertext);
        }
        let version = &encrypted[..3];
        if version == b"v20" {
            return Err(DecryptFailure::UnsupportedEnvelope);
        }
        if version != b"v10" && version != b"v11" {
            return Err(DecryptFailure::UnsupportedEnvelope);
        }
        match self.platform {
            ResolvedPlatform::Windows => self.decrypt_profile_gcm(encrypted),
            ResolvedPlatform::Linux if version == b"v10" => decrypt_cbc(
                encrypted,
                self.linux_v10_key.as_deref().expect("Linux v10 key"),
                "linux_v10_basic_store_aes128_cbc",
            ),
            ResolvedPlatform::Linux => decrypt_cbc(
                encrypted,
                self.safe_storage_key.as_deref().ok_or_else(|| {
                    self.safe_storage_failure
                        .unwrap_or(DecryptFailure::SecretRequired)
                })?,
                "linux_v11_keyring_secret_aes128_cbc",
            ),
            ResolvedPlatform::Macos => decrypt_cbc(
                encrypted,
                self.safe_storage_key
                    .as_deref()
                    .ok_or(DecryptFailure::SecretRequired)?,
                "macos_safe_storage_aes128_cbc",
            ),
            ResolvedPlatform::Unknown => Err(DecryptFailure::PlatformUnknown),
        }
    }

    /// Discord's dQw4w9WgXcQ envelope is AES-256-GCM with the already-unwrapped
    /// Local State profile key, independent of path-based CBC inference.
    pub fn decrypt_discord_token(
        &self,
        encrypted: &[u8],
    ) -> Result<DecryptedValue, DecryptFailure> {
        if !self.enabled {
            return Err(DecryptFailure::Disabled);
        }
        if encrypted.len() < 3 || !matches!(&encrypted[..3], b"v10" | b"v11") {
            return Err(DecryptFailure::UnsupportedEnvelope);
        }
        self.decrypt_profile_gcm(encrypted)
    }

    fn decrypt_profile_gcm(&self, encrypted: &[u8]) -> Result<DecryptedValue, DecryptFailure> {
        if self.master_key.is_none() {
            return Err(self
                .master_key_failure
                .unwrap_or(DecryptFailure::SecretRequired));
        }
        decrypt_gcm(
            encrypted,
            self.master_key.as_ref().map(|key| key.as_slice()),
            self.master_key_method,
        )
    }
}

fn decrypt_gcm(
    encrypted: &[u8],
    key: Option<&[u8]>,
    method: &'static str,
) -> Result<DecryptedValue, DecryptFailure> {
    let key = key.ok_or(DecryptFailure::SecretRequired)?;
    if key.len() != 32 || encrypted.len() < 3 + 12 + 16 {
        return Err(DecryptFailure::InvalidCiphertext);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| DecryptFailure::InvalidCiphertext)?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&encrypted[3..15]), &encrypted[15..])
        .map_err(|_| DecryptFailure::AuthenticationFailed)?;
    Ok(DecryptedValue {
        plaintext: Zeroizing::new(plaintext),
        method,
        authenticated: true,
    })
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
        authenticated: false,
    })
}

fn derive_key(password: &[u8], iterations: u32) -> [u8; 16] {
    let mut key = [0_u8; 16];
    pbkdf2_hmac::<Sha1>(password, SALT, iterations, &mut key);
    key
}

fn infer_platform(input: &InputMessage) -> ResolvedPlatform {
    if let Some(value) = input
        .metadata
        .get("platform")
        .and_then(serde_json::Value::as_str)
    {
        return match value.to_ascii_lowercase().as_str() {
            "linux" => ResolvedPlatform::Linux,
            "mac" | "macos" | "darwin" => ResolvedPlatform::Macos,
            "windows" | "win32" => ResolvedPlatform::Windows,
            _ => ResolvedPlatform::Unknown,
        };
    }
    let path = source_path(input).to_ascii_lowercase();
    let drive = path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.as_bytes().get(1..3) == Some(b":/");
    if path.contains("/appdata/") || drive {
        ResolvedPlatform::Windows
    } else if path.contains("/library/application support/") {
        ResolvedPlatform::Macos
    } else if path.contains("/.config/") || path.starts_with("/home/") {
        ResolvedPlatform::Linux
    } else {
        ResolvedPlatform::Unknown
    }
}

fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;
    use serde_json::json;

    fn input(path: &str) -> InputMessage {
        InputMessage {
            input_id: "fixture".into(),
            object_id: None,
            staged_path: "fixture".into(),
            companions: Vec::new(),
            metadata: serde_json::Map::from_iter([("source_path".into(), json!(path))]),
        }
    }

    #[test]
    fn discord_gcm_requires_authenticated_master_key() {
        let key = [7_u8; 32];
        let nonce = [3_u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut envelope = b"v10".to_vec();
        envelope.extend(nonce);
        envelope.extend(
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    b"synthetic.token.value".as_slice(),
                )
                .unwrap(),
        );
        let secrets = RunSecrets {
            decrypt: true,
            platform: ElectronPlatform::Windows,
            master_key: Zeroizing::new(key.to_vec()),
            dpapi_prekey: Zeroizing::new(vec![0x55; 20]),
            ..RunSecrets::default()
        };
        let value = PreparedDecryptor::new(
            &input("C:/Users/a/AppData/Roaming/discord/Local Storage/leveldb/CURRENT"),
            &secrets,
        )
        .decrypt_discord_token(&envelope)
        .unwrap();
        assert_eq!(value.plaintext.as_slice(), b"synthetic.token.value");
        assert_eq!(value.method, "electron_profile_aes256_gcm_examiner_key");
        assert!(value.authenticated);
        let wrong = RunSecrets {
            master_key: Zeroizing::new(vec![8; 32]),
            ..secrets
        };
        assert_eq!(
            PreparedDecryptor::new(&input("/home/a/.config/discord/CURRENT"), &wrong)
                .decrypt_discord_token(&envelope)
                .unwrap_err(),
            DecryptFailure::AuthenticationFailed
        );
    }
}
