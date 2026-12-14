//! Private, consumer-local recovery of a Linux Chromium Safe Storage secret.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use martyrdom_linux_keyrings::{
    LinuxKeyringFormat, MAX_KEYRING_BYTES, decrypt_gnome_keyring, decrypt_kwallet,
    identify_keyring_format, inspect_kwallet,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::InputMessage;

#[derive(Debug, Clone, Copy, Default)]
pub struct ChromiumLinuxKeyringConfig<'a> {
    pub password: Option<&'a str>,
}
impl ChromiumLinuxKeyringConfig<'_> {
    pub fn supplied(self) -> bool {
        self.password.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxKeyringFailure {
    NotConfigured,
    UnsafeCompanions,
    RecoveryFailed,
}

pub fn recover_safe_storage_secret(
    input: &InputMessage,
    config: ChromiumLinuxKeyringConfig<'_>,
) -> Result<Zeroizing<Vec<u8>>, LinuxKeyringFailure> {
    let password = config.password.ok_or(LinuxKeyringFailure::NotConfigured)?;
    let accepted = accepted_item_names(input)?;
    let companions = validate_companions(input)?;
    let bytes =
        read_bounded(&companions.wallet).map_err(|_| LinuxKeyringFailure::UnsafeCompanions)?;
    match identify_keyring_format(&bytes) {
        LinuxKeyringFormat::GnomeLegacy => decrypt_gnome_keyring(&bytes, password)
            .and_then(|keyring| keyring.unique_secret_by_display_name(accepted))
            .map_err(|_| LinuxKeyringFailure::RecoveryFailed),
        LinuxKeyringFormat::KWallet => {
            let metadata =
                inspect_kwallet(&bytes).map_err(|_| LinuxKeyringFailure::RecoveryFailed)?;
            let salt = match (metadata.requires_salt, companions.salt.as_deref()) {
                (true, Some(path)) => {
                    Some(read_bounded(path).map_err(|_| LinuxKeyringFailure::UnsafeCompanions)?)
                }
                (true, None) => return Err(LinuxKeyringFailure::UnsafeCompanions),
                (false, _) => None,
            };
            decrypt_kwallet(&bytes, password, salt.as_deref())
                .and_then(|wallet| wallet.unique_password_by_key(accepted))
                .map_err(|_| LinuxKeyringFailure::RecoveryFailed)
        }
        LinuxKeyringFormat::Unknown => Err(LinuxKeyringFailure::RecoveryFailed),
    }
}

struct KeyringCompanions {
    wallet: PathBuf,
    salt: Option<PathBuf>,
}

fn validate_companions(input: &InputMessage) -> Result<KeyringCompanions, LinuxKeyringFailure> {
    let source_map = input
        .metadata
        .get("companion_source_paths")
        .and_then(Value::as_object)
        .ok_or(LinuxKeyringFailure::UnsafeCompanions)?;
    let mut source_paths = BTreeMap::new();
    for (key, value) in source_map {
        let value = value
            .as_str()
            .ok_or(LinuxKeyringFailure::UnsafeCompanions)?;
        if source_paths
            .insert(key.to_ascii_lowercase(), value.to_owned())
            .is_some()
        {
            return Err(LinuxKeyringFailure::UnsafeCompanions);
        }
    }
    let primary = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .ok_or(LinuxKeyringFailure::UnsafeCompanions)?;
    let primary_user = linux_home_user(primary).ok_or(LinuxKeyringFailure::UnsafeCompanions)?;
    let mut wallets = Vec::new();
    let mut salts = Vec::new();
    for companion in &input.companions {
        let name = companion
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or(LinuxKeyringFailure::UnsafeCompanions)?;
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".keyring") && !lower.ends_with(".kwl") && !lower.ends_with(".salt") {
            continue;
        }
        let source = source_paths
            .get(&lower)
            .ok_or(LinuxKeyringFailure::UnsafeCompanions)?;
        let source_user = linux_home_user(source).ok_or(LinuxKeyringFailure::UnsafeCompanions)?;
        let normalized = source.replace('\\', "/");
        if source_user != primary_user || normalized.rsplit('/').next() != Some(name) {
            return Err(LinuxKeyringFailure::UnsafeCompanions);
        }
        if lower.ends_with(".keyring") {
            if normalized.rsplit_once('/').map(|v| v.0)
                != Some(format!("/home/{primary_user}/.local/share/keyrings").as_str())
            {
                return Err(LinuxKeyringFailure::UnsafeCompanions);
            }
            wallets.push(companion.clone());
        } else {
            if !valid_kwallet_source(&normalized, &primary_user) {
                return Err(LinuxKeyringFailure::UnsafeCompanions);
            }
            if lower.ends_with(".kwl") {
                wallets.push(companion.clone());
            } else {
                salts.push(companion.clone());
            }
        }
    }
    if wallets.len() != 1 || salts.len() > 1 {
        return Err(LinuxKeyringFailure::UnsafeCompanions);
    }
    let wallet = wallets.pop().unwrap();
    let salt = salts.pop();
    if let Some(salt_path) = &salt {
        if wallet
            .extension()
            .and_then(|v| v.to_str())
            .is_none_or(|v| !v.eq_ignore_ascii_case("kwl"))
            || wallet.file_stem() != salt_path.file_stem()
        {
            return Err(LinuxKeyringFailure::UnsafeCompanions);
        }
    }
    Ok(KeyringCompanions { wallet, salt })
}

fn valid_kwallet_source(path: &str, user: &str) -> bool {
    let parent = path.rsplit_once('/').map(|v| v.0).unwrap_or_default();
    parent == format!("/home/{user}/.local/share/kwalletd")
        || parent == format!("/home/{user}/.kde/share/apps/kwallet")
        || parent == format!("/home/{user}/.kde4/share/apps/kwalletd")
}

fn accepted_item_names(
    input: &InputMessage,
) -> Result<&'static [&'static str], LinuxKeyringFailure> {
    let path = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if path.contains("/.config/google-chrome/") {
        Ok(&["Chrome Safe Storage"])
    } else if path.contains("/.config/chromium/") {
        Ok(&["Chromium Safe Storage"])
    } else if path.contains("/.config/microsoft-edge/") {
        Ok(&["Microsoft Edge Safe Storage"])
    } else if path.contains("/.config/bravesoftware/brave-browser/") {
        Ok(&["Brave Safe Storage"])
    } else if path.contains("/.config/vivaldi/") {
        Ok(&["Vivaldi Safe Storage"])
    } else if path.contains("/.config/opera/") {
        Ok(&["Opera Safe Storage"])
    } else {
        Err(LinuxKeyringFailure::UnsafeCompanions)
    }
}

fn linux_home_user(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts = normalized
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    let index = parts.iter().position(|part| *part == "home")?;
    let user = *parts.get(index + 1)?;
    (!user.is_empty() && !matches!(user, "." | "..")).then(|| user.to_owned())
}

fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_KEYRING_BYTES as u64
    {
        return Err(std::io::Error::other("unsafe Linux keyring companion"));
    }
    fs::read(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, json};
    use tempfile::tempdir;

    const GNOME: &[u8] =
        include_bytes!("../../../crates/martyrdom-linux-keyrings/tests/vectors/login.keyring");
    const KWALLET: &[u8] = include_bytes!(
        "../../../crates/martyrdom-linux-keyrings/tests/vectors/kdewallet-modern.kwl"
    );
    const SALT: &[u8] = include_bytes!(
        "../../../crates/martyrdom-linux-keyrings/tests/vectors/kdewallet-modern.salt"
    );

    fn input(companions: Vec<PathBuf>, sources: Value) -> InputMessage {
        InputMessage {
            input_id: "x".into(),
            object_id: None,
            staged_path: "Login Data".into(),
            companions,
            metadata: Map::from_iter([
                (
                    "source_path".into(),
                    json!("/home/alice/.config/google-chrome/Default/Login Data"),
                ),
                ("companion_source_paths".into(), sources),
            ]),
        }
    }

    #[test]
    fn recovers_gnome_and_modern_kwallet() {
        let temp = tempdir().unwrap();
        let g = temp.path().join("login.keyring");
        fs::write(&g, GNOME).unwrap();
        let secret = recover_safe_storage_secret(
            &input(
                vec![g],
                json!({"login.keyring":"/home/alice/.local/share/keyrings/login.keyring"}),
            ),
            ChromiumLinuxKeyringConfig {
                password: Some("correct horse battery staple"),
            },
        )
        .unwrap();
        assert_eq!(secret.as_slice(), b"raw-keyring-secret-12345");
        let w = temp.path().join("kdewallet.kwl");
        let s = temp.path().join("kdewallet.salt");
        fs::write(&w, KWALLET).unwrap();
        fs::write(&s, SALT).unwrap();
        let secret=recover_safe_storage_secret(&input(vec![w,s],json!({"kdewallet.kwl":"/home/alice/.local/share/kwalletd/kdewallet.kwl","kdewallet.salt":"/home/alice/.local/share/kwalletd/kdewallet.salt"})), ChromiumLinuxKeyringConfig{password:Some("correct horse battery staple")}).unwrap();
        assert_eq!(secret.as_slice(), b"kwallet-chrome-safe-storage");
    }

    #[test]
    fn wrong_user_missing_salt_and_password_fail_without_reflection() {
        let temp = tempdir().unwrap();
        let w = temp.path().join("kdewallet.kwl");
        fs::write(&w, KWALLET).unwrap();
        assert_eq!(
            recover_safe_storage_secret(
                &input(
                    vec![w.clone()],
                    json!({"kdewallet.kwl":"/home/bob/.local/share/kwalletd/kdewallet.kwl"})
                ),
                ChromiumLinuxKeyringConfig {
                    password: Some("password")
                }
            )
            .unwrap_err(),
            LinuxKeyringFailure::UnsafeCompanions
        );
        assert_eq!(
            recover_safe_storage_secret(
                &input(
                    vec![w.clone()],
                    json!({"kdewallet.kwl":"/home/alice/.local/share/kwalletd/kdewallet.kwl"})
                ),
                ChromiumLinuxKeyringConfig {
                    password: Some("password")
                }
            )
            .unwrap_err(),
            LinuxKeyringFailure::UnsafeCompanions
        );
        let marker = "DO-NOT-REFLECT";
        let err = recover_safe_storage_secret(
            &input(
                vec![w],
                json!({"kdewallet.kwl":"/home/alice/.local/share/kwalletd/kdewallet.kwl"}),
            ),
            ChromiumLinuxKeyringConfig {
                password: Some(marker),
            },
        )
        .unwrap_err();
        assert!(!format!("{err:?}").contains(marker));
    }
}
