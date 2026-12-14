//! Private, consumer-local recovery of a classic Windows Chromium profile key.
//!
//! Neither the DPAPI master key nor the Chromium profile key leaves this module.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use martyrdom_windows_dpapi::{
    decrypt_dpapi_masterkey_file, derive_dpapi_prekeys_from_nt_hash,
    derive_dpapi_prekeys_from_password, dpapi_system_prekey_candidates,
    parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file, unwrap_chromium_local_state_key,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::InputMessage;

const MAX_LOCAL_STATE_BYTES: u64 = 1024 * 1024;
const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct ChromiumDpapiConfig<'a> {
    pub password: Option<&'a str>,
    pub nt_hash: Option<&'a [u8; 16]>,
    pub prekey: Option<&'a [u8; 20]>,
    pub system_machine_key: Option<&'a [u8; 20]>,
    pub system_user_key: Option<&'a [u8; 20]>,
}

impl ChromiumDpapiConfig<'_> {
    pub fn supplied(self) -> bool {
        self.password.is_some()
            || self.nt_hash.is_some()
            || self.prekey.is_some()
            || self.system_machine_key.is_some()
            || self.system_user_key.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpapiProfileKeyFailure {
    NotConfigured,
    UnsafeCompanions,
    InvalidLocalState,
    RecoveryFailed,
}

pub fn recover_profile_key(
    input: &InputMessage,
    config: ChromiumDpapiConfig<'_>,
) -> Result<Zeroizing<[u8; 32]>, DpapiProfileKeyFailure> {
    if !config.supplied() {
        return Err(DpapiProfileKeyFailure::NotConfigured);
    }
    let (local_state_path, masterkey_path, sid) = validate_companions(input)?;
    let local_state = read_bounded(&local_state_path, MAX_LOCAL_STATE_BYTES)
        .map_err(|_| DpapiProfileKeyFailure::InvalidLocalState)?;
    let encoded = local_state_encrypted_key(&local_state)?;
    let decoded = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| DpapiProfileKeyFailure::InvalidLocalState)?;
    let blob = decoded
        .strip_prefix(b"DPAPI")
        .ok_or(DpapiProfileKeyFailure::InvalidLocalState)?;
    let blob_metadata = parse_classic_dpapi_blob_metadata(blob)
        .map_err(|_| DpapiProfileKeyFailure::InvalidLocalState)?;
    let masterkey_bytes = read_bounded(&masterkey_path, MAX_MASTERKEY_BYTES)
        .map_err(|_| DpapiProfileKeyFailure::UnsafeCompanions)?;
    let masterkey_metadata = parse_dpapi_masterkey_file(&masterkey_bytes)
        .map_err(|_| DpapiProfileKeyFailure::UnsafeCompanions)?;
    if !masterkey_metadata
        .guid
        .eq_ignore_ascii_case(&blob_metadata.masterkey_guid)
    {
        return Err(DpapiProfileKeyFailure::UnsafeCompanions);
    }

    for candidate in candidates(config, &sid)? {
        if let Ok(masterkey) = decrypt_dpapi_masterkey_file(&masterkey_bytes, &candidate)
            && let Ok(profile_key) =
                unwrap_chromium_local_state_key(encoded.as_bytes(), &masterkey.key)
        {
            return Ok(profile_key);
        }
    }
    Err(DpapiProfileKeyFailure::RecoveryFailed)
}

fn candidates(
    config: ChromiumDpapiConfig<'_>,
    sid: &str,
) -> Result<Vec<Zeroizing<[u8; 20]>>, DpapiProfileKeyFailure> {
    let mut values = Vec::with_capacity(8);
    if let Some(value) = config.password {
        let derived = derive_dpapi_prekeys_from_password(value, sid)
            .map_err(|_| DpapiProfileKeyFailure::UnsafeCompanions)?;
        values.push(derived.local);
        values.push(derived.domain);
        values.push(derived.protected_user);
    }
    if let Some(value) = config.nt_hash {
        let derived = derive_dpapi_prekeys_from_nt_hash(value, sid)
            .map_err(|_| DpapiProfileKeyFailure::UnsafeCompanions)?;
        values.push(derived.domain);
        values.push(derived.protected_user);
    }
    if let Some(value) = config.prekey {
        values.push(Zeroizing::new(*value));
    }
    if config.system_machine_key.is_some() || config.system_user_key.is_some() {
        let zero = [0_u8; 20];
        let derived = dpapi_system_prekey_candidates(
            config.system_machine_key.unwrap_or(&zero),
            config.system_user_key.unwrap_or(&zero),
        );
        if config.system_machine_key.is_some() {
            values.push(derived.machine);
        }
        if config.system_user_key.is_some() {
            values.push(derived.user);
        }
    }
    Ok(values)
}

fn validate_companions(
    input: &InputMessage,
) -> Result<(PathBuf, PathBuf, String), DpapiProfileKeyFailure> {
    let source_paths = input
        .metadata
        .get("companion_source_paths")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(key, value)| {
                    value
                        .as_str()
                        .map(|value| (key.to_ascii_lowercase(), value.to_owned()))
                })
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let mut local_state = Vec::new();
    let mut masterkeys = Vec::new();
    for companion in &input.companions {
        let name = companion
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or(DpapiProfileKeyFailure::UnsafeCompanions)?;
        if name.eq_ignore_ascii_case("Local State") {
            local_state.push(companion.clone());
            continue;
        }
        let normalized = name.trim_matches(['{', '}']);
        if is_guid(normalized) {
            let source = source_paths
                .get(&name.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| companion.display().to_string());
            masterkeys.push((companion.clone(), normalized.to_ascii_lowercase(), source));
        }
    }
    if local_state.len() != 1 || masterkeys.len() != 1 {
        return Err(DpapiProfileKeyFailure::UnsafeCompanions);
    }
    let (masterkey, filename_guid, source) = masterkeys.pop().unwrap();
    let (sid, path_guid) =
        protect_context(&source).ok_or(DpapiProfileKeyFailure::UnsafeCompanions)?;
    if !filename_guid.eq_ignore_ascii_case(&path_guid) {
        return Err(DpapiProfileKeyFailure::UnsafeCompanions);
    }
    Ok((local_state.pop().unwrap(), masterkey, sid))
}

fn local_state_encrypted_key(bytes: &[u8]) -> Result<Zeroizing<String>, DpapiProfileKeyFailure> {
    let root: Value =
        serde_json::from_slice(bytes).map_err(|_| DpapiProfileKeyFailure::InvalidLocalState)?;
    root.pointer("/os_crypt/encrypted_key")
        .and_then(Value::as_str)
        .filter(|value| value.len() <= 256 * 1024)
        .map(|value| Zeroizing::new(value.to_owned()))
        .ok_or(DpapiProfileKeyFailure::InvalidLocalState)
}

fn read_bounded(path: &Path, maximum: u64) -> std::io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > maximum {
        return Err(std::io::Error::other("unsafe DPAPI companion"));
    }
    fs::read(path)
}

fn protect_context(path: &str) -> Option<(String, String)> {
    let parts = path
        .replace('\\', "/")
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let index = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Protect"))?;
    let sid = parts.get(index + 1)?.clone();
    let guid = parts
        .get(index + 2)?
        .trim_matches(['{', '}'])
        .to_ascii_lowercase();
    (is_guid(&guid) && sid.starts_with("S-")).then_some((sid, guid))
}

fn is_guid(value: &str) -> bool {
    value.len() == 36
        && value.as_bytes().iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, json};

    #[test]
    fn companion_context_is_exact_and_case_insensitive() {
        let input = InputMessage {
            input_id: "x".into(),
            object_id: None,
            staged_path: "Cookies".into(),
            companions: vec![
                "/stage/Local State".into(),
                "/stage/00000000-0000-0000-0000-000000000001".into(),
            ],
            metadata: Map::from_iter([(
                "companion_source_paths".into(),
                json!({
                    "Local State": "C:/Users/a/AppData/Local/Chrome/User Data/Local State",
                    "00000000-0000-0000-0000-000000000001": "C:/Users/a/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/00000000-0000-0000-0000-000000000001"
                }),
            )]),
        };
        let (_, _, sid) = validate_companions(&input).unwrap();
        assert_eq!(sid, "S-1-5-21-1");
    }

    #[test]
    fn ambiguous_private_companions_fail_closed() {
        let mut input = InputMessage {
            input_id: "x".into(),
            object_id: None,
            staged_path: "Cookies".into(),
            companions: vec!["Local State".into(), "LOCAL STATE".into()],
            metadata: Map::new(),
        };
        assert_eq!(
            validate_companions(&input).unwrap_err(),
            DpapiProfileKeyFailure::UnsafeCompanions
        );
        input.companions.clear();
        assert_eq!(
            validate_companions(&input).unwrap_err(),
            DpapiProfileKeyFailure::UnsafeCompanions
        );
    }
}
