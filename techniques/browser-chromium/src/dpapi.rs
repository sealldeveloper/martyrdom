//! Private, consumer-local recovery of Windows Chromium profile keys.
//!
//! Supports both classic `DPAPI` (`os_crypt.encrypted_key`) and Windows `v20`
//! App-Bound Encryption (`os_crypt.app_bound_encrypted_key`) offline unwrapping.
//! Neither DPAPI master keys, `DPAPI_SYSTEM` prekeys, nor recovered profile keys
//! leave this module unzeroized.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use martyrdom_windows_account_secrets::recover_dpapi_system_keys;
use martyrdom_windows_dpapi::{
    decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file, derive_dpapi_prekeys_from_nt_hash,
    derive_dpapi_prekeys_from_password, dpapi_system_prekey_candidates,
    parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file, unwrap_chromium_local_state_key,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::InputMessage;

const MAX_LOCAL_STATE_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;
const MAX_ENCODED_KEY_BYTES: usize = 256 * 1024;
const ABE_FLAG_AES_256_GCM: u8 = 1;
const ABE_FLAG_CHACHA20_POLY1305: u8 = 2;
const ABE_FLAG_CNG_AES_256_GCM: u8 = 3;
const ABE_AEAD_PAYLOAD_BYTES: usize = 1 + 12 + 32 + 16;

/// Documented Google Chrome Elevation Service AES-256-GCM key (`flag == 1`).
const CHROME_ABE_AES_256_GCM_KEY: [u8; 32] = [
    0xB3, 0x1C, 0x6E, 0x24, 0x1A, 0xC8, 0x46, 0x72, 0x8D, 0xA9, 0xC1, 0xFA, 0xC4, 0x93, 0x66, 0x51,
    0xCF, 0xFB, 0x94, 0x4D, 0x14, 0x3A, 0xB8, 0x16, 0x27, 0x6B, 0xCC, 0x6D, 0xA0, 0x28, 0x47, 0x87,
];

/// Documented Google Chrome Elevation Service ChaCha20-Poly1305 key (`flag == 2`).
const CHROME_ABE_CHACHA20_POLY1305_KEY: [u8; 32] = [
    0xE9, 0x8F, 0x37, 0xD7, 0xF4, 0xE1, 0xFA, 0x43, 0x3D, 0x19, 0x30, 0x4D, 0xC2, 0x25, 0x80, 0x42,
    0x09, 0x0E, 0x2D, 0x1D, 0x7E, 0xEA, 0x76, 0x70, 0xD4, 0x1F, 0x73, 0x8D, 0x08, 0x72, 0x96, 0x60,
];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpapiV20KeyFailure {
    NotConfigured,
    UnsafeCompanions,
    InvalidLocalState,
    RecoveryFailed,
    CngUnsupported,
}

#[derive(Debug, Clone)]
struct MasterkeyCompanion {
    staged_path: PathBuf,
    source_path: String,
    sid: String,
}

#[derive(Debug, Clone)]
struct IndexedCompanions {
    local_state: PathBuf,
    masterkeys: BTreeMap<String, MasterkeyCompanion>,
}

pub fn recover_profile_key(
    input: &InputMessage,
    config: ChromiumDpapiConfig<'_>,
) -> Result<Zeroizing<[u8; 32]>, DpapiProfileKeyFailure> {
    if !config.supplied() {
        return Err(DpapiProfileKeyFailure::NotConfigured);
    }
    let companions = index_companions(input)?;
    let local_state = read_bounded(&companions.local_state, MAX_LOCAL_STATE_BYTES)
        .map_err(|_| DpapiProfileKeyFailure::InvalidLocalState)?;
    let encoded = local_state_key_field(&local_state, "/os_crypt/encrypted_key")?;
    let decoded = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| DpapiProfileKeyFailure::InvalidLocalState)?;
    let blob = decoded
        .strip_prefix(b"DPAPI")
        .ok_or(DpapiProfileKeyFailure::InvalidLocalState)?;
    let blob_metadata = parse_classic_dpapi_blob_metadata(blob)
        .map_err(|_| DpapiProfileKeyFailure::InvalidLocalState)?;
    let target_guid = blob_metadata.masterkey_guid.to_ascii_lowercase();
    let masterkey = companions
        .masterkeys
        .get(&target_guid)
        .ok_or(DpapiProfileKeyFailure::UnsafeCompanions)?;
    let masterkey_bytes = read_bounded(&masterkey.staged_path, MAX_MASTERKEY_BYTES)
        .map_err(|_| DpapiProfileKeyFailure::UnsafeCompanions)?;
    let masterkey_metadata = parse_dpapi_masterkey_file(&masterkey_bytes)
        .map_err(|_| DpapiProfileKeyFailure::UnsafeCompanions)?;
    if !normalize_guid_str(&masterkey_metadata.guid)
        .eq_ignore_ascii_case(&blob_metadata.masterkey_guid)
    {
        return Err(DpapiProfileKeyFailure::UnsafeCompanions);
    }

    for candidate in all_dpapi_candidates(config, &masterkey.sid)? {
        if let Ok(decrypted_mk) = decrypt_dpapi_masterkey_file(&masterkey_bytes, &candidate)
            && let Ok(profile_key) =
                unwrap_chromium_local_state_key(encoded.as_bytes(), &decrypted_mk.key)
        {
            return Ok(profile_key);
        }
    }
    Err(DpapiProfileKeyFailure::RecoveryFailed)
}

pub fn recover_v20_profile_key(
    input: &InputMessage,
    config: ChromiumDpapiConfig<'_>,
    custom_abe_key: Option<&[u8; 32]>,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<[u8; 32]>, DpapiV20KeyFailure> {
    recover_v20_profile_key_with(
        input,
        config,
        custom_abe_key,
        cancelled,
        &|system, security, system_logs, security_logs, cancelled| {
            recover_dpapi_system_keys(system, security, system_logs, security_logs, cancelled)
                .map_err(|_| DpapiV20KeyFailure::RecoveryFailed)
        },
    )
}

fn recover_v20_profile_key_with(
    input: &InputMessage,
    config: ChromiumDpapiConfig<'_>,
    custom_abe_key: Option<&[u8; 32]>,
    cancelled: &AtomicBool,
    extract_hives: &impl Fn(
        &Path,
        &Path,
        &[PathBuf],
        &[PathBuf],
        &AtomicBool,
    ) -> Result<(Zeroizing<[u8; 20]>, Zeroizing<[u8; 20]>), DpapiV20KeyFailure>,
) -> Result<Zeroizing<[u8; 32]>, DpapiV20KeyFailure> {
    if !config.supplied() {
        return Err(DpapiV20KeyFailure::NotConfigured);
    }
    let companions = index_companions(input).map_err(map_v10_failure)?;
    let local_state = read_bounded(&companions.local_state, MAX_LOCAL_STATE_BYTES)
        .map_err(|_| DpapiV20KeyFailure::InvalidLocalState)?;
    let encoded = local_state_key_field(&local_state, "/os_crypt/app_bound_encrypted_key")
        .map_err(map_v10_failure)?;
    let decoded = Zeroizing::new(
        STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| DpapiV20KeyFailure::InvalidLocalState)?,
    );
    let layer1_blob = decoded
        .strip_prefix(b"APPB")
        .ok_or(DpapiV20KeyFailure::InvalidLocalState)?;

    // Layer 1: SYSTEM DPAPI (S-1-5-18).
    let layer1_meta = parse_classic_dpapi_blob_metadata(layer1_blob)
        .map_err(|_| DpapiV20KeyFailure::InvalidLocalState)?;
    let layer1_guid = layer1_meta.masterkey_guid.to_ascii_lowercase();
    let system_mk = companions
        .masterkeys
        .get(&layer1_guid)
        .ok_or(DpapiV20KeyFailure::UnsafeCompanions)?;
    if !system_mk.sid.eq_ignore_ascii_case("S-1-5-18") {
        return Err(DpapiV20KeyFailure::UnsafeCompanions);
    }
    let system_mk_bytes = read_bounded(&system_mk.staged_path, MAX_MASTERKEY_BYTES)
        .map_err(|_| DpapiV20KeyFailure::UnsafeCompanions)?;
    let system_mk_meta = parse_dpapi_masterkey_file(&system_mk_bytes)
        .map_err(|_| DpapiV20KeyFailure::UnsafeCompanions)?;
    if !normalize_guid_str(&system_mk_meta.guid).eq_ignore_ascii_case(&layer1_meta.masterkey_guid) {
        return Err(DpapiV20KeyFailure::UnsafeCompanions);
    }

    let mut layer1_candidates = Vec::new();
    if config.system_machine_key.is_some() || config.system_user_key.is_some() {
        let zero = [0_u8; 20];
        let derived = dpapi_system_prekey_candidates(
            config.system_machine_key.unwrap_or(&zero),
            config.system_user_key.unwrap_or(&zero),
        );
        if config.system_machine_key.is_some() {
            layer1_candidates.push(derived.machine);
        }
        if config.system_user_key.is_some() {
            layer1_candidates.push(derived.user);
        }
    }
    if let Some((machine, user)) =
        staged_system_keys(input, &system_mk.source_path, cancelled, extract_hives)?
    {
        let derived = dpapi_system_prekey_candidates(&machine, &user);
        layer1_candidates.push(derived.machine);
        layer1_candidates.push(derived.user);
    }
    if layer1_candidates.is_empty() {
        return Err(DpapiV20KeyFailure::NotConfigured);
    }

    let mut layer2_blob = None;
    for candidate in &layer1_candidates {
        if let Ok(decrypted_mk) = decrypt_dpapi_masterkey_file(&system_mk_bytes, candidate)
            && let Ok(plaintext) = decrypt_classic_dpapi_blob(layer1_blob, &decrypted_mk.key, None)
        {
            layer2_blob = Some(plaintext);
            break;
        }
    }
    let layer2_blob = layer2_blob.ok_or(DpapiV20KeyFailure::RecoveryFailed)?;

    // Layer 2: User DPAPI (same-user non-SYSTEM SID).
    let layer2_meta = parse_classic_dpapi_blob_metadata(&layer2_blob)
        .map_err(|_| DpapiV20KeyFailure::InvalidLocalState)?;
    let layer2_guid = layer2_meta.masterkey_guid.to_ascii_lowercase();
    let user_mk = companions
        .masterkeys
        .get(&layer2_guid)
        .ok_or(DpapiV20KeyFailure::UnsafeCompanions)?;
    if user_mk.sid.eq_ignore_ascii_case("S-1-5-18") {
        return Err(DpapiV20KeyFailure::UnsafeCompanions);
    }
    ensure_same_windows_user(input, &user_mk.source_path)?;
    let user_mk_bytes = read_bounded(&user_mk.staged_path, MAX_MASTERKEY_BYTES)
        .map_err(|_| DpapiV20KeyFailure::UnsafeCompanions)?;
    let user_mk_meta = parse_dpapi_masterkey_file(&user_mk_bytes)
        .map_err(|_| DpapiV20KeyFailure::UnsafeCompanions)?;
    if !normalize_guid_str(&user_mk_meta.guid).eq_ignore_ascii_case(&layer2_meta.masterkey_guid) {
        return Err(DpapiV20KeyFailure::UnsafeCompanions);
    }

    let layer2_candidates = user_dpapi_candidates(config, &user_mk.sid).map_err(map_v10_failure)?;
    if layer2_candidates.is_empty() {
        return Err(DpapiV20KeyFailure::NotConfigured);
    }
    let mut layer3_payload = None;
    for candidate in &layer2_candidates {
        if let Ok(decrypted_mk) = decrypt_dpapi_masterkey_file(&user_mk_bytes, candidate)
            && let Ok(plaintext) =
                decrypt_classic_dpapi_blob(&layer2_blob, &decrypted_mk.key, None)
        {
            layer3_payload = Some(plaintext);
            break;
        }
    }
    let layer3_payload = layer3_payload.ok_or(DpapiV20KeyFailure::RecoveryFailed)?;

    // Layer 3: App-Bound Encryption payload.
    unwrap_abe_layer3(&layer3_payload, custom_abe_key)
}

fn unwrap_abe_layer3(
    payload: &[u8],
    custom_abe_key: Option<&[u8; 32]>,
) -> Result<Zeroizing<[u8; 32]>, DpapiV20KeyFailure> {
    if payload.len() < 8 {
        return Err(DpapiV20KeyFailure::InvalidLocalState);
    }
    let header_len = u32::from_le_bytes(payload[0..4].try_into().expect("4-byte length")) as usize;
    let ct_len_offset = 4_usize
        .checked_add(header_len)
        .ok_or(DpapiV20KeyFailure::InvalidLocalState)?;
    let ct_start = ct_len_offset
        .checked_add(4)
        .ok_or(DpapiV20KeyFailure::InvalidLocalState)?;
    if ct_start > payload.len() {
        return Err(DpapiV20KeyFailure::InvalidLocalState);
    }
    let ct_len = u32::from_le_bytes(
        payload[ct_len_offset..ct_start]
            .try_into()
            .expect("4-byte length"),
    ) as usize;
    let ct_end = ct_start
        .checked_add(ct_len)
        .ok_or(DpapiV20KeyFailure::InvalidLocalState)?;
    if ct_end != payload.len() {
        return Err(DpapiV20KeyFailure::InvalidLocalState);
    }
    let ciphertext = &payload[ct_start..ct_end];
    let (&flag, rest) = ciphertext
        .split_first()
        .ok_or(DpapiV20KeyFailure::InvalidLocalState)?;

    match flag {
        ABE_FLAG_AES_256_GCM => {
            if ciphertext.len() != ABE_AEAD_PAYLOAD_BYTES {
                return Err(DpapiV20KeyFailure::InvalidLocalState);
            }
            let iv = &rest[..12];
            let ct_and_tag = &rest[12..];
            let key = custom_abe_key.unwrap_or(&CHROME_ABE_AES_256_GCM_KEY);
            let cipher =
                Aes256Gcm::new_from_slice(key).map_err(|_| DpapiV20KeyFailure::RecoveryFailed)?;
            let plaintext = Zeroizing::new(
                cipher
                    .decrypt(Nonce::from_slice(iv), ct_and_tag)
                    .map_err(|_| DpapiV20KeyFailure::RecoveryFailed)?,
            );
            let key_bytes: [u8; 32] = plaintext
                .as_slice()
                .try_into()
                .map_err(|_| DpapiV20KeyFailure::InvalidLocalState)?;
            Ok(Zeroizing::new(key_bytes))
        }
        ABE_FLAG_CHACHA20_POLY1305 => {
            if ciphertext.len() != ABE_AEAD_PAYLOAD_BYTES {
                return Err(DpapiV20KeyFailure::InvalidLocalState);
            }
            let nonce: [u8; 12] = rest[..12]
                .try_into()
                .map_err(|_| DpapiV20KeyFailure::InvalidLocalState)?;
            let ct = &rest[12..44];
            let tag: [u8; 16] = rest[44..60]
                .try_into()
                .map_err(|_| DpapiV20KeyFailure::InvalidLocalState)?;
            let key = custom_abe_key.unwrap_or(&CHROME_ABE_CHACHA20_POLY1305_KEY);
            let plaintext = chacha20_poly1305_decrypt(key, &nonce, &[], ct, &tag)
                .map_err(|_| DpapiV20KeyFailure::RecoveryFailed)?;
            let key_bytes: [u8; 32] = plaintext
                .as_slice()
                .try_into()
                .map_err(|_| DpapiV20KeyFailure::InvalidLocalState)?;
            Ok(Zeroizing::new(key_bytes))
        }
        ABE_FLAG_CNG_AES_256_GCM => Err(DpapiV20KeyFailure::CngUnsupported),
        _ => Err(DpapiV20KeyFailure::InvalidLocalState),
    }
}

fn map_v10_failure(failure: DpapiProfileKeyFailure) -> DpapiV20KeyFailure {
    match failure {
        DpapiProfileKeyFailure::NotConfigured => DpapiV20KeyFailure::NotConfigured,
        DpapiProfileKeyFailure::UnsafeCompanions => DpapiV20KeyFailure::UnsafeCompanions,
        DpapiProfileKeyFailure::InvalidLocalState => DpapiV20KeyFailure::InvalidLocalState,
        DpapiProfileKeyFailure::RecoveryFailed => DpapiV20KeyFailure::RecoveryFailed,
    }
}

fn user_dpapi_candidates(
    config: ChromiumDpapiConfig<'_>,
    sid: &str,
) -> Result<Vec<Zeroizing<[u8; 20]>>, DpapiProfileKeyFailure> {
    let mut values = Vec::with_capacity(6);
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
    Ok(values)
}

fn all_dpapi_candidates(
    config: ChromiumDpapiConfig<'_>,
    sid: &str,
) -> Result<Vec<Zeroizing<[u8; 20]>>, DpapiProfileKeyFailure> {
    let mut values = user_dpapi_candidates(config, sid)?;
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

fn staged_system_keys(
    input: &InputMessage,
    system_master_source: &str,
    cancelled: &AtomicBool,
    extract: &impl Fn(
        &Path,
        &Path,
        &[PathBuf],
        &[PathBuf],
        &AtomicBool,
    ) -> Result<(Zeroizing<[u8; 20]>, Zeroizing<[u8; 20]>), DpapiV20KeyFailure>,
) -> Result<Option<(Zeroizing<[u8; 20]>, Zeroizing<[u8; 20]>)>, DpapiV20KeyFailure> {
    let companion_sources = input.metadata.get("companion_source_paths");
    let mut hive_companions = Vec::new();
    for (index, staged) in input.companions.iter().enumerate() {
        let Some(name) = staged.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        let lower_name = name.to_ascii_lowercase();
        if matches!(
            lower_name.as_str(),
            "system"
                | "security"
                | "system.log1"
                | "system.log2"
                | "security.log1"
                | "security.log2"
        ) {
            let source_path = companion_sources
                .and_then(|value| companion_source_path(value, staged, index))
                .ok_or(DpapiV20KeyFailure::UnsafeCompanions)?;
            hive_companions.push((staged, source_path));
        }
    }
    if hive_companions.is_empty() {
        return Ok(None);
    }

    let primary_source = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .ok_or(DpapiV20KeyFailure::UnsafeCompanions)?;
    let root = windows_install_root(primary_source).ok_or(DpapiV20KeyFailure::UnsafeCompanions)?;
    let normalized_master = normalize_rel_path(system_master_source)?;
    let expected_master = format!("{root}windows/system32/microsoft/protect/s-1-5-18/");
    if !normalized_master.starts_with(&expected_master) {
        return Err(DpapiV20KeyFailure::UnsafeCompanions);
    }

    let expected_config = format!("{root}windows/system32/config/");
    let mut system = None;
    let mut security = None;
    let mut system_logs = Vec::new();
    let mut security_logs = Vec::new();
    let mut seen_logs = Vec::new();
    for (staged, source_path) in hive_companions {
        let normalized = normalize_rel_path(source_path)?;
        let Some(basename) = normalized.strip_prefix(&expected_config) else {
            return Err(DpapiV20KeyFailure::UnsafeCompanions);
        };
        match basename {
            "system" if system.replace(staged).is_none() => {}
            "security" if security.replace(staged).is_none() => {}
            "system.log1" | "system.log2" | "security.log1" | "security.log2" => {
                if seen_logs.iter().any(|name| name == basename) {
                    return Err(DpapiV20KeyFailure::UnsafeCompanions);
                }
                seen_logs.push(basename.to_owned());
                if basename.starts_with("system.") {
                    system_logs.push(staged.clone());
                } else {
                    security_logs.push(staged.clone());
                }
            }
            _ => return Err(DpapiV20KeyFailure::UnsafeCompanions),
        }
    }

    match (system, security) {
        (Some(system), Some(security)) => {
            extract(system, security, &system_logs, &security_logs, cancelled).map(Some)
        }
        _ => Err(DpapiV20KeyFailure::UnsafeCompanions),
    }
}

fn index_companions(input: &InputMessage) -> Result<IndexedCompanions, DpapiProfileKeyFailure> {
    let companion_sources = input.metadata.get("companion_source_paths");
    let mut local_state = Vec::new();
    let mut masterkeys = BTreeMap::new();
    for (index, companion) in input.companions.iter().enumerate() {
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
            let source = companion_sources
                .and_then(|value| companion_source_path(value, companion, index))
                .map(str::to_owned)
                .unwrap_or_else(|| companion.display().to_string());
            let (sid, path_guid) =
                protect_context(&source).ok_or(DpapiProfileKeyFailure::UnsafeCompanions)?;
            let filename_guid = normalized.to_ascii_lowercase();
            if !filename_guid.eq_ignore_ascii_case(&path_guid) {
                return Err(DpapiProfileKeyFailure::UnsafeCompanions);
            }
            if masterkeys
                .insert(
                    filename_guid,
                    MasterkeyCompanion {
                        staged_path: companion.clone(),
                        source_path: source,
                        sid,
                    },
                )
                .is_some()
            {
                return Err(DpapiProfileKeyFailure::UnsafeCompanions);
            }
        }
    }
    if local_state.len() != 1 || masterkeys.is_empty() {
        return Err(DpapiProfileKeyFailure::UnsafeCompanions);
    }
    Ok(IndexedCompanions {
        local_state: local_state.pop().unwrap(),
        masterkeys,
    })
}

fn companion_source_path<'a>(value: &'a Value, staged: &Path, index: usize) -> Option<&'a str> {
    if let Some(paths) = value.as_object() {
        let basename = staged.file_name()?.to_str()?;
        return paths.iter().find_map(|(name, value)| {
            name.eq_ignore_ascii_case(basename)
                .then(|| value.as_str())
                .flatten()
        });
    }
    value.as_array()?.get(index)?.as_str()
}

fn ensure_same_windows_user(
    input: &InputMessage,
    masterkey_source: &str,
) -> Result<(), DpapiV20KeyFailure> {
    let primary_user = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .and_then(windows_user_account);
    let masterkey_user = windows_user_account(masterkey_source);
    if let (Some(left), Some(right)) = (primary_user, masterkey_user)
        && !left.eq_ignore_ascii_case(&right)
    {
        return Err(DpapiV20KeyFailure::UnsafeCompanions);
    }
    Ok(())
}

fn windows_user_account(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts = normalized
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    let index = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Users"))?;
    let user = *parts.get(index + 1)?;
    if user == "." || user == ".." {
        return None;
    }
    Some(user.to_owned())
}

fn windows_install_root(source: &str) -> Option<String> {
    let lower = normalize_rel_path(source).ok()?;
    let marker = "/users/";
    if let Some(index) = lower.find(marker) {
        Some(lower[..index + 1].to_owned())
    } else if lower.starts_with("users/") {
        Some(String::new())
    } else {
        None
    }
}

fn normalize_rel_path(path: &str) -> Result<String, DpapiV20KeyFailure> {
    let normalized = path
        .replace('\\', "/")
        .to_ascii_lowercase()
        .trim_start_matches('/')
        .to_owned();
    if normalized
        .split('/')
        .any(|part| part == "." || part == "..")
    {
        return Err(DpapiV20KeyFailure::UnsafeCompanions);
    }
    Ok(normalized)
}

fn local_state_key_field(
    bytes: &[u8],
    pointer: &str,
) -> Result<Zeroizing<String>, DpapiProfileKeyFailure> {
    let root: Value =
        serde_json::from_slice(bytes).map_err(|_| DpapiProfileKeyFailure::InvalidLocalState)?;
    root.pointer(pointer)
        .and_then(Value::as_str)
        .filter(|value| value.len() <= MAX_ENCODED_KEY_BYTES)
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
    let normalized = path.replace('\\', "/");
    let parts = normalized
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.iter().any(|part| *part == "." || *part == "..") {
        return None;
    }
    let index = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Protect"))?;
    let sid = *parts.get(index + 1)?;
    if !valid_sid(sid) {
        return None;
    }
    let first = *parts.get(index + 2)?;
    let guid_part = match parts.get(index + 3) {
        None => first,
        Some(second) => {
            if !first.eq_ignore_ascii_case("User") || parts.get(index + 4).is_some() {
                return None;
            }
            *second
        }
    };
    let guid = normalize_guid_str(guid_part);
    is_guid(&guid).then_some((sid.to_owned(), guid))
}

fn valid_sid(value: &str) -> bool {
    let mut parts = value.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let mut count = 0_usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 3
}

fn normalize_guid_str(value: &str) -> String {
    value.trim_matches(['{', '}']).to_ascii_lowercase()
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

/// Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD decryption.
pub(crate) fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    let otk_block = Zeroizing::new(chacha20_block(key, 0, nonce));
    let mut otk = Zeroizing::new([0_u8; 32]);
    otk.copy_from_slice(&otk_block[..32]);
    let computed_tag = poly1305_aead_tag(&otk, aad, ciphertext);
    if !ct_eq_16(&computed_tag, expected_tag) {
        return Err(());
    }
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
}

#[cfg(test)]
pub(crate) fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let otk_block = Zeroizing::new(chacha20_block(key, 0, nonce));
    let mut otk = Zeroizing::new([0_u8; 32]);
    otk.copy_from_slice(&otk_block[..32]);
    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ciphertext);
    let tag = poly1305_aead_tag(&otk, aad, &ciphertext);
    (ciphertext, tag)
}

fn ct_eq_16(left: &[u8; 16], right: &[u8; 16]) -> bool {
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0_u32; 16];
    initial[0] = 0x6170_7865;
    initial[1] = 0x3320_646e;
    initial[2] = 0x7962_2d32;
    initial[3] = 0x6b20_6574;
    for index in 0..8 {
        initial[4 + index] = u32::from_le_bytes(
            key[index * 4..index * 4 + 4]
                .try_into()
                .expect("4-byte key word"),
        );
    }
    initial[12] = counter;
    for index in 0..3 {
        initial[13 + index] = u32::from_le_bytes(
            nonce[index * 4..index * 4 + 4]
                .try_into()
                .expect("4-byte nonce word"),
        );
    }

    let mut working = initial;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut output = [0_u8; 64];
    for index in 0..16 {
        let word = working[index].wrapping_add(initial[index]);
        output[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    output
}

fn chacha20_xor(key: &[u8; 32], mut counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for chunk in data.chunks_mut(64) {
        let block = Zeroizing::new(chacha20_block(key, counter, nonce));
        for (byte, mask) in chunk.iter_mut().zip(block.iter()) {
            *byte ^= *mask;
        }
        counter = counter.wrapping_add(1);
    }
}

fn poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac_data = Vec::with_capacity(aad.len() + ciphertext.len() + 48);
    mac_data.extend_from_slice(aad);
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    mac_data.extend(std::iter::repeat_n(0_u8, aad_pad));
    mac_data.extend_from_slice(ciphertext);
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    mac_data.extend(std::iter::repeat_n(0_u8, ct_pad));
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305_mac(otk, &mac_data)
}

fn poly1305_mac(otk: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut r = Zeroizing::new([0_u8; 16]);
    r.copy_from_slice(&otk[..16]);
    r[3] &= 0x0f;
    r[7] &= 0x0f;
    r[11] &= 0x0f;
    r[15] &= 0x0f;
    r[4] &= 0xfc;
    r[8] &= 0xfc;
    r[12] &= 0xfc;

    let r0 = (u32::from_le_bytes([r[0], r[1], r[2], r[3]]) & 0x03ff_ffff) as u64;
    let r1 = ((u32::from_le_bytes([r[3], r[4], r[5], r[6]]) >> 2) & 0x03ff_ffff) as u64;
    let r2 = ((u32::from_le_bytes([r[6], r[7], r[8], r[9]]) >> 4) & 0x03ff_ffff) as u64;
    let r3 = ((u32::from_le_bytes([r[9], r[10], r[11], r[12]]) >> 6) & 0x03ff_ffff) as u64;
    let r4 = ((u32::from_le_bytes([r[12], r[13], r[14], r[15]]) >> 8) & 0x03ff_ffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0 = 0_u64;
    let mut h1 = 0_u64;
    let mut h2 = 0_u64;
    let mut h3 = 0_u64;
    let mut h4 = 0_u64;

    for chunk in message.chunks(16) {
        let (block, hibit) = if chunk.len() == 16 {
            let mut b = [0_u8; 16];
            b.copy_from_slice(chunk);
            (b, 1_u64 << 24)
        } else {
            let mut b = [0_u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            b[chunk.len()] = 1;
            (b, 0_u64)
        };

        h0 += (u32::from_le_bytes([block[0], block[1], block[2], block[3]]) & 0x03ff_ffff) as u64;
        h1 += ((u32::from_le_bytes([block[3], block[4], block[5], block[6]]) >> 2) & 0x03ff_ffff)
            as u64;
        h2 += ((u32::from_le_bytes([block[6], block[7], block[8], block[9]]) >> 4) & 0x03ff_ffff)
            as u64;
        h3 += ((u32::from_le_bytes([block[9], block[10], block[11], block[12]]) >> 6) & 0x03ff_ffff)
            as u64;
        h4 += ((u32::from_le_bytes([block[12], block[13], block[14], block[15]]) >> 8) as u64)
            | hibit;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    let inv_mask = !mask;
    h0 = (h0 & inv_mask) | (g0 & mask);
    h1 = (h1 & inv_mask) | (g1 & mask);
    h2 = (h2 & inv_mask) | (g2 & mask);
    h3 = (h3 & inv_mask) | (g3 & mask);
    h4 = (h4 & inv_mask) | (g4 & mask);

    let s0 = u32::from_le_bytes(otk[16..20].try_into().expect("4-byte s0")) as u64;
    let s1 = u32::from_le_bytes(otk[20..24].try_into().expect("4-byte s1")) as u64;
    let s2 = u32::from_le_bytes(otk[24..28].try_into().expect("4-byte s2")) as u64;
    let s3 = u32::from_le_bytes(otk[28..32].try_into().expect("4-byte s3")) as u64;

    let f0 = ((h0 | (h1 << 26)) as u32 as u64) + s0;
    let f1 = (((h1 >> 6) | (h2 << 20)) as u32 as u64) + s1 + (f0 >> 32);
    let f2 = (((h2 >> 12) | (h3 << 14)) as u32 as u64) + s2 + (f1 >> 32);
    let f3 = (((h3 >> 18) | (h4 << 8)) as u32 as u64) + s3 + (f2 >> 32);

    let mut tag = [0_u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::Aes256;
    use cbc::cipher::{
        BlockEncryptMut, KeyIvInit,
        block_padding::{NoPadding, Pkcs7},
    };
    use hmac::{Hmac, Mac};
    use serde_json::{Map, json};
    use sha1::{Digest as _, Sha1};
    use sha2::Sha512;

    const DPAPI_PROVIDER_GUID: [u8; 16] = [
        0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97,
        0xeb,
    ];

    fn decode_hex(hex: &str) -> Vec<u8> {
        let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        cleaned
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).expect("valid hex")
            })
            .collect()
    }

    fn ms_derive_sha512(passphrase: &[u8], salt: &[u8], rounds: u32, output_bytes: usize) -> Vec<u8> {
        let mut output = Vec::with_capacity(output_bytes);
        let base_mac = <Hmac<Sha512> as Mac>::new_from_slice(passphrase).unwrap();
        let mut counter = 1_u32;
        while output.len() < output_bytes {
            let mut mac = base_mac.clone();
            mac.update(salt);
            mac.update(&counter.to_be_bytes());
            counter += 1;
            let mut derived: [u8; 64] = mac.finalize().into_bytes().into();
            for _ in 1..rounds {
                let mut mac = base_mac.clone();
                mac.update(&derived);
                let actual: [u8; 64] = mac.finalize().into_bytes().into();
                for (left, right) in derived.iter_mut().zip(actual.iter()) {
                    *left ^= *right;
                }
            }
            output.extend_from_slice(&derived);
        }
        output.truncate(output_bytes);
        output
    }

    fn build_synthetic_masterkey(guid: &str, prekey: &[u8; 20], master_key: &[u8; 64]) -> Vec<u8> {
        let salt = [0x31_u8; 16];
        let hmac_salt = [0x57_u8; 16];
        let mut first = <Hmac<Sha512> as Mac>::new_from_slice(prekey).unwrap();
        first.update(&hmac_salt);
        let first = first.finalize().into_bytes();
        let mut verifier = <Hmac<Sha512> as Mac>::new_from_slice(&first).unwrap();
        verifier.update(master_key);
        let stored = verifier.finalize().into_bytes();
        let mut clear = Vec::with_capacity(144);
        clear.extend_from_slice(&hmac_salt);
        clear.extend_from_slice(&stored);
        clear.extend_from_slice(master_key);
        let derived = ms_derive_sha512(prekey, &salt, 100, 48);
        let encrypted = cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..])
            .unwrap()
            .encrypt_padded_vec_mut::<NoPadding>(&clear);
        let mut subfield = Vec::new();
        subfield.extend_from_slice(&2_u32.to_le_bytes());
        subfield.extend_from_slice(&salt);
        subfield.extend_from_slice(&100_u32.to_le_bytes());
        subfield.extend_from_slice(&0x800e_u32.to_le_bytes());
        subfield.extend_from_slice(&0x6610_u32.to_le_bytes());
        subfield.extend_from_slice(&encrypted);
        let mut file = vec![0_u8; 128];
        file[..4].copy_from_slice(&2_u32.to_le_bytes());
        let guid_utf16: Vec<u8> = guid.encode_utf16().flat_map(u16::to_le_bytes).collect();
        file[12..12 + guid_utf16.len()].copy_from_slice(&guid_utf16);
        file[96..104].copy_from_slice(&(subfield.len() as u64).to_le_bytes());
        file.extend_from_slice(&subfield);
        file
    }

    fn guid_to_mixed_endian(guid: &str) -> [u8; 16] {
        let parts: Vec<&str> = guid.split('-').collect();
        let d1 = u32::from_str_radix(parts[0], 16).unwrap();
        let d2 = u16::from_str_radix(parts[1], 16).unwrap();
        let d3 = u16::from_str_radix(parts[2], 16).unwrap();
        let d4 = decode_hex(parts[3]);
        let d5 = decode_hex(parts[4]);
        let mut out = [0_u8; 16];
        out[0..4].copy_from_slice(&d1.to_le_bytes());
        out[4..6].copy_from_slice(&d2.to_le_bytes());
        out[6..8].copy_from_slice(&d3.to_le_bytes());
        out[8..10].copy_from_slice(&d4);
        out[10..16].copy_from_slice(&d5);
        out
    }

    fn build_synthetic_dpapi_blob(
        guid: &str,
        master_key: &[u8; 64],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let salt = [0x22_u8; 32];
        let hmac_salt = [0x33_u8; 32];
        let key_hash = Sha1::digest(master_key);
        let mut session_mac = <Hmac<Sha512> as Mac>::new_from_slice(&key_hash).unwrap();
        session_mac.update(&salt);
        let session_key = session_mac.finalize().into_bytes();
        let iv = [0_u8; 16];
        let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&session_key[..32], &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let mut blob = Vec::new();
        blob.extend_from_slice(&1_u32.to_le_bytes()); // version
        blob.extend_from_slice(&DPAPI_PROVIDER_GUID);
        blob.extend_from_slice(&1_u32.to_le_bytes()); // mk_version (offset 20)
        blob.extend_from_slice(&guid_to_mixed_endian(guid));
        blob.extend_from_slice(&0_u32.to_le_bytes()); // flags
        blob.extend_from_slice(&2_u32.to_le_bytes()); // desc_len
        blob.extend_from_slice(&[0_u8, 0_u8]); // empty UTF-16LE NUL
        blob.extend_from_slice(&0x6610_u32.to_le_bytes()); // CALG_AES_256
        blob.extend_from_slice(&256_u32.to_le_bytes());
        blob.extend_from_slice(&(salt.len() as u32).to_le_bytes());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&0_u32.to_le_bytes()); // hmac_key len
        blob.extend_from_slice(&0x800e_u32.to_le_bytes()); // CALG_SHA_512
        blob.extend_from_slice(&512_u32.to_le_bytes());
        blob.extend_from_slice(&(hmac_salt.len() as u32).to_le_bytes());
        blob.extend_from_slice(&hmac_salt);
        blob.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        blob.extend_from_slice(&ciphertext);

        let mut sign_mac = <Hmac<Sha512> as Mac>::new_from_slice(&key_hash).unwrap();
        sign_mac.update(&hmac_salt);
        sign_mac.update(&blob[20..]);
        let sign = sign_mac.finalize().into_bytes();
        blob.extend_from_slice(&(sign.len() as u32).to_le_bytes());
        blob.extend_from_slice(&sign);
        blob
    }

    fn build_abe_layer3(header: &[u8], ct_payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(header);
        out.extend_from_slice(&(ct_payload.len() as u32).to_le_bytes());
        out.extend_from_slice(ct_payload);
        out
    }

    #[test]
    fn rfc8439_poly1305_and_aead_known_answer_vectors() {
        // RFC 8439 §2.5.2 Poly1305 test vector.
        let otk: [u8; 32] = decode_hex(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        )
        .try_into()
        .unwrap();
        let msg = b"Cryptographic Forum Research Group";
        let expected_mac = decode_hex("a8061dc1305136c6c22b8baf0c0127a9");
        assert_eq!(poly1305_mac(&otk, msg).as_slice(), expected_mac.as_slice());

        // RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 test vector.
        let key: [u8; 32] = decode_hex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = decode_hex("070000004041424344454647").try_into().unwrap();
        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = decode_hex(
            "d31a8d34648e60db7b86afbc53ef7ec2\
             a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58\
             fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b\
             6116",
        );
        let expected_tag: [u8; 16] = decode_hex("1ae10b594f09e26a7e902ecbd0600691")
            .try_into()
            .unwrap();

        let (ct, tag) = chacha20_poly1305_encrypt(&key, &nonce, &aad, plaintext);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);

        let decrypted =
            chacha20_poly1305_decrypt(&key, &nonce, &aad, &expected_ct, &expected_tag).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);

        // Tampered tag or ciphertext must fail authentication.
        let mut bad_tag = expected_tag;
        bad_tag[15] ^= 1;
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &aad, &expected_ct, &bad_tag).is_err());
        let mut bad_ct = expected_ct;
        bad_ct[0] ^= 1;
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &aad, &bad_ct, &expected_tag).is_err());
    }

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
        let indexed = index_companions(&input).unwrap();
        assert_eq!(
            indexed
                .masterkeys
                .get("00000000-0000-0000-0000-000000000001")
                .unwrap()
                .sid,
            "S-1-5-21-1"
        );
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
            index_companions(&input).unwrap_err(),
            DpapiProfileKeyFailure::UnsafeCompanions
        );
        input.companions.clear();
        assert_eq!(
            index_companions(&input).unwrap_err(),
            DpapiProfileKeyFailure::UnsafeCompanions
        );
    }

    #[test]
    fn unwraps_three_layer_abe_flag1_and_flag2_and_rejects_flag3_and_tamper() {
        let sys_guid = "11111111-2222-3333-4444-555555555555";
        let user_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let sys_prekey = [0x11_u8; 20];
        let user_prekey = [0x42_u8; 20];
        let sys_mk = [0x77_u8; 64];
        let user_mk = [0x88_u8; 64];
        let v20_profile_key: [u8; 32] = core::array::from_fn(|i| 0xA0 + i as u8);

        let dir = tempfile::tempdir().unwrap();
        let sys_mk_path = dir.path().join(sys_guid);
        let user_mk_path = dir.path().join(user_guid);
        let local_state_path = dir.path().join("Local State");
        std::fs::write(&sys_mk_path, build_synthetic_masterkey(sys_guid, &sys_prekey, &sys_mk))
            .unwrap();
        std::fs::write(
            &user_mk_path,
            build_synthetic_masterkey(user_guid, &user_prekey, &user_mk),
        )
        .unwrap();

        let make_input = |local_state_json: &str| {
            std::fs::write(&local_state_path, local_state_json).unwrap();
            InputMessage {
                input_id: "abe-test".into(),
                object_id: None,
                staged_path: dir.path().join("Cookies"),
                companions: vec![
                    local_state_path.clone(),
                    sys_mk_path.clone(),
                    user_mk_path.clone(),
                ],
                metadata: Map::from_iter([
                    (
                        "source_path".into(),
                        json!("C:/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Network/Cookies"),
                    ),
                    (
                        "companion_source_paths".into(),
                        json!({
                            "Local State": "C:/Users/alice/AppData/Local/Google/Chrome/User Data/Local State",
                            (sys_guid): format!("C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/{sys_guid}"),
                            (user_guid): format!("C:/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/{user_guid}")
                        }),
                    ),
                ]),
            }
        };

        let wrap_appb = |layer3: &[u8]| -> String {
            let l2 = build_synthetic_dpapi_blob(user_guid, &user_mk, layer3);
            let l1 = build_synthetic_dpapi_blob(sys_guid, &sys_mk, &l2);
            let mut appb = b"APPB".to_vec();
            appb.extend_from_slice(&l1);
            format!(
                r#"{{"os_crypt":{{"app_bound_encrypted_key":"{}"}}}}"#,
                STANDARD.encode(&appb)
            )
        };

        // Flag 1: AES-256-GCM with Chrome default ABE key.
        let iv1 = [0x09_u8; 12];
        let aes_cipher = Aes256Gcm::new_from_slice(&CHROME_ABE_AES_256_GCM_KEY).unwrap();
        let mut ct1 = vec![ABE_FLAG_AES_256_GCM];
        ct1.extend_from_slice(&iv1);
        ct1.extend_from_slice(
            &aes_cipher
                .encrypt(Nonce::from_slice(&iv1), v20_profile_key.as_slice())
                .unwrap(),
        );
        let input1 = make_input(&wrap_appb(&build_abe_layer3(b"validation-header", &ct1)));
        let cfg = ChromiumDpapiConfig {
            prekey: Some(&user_prekey),
            system_user_key: Some(&sys_prekey),
            ..Default::default()
        };
        let recovered1 =
            recover_v20_profile_key(&input1, cfg, None, &AtomicBool::new(false)).unwrap();
        assert_eq!(*recovered1, v20_profile_key);

        // Wrong custom ABE key fails authentication cleanly.
        let wrong_abe = [0x55_u8; 32];
        assert_eq!(
            recover_v20_profile_key(&input1, cfg, Some(&wrong_abe), &AtomicBool::new(false))
                .unwrap_err(),
            DpapiV20KeyFailure::RecoveryFailed
        );

        // Flag 2: ChaCha20-Poly1305 with custom ABE key (Edge/Brave).
        let custom_abe = [0x66_u8; 32];
        let nonce2 = [0x12_u8; 12];
        let (ct2_bytes, tag2) =
            chacha20_poly1305_encrypt(&custom_abe, &nonce2, &[], &v20_profile_key);
        let mut ct2 = vec![ABE_FLAG_CHACHA20_POLY1305];
        ct2.extend_from_slice(&nonce2);
        ct2.extend_from_slice(&ct2_bytes);
        ct2.extend_from_slice(&tag2);
        let input2 = make_input(&wrap_appb(&build_abe_layer3(b"edge-validation", &ct2)));
        let recovered2 =
            recover_v20_profile_key(&input2, cfg, Some(&custom_abe), &AtomicBool::new(false))
                .unwrap();
        assert_eq!(*recovered2, v20_profile_key);

        // Flag 2 with Chrome default key when custom key is omitted.
        let (ct2_def_bytes, tag2_def) = chacha20_poly1305_encrypt(
            &CHROME_ABE_CHACHA20_POLY1305_KEY,
            &nonce2,
            &[],
            &v20_profile_key,
        );
        let mut ct2_def = vec![ABE_FLAG_CHACHA20_POLY1305];
        ct2_def.extend_from_slice(&nonce2);
        ct2_def.extend_from_slice(&ct2_def_bytes);
        ct2_def.extend_from_slice(&tag2_def);
        let input2_def = make_input(&wrap_appb(&build_abe_layer3(b"chrome-v2", &ct2_def)));
        let recovered2_def =
            recover_v20_profile_key(&input2_def, cfg, None, &AtomicBool::new(false)).unwrap();
        assert_eq!(*recovered2_def, v20_profile_key);

        // Tampered tag fails authentication.
        let mut ct2_tampered = ct2_def.clone();
        *ct2_tampered.last_mut().unwrap() ^= 0x80;
        let input2_bad = make_input(&wrap_appb(&build_abe_layer3(b"chrome-v2", &ct2_tampered)));
        assert_eq!(
            recover_v20_profile_key(&input2_bad, cfg, None, &AtomicBool::new(false)).unwrap_err(),
            DpapiV20KeyFailure::RecoveryFailed
        );

        // Trailing garbage in Layer 3 fails closed.
        let mut trailing = build_abe_layer3(b"hdr", &ct1);
        trailing.push(0x00);
        let input_trailing = make_input(&wrap_appb(&trailing));
        assert_eq!(
            recover_v20_profile_key(&input_trailing, cfg, None, &AtomicBool::new(false))
                .unwrap_err(),
            DpapiV20KeyFailure::InvalidLocalState
        );

        // Flag 3: CNG/TPM fails closed with explicit CngUnsupported.
        let mut ct3 = vec![ABE_FLAG_CNG_AES_256_GCM];
        ct3.extend_from_slice(&[0x33_u8; 32 + 12 + 32 + 16]);
        let input3 = make_input(&wrap_appb(&build_abe_layer3(b"cng-hdr", &ct3)));
        assert_eq!(
            recover_v20_profile_key(&input3, cfg, None, &AtomicBool::new(false)).unwrap_err(),
            DpapiV20KeyFailure::CngUnsupported
        );

        // Staged SYSTEM+SECURITY hive handoff derives DPAPI_SYSTEM transiently.
        let mut input_hives = make_input(&wrap_appb(&build_abe_layer3(b"hive-hdr", &ct1)));
        let sys_hive = dir.path().join("SYSTEM");
        let sec_hive = dir.path().join("SECURITY");
        std::fs::write(&sys_hive, b"synthetic").unwrap();
        std::fs::write(&sec_hive, b"synthetic").unwrap();
        input_hives.companions.push(sys_hive);
        input_hives.companions.push(sec_hive);
        let paths = input_hives
            .metadata
            .get_mut("companion_source_paths")
            .unwrap()
            .as_object_mut()
            .unwrap();
        paths.insert("SYSTEM".into(), json!("C:/Windows/System32/config/SYSTEM"));
        paths.insert(
            "SECURITY".into(),
            json!("C:/Windows/System32/config/SECURITY"),
        );
        let user_only_cfg = ChromiumDpapiConfig {
            prekey: Some(&user_prekey),
            ..Default::default()
        };
        let recovered_hive = recover_v20_profile_key_with(
            &input_hives,
            user_only_cfg,
            None,
            &AtomicBool::new(false),
            &|system, security, s_logs, sec_logs, _| {
                assert_eq!(system.file_name().unwrap(), "SYSTEM");
                assert_eq!(security.file_name().unwrap(), "SECURITY");
                assert!(s_logs.is_empty() && sec_logs.is_empty());
                Ok((Zeroizing::new([0x00; 20]), Zeroizing::new(sys_prekey)))
            },
        )
        .unwrap();
        assert_eq!(*recovered_hive, v20_profile_key);

        // Foreign-installation hives must fail closed.
        let mut input_foreign = input_hives.clone();
        input_foreign
            .metadata
            .get_mut("companion_source_paths")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("SYSTEM".into(), json!("D:/Windows/System32/config/SYSTEM"));
        assert_eq!(
            recover_v20_profile_key_with(
                &input_foreign,
                user_only_cfg,
                None,
                &AtomicBool::new(false),
                &|_, _, _, _, _| unreachable!("foreign hive must never be parsed"),
            )
            .unwrap_err(),
            DpapiV20KeyFailure::UnsafeCompanions
        );

        // Cross-user Layer 2 masterkey must fail closed.
        let mut input_cross_user = make_input(&wrap_appb(&build_abe_layer3(b"hdr", &ct1)));
        input_cross_user
            .metadata
            .get_mut("companion_source_paths")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(
                user_guid.into(),
                json!(format!(
                    "C:/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1002/{user_guid}"
                )),
            );
        assert_eq!(
            recover_v20_profile_key(&input_cross_user, cfg, None, &AtomicBool::new(false))
                .unwrap_err(),
            DpapiV20KeyFailure::UnsafeCompanions
        );
    }
}
