//! Bounded offline Windows DPAPI blob & master-key companion recovery helper.
//!
//! Uses `martyrdom-windows-dpapi` for authenticated master-key decryption and
//! classic DPAPI blob verification. Never emits or logs key material.

use std::{
    path::Path,
    sync::atomic::AtomicBool,
};

use martyrdom_windows_dpapi::{
    DPAPI_MAX_MASTERKEY_FILE_BYTES, decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file,
    derive_dpapi_prekeys_from_nt_hash, derive_dpapi_prekeys_from_password,
    parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{InputMessage, PluginError, RecoveryConfig, check_cancelled, read_bounded_regular_file};

pub const DPAPI_PROVIDER_PREFIX: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0,
    0x4f, 0xc2, 0x97, 0xeb,
];

const MAX_DECODED_SECRET_BYTES: usize = 64 * 1024;

pub enum DpapiOutcome {
    Decrypted {
        master_key_guid: String,
        password: Zeroizing<String>,
    },
    Locked {
        master_key_guid: String,
    },
    WrongPassword {
        master_key_guid: String,
    },
}

pub fn looks_like_dpapi_blob(bytes: &[u8]) -> bool {
    bytes.len() >= DPAPI_PROVIDER_PREFIX.len() + 24 && bytes.starts_with(DPAPI_PROVIDER_PREFIX)
}

/// Normalize a GUID string into lowercase canonical `8-4-4-4-12` format.
pub fn canonical_guid(value: &str) -> Option<String> {
    let trimmed = value.trim().trim_matches(['{', '}']);
    if trimmed.len() != 36 {
        return None;
    }
    let valid = trimmed.bytes().enumerate().all(|(idx, b)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    });
    valid.then(|| trimmed.to_ascii_lowercase())
}

/// Parse metadata and optionally decrypt a classic DPAPI blob using staged
/// master-key companions and ephemeral recovery material from `config`.
pub fn recover_classic_dpapi_password(
    blob: &[u8],
    entropy: Option<&[u8]>,
    input: &InputMessage,
    config: &RecoveryConfig,
    allow_machine_scope: bool,
    cancelled: &AtomicBool,
) -> Result<DpapiOutcome, PluginError> {
    check_cancelled(cancelled)?;
    let meta = parse_classic_dpapi_blob_metadata(blob).map_err(|_| PluginError::Malformed)?;
    let guid = canonical_guid(&meta.masterkey_guid).ok_or(PluginError::Malformed)?;

    if !config.has_dpapi_material() {
        return Ok(DpapiOutcome::Locked {
            master_key_guid: guid,
        });
    }

    let primary_source = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    let primary_user = extract_windows_user(primary_source);

    let Some(matched) = find_matching_masterkey_companion(
        &guid,
        input,
        primary_user.as_deref(),
        allow_machine_scope,
    )?
    else {
        return Ok(DpapiOutcome::Locked {
            master_key_guid: guid,
        });
    };

    let mut candidates: Vec<Zeroizing<[u8; 20]>> = Vec::new();
    if let Some(prekey) = config.dpapi_prekey() {
        candidates.push(Zeroizing::new(*prekey));
    }
    if let Some(sid) = matched.sid.as_deref() {
        if let Some(password) = config.dpapi_password() {
            if let Ok(keys) = derive_dpapi_prekeys_from_password(password, sid) {
                candidates.push(keys.local);
                candidates.push(keys.domain);
                candidates.push(keys.protected_user);
            }
        }
        if let Some(nt_hash) = config.dpapi_nt_hash() {
            if let Ok(keys) = derive_dpapi_prekeys_from_nt_hash(nt_hash, sid) {
                candidates.push(keys.domain);
                candidates.push(keys.protected_user);
            }
        }
    }

    if candidates.is_empty() {
        return Ok(DpapiOutcome::Locked {
            master_key_guid: guid,
        });
    }

    for candidate in &candidates {
        check_cancelled(cancelled)?;
        if let Ok(master) = decrypt_dpapi_masterkey_file(&matched.bytes, candidate) {
            if let Ok(plaintext) = decrypt_classic_dpapi_blob(blob, &master.key, entropy) {
                if let Some(password) = decode_dpapi_password_bytes(&plaintext) {
                    return Ok(DpapiOutcome::Decrypted {
                        master_key_guid: guid,
                        password,
                    });
                }
            }
        }
    }

    Ok(DpapiOutcome::WrongPassword {
        master_key_guid: guid,
    })
}

struct MatchedMasterKey {
    bytes: Zeroizing<Vec<u8>>,
    sid: Option<String>,
}

fn find_matching_masterkey_companion(
    target_guid: &str,
    input: &InputMessage,
    primary_user: Option<&str>,
    allow_machine_scope: bool,
) -> Result<Option<MatchedMasterKey>, PluginError> {
    for (idx, companion) in input.companions.iter().enumerate() {
        let Some(fname) = companion.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if canonical_guid(fname).as_deref() != Some(target_guid) {
            continue;
        }

        let companion_source = resolve_companion_source_path(&input.metadata, companion, idx);
        let source_for_context = companion_source
            .as_deref()
            .unwrap_or_else(|| companion.to_str().unwrap_or(""));

        if source_for_context.contains("..") {
            return Err(PluginError::InvalidContext);
        }

        let companion_user = extract_windows_user(source_for_context);
        let sid = extract_sid_from_path(source_for_context)
            .or_else(|| extract_sid_from_path(&companion.to_string_lossy()));

        let is_machine_sid = sid.as_deref().is_some_and(|s| s == "S-1-5-18");

        if let (Some(p_user), Some(c_user)) = (primary_user, companion_user.as_deref()) {
            if !p_user.eq_ignore_ascii_case(c_user) {
                return Err(PluginError::InvalidContext);
            }
        } else if is_machine_sid && !allow_machine_scope {
            return Err(PluginError::InvalidContext);
        }

        let bytes = Zeroizing::new(read_bounded_regular_file(
            companion,
            DPAPI_MAX_MASTERKEY_FILE_BYTES as u64,
        )?);
        let header = parse_dpapi_masterkey_file(&bytes).map_err(|_| PluginError::Malformed)?;
        if canonical_guid(&header.guid).as_deref() != Some(target_guid) {
            return Err(PluginError::InvalidContext);
        }

        return Ok(Some(MatchedMasterKey { bytes, sid }));
    }
    Ok(None)
}

fn resolve_companion_source_path(
    metadata: &Map<String, Value>,
    staged: &Path,
    index: usize,
) -> Option<String> {
    let value = metadata.get("companion_source_paths")?;
    match value {
        Value::Array(arr) => arr.get(index).and_then(Value::as_str).map(str::to_owned),
        Value::Object(map) => {
            let name = staged.file_name()?.to_str()?;
            let mut matches = map.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
            let first = matches.next()?.1.as_str()?.to_owned();
            if matches.next().is_some() {
                return None;
            }
            Some(first)
        }
        _ => None,
    }
}

pub fn extract_windows_user(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    if let Some(pos) = parts
        .iter()
        .position(|p| p.eq_ignore_ascii_case("Users") || p.eq_ignore_ascii_case("Documents and Settings"))
    {
        let user = parts.get(pos + 1)?;
        if !user.is_empty() && user.len() <= 256 && *user != "." && *user != ".." {
            return Some(user.to_ascii_lowercase());
        }
    }
    None
}

fn extract_sid_from_path(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    for part in parts.iter().rev() {
        if is_valid_sid(part) {
            return Some((*part).to_owned());
        }
    }
    None
}

fn is_valid_sid(value: &str) -> bool {
    if !value.starts_with("S-") {
        return false;
    }
    let parts: Vec<&str> = value[2..].split('-').collect();
    parts.len() >= 3
        && parts
            .iter()
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

/// Decode DPAPI-decrypted password bytes (UTF-16LE or UTF-8) into a zeroizing string.
pub fn decode_dpapi_password_bytes(bytes: &[u8]) -> Option<Zeroizing<String>> {
    if bytes.is_empty() || bytes.len() > MAX_DECODED_SECRET_BYTES {
        return None;
    }

    let looks_utf16le = bytes.len() >= 2
        && bytes.len() % 2 == 0
        && (bytes.ends_with(&[0, 0])
            || bytes
                .chunks_exact(2)
                .any(|pair| pair[0] != 0 && pair[1] == 0));

    if looks_utf16le {
        if let Some(decoded) = try_decode_utf16le(bytes) {
            return Some(decoded);
        }
    }

    if let Some(decoded) = try_decode_utf8(bytes) {
        return Some(decoded);
    }

    if bytes.len() % 2 == 0 {
        return try_decode_utf16le(bytes);
    }

    None
}

fn try_decode_utf16le(bytes: &[u8]) -> Option<Zeroizing<String>> {
    let units = Zeroizing::new(
        bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    let mut text = Zeroizing::new(String::from_utf16(&units).ok()?);
    while text.ends_with('\0') {
        text.pop();
    }
    if text.is_empty() || text.contains('\0') {
        return None;
    }
    Some(text)
}

fn try_decode_utf8(bytes: &[u8]) -> Option<Zeroizing<String>> {
    let trimmed = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    let text = std::str::from_utf8(trimmed).ok()?;
    let trimmed_text = text.trim_end_matches('\0');
    if trimmed_text.is_empty() || trimmed_text.contains('\0') {
        return None;
    }
    Some(Zeroizing::new(trimmed_text.to_owned()))
}
