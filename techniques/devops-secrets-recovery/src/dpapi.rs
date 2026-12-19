//! Bounded offline Windows DPAPI master-key companion resolution for SSMS recovery.

use crate::{
    InputMessage, PluginError, RecoveryConfig, check, companion_source_path, read_bounded,
    validate_path_no_traversal,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use martyrdom_windows_dpapi::{
    DpapiCryptoError, decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file,
    derive_dpapi_prekeys_from_nt_hash, derive_dpapi_prekeys_from_password,
    parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

pub const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;
const MAX_PASSWORD_B64_BYTES: usize = 256 * 1024;
const MAX_SECRET_CHARS: usize = 4096;

struct StagedMasterKey {
    staged_path: PathBuf,
    sid: String,
    guid: String,
}

pub enum MasterKeyResolution {
    Missing,
    Locked,
    Decrypted {
        key: Zeroizing<[u8; 64]>,
    },
}

pub struct MasterKeyStore {
    companions_by_guid: HashMap<String, StagedMasterKey>,
    cache: HashMap<String, MasterKeyResolution>,
}

impl MasterKeyStore {
    pub fn from_input(input: &InputMessage, source: &str) -> Result<Self, PluginError> {
        let owner_user = extract_windows_user(source)?;
        let mut companions_by_guid = HashMap::new();

        if !input.companions.is_empty() {
            let companion_sources = input.metadata.get("companion_source_paths");

            for (index, staged_path) in input.companions.iter().enumerate() {
                let comp_source_owned: String;
                let comp_source = if let Some(sources) = companion_sources {
                    companion_source_path(sources, staged_path, index)?
                } else {
                    comp_source_owned = staged_path.to_string_lossy().into_owned();
                    comp_source_owned.as_str()
                };
                validate_path_no_traversal(comp_source)?;

                let Some(ctx) = masterkey_context(comp_source)? else {
                    continue;
                };

                if let Some(ref owner) = owner_user
                    && ctx.user.as_deref() != Some(owner.as_str())
                {
                    continue;
                }

                if companions_by_guid.contains_key(&ctx.guid) {
                    return Err(PluginError::InvalidContext);
                }

                companions_by_guid.insert(
                    ctx.guid.clone(),
                    StagedMasterKey {
                        staged_path: staged_path.clone(),
                        sid: ctx.sid,
                        guid: ctx.guid,
                    },
                );
            }
        }

        Ok(Self {
            companions_by_guid,
            cache: HashMap::new(),
        })
    }

    pub fn resolve(
        &mut self,
        guid: &str,
        config: &RecoveryConfig,
        cancelled: &AtomicBool,
    ) -> Result<&MasterKeyResolution, PluginError> {
        if !self.cache.contains_key(guid) {
            let resolution = self.decrypt_uncached(guid, config, cancelled)?;
            self.cache.insert(guid.to_owned(), resolution);
        }
        Ok(self
            .cache
            .get(guid)
            .expect("cached masterkey entry must exist"))
    }

    fn decrypt_uncached(
        &self,
        guid: &str,
        config: &RecoveryConfig,
        cancelled: &AtomicBool,
    ) -> Result<MasterKeyResolution, PluginError> {
        let Some(staged) = self.companions_by_guid.get(guid) else {
            return Ok(MasterKeyResolution::Missing);
        };

        check(cancelled)?;
        let master_bytes = Zeroizing::new(read_bounded(&staged.staged_path, MAX_MASTERKEY_BYTES)?);
        let parsed =
            parse_dpapi_masterkey_file(&master_bytes).map_err(|_| PluginError::InvalidContext)?;
        if normalize_guid(&parsed.guid).as_deref() != Some(staged.guid.as_str()) {
            return Err(PluginError::InvalidContext);
        }

        let candidates = build_prekey_candidates(config, &staged.sid)?;
        let mut recovered: Option<Zeroizing<[u8; 64]>> = None;

        for candidate in candidates {
            check(cancelled)?;
            match decrypt_dpapi_masterkey_file(&master_bytes, &candidate) {
                Ok(mk) => {
                    if let Some(existing) = &recovered {
                        if existing.as_ref() != mk.key.as_ref() {
                            return Err(PluginError::InvalidContext);
                        }
                    } else {
                        recovered = Some(mk.key);
                    }
                }
                Err(DpapiCryptoError::Integrity | DpapiCryptoError::Decryption) => {}
                Err(_) => return Err(PluginError::InvalidContext),
            }
        }

        match recovered {
            Some(key) => Ok(MasterKeyResolution::Decrypted { key }),
            None => Ok(MasterKeyResolution::Locked),
        }
    }
}

pub enum DpapiPasswordResult {
    Decrypted {
        password: Zeroizing<String>,
        master_key_guid: String,
    },
    Locked {
        master_key_guid: String,
    },
    Failed {
        master_key_guid: Option<String>,
    },
    Empty {
        master_key_guid: String,
    },
}

pub fn try_decrypt_dpapi_b64_password(
    encoded_b64: &str,
    config: &RecoveryConfig,
    masterkeys: &mut MasterKeyStore,
    cancelled: &AtomicBool,
) -> Result<DpapiPasswordResult, PluginError> {
    let Some(blob) = decode_dpapi_base64(encoded_b64) else {
        return Ok(DpapiPasswordResult::Failed {
            master_key_guid: None,
        });
    };

    let Ok(blob_meta) = parse_classic_dpapi_blob_metadata(&blob) else {
        return Ok(DpapiPasswordResult::Failed {
            master_key_guid: None,
        });
    };

    let guid = blob_meta.masterkey_guid;
    if !config.has_dpapi_unlock_material() {
        return Ok(DpapiPasswordResult::Locked {
            master_key_guid: guid,
        });
    }

    match masterkeys.resolve(&guid, config, cancelled)? {
        MasterKeyResolution::Missing => Ok(DpapiPasswordResult::Locked {
            master_key_guid: guid,
        }),
        MasterKeyResolution::Locked => Ok(DpapiPasswordResult::Failed {
            master_key_guid: Some(guid),
        }),
        MasterKeyResolution::Decrypted { key } => match decrypt_classic_dpapi_blob(&blob, key, None)
        {
            Ok(raw_plaintext) => match decode_dpapi_password_bytes(&raw_plaintext) {
                Some(plain) if plain.is_empty() => Ok(DpapiPasswordResult::Empty {
                    master_key_guid: guid,
                }),
                Some(plain) => Ok(DpapiPasswordResult::Decrypted {
                    password: plain,
                    master_key_guid: guid,
                }),
                None => Ok(DpapiPasswordResult::Failed {
                    master_key_guid: Some(guid),
                }),
            },
            Err(_) => Ok(DpapiPasswordResult::Failed {
                master_key_guid: Some(guid),
            }),
        },
    }
}

fn build_prekey_candidates(
    config: &RecoveryConfig,
    sid: &str,
) -> Result<Vec<Zeroizing<[u8; 20]>>, PluginError> {
    let mut candidates = Vec::new();
    if let Some(v) = config.dpapi_prekey() {
        candidates.push(Zeroizing::new(*v));
    }
    if let Some(v) = config.dpapi_password() {
        let derived =
            derive_dpapi_prekeys_from_password(v, sid).map_err(|_| PluginError::InvalidConfig)?;
        candidates.push(derived.local);
        candidates.push(derived.domain);
        candidates.push(derived.protected_user);
    }
    if let Some(v) = config.dpapi_nt_hash() {
        let derived =
            derive_dpapi_prekeys_from_nt_hash(v, sid).map_err(|_| PluginError::InvalidConfig)?;
        candidates.push(derived.domain);
        candidates.push(derived.protected_user);
    }
    Ok(candidates)
}

fn decode_dpapi_base64(encoded: &str) -> Option<Zeroizing<Vec<u8>>> {
    if encoded.len() > MAX_PASSWORD_B64_BYTES {
        return None;
    }
    let cleaned = Zeroizing::new(
        encoded
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    if cleaned.is_empty() {
        return None;
    }
    BASE64.decode(cleaned.as_bytes()).ok().map(Zeroizing::new)
}

pub fn decode_dpapi_password_bytes(bytes: &[u8]) -> Option<Zeroizing<String>> {
    if bytes.is_empty() {
        return Some(Zeroizing::new(String::new()));
    }
    if bytes.len() > MAX_SECRET_CHARS * 4 + 2 {
        return None;
    }

    // SSMS protects passwords via ProtectedData.Protect(Encoding.Unicode.GetBytes(password), ...),
    // producing UTF-16LE bytes (optionally NUL-terminated).
    let looks_utf16le = bytes.len().is_multiple_of(2)
        && bytes.chunks_exact(2).any(|pair| pair[1] == 0);

    if looks_utf16le {
        return decode_utf16le_secret(bytes);
    }

    // Fallback: printable UTF-8 (e.g. non-Unicode writers), else UTF-16LE for non-ASCII Unicode.
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.strip_suffix('\0').unwrap_or(text);
        if trimmed.chars().count() <= MAX_SECRET_CHARS
            && !trimmed.chars().any(char::is_control)
        {
            return Some(Zeroizing::new(trimmed.to_owned()));
        }
    }

    if bytes.len().is_multiple_of(2) {
        return decode_utf16le_secret(bytes);
    }

    None
}

fn decode_utf16le_secret(bytes: &[u8]) -> Option<Zeroizing<String>> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut units = Zeroizing::new(
        bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<u16>>(),
    );
    if units.last() == Some(&0) {
        units.pop();
    }
    let text = Zeroizing::new(String::from_utf16(&units).ok()?);
    if text.chars().count() > MAX_SECRET_CHARS || text.chars().any(char::is_control) {
        return None;
    }
    Some(text)
}

fn split_normalized_parts(path: &str) -> Result<Vec<&str>, PluginError> {
    validate_path_no_traversal(path)?;
    Ok(path.split(['/', '\\']).filter(|p| !p.is_empty()).collect())
}

fn extract_windows_user(path: &str) -> Result<Option<String>, PluginError> {
    let parts = split_normalized_parts(path)?;
    let Some(idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Users")) else {
        return Ok(None);
    };
    let Some(user) = parts.get(idx + 1) else {
        return Err(PluginError::InvalidContext);
    };
    if user.is_empty() || user.len() > 256 {
        return Err(PluginError::InvalidContext);
    }
    Ok(Some(user.to_ascii_lowercase()))
}

struct MasterKeyPathContext {
    user: Option<String>,
    sid: String,
    guid: String,
}

fn masterkey_context(path: &str) -> Result<Option<MasterKeyPathContext>, PluginError> {
    let parts = split_normalized_parts(path)?;
    let Some(protect_idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Protect")) else {
        return Ok(None);
    };
    if protect_idx == 0 || !parts[protect_idx - 1].eq_ignore_ascii_case("Microsoft") {
        return Ok(None);
    }

    let Some(sid) = parts.get(protect_idx + 1) else {
        return Ok(None);
    };
    if !valid_sid(sid) {
        return Ok(None);
    }

    let Some(first_after_sid) = parts.get(protect_idx + 2) else {
        return Ok(None);
    };
    let guid_segment = match parts.get(protect_idx + 3) {
        None => *first_after_sid,
        Some(second) => {
            if !first_after_sid.eq_ignore_ascii_case("User") || parts.len() != protect_idx + 4 {
                return Ok(None);
            }
            *second
        }
    };
    let Some(guid) = normalize_guid(guid_segment) else {
        return Ok(None);
    };

    let user = if let Some(users_idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Users")) {
        let Some(u) = parts.get(users_idx + 1) else {
            return Err(PluginError::InvalidContext);
        };
        if u.is_empty() || u.len() > 256 {
            return Err(PluginError::InvalidContext);
        }
        if protect_idx != users_idx + 5
            || !parts[users_idx + 2].eq_ignore_ascii_case("AppData")
            || !parts[users_idx + 3].eq_ignore_ascii_case("Roaming")
            || !parts[users_idx + 4].eq_ignore_ascii_case("Microsoft")
        {
            return Ok(None);
        }
        Some(u.to_ascii_lowercase())
    } else {
        None
    };

    Ok(Some(MasterKeyPathContext {
        user,
        sid: (*sid).to_owned(),
        guid,
    }))
}

fn valid_sid(s: &str) -> bool {
    let mut parts = s.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let mut count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 3
}

fn normalize_guid(v: &str) -> Option<String> {
    let v = v.trim_matches(['{', '}']);
    let mut groups = v.split('-');
    for expected_len in [8usize, 4, 4, 4, 12] {
        let group = groups.next()?;
        if group.len() != expected_len || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    groups.next().is_none().then(|| v.to_ascii_lowercase())
}
