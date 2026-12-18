//! 1Password OPVault (`profile.js`, `band_*.js`, `folders.js`) parser and authenticated decryptor.

use crate::{
    ConcealedField, RecoveredEntry,
    crypto::{
        CryptoError, KeyPair, OPDATA01_MAGIC, OPDATA01_MIN_LEN, decode_base64_zeroizing,
        decrypt_item_key, decrypt_opdata01_b64, validate_iterations,
    },
    format_unix_rfc3339, map_category_code,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_BAND_ITEMS: usize = 50_000;
pub const MAX_FOLDERS: usize = 10_000;

#[derive(Debug, Error)]
pub enum OpvaultError {
    #[error("OPVault PBKDF2 iteration count exceeds safe recovery bounds")]
    WorkFactorLimit,
    #[error("OPVault authentication failed")]
    AuthenticationFailed,
    #[error("OPVault file is malformed or unsupported")]
    Malformed,
    #[error("OPVault entry count exceeds safe bounds")]
    OutputLimit,
}

impl From<CryptoError> for OpvaultError {
    fn from(value: CryptoError) -> Self {
        match value {
            CryptoError::WorkFactorLimit => Self::WorkFactorLimit,
            CryptoError::AuthenticationFailed => Self::AuthenticationFailed,
            CryptoError::Malformed => Self::Malformed,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileJs {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub profile_name: Option<String>,
    pub salt: String,
    pub iterations: u64,
    pub master_key: String,
    pub overview_key: String,
    #[serde(default)]
    pub created_at: Option<i64>,
    #[serde(default)]
    pub updated_at: Option<i64>,
    #[serde(default)]
    pub last_updated_by: Option<String>,
}

impl ProfileJs {
    pub fn decoded_salt(&self) -> Result<Zeroizing<Vec<u8>>, OpvaultError> {
        let salt = decode_base64_zeroizing(&self.salt)?;
        if salt.is_empty() || salt.len() > crate::crypto::MAX_SALT_BYTES {
            return Err(OpvaultError::Malformed);
        }
        Ok(salt)
    }
}

#[derive(Debug, Deserialize)]
pub struct BandItem {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub created: Option<i64>,
    #[serde(default)]
    pub updated: Option<i64>,
    #[serde(default)]
    pub trashed: Option<bool>,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub fave: Option<u64>,
    pub o: String,
    #[serde(default)]
    pub k: Option<String>,
    #[serde(default)]
    pub d: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FolderRecord {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    overview: Option<String>,
    #[serde(default)]
    o: Option<String>,
}

/// Safely strip the `var profile=...;` JavaScript wrapper from `profile.js`.
pub fn strip_profile_js(raw: &[u8]) -> Result<&str, OpvaultError> {
    let text = std::str::from_utf8(raw).map_err(|_| OpvaultError::Malformed)?;
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(text).trim();

    let after_var = trimmed
        .strip_prefix("var")
        .ok_or(OpvaultError::Malformed)?;
    if !after_var.starts_with(char::is_whitespace) {
        return Err(OpvaultError::Malformed);
    }
    let after_name = after_var
        .trim_start()
        .strip_prefix("profile")
        .ok_or(OpvaultError::Malformed)?;
    let after_eq = after_name
        .trim_start()
        .strip_prefix('=')
        .ok_or(OpvaultError::Malformed)?;
    let body = after_eq
        .trim()
        .strip_suffix(';')
        .unwrap_or(after_eq.trim())
        .trim();

    if !body.starts_with('{') || !body.ends_with('}') {
        return Err(OpvaultError::Malformed);
    }
    Ok(body)
}

/// Safely strip a `fnName({...});` JavaScript wrapper (`ld(...)` or `loadFolders(...)`).
fn strip_call_wrapper<'a>(raw: &'a [u8], fn_name: &str) -> Result<&'a str, OpvaultError> {
    let text = std::str::from_utf8(raw).map_err(|_| OpvaultError::Malformed)?;
    let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(text).trim();
    let without_semi = trimmed.strip_suffix(';').unwrap_or(trimmed).trim();

    let after_fn = without_semi
        .strip_prefix(fn_name)
        .ok_or(OpvaultError::Malformed)?
        .trim_start();
    let inner = after_fn
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(OpvaultError::Malformed)?
        .trim();

    if !inner.starts_with('{') || !inner.ends_with('}') {
        return Err(OpvaultError::Malformed);
    }
    Ok(inner)
}

pub fn strip_band_js(raw: &[u8]) -> Result<&str, OpvaultError> {
    strip_call_wrapper(raw, "ld")
}

pub fn strip_folders_js(raw: &[u8]) -> Result<&str, OpvaultError> {
    strip_call_wrapper(raw, "loadFolders")
}

/// Parse and validate `profile.js` (including DoS iteration bounds and OPDATA01 envelope checks).
pub fn parse_profile_js(raw: &[u8]) -> Result<ProfileJs, OpvaultError> {
    let json_str = strip_profile_js(raw)?;
    let profile: ProfileJs =
        serde_json::from_str(json_str).map_err(|_| OpvaultError::Malformed)?;

    // Enforce PBKDF2 iteration bounds up front before any key derivation.
    validate_iterations(profile.iterations)?;

    // Validate salt & OPDATA01 envelopes structurally.
    let _ = profile.decoded_salt()?;
    validate_opdata_envelope(&profile.master_key)?;
    validate_opdata_envelope(&profile.overview_key)?;

    Ok(profile)
}

fn validate_opdata_envelope(encoded: &str) -> Result<(), OpvaultError> {
    let raw = decode_base64_zeroizing(encoded)?;
    if raw.len() < OPDATA01_MIN_LEN || &raw[0..8] != OPDATA01_MAGIC {
        return Err(OpvaultError::Malformed);
    }
    Ok(())
}

/// Parse `band_*.js` into a deterministic UUID-ordered map of band items.
pub fn parse_band_js(raw: &[u8]) -> Result<BTreeMap<String, BandItem>, OpvaultError> {
    let json_str = strip_band_js(raw)?;
    let items: BTreeMap<String, BandItem> =
        serde_json::from_str(json_str).map_err(|_| OpvaultError::Malformed)?;
    if items.len() > MAX_BAND_ITEMS {
        return Err(OpvaultError::OutputLimit);
    }
    Ok(items)
}

/// Parse and decrypt `folders.js` folder titles using the profile overview key pair.
pub fn parse_folders_js(
    raw: &[u8],
    overview_keys: &KeyPair,
) -> Result<BTreeMap<String, String>, OpvaultError> {
    let json_str = strip_folders_js(raw)?;
    let records: BTreeMap<String, FolderRecord> =
        serde_json::from_str(json_str).map_err(|_| OpvaultError::Malformed)?;
    if records.len() > MAX_FOLDERS {
        return Err(OpvaultError::OutputLimit);
    }

    let mut folder_titles = BTreeMap::new();
    for (map_uuid, rec) in records {
        let key_uuid = rec.uuid.unwrap_or(map_uuid);
        let Some(overview_b64) = rec.overview.or(rec.o) else {
            continue;
        };
        let plain = decrypt_opdata01_b64(&overview_b64, overview_keys)?;
        let value: Value = serde_json::from_slice(&plain).map_err(|_| OpvaultError::Malformed)?;
        if let Some(title) = value
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            folder_titles.insert(key_uuid, title.to_owned());
        }
    }
    Ok(folder_titles)
}

/// Decrypt a single OPVault band item (`o` overview, `k` item key, `d` details) into a
/// structured `RecoveredEntry`.
pub fn decrypt_band_item(
    map_uuid: &str,
    item: &BandItem,
    master_keys: &KeyPair,
    overview_keys: &KeyPair,
    folders: &BTreeMap<String, String>,
    profile: &ProfileJs,
    band_file: &str,
) -> Result<RecoveredEntry, OpvaultError> {
    // 1. Decrypt overview (`o`) with overview keys.
    let overview_bytes = decrypt_opdata01_b64(&item.o, overview_keys)?;
    let overview_val: Value =
        serde_json::from_slice(&overview_bytes).map_err(|_| OpvaultError::Malformed)?;
    let overview_obj = overview_val.as_object().ok_or(OpvaultError::Malformed)?;

    let title = non_empty_str(overview_obj.get("title"));
    let subtitle = non_empty_str(overview_obj.get("ainfo"));
    let mut url = non_empty_str(overview_obj.get("url"));
    let mut urls = Vec::new();
    if let Some(primary) = url.as_ref() {
        urls.push(primary.clone());
    }
    if let Some(arr) = overview_obj.get("URLs").and_then(Value::as_array) {
        for entry in arr.iter().take(256) {
            if let Some(u) = non_empty_str(entry.get("u")) {
                if url.is_none() {
                    url = Some(u.clone());
                }
                if !urls.contains(&u) {
                    urls.push(u);
                }
            }
        }
    }
    let tags = overview_obj
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .take(1024)
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    // 2. Decrypt item key (`k`) and item details (`d`) when present.
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    let mut notes: Option<String> = None;
    let mut totp: Option<String> = None;
    let mut concealed_fields: Vec<ConcealedField> = Vec::new();

    match (item.k.as_deref(), item.d.as_deref()) {
        (Some(k_b64), Some(d_b64)) => {
            let item_keys = decrypt_item_key(k_b64, master_keys)?;
            let details_bytes = decrypt_opdata01_b64(d_b64, &item_keys)?;
            let details_val: Value =
                serde_json::from_slice(&details_bytes).map_err(|_| OpvaultError::Malformed)?;
            if let Some(details_obj) = details_val.as_object() {
                extract_opvault_details(
                    details_obj,
                    &mut username,
                    &mut password,
                    &mut notes,
                    &mut totp,
                    &mut url,
                    &mut concealed_fields,
                );
            }
        }
        (None, None) => {}
        // Partial key/details without matching pair is malformed.
        _ => return Err(OpvaultError::Malformed),
    }

    let item_uuid = item
        .uuid
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(map_uuid)
        .to_owned();
    let category_code = item.category.clone();
    let category_name = category_code
        .as_deref()
        .map(|c| map_category_code(c).to_owned());
    let folder_uuid = item.folder.clone().filter(|s| !s.is_empty());
    let folder_name = folder_uuid
        .as_deref()
        .and_then(|uuid| folders.get(uuid))
        .cloned();

    Ok(RecoveredEntry {
        vault_format: "opvault",
        decryption_state: "decrypted",
        authentication_verified: true,
        profile_name: profile.profile_name.clone().filter(|s| !s.is_empty()),
        profile_uuid: profile.uuid.clone().filter(|s| !s.is_empty()),
        iterations: Some(profile.iterations),
        account_name: None,
        vault_name: None,
        vault_uuid: None,
        folder_name,
        folder_uuid,
        band_file: Some(band_file.to_owned()),
        item_uuid: Some(item_uuid),
        category_code,
        category_name,
        title,
        subtitle,
        url,
        urls,
        username,
        password,
        notes,
        totp,
        concealed_fields,
        tags,
        created_at: item.created.and_then(format_unix_rfc3339),
        updated_at: item.updated.and_then(format_unix_rfc3339),
        trashed: Some(item.trashed.unwrap_or(false)),
        item_state: None,
    })
}

fn extract_opvault_details(
    details: &serde_json::Map<String, Value>,
    username: &mut Option<String>,
    password: &mut Option<String>,
    notes: &mut Option<String>,
    totp: &mut Option<String>,
    url: &mut Option<String>,
    concealed_fields: &mut Vec<ConcealedField>,
) {
    if let Some(pw) = non_empty_str(details.get("password")) {
        *password = Some(pw);
    }
    if let Some(n) = non_empty_str(details.get("notesPlain")) {
        *notes = Some(n);
    }

    // Standard web-form / login fields array: `fields[]`
    if let Some(fields) = details.get("fields").and_then(Value::as_array) {
        for field in fields.iter().take(512) {
            let Some(obj) = field.as_object() else {
                continue;
            };
            let Some(val) = scalar_to_string(obj.get("value")) else {
                continue;
            };
            let designation = obj
                .get("designation")
                .and_then(Value::as_str)
                .unwrap_or("");
            let field_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
            let name = obj.get("name").and_then(Value::as_str).unwrap_or("");

            if val.to_ascii_lowercase().starts_with("otpauth://") {
                if totp.is_none() {
                    *totp = Some(val.clone());
                }
                continue;
            }

            if designation.eq_ignore_ascii_case("username") {
                if username.is_none() {
                    *username = Some(val);
                }
            } else if designation.eq_ignore_ascii_case("password") {
                if password.is_none() {
                    *password = Some(val);
                } else {
                    push_concealed(
                        concealed_fields,
                        None,
                        if name.is_empty() { "password" } else { name },
                        if name.is_empty() { None } else { Some(name) },
                        Some("password"),
                        val,
                    );
                }
            } else if field_type.eq_ignore_ascii_case("P") || field_type.eq_ignore_ascii_case("C") {
                if password.is_none() && designation.is_empty() {
                    *password = Some(val);
                } else {
                    push_concealed(
                        concealed_fields,
                        None,
                        if name.is_empty() { "concealed" } else { name },
                        if name.is_empty() { None } else { Some(name) },
                        Some("concealed"),
                        val,
                    );
                }
            }
        }
    }

    // Custom sections array: `sections[]`
    if let Some(sections) = details.get("sections").and_then(Value::as_array) {
        for section in sections.iter().take(256) {
            let Some(sec_obj) = section.as_object() else {
                continue;
            };
            let section_title = non_empty_str(sec_obj.get("title"))
                .or_else(|| non_empty_str(sec_obj.get("name")));
            let Some(sec_fields) = sec_obj.get("fields").and_then(Value::as_array) else {
                continue;
            };
            for field in sec_fields.iter().take(512) {
                let Some(f_obj) = field.as_object() else {
                    continue;
                };
                let Some(val) = scalar_to_string(f_obj.get("v")) else {
                    continue;
                };
                let kind = f_obj.get("k").and_then(Value::as_str).unwrap_or("");
                let name = f_obj.get("n").and_then(Value::as_str).unwrap_or("");
                let label = f_obj
                    .get("t")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(if !name.is_empty() { name } else { "field" });

                let is_totp = name.len() >= 5 && name[..5].eq_ignore_ascii_case("totp_")
                    || kind.eq_ignore_ascii_case("totp")
                    || val.to_ascii_lowercase().starts_with("otpauth://");

                if is_totp {
                    if totp.is_none() {
                        *totp = Some(val);
                    } else {
                        push_concealed(
                            concealed_fields,
                            section_title.as_deref(),
                            label,
                            if name.is_empty() { None } else { Some(name) },
                            Some("totp"),
                            val,
                        );
                    }
                    continue;
                }

                if kind.eq_ignore_ascii_case("concealed")
                    || kind.eq_ignore_ascii_case("creditCardNumber")
                    || kind.eq_ignore_ascii_case("password")
                {
                    if password.is_none()
                        && (label.eq_ignore_ascii_case("password")
                            || name.eq_ignore_ascii_case("password"))
                    {
                        *password = Some(val.clone());
                    }
                    push_concealed(
                        concealed_fields,
                        section_title.as_deref(),
                        label,
                        if name.is_empty() { None } else { Some(name) },
                        Some(kind),
                        val,
                    );
                } else if username.is_none()
                    && (kind.eq_ignore_ascii_case("email")
                        || label.eq_ignore_ascii_case("username")
                        || name.eq_ignore_ascii_case("username"))
                {
                    *username = Some(val);
                } else if url.is_none() && kind.eq_ignore_ascii_case("url") {
                    *url = Some(val);
                }
            }
        }
    }
}

fn push_concealed(
    out: &mut Vec<ConcealedField>,
    section: Option<&str>,
    label: &str,
    name: Option<&str>,
    kind: Option<&str>,
    value: String,
) {
    if out.len() >= 512 {
        return;
    }
    out.push(ConcealedField {
        section: section.map(ToOwned::to_owned),
        label: label.to_owned(),
        name: name.map(ToOwned::to_owned),
        kind: kind.map(ToOwned::to_owned),
        value,
    });
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn scalar_to_string(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_js_wrappers_safely() {
        assert_eq!(
            strip_profile_js(b"var profile={\"iterations\":1000};").unwrap(),
            "{\"iterations\":1000}"
        );
        assert_eq!(
            strip_profile_js(b"\xEF\xBB\xBF  var  profile = {\"a\":1} \n").unwrap(),
            "{\"a\":1}"
        );
        assert_eq!(strip_band_js(b"ld({\"uuid\":{}});").unwrap(), "{\"uuid\":{}}");
        assert_eq!(
            strip_folders_js(b"loadFolders({\"f1\":{}});").unwrap(),
            "{\"f1\":{}}"
        );

        // Rejects unexpected JS code
        assert!(strip_profile_js(b"alert(1);").is_err());
        assert!(strip_band_js(b"evil({});").is_err());
        assert!(strip_folders_js(b"var folders = {};").is_err());
    }
}
