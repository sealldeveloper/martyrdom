//! Bitwarden vault JSON parser for:
//! 1. Bitwarden Desktop `data.json` (both modern multi-account `global_account_accounts` /
//!    `user_<uuid>_*` layout and classic flat `<uuid>.profile` / `keys` / `data.ciphers.encrypted`
//!    layout)
//! 2. Bitwarden password-protected encrypted JSON exports (`bitwarden_encrypted_export_*.json`)
//! 3. Bitwarden plaintext JSON exports (`bitwarden_export_*.json`)

use crate::crypto::{CryptoError, KdfParams, SymmetricKey, decrypt_enc_string_utf8};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_ACCOUNTS: usize = 64;
pub const MAX_CIPHERS_PER_VAULT: usize = 100_000;
pub const MAX_FOLDERS_PER_VAULT: usize = 10_000;
pub const MAX_CUSTOM_FIELDS_PER_CIPHER: usize = 1_000;
pub const MAX_URIS_PER_CIPHER: usize = 1_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("malformed Bitwarden JSON vault")]
    Malformed,
    #[error("unsupported Bitwarden vault format")]
    UnsupportedFormat,
    #[error("Bitwarden KDF work factor exceeds safety bounds")]
    WorkFactorLimit,
    #[error("Bitwarden vault exceeds entity count limits")]
    LimitExceeded,
}

#[derive(Debug)]
pub enum VaultDocument {
    DesktopDataJson { accounts: Vec<DesktopAccount> },
    EncryptedExport(EncryptedExportVault),
    PlaintextExport(PlaintextExportVault),
}

#[derive(Debug)]
pub struct DesktopAccount {
    pub account_id: String,
    pub email: Option<String>,
    pub kdf: KdfParams,
    pub encrypted_user_key: String,
    pub ciphers: Vec<Value>,
    pub folders: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct EncryptedExportVault {
    pub salt: String,
    pub kdf: KdfParams,
    pub key_validation: Option<String>,
    pub data: String,
}

#[derive(Debug)]
pub struct PlaintextExportVault {
    pub folders: BTreeMap<String, String>,
    pub items: Vec<Value>,
}

pub struct BuiltEntry {
    pub attributes: Map<String, Value>,
    pub timestamp: Option<String>,
    pub has_secrets: bool,
    pub decryption_authenticated: bool,
}

#[derive(Debug, Error)]
pub enum CipherDecryptError {
    #[error("cipher authentication or decryption failed")]
    Crypto(#[from] CryptoError),
    #[error("cipher structure is malformed")]
    Malformed,
}

/// Detect and parse a Bitwarden JSON file into a typed `VaultDocument`, enforcing
/// structural bounds and KDF DoS limits up front.
pub fn parse_vault_document(bytes: &[u8]) -> Result<VaultDocument, ParseError> {
    let root: Value = serde_json::from_slice(bytes).map_err(|_| ParseError::Malformed)?;
    let obj = root.as_object().ok_or(ParseError::Malformed)?;

    // 1. Check Bitwarden JSON Export format (`encrypted` boolean at root)
    if let Some(encrypted_val) = obj.get("encrypted")
        && let Some(is_encrypted) = encrypted_val.as_bool()
    {
        if is_encrypted {
            return parse_encrypted_export(obj);
        } else if obj.get("items").and_then(Value::as_array).is_some() {
            return parse_plaintext_export(obj);
        }
    }

    // 2. Check Bitwarden Desktop `data.json` (modern multi-account and classic flat)
    let accounts = parse_desktop_accounts(obj)?;
    if !accounts.is_empty() {
        return Ok(VaultDocument::DesktopDataJson { accounts });
    }

    Err(ParseError::Malformed)
}

fn parse_encrypted_export(obj: &Map<String, Value>) -> Result<VaultDocument, ParseError> {
    let password_protected = obj
        .get("passwordProtected")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !password_protected {
        // Account-restricted encrypted exports cannot be decrypted offline without the
        // account symmetric key from `data.json`.
        return Err(ParseError::UnsupportedFormat);
    }

    let salt = obj
        .get("salt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or(ParseError::Malformed)?
        .to_owned();

    let data = obj
        .get("data")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ParseError::Malformed)?
        .to_owned();

    let key_validation = obj
        .get("encKeyValidation_DO_NOT_EDIT")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let kdf = parse_kdf_from_object(obj)?;

    Ok(VaultDocument::EncryptedExport(EncryptedExportVault {
        salt,
        kdf,
        key_validation,
        data,
    }))
}

fn parse_plaintext_export(obj: &Map<String, Value>) -> Result<VaultDocument, ParseError> {
    let items_arr = obj
        .get("items")
        .and_then(Value::as_array)
        .ok_or(ParseError::Malformed)?;
    if items_arr.len() > MAX_CIPHERS_PER_VAULT {
        return Err(ParseError::LimitExceeded);
    }

    let mut folders = BTreeMap::new();
    if let Some(folder_arr) = obj.get("folders").and_then(Value::as_array) {
        if folder_arr.len() > MAX_FOLDERS_PER_VAULT {
            return Err(ParseError::LimitExceeded);
        }
        for folder in folder_arr {
            if let (Some(id), Some(name)) = (
                folder.get("id").and_then(Value::as_str),
                folder.get("name").and_then(Value::as_str),
            ) {
                folders.insert(id.to_owned(), name.to_owned());
            }
        }
    }

    Ok(VaultDocument::PlaintextExport(PlaintextExportVault {
        folders,
        items: items_arr.clone(),
    }))
}

/// Parse the decrypted JSON payload of a password-protected Bitwarden export.
pub fn parse_decrypted_export_payload(
    plaintext_json: &[u8],
) -> Result<PlaintextExportVault, ParseError> {
    let root: Value = serde_json::from_slice(plaintext_json).map_err(|_| ParseError::Malformed)?;
    let obj = root.as_object().ok_or(ParseError::Malformed)?;
    match parse_plaintext_export(obj)? {
        VaultDocument::PlaintextExport(payload) => Ok(payload),
        _ => Err(ParseError::Malformed),
    }
}

fn parse_desktop_accounts(obj: &Map<String, Value>) -> Result<Vec<DesktopAccount>, ParseError> {
    let mut accounts = Vec::new();
    let mut seen_ids = BTreeSet::new();

    // Strategy A: Modern multi-account layout (`global_account_accounts` / `user_<uuid>_*`)
    let mut modern_uuids = BTreeSet::new();
    if let Some(global_accounts) = obj
        .get("global_account_accounts")
        .and_then(Value::as_object)
    {
        for uid in global_accounts.keys() {
            if !uid.is_empty() {
                modern_uuids.insert(uid.clone());
            }
        }
    }
    for key in obj.keys() {
        if let Some(rest) = key.strip_prefix("user_")
            && let Some(uid) = extract_user_key_uuid(rest)
        {
            modern_uuids.insert(uid.to_owned());
        }
    }

    if modern_uuids.len() > MAX_ACCOUNTS {
        return Err(ParseError::LimitExceeded);
    }

    let global_accounts_map = obj
        .get("global_account_accounts")
        .and_then(Value::as_object);

    for uid in modern_uuids {
        let encrypted_user_key = extract_modern_user_key(obj, &uid);
        let kdf_obj = obj
            .get(&format!("user_{uid}_kdfConfig_kdfConfig"))
            .or_else(|| obj.get(&format!("user_{uid}_kdf_kdfConfig")))
            .and_then(Value::as_object);

        let (Some(enc_key), Some(kdf_map)) = (encrypted_user_key, kdf_obj) else {
            continue;
        };

        let kdf = parse_kdf_from_object(kdf_map)?;
        let email = global_accounts_map
            .and_then(|m| m.get(&uid))
            .and_then(Value::as_object)
            .and_then(|a| a.get("email"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);

        let ciphers_val = obj
            .get(&format!("user_{uid}_ciphers_ciphers"))
            .or_else(|| obj.get(&format!("user_{uid}_ciphers_encrypted")))
            .or_else(|| obj.get(&format!("user_{uid}_vault_ciphers")));
        let ciphers = collect_ciphers(ciphers_val)?;

        let folders_val = obj
            .get(&format!("user_{uid}_folders_folders"))
            .or_else(|| obj.get(&format!("user_{uid}_folders_encrypted")));
        let folders = collect_encrypted_folders(folders_val)?;

        seen_ids.insert(uid.clone());
        accounts.push(DesktopAccount {
            account_id: uid,
            email,
            kdf,
            encrypted_user_key: enc_key,
            ciphers,
            folders,
        });
    }

    // Strategy B: Classic flat per-UUID layout (`<uuid>.profile`, `<uuid>.keys`, `<uuid>.data`)
    for (key, val) in obj {
        if seen_ids.contains(key) {
            continue;
        }
        let Some(acct_obj) = val.as_object() else {
            continue;
        };
        let Some(enc_key) = extract_classic_user_key(acct_obj) else {
            continue;
        };
        if accounts.len() >= MAX_ACCOUNTS {
            return Err(ParseError::LimitExceeded);
        }

        let kdf = extract_classic_kdf(acct_obj)?;
        let email = acct_obj
            .get("profile")
            .and_then(Value::as_object)
            .and_then(|p| p.get("email"))
            .or_else(|| acct_obj.get("email"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);

        let ciphers_val = acct_obj
            .get("data")
            .and_then(Value::as_object)
            .and_then(|d| d.get("ciphers"))
            .and_then(|c| c.get("encrypted").or(Some(c)))
            .or_else(|| acct_obj.get("ciphers"));
        let ciphers = collect_ciphers(ciphers_val)?;

        let folders_val = acct_obj
            .get("data")
            .and_then(Value::as_object)
            .and_then(|d| d.get("folders"))
            .and_then(|f| f.get("encrypted").or(Some(f)))
            .or_else(|| acct_obj.get("folders"));
        let folders = collect_encrypted_folders(folders_val)?;

        seen_ids.insert(key.clone());
        accounts.push(DesktopAccount {
            account_id: key.clone(),
            email,
            kdf,
            encrypted_user_key: enc_key,
            ciphers,
            folders,
        });
    }

    // Strategy C: Very-old single-account top-level layout (`encKey` at root)
    if accounts.is_empty()
        && let Some(enc_key) = obj
            .get("encKey")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        let kdf = parse_kdf_from_object(obj)?;
        let account_id = obj
            .get("userId")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_owned();
        let email = obj
            .get("userEmail")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
        let ciphers_val = obj
            .get(&format!("ciphers_{account_id}"))
            .or_else(|| obj.get("ciphers"));
        let ciphers = collect_ciphers(ciphers_val)?;
        let folders_val = obj
            .get(&format!("folders_{account_id}"))
            .or_else(|| obj.get("folders"));
        let folders = collect_encrypted_folders(folders_val)?;

        accounts.push(DesktopAccount {
            account_id,
            email,
            kdf,
            encrypted_user_key: enc_key.to_owned(),
            ciphers,
            folders,
        });
    }

    Ok(accounts)
}

fn extract_user_key_uuid(rest: &str) -> Option<&str> {
    const SUFFIXES: &[&str] = &[
        "_kdfConfig_kdfConfig",
        "_kdf_kdfConfig",
        "_crypto_userKey",
        "_crypto_symmetricKey",
        "_key_masterKeyEncryptedUserKey",
        "_crypto_masterKeyEncryptedUserKey",
        "_ciphers_ciphers",
        "_ciphers_encrypted",
        "_vault_ciphers",
    ];
    for suffix in SUFFIXES {
        if let Some(uid) = rest.strip_suffix(suffix)
            && !uid.is_empty()
        {
            return Some(uid);
        }
    }
    None
}

fn extract_modern_user_key(obj: &Map<String, Value>, uid: &str) -> Option<String> {
    let candidates = [
        format!("user_{uid}_crypto_userKey"),
        format!("user_{uid}_key_masterKeyEncryptedUserKey"),
        format!("user_{uid}_crypto_masterKeyEncryptedUserKey"),
        format!("user_{uid}_crypto_symmetricKey"),
    ];
    for key_name in &candidates {
        if let Some(val) = obj.get(key_name)
            && let Some(s) = extract_enc_string_value(val)
        {
            return Some(s);
        }
    }
    None
}

fn extract_classic_user_key(acct_obj: &Map<String, Value>) -> Option<String> {
    if let Some(keys) = acct_obj.get("keys").and_then(Value::as_object) {
        for field in [
            "cryptoSymmetricKey",
            "masterKeyEncryptedUserKey",
            "userKey",
            "encKey",
        ] {
            if let Some(val) = keys.get(field)
                && let Some(s) = extract_enc_string_value(val)
            {
                return Some(s);
            }
        }
    }
    acct_obj
        .get("encKey")
        .and_then(extract_enc_string_value)
}

fn extract_enc_string_value(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if let Some(obj) = val.as_object()
        && let Some(s) = obj.get("encrypted").and_then(Value::as_str)
    {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn extract_classic_kdf(acct_obj: &Map<String, Value>) -> Result<KdfParams, ParseError> {
    if let Some(kdf_cfg) = acct_obj.get("kdfConfig").and_then(Value::as_object) {
        return parse_kdf_from_object(kdf_cfg);
    }
    if let Some(profile) = acct_obj.get("profile").and_then(Value::as_object) {
        return parse_kdf_from_object(profile);
    }
    parse_kdf_from_object(acct_obj)
}

fn parse_kdf_from_object(obj: &Map<String, Value>) -> Result<KdfParams, ParseError> {
    let kdf_type = obj
        .get("kdfType")
        .or_else(|| obj.get("kdf"))
        .and_then(Value::as_u64)
        .ok_or(ParseError::Malformed)?;

    let params = match kdf_type {
        0 => {
            let iterations = parse_bounded_u32(
                obj.get("kdfIterations")
                    .or_else(|| obj.get("iterations")),
            )?;
            KdfParams::Pbkdf2Sha256 { iterations }
        }
        1 => {
            let iterations = parse_bounded_u32(
                obj.get("kdfIterations")
                    .or_else(|| obj.get("iterations")),
            )?;
            let memory_mib =
                parse_bounded_u32(obj.get("kdfMemory").or_else(|| obj.get("memory")))?;
            let parallelism = parse_bounded_u32(
                obj.get("kdfParallelism")
                    .or_else(|| obj.get("parallelism")),
            )?;
            KdfParams::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            }
        }
        _ => return Err(ParseError::UnsupportedFormat),
    };

    params.validate().map_err(|_| ParseError::WorkFactorLimit)?;
    Ok(params)
}

fn parse_bounded_u32(val: Option<&Value>) -> Result<u32, ParseError> {
    let v = val.ok_or(ParseError::Malformed)?;
    if let Some(n) = v.as_u64() {
        u32::try_from(n).map_err(|_| ParseError::WorkFactorLimit)
    } else if v.is_i64() {
        // Negative KDF numbers are invalid work factors.
        Err(ParseError::WorkFactorLimit)
    } else {
        Err(ParseError::Malformed)
    }
}

fn collect_ciphers(val: Option<&Value>) -> Result<Vec<Value>, ParseError> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    match val {
        Value::Null => Ok(Vec::new()),
        Value::Array(arr) => {
            if arr.len() > MAX_CIPHERS_PER_VAULT {
                return Err(ParseError::LimitExceeded);
            }
            Ok(arr.clone())
        }
        Value::Object(map) => {
            if map.len() > MAX_CIPHERS_PER_VAULT {
                return Err(ParseError::LimitExceeded);
            }
            // Deterministic order by cipher ID key.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            Ok(entries.into_iter().map(|(_, v)| v.clone()).collect())
        }
        _ => Err(ParseError::Malformed),
    }
}

fn collect_encrypted_folders(val: Option<&Value>) -> Result<BTreeMap<String, String>, ParseError> {
    let mut folders = BTreeMap::new();
    let Some(val) = val else {
        return Ok(folders);
    };
    match val {
        Value::Null => Ok(folders),
        Value::Array(arr) => {
            if arr.len() > MAX_FOLDERS_PER_VAULT {
                return Err(ParseError::LimitExceeded);
            }
            for item in arr {
                if let (Some(id), Some(name)) = (
                    item.get("id").and_then(Value::as_str),
                    item.get("name").and_then(Value::as_str),
                ) {
                    folders.insert(id.to_owned(), name.to_owned());
                }
            }
            Ok(folders)
        }
        Value::Object(map) => {
            if map.len() > MAX_FOLDERS_PER_VAULT {
                return Err(ParseError::LimitExceeded);
            }
            for (id, item) in map {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    let folder_id = item
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or(id.as_str());
                    folders.insert(folder_id.to_owned(), name.to_owned());
                }
            }
            Ok(folders)
        }
        _ => Err(ParseError::Malformed),
    }
}

/// Decrypt folder names from an encrypted desktop vault using the unwrapped user key.
pub fn decrypt_folders(
    encrypted_folders: &BTreeMap<String, String>,
    user_key: &SymmetricKey,
) -> Result<BTreeMap<String, String>, CryptoError> {
    let mut out = BTreeMap::new();
    for (id, enc_name) in encrypted_folders {
        if enc_name.is_empty() {
            continue;
        }
        let dec = decrypt_enc_string_utf8(enc_name, user_key)?;
        out.insert(id.clone(), dec.text.as_str().to_owned());
    }
    Ok(out)
}

/// Metadata context shared across entries emitted from a single vault/account.
pub struct EntryContext<'a> {
    pub vault_format: &'static str,
    pub vault_encrypted: bool,
    pub decryption_state: &'static str,
    pub kdf: Option<&'a KdfParams>,
    pub account_id: Option<&'a str>,
    pub account_email: Option<&'a str>,
    pub base_authenticated: bool,
}

/// Build a `vault.entry` attribute map from a cipher JSON object.
///
/// When `cipher_key` is `Some`, all encrypted string fields are decrypted with that key
/// and `decryption_authenticated` reflects whether both the key unwrap and every field
/// decryption verified a type 2 HMAC. When `cipher_key` is `None`, fields are parsed as
/// plaintext (used for decrypted export `data` payloads and plaintext JSON exports).
pub fn build_cipher_entry(
    cipher: &Value,
    folders: &BTreeMap<String, String>,
    cipher_key: Option<&SymmetricKey>,
    ctx: &EntryContext<'_>,
) -> Result<BuiltEntry, CipherDecryptError> {
    let obj = cipher.as_object().ok_or(CipherDecryptError::Malformed)?;
    let mut attrs = Map::new();
    let mut secret_fields: Vec<&'static str> = Vec::new();
    let mut authenticated = ctx.base_authenticated;

    attrs.insert("vault_format".into(), json!(ctx.vault_format));
    attrs.insert("vault_encrypted".into(), json!(ctx.vault_encrypted));
    attrs.insert("decryption_state".into(), json!(ctx.decryption_state));

    if let Some(kdf) = ctx.kdf {
        attrs.insert("kdf_type".into(), json!(kdf.kdf_type_name()));
        attrs.insert("kdf_iterations".into(), json!(kdf.iterations()));
        if let Some(mem) = kdf.memory_mib() {
            attrs.insert("kdf_memory_mib".into(), json!(mem));
        }
        if let Some(par) = kdf.parallelism() {
            attrs.insert("kdf_parallelism".into(), json!(par));
        }
    } else {
        attrs.insert("kdf_type".into(), Value::Null);
    }

    if let Some(account_id) = ctx.account_id {
        attrs.insert("account_id".into(), json!(account_id));
    }
    if let Some(account_email) = ctx.account_email {
        attrs.insert("account_email".into(), json!(account_email));
    }

    if let Some(id) = obj.get("id").and_then(Value::as_str) {
        attrs.insert("entry_id".into(), json!(id));
    }

    let entry_type = match obj.get("type").and_then(Value::as_u64) {
        Some(1) => "login",
        Some(2) => "secure_note",
        Some(3) => "card",
        Some(4) => "identity",
        Some(5) => "ssh_key",
        _ => "unknown",
    };
    attrs.insert("entry_type".into(), json!(entry_type));

    if let Some(folder_id) = obj.get("folderId").and_then(Value::as_str) {
        attrs.insert("folder_id".into(), json!(folder_id));
        if let Some(folder_name) = folders.get(folder_id) {
            attrs.insert("folder_name".into(), json!(folder_name));
        }
    }
    if let Some(org_id) = obj.get("organizationId").and_then(Value::as_str) {
        attrs.insert("organization_id".into(), json!(org_id));
    }
    if let Some(fav) = obj.get("favorite").and_then(Value::as_bool) {
        attrs.insert("favorite".into(), json!(fav));
    }

    let creation_date = obj
        .get("creationDate")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let revision_date = obj
        .get("revisionDate")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let deleted_date = obj
        .get("deletedDate")
        .and_then(Value::as_str)
        .map(str::to_owned);

    if let Some(ref d) = creation_date {
        attrs.insert("creation_date".into(), json!(d));
    }
    if let Some(ref d) = revision_date {
        attrs.insert("revision_date".into(), json!(d));
    }
    if let Some(ref d) = deleted_date {
        attrs.insert("deleted_date".into(), json!(d));
    }

    if let Some(name) = resolve_field(obj.get("name"), cipher_key, &mut authenticated)? {
        attrs.insert("name".into(), json!(name.as_str()));
    }

    if let Some(notes) = resolve_field(obj.get("notes"), cipher_key, &mut authenticated)? {
        if !notes.is_empty() {
            push_unique(&mut secret_fields, "notes");
        }
        attrs.insert("notes".into(), json!(notes.as_str()));
    }

    // Login (type 1)
    if let Some(login) = obj.get("login").and_then(Value::as_object) {
        if let Some(username) =
            resolve_field(login.get("username"), cipher_key, &mut authenticated)?
        {
            attrs.insert("username".into(), json!(username.as_str()));
        }
        if let Some(password) =
            resolve_field(login.get("password"), cipher_key, &mut authenticated)?
        {
            if !password.is_empty() {
                push_unique(&mut secret_fields, "password");
            }
            attrs.insert("password".into(), json!(password.as_str()));
        }
        if let Some(totp) = resolve_field(login.get("totp"), cipher_key, &mut authenticated)? {
            if !totp.is_empty() {
                push_unique(&mut secret_fields, "totp");
            }
            attrs.insert("totp".into(), json!(totp.as_str()));
        }
        if let Some(uris_arr) = login.get("uris").and_then(Value::as_array) {
            let mut uris = Vec::new();
            for item in uris_arr.iter().take(MAX_URIS_PER_CIPHER) {
                if let Some(uri) = resolve_field(
                    item.get("uri"),
                    cipher_key,
                    &mut authenticated,
                )? && !uri.is_empty()
                {
                    uris.push(Value::String(uri.as_str().to_owned()));
                }
            }
            if !uris.is_empty() {
                attrs.insert("uris".into(), Value::Array(uris));
            }
        }
    }

    // Card (type 3)
    if let Some(card) = obj.get("card").and_then(Value::as_object) {
        if let Some(v) = resolve_field(card.get("cardholderName"), cipher_key, &mut authenticated)?
        {
            attrs.insert("card_cardholder_name".into(), json!(v.as_str()));
        }
        if let Some(v) = resolve_field(card.get("brand"), cipher_key, &mut authenticated)? {
            attrs.insert("card_brand".into(), json!(v.as_str()));
        }
        if let Some(v) = resolve_field(card.get("number"), cipher_key, &mut authenticated)? {
            if !v.is_empty() {
                push_unique(&mut secret_fields, "card_number");
            }
            attrs.insert("card_number".into(), json!(v.as_str()));
        }
        if let Some(v) = resolve_field(card.get("expMonth"), cipher_key, &mut authenticated)? {
            attrs.insert("card_exp_month".into(), json!(v.as_str()));
        }
        if let Some(v) = resolve_field(card.get("expYear"), cipher_key, &mut authenticated)? {
            attrs.insert("card_exp_year".into(), json!(v.as_str()));
        }
        if let Some(v) = resolve_field(card.get("code"), cipher_key, &mut authenticated)? {
            if !v.is_empty() {
                push_unique(&mut secret_fields, "card_code");
            }
            attrs.insert("card_code".into(), json!(v.as_str()));
        }
    }

    // Identity (type 4)
    if let Some(identity) = obj.get("identity").and_then(Value::as_object) {
        const IDENTITY_MAP: &[(&str, &str, Option<&str>)] = &[
            ("title", "title", None),
            ("firstName", "first_name", None),
            ("middleName", "middle_name", None),
            ("lastName", "last_name", None),
            ("address1", "address1", None),
            ("address2", "address2", None),
            ("address3", "address3", None),
            ("city", "city", None),
            ("state", "state", None),
            ("postalCode", "postal_code", None),
            ("country", "country", None),
            ("company", "company", None),
            ("email", "email", None),
            ("phone", "phone", None),
            ("username", "username", None),
            ("ssn", "ssn", Some("identity.ssn")),
            (
                "passportNumber",
                "passport_number",
                Some("identity.passport_number"),
            ),
            (
                "licenseNumber",
                "license_number",
                Some("identity.license_number"),
            ),
        ];
        let mut id_out = Map::new();
        for &(src_key, dst_key, secret_tag) in IDENTITY_MAP {
            if let Some(v) = resolve_field(identity.get(src_key), cipher_key, &mut authenticated)? {
                if let Some(tag) = secret_tag
                    && !v.is_empty()
                {
                    push_unique(&mut secret_fields, tag);
                }
                id_out.insert(dst_key.into(), json!(v.as_str()));
            }
        }
        if !id_out.is_empty() {
            attrs.insert("identity".into(), Value::Object(id_out));
        }
    }

    // SSH Key (type 5)
    if let Some(ssh) = obj.get("sshKey").and_then(Value::as_object) {
        if let Some(v) = resolve_field(ssh.get("privateKey"), cipher_key, &mut authenticated)? {
            if !v.is_empty() {
                push_unique(&mut secret_fields, "ssh_private_key");
            }
            attrs.insert("ssh_private_key".into(), json!(v.as_str()));
        }
        if let Some(v) = resolve_field(ssh.get("publicKey"), cipher_key, &mut authenticated)? {
            attrs.insert("ssh_public_key".into(), json!(v.as_str()));
        }
        if let Some(v) = resolve_field(ssh.get("keyFingerprint"), cipher_key, &mut authenticated)? {
            attrs.insert("ssh_key_fingerprint".into(), json!(v.as_str()));
        }
    }

    // Custom fields
    if let Some(fields_arr) = obj.get("fields").and_then(Value::as_array) {
        let mut custom_out = Vec::new();
        let mut has_secret_custom = false;
        for field in fields_arr.iter().take(MAX_CUSTOM_FIELDS_PER_CIPHER) {
            let Some(fobj) = field.as_object() else {
                continue;
            };
            let f_name = resolve_field(fobj.get("name"), cipher_key, &mut authenticated)?;
            let f_value = resolve_field(fobj.get("value"), cipher_key, &mut authenticated)?;
            let f_type_num = fobj.get("type").and_then(Value::as_u64);
            let f_type = match f_type_num {
                Some(0) => "text",
                Some(1) => "hidden",
                Some(2) => "boolean",
                Some(3) => "linked",
                _ => "unknown",
            };
            let value_non_empty = f_value.as_ref().is_some_and(|v| !v.is_empty());
            if value_non_empty
                && (f_type_num == Some(1)
                    || f_name
                        .as_deref()
                        .is_some_and(|n| is_sensitive_custom_field_name(n.as_str())))
            {
                has_secret_custom = true;
            }
            custom_out.push(json!({
                "name": f_name.as_deref(),
                "value": f_value.as_deref(),
                "type": f_type,
            }));
        }
        if !custom_out.is_empty() {
            attrs.insert("custom_fields".into(), Value::Array(custom_out));
        }
        if has_secret_custom {
            push_unique(&mut secret_fields, "custom_fields");
        }
    }

    let method = ctx.kdf.map(|k| k.decryption_method(authenticated));
    attrs.insert(
        "decryption_method".into(),
        match method {
            Some(m) => Value::String(m.into()),
            None => Value::Null,
        },
    );
    attrs.insert("decryption_authenticated".into(), json!(authenticated));

    let has_secrets = !secret_fields.is_empty();
    attrs.insert(
        "secret_fields".into(),
        Value::Array(
            secret_fields
                .into_iter()
                .map(|s| Value::String(s.into()))
                .collect(),
        ),
    );

    let timestamp = revision_date.or(creation_date);
    Ok(BuiltEntry {
        attributes: attrs,
        timestamp,
        has_secrets,
        decryption_authenticated: authenticated,
    })
}

fn resolve_field(
    val: Option<&Value>,
    cipher_key: Option<&SymmetricKey>,
    authenticated: &mut bool,
) -> Result<Option<Zeroizing<String>>, CipherDecryptError> {
    let Some(s) = val.and_then(Value::as_str) else {
        return Ok(None);
    };
    if s.is_empty() {
        return Ok(Some(Zeroizing::new(String::new())));
    }
    match cipher_key {
        Some(key) => {
            let dec = decrypt_enc_string_utf8(s, key)?;
            *authenticated &= dec.authenticated;
            Ok(Some(dec.text))
        }
        None => Ok(Some(Zeroizing::new(s.to_owned()))),
    }
}

fn push_unique(vec: &mut Vec<&'static str>, item: &'static str) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

fn is_sensitive_custom_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api key",
        "private",
        "pin",
        "cvv",
        "cvc",
        "recovery",
        "backup",
        "seed",
        "mnemonic",
        "totp",
        "otp",
        "ssn",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}
