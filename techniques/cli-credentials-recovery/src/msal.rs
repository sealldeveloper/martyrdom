//! Offline Azure CLI / MSAL token cache recovery (`msal_token_cache.bin` & `msal_token_cache.json`).
//!
//! Supports both classic Windows User DPAPI blobs (via `martyrdom-windows-dpapi`
//! with strict same-user `Microsoft/Protect/<SID>/<GUID>` companion validation)
//! and plaintext MSAL JSON caches.

use crate::{
    Artifact, ArtifactSink, InputMessage, MAX_ENTRIES_PER_FILE, MAX_MASTERKEY_BYTES,
    MAX_MSAL_BYTES, ParseStats, PluginError, RecoveryConfig, check, epoch_to_iso8601,
    make_provenance, read_bounded, sha256_hex,
};
use martyrdom_windows_dpapi::{
    decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file, derive_dpapi_prekeys_from_nt_hash,
    derive_dpapi_prekeys_from_password, dpapi_system_prekey_candidates,
    parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file,
};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
struct AccountInfo {
    home_account_id: Option<String>,
    username: Option<String>,
    realm: Option<String>,
    environment: Option<String>,
    authority_type: Option<String>,
    local_account_id: Option<String>,
}

struct MatchedMasterkey {
    staged_path: PathBuf,
    sid: String,
    guid: String,
}

pub fn recover_msal_cache(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let limit = config.effective_file_limit(MAX_MSAL_BYTES);
    let raw = Zeroizing::new(read_bounded(&input.staged_path, limit)?);
    let bytes_read = raw.len() as u64;
    let sha256 = sha256_hex(&raw);

    if raw.is_empty() {
        return Err(PluginError::Malformed);
    }

    // Check if plaintext JSON first (UTF-8 with optional BOM).
    let trimmed = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let first_non_ws = trimmed.iter().copied().find(|b| !b.is_ascii_whitespace());
    if first_non_ws == Some(b'{') {
        let json_text = Zeroizing::new(
            std::str::from_utf8(trimmed)
                .map_err(|_| PluginError::Malformed)?
                .to_owned(),
        );
        return emit_msal_json_artifacts(
            &json_text,
            MsalOrigin::Plaintext,
            source,
            &input.input_id,
            &sha256,
            bytes_read,
            cancelled,
            sink,
        );
    }

    // Otherwise, treat as a classic Windows User DPAPI blob.
    let blob_meta = parse_classic_dpapi_blob_metadata(&raw).map_err(|_| PluginError::Malformed)?;
    let referenced_guid = blob_meta.masterkey_guid.clone();
    let owner_user = extract_windows_user(source)?;

    let matched = find_matching_masterkey(
        input,
        owner_user.as_deref(),
        &referenced_guid,
    )?;

    if !config.has_any_dpapi_material() || matched.is_none() {
        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("azure_cli"));
        attrs.insert("credential_kind".into(), json!("msal_token_cache"));
        attrs.insert("source_store".into(), json!("msal_token_cache_dpapi"));
        attrs.insert("decryption_state".into(), json!("secret_required"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        attrs.insert("masterkey_guid".into(), json!(referenced_guid));
        attrs.insert("masterkey_staged".into(), json!(matched.is_some()));
        attrs.insert("dpapi_cipher".into(), json!(blob_meta.cipher_algorithm));
        attrs.insert("dpapi_hash".into(), json!(blob_meta.hash_algorithm));

        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: make_provenance(
                source,
                &input.input_id,
                "offline Azure MSAL DPAPI token cache inspection",
                &sha256,
            ),
            sensitivity: "private".into(),
        })?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "MSAL DPAPI blob requires masterkey unlock material",
        )?;
        return Ok(ParseStats {
            artifacts: 1,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    }

    let matched = matched.expect("checked Some above");
    let mk_bytes = Zeroizing::new(read_bounded(&matched.staged_path, MAX_MASTERKEY_BYTES)?);
    let mk_meta = parse_dpapi_masterkey_file(&mk_bytes).map_err(|_| PluginError::Malformed)?;
    if canonical_guid(&mk_meta.guid).as_deref() != Some(matched.guid.as_str()) {
        return Err(PluginError::InvalidContext);
    }

    let candidates = build_prekey_candidates(config, &matched.sid)?;
    let mut plaintext: Option<Zeroizing<Vec<u8>>> = None;
    let mut methods: Vec<&'static str> = Vec::new();

    for (method, candidate) in candidates {
        check(cancelled)?;
        if let Ok(master) = decrypt_dpapi_masterkey_file(&mk_bytes, &candidate) {
            if let Ok(clear) = decrypt_classic_dpapi_blob(&raw, &master.key, None) {
                if plaintext
                    .as_ref()
                    .is_some_and(|existing| existing.as_slice() != clear.as_slice())
                {
                    return Err(PluginError::InvalidContext);
                }
                plaintext = Some(clear);
                methods.push(method);
            }
        }
    }

    let Some(decrypted_bytes) = plaintext else {
        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("azure_cli"));
        attrs.insert("credential_kind".into(), json!("msal_token_cache"));
        attrs.insert("source_store".into(), json!("msal_token_cache_dpapi"));
        attrs.insert("decryption_state".into(), json!("decryption_failed"));
        attrs.insert("decryption_authenticated".into(), json!(false));
        attrs.insert("masterkey_guid".into(), json!(referenced_guid));
        attrs.insert("masterkey_staged".into(), json!(true));
        attrs.insert("dpapi_cipher".into(), json!(blob_meta.cipher_algorithm));
        attrs.insert("dpapi_hash".into(), json!(blob_meta.hash_algorithm));

        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: make_provenance(
                source,
                &input.input_id,
                "offline Azure MSAL DPAPI token cache recovery",
                &sha256,
            ),
            sensitivity: "private".into(),
        })?;
        sink.progress(
            bytes_read,
            Some(bytes_read),
            "MSAL DPAPI decryption failed with supplied key material",
        )?;
        return Ok(ParseStats {
            artifacts: 1,
            warnings: 1,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    };

    let clear_slice = decrypted_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(&decrypted_bytes);
    let json_text = Zeroizing::new(
        std::str::from_utf8(clear_slice)
            .map_err(|_| PluginError::Malformed)?
            .to_owned(),
    );

    emit_msal_json_artifacts(
        &json_text,
        MsalOrigin::Dpapi {
            masterkey_guid: referenced_guid,
            unlock_methods: methods,
        },
        source,
        &input.input_id,
        &sha256,
        bytes_read,
        cancelled,
        sink,
    )
}

enum MsalOrigin {
    Plaintext,
    Dpapi {
        masterkey_guid: String,
        unlock_methods: Vec<&'static str>,
    },
}

#[allow(clippy::too_many_arguments)]
fn emit_msal_json_artifacts(
    json_text: &str,
    origin: MsalOrigin,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let parsed: Value = serde_json::from_str(json_text).map_err(|_| PluginError::Malformed)?;
    let root = parsed.as_object().ok_or(PluginError::Malformed)?;

    let has_known_section = ["Account", "AccessToken", "RefreshToken", "IdToken", "AppMetadata"]
        .iter()
        .any(|k| root.contains_key(*k));
    if !has_known_section {
        return Err(PluginError::Malformed);
    }

    // Index accounts by home_account_id so tokens inherit username / realm.
    let mut accounts_by_home: HashMap<String, AccountInfo> = HashMap::new();
    let mut all_accounts: Vec<(String, AccountInfo)> = Vec::new();
    if let Some(account_map) = root.get("Account").and_then(Value::as_object) {
        if account_map.len() > MAX_ENTRIES_PER_FILE {
            return Err(PluginError::EntryLimit);
        }
        for (key, entry) in account_map {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let info = AccountInfo {
                home_account_id: str_field(obj, "home_account_id"),
                username: str_field(obj, "username"),
                realm: str_field(obj, "realm"),
                environment: str_field(obj, "environment"),
                authority_type: str_field(obj, "authority_type"),
                local_account_id: str_field(obj, "local_account_id"),
            };
            if let Some(ref hid) = info.home_account_id {
                accounts_by_home
                    .entry(hid.clone())
                    .or_insert_with(|| info.clone());
            }
            all_accounts.push((key.clone(), info));
        }
    }

    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };
    let mut seen_home_accounts: HashSet<String> = HashSet::new();

    const TOKEN_SECTIONS: &[(&str, &str)] = &[
        ("AccessToken", "msal_access_token"),
        ("RefreshToken", "msal_refresh_token"),
        ("IdToken", "msal_id_token"),
    ];

    for (section_name, credential_kind) in TOKEN_SECTIONS {
        let Some(section) = root.get(*section_name).and_then(Value::as_object) else {
            continue;
        };
        for entry in section.values() {
            check(cancelled)?;
            if stats.artifacts as usize >= MAX_ENTRIES_PER_FILE {
                return Err(PluginError::EntryLimit);
            }
            let Some(obj) = entry.as_object() else {
                continue;
            };

            let home_account_id = str_field(obj, "home_account_id");
            let account = home_account_id
                .as_deref()
                .and_then(|hid| accounts_by_home.get(hid));
            if let Some(ref hid) = home_account_id {
                seen_home_accounts.insert(hid.clone());
            }

            let secret = obj
                .get("secret")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_owned()));

            let mut attrs = Map::new();
            attrs.insert("app".into(), json!("azure_cli"));
            attrs.insert("credential_kind".into(), json!(credential_kind));
            apply_origin_attributes(&mut attrs, &origin);

            if let Some(ref hid) = home_account_id {
                attrs.insert("home_account_id".into(), json!(hid));
            }
            if let Some(username) = str_field(obj, "username")
                .or_else(|| account.and_then(|a| a.username.clone()))
            {
                attrs.insert("username".into(), json!(username));
            }
            if let Some(realm) =
                str_field(obj, "realm").or_else(|| account.and_then(|a| a.realm.clone()))
            {
                attrs.insert("realm".into(), json!(realm));
            }
            if let Some(env) = str_field(obj, "environment")
                .or_else(|| account.and_then(|a| a.environment.clone()))
            {
                attrs.insert("environment".into(), json!(env));
            }
            if let Some(client_id) = str_field(obj, "client_id") {
                attrs.insert("client_id".into(), json!(client_id));
            }
            if let Some(target) = str_field(obj, "target") {
                attrs.insert("target".into(), json!(target));
            }
            if let Some(token_type) = str_field(obj, "token_type") {
                attrs.insert("token_type".into(), json!(token_type));
            }
            if let Some(family_id) = str_field(obj, "family_id") {
                attrs.insert("family_id".into(), json!(family_id));
            }
            if let Some(expires_on) = str_or_int_field(obj, "expires_on") {
                if let Ok(epoch) = expires_on.parse::<i64>() {
                    if let Some(iso) = epoch_to_iso8601(epoch) {
                        attrs.insert("expires_at".into(), json!(iso));
                    }
                }
                attrs.insert("expires_on".into(), json!(expires_on));
            }
            let cached_at = str_or_int_field(obj, "cached_at");
            let timestamp = cached_at
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(epoch_to_iso8601);
            if let Some(ref ca) = cached_at {
                attrs.insert("cached_at".into(), json!(ca));
            }

            let sensitivity = if let Some(ref s) = secret {
                attrs.insert("secret".into(), json!(s.as_str()));
                attrs.insert("secret_fields".into(), json!(["secret"]));
                stats.recovered += 1;
                "secret"
            } else {
                "private"
            };
            drop(secret);

            let operation = match origin {
                MsalOrigin::Plaintext => "offline Azure MSAL JSON token cache recovery",
                MsalOrigin::Dpapi { .. } => {
                    "authenticated offline Azure MSAL DPAPI token cache recovery"
                }
            };

            sink.artifact(Artifact {
                artifact_type: "app.credential".into(),
                category: "credential-access".into(),
                timestamp,
                attributes: attrs,
                provenance: make_provenance(source, input_id, operation, sha256),
                sensitivity: sensitivity.into(),
            })?;
            stats.artifacts += 1;
        }
    }

    // Emit account-only inventory entries for any Account not covered by a token.
    for (_key, info) in all_accounts {
        check(cancelled)?;
        if info
            .home_account_id
            .as_deref()
            .is_some_and(|hid| seen_home_accounts.contains(hid))
        {
            continue;
        }
        if stats.artifacts as usize >= MAX_ENTRIES_PER_FILE {
            return Err(PluginError::EntryLimit);
        }
        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("azure_cli"));
        attrs.insert("credential_kind".into(), json!("msal_account"));
        apply_origin_attributes(&mut attrs, &origin);
        if let Some(ref hid) = info.home_account_id {
            attrs.insert("home_account_id".into(), json!(hid));
        }
        if let Some(ref u) = info.username {
            attrs.insert("username".into(), json!(u));
        }
        if let Some(ref r) = info.realm {
            attrs.insert("realm".into(), json!(r));
        }
        if let Some(ref e) = info.environment {
            attrs.insert("environment".into(), json!(e));
        }
        if let Some(ref at) = info.authority_type {
            attrs.insert("authority_type".into(), json!(at));
        }
        if let Some(ref lid) = info.local_account_id {
            attrs.insert("local_account_id".into(), json!(lid));
        }

        let operation = match origin {
            MsalOrigin::Plaintext => "offline Azure MSAL JSON token cache recovery",
            MsalOrigin::Dpapi { .. } => {
                "authenticated offline Azure MSAL DPAPI token cache recovery"
            }
        };

        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: make_provenance(source, input_id, operation, sha256),
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "Azure MSAL token cache recovery complete")?;
    Ok(stats)
}

fn apply_origin_attributes(attrs: &mut Map<String, Value>, origin: &MsalOrigin) {
    match origin {
        MsalOrigin::Plaintext => {
            attrs.insert("source_store".into(), json!("msal_token_cache_json"));
            attrs.insert("decryption_state".into(), json!("plaintext"));
            attrs.insert("decryption_authenticated".into(), json!(false));
        }
        MsalOrigin::Dpapi {
            masterkey_guid,
            unlock_methods,
        } => {
            attrs.insert("source_store".into(), json!("msal_token_cache_dpapi"));
            attrs.insert("decryption_state".into(), json!("recovered"));
            attrs.insert("decryption_method".into(), json!("windows_dpapi"));
            attrs.insert("decryption_authenticated".into(), json!(true));
            attrs.insert("masterkey_guid".into(), json!(masterkey_guid));
            attrs.insert("unlock_methods".into(), json!(unlock_methods));
        }
    }
}

fn build_prekey_candidates(
    config: &RecoveryConfig,
    sid: &str,
) -> Result<Vec<(&'static str, Zeroizing<[u8; 20]>)>, PluginError> {
    let mut candidates: Vec<(&'static str, Zeroizing<[u8; 20]>)> = Vec::new();
    if let Some(key) = config.dpapi_prekey() {
        candidates.push(("supplied_prekey", Zeroizing::new(*key)));
    }
    if let Some(password) = config.dpapi_password() {
        let keys =
            derive_dpapi_prekeys_from_password(password, sid).map_err(|_| PluginError::InvalidConfig)?;
        candidates.extend([
            ("password_local", keys.local),
            ("password_domain", keys.domain),
            ("password_protected_user", keys.protected_user),
        ]);
    }
    if let Some(hash) = config.dpapi_nt_hash() {
        let keys =
            derive_dpapi_prekeys_from_nt_hash(hash, sid).map_err(|_| PluginError::InvalidConfig)?;
        candidates.extend([
            ("nt_hash_domain", keys.domain),
            ("nt_hash_protected_user", keys.protected_user),
        ]);
    }
    if config.dpapi_system_machine().is_some() || config.dpapi_system_user().is_some() {
        let keys = dpapi_system_prekey_candidates(
            config.dpapi_system_machine().unwrap_or(&[0u8; 20]),
            config.dpapi_system_user().unwrap_or(&[0u8; 20]),
        );
        if config.dpapi_system_machine().is_some() {
            candidates.push(("dpapi_system_machine", keys.machine));
        }
        if config.dpapi_system_user().is_some() {
            candidates.push(("dpapi_system_user", keys.user));
        }
    }
    Ok(candidates)
}

fn find_matching_masterkey(
    input: &InputMessage,
    owner_user: Option<&str>,
    referenced_guid: &str,
) -> Result<Option<MatchedMasterkey>, PluginError> {
    let mut matched: Option<MatchedMasterkey> = None;

    for (index, companion_path) in input.companions.iter().enumerate() {
        let source_path = companion_source(&input.metadata, companion_path, index)?;
        let (companion_user, sid, filename_guid) = parse_masterkey_context(source_path)?;

        if let Some(owner) = owner_user {
            if companion_user.as_deref() != Some(owner) {
                return Err(PluginError::InvalidContext);
            }
        }

        if let Some(staged_name) = companion_path.file_name().and_then(|s| s.to_str()) {
            if let Some(staged_guid) = canonical_guid(staged_name) {
                if staged_guid != filename_guid {
                    return Err(PluginError::InvalidContext);
                }
            }
        }

        if filename_guid == referenced_guid {
            if matched.is_some() {
                return Err(PluginError::InvalidContext);
            }
            matched = Some(MatchedMasterkey {
                staged_path: companion_path.clone(),
                sid,
                guid: filename_guid,
            });
        }
    }

    Ok(matched)
}

fn companion_source<'a>(
    metadata: &'a Map<String, Value>,
    staged: &Path,
    index: usize,
) -> Result<&'a str, PluginError> {
    let value = metadata
        .get("companion_source_paths")
        .ok_or(PluginError::InvalidContext)?;
    match value {
        Value::Array(arr) => arr
            .get(index)
            .and_then(Value::as_str)
            .ok_or(PluginError::InvalidContext),
        Value::Object(map) => {
            let name = staged
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(PluginError::InvalidContext)?;
            let mut matches = map.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
            let path = matches
                .next()
                .and_then(|(_, v)| v.as_str())
                .ok_or(PluginError::InvalidContext)?;
            if matches.next().is_some() {
                return Err(PluginError::InvalidContext);
            }
            Ok(path)
        }
        _ => Err(PluginError::InvalidContext),
    }
}

fn path_segments(path: &str) -> Result<Vec<String>, PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let normalized = path.replace('\\', "/");
    let segs: Vec<String> = normalized
        .split('/')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    if segs.iter().any(|p| p == "." || p == "..") {
        return Err(PluginError::InvalidContext);
    }
    Ok(segs)
}

fn extract_windows_user(path: &str) -> Result<Option<String>, PluginError> {
    let segs = path_segments(path)?;
    if let Some(pos) = segs.iter().position(|v| v.eq_ignore_ascii_case("Users")) {
        if pos + 1 >= segs.len() || segs[pos + 1].is_empty() || segs[pos + 1].len() > 256 {
            return Err(PluginError::InvalidContext);
        }
        return Ok(Some(segs[pos + 1].to_ascii_lowercase()));
    }
    Ok(None)
}

fn parse_masterkey_context(path: &str) -> Result<(Option<String>, String, String), PluginError> {
    let segs = path_segments(path)?;
    let protect_idx = segs
        .iter()
        .position(|v| v.eq_ignore_ascii_case("Protect"))
        .ok_or(PluginError::InvalidContext)?;
    if protect_idx < 1
        || !segs[protect_idx - 1].eq_ignore_ascii_case("Microsoft")
        || protect_idx + 3 != segs.len()
    {
        return Err(PluginError::InvalidContext);
    }
    let sid = &segs[protect_idx + 1];
    if !is_valid_sid(sid) {
        return Err(PluginError::InvalidContext);
    }
    let guid = canonical_guid(&segs[protect_idx + 2]).ok_or(PluginError::InvalidContext)?;
    let user = extract_windows_user(path)?;
    Ok((user, sid.clone(), guid))
}

fn is_valid_sid(sid: &str) -> bool {
    let parts: Vec<&str> = sid.split('-').collect();
    parts.len() >= 4
        && parts[0] == "S"
        && parts[1..]
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

fn canonical_guid(value: &str) -> Option<String> {
    let v = value.trim_matches(['{', '}']);
    (v.len() == 36
        && v.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        }))
    .then(|| v.to_ascii_lowercase())
}

fn str_field(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn str_or_int_field(obj: &Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod test_dpapi {
    use aes::Aes256;
    use cbc::cipher::{
        BlockEncryptMut, KeyIvInit,
        block_padding::{NoPadding, Pkcs7},
    };
    use hmac::{Hmac, Mac};
    use sha1::{Digest as _, Sha1};
    use sha2::Sha512;

    fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
        let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().into()
    }

    fn ms_derive_sha512(prekey: &[u8], salt: &[u8], rounds: u32, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut counter = 1u32;
        while out.len() < n {
            let mut first = salt.to_vec();
            first.extend(counter.to_be_bytes());
            counter += 1;
            let mut block = hmac_sha512(prekey, &first);
            for _ in 1..rounds {
                let actual = hmac_sha512(prekey, &block);
                for (a, b) in block.iter_mut().zip(&actual) {
                    *a ^= *b;
                }
            }
            out.extend_from_slice(&block);
        }
        out.truncate(n);
        out
    }

    pub fn guid_to_mixed_endian(guid: &str) -> [u8; 16] {
        let hex_only: String = guid.chars().filter(|c| *c != '-').collect();
        let raw = hex::decode(&hex_only).unwrap();
        let mut out = [0u8; 16];
        // Data1 (4 bytes LE), Data2 (2 bytes LE), Data3 (2 bytes LE), Data4 (8 bytes BE)
        out[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
        out[4..6].copy_from_slice(&[raw[5], raw[4]]);
        out[6..8].copy_from_slice(&[raw[7], raw[6]]);
        out[8..16].copy_from_slice(&raw[8..16]);
        out
    }

    pub fn build_masterkey_file(guid: &str, prekey: &[u8; 20], master_key: &[u8; 64]) -> Vec<u8> {
        let salt = [0x31u8; 16];
        let hmac_salt = [0x42u8; 16];
        let first = hmac_sha512(prekey, &hmac_salt);
        let stored = hmac_sha512(&first, master_key);
        let mut clear = Vec::with_capacity(16 + 64 + 64);
        clear.extend_from_slice(&hmac_salt);
        clear.extend_from_slice(&stored);
        clear.extend_from_slice(master_key);

        let derived = ms_derive_sha512(prekey, &salt, 100, 48);
        let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&derived[..32], &derived[32..])
            .unwrap()
            .encrypt_padded_vec_mut::<NoPadding>(&clear);

        let mut sub = Vec::new();
        sub.extend_from_slice(&2u32.to_le_bytes());
        sub.extend_from_slice(&salt);
        sub.extend_from_slice(&100u32.to_le_bytes());
        sub.extend_from_slice(&0x800eu32.to_le_bytes()); // CALG_SHA_512
        sub.extend_from_slice(&0x6610u32.to_le_bytes()); // CALG_AES_256
        sub.extend_from_slice(&ciphertext);

        let mut file = vec![0u8; 128];
        file[0..4].copy_from_slice(&2u32.to_le_bytes());
        let utf16: Vec<u8> = guid.encode_utf16().flat_map(u16::to_le_bytes).collect();
        file[12..12 + utf16.len()].copy_from_slice(&utf16);
        file[96..104].copy_from_slice(&(sub.len() as u64).to_le_bytes());
        file.extend_from_slice(&sub);
        file
    }

    pub fn build_classic_dpapi_blob(
        guid: &str,
        master_key: &[u8; 64],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let provider_guid = hex::decode("d08c9ddf0115d1118c7a00c04fc297eb").unwrap();
        let mk_guid_bytes = guid_to_mixed_endian(guid);
        let salt = [0x55u8; 32];
        let hmac2 = [0x66u8; 32];

        let mk_sha1 = Sha1::digest(master_key);
        let session_key_full = hmac_sha512(&mk_sha1, &salt);
        let aes_key = &session_key_full[..32];
        let iv = [0u8; 16];

        let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(aes_key, &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let mut blob = Vec::new();
        blob.extend_from_slice(&1u32.to_le_bytes()); // version
        blob.extend_from_slice(&provider_guid);

        let sign_start = blob.len();
        blob.extend_from_slice(&1u32.to_le_bytes()); // master_key_version
        blob.extend_from_slice(&mk_guid_bytes);
        blob.extend_from_slice(&0u32.to_le_bytes()); // flags
        blob.extend_from_slice(&2u32.to_le_bytes()); // description len
        blob.extend_from_slice(&[0u8, 0u8]); // description UTF-16 NUL
        blob.extend_from_slice(&0x6610u32.to_le_bytes()); // CALG_AES_256
        blob.extend_from_slice(&256u32.to_le_bytes()); // key len
        blob.extend_from_slice(&(salt.len() as u32).to_le_bytes());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&0u32.to_le_bytes()); // hmac_key len
        blob.extend_from_slice(&0x800eu32.to_le_bytes()); // CALG_SHA_512
        blob.extend_from_slice(&512u32.to_le_bytes()); // hash len
        blob.extend_from_slice(&(hmac2.len() as u32).to_le_bytes());
        blob.extend_from_slice(&hmac2);
        blob.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
        blob.extend_from_slice(&ciphertext);

        let mut sign_msg = Vec::with_capacity(hmac2.len() + (blob.len() - sign_start));
        sign_msg.extend_from_slice(&hmac2);
        sign_msg.extend_from_slice(&blob[sign_start..]);
        let signature = hmac_sha512(&mk_sha1, &sign_msg);
        blob.extend_from_slice(&(signature.len() as u32).to_le_bytes());
        blob.extend_from_slice(&signature);
        blob
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CollectingSink;
    use tempfile::tempdir;

    #[test]
    fn dpapi_msal_decrypts_and_classifies_secrets() {
        let dir = tempdir().unwrap();
        let guid = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
        let sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        let password = "LabUserPass!2026";
        let prekeys = derive_dpapi_prekeys_from_password(password, sid).unwrap();
        let master_key = [0x9Au8; 64];

        let mk_file = test_dpapi::build_masterkey_file(guid, &prekeys.local, &master_key);
        let msal_json = json!({
            "Account": {
                "uid.utid-login.microsoftonline.com-tenant-1": {
                    "home_account_id": "uid.utid",
                    "environment": "login.microsoftonline.com",
                    "realm": "tenant-1",
                    "username": "alice@contoso.test",
                    "authority_type": "MSSTS"
                }
            },
            "AccessToken": {
                "tok-1": {
                    "credential_type": "AccessToken",
                    "home_account_id": "uid.utid",
                    "environment": "login.microsoftonline.com",
                    "realm": "tenant-1",
                    "client_id": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
                    "target": "https://management.core.windows.net//.default",
                    "expires_on": "1767225600",
                    "cached_at": "1767222000",
                    "secret": "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.synthetic-access"
                }
            },
            "RefreshToken": {
                "rt-1": {
                    "credential_type": "RefreshToken",
                    "home_account_id": "uid.utid",
                    "environment": "login.microsoftonline.com",
                    "client_id": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
                    "secret": "0.AXsA-synthetic-refresh-token"
                }
            }
        });
        let blob = test_dpapi::build_classic_dpapi_blob(
            guid,
            &master_key,
            msal_json.to_string().as_bytes(),
        );

        let cache_path = dir.path().join("msal_token_cache.bin");
        let mk_path = dir.path().join(guid);
        std::fs::write(&cache_path, &blob).unwrap();
        std::fs::write(&mk_path, &mk_file).unwrap();

        let mut metadata = Map::new();
        metadata.insert(
            "source_path".into(),
            json!("C:/Users/Alice/.azure/msal_token_cache.bin"),
        );
        metadata.insert(
            "companion_source_paths".into(),
            json!({ (guid): format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/{sid}/{guid}") }),
        );
        let input = InputMessage {
            input_id: "msal-1".into(),
            object_id: None,
            staged_path: cache_path,
            companions: vec![mk_path],
            metadata,
        };
        let config = RecoveryConfig::from_json(&json!({ "dpapiPassword": password })).unwrap();
        let mut sink = CollectingSink::default();
        let stats = recover_msal_cache(
            &input,
            "C:/Users/Alice/.azure/msal_token_cache.bin",
            &config,
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 2);
        assert_eq!(stats.recovered, 2);
        assert_eq!(sink.artifacts[0].sensitivity, "secret");
        assert_eq!(sink.artifacts[0].attributes["username"], "alice@contoso.test");
        assert_eq!(sink.artifacts[0].attributes["secret_fields"], json!(["secret"]));
        assert_eq!(sink.artifacts[0].attributes["decryption_state"], "recovered");
        assert_eq!(sink.artifacts[0].attributes["masterkey_guid"], guid);
    }
}
