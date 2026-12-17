use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use aes::Aes256;
use anyhow::{Result as AnyResult, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OpenFlags, OptionalExtension, types::ValueRef};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};
use zeroize::Zeroize;

use crate::{
    ArtifactSink,
    asn1::{PbeItem, decode_login_blob, decode_pbe_item},
    model::{
        Artifact, InputMessage, PARSER_VERSION, PLUGIN_ID, ParseConfig, ParseStats, PluginError,
        Provenance, Warning, source_name,
    },
};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type TDesCbcDec = cbc::Decryptor<TdesEde3>;
type HmacSha1 = Hmac<Sha1>;
const PASSWORD_CHECK: &[u8] = b"password-check\x02\x02";
const CKA_ID: &[u8; 16] = &[0xf8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

pub fn audit_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancel(cancelled)?;
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(
            "staged path is a symlink".into(),
        ));
    }
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged path is not a regular file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let basename = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|v| v.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_default();
    sink.progress(
        0,
        Some(metadata.len()),
        "Auditing Firefox credential recovery readiness",
    )?;
    let (attributes, format, schema_version, candidates_tested, warnings) =
        if basename.eq_ignore_ascii_case("key4.db") {
            audit_key4(input, config, cancelled)?
        } else if basename.eq_ignore_ascii_case("key3.db") {
            audit_key3(input, cancelled)?
        } else if basename.eq_ignore_ascii_case("logins.json") {
            audit_logins(input, config, cancelled)?
        } else {
            return Err(PluginError::UnsupportedInput(format!(
                "unsupported Firefox credential input {basename:?}"
            )));
        };
    let warning_count = warnings.len() as u64;
    for warning in warnings {
        sink.warning(warning)?;
    }
    let artifact_type = "analysis.firefox_credential_recovery";
    sink.artifact(Artifact {
        artifact_type: artifact_type.into(),
        category: "analysis".into(),
        attributes,
        provenance: Provenance {
            source: source_name(input),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PARSER_VERSION.into(),
            format,
            schema_version,
            locator: basename,
            file_size: metadata.len(),
            bytes_examined: metadata.len(),
        },
        sensitivity: "private".into(),
    })?;
    sink.progress(
        metadata.len(),
        Some(metadata.len()),
        "Firefox credential recovery audit complete",
    )?;
    let mut stats = ParseStats {
        warnings: warning_count,
        bytes_examined: metadata.len(),
        candidates_tested,
        ..Default::default()
    };
    stats.record(artifact_type);
    Ok(stats)
}

type AuditOutput = (Map<String, Value>, String, String, u64, Vec<Warning>);

fn open_key4_readonly(path: &Path) -> Result<Connection, PluginError> {
    let has_companion = ["-wal", "-shm"].iter().any(|suffix| {
        let mut candidate: OsString = path.as_os_str().to_owned();
        candidate.push(suffix);
        PathBuf::from(candidate).exists()
    });
    if !has_companion
        && let Some(uri) = sqlite_immutable_uri(path)
    {
        return Ok(Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?);
    }
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

fn sqlite_immutable_uri(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let mut encoded = String::with_capacity(raw.len() + 32);
    encoded.push_str("file:");
    for byte in raw.bytes() {
        match byte {
            b'?' => encoded.push_str("%3F"),
            b'#' => encoded.push_str("%23"),
            b'%' => encoded.push_str("%25"),
            b'\\' if cfg!(windows) => encoded.push('/'),
            _ => encoded.push(byte as char),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    Some(encoded)
}

fn audit_key4(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<AuditOutput, PluginError> {
    let connection = open_key4_readonly(&input.staged_path)?;
    connection.pragma_update(None, "query_only", true)?;
    connection.busy_timeout(std::time::Duration::from_secs(2))?;
    let user_version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .unwrap_or_default();
    let metadata_columns = table_columns(&connection, "metaData")?;
    let private_columns = table_columns(&connection, "nssPrivate")?;
    if !["id", "item1", "item2"]
        .iter()
        .all(|v| metadata_columns.contains(*v))
    {
        return Err(PluginError::Malformed(
            "key4.db metaData table was absent or incomplete".into(),
        ));
    }
    if !["a11", "a102"].iter().all(|v| private_columns.contains(*v)) {
        return Err(PluginError::Malformed(
            "key4.db nssPrivate table was absent or incomplete".into(),
        ));
    }
    check_cancel(cancelled)?;
    let (global_salt, password_item): (Vec<u8>, Vec<u8>) = connection
        .query_row(
            "SELECT item1,item2 FROM metaData WHERE id='password'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|e| {
            PluginError::Malformed(format!("key4.db password metadata unavailable: {e}"))
        })?;
    if global_salt.len() > 1024 * 1024 || password_item.len() > config.max_encrypted_field_bytes {
        return Err(PluginError::Limit(
            "key4.db NSS metadata exceeded cryptographic field bounds".into(),
        ));
    }
    let password_pbe = decode_pbe_item(&password_item)
        .map_err(|e| PluginError::Malformed(format!("password-check wrapper: {e}")))?;
    let iterations = password_pbe.iterations();
    let password_wrapper_supported = pbe_supported(&password_pbe, config);
    let mut work_used = 0u64;
    let empty_assessment =
        if password_wrapper_supported && u64::from(iterations) <= config.max_kdf_work {
            work_used += u64::from(iterations);
            match password_matches(&password_pbe, &global_salt, b"") {
                Ok(true) => "not_set",
                Ok(false) => "set",
                Err(_) => "indeterminate",
            }
        } else {
            "indeterminate"
        };

    let mut private_count = 0u64;
    let mut sdr_key_present = false;
    let mut private_algorithms = BTreeSet::new();
    let mut private_wrapper_supported = false;
    let mut statement = connection.prepare("SELECT a11,a102 FROM nssPrivate")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        private_count += 1;
        if private_count > 100_000 {
            return Err(PluginError::Limit(
                "key4.db nssPrivate row count exceeded 100000".into(),
            ));
        }
        let key_id = match row.get_ref(1)? {
            ValueRef::Blob(bytes) => Some(bytes),
            ValueRef::Null => None,
            _ => {
                let _: Option<Vec<u8>> = row.get(1)?;
                None
            }
        };
        if key_id != Some(CKA_ID.as_slice()) {
            continue;
        }
        sdr_key_present = true;
        let wrapped = match row.get_ref(0)? {
            ValueRef::Blob(bytes) => Some(bytes),
            ValueRef::Null => None,
            _ => {
                let _: Option<Vec<u8>> = row.get(0)?;
                None
            }
        };
        let Some(wrapped) = wrapped else {
            continue;
        };
        if wrapped.len() > config.max_encrypted_field_bytes {
            continue;
        }
        if let Ok(item) = decode_pbe_item(wrapped) {
            private_algorithms.insert(item.algorithm().to_owned());
            private_wrapper_supported |= pbe_supported(&item, config);
        }
    }

    let requested = config.candidates.len();
    let mut tested = 0u64;
    let mut match_found = false;
    let mut stopped_reason: Option<&str> = None;
    if !password_wrapper_supported {
        stopped_reason = Some("unsupported_password_wrapper");
    } else {
        for candidate in &config.candidates {
            check_cancel(cancelled)?;
            let cost = u64::from(iterations);
            if work_used.saturating_add(cost) > config.max_kdf_work {
                stopped_reason = Some("kdf_work_limit");
                break;
            }
            work_used += cost;
            tested += 1;
            if password_matches(&password_pbe, &global_salt, candidate.as_bytes()).unwrap_or(false)
            {
                match_found = true;
                break;
            }
        }
    }
    let compatible = password_wrapper_supported && sdr_key_present && private_wrapper_supported;
    let offline_state = if !compatible {
        "unsupported_or_incomplete"
    } else if empty_assessment == "not_set" {
        "ready_without_primary_password"
    } else if match_found {
        "ready_with_supplied_candidate"
    } else if requested > 0 && tested as usize == requested {
        "ready_but_no_candidate_matched"
    } else {
        "ready_requires_primary_password_candidate"
    };
    let mut attributes = base_attributes(
        "key_database",
        "nss_key4_sqlite",
        compatible,
        if compatible {
            "supported"
        } else {
            "partial_or_unsupported"
        },
        empty_assessment,
        offline_state,
    );
    attributes.insert("candidateAudit".into(), json!({"requested":requested>0,"suppliedCount":requested,"testedCount":tested,"matchFound":match_found,"stoppedReason":stopped_reason,"candidateValuesEmitted":false,"credentialPlaintextEmitted":false}));
    attributes.insert("keyInventory".into(), json!({"passwordMetadataPresent":true,"passwordWrapperAlgorithm":password_pbe.algorithm(),"passwordKdfIterations":iterations,"passwordWrapperSupported":password_wrapper_supported,"sdrPrivateKeyPresent":sdr_key_present,"privateKeyRowCount":private_count,"privateKeyWrapperAlgorithms":private_algorithms,"privateKeyWrapperSupported":private_wrapper_supported,"globalSaltLength":global_salt.len()}));
    attributes.insert("loginInventory".into(), Value::Null);
    attributes.insert(
        "limitations".into(),
        json!([
            "candidate testing validates only the NSS password-check marker",
            "no SDR private key or saved login is decrypted",
            "no candidate value, credential plaintext, ciphertext, salt, or key material is emitted"
        ]),
    );
    Ok((
        attributes,
        "sqlite".into(),
        user_version.to_string(),
        tested,
        Vec::new(),
    ))
}

fn audit_key3(input: &InputMessage, cancelled: &AtomicBool) -> Result<AuditOutput, PluginError> {
    check_cancel(cancelled)?;
    let mut bytes = [0u8; 60];
    let mut file = File::open(&input.staged_path)?;
    let mut read = 0usize;
    while read < bytes.len() {
        let count = file.read(&mut bytes[read..])?;
        if count == 0 {
            break;
        }
        read += count;
    }
    if read < 60 {
        return Err(PluginError::Malformed(
            "legacy key3.db header was truncated".into(),
        ));
    }
    let be = |offset: usize| -> Result<u32, PluginError> {
        let value = bytes
            .get(offset..offset + 4)
            .ok_or_else(|| PluginError::Malformed("legacy key3.db header was truncated".into()))?;
        Ok(u32::from_be_bytes(value.try_into().expect("four bytes")))
    };
    if be(0)? != 0x0006_1561 || be(4)? != 2 {
        return Err(PluginError::Malformed(
            "key3.db was not BSD DB 1.85 hash version 2".into(),
        ));
    }
    let page_size = be(12)?;
    let key_count = be(0x38)?;
    let compatible = (512..=16 * 1024 * 1024).contains(&page_size) && key_count <= 1_000_000;
    let mut attributes = base_attributes(
        "key_database",
        "nss_key3_bsd_db_1_85",
        compatible,
        if compatible {
            "legacy_metadata_supported"
        } else {
            "unsafe_dimensions"
        },
        "not_assessed",
        "requires_legacy_key3_password_check_backend",
    );
    attributes.insert("candidateAudit".into(),json!({"requested":false,"suppliedCount":0,"testedCount":0,"matchFound":false,"stoppedReason":"key3_candidate_verification_not_implemented","candidateValuesEmitted":false,"credentialPlaintextEmitted":false}));
    attributes.insert("keyInventory".into(),json!({"pageSize":page_size,"declaredKeyCount":key_count,"legacyFormat":true,"candidateVerificationSupported":false}));
    attributes.insert("loginInventory".into(), Value::Null);
    attributes.insert("limitations".into(),json!(["legacy key3.db is inventoried but candidate verification remains delegated to the existing staged NSS/browser parser","no secret material is emitted"]));
    Ok((attributes, "bsd_db_1_85".into(), "2".into(), 0, Vec::new()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginStore {
    #[serde(default)]
    version: Option<u64>,
    #[serde(default)]
    logins: Vec<LoginEntry>,
    #[serde(default)]
    disabled_hosts: Vec<Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginEntry {
    #[serde(default)]
    enc_type: Option<Value>,
    #[serde(default)]
    encrypted_username: Option<String>,
    #[serde(default)]
    encrypted_password: Option<String>,
    #[serde(default)]
    encrypted_unknown_fields: Option<String>,
}

fn audit_logins(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<AuditOutput, PluginError> {
    let size = fs::metadata(&input.staged_path)?.len();
    if size > config.max_json_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_json_bytes,
        });
    }
    check_cancel(cancelled)?;
    let bytes = fs::read(&input.staged_path)?;
    let store: LoginStore = serde_json::from_slice(&bytes)?;
    if store.logins.len() > config.max_login_entries {
        return Err(PluginError::Limit(format!(
            "logins.json contains {} entries; maximum is {}",
            store.logins.len(),
            config.max_login_entries
        )));
    }
    let mut algorithms = BTreeSet::new();
    let mut fields = 0u64;
    let mut valid = 0u64;
    let mut invalid = 0u64;
    let mut enc_types = BTreeSet::new();
    let mut decode_buf = Vec::with_capacity(256);
    for login in &store.logins {
        check_cancel(cancelled)?;
        if let Some(value) = &login.enc_type {
            enc_types.insert(value.to_string());
        }
        for encrypted in [
            &login.encrypted_username,
            &login.encrypted_password,
            &login.encrypted_unknown_fields,
        ]
        .into_iter()
        .flatten()
        {
            fields += 1;
            if encrypted.len() > config.max_encrypted_field_bytes {
                invalid += 1;
                continue;
            }
            decode_buf.clear();
            let decoded = STANDARD
                .decode_vec(encrypted.trim(), &mut decode_buf)
                .ok()
                .and_then(|_| decode_login_blob(&decode_buf).ok());
            match decoded {
                Some(blob) => {
                    valid += 1;
                    algorithms.insert(blob.cipher.to_owned());
                }
                None => invalid += 1,
            }
        }
    }
    let compatible = !store.logins.is_empty() && fields > 0 && valid == fields;
    let compatibility = if store.logins.is_empty() {
        "empty"
    } else if valid == fields {
        "supported"
    } else if valid > 0 {
        "partial"
    } else {
        "unsupported"
    };
    let offline_state = if compatible {
        "requires_matching_key_database_and_primary_password_assessment"
    } else {
        "not_ready"
    };
    let mut attributes = base_attributes(
        "login_store",
        "firefox_logins_json",
        compatible,
        compatibility,
        "requires_key_database_assessment",
        offline_state,
    );
    attributes.insert("candidateAudit".into(),json!({"requested":!config.candidates.is_empty(),"suppliedCount":config.candidates.len(),"testedCount":0,"matchFound":false,"stoppedReason":"candidates_are_tested_only_against_key_database_inputs","candidateValuesEmitted":false,"credentialPlaintextEmitted":false}));
    attributes.insert("keyInventory".into(), Value::Null);
    attributes.insert("loginInventory".into(),json!({"loginCount":store.logins.len(),"disabledHostCount":store.disabled_hosts.len(),"encryptedFieldCount":fields,"validEncryptedFieldCount":valid,"invalidEncryptedFieldCount":invalid,"loginCipherAlgorithms":algorithms,"encTypeValues":enc_types,"hostnamesEmitted":false,"usernamesEmitted":false,"passwordsEmitted":false}));
    attributes.insert("limitations".into(),json!(["login-store audit validates encrypted-field structure only","matching key4.db or key3.db is assessed as a separate input because this technique receives no profile-group companion contract","no saved login ciphertext or plaintext is emitted"]));
    let warnings = if invalid > 0 {
        vec![Warning {
            code: "PARTIAL_ENCRYPTED_FIELD_COMPATIBILITY".into(),
            message: format!(
                "{invalid} encrypted login fields were malformed, oversized, or used unsupported ciphers"
            ),
        }]
    } else {
        Vec::new()
    };
    Ok((
        attributes,
        "json".into(),
        store
            .version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into()),
        0,
        warnings,
    ))
}

fn base_attributes(
    input_kind: &str,
    format: &str,
    compatible: bool,
    compatibility: &str,
    primary: &str,
    offline: &str,
) -> Map<String, Value> {
    Map::from_iter([
        ("inputKind".into(), json!(input_kind)),
        ("format".into(), json!(format)),
        ("compatible".into(), json!(compatible)),
        ("compatibility".into(), json!(compatibility)),
        ("primaryPasswordState".into(), json!(primary)),
        ("offlineRecoveryState".into(), json!(offline)),
        ("networkUsed".into(), json!(false)),
        ("ambientWordlistsUsed".into(), json!(false)),
        ("credentialPlaintextEmitted".into(), json!(false)),
        ("secretMaterialEmitted".into(), json!(false)),
    ])
}

fn table_columns(connection: &Connection, table: &str) -> Result<BTreeSet<String>, PluginError> {
    let exists: Option<i64> = connection
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND lower(name)=lower(?) LIMIT 1",
            [table],
            |row| row.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Ok(BTreeSet::new());
    }
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    Ok(rows.collect::<Result<BTreeSet<_>, _>>()?)
}
fn pbe_supported(item: &PbeItem, config: &ParseConfig) -> bool {
    match item {
        PbeItem::TripleDes {
            entry_salt,
            ciphertext,
        } => !entry_salt.is_empty() && !ciphertext.is_empty() && ciphertext.len() % 8 == 0,
        PbeItem::Pbes2 {
            entry_salt,
            iteration_count,
            key_length,
            iv,
            ciphertext,
        } => {
            !entry_salt.is_empty()
                && *iteration_count > 0
                && *iteration_count <= config.max_kdf_iterations
                && *key_length == 32
                && iv.len() == 14
                && !ciphertext.is_empty()
                && ciphertext.len() % 16 == 0
        }
    }
}
fn password_matches(item: &PbeItem, global_salt: &[u8], password: &[u8]) -> AnyResult<bool> {
    let mut clear = decrypt_pbe(item, password, global_salt)?;
    let matched = clear.starts_with(PASSWORD_CHECK);
    clear.zeroize();
    Ok(matched)
}
fn decrypt_pbe(item: &PbeItem, password: &[u8], global_salt: &[u8]) -> AnyResult<Vec<u8>> {
    match item {
        PbeItem::TripleDes {
            entry_salt,
            ciphertext,
        } => {
            let (mut key, mut iv) = moz_3des_key_iv(global_salt, password, entry_salt);
            let result = cbc_nopad::<TDesCbcDec>(&key, &iv, ciphertext);
            key.zeroize();
            iv.zeroize();
            result
        }
        PbeItem::Pbes2 {
            entry_salt,
            iteration_count,
            key_length,
            iv,
            ciphertext,
        } => {
            if *key_length != 32 || iv.len() != 14 {
                bail!("unsupported PBES2 dimensions")
            }
            let mut h = Sha1::new();
            h.update(global_salt);
            h.update(password);
            let mut base: [u8; 20] = h.finalize().into();
            let mut key =
                pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(&base, entry_salt, *iteration_count);
            base.zeroize();
            let mut real_iv = [0u8; 16];
            real_iv[0] = 0x04;
            real_iv[1] = 0x0e;
            real_iv[2..].copy_from_slice(iv);
            let result = cbc_nopad::<Aes256CbcDec>(&key, &real_iv, ciphertext);
            key.zeroize();
            real_iv.zeroize();
            result
        }
    }
}
fn cbc_nopad<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> AnyResult<Vec<u8>>
where
    C: KeyIvInit + BlockDecryptMut,
{
    C::new_from_slices(key, iv)?
        .decrypt_padded_vec_mut::<NoPadding>(ciphertext)
        .map_err(|_| anyhow!("NSS PBE decryption failed"))
}
fn moz_3des_key_iv(global_salt: &[u8], password: &[u8], entry_salt: &[u8]) -> ([u8; 24], [u8; 8]) {
    let mut h = Sha1::new();
    h.update(global_salt);
    h.update(password);
    let mut hp: [u8; 20] = h.finalize().into();
    let mut padded = [0u8; 20];
    let n = entry_salt.len().min(20);
    padded[..n].copy_from_slice(&entry_salt[..n]);
    let mut h = Sha1::new();
    h.update(hp);
    h.update(entry_salt);
    hp.zeroize();
    let mut chp: [u8; 20] = h.finalize().into();
    let base_mac = <HmacSha1 as hmac::digest::KeyInit>::new_from_slice(&chp).expect("HMAC key");
    chp.zeroize();
    let mut k1 = hmac_sha1_from_base(&base_mac, &[&padded, entry_salt]);
    let mut temp = hmac_sha1_from_base(&base_mac, &[&padded]);
    let mut k2 = hmac_sha1_from_base(&base_mac, &[&temp, entry_salt]);
    temp.zeroize();
    let mut combined = [0u8; 40];
    combined[..20].copy_from_slice(&k1);
    combined[20..].copy_from_slice(&k2);
    k1.zeroize();
    k2.zeroize();
    let mut key = [0u8; 24];
    key.copy_from_slice(&combined[..24]);
    let mut iv = [0u8; 8];
    iv.copy_from_slice(&combined[32..]);
    combined.zeroize();
    (key, iv)
}
fn hmac_sha1_from_base(base: &HmacSha1, parts: &[&[u8]]) -> [u8; 20] {
    let mut mac = base.clone();
    for part in parts {
        mac.update(part)
    }
    mac.finalize().into_bytes().into()
}
fn check_cancel(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
