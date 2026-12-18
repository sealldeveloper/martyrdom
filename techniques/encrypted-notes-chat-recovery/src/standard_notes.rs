//! Standard Notes encrypted backup parser and offline decryptor.
//!
//! Supports:
//! - Protocol `004`: Argon2id (`mem <= 256 MiB`, `ops <= 16`) + `XChaCha20-Poly1305`
//!   (both direct `master_key` wrapping and `SN|ItemsKey` key hierarchies)
//! - Protocol `003`: PBKDF2-HMAC-SHA512 (`<= 2_000_000` rounds) + `HMAC-SHA256` + `AES-256-CBC`

use crate::crypto::{
    CryptoError, aes_256_cbc_decrypt_pkcs7, argon2id_derive, pbkdf2_sha512, verify_hmac_sha256,
    xchacha20_poly1305_decrypt,
};
use base64::{Engine as _, engine::general_purpose};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

/// Standard Notes 004 default Argon2id parameters (`64 MiB`, `5` iterations, `1` lane).
pub const SN004_DEFAULT_MEM_BYTES: u64 = 64 * 1024 * 1024;
pub const SN004_DEFAULT_OPS: u32 = 5;
pub const SN004_DEFAULT_LANES: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardNotesError {
    Malformed,
    WorkFactorLimit,
    RecordLimit,
    Cancelled,
}

#[derive(Debug, Clone)]
pub struct DecryptedNoteEntry {
    pub note_id: String,
    pub content_type: String,
    pub title: Option<String>,
    pub body_text: Option<Zeroizing<String>>,
    pub is_encrypted: bool,
    pub decryption_status: &'static str,
    pub protocol_version: String,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub item_count: usize,
}

pub enum StandardNotesOutcome {
    Entries {
        entries: Vec<DecryptedNoteEntry>,
        protocol_version: String,
        operation: &'static str,
    },
    WrongPassword {
        protocol_version: String,
        item_count: usize,
        operation: &'static str,
    },
}

#[derive(Deserialize)]
struct BackupDocument {
    #[serde(default)]
    version: Option<String>,
    #[serde(rename = "keyParams", alias = "auth_params", default)]
    key_params: Option<KeyParams>,
    items: Vec<BackupItem>,
}

#[derive(Deserialize)]
struct KeyParams {
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    pw_nonce: Option<String>,
    #[serde(default)]
    pw_salt: Option<String>,
    #[serde(default)]
    pw_cost: Option<u32>,
    #[serde(alias = "mem_limit", default)]
    pw_mem_limit: Option<u64>,
    #[serde(alias = "ops_limit", default)]
    pw_ops_limit: Option<u32>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct BackupItem {
    content_type: String,
    uuid: String,
    content: Value,
    #[serde(default)]
    enc_item_key: Option<String>,
    #[serde(default)]
    items_key_id: Option<String>,
    #[serde(default)]
    auth_hash: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
    #[serde(default)]
    deleted: Option<bool>,
}

/// Detect whether a JSON payload looks like a Standard Notes backup file.
pub fn looks_like_standard_notes_backup(bytes: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    let has_items = obj.get("items").is_some_and(Value::is_array);
    let has_kp = obj.contains_key("keyParams") || obj.contains_key("auth_params");
    let has_ver = obj
        .get("version")
        .and_then(Value::as_str)
        .is_some_and(|v| v == "003" || v == "004");
    has_items && (has_kp || has_ver)
}

/// Parse and (when `password` is supplied) decrypt a Standard Notes backup.
pub fn process_standard_notes_backup(
    bytes: &[u8],
    password: Option<&str>,
    max_records: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<StandardNotesOutcome, StandardNotesError> {
    check_cancel(cancelled)?;
    let doc: BackupDocument =
        serde_json::from_slice(bytes).map_err(|_| StandardNotesError::Malformed)?;
    if doc.items.len() > max_records {
        return Err(StandardNotesError::RecordLimit);
    }

    let protocol_version = detect_protocol_version(&doc);
    let total_items = doc.items.len();

    let encrypted_items: Vec<&BackupItem> = doc
        .items
        .iter()
        .filter(|it| is_encrypted_content(&it.content))
        .collect();

    if encrypted_items.is_empty() {
        // Plaintext Standard Notes export.
        let mut entries = Vec::new();
        for item in &doc.items {
            check_cancel(cancelled)?;
            if item.deleted.unwrap_or(false) || !is_note_like(&item.content_type) {
                continue;
            }
            let (title, body) = extract_note_fields(&item.content);
            entries.push(DecryptedNoteEntry {
                note_id: item.uuid.clone(),
                content_type: item.content_type.clone(),
                title,
                body_text: body.map(Zeroizing::new),
                is_encrypted: false,
                decryption_status: "unencrypted",
                protocol_version: protocol_version.clone(),
                created_at: item.created_at.clone(),
                modified_at: item.updated_at.clone(),
                item_count: total_items,
            });
        }
        return Ok(StandardNotesOutcome::Entries {
            entries,
            protocol_version,
            operation: "standard_notes_plaintext_parse",
        });
    }

    // Without password: emit locked inventory records.
    let Some(pw) = password else {
        let mut entries = Vec::new();
        for item in &encrypted_items {
            check_cancel(cancelled)?;
            if !is_note_like(&item.content_type) {
                continue;
            }
            entries.push(DecryptedNoteEntry {
                note_id: item.uuid.clone(),
                content_type: item.content_type.clone(),
                title: None,
                body_text: None,
                is_encrypted: true,
                decryption_status: "locked",
                protocol_version: protocol_version.clone(),
                created_at: item.created_at.clone(),
                modified_at: item.updated_at.clone(),
                item_count: total_items,
            });
        }
        if entries.is_empty()
            && let Some(first) = encrypted_items.first()
        {
            entries.push(DecryptedNoteEntry {
                note_id: first.uuid.clone(),
                content_type: first.content_type.clone(),
                title: None,
                body_text: None,
                is_encrypted: true,
                decryption_status: "locked",
                protocol_version: protocol_version.clone(),
                created_at: first.created_at.clone(),
                modified_at: first.updated_at.clone(),
                item_count: total_items,
            });
        }
        return Ok(StandardNotesOutcome::Entries {
            entries,
            protocol_version,
            operation: "standard_notes_locked_inventory",
        });
    };

    let kp = doc.key_params.as_ref().ok_or(StandardNotesError::Malformed)?;

    match protocol_version.as_str() {
        "004" => decrypt_protocol_004(&doc, kp, pw, total_items, cancelled),
        "003" => decrypt_protocol_003(&doc, kp, pw, total_items, cancelled),
        _ => Err(StandardNotesError::Malformed),
    }
}

fn decrypt_protocol_004(
    doc: &BackupDocument,
    kp: &KeyParams,
    password: &str,
    total_items: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<StandardNotesOutcome, StandardNotesError> {
    check_cancel(cancelled)?;
    let identifier = kp
        .identifier
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(StandardNotesError::Malformed)?;
    let pw_nonce = kp
        .pw_nonce
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(StandardNotesError::Malformed)?;

    let mem_bytes = kp.pw_mem_limit.unwrap_or(SN004_DEFAULT_MEM_BYTES);
    let ops = kp.pw_ops_limit.unwrap_or(SN004_DEFAULT_OPS);

    let seed = format!("{identifier}:{pw_nonce}");
    let salt_hash = Sha256::digest(seed.as_bytes());
    let salt16 = &salt_hash[..16];

    let derived = argon2id_derive(
        password.as_bytes(),
        salt16,
        mem_bytes,
        ops,
        SN004_DEFAULT_LANES,
        64,
    )
    .map_err(map_crypto_err)?;

    let mut master_key = Zeroizing::new([0u8; 32]);
    master_key.copy_from_slice(&derived[..32]);

    check_cancel(cancelled)?;

    // First pass: unwrap any SN|ItemsKey items encrypted directly with `master_key`.
    let mut items_keys: HashMap<String, Zeroizing<[u8; 32]>> = HashMap::new();
    let mut auth_attempted = 0usize;
    let mut auth_succeeded = 0usize;

    for item in &doc.items {
        check_cancel(cancelled)?;
        if item.content_type != "SN|ItemsKey" {
            continue;
        }
        let Some(content_str) = item.content.as_str() else {
            continue;
        };
        if !content_str.starts_with("004:") {
            continue;
        }
        auth_attempted += 1;
        if let Ok(plain) = decrypt_004_envelope(content_str, &master_key)
            && let Ok(val) = serde_json::from_slice::<Value>(&plain)
            && let Some(ik_hex) = val.get("itemsKey").and_then(Value::as_str)
            && let Ok(ik) = decode_key_32(ik_hex.as_bytes())
        {
            auth_succeeded += 1;
            items_keys.insert(item.uuid.clone(), ik);
        }
    }

    // Second pass: decrypt Note items.
    let mut entries = Vec::new();
    for item in &doc.items {
        check_cancel(cancelled)?;
        if item.deleted.unwrap_or(false) || !is_note_like(&item.content_type) {
            continue;
        }
        let Some(content_str) = item.content.as_str() else {
            continue;
        };
        if !content_str.starts_with("004:") {
            continue;
        }
        let enc_item_key = item
            .enc_item_key
            .as_deref()
            .ok_or(StandardNotesError::Malformed)?;

        auth_attempted += 1;

        let unwrapped = unwrap_004_item_key(
            enc_item_key,
            item.items_key_id.as_deref(),
            &master_key,
            &items_keys,
        );
        let Ok(item_key) = unwrapped else {
            continue;
        };
        let Ok(plain_content) = decrypt_004_envelope(content_str, &item_key) else {
            continue;
        };

        auth_succeeded += 1;
        let parsed: Value =
            serde_json::from_slice(&plain_content).map_err(|_| StandardNotesError::Malformed)?;
        let (title, body) = extract_note_fields(&parsed);
        entries.push(DecryptedNoteEntry {
            note_id: item.uuid.clone(),
            content_type: item.content_type.clone(),
            title,
            body_text: body.map(Zeroizing::new),
            is_encrypted: true,
            decryption_status: "decrypted",
            protocol_version: "004".into(),
            created_at: item.created_at.clone(),
            modified_at: item.updated_at.clone(),
            item_count: total_items,
        });
    }

    if auth_attempted > 0 && auth_succeeded == 0 {
        return Ok(StandardNotesOutcome::WrongPassword {
            protocol_version: "004".into(),
            item_count: total_items,
            operation: "standard_notes_004_decrypt",
        });
    }

    Ok(StandardNotesOutcome::Entries {
        entries,
        protocol_version: "004".into(),
        operation: "standard_notes_004_decrypt",
    })
}

fn unwrap_004_item_key(
    enc_item_key: &str,
    items_key_id: Option<&str>,
    master_key: &[u8; 32],
    items_keys: &HashMap<String, Zeroizing<[u8; 32]>>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    // Prefer referenced SN|ItemsKey when present.
    if let Some(ik_id) = items_key_id
        && let Some(ik) = items_keys.get(ik_id)
        && let Ok(plain) = decrypt_004_envelope(enc_item_key, ik)
    {
        return decode_key_32(&plain);
    }

    // Try direct master_key wrapping.
    if let Ok(plain) = decrypt_004_envelope(enc_item_key, master_key) {
        return decode_key_32(&plain);
    }

    // Fallback: try any unwrapped SN|ItemsKey.
    for ik in items_keys.values() {
        if let Ok(plain) = decrypt_004_envelope(enc_item_key, ik) {
            return decode_key_32(&plain);
        }
    }

    Err(CryptoError::AuthenticationFailed)
}

/// Decrypt a Standard Notes `004:<nonce_hex>:<ciphertext_b64>:<auth_data_b64>` envelope.
pub fn decrypt_004_envelope(
    envelope: &str,
    key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let parts: Vec<&str> = envelope.splitn(4, ':').collect();
    if parts.len() != 4 || parts[0] != "004" {
        return Err(CryptoError::InvalidParameters);
    }
    let nonce_bytes = hex::decode(parts[1]).map_err(|_| CryptoError::InvalidParameters)?;
    if nonce_bytes.len() != 24 {
        return Err(CryptoError::InvalidParameters);
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);

    let ct_tag = decode_b64_flexible(parts[2]).ok_or(CryptoError::InvalidParameters)?;
    let aad = parts[3].as_bytes();
    xchacha20_poly1305_decrypt(&ct_tag, &nonce, key, aad)
}

fn decrypt_protocol_003(
    doc: &BackupDocument,
    kp: &KeyParams,
    password: &str,
    total_items: usize,
    cancelled: Option<&AtomicBool>,
) -> Result<StandardNotesOutcome, StandardNotesError> {
    check_cancel(cancelled)?;
    let pw_salt = kp
        .pw_salt
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(StandardNotesError::Malformed)?;
    let pw_cost = kp.pw_cost.ok_or(StandardNotesError::Malformed)?;

    let dk = pbkdf2_sha512(password.as_bytes(), pw_salt.as_bytes(), pw_cost, 96)
        .map_err(map_crypto_err)?;

    let mut mk = Zeroizing::new([0u8; 32]);
    let mut ak = Zeroizing::new([0u8; 32]);
    mk.copy_from_slice(&dk[32..64]);
    ak.copy_from_slice(&dk[64..96]);

    let mut auth_attempted = 0usize;
    let mut auth_succeeded = 0usize;
    let mut entries = Vec::new();

    for item in &doc.items {
        check_cancel(cancelled)?;
        if item.deleted.unwrap_or(false) || !is_note_like(&item.content_type) {
            continue;
        }
        let Some(content_str) = item.content.as_str() else {
            continue;
        };
        if !content_str.starts_with("003:") {
            continue;
        }
        let enc_item_key = item
            .enc_item_key
            .as_deref()
            .ok_or(StandardNotesError::Malformed)?;

        auth_attempted += 1;

        let Ok(item_key_plain) = decrypt_003_envelope(enc_item_key, None, &mk, &ak) else {
            continue;
        };
        let Ok((item_ek, item_ak)) = decode_key_64_pair(&item_key_plain) else {
            continue;
        };
        let Ok(content_plain) =
            decrypt_003_envelope(content_str, item.auth_hash.as_deref(), &item_ek, &item_ak)
        else {
            continue;
        };

        auth_succeeded += 1;
        let parsed: Value =
            serde_json::from_slice(&content_plain).map_err(|_| StandardNotesError::Malformed)?;
        let (title, body) = extract_note_fields(&parsed);
        entries.push(DecryptedNoteEntry {
            note_id: item.uuid.clone(),
            content_type: item.content_type.clone(),
            title,
            body_text: body.map(Zeroizing::new),
            is_encrypted: true,
            decryption_status: "decrypted",
            protocol_version: "003".into(),
            created_at: item.created_at.clone(),
            modified_at: item.updated_at.clone(),
            item_count: total_items,
        });
    }

    if auth_attempted > 0 && auth_succeeded == 0 {
        return Ok(StandardNotesOutcome::WrongPassword {
            protocol_version: "003".into(),
            item_count: total_items,
            operation: "standard_notes_003_decrypt",
        });
    }

    Ok(StandardNotesOutcome::Entries {
        entries,
        protocol_version: "003".into(),
        operation: "standard_notes_003_decrypt",
    })
}

/// Decrypt a Standard Notes Protocol `003` envelope:
/// - 5-part standard form: `003:<auth_hash_hex>:<uuid>:<iv_hex>:<ct_b64>`
/// - 4-part fallback form: `003:<uuid>:<iv_hex>:<ct_b64>` with external `fallback_auth_hash`
pub fn decrypt_003_envelope(
    envelope: &str,
    fallback_auth_hash: Option<&str>,
    ek: &[u8; 32],
    ak: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let parts: Vec<&str> = envelope.split(':').collect();
    let (auth_hash_hex, uuid, iv_hex, ct_b64) = match parts.as_slice() {
        ["003", auth_hash, uuid, iv_hex, ct_b64] => (*auth_hash, *uuid, *iv_hex, *ct_b64),
        ["003", uuid, iv_hex, ct_b64] => {
            let ah = fallback_auth_hash.ok_or(CryptoError::AuthenticationFailed)?;
            (ah, *uuid, *iv_hex, *ct_b64)
        }
        _ => return Err(CryptoError::InvalidParameters),
    };

    let expected_mac = hex::decode(auth_hash_hex).map_err(|_| CryptoError::AuthenticationFailed)?;
    let string_to_auth = format!("003:{uuid}:{iv_hex}:{ct_b64}");
    verify_hmac_sha256(ak, string_to_auth.as_bytes(), &expected_mac)?;

    let iv_bytes = hex::decode(iv_hex).map_err(|_| CryptoError::InvalidParameters)?;
    if iv_bytes.len() != 16 {
        return Err(CryptoError::InvalidParameters);
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_bytes);

    let ct = decode_b64_flexible(ct_b64).ok_or(CryptoError::InvalidParameters)?;
    aes_256_cbc_decrypt_pkcs7(ek, &iv, &ct)
}

fn decode_key_32(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut out = Zeroizing::new([0u8; 32]);
    if raw.len() == 32 {
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let trimmed = std::str::from_utf8(raw)
        .map_err(|_| CryptoError::InvalidParameters)?
        .trim();
    if trimmed.len() == 64 {
        let decoded = Zeroizing::new(hex::decode(trimmed).map_err(|_| CryptoError::InvalidParameters)?);
        if decoded.len() == 32 {
            out.copy_from_slice(&decoded);
            return Ok(out);
        }
    }
    Err(CryptoError::InvalidParameters)
}

fn decode_key_64_pair(
    raw: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), CryptoError> {
    let bytes = if raw.len() == 64 {
        Zeroizing::new(raw.to_vec())
    } else {
        let trimmed = std::str::from_utf8(raw)
            .map_err(|_| CryptoError::InvalidParameters)?
            .trim();
        if trimmed.len() != 128 {
            return Err(CryptoError::InvalidParameters);
        }
        Zeroizing::new(hex::decode(trimmed).map_err(|_| CryptoError::InvalidParameters)?)
    };
    if bytes.len() != 64 {
        return Err(CryptoError::InvalidParameters);
    }
    let mut ek = Zeroizing::new([0u8; 32]);
    let mut ak = Zeroizing::new([0u8; 32]);
    ek.copy_from_slice(&bytes[..32]);
    ak.copy_from_slice(&bytes[32..64]);
    Ok((ek, ak))
}

fn detect_protocol_version(doc: &BackupDocument) -> String {
    if let Some(v) = doc
        .key_params
        .as_ref()
        .and_then(|kp| kp.version.as_deref())
        .filter(|v| !v.is_empty())
    {
        return v.to_owned();
    }
    if let Some(v) = doc.version.as_deref().filter(|v| !v.is_empty()) {
        return v.to_owned();
    }
    for item in &doc.items {
        if let Some(s) = item.content.as_str() {
            if s.starts_with("004:") {
                return "004".into();
            }
            if s.starts_with("003:") {
                return "003".into();
            }
        }
    }
    "unknown".into()
}

fn is_encrypted_content(val: &Value) -> bool {
    val.as_str()
        .is_some_and(|s| s.starts_with("004:") || s.starts_with("003:"))
}

fn is_note_like(content_type: &str) -> bool {
    content_type.eq_ignore_ascii_case("Note")
}

fn extract_note_fields(val: &Value) -> (Option<String>, Option<String>) {
    let Some(obj) = val.as_object() else {
        return (None, None);
    };
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let body = obj
        .get("text")
        .or_else(|| obj.get("body"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    (title, body)
}

fn decode_b64_flexible(s: &str) -> Option<Vec<u8>> {
    general_purpose::STANDARD
        .decode(s)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(s))
        .ok()
}

fn check_cancel(cancelled: Option<&AtomicBool>) -> Result<(), StandardNotesError> {
    if cancelled.is_some_and(|c| c.load(Ordering::Relaxed)) {
        Err(StandardNotesError::Cancelled)
    } else {
        Ok(())
    }
}

fn map_crypto_err(e: CryptoError) -> StandardNotesError {
    match e {
        CryptoError::WorkFactorLimit => StandardNotesError::WorkFactorLimit,
        _ => StandardNotesError::Malformed,
    }
}
