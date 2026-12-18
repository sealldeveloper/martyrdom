//! Session Desktop (`Session/config.json` + `Session/sql/db.sqlite`) forensic parser
//! and pure-Rust SQLCipher 4 Page-1 verification (`HMAC-SHA512` + `AES-256-CBC`).

use crate::{
    InputMessage, PluginError, check_cancelled,
    crypto::{aes_256_cbc_decrypt_nopad, pbkdf2_sha512, verify_hmac_sha512_slices},
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

/// SQLCipher 4 default page size (4096 bytes), IV (16 bytes), and HMAC-SHA512 (64 bytes).
pub const SQLCIPHER4_PAGE_SIZE: usize = 4096;
pub const SQLCIPHER4_SALT_LEN: usize = 16;
pub const SQLCIPHER4_IV_LEN: usize = 16;
pub const SQLCIPHER4_HMAC_LEN: usize = 64;
pub const SQLCIPHER4_RESERVE_LEN: usize = SQLCIPHER4_IV_LEN + SQLCIPHER4_HMAC_LEN; // 80
pub const SQLCIPHER4_HMAC_SALT_MASK: u8 = 0x3a;
pub const SQLCIPHER4_FAST_PBKDF2_ITER: u32 = 2;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Clone)]
pub struct SessionRecoveryResult {
    pub decryption_status: &'static str,
    pub has_plaintext_key: bool,
    pub has_encrypted_key: bool,
    pub sqlcipher_verified: bool,
    pub open_dev_tools: Option<bool>,
    pub user_metadata: Map<String, Value>,
    pub bytes_read: u64,
    pub sha256: String,
    pub operation: &'static str,
}

struct ParsedSessionConfig {
    raw_key: Option<Zeroizing<[u8; 32]>>,
    has_plaintext_key: bool,
    has_encrypted_key: bool,
    open_dev_tools: Option<bool>,
    user_metadata: Map<String, Value>,
}

/// Detect whether JSON bytes resemble a Session Desktop `config.json`.
pub fn looks_like_session_config(bytes: &[u8], source_path: &str) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    let has_key = obj
        .get("key")
        .and_then(Value::as_str)
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let has_enc_key = obj
        .get("encryptedKey")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let has_session_markers = obj.contains_key("openDevTools")
        || obj.contains_key("mediaPermissions")
        || obj.contains_key("callMediaPermissions")
        || obj.contains_key("hideMenuBar")
        || source_path.to_ascii_lowercase().contains("session");
    (has_key || has_enc_key) && has_session_markers
}

/// Verify SQLCipher 4 Page 1 in pure Rust using a raw 32-byte key (`x'<64-hex>'`):
/// 1. Derive `hmac_key = PBKDF2-HMAC-SHA512(enc_key, salt ^ 0x3a, 2)` (32 bytes)
/// 2. Verify `HMAC-SHA512(hmac_key, page[16..4032] || 1u32_le) == page[4032..4096]` in constant time
/// 3. Decrypt `page[16..4016]` with AES-256-CBC (no padding) using `enc_key` and `iv = page[4016..4032]`
/// 4. Validate the SQLite 3 Page-1 header (`"SQLite format 3\0"` + valid SQLite header fields)
pub fn verify_sqlcipher4_page1(page1: &[u8], raw_key: &[u8; 32]) -> bool {
    if page1.len() < SQLCIPHER4_PAGE_SIZE {
        return false;
    }
    let page = &page1[..SQLCIPHER4_PAGE_SIZE];
    let salt = &page[..SQLCIPHER4_SALT_LEN];

    let mut hmac_salt = [0u8; SQLCIPHER4_SALT_LEN];
    for i in 0..SQLCIPHER4_SALT_LEN {
        hmac_salt[i] = salt[i] ^ SQLCIPHER4_HMAC_SALT_MASK;
    }

    let Ok(hmac_key) = pbkdf2_sha512(raw_key, &hmac_salt, SQLCIPHER4_FAST_PBKDF2_ITER, 32) else {
        return false;
    };

    let ct_end = SQLCIPHER4_PAGE_SIZE - SQLCIPHER4_RESERVE_LEN; // 4016
    let iv_end = SQLCIPHER4_PAGE_SIZE - SQLCIPHER4_HMAC_LEN; // 4032
    let page_no_le = 1u32.to_le_bytes();

    if verify_hmac_sha512_slices(
        &hmac_key,
        &[&page[SQLCIPHER4_SALT_LEN..iv_end], &page_no_le],
        &page[iv_end..SQLCIPHER4_PAGE_SIZE],
    )
    .is_err()
    {
        return false;
    }

    let mut iv = [0u8; SQLCIPHER4_IV_LEN];
    iv.copy_from_slice(&page[ct_end..iv_end]);

    let Ok(plaintext) =
        aes_256_cbc_decrypt_nopad(raw_key, &iv, &page[SQLCIPHER4_SALT_LEN..ct_end])
    else {
        return false;
    };

    if plaintext.len() < 84 {
        return false;
    }

    // Accept either direct `"SQLite format 3\0"` at plaintext[0..16], or standard SQLCipher 4
    // where offset 0..16 on disk holds the salt and decrypted bytes 0..84 are SQLite header bytes 16..100.
    if &plaintext[..16] == SQLITE_MAGIC {
        return true;
    }

    let mut reconstructed = Zeroizing::new([0u8; 100]);
    reconstructed[..16].copy_from_slice(SQLITE_MAGIC);
    reconstructed[16..100].copy_from_slice(&plaintext[..84]);
    is_valid_sqlite3_header(&reconstructed)
}

fn is_valid_sqlite3_header(hdr: &[u8; 100]) -> bool {
    if &hdr[..16] != SQLITE_MAGIC {
        return false;
    }
    let page_size = u16::from_be_bytes([hdr[16], hdr[17]]);
    let valid_page_size = page_size == 1
        || ((512..=32768).contains(&page_size) && page_size.is_power_of_two());
    let write_ver = hdr[18];
    let read_ver = hdr[19];
    let max_payload = hdr[21];
    let min_payload = hdr[22];
    let leaf_payload = hdr[23];
    valid_page_size
        && (1..=2).contains(&write_ver)
        && (1..=2).contains(&read_ver)
        && max_payload == 64
        && min_payload == 32
        && leaf_payload == 32
}

/// Process a staged Session Desktop `config.json` (and optional companion `sql/db.sqlite`).
pub fn process_session_config(
    bytes: &[u8],
    sha256: String,
    input: &InputMessage,
    override_key: Option<&[u8; 32]>,
    max_input_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<SessionRecoveryResult, PluginError> {
    check_cancelled(cancelled)?;
    let parsed = parse_session_config_json(bytes)?;
    let effective_key: Option<&[u8; 32]> = override_key.or(parsed.raw_key.as_deref());

    let db_path = find_session_db_for_config(input)?;
    let mut total_bytes = bytes.len() as u64;
    let mut sqlcipher_verified = false;
    let mut key_tried_and_failed = false;

    if let Some(db) = db_path {
        check_cancelled(cancelled)?;
        let (page1, db_read) = read_first_page_bounded(&db, max_input_bytes)?;
        total_bytes = total_bytes.saturating_add(db_read);
        if let Some(key) = effective_key {
            if verify_sqlcipher4_page1(&page1, key) {
                sqlcipher_verified = true;
            } else {
                key_tried_and_failed = true;
            }
        }
    }

    let (decryption_status, operation) = if sqlcipher_verified {
        ("verified", "session_sqlcipher_page1_verified")
    } else if key_tried_and_failed {
        ("wrong_key", "session_sqlcipher_page1_failed")
    } else {
        ("locked", "session_config_metadata_parse")
    };

    Ok(SessionRecoveryResult {
        decryption_status,
        has_plaintext_key: parsed.has_plaintext_key,
        has_encrypted_key: parsed.has_encrypted_key,
        sqlcipher_verified,
        open_dev_tools: parsed.open_dev_tools,
        user_metadata: parsed.user_metadata,
        bytes_read: total_bytes,
        sha256,
        operation,
    })
}

/// Process a staged Session Desktop `sql/db.sqlite` directly, using `override_key` or sibling `config.json`.
pub fn process_session_db(
    input: &InputMessage,
    override_key: Option<&[u8; 32]>,
    max_input_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<SessionRecoveryResult, PluginError> {
    check_cancelled(cancelled)?;
    let (page1, bytes_read, sha256) =
        read_first_page_and_hash_bounded(&input.staged_path, max_input_bytes, cancelled)?;

    // Check companion or sibling ../config.json for key/metadata.
    let sibling_cfg = find_session_config_for_db(input)?
        .and_then(|p| read_bounded_small(&p, 16 * 1024 * 1024).ok())
        .and_then(|b| parse_session_config_json(&b).ok());

    let has_plaintext_key = sibling_cfg.as_ref().is_some_and(|c| c.has_plaintext_key);
    let has_encrypted_key = sibling_cfg.as_ref().is_some_and(|c| c.has_encrypted_key);
    let open_dev_tools = sibling_cfg.as_ref().and_then(|c| c.open_dev_tools);
    let user_metadata = sibling_cfg
        .as_ref()
        .map(|c| c.user_metadata.clone())
        .unwrap_or_default();

    let effective_key: Option<&[u8; 32]> = override_key.or_else(|| {
        sibling_cfg
            .as_ref()
            .and_then(|c| c.raw_key.as_deref())
    });

    let (sqlcipher_verified, decryption_status, operation) = if let Some(key) = effective_key {
        if verify_sqlcipher4_page1(&page1, key) {
            (true, "verified", "session_sqlcipher_page1_verified")
        } else {
            (false, "wrong_key", "session_sqlcipher_page1_failed")
        }
    } else {
        (false, "locked", "session_sqlcipher_locked")
    };

    Ok(SessionRecoveryResult {
        decryption_status,
        has_plaintext_key,
        has_encrypted_key,
        sqlcipher_verified,
        open_dev_tools,
        user_metadata,
        bytes_read,
        sha256,
        operation,
    })
}

fn parse_session_config_json(bytes: &[u8]) -> Result<ParsedSessionConfig, PluginError> {
    let val: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = val.as_object().ok_or(PluginError::Malformed)?;

    let mut raw_key: Option<Zeroizing<[u8; 32]>> = None;
    let mut has_plaintext_key = false;
    if let Some(k) = obj.get("key").and_then(Value::as_str)
        && k.len() == 64
        && k.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(decoded) = hex::decode(k)
        && decoded.len() == 32
    {
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&decoded);
        raw_key = Some(arr);
        has_plaintext_key = true;
    }

    let has_encrypted_key = obj
        .get("encryptedKey")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());

    let open_dev_tools = obj.get("openDevTools").and_then(Value::as_bool);

    let mut user_metadata = Map::new();
    for (k, v) in obj {
        if is_sensitive_config_key(k) {
            continue;
        }
        // Only retain bounded scalar/safe non-secret config entries.
        match v {
            Value::Bool(_) | Value::Number(_) => {
                user_metadata.insert(k.clone(), v.clone());
            }
            Value::String(s) if s.len() <= 256 => {
                user_metadata.insert(k.clone(), Value::String(s.clone()));
            }
            _ => {}
        }
    }

    Ok(ParsedSessionConfig {
        raw_key,
        has_plaintext_key,
        has_encrypted_key,
        open_dev_tools,
        user_metadata,
    })
}

fn is_sensitive_config_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const BLOCKED: &[&str] = &[
        "key",
        "secret",
        "password",
        "passphrase",
        "token",
        "seed",
        "mnemonic",
        "cookie",
        "auth",
        "credential",
        "private",
    ];
    BLOCKED.iter().any(|word| lower.contains(word))
}

fn find_session_db_for_config(input: &InputMessage) -> Result<Option<PathBuf>, PluginError> {
    let staged_parent = input
        .staged_path
        .parent()
        .and_then(|p| p.canonicalize().ok());

    for comp in &input.companions {
        let name = comp
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name == "db.sqlite" {
            let meta = match fs::symlink_metadata(comp) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(PluginError::Io(e)),
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PluginError::InputLimit);
            }
            return Ok(Some(comp.clone()));
        }
    }

    if let Some(parent) = input.staged_path.parent() {
        let candidate = parent.join("sql").join("db.sqlite");
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(PluginError::InputLimit);
                }
                // Verify sibling `sql` directory is not a symlink escaping `staged_parent`.
                let sql_dir = parent.join("sql");
                let sql_meta = fs::symlink_metadata(&sql_dir)?;
                if sql_meta.file_type().is_symlink() || !sql_meta.is_dir() {
                    return Err(PluginError::InputLimit);
                }
                if let (Some(sp), Ok(cand_parent)) =
                    (&staged_parent, sql_dir.canonicalize())
                    && !cand_parent.starts_with(sp)
                {
                    return Err(PluginError::InputLimit);
                }
                return Ok(Some(candidate));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(PluginError::Io(e)),
        }
    }

    Ok(None)
}

fn find_session_config_for_db(input: &InputMessage) -> Result<Option<PathBuf>, PluginError> {
    for comp in &input.companions {
        let name = comp
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name == "config.json" {
            let meta = match fs::symlink_metadata(comp) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(PluginError::Io(e)),
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(PluginError::InputLimit);
            }
            return Ok(Some(comp.clone()));
        }
    }

    if let Some(sql_dir) = input.staged_path.parent()
        && sql_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("sql"))
        && let Some(session_dir) = sql_dir.parent()
    {
        let candidate = session_dir.join("config.json");
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(PluginError::InputLimit);
                }
                return Ok(Some(candidate));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(PluginError::Io(e)),
        }
    }

    Ok(None)
}

fn read_first_page_bounded(path: &Path, limit: u64) -> Result<(Vec<u8>, u64), PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut file = fs::File::open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() || open_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let to_read = (open_meta.len() as usize).min(SQLCIPHER4_PAGE_SIZE);
    let mut page = vec![0u8; to_read];
    file.read_exact(&mut page)?;
    Ok((page, to_read as u64))
}

fn read_first_page_and_hash_bounded(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(Vec<u8>, u64, String), PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut file = fs::File::open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() || open_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut hasher = Sha256::new();
    let mut page1 = Vec::with_capacity(SQLCIPHER4_PAGE_SIZE);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        if page1.len() < SQLCIPHER4_PAGE_SIZE {
            let need = (SQLCIPHER4_PAGE_SIZE - page1.len()).min(n);
            page1.extend_from_slice(&buf[..need]);
        }
        hasher.update(&buf[..n]);
    }
    Ok((page1, total, hex::encode(hasher.finalize())))
}

fn read_bounded_small(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = fs::File::open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() || open_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(open_meta.len() as usize));
    file.take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(out)
}
