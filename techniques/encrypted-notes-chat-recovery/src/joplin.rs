//! Joplin E2EE (`database.sqlite`) read-only forensic parser and offline decryptor.
//!
//! Supports `JED01` encryption envelopes with SJCL JSON payloads (`mode: "gcm"` / `"ccm"`,
//! `ks: 128 | 256`, `ts: 64 | 96 | 128`, bounded PBKDF2-HMAC-SHA256 `<= 2_000_000` rounds)
//! for `master_keys` and `notes.encryption_cipher_text`.

use crate::{
    InputMessage, PluginError, check_cancelled,
    crypto::{CryptoError, aes_ccm_decrypt, aes_gcm_decrypt, pbkdf2_sha256},
    millis_to_rfc3339,
};
use base64::{Engine as _, engine::general_purpose};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Clone)]
pub struct JoplinNoteEntry {
    pub note_id: String,
    pub title: Option<String>,
    pub body_text: Option<Zeroizing<String>>,
    pub is_encrypted: bool,
    pub decryption_status: &'static str,
    pub encryption_method: Option<String>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub wal_staged: bool,
}

pub enum JoplinOutcome {
    Entries {
        entries: Vec<JoplinNoteEntry>,
        bytes_read: u64,
        sha256: String,
        operation: &'static str,
    },
    WrongPassword {
        bytes_read: u64,
        sha256: String,
        master_key_count: usize,
        operation: &'static str,
    },
}

struct StagedSqlite {
    _temp_dir: TempDir,
    conn: Connection,
    bytes_read: u64,
    sha256: String,
    wal_staged: bool,
}

struct MasterKeyRow {
    id: String,
    content: String,
    encryption_method: Option<i64>,
}

struct NoteRow {
    id: String,
    title: Option<String>,
    body: Option<String>,
    created_time: Option<i64>,
    updated_time: Option<i64>,
    encryption_cipher_text: Option<String>,
    encryption_applied: i64,
}

#[derive(Debug, Clone)]
pub struct Jed01Envelope<'a> {
    pub method_code: &'a str,
    pub master_key_id: Option<&'a str>,
    pub payload: &'a str,
}

#[derive(Deserialize)]
struct SjclPayload {
    iv: String,
    #[serde(default)]
    v: Option<u32>,
    #[serde(default)]
    iter: Option<u32>,
    #[serde(default = "default_ks")]
    ks: u32,
    #[serde(default)]
    ts: Option<u32>,
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    adata: String,
    #[serde(default = "default_cipher")]
    cipher: String,
    #[serde(default)]
    salt: Option<String>,
    ct: String,
}

fn default_ks() -> u32 {
    128
}

fn default_mode() -> String {
    "ccm".to_owned()
}

fn default_cipher() -> String {
    "aes".to_owned()
}

/// Parse a Joplin `JED01` encryption envelope:
/// `JED01<6-hex-header-len><2-char-method>[<32-char-master-key-id>]<sjcl-json>`
pub fn parse_jed01_envelope(raw: &str) -> Result<Jed01Envelope<'_>, CryptoError> {
    if !raw.starts_with("JED01") || raw.len() < 13 {
        return Err(CryptoError::InvalidParameters);
    }
    let header_len_hex = &raw[5..11];
    let header_len =
        usize::from_str_radix(header_len_hex, 16).map_err(|_| CryptoError::InvalidParameters)?;
    if header_len < 2 || header_len > 256 {
        return Err(CryptoError::InvalidParameters);
    }
    let header_end = 11usize
        .checked_add(header_len)
        .ok_or(CryptoError::InvalidParameters)?;
    if raw.len() <= header_end {
        return Err(CryptoError::InvalidParameters);
    }
    let header = &raw[11..header_end];
    let method_code = &header[..2];
    let rest = &header[2..];
    let master_key_id = if rest.is_empty() { None } else { Some(rest) };
    let payload = &raw[header_end..];
    Ok(Jed01Envelope {
        method_code,
        master_key_id,
        payload,
    })
}

/// Decrypt a Joplin `JED01` SJCL envelope using either a passphrase or a decrypted master key.
pub fn decrypt_jed01_payload(
    raw: &str,
    key_material: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, String), CryptoError> {
    let env = parse_jed01_envelope(raw)?;
    let sjcl: SjclPayload =
        serde_json::from_str(env.payload).map_err(|_| CryptoError::InvalidParameters)?;

    if !sjcl.cipher.eq_ignore_ascii_case("aes") {
        return Err(CryptoError::InvalidParameters);
    }
    if let Some(v) = sjcl.v
        && v != 1
    {
        return Err(CryptoError::InvalidParameters);
    }

    let key_bytes_len = match sjcl.ks {
        128 => 16usize,
        256 => 32usize,
        _ => return Err(CryptoError::InvalidParameters),
    };

    let mode_lower = sjcl.mode.to_ascii_lowercase();
    let default_ts = if mode_lower == "gcm" { 128 } else { 64 };
    let ts_bits = sjcl.ts.unwrap_or(default_ts);
    if !matches!(ts_bits, 64 | 96 | 128) {
        return Err(CryptoError::InvalidParameters);
    }
    let tag_len = (ts_bits / 8) as usize;

    let iv = decode_b64_flexible(&sjcl.iv).ok_or(CryptoError::InvalidParameters)?;
    let ct = decode_b64_flexible(&sjcl.ct).ok_or(CryptoError::InvalidParameters)?;

    let derived_key: Zeroizing<Vec<u8>> = if let Some(salt_b64) = sjcl
        .salt
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        let iter = sjcl.iter.unwrap_or(1000);
        let salt = decode_b64_flexible(salt_b64).ok_or(CryptoError::InvalidParameters)?;
        pbkdf2_sha256(key_material, &salt, iter, key_bytes_len)?
    } else {
        derive_direct_key(key_material, key_bytes_len)?
    };

    let aad = sjcl.adata.as_bytes();
    let plaintext = match mode_lower.as_str() {
        "gcm" => aes_gcm_decrypt(&derived_key, &iv, &ct, aad, tag_len)?,
        "ccm" => aes_ccm_decrypt(&derived_key, &iv, &ct, aad, tag_len)?,
        _ => return Err(CryptoError::InvalidParameters),
    };

    let method_desc = format!("JED01:{}:{}-{}", env.method_code, sjcl.ks, mode_lower);
    Ok((plaintext, method_desc))
}

fn derive_direct_key(raw: &[u8], expected_len: usize) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if raw.len() == expected_len {
        return Ok(Zeroizing::new(raw.to_vec()));
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        let trimmed = s.trim();
        if trimmed.len() >= expected_len * 2
            && trimmed.as_bytes()[..expected_len * 2]
                .iter()
                .all(|b| b.is_ascii_hexdigit())
            && let Ok(decoded) = hex::decode(&trimmed[..expected_len * 2])
        {
            return Ok(Zeroizing::new(decoded));
        }
    }
    if raw.len() > expected_len {
        return Ok(Zeroizing::new(raw[..expected_len].to_vec()));
    }
    Err(CryptoError::InvalidParameters)
}

/// Process a staged Joplin `database.sqlite` (plus same-dir `-wal`/`-shm` companions).
pub fn process_joplin_database(
    input: &InputMessage,
    password: Option<&str>,
    max_input_bytes: u64,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<JoplinOutcome, PluginError> {
    check_cancelled(cancelled)?;
    let staged = stage_and_open_sqlite(input, max_input_bytes, cancelled)?;
    check_cancelled(cancelled)?;

    let tables = list_tables(&staged.conn)?;
    if !tables.contains("NOTES") && !tables.contains("MASTER_KEYS") {
        return Err(PluginError::Malformed);
    }

    let active_mk_id = if tables.contains("SETTINGS") {
        load_active_master_key_id(&staged.conn).ok().flatten()
    } else {
        None
    };

    let master_keys = if tables.contains("MASTER_KEYS") {
        load_master_keys(&staged.conn, cancelled)?
    } else {
        Vec::new()
    };

    let notes = if tables.contains("NOTES") {
        load_notes(&staged.conn, max_records, cancelled)?
    } else {
        Vec::new()
    };

    let mut decrypted_keys: HashMap<String, Zeroizing<String>> = HashMap::new();
    let mut mk_work_factor_exceeded = false;

    if let Some(pw) = password
        && !master_keys.is_empty()
    {
        // Order active master key first.
        let mut ordered: Vec<&MasterKeyRow> = master_keys.iter().collect();
        if let Some(ref active) = active_mk_id {
            ordered.sort_by_key(|mk| if &mk.id == active { 0 } else { 1 });
        }

        for mk in ordered {
            check_cancelled(cancelled)?;
            if mk.content.is_empty() {
                continue;
            }
            match decrypt_jed01_payload(&mk.content, pw.as_bytes()) {
                Ok((plain, _)) => {
                    if let Ok(s) = String::from_utf8(plain.to_vec()) {
                        decrypted_keys.insert(mk.id.clone(), Zeroizing::new(s));
                    }
                }
                Err(CryptoError::WorkFactorLimit) => {
                    mk_work_factor_exceeded = true;
                }
                Err(_) => {}
            }
        }

        if decrypted_keys.is_empty() {
            if mk_work_factor_exceeded {
                return Err(PluginError::WorkFactorLimit);
            }
            return Ok(JoplinOutcome::WrongPassword {
                bytes_read: staged.bytes_read,
                sha256: staged.sha256,
                master_key_count: master_keys.len(),
                operation: "joplin_e2ee_decrypt",
            });
        }
    }

    let mut entries = Vec::new();
    let mut any_decrypted = false;
    let mut any_locked = false;

    for note in notes {
        check_cancelled(cancelled)?;
        let cipher_text = note
            .encryption_cipher_text
            .as_deref()
            .filter(|s| !s.is_empty());
        let is_encrypted = note.encryption_applied != 0 || cipher_text.is_some();

        let created_at = note.created_time.and_then(millis_to_rfc3339);
        let modified_at = note.updated_time.and_then(millis_to_rfc3339);

        if !is_encrypted {
            entries.push(JoplinNoteEntry {
                note_id: note.id,
                title: note.title,
                body_text: note.body.map(Zeroizing::new),
                is_encrypted: false,
                decryption_status: "unencrypted",
                encryption_method: None,
                created_at,
                modified_at,
                wal_staged: staged.wal_staged,
            });
            continue;
        }

        let Some(ct) = cipher_text else {
            any_locked = true;
            entries.push(JoplinNoteEntry {
                note_id: note.id,
                title: None,
                body_text: None,
                is_encrypted: true,
                decryption_status: "locked",
                encryption_method: None,
                created_at,
                modified_at,
                wal_staged: staged.wal_staged,
            });
            continue;
        };

        if decrypted_keys.is_empty() {
            any_locked = true;
            let method = parse_jed01_envelope(ct)
                .ok()
                .map(|e| format!("JED01:{}", e.method_code));
            entries.push(JoplinNoteEntry {
                note_id: note.id,
                title: None,
                body_text: None,
                is_encrypted: true,
                decryption_status: "locked",
                encryption_method: method,
                created_at,
                modified_at,
                wal_staged: staged.wal_staged,
            });
            continue;
        }

        match decrypt_joplin_note(ct, active_mk_id.as_deref(), &decrypted_keys) {
            Ok((plain_text, method_desc)) => {
                any_decrypted = true;
                let parsed = parse_joplin_serialized_note(&plain_text);
                entries.push(JoplinNoteEntry {
                    note_id: note.id,
                    title: parsed.title.or(note.title),
                    body_text: Some(Zeroizing::new(parsed.body)),
                    is_encrypted: true,
                    decryption_status: "decrypted",
                    encryption_method: Some(method_desc),
                    created_at: parsed.created_at.or(created_at),
                    modified_at: parsed.modified_at.or(modified_at),
                    wal_staged: staged.wal_staged,
                });
            }
            Err(CryptoError::WorkFactorLimit) => return Err(PluginError::WorkFactorLimit),
            Err(_) => {
                any_locked = true;
                let method = parse_jed01_envelope(ct)
                    .ok()
                    .map(|e| format!("JED01:{}", e.method_code));
                entries.push(JoplinNoteEntry {
                    note_id: note.id,
                    title: None,
                    body_text: None,
                    is_encrypted: true,
                    decryption_status: "locked",
                    encryption_method: method,
                    created_at,
                    modified_at,
                    wal_staged: staged.wal_staged,
                });
            }
        }
    }

    if entries.is_empty() && !master_keys.is_empty() {
        let mk = &master_keys[0];
        let method = mk
            .encryption_method
            .map(|m| format!("method_{m}"))
            .or_else(|| {
                parse_jed01_envelope(&mk.content)
                    .ok()
                    .map(|e| format!("JED01:{}", e.method_code))
            });
        entries.push(JoplinNoteEntry {
            note_id: mk.id.clone(),
            title: None,
            body_text: None,
            is_encrypted: true,
            decryption_status: if decrypted_keys.is_empty() {
                "locked"
            } else {
                "decrypted"
            },
            encryption_method: method,
            created_at: None,
            modified_at: None,
            wal_staged: staged.wal_staged,
        });
    }

    let operation = if any_decrypted {
        "joplin_e2ee_decrypt"
    } else if any_locked {
        "joplin_e2ee_locked_inventory"
    } else {
        "joplin_plaintext_parse"
    };

    Ok(JoplinOutcome::Entries {
        entries,
        bytes_read: staged.bytes_read,
        sha256: staged.sha256,
        operation,
    })
}

fn decrypt_joplin_note(
    cipher_text: &str,
    active_mk_id: Option<&str>,
    decrypted_keys: &HashMap<String, Zeroizing<String>>,
) -> Result<(Zeroizing<String>, String), CryptoError> {
    let env = parse_jed01_envelope(cipher_text)?;

    // 1. Try referenced master_key_id from JED01 header.
    if let Some(mk_id) = env.master_key_id
        && let Some(mk) = decrypted_keys.get(mk_id)
        && let Ok((plain, method)) = decrypt_jed01_payload(cipher_text, mk.as_bytes())
        && let Ok(s) = String::from_utf8(plain.to_vec())
    {
        return Ok((Zeroizing::new(s), method));
    }

    // 2. Try active master key.
    if let Some(active) = active_mk_id
        && let Some(mk) = decrypted_keys.get(active)
        && let Ok((plain, method)) = decrypt_jed01_payload(cipher_text, mk.as_bytes())
        && let Ok(s) = String::from_utf8(plain.to_vec())
    {
        return Ok((Zeroizing::new(s), method));
    }

    // 3. Try any remaining decrypted master keys.
    for mk in decrypted_keys.values() {
        match decrypt_jed01_payload(cipher_text, mk.as_bytes()) {
            Ok((plain, method)) => {
                if let Ok(s) = String::from_utf8(plain.to_vec()) {
                    return Ok((Zeroizing::new(s), method));
                }
            }
            Err(CryptoError::WorkFactorLimit) => return Err(CryptoError::WorkFactorLimit),
            Err(_) => {}
        }
    }

    Err(CryptoError::AuthenticationFailed)
}

struct ParsedJoplinNote {
    title: Option<String>,
    body: String,
    created_at: Option<String>,
    modified_at: Option<String>,
}

fn parse_joplin_serialized_note(raw: &str) -> ParsedJoplinNote {
    let trimmed = raw.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(obj) = val.as_object()
    {
        let title = obj.get("title").and_then(Value::as_str).map(str::to_owned);
        let body = obj
            .get("body")
            .or_else(|| obj.get("text"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let created_at = obj
            .get("created_time")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let modified_at = obj
            .get("updated_time")
            .and_then(Value::as_str)
            .map(str::to_owned);
        return ParsedJoplinNote {
            title,
            body,
            created_at,
            modified_at,
        };
    }

    // Standard Joplin serialized item format:
    //   <title>\n\n<body>\n\nid: ...\ncreated_time: ...\ntype_: 1
    let mut created_at = None;
    let mut modified_at = None;
    let content_part = if let Some((head, tail)) = raw.rsplit_once("\n\n") {
        let looks_like_meta = tail.lines().any(|l| {
            l.starts_with("id:")
                || l.starts_with("type_:")
                || l.starts_with("parent_id:")
                || l.starts_with("updated_time:")
        });
        if looks_like_meta {
            for line in tail.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim();
                    if key == "created_time" && !val.is_empty() {
                        created_at = Some(val.to_owned());
                    } else if key == "updated_time" && !val.is_empty() {
                        modified_at = Some(val.to_owned());
                    }
                }
            }
            head
        } else {
            raw
        }
    } else {
        raw
    };

    if let Some((first_line, rest)) = content_part.split_once("\n\n") {
        ParsedJoplinNote {
            title: Some(first_line.trim().to_owned()).filter(|s| !s.is_empty()),
            body: rest.to_owned(),
            created_at,
            modified_at,
        }
    } else if let Some((first_line, rest)) = content_part.split_once('\n') {
        ParsedJoplinNote {
            title: Some(first_line.trim().to_owned()).filter(|s| !s.is_empty()),
            body: rest.to_owned(),
            created_at,
            modified_at,
        }
    } else {
        ParsedJoplinNote {
            title: None,
            body: content_part.to_owned(),
            created_at,
            modified_at,
        }
    }
}

fn stage_and_open_sqlite(
    input: &InputMessage,
    max_input_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<StagedSqlite, PluginError> {
    let temp_dir = TempDir::new()?;
    let db_target = temp_dir.path().join("database.sqlite");
    let (main_bytes, sha256) =
        copy_bounded_and_hash(&input.staged_path, &db_target, max_input_bytes, cancelled)?;
    validate_sqlite_header(&db_target)?;

    let companions = discover_same_dir_companions(input, cancelled)?;
    let mut total_bytes = main_bytes;
    let mut wal_staged = false;

    for (src, target_name) in companions {
        check_cancelled(cancelled)?;
        let remaining = max_input_bytes.saturating_sub(total_bytes);
        if remaining == 0 {
            return Err(PluginError::InputLimit);
        }
        let target = temp_dir.path().join(target_name);
        let (comp_bytes, _) = copy_bounded_and_hash(&src, &target, remaining, cancelled)?;
        total_bytes = total_bytes
            .checked_add(comp_bytes)
            .ok_or(PluginError::InputLimit)?;
        if target_name.ends_with("-wal") {
            wal_staged = true;
        }
    }

    let conn = open_readonly_connection(&db_target, wal_staged)?;
    Ok(StagedSqlite {
        _temp_dir: temp_dir,
        conn,
        bytes_read: total_bytes,
        sha256,
        wal_staged,
    })
}

fn open_readonly_connection(path: &Path, wal_staged: bool) -> Result<Connection, PluginError> {
    if let Ok(conn) = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        let setup = conn
            .execute_batch(
                "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
            )
            .and_then(|_| {
                conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|_| ())
            });
        if setup.is_ok() {
            return Ok(conn);
        }
        if !wal_staged {
            return Err(PluginError::Malformed);
        }
    } else if !wal_staged {
        return Err(PluginError::Malformed);
    }

    // Build WAL index on our private TempDir copy, then enforce read-only query mode.
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PluginError::Malformed)?;
    conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;")
        .map_err(|_| PluginError::Malformed)?;
    let _ = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    });
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
    )
    .map_err(|_| PluginError::Malformed)?;
    Ok(conn)
}

fn validate_sqlite_header(path: &Path) -> Result<(), PluginError> {
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    file.read_exact(&mut header)
        .map_err(|_| PluginError::Malformed)?;
    if &header != SQLITE_HEADER {
        return Err(PluginError::Malformed);
    }
    Ok(())
}

fn parent_dir_canonical(path: &Path) -> Option<PathBuf> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    parent.canonicalize().ok()
}

fn discover_same_dir_companions(
    input: &InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(PathBuf, &'static str)>, PluginError> {
    let staged_parent = parent_dir_canonical(&input.staged_path);
    let mut candidates = Vec::new();
    for suffix in ["-wal", "-shm"] {
        let mut p: OsString = input.staged_path.as_os_str().to_owned();
        p.push(suffix);
        candidates.push(PathBuf::from(p));
    }
    for comp in &input.companions {
        candidates.push(comp.clone());
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for candidate in candidates {
        check_cancelled(cancelled)?;
        let meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(PluginError::Io(e)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::InputLimit);
        }
        let cand_parent = parent_dir_canonical(&candidate);
        if staged_parent.is_some() && cand_parent != staged_parent {
            return Err(PluginError::InputLimit);
        }
        let name = candidate
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let target_name = if name.ends_with("-wal") {
            "database.sqlite-wal"
        } else if name.ends_with("-shm") {
            "database.sqlite-shm"
        } else {
            continue;
        };
        if seen.insert(target_name) {
            out.push((candidate, target_name));
        }
    }
    Ok(out)
}

fn copy_bounded_and_hash(
    source: &Path,
    target: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(u64, String), PluginError> {
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut reader = fs::File::open(source)?;
    let open_meta = reader.metadata()?;
    if !open_meta.is_file() || open_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut writer = fs::File::create(target)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        check_cancelled(cancelled)?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        copied = copied.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if copied > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok((copied, hex::encode(hasher.finalize())))
}

fn list_tables(conn: &Connection) -> Result<HashSet<String>, PluginError> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let mut rows = stmt.query([])?;
    let mut tables = HashSet::new();
    while let Some(row) = rows.next()? {
        if let Ok(name) = row.get::<_, String>(0) {
            tables.insert(name.to_ascii_uppercase());
        }
    }
    Ok(tables)
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, PluginError> {
    let sql = format!("SELECT name FROM pragma_table_info('{table}')");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut cols = HashSet::new();
    while let Some(row) = rows.next()? {
        if let Ok(name) = row.get::<_, String>(0) {
            cols.insert(name.to_ascii_uppercase());
        }
    }
    Ok(cols)
}

fn load_active_master_key_id(conn: &Connection) -> Result<Option<String>, PluginError> {
    let cols = table_columns(conn, "settings")?;
    if !cols.contains("KEY") || !cols.contains("VALUE") {
        return Ok(None);
    }
    let mut stmt = conn
        .prepare("SELECT value FROM settings WHERE key = 'encryption.activeMasterKeyId' LIMIT 1")?;
    let mut rows = stmt.query([])?;
    if let Some(row) = rows.next()? {
        return Ok(row.get::<_, String>(0).ok().filter(|s| !s.is_empty()));
    }
    Ok(None)
}

fn load_master_keys(
    conn: &Connection,
    cancelled: &AtomicBool,
) -> Result<Vec<MasterKeyRow>, PluginError> {
    let cols = table_columns(conn, "master_keys")?;
    if !cols.contains("ID") || !cols.contains("CONTENT") {
        return Ok(Vec::new());
    }
    let method_expr = if cols.contains("ENCRYPTION_METHOD") {
        "encryption_method"
    } else {
        "NULL"
    };
    let sql = format!("SELECT id, content, {method_expr} FROM master_keys LIMIT 256");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let Ok(id) = row.get::<_, String>(0) else {
            continue;
        };
        let Ok(content) = row.get::<_, String>(1) else {
            continue;
        };
        let encryption_method = row.get::<_, Option<i64>>(2).ok().flatten();
        out.push(MasterKeyRow {
            id,
            content,
            encryption_method,
        });
    }
    Ok(out)
}

fn load_notes(
    conn: &Connection,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<NoteRow>, PluginError> {
    let cols = table_columns(conn, "notes")?;
    if !cols.contains("ID") {
        return Ok(Vec::new());
    }
    let col_or_null = |name: &'static str| -> &'static str {
        if cols.contains(&name.to_ascii_uppercase()) {
            name
        } else {
            "NULL"
        }
    };
    let sql = format!(
        "SELECT id, {}, {}, {}, {}, {}, {} FROM notes LIMIT ?",
        col_or_null("title"),
        col_or_null("body"),
        col_or_null("created_time"),
        col_or_null("updated_time"),
        col_or_null("encryption_cipher_text"),
        col_or_null("encryption_applied"),
    );
    let mut stmt = conn.prepare(&sql)?;
    let limit_i64 = i64::try_from(max_records.saturating_add(1)).unwrap_or(i64::MAX);
    let mut rows = stmt.query([limit_i64])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if out.len() >= max_records {
            return Err(PluginError::InputLimit);
        }
        let Ok(id) = row.get::<_, String>(0) else {
            continue;
        };
        let title = row
            .get::<_, Option<String>>(1)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        let body = row
            .get::<_, Option<String>>(2)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        let created_time = row.get::<_, Option<i64>>(3).ok().flatten();
        let updated_time = row.get::<_, Option<i64>>(4).ok().flatten();
        let encryption_cipher_text = row
            .get::<_, Option<String>>(5)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        let encryption_applied = row.get::<_, Option<i64>>(6).ok().flatten().unwrap_or(0);
        out.push(NoteRow {
            id,
            title,
            body,
            created_time,
            updated_time,
            encryption_cipher_text,
            encryption_applied,
        });
    }
    Ok(out)
}

fn decode_b64_flexible(s: &str) -> Option<Vec<u8>> {
    general_purpose::STANDARD
        .decode(s)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(s))
        .ok()
}
