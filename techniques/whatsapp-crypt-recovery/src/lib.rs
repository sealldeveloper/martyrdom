//! Opt-in offline recovery of encrypted Android WhatsApp SQLite backups
//! (`.crypt14` and `.crypt15`).
//!
//! Supports:
//! - Default-off inventory mode (`whatsappDecrypt: false`) that reads at most
//!   4 KiB of the backup prefix header, extracts non-secret protobuf metadata,
//!   and never touches key material or emits a derived file.
//! - Direct E2EE 64-hex root key (`whatsappE2eeKeyHex`, HKDF-SHA256 with
//!   `"backup encryption"` for `crypt15`).
//! - Direct raw 32-byte AES-256 key (`whatsappKeyHex`, for `crypt14` or
//!   pre-derived `crypt15`).
//! - Staged Android keyfile companions (`key` for `crypt14`,
//!   `encrypted_backup.key` for `crypt15`).
//!
//! Cryptographic material, keyfile bytes, and internal decryption/SQLite error
//! details never cross the worker protocol boundary.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use flate2::read::ZlibDecoder;
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub const ID: &str = "org.martyrdom.chat.whatsapp-crypt-recovery";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// HKDF-SHA256 info label used by WhatsApp `crypt15` E2EE backup encryption.
pub const CRYPT15_HKDF_INFO: &[u8] = b"backup encryption";

/// Standard SQLite 3 file magic header.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// MIME type emitted for verified decrypted SQLite databases.
pub const SQLITE_MIME_TYPE: &str = "application/vnd.sqlite3";

const MAX_BACKUP_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_DECOMPRESSED_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_EXPANSION_RATIO: u64 = 100;
const MAX_HEADER_READ: usize = 4096;
const MAX_KEYFILE_BYTES: u64 = 1024;
const ANDROID_KEYFILE_LEN: usize = 158;
const RAW_E2EE_KEYFILE_LEN: usize = 32;
const MAX_TABLES_INSPECTED: usize = 256;
const MAX_TABLE_NAMES_REPORTED: usize = 128;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub whatsapp_decrypt: bool,
    pub max_input_bytes: Option<u64>,
    pub whatsapp_e2ee_key_hex: Option<String>,
    pub whatsapp_key_hex: Option<String>,
    pub output_directory: Option<PathBuf>,
}

impl Drop for Config {
    fn drop(&mut self) {
        if let Some(v) = &mut self.whatsapp_e2ee_key_hex {
            v.zeroize();
        }
        if let Some(v) = &mut self.whatsapp_key_hex {
            v.zeroize();
        }
    }
}

#[derive(Deserialize)]
pub struct Input {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Serialize)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub category: &'static str,
    pub attributes: Map<String, Value>,
    pub provenance: Value,
    pub sensitivity: &'static str,
}

#[derive(Serialize)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: &'static str,
    pub sensitivity: &'static str,
    pub mime_type: &'static str,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Default, Serialize)]
pub struct Stats {
    pub bytes_read: u64,
    pub records_seen: u64,
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub cancelled: bool,
}

pub struct ResultFrames {
    pub artifact: Artifact,
    pub derived: Option<DerivedFile>,
    pub stats: Stats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    #[error("Invalid WhatsApp recovery configuration")]
    InvalidConfig,
    #[error("Unsupported WhatsApp backup filename or source path")]
    UnsupportedInput,
    #[error("Companion provenance or staging failed validation")]
    UnsafeCompanions,
    #[error("Staged input exceeds the bounded size")]
    InputTooLarge,
    #[error("WhatsApp backup header is invalid or missing a usable IV")]
    InvalidHeader,
    #[error("WhatsApp keyfile companion has an invalid format")]
    InvalidKeyfile,
    #[error("Required WhatsApp key material was not supplied")]
    MissingKey,
    #[error("AES-256-GCM authentication failed")]
    DecryptionFailed,
    #[error("Decompressed payload exceeded the bounded expansion limit")]
    ExpansionLimitExceeded,
    #[error("Authenticated payload is not a valid zlib-compressed SQLite database")]
    InvalidSqlite,
    #[error("Decrypted SQLite database failed integrity or schema verification")]
    VerificationFailed,
    #[error("Verified database could not be exported safely")]
    ExportFailed,
    #[error("Input cancelled")]
    Cancelled,
}

impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::UnsafeCompanions => "UNSAFE_COMPANIONS",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::InvalidHeader => "INVALID_HEADER",
            Self::InvalidKeyfile => "INVALID_KEYFILE",
            Self::MissingKey => "MISSING_KEY",
            Self::DecryptionFailed => "DECRYPTION_FAILED",
            Self::ExpansionLimitExceeded => "EXPANSION_LIMIT_EXCEEDED",
            Self::InvalidSqlite => "INVALID_SQLITE",
            Self::VerificationFailed => "VERIFICATION_FAILED",
            Self::ExportFailed => "EXPORT_FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidConfig => "Invalid WhatsApp recovery configuration",
            Self::UnsupportedInput => "Unsupported WhatsApp backup filename or source path",
            Self::UnsafeCompanions => "Companion provenance or staging failed validation",
            Self::InputTooLarge => "Staged input exceeds the bounded size",
            Self::InvalidHeader => "WhatsApp backup header is invalid or missing a usable IV",
            Self::InvalidKeyfile => "WhatsApp keyfile companion has an invalid format",
            Self::MissingKey => "Required WhatsApp key material was not supplied",
            Self::DecryptionFailed => "AES-256-GCM authentication failed",
            Self::ExpansionLimitExceeded => "Decompressed payload exceeded the bounded expansion limit",
            Self::InvalidSqlite => "Authenticated payload is not a valid zlib-compressed SQLite database",
            Self::VerificationFailed => "Decrypted SQLite database failed integrity or schema verification",
            Self::ExportFailed => "Verified database could not be exported safely",
            Self::Cancelled => "Input cancelled",
        }
    }
}

/// Parsed non-secret metadata and framing details from a WhatsApp `crypt14`/`crypt15`
/// protobuf backup prefix header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupHeader {
    pub crypt_version: u8,
    pub key_type: u64,
    pub has_feature_flag: bool,
    pub header_end: usize,
    pub iv: Option<Vec<u8>>,
    pub cipher_version: Option<Vec<u8>>,
    pub key_version: Option<String>,
    pub app_version: Option<String>,
    pub jid_suffix: Option<String>,
    pub backup_version: Option<u64>,
}

impl BackupHeader {
    pub fn has_usable_iv(&self) -> bool {
        self.iv
            .as_ref()
            .is_some_and(|v| v.len() >= 12 && v.len() <= 32)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyfileKind {
    AndroidCrypt14Key,
    AndroidCrypt15EncryptedBackupKey,
}

struct ValidatedInput {
    extension_version: u8,
    sanitized_output_name: String,
    source: String,
    backup_bytes: u64,
    keyfile: Option<(PathBuf, KeyfileKind)>,
}

struct RecoveredKey {
    aes_key: Zeroizing<[u8; 32]>,
    method: &'static str,
}

struct SchemaSummary {
    table_count: usize,
    tables: Vec<String>,
}

/// Derive the 32-byte AES-256-GCM key for a WhatsApp `crypt15` backup from a
/// 32-byte E2EE root key via HKDF-SHA256:
/// - `prk = HMAC-SHA256(key = [0u8; 32], msg = root_key)`
/// - `aes_key = HMAC-SHA256(key = prk, msg = b"backup encryption\x01")`
pub fn derive_crypt15_aes_key(root_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    type HmacSha256 = Hmac<Sha256>;

    let mut extract = <HmacSha256 as Mac>::new_from_slice(&[0u8; 32])
        .expect("HMAC-SHA256 accepts a 32-byte key");
    extract.update(root_key);
    let mut prk_raw = extract.finalize().into_bytes();
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(prk_raw.as_slice());
    prk_raw.as_mut_slice().zeroize();

    let mut expand = <HmacSha256 as Mac>::new_from_slice(prk.as_slice())
        .expect("HMAC-SHA256 accepts a 32-byte PRK");
    expand.update(CRYPT15_HKDF_INFO);
    expand.update(&[0x01]);
    let mut out_raw = expand.finalize().into_bytes();
    let mut aes_key = Zeroizing::new([0u8; 32]);
    aes_key.copy_from_slice(out_raw.as_slice());
    out_raw.as_mut_slice().zeroize();

    aes_key
}

pub fn validate_config(config: &Config) -> Result<(), Failure> {
    if config.max_input_bytes == Some(0) {
        return Err(Failure::InvalidConfig);
    }

    let has_e2ee = config.whatsapp_e2ee_key_hex.is_some();
    let has_raw = config.whatsapp_key_hex.is_some();

    if !config.whatsapp_decrypt {
        // Default-off inventory mode never accepts examiner key material.
        if has_e2ee || has_raw {
            return Err(Failure::InvalidConfig);
        }
        return Ok(());
    }

    // Direct config keys are mutually exclusive.
    if has_e2ee && has_raw {
        return Err(Failure::InvalidConfig);
    }

    if let Some(hex_key) = &config.whatsapp_e2ee_key_hex
        && !is_fixed_hex(hex_key, 32)
    {
        return Err(Failure::InvalidConfig);
    }
    if let Some(hex_key) = &config.whatsapp_key_hex
        && !is_fixed_hex(hex_key, 32)
    {
        return Err(Failure::InvalidConfig);
    }

    let root = config
        .output_directory
        .as_ref()
        .ok_or(Failure::InvalidConfig)?;
    if !root.is_absolute()
        || !fs::symlink_metadata(root)
            .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
    {
        return Err(Failure::InvalidConfig);
    }

    Ok(())
}

fn is_fixed_hex(s: &str, expected_bytes: usize) -> bool {
    s.len() == expected_bytes * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode_fixed_hex<const N: usize>(s: &str) -> Result<Zeroizing<[u8; N]>, Failure> {
    if !is_fixed_hex(s, N) {
        return Err(Failure::InvalidConfig);
    }
    let decoded = Zeroizing::new(hex::decode(s).map_err(|_| Failure::InvalidConfig)?);
    let array: [u8; N] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| Failure::InvalidConfig)?;
    Ok(Zeroizing::new(array))
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), Failure> {
    if cancelled.load(Ordering::Relaxed) {
        Err(Failure::Cancelled)
    } else {
        Ok(())
    }
}

fn regular(path: &Path, bound: u64) -> Result<u64, Failure> {
    let meta = fs::symlink_metadata(path).map_err(|_| Failure::UnsafeCompanions)?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(Failure::UnsafeCompanions);
    }
    if meta.len() > bound {
        return Err(Failure::InputTooLarge);
    }
    Ok(meta.len())
}

fn safe_source_parts(path: &str) -> Option<Vec<String>> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return None;
    }
    let normalized = path.replace('\\', "/");
    let mut parts = Vec::new();
    for segment in normalized.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == "." || segment == ".." {
            return None;
        }
        parts.push(segment.to_owned());
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts)
}

fn parse_backup_extension(basename: &str) -> Option<(u8, &str)> {
    let lower = basename.to_ascii_lowercase();
    if lower.ends_with(".crypt14") && basename.len() > ".crypt14".len() {
        Some((14, &basename[..basename.len() - ".crypt14".len()]))
    } else if lower.ends_with(".crypt15") && basename.len() > ".crypt15".len() {
        Some((15, &basename[..basename.len() - ".crypt15".len()]))
    } else {
        None
    }
}

fn sanitize_output_filename(stem: &str) -> String {
    let mut cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.starts_with('.') {
        cleaned.remove(0);
    }
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "whatsapp_backup.db".to_owned();
    }
    let lower = cleaned.to_ascii_lowercase();
    let has_db_ext = lower.ends_with(".db")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3");
    if cleaned.len() > 128 {
        cleaned.truncate(128);
        if !cleaned.to_ascii_lowercase().ends_with(".db") {
            cleaned.push_str(".db");
        }
        return cleaned;
    }
    if has_db_ext {
        cleaned
    } else {
        format!("{cleaned}.db")
    }
}

fn companion_source_path<'a>(
    sources: &'a Value,
    staged: &Path,
    index: usize,
) -> Option<&'a str> {
    if let Some(obj) = sources.as_object() {
        let basename = staged.file_name()?.to_str()?;
        return obj.iter().find_map(|(k, v)| {
            k.eq_ignore_ascii_case(basename)
                .then(|| v.as_str())
                .flatten()
        });
    }
    sources.as_array()?.get(index)?.as_str()
}

fn classify_keyfile_basename(name: &str) -> Option<KeyfileKind> {
    if name.eq_ignore_ascii_case("key") {
        Some(KeyfileKind::AndroidCrypt14Key)
    } else if name.eq_ignore_ascii_case("encrypted_backup.key") {
        Some(KeyfileKind::AndroidCrypt15EncryptedBackupKey)
    } else {
        None
    }
}

fn validate_input(input: &Input, config: &Config) -> Result<ValidatedInput, Failure> {
    let basename = input
        .staged_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Failure::UnsupportedInput)?;
    if basename.chars().any(char::is_control) {
        return Err(Failure::UnsupportedInput);
    }
    let (extension_version, stem) =
        parse_backup_extension(basename).ok_or(Failure::UnsupportedInput)?;
    let sanitized_output_name = sanitize_output_filename(stem);

    let source = if let Some(source_raw) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
    {
        let parts = safe_source_parts(source_raw).ok_or(Failure::UnsupportedInput)?;
        if !parts
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case(basename))
        {
            return Err(Failure::UnsupportedInput);
        }
        source_raw.replace('\\', "/")
    } else {
        basename.to_owned()
    };

    let limit = config
        .max_input_bytes
        .unwrap_or(MAX_BACKUP_BYTES)
        .min(MAX_BACKUP_BYTES);
    let backup_bytes = regular(&input.staged_path, limit)?;
    let staged_parent = input
        .staged_path
        .parent()
        .ok_or(Failure::UnsafeCompanions)?;

    let companion_sources = input.metadata.get("companion_source_paths");
    if input.companions.is_empty()
        && let Some(val) = companion_sources
    {
        let empty = val.as_object().is_some_and(Map::is_empty)
            || val.as_array().is_some_and(Vec::is_empty);
        if !empty {
            return Err(Failure::UnsafeCompanions);
        }
    }

    let mut seen_names: BTreeMap<String, ()> = BTreeMap::new();
    let mut keyfile: Option<(PathBuf, KeyfileKind)> = None;

    for (index, companion) in input.companions.iter().enumerate() {
        if companion.parent() != Some(staged_parent) {
            return Err(Failure::UnsafeCompanions);
        }
        let name = companion
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(Failure::UnsafeCompanions)?;
        if name.eq_ignore_ascii_case(basename)
            || seen_names.insert(name.to_ascii_lowercase(), ()).is_some()
        {
            return Err(Failure::UnsafeCompanions);
        }

        if let Some(sources) = companion_sources {
            let comp_source_raw =
                companion_source_path(sources, companion, index).ok_or(Failure::UnsafeCompanions)?;
            let comp_parts =
                safe_source_parts(comp_source_raw).ok_or(Failure::UnsafeCompanions)?;
            if !comp_parts
                .last()
                .is_some_and(|last| last.eq_ignore_ascii_case(name))
            {
                return Err(Failure::UnsafeCompanions);
            }
        }

        let kind = classify_keyfile_basename(name).ok_or(Failure::UnsafeCompanions)?;
        regular(companion, MAX_KEYFILE_BYTES)?;
        if keyfile.is_some() {
            // Multiple simultaneous keyfile companions are ambiguous / mutually exclusive.
            return Err(Failure::UnsafeCompanions);
        }
        keyfile = Some((companion.clone(), kind));
    }

    // Mutually exclusive key sources: config key cannot be combined with a staged keyfile companion.
    if (config.whatsapp_e2ee_key_hex.is_some() || config.whatsapp_key_hex.is_some())
        && keyfile.is_some()
    {
        return Err(Failure::UnsafeCompanions);
    }

    Ok(ValidatedInput {
        extension_version,
        sanitized_output_name,
        source,
        backup_bytes,
        keyfile,
    })
}

// ---------------------------------------------------------------------------
// Bounded pure-Rust protobuf wire reader for WhatsApp BackupPrefix headers
// ---------------------------------------------------------------------------

struct PbCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PbCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64, Failure> {
        let mut value = 0u64;
        let mut shift = 0u32;
        for step in 0..10 {
            let byte = *self.buf.get(self.pos).ok_or(Failure::InvalidHeader)?;
            self.pos += 1;
            if step == 9 && byte > 1 {
                return Err(Failure::InvalidHeader);
            }
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err(Failure::InvalidHeader)
    }

    fn read_tag(&mut self) -> Result<(u32, u8), Failure> {
        let raw = self.read_varint()?;
        if raw > u64::from(u32::MAX) {
            return Err(Failure::InvalidHeader);
        }
        let wire_type = (raw & 0x07) as u8;
        let field_number = (raw >> 3) as u32;
        if field_number == 0 || field_number > 536_870_911 {
            return Err(Failure::InvalidHeader);
        }
        if !matches!(wire_type, 0 | 1 | 2 | 5) {
            return Err(Failure::InvalidHeader);
        }
        Ok((field_number, wire_type))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], Failure> {
        let len = usize::try_from(self.read_varint()?).map_err(|_| Failure::InvalidHeader)?;
        let end = self.pos.checked_add(len).ok_or(Failure::InvalidHeader)?;
        if end > self.buf.len() {
            return Err(Failure::InvalidHeader);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<(), Failure> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                let end = self.pos.checked_add(8).ok_or(Failure::InvalidHeader)?;
                if end > self.buf.len() {
                    return Err(Failure::InvalidHeader);
                }
                self.pos = end;
                Ok(())
            }
            2 => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            5 => {
                let end = self.pos.checked_add(4).ok_or(Failure::InvalidHeader)?;
                if end > self.buf.len() {
                    return Err(Failure::InvalidHeader);
                }
                self.pos = end;
                Ok(())
            }
            _ => Err(Failure::InvalidHeader),
        }
    }
}

fn parse_safe_utf8_field(bytes: &[u8], max_len: usize) -> Result<String, Failure> {
    if bytes.len() > max_len {
        return Err(Failure::InvalidHeader);
    }
    let s = std::str::from_utf8(bytes).map_err(|_| Failure::InvalidHeader)?;
    if s.chars().any(char::is_control) {
        return Err(Failure::InvalidHeader);
    }
    Ok(s.to_owned())
}

#[derive(Default)]
struct C14Cipher {
    cipher_version: Option<Vec<u8>>,
    key_version: Option<String>,
    iv: Option<Vec<u8>>,
}

fn parse_c14_cipher(bytes: &[u8]) -> Result<C14Cipher, Failure> {
    let mut cur = PbCursor::new(bytes);
    let mut out = C14Cipher::default();
    while !cur.is_empty() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => {
                let b = cur.read_bytes()?;
                if b.len() > 64 {
                    return Err(Failure::InvalidHeader);
                }
                out.cipher_version = Some(b.to_vec());
            }
            (2, 2) => {
                let b = cur.read_bytes()?;
                out.key_version = Some(parse_safe_utf8_field(b, 64)?);
            }
            (3, 2) | (4, 2) => {
                let b = cur.read_bytes()?;
                if b.len() > 64 {
                    return Err(Failure::InvalidHeader);
                }
            }
            (5, 2) => {
                let b = cur.read_bytes()?;
                if b.len() > 32 {
                    return Err(Failure::InvalidHeader);
                }
                out.iv = Some(b.to_vec());
            }
            (1..=5, _) => return Err(Failure::InvalidHeader),
            (_, wt) => cur.skip_field(wt)?,
        }
    }
    Ok(out)
}

fn parse_c15_iv(bytes: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
    let mut cur = PbCursor::new(bytes);
    let mut iv = None;
    while !cur.is_empty() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => {
                let b = cur.read_bytes()?;
                if b.len() > 32 {
                    return Err(Failure::InvalidHeader);
                }
                iv = Some(b.to_vec());
            }
            (1, _) => return Err(Failure::InvalidHeader),
            (_, wt) => cur.skip_field(wt)?,
        }
    }
    Ok(iv)
}

#[derive(Default)]
struct BackupMetadata {
    app_version: Option<String>,
    jid_suffix: Option<String>,
    backup_version: Option<u64>,
}

fn parse_backup_metadata(bytes: &[u8]) -> Result<BackupMetadata, Failure> {
    let mut cur = PbCursor::new(bytes);
    let mut out = BackupMetadata::default();
    while !cur.is_empty() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => {
                let b = cur.read_bytes()?;
                out.app_version = Some(parse_safe_utf8_field(b, 128)?);
            }
            (2, 2) => {
                let b = cur.read_bytes()?;
                out.jid_suffix = Some(parse_safe_utf8_field(b, 128)?);
            }
            (3, 0) => {
                out.backup_version = Some(cur.read_varint()?);
            }
            (1..=3, _) => return Err(Failure::InvalidHeader),
            (_, wt) => cur.skip_field(wt)?,
        }
    }
    Ok(out)
}

fn parse_backup_prefix(
    slice: &[u8],
    has_feature_flag: bool,
    header_end: usize,
    fallback_version: Option<u8>,
) -> Result<BackupHeader, Failure> {
    if slice.is_empty() {
        return Err(Failure::InvalidHeader);
    }
    let mut cur = PbCursor::new(slice);
    let mut key_type: Option<u64> = None;
    let mut c14: Option<C14Cipher> = None;
    let mut c15_iv: Option<Option<Vec<u8>>> = None;
    let mut metadata: Option<BackupMetadata> = None;

    while !cur.is_empty() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 0) => {
                let val = cur.read_varint()?;
                if val > 1 {
                    return Err(Failure::InvalidHeader);
                }
                key_type = Some(val);
            }
            (2, 2) => {
                if c14.is_some() {
                    return Err(Failure::InvalidHeader);
                }
                let sub = cur.read_bytes()?;
                c14 = Some(parse_c14_cipher(sub)?);
            }
            (3, 2) => {
                if c15_iv.is_some() {
                    return Err(Failure::InvalidHeader);
                }
                let sub = cur.read_bytes()?;
                c15_iv = Some(parse_c15_iv(sub)?);
            }
            (4, 2) => {
                if metadata.is_some() {
                    return Err(Failure::InvalidHeader);
                }
                let sub = cur.read_bytes()?;
                metadata = Some(parse_backup_metadata(sub)?);
            }
            (1..=4, _) => return Err(Failure::InvalidHeader),
            (_, wt) => cur.skip_field(wt)?,
        }
    }

    if c14.is_some() && c15_iv.is_some() {
        return Err(Failure::InvalidHeader);
    }
    if c14.is_none() && c15_iv.is_none() && metadata.is_none() {
        return Err(Failure::InvalidHeader);
    }
    if c14.is_some() && key_type == Some(1) {
        return Err(Failure::InvalidHeader);
    }
    if c15_iv.is_some() && key_type == Some(0) {
        return Err(Failure::InvalidHeader);
    }

    let crypt_version = if c14.is_some() {
        14
    } else if c15_iv.is_some() {
        15
    } else if key_type == Some(1) {
        15
    } else if key_type == Some(0) {
        14
    } else {
        fallback_version.ok_or(Failure::InvalidHeader)?
    };

    let resolved_key_type = key_type.unwrap_or(if crypt_version == 15 { 1 } else { 0 });
    let (iv, cipher_version, key_version) = match (c14, c15_iv) {
        (Some(c), None) => (c.iv, c.cipher_version, c.key_version),
        (None, Some(iv)) => (iv, None, None),
        _ => (None, None, None),
    };
    let meta = metadata.unwrap_or_default();

    Ok(BackupHeader {
        crypt_version,
        key_type: resolved_key_type,
        has_feature_flag,
        header_end,
        iv,
        cipher_version,
        key_version,
        app_version: meta.app_version,
        jid_suffix: meta.jid_suffix,
        backup_version: meta.backup_version,
    })
}

/// Parse a WhatsApp `crypt14` or `crypt15` backup prefix header from the first
/// bytes of a backup file (bounded to 4 KiB).
pub fn parse_backup_header(
    bytes: &[u8],
    fallback_version: Option<u8>,
) -> Result<BackupHeader, Failure> {
    let bounded = &bytes[..bytes.len().min(MAX_HEADER_READ)];
    if bounded.len() < 3 || bounded.starts_with(SQLITE_MAGIC) {
        return Err(Failure::InvalidHeader);
    }
    let header_size = usize::from(bounded[0]);
    if header_size == 0 {
        return Err(Failure::InvalidHeader);
    }

    if bounded[1] == 0x01 {
        // WhatsApp 2.21.14+ / crypt15 feature-flag byte `0x01` precedes protobuf payload.
        if let Some(end) = 2usize.checked_add(header_size)
            && end <= bounded.len()
            && let Ok(parsed) = parse_backup_prefix(&bounded[2..end], true, end, fallback_version)
        {
            return Ok(parsed);
        }
        // Fallback for producers that counted the `0x01` byte inside `header_size`.
        if header_size >= 2
            && let Some(end) = 1usize.checked_add(header_size)
            && end <= bounded.len()
            && let Ok(parsed) = parse_backup_prefix(&bounded[2..end], true, end, fallback_version)
        {
            return Ok(parsed);
        }
        return Err(Failure::InvalidHeader);
    }

    // Without `0x01`, byte 1 must be a valid non-zero protobuf field tag.
    let first_tag = bounded[1];
    let first_field = first_tag >> 3;
    let first_wire = first_tag & 0x07;
    if first_field == 0 || !matches!(first_wire, 0 | 1 | 2 | 5) {
        return Err(Failure::InvalidHeader);
    }
    let end = 1usize
        .checked_add(header_size)
        .filter(|&e| e <= bounded.len())
        .ok_or(Failure::InvalidHeader)?;
    parse_backup_prefix(&bounded[1..end], false, end, fallback_version)
}

fn read_bounded_header(path: &Path) -> Result<(Vec<u8>, u64), Failure> {
    let mut file = File::open(path).map_err(|_| Failure::InvalidHeader)?;
    let mut buf = vec![0u8; MAX_HEADER_READ];
    let mut total = 0usize;
    while total < MAX_HEADER_READ {
        let n = file
            .read(&mut buf[total..])
            .map_err(|_| Failure::InvalidHeader)?;
        if n == 0 {
            break;
        }
        total += n;
    }
    buf.truncate(total);
    Ok((buf, total as u64))
}

fn read_bounded_file(
    path: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let declared = regular(path, limit)?;
    let mut file = File::open(path).map_err(|_| Failure::UnsafeCompanions)?;
    let mut out = Zeroizing::new(Vec::with_capacity(declared.min(1024 * 1024) as usize));
    let mut chunk = Zeroizing::new(vec![0u8; 64 * 1024]);
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut chunk).map_err(|_| Failure::UnsafeCompanions)?;
        if n == 0 {
            break;
        }
        let next = (out.len() as u64)
            .checked_add(n as u64)
            .ok_or(Failure::InputTooLarge)?;
        if next > limit {
            return Err(Failure::InputTooLarge);
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

fn recover_aes_key(
    validated: &ValidatedInput,
    header: &BackupHeader,
    config: &Config,
    cancelled: &AtomicBool,
) -> Result<RecoveredKey, Failure> {
    check_cancelled(cancelled)?;

    if let Some(e2ee_hex) = &config.whatsapp_e2ee_key_hex {
        if header.crypt_version != 15 {
            return Err(Failure::MissingKey);
        }
        let root_key = decode_fixed_hex::<32>(e2ee_hex)?;
        let aes_key = derive_crypt15_aes_key(&root_key);
        return Ok(RecoveredKey {
            aes_key,
            method: "whatsapp_e2ee_key_hex",
        });
    }

    if let Some(raw_hex) = &config.whatsapp_key_hex {
        let aes_key = decode_fixed_hex::<32>(raw_hex)?;
        return Ok(RecoveredKey {
            aes_key,
            method: "whatsapp_key_hex",
        });
    }

    if let Some((path, kind)) = &validated.keyfile {
        let key_bytes = read_bounded_file(path, MAX_KEYFILE_BYTES, cancelled)?;
        match kind {
            KeyfileKind::AndroidCrypt14Key => {
                if header.crypt_version != 14 {
                    return Err(Failure::MissingKey);
                }
                if key_bytes.len() != ANDROID_KEYFILE_LEN {
                    return Err(Failure::InvalidKeyfile);
                }
                let mut aes_key = Zeroizing::new([0u8; 32]);
                aes_key.copy_from_slice(&key_bytes[126..158]);
                return Ok(RecoveredKey {
                    aes_key,
                    method: "android_keyfile_companion",
                });
            }
            KeyfileKind::AndroidCrypt15EncryptedBackupKey => {
                if header.crypt_version != 15 {
                    return Err(Failure::MissingKey);
                }
                if key_bytes.len() != ANDROID_KEYFILE_LEN
                    && key_bytes.len() != RAW_E2EE_KEYFILE_LEN
                {
                    return Err(Failure::InvalidKeyfile);
                }
                let mut root_key = Zeroizing::new([0u8; 32]);
                root_key.copy_from_slice(&key_bytes[key_bytes.len() - 32..]);
                let aes_key = derive_crypt15_aes_key(&root_key);
                return Ok(RecoveredKey {
                    aes_key,
                    method: "android_encrypted_backup_key_companion",
                });
            }
        }
    }

    Err(Failure::MissingKey)
}

fn decrypt_backup_payload(
    file_bytes: &[u8],
    header: &BackupHeader,
    aes_key: &[u8; 32],
    cancelled: &AtomicBool,
) -> Result<(Zeroizing<Vec<u8>>, usize, usize), Failure> {
    check_cancelled(cancelled)?;
    let iv = header
        .iv
        .as_deref()
        .filter(|v| v.len() >= 12 && v.len() <= 32)
        .ok_or(Failure::InvalidHeader)?;
    if header.header_end >= file_bytes.len() {
        return Err(Failure::DecryptionFailed);
    }
    let payload = &file_bytes[header.header_end..];
    if payload.len() <= 16 {
        return Err(Failure::DecryptionFailed);
    }

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(aes_key));
    let nonce = Nonce::from_slice(&iv[..12]);

    // Try exact slice first; for crypt14 also try trimming documented trailing
    // checksum footers (16-byte MD5, or 16-byte MD5 + 4B/16B tail). Every
    // candidate requires full 128-bit AES-256-GCM tag authentication.
    let mut trim_candidates: Vec<usize> = vec![0];
    if header.crypt_version == 14 {
        if payload.len() > 32 {
            trim_candidates.push(16);
        }
        if payload.len() > 36 {
            trim_candidates.push(20);
        }
        if payload.len() > 48 {
            trim_candidates.push(32);
        }
    }

    for trim in trim_candidates {
        check_cancelled(cancelled)?;
        let candidate = &payload[..payload.len() - trim];
        if let Ok(plaintext) = cipher.decrypt(nonce, candidate) {
            return Ok((Zeroizing::new(plaintext), candidate.len(), trim));
        }
    }

    Err(Failure::DecryptionFailed)
}

fn read_exact_or_eof(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, Failure> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = reader
            .read(&mut buf[filled..])
            .map_err(|_| Failure::InvalidSqlite)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn verify_sqlite_schema(conn: &Connection) -> Result<SchemaSummary, Failure> {
    let mut qc = conn
        .prepare("PRAGMA quick_check")
        .map_err(|_| Failure::VerificationFailed)?;
    let mut qc_rows = qc.query([]).map_err(|_| Failure::VerificationFailed)?;
    let first = qc_rows
        .next()
        .map_err(|_| Failure::VerificationFailed)?
        .ok_or(Failure::VerificationFailed)?;
    let status: String = first.get(0).map_err(|_| Failure::VerificationFailed)?;
    if status != "ok" {
        return Err(Failure::VerificationFailed);
    }
    if qc_rows
        .next()
        .map_err(|_| Failure::VerificationFailed)?
        .is_some()
    {
        return Err(Failure::VerificationFailed);
    }
    drop(qc_rows);
    drop(qc);

    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' \
               AND name NOT LIKE 'sqlite_%' \
               AND (sql IS NULL OR upper(ltrim(sql)) NOT LIKE 'CREATE VIRTUAL TABLE%') \
             ORDER BY name ASC LIMIT ?1",
        )
        .map_err(|_| Failure::VerificationFailed)?;
    let rows = stmt
        .query_map([MAX_TABLES_INSPECTED as i64], |r| r.get::<_, String>(0))
        .map_err(|_| Failure::VerificationFailed)?;
    let mut tables = Vec::new();
    for row in rows {
        let name = row.map_err(|_| Failure::VerificationFailed)?;
        if !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control) {
            tables.push(name);
        }
    }

    let table_count = tables.len();
    if table_count == 0 {
        return Err(Failure::VerificationFailed);
    }
    tables.truncate(MAX_TABLE_NAMES_REPORTED);
    Ok(SchemaSummary {
        table_count,
        tables,
    })
}

fn create_private_output_dir(
    root: &Path,
    input_id: &str,
    sanitized_name: &str,
) -> Result<(String, PathBuf, PathBuf), Failure> {
    let hash = hex::encode(Sha256::digest(input_id.as_bytes()));
    let component = format!("whatsapp-{}", &hash[..24]);
    let dir = root.join(&component);
    fs::create_dir(&dir).map_err(|_| Failure::ExportFailed)?;
    if !fs::symlink_metadata(&dir)
        .is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
    {
        let _ = fs::remove_dir(&dir);
        return Err(Failure::ExportFailed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).is_err() {
            let _ = fs::remove_dir(&dir);
            return Err(Failure::ExportFailed);
        }
    }
    let target = dir.join(sanitized_name);
    Ok((format!("{component}/{sanitized_name}"), dir, target))
}

fn decompress_verify_and_export(
    compressed_plaintext: &[u8],
    ciphertext_len: usize,
    output_root: &Path,
    input_id: &str,
    sanitized_name: &str,
    source: &str,
    cancelled: &AtomicBool,
) -> Result<(DerivedFile, SchemaSummary), Failure> {
    check_cancelled(cancelled)?;

    let max_output = MAX_DECOMPRESSED_BYTES
        .min((ciphertext_len as u64).saturating_mul(MAX_EXPANSION_RATIO));

    let mut decoder = ZlibDecoder::new(Cursor::new(compressed_plaintext));

    // Verify the SQLite header BEFORE creating any output file or directory.
    let mut magic = [0u8; 16];
    let magic_len = read_exact_or_eof(&mut decoder, &mut magic)?;
    if magic_len < 16 || &magic != SQLITE_MAGIC {
        return Err(Failure::InvalidSqlite);
    }
    if 16 > max_output {
        return Err(Failure::ExpansionLimitExceeded);
    }

    let (relative_path, dir, target) =
        create_private_output_dir(output_root, input_id, sanitized_name)?;

    let result = (|| {
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|_| Failure::ExportFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            writer
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| Failure::ExportFailed)?;
        }

        let mut hasher = Sha256::new();
        writer
            .write_all(&magic)
            .map_err(|_| Failure::ExportFailed)?;
        hasher.update(magic);
        let mut total_written = 16u64;

        let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
        loop {
            check_cancelled(cancelled)?;
            let n = decoder.read(&mut buf).map_err(|_| Failure::InvalidSqlite)?;
            if n == 0 {
                break;
            }
            total_written = total_written
                .checked_add(n as u64)
                .ok_or(Failure::ExpansionLimitExceeded)?;
            if total_written > max_output {
                return Err(Failure::ExpansionLimitExceeded);
            }
            writer
                .write_all(&buf[..n])
                .map_err(|_| Failure::ExportFailed)?;
            hasher.update(&buf[..n]);
        }

        writer.sync_all().map_err(|_| Failure::ExportFailed)?;
        drop(writer);

        check_cancelled(cancelled)?;
        let written_size = regular(&target, MAX_DECOMPRESSED_BYTES)?;
        if written_size != total_written {
            return Err(Failure::ExportFailed);
        }

        let conn = Connection::open_with_flags(
            &target,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| Failure::VerificationFailed)?;
        conn.execute_batch(
            "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;",
        )
        .map_err(|_| Failure::VerificationFailed)?;
        let schema = verify_sqlite_schema(&conn)?;
        drop(conn);

        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Failure::ExportFailed)?
            .to_owned();

        let derived = DerivedFile {
            path: target.clone(),
            relative_path,
            name,
            relationship: "decrypted_copy",
            sensitivity: "restricted",
            mime_type: SQLITE_MIME_TYPE,
            parent_container: source.to_owned(),
            size: total_written,
            sha256: hex::encode(hasher.finalize()),
        };

        Ok((derived, schema))
    })();

    if result.is_err() {
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&dir);
    }

    result
}

fn insert_header_attrs(attrs: &mut Map<String, Value>, header: &BackupHeader) {
    attrs.insert("crypt_version".into(), json!(header.crypt_version));
    attrs.insert("key_type".into(), json!(header.key_type));
    attrs.insert("has_iv".into(), json!(header.has_usable_iv()));
    attrs.insert("has_feature_flag".into(), json!(header.has_feature_flag));
    if let Some(app_version) = &header.app_version {
        attrs.insert("app_version".into(), json!(app_version));
    }
    if let Some(jid_suffix) = &header.jid_suffix {
        attrs.insert("jid_suffix".into(), json!(jid_suffix));
    }
    if let Some(backup_version) = header.backup_version {
        attrs.insert("backup_version".into(), json!(backup_version));
    }
    if let Some(key_version) = &header.key_version {
        attrs.insert("key_version".into(), json!(key_version));
    }
}

pub fn process(
    input: &Input,
    config: &Config,
    cancelled: &AtomicBool,
) -> Result<ResultFrames, Failure> {
    validate_config(config)?;
    check_cancelled(cancelled)?;
    let validated = validate_input(input, config)?;

    let (header_buf, header_bytes_read) = read_bounded_header(&input.staged_path)?;
    let header = parse_backup_header(&header_buf, Some(validated.extension_version))?;

    if !config.whatsapp_decrypt {
        let mut attrs = Map::new();
        attrs.insert("application".into(), json!("WhatsApp"));
        attrs.insert("decryption_state".into(), json!("decryption_disabled"));
        attrs.insert("state".into(), json!("decryption_disabled"));
        insert_header_attrs(&mut attrs, &header);
        attrs.insert("source_bytes".into(), json!(validated.backup_bytes));
        attrs.insert(
            "has_key_companion".into(),
            json!(validated.keyfile.is_some()),
        );
        attrs.insert("materialized".into(), json!(false));

        let artifact = Artifact {
            kind: "file.decrypted",
            category: "file",
            attributes: attrs,
            provenance: json!({
                "source": validated.source,
                "parser": ID,
                "parserVersion": VERSION,
                "locator": "whatsapp_encrypted_backup_database",
            }),
            sensitivity: "restricted",
        };
        return Ok(ResultFrames {
            artifact,
            derived: None,
            stats: Stats {
                bytes_read: header_bytes_read,
                records_seen: 1,
                artifacts: 1,
                ..Stats::default()
            },
        });
    }

    if !header.has_usable_iv() {
        return Err(Failure::InvalidHeader);
    }

    let recovered_key = recover_aes_key(&validated, &header, config, cancelled)?;

    let limit = config
        .max_input_bytes
        .unwrap_or(MAX_BACKUP_BYTES)
        .min(MAX_BACKUP_BYTES);
    let file_bytes = read_bounded_file(&input.staged_path, limit, cancelled)?;
    let bytes_read = file_bytes.len() as u64;

    let (compressed_plaintext, ciphertext_len, footer_bytes_trimmed) =
        decrypt_backup_payload(&file_bytes, &header, &recovered_key.aes_key, cancelled)?;
    drop(file_bytes);

    let output_root = config
        .output_directory
        .as_ref()
        .ok_or(Failure::InvalidConfig)?;

    let (derived, schema) = decompress_verify_and_export(
        &compressed_plaintext,
        ciphertext_len,
        output_root,
        &input.input_id,
        &validated.sanitized_output_name,
        &validated.source,
        cancelled,
    )?;

    let source_encryption = if header.crypt_version == 15 {
        "whatsapp_crypt15_aes256_gcm"
    } else {
        "whatsapp_crypt14_aes256_gcm"
    };

    let mut attrs = Map::new();
    attrs.insert("application".into(), json!("WhatsApp"));
    attrs.insert("format".into(), json!("sqlite"));
    attrs.insert("source_encryption".into(), json!(source_encryption));
    attrs.insert("decryption_state".into(), json!("recovered"));
    attrs.insert("state".into(), json!("recovered"));
    attrs.insert("decryption_authenticated".into(), json!(true));
    attrs.insert("key_recovery_method".into(), json!(recovered_key.method));
    insert_header_attrs(&mut attrs, &header);
    attrs.insert(
        "footer_bytes_trimmed".into(),
        json!(footer_bytes_trimmed),
    );
    attrs.insert(
        "validation".into(),
        json!("aes256_gcm_zlib_sqlite_quick_check_and_user_table"),
    );
    attrs.insert("table_count".into(), json!(schema.table_count));
    attrs.insert("tables".into(), json!(schema.tables));
    attrs.insert("derived_name".into(), json!(derived.name));
    attrs.insert("derived_relative_path".into(), json!(derived.relative_path));
    attrs.insert("sha256".into(), json!(derived.sha256));
    attrs.insert("size".into(), json!(derived.size));
    attrs.insert("plaintext_sha256".into(), json!(derived.sha256));
    attrs.insert("plaintext_bytes".into(), json!(derived.size));
    attrs.insert("mime_type".into(), json!(SQLITE_MIME_TYPE));
    attrs.insert("materialized".into(), json!(true));

    let artifact = Artifact {
        kind: "file.decrypted",
        category: "file",
        attributes: attrs,
        provenance: json!({
            "source": validated.source,
            "parser": ID,
            "parserVersion": VERSION,
            "locator": "whatsapp_encrypted_backup_database",
        }),
        sensitivity: "restricted",
    };

    Ok(ResultFrames {
        artifact,
        derived: Some(derived),
        stats: Stats {
            bytes_read,
            records_seen: 1,
            artifacts: 1,
            derived_files: 1,
            ..Stats::default()
        },
    })
}
