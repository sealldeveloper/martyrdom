//! Opt-in offline recovery of encrypted Windows Dropbox SQLite (`.dbx`) databases.
//!
//! Supports direct 32-byte raw SQLCipher keys (`dropboxDbxKeyHex`) and offline
//! Windows Registry (`NTUSER.DAT` `Software\Dropbox\ks\Client`) or standalone `ks`
//! keystore unwrapping via authenticated User DPAPI (`martyrdom-windows-dpapi`).
//! Cryptographic material and SQLCipher error strings never cross the worker
//! protocol boundary.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use martyrdom_windows_dpapi::{
    decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file, derive_dpapi_prekeys_from_nt_hash,
    derive_dpapi_prekeys_from_password, parse_classic_dpapi_blob_metadata,
    parse_dpapi_masterkey_file,
};
use notatin::{cell_value::CellValue, parser_builder::ParserBuilder};
use pbkdf2::pbkdf2_hmac;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use tempfile::TempDir;
use zeroize::{Zeroize, Zeroizing};

pub const ID: &str = "org.martyrdom.cloud.dropbox-dbx-recovery";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Documented Windows Dropbox `ks` v10/v11 DPAPI optional entropy.
pub const DROPBOX_KS_DPAPI_ENTROPY: [u8; 16] = [
    0xD1, 0x14, 0xA5, 0x52, 0x12, 0x65, 0x68, 0x68, 0x72, 0x6E, 0x78, 0x2F, 0x77, 0x58, 0x35, 0x45,
];

/// Classic `decwindbx` / `dv0_entropy` Windows Dropbox DPAPI optional entropy.
pub const DROPBOX_KS_DV0_ENTROPY: [u8; 16] = [
    0xD1, 0x14, 0xA5, 0x52, 0x12, 0x65, 0x5F, 0x74, 0xBD, 0x77, 0x2E, 0x37, 0xE6, 0x4A, 0xEE, 0x9B,
];

/// Documented Dropbox PBKDF2 iteration count for `.dbx` key derivation.
pub const DROPBOX_DBX_PBKDF2_ITERATIONS: u32 = 1066;

/// Documented Dropbox `dbx` pepper used with PBKDF2-HMAC-SHA512.
pub const DROPBOX_DBX_PEPPER: &[u8] = b"dbx";

/// Documented 16-byte fixed salt from Dropbox `dbx` v10 key derivation.
pub const DROPBOX_DBX_FIXED_SALT: [u8; 16] = [
    0x0D, 0x63, 0x8C, 0x09, 0x2E, 0x8B, 0x82, 0xFC, 0x45, 0x28, 0x83, 0xF9, 0x5F, 0x35, 0x5B, 0x8E,
];

/// Standard 20-byte Windows classic DPAPI blob header prefix
/// (`version = 1` + DPAPI provider GUID `{df9d8cd0-1501-11d1-8c7a-00c04fc297eb}`).
const DPAPI_BLOB_HEADER: [u8; 20] = [
    0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0,
    0x4F, 0xC2, 0x97, 0xEB,
];

const MAX_DB: u64 = 512 * 1024 * 1024;
const MAX_HIVE: u64 = 256 * 1024 * 1024;
const MAX_LOG: u64 = 64 * 1024 * 1024;
const MAX_SHM: u64 = 16 * 1024 * 1024;
const MAX_KS: u64 = 64 * 1024;
const MAX_KEY: u64 = 1024 * 1024;
const MAX_GROUP: u64 = 1024 * 1024 * 1024;
const MAX_MASTERKEY_COMPANIONS: usize = 64;
const MAX_TABLES_INSPECTED: usize = 256;
const MAX_TABLE_NAMES_REPORTED: usize = 128;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub dropbox_decrypt: bool,
    pub max_input_bytes: Option<u64>,
    pub dropbox_dbx_key_hex: Option<String>,
    pub dropbox_ks_blob_hex: Option<String>,
    pub dpapi_password: Option<String>,
    pub dpapi_nt_hash_hex: Option<String>,
    pub dpapi_prekey_hex: Option<String>,
    pub output_directory: Option<PathBuf>,
}

impl Drop for Config {
    fn drop(&mut self) {
        if let Some(v) = &mut self.dropbox_dbx_key_hex {
            v.zeroize();
        }
        if let Some(v) = &mut self.dropbox_ks_blob_hex {
            v.zeroize();
        }
        if let Some(v) = &mut self.dpapi_password {
            v.zeroize();
        }
        if let Some(v) = &mut self.dpapi_nt_hash_hex {
            v.zeroize();
        }
        if let Some(v) = &mut self.dpapi_prekey_hex {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    InvalidConfig,
    UnsupportedInput,
    UnsafeCompanions,
    InputTooLarge,
    InvalidKeystore,
    MissingKey,
    RecoveryFailed,
    VerificationFailed,
    UnsupportedSchema,
    ExportFailed,
    Cancelled,
}

impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::UnsafeCompanions => "UNSAFE_COMPANIONS",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::InvalidKeystore => "INVALID_KEYSTORE",
            Self::MissingKey => "MISSING_KEY",
            Self::RecoveryFailed => "RECOVERY_FAILED",
            Self::VerificationFailed => "VERIFICATION_FAILED",
            Self::UnsupportedSchema => "UNSUPPORTED_SCHEMA",
            Self::ExportFailed => "EXPORT_FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidConfig => "Invalid Dropbox recovery configuration",
            Self::UnsupportedInput => "Unsupported Dropbox database family or source path",
            Self::UnsafeCompanions => "Companion provenance or staging failed validation",
            Self::InputTooLarge => "Staged input exceeds the bounded size",
            Self::InvalidKeystore => "Dropbox keystore blob or NTUSER.DAT entry is invalid",
            Self::MissingKey => "Required Dropbox key material or DPAPI master key was not supplied",
            Self::RecoveryFailed => "DPAPI keystore could not be authenticated or unwrapped",
            Self::VerificationFailed => "SQLCipher verification did not succeed",
            Self::UnsupportedSchema => "Decrypted database does not contain a verified non-empty user table",
            Self::ExportFailed => "Verified database could not be exported safely",
            Self::Cancelled => "Input cancelled",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DbFamily {
    Filecache,
    Config,
    Aggregation,
    Deleted,
    Sigstore,
}

impl DbFamily {
    fn from_basename(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("filecache.dbx") {
            Some(Self::Filecache)
        } else if name.eq_ignore_ascii_case("config.dbx") {
            Some(Self::Config)
        } else if name.eq_ignore_ascii_case("aggregation.dbx") {
            Some(Self::Aggregation)
        } else if name.eq_ignore_ascii_case("deleted.dbx") {
            Some(Self::Deleted)
        } else if name.eq_ignore_ascii_case("sigstore.dbx") {
            Some(Self::Sigstore)
        } else {
            None
        }
    }

    fn filename(self) -> &'static str {
        match self {
            Self::Filecache => "filecache.dbx",
            Self::Config => "config.dbx",
            Self::Aggregation => "aggregation.dbx",
            Self::Deleted => "deleted.dbx",
            Self::Sigstore => "sigstore.dbx",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KsEnvelopeKind {
    Version10LengthPrefixed,
    Version11LengthPrefixed,
    Version10Direct,
    Version11Direct,
    RawDpapiBlob,
}

impl KsEnvelopeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Version10LengthPrefixed => "ks_v10_length_prefixed",
            Self::Version11LengthPrefixed => "ks_v11_length_prefixed",
            Self::Version10Direct => "ks_v10_direct_dpapi",
            Self::Version11Direct => "ks_v11_direct_dpapi",
            Self::RawDpapiBlob => "raw_dpapi_blob",
        }
    }
}

#[derive(Clone, Copy)]
struct SqlCipherProfile {
    name: &'static str,
    compatibility: i32,
    page_size: u32,
    kdf_iter: u32,
}

const SQLCIPHER_PROFILES: &[SqlCipherProfile] = &[
    SqlCipherProfile {
        name: "sqlcipher4-default",
        compatibility: 4,
        page_size: 4096,
        kdf_iter: 256000,
    },
    SqlCipherProfile {
        name: "sqlcipher4-page1024-kdf256000",
        compatibility: 4,
        page_size: 1024,
        kdf_iter: 256000,
    },
    SqlCipherProfile {
        name: "sqlcipher4-page1024-kdf64000",
        compatibility: 4,
        page_size: 1024,
        kdf_iter: 64000,
    },
    SqlCipherProfile {
        name: "sqlcipher4-page1024-kdf4000",
        compatibility: 4,
        page_size: 1024,
        kdf_iter: 4000,
    },
    SqlCipherProfile {
        name: "sqlcipher3-page1024-kdf64000",
        compatibility: 3,
        page_size: 1024,
        kdf_iter: 64000,
    },
    SqlCipherProfile {
        name: "sqlcipher3-page1024-kdf4000",
        compatibility: 3,
        page_size: 1024,
        kdf_iter: 4000,
    },
    SqlCipherProfile {
        name: "sqlcipher3-page4096-kdf64000",
        compatibility: 3,
        page_size: 4096,
        kdf_iter: 64000,
    },
];

struct MasterKeyCompanion {
    path: PathBuf,
    sid: String,
    guid: String,
}

struct Validated {
    family: DbFamily,
    source: String,
    wal: Option<PathBuf>,
    ntuser: Option<PathBuf>,
    ntuser_logs: Vec<PathBuf>,
    ks_companion: Option<PathBuf>,
    masters: Vec<MasterKeyCompanion>,
    bytes: u64,
}

struct KeyCandidate {
    key: Zeroizing<[u8; 32]>,
    derivation: &'static str,
}

struct RecoveredKeys {
    method: &'static str,
    ks_envelope: Option<KsEnvelopeKind>,
    candidates: Vec<KeyCandidate>,
}

struct SchemaSummary {
    table_count: usize,
    non_empty_table_count: usize,
    table_names: Vec<String>,
}

struct VerifiedDatabase {
    conn: Connection,
    profile: SqlCipherProfile,
    derivation: &'static str,
    schema: SchemaSummary,
}

/// Derive a 32-byte `.dbx` SQLCipher key from a 16-byte Dropbox user key using
/// PBKDF2-HMAC-SHA512 with `DROPBOX_DBX_PBKDF2_ITERATIONS` (1066) rounds.
pub fn derive_dbx_key_pbkdf2_sha512(user_key: &[u8; 16], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut derived = Zeroizing::new([0_u8; 32]);
    pbkdf2_hmac::<Sha512>(user_key, salt, DROPBOX_DBX_PBKDF2_ITERATIONS, &mut *derived);
    derived
}

/// Derive a 32-byte `.dbx` SQLCipher key from a 16-byte Dropbox user key using
/// PBKDF2-HMAC-SHA1 with `DROPBOX_DBX_PBKDF2_ITERATIONS` (1066) rounds.
pub fn derive_dbx_key_pbkdf2_sha1(user_key: &[u8; 16], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut derived = Zeroizing::new([0_u8; 32]);
    pbkdf2_hmac::<Sha1>(user_key, salt, DROPBOX_DBX_PBKDF2_ITERATIONS, &mut *derived);
    derived
}

/// Parse a documented Windows Dropbox `ks` binary blob (`v10` / `v11` length-prefixed,
/// `v10` / `v11` direct DPAPI, or raw classic DPAPI blob) and return the embedded
/// DPAPI blob slice plus its detected envelope layout. Fails closed on unknown layouts.
pub fn parse_dropbox_ks_envelope(bytes: &[u8]) -> Result<(&[u8], KsEnvelopeKind), Failure> {
    if bytes.len() < DPAPI_BLOB_HEADER.len() || bytes.len() > MAX_KS as usize {
        return Err(Failure::InvalidKeystore);
    }
    let (dpapi_blob, kind) = if matches!(bytes[0], 0x0A | 0x0B) {
        let is_v10 = bytes[0] == 0x0A;
        if bytes.len() >= 5 + DPAPI_BLOB_HEADER.len() {
            let declared_len =
                u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
            if 5usize.checked_add(declared_len) == Some(bytes.len())
                && bytes[5..].starts_with(&DPAPI_BLOB_HEADER)
            {
                let kind = if is_v10 {
                    KsEnvelopeKind::Version10LengthPrefixed
                } else {
                    KsEnvelopeKind::Version11LengthPrefixed
                };
                (&bytes[5..], kind)
            } else if bytes[1..].starts_with(&DPAPI_BLOB_HEADER) {
                let kind = if is_v10 {
                    KsEnvelopeKind::Version10Direct
                } else {
                    KsEnvelopeKind::Version11Direct
                };
                (&bytes[1..], kind)
            } else {
                return Err(Failure::InvalidKeystore);
            }
        } else if bytes.len() >= 1 + DPAPI_BLOB_HEADER.len()
            && bytes[1..].starts_with(&DPAPI_BLOB_HEADER)
        {
            let kind = if is_v10 {
                KsEnvelopeKind::Version10Direct
            } else {
                KsEnvelopeKind::Version11Direct
            };
            (&bytes[1..], kind)
        } else {
            return Err(Failure::InvalidKeystore);
        }
    } else if bytes.starts_with(&DPAPI_BLOB_HEADER) {
        (bytes, KsEnvelopeKind::RawDpapiBlob)
    } else {
        return Err(Failure::InvalidKeystore);
    };

    parse_classic_dpapi_blob_metadata(dpapi_blob).map_err(|_| Failure::InvalidKeystore)?;
    Ok((dpapi_blob, kind))
}

pub fn validate_config(config: &Config) -> Result<(), Failure> {
    if config.max_input_bytes == Some(0) {
        return Err(Failure::InvalidConfig);
    }
    let has_direct = config.dropbox_dbx_key_hex.is_some();
    let has_ks_hex = config.dropbox_ks_blob_hex.is_some();
    let has_dpapi = config.dpapi_password.is_some()
        || config.dpapi_nt_hash_hex.is_some()
        || config.dpapi_prekey_hex.is_some();

    if !config.dropbox_decrypt {
        // Inventory-only mode must never accept examiner secret material.
        if has_direct || has_ks_hex || has_dpapi {
            return Err(Failure::InvalidConfig);
        }
        return Ok(());
    }

    if has_direct && (has_dpapi || has_ks_hex) {
        return Err(Failure::InvalidConfig);
    }
    if !has_direct && !has_dpapi {
        return Err(Failure::InvalidConfig);
    }

    if let Some(key_hex) = &config.dropbox_dbx_key_hex
        && !is_fixed_hex(key_hex, 32)
    {
        return Err(Failure::InvalidConfig);
    }
    if let Some(ks_hex) = &config.dropbox_ks_blob_hex
        && (ks_hex.is_empty()
            || ks_hex.len() > MAX_KS as usize * 2
            || !ks_hex.len().is_multiple_of(2)
            || !ks_hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Failure::InvalidConfig);
    }
    if let Some(password) = &config.dpapi_password
        && (password.is_empty() || password.len() > 1024 || password.contains('\0'))
    {
        return Err(Failure::InvalidConfig);
    }
    if let Some(nt_hash) = &config.dpapi_nt_hash_hex
        && !is_fixed_hex(nt_hash, 16)
    {
        return Err(Failure::InvalidConfig);
    }
    if let Some(prekey) = &config.dpapi_prekey_hex
        && !is_fixed_hex(prekey, 20)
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

fn normalize_guid(s: &str) -> Option<String> {
    let trimmed = s.trim_matches(['{', '}']);
    let mut parts = trimmed.split('-');
    for len in [8usize, 4, 4, 4, 12] {
        let part = parts.next()?;
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    parts.next().is_none().then(|| trimmed.to_ascii_lowercase())
}

fn valid_sid(s: &str) -> bool {
    if s.len() > 256 {
        return false;
    }
    let mut parts = s.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let mut count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) || part.parse::<u64>().is_err()
        {
            return false;
        }
        count += 1;
    }
    count >= 3
}

fn safe_source_parts(path: &str) -> Option<Vec<String>> {
    if path.is_empty()
        || path.len() > 4096
        || path.chars().any(char::is_control)
    {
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

fn strip_drive_prefix(parts: &[String]) -> &[String] {
    if let Some(first) = parts.first() {
        let b = first.as_bytes();
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return &parts[1..];
        }
    }
    parts
}

/// Extract the canonical `Users/<profile>` prefix (excluding optional drive letter)
/// if the path lies under a Windows user profile directory.
fn user_profile_name(parts: &[String]) -> Option<String> {
    let rel = strip_drive_prefix(parts);
    if rel.len() >= 3 && rel[0].eq_ignore_ascii_case("Users") {
        Some(rel[1].clone())
    } else {
        None
    }
}

fn same_directory(a: &[String], b: &[String]) -> bool {
    let a_rel = strip_drive_prefix(a);
    let b_rel = strip_drive_prefix(b);
    a_rel.len() >= 1
        && a_rel.len() == b_rel.len()
        && a_rel[..a_rel.len() - 1]
            .iter()
            .zip(&b_rel[..b_rel.len() - 1])
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

fn is_ks_companion_basename(name: &str) -> bool {
    name.eq_ignore_ascii_case("ks")
        || name.eq_ignore_ascii_case("ks_client")
        || name.eq_ignore_ascii_case("ks.bin")
        || name.eq_ignore_ascii_case("dropbox_ks.bin")
        || name.eq_ignore_ascii_case("client")
}

/// Parse a DPAPI masterkey source path and return `(optional_user_profile, sid, canonical_guid)`.
fn parse_masterkey_source(path: &str, filename: &str) -> Option<(Option<String>, String, String)> {
    let parts = safe_source_parts(path)?;
    let rel = strip_drive_prefix(&parts);
    let expected_guid = normalize_guid(filename)?;
    // Require `.../Microsoft/Protect/<SID>/<GUID>`
    if rel.len() < 4 {
        return None;
    }
    let tail = &rel[rel.len() - 4..];
    if !tail[0].eq_ignore_ascii_case("Microsoft") || !tail[1].eq_ignore_ascii_case("Protect") {
        return None;
    }
    let sid = &tail[2];
    if !valid_sid(sid) {
        return None;
    }
    let path_guid = normalize_guid(&tail[3])?;
    if path_guid != expected_guid {
        return None;
    }
    let profile = if rel[0].eq_ignore_ascii_case("Users") {
        // Under a Windows Users directory, enforce canonical
        // `Users/<profile>/AppData/Roaming/Microsoft/Protect/<SID>/<GUID>`.
        if rel.len() != 8
            || !rel[2].eq_ignore_ascii_case("AppData")
            || !rel[3].eq_ignore_ascii_case("Roaming")
        {
            return None;
        }
        Some(rel[1].clone())
    } else {
        None
    };
    Some((profile, sid.clone(), path_guid))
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

fn validate(input: &Input, config: &Config) -> Result<Validated, Failure> {
    let basename = input
        .staged_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Failure::UnsupportedInput)?;
    let family = DbFamily::from_basename(basename).ok_or(Failure::UnsupportedInput)?;
    let source_raw = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .ok_or(Failure::UnsupportedInput)?;
    let primary_parts = safe_source_parts(source_raw).ok_or(Failure::UnsupportedInput)?;
    if !primary_parts
        .last()
        .is_some_and(|last| last.eq_ignore_ascii_case(basename))
    {
        return Err(Failure::UnsupportedInput);
    }
    let rel_primary = strip_drive_prefix(&primary_parts);
    let has_dropbox_segment = rel_primary
        .iter()
        .any(|s| s.to_ascii_lowercase().contains("dropbox"));
    if !has_dropbox_segment && rel_primary.len() > 4 {
        return Err(Failure::UnsupportedInput);
    }
    let primary_profile = user_profile_name(&primary_parts);

    let mut total_bytes = regular(&input.staged_path, MAX_DB)?;
    let staged_parent = input
        .staged_path
        .parent()
        .ok_or(Failure::UnsafeCompanions)?;

    let companion_sources = input.metadata.get("companion_source_paths");
    if input.companions.is_empty() {
        if let Some(val) = companion_sources {
            let empty = val.as_object().is_some_and(Map::is_empty)
                || val.as_array().is_some_and(Vec::is_empty);
            if !empty {
                return Err(Failure::UnsafeCompanions);
            }
        }
    } else if companion_sources.is_none() {
        return Err(Failure::UnsafeCompanions);
    }

    let wal_name = format!("{basename}-wal");
    let shm_name = format!("{basename}-shm");

    let mut seen_names: BTreeMap<String, ()> = BTreeMap::new();
    let mut wal: Option<PathBuf> = None;
    let mut has_shm = false;
    let mut ntuser: Option<(PathBuf, Vec<String>, Option<String>)> = None;
    let mut ntuser_logs: Vec<(PathBuf, Vec<String>)> = Vec::new();
    let mut ks_companion: Option<PathBuf> = None;
    let mut masters: Vec<MasterKeyCompanion> = Vec::new();
    let mut master_profiles: Vec<Option<String>> = Vec::new();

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

        let comp_source_raw = companion_sources
            .and_then(|s| companion_source_path(s, companion, index))
            .ok_or(Failure::UnsafeCompanions)?;
        let comp_parts = safe_source_parts(comp_source_raw).ok_or(Failure::UnsafeCompanions)?;
        if !comp_parts
            .last()
            .is_some_and(|last| last.eq_ignore_ascii_case(name))
        {
            return Err(Failure::UnsafeCompanions);
        }

        if name.eq_ignore_ascii_case(&wal_name) {
            total_bytes = total_bytes
                .checked_add(regular(companion, MAX_DB)?)
                .filter(|v| *v <= MAX_GROUP)
                .ok_or(Failure::InputTooLarge)?;
            if !same_directory(&primary_parts, &comp_parts) {
                return Err(Failure::UnsafeCompanions);
            }
            wal = Some(companion.clone());
        } else if name.eq_ignore_ascii_case(&shm_name) {
            total_bytes = total_bytes
                .checked_add(regular(companion, MAX_SHM)?)
                .filter(|v| *v <= MAX_GROUP)
                .ok_or(Failure::InputTooLarge)?;
            if !same_directory(&primary_parts, &comp_parts) {
                return Err(Failure::UnsafeCompanions);
            }
            has_shm = true;
        } else if name.eq_ignore_ascii_case("NTUSER.DAT") {
            total_bytes = total_bytes
                .checked_add(regular(companion, MAX_HIVE)?)
                .filter(|v| *v <= MAX_GROUP)
                .ok_or(Failure::InputTooLarge)?;
            let comp_rel = strip_drive_prefix(&comp_parts);
            let nt_profile = user_profile_name(&comp_parts);
            if let Some(expected_profile) = &primary_profile {
                // Must be exact same user's `Users/<profile>/NTUSER.DAT`.
                if comp_rel.len() != 3
                    || !comp_rel[0].eq_ignore_ascii_case("Users")
                    || !comp_rel[1].eq_ignore_ascii_case(expected_profile)
                {
                    return Err(Failure::UnsafeCompanions);
                }
            } else if comp_rel.first().is_some_and(|s| s.eq_ignore_ascii_case("Users"))
                && comp_rel.len() != 3
            {
                return Err(Failure::UnsafeCompanions);
            }
            ntuser = Some((companion.clone(), comp_parts, nt_profile));
        } else if name.eq_ignore_ascii_case("NTUSER.DAT.LOG1")
            || name.eq_ignore_ascii_case("NTUSER.DAT.LOG2")
        {
            total_bytes = total_bytes
                .checked_add(regular(companion, MAX_LOG)?)
                .filter(|v| *v <= MAX_GROUP)
                .ok_or(Failure::InputTooLarge)?;
            ntuser_logs.push((companion.clone(), comp_parts));
        } else if let Some((mk_profile, sid, guid)) = parse_masterkey_source(comp_source_raw, name)
        {
            if masters.len() >= MAX_MASTERKEY_COMPANIONS {
                return Err(Failure::UnsafeCompanions);
            }
            total_bytes = total_bytes
                .checked_add(regular(companion, MAX_KEY)?)
                .filter(|v| *v <= MAX_GROUP)
                .ok_or(Failure::InputTooLarge)?;
            if let Some(expected_profile) = &primary_profile {
                let Some(actual_profile) = &mk_profile else {
                    return Err(Failure::UnsafeCompanions);
                };
                if !actual_profile.eq_ignore_ascii_case(expected_profile) {
                    return Err(Failure::UnsafeCompanions);
                }
            }
            master_profiles.push(mk_profile);
            masters.push(MasterKeyCompanion {
                path: companion.clone(),
                sid,
                guid,
            });
        } else if is_ks_companion_basename(name) {
            if ks_companion.is_some() {
                return Err(Failure::UnsafeCompanions);
            }
            total_bytes = total_bytes
                .checked_add(regular(companion, MAX_KS)?)
                .filter(|v| *v <= MAX_GROUP)
                .ok_or(Failure::InputTooLarge)?;
            if let (Some(expected_profile), Some(comp_profile)) =
                (&primary_profile, user_profile_name(&comp_parts))
                && !comp_profile.eq_ignore_ascii_case(expected_profile)
            {
                return Err(Failure::UnsafeCompanions);
            }
            ks_companion = Some(companion.clone());
        } else {
            return Err(Failure::UnsafeCompanions);
        }
    }

    if has_shm && wal.is_none() {
        return Err(Failure::UnsafeCompanions);
    }

    // Validate NTUSER transaction logs belong to the exact staged NTUSER.DAT.
    if !ntuser_logs.is_empty() {
        let Some((_, nt_parts, _)) = &ntuser else {
            return Err(Failure::UnsafeCompanions);
        };
        for (_, log_parts) in &ntuser_logs {
            if !same_directory(nt_parts, log_parts) {
                return Err(Failure::UnsafeCompanions);
            }
        }
    }

    // Cross-check NTUSER.DAT user profile against masterkey user profiles when
    // running in triage-root mode without a `Users/<profile>` primary path.
    if let Some((_, _, Some(nt_profile))) = &ntuser {
        for mk_profile in &master_profiles {
            if let Some(actual) = mk_profile
                && !actual.eq_ignore_ascii_case(nt_profile)
            {
                return Err(Failure::UnsafeCompanions);
            }
        }
    }

    // Disallow ambiguous simultaneous ks sources.
    let ks_source_count = (ntuser.is_some() as u8)
        + (ks_companion.is_some() as u8)
        + (config.dropbox_ks_blob_hex.is_some() as u8);
    if ks_source_count > 1 {
        return Err(Failure::UnsafeCompanions);
    }

    // Direct raw key mode must never be combined with staged DPAPI master keys.
    if config.dropbox_dbx_key_hex.is_some() && !masters.is_empty() {
        return Err(Failure::UnsafeCompanions);
    }

    Ok(Validated {
        family,
        source: source_raw.replace('\\', "/"),
        wal,
        ntuser: ntuser.map(|(p, _, _)| p),
        ntuser_logs: ntuser_logs.into_iter().map(|(p, _)| p).collect(),
        ks_companion,
        masters,
        bytes: total_bytes,
    })
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), Failure> {
    if cancelled.load(Ordering::Relaxed) {
        Err(Failure::Cancelled)
    } else {
        Ok(())
    }
}

fn read_ks_from_ntuser(
    hive_path: &Path,
    log_paths: &[PathBuf],
    cancelled: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    check_cancelled(cancelled)?;
    regular(hive_path, MAX_HIVE)?;
    let mut file = File::open(hive_path).map_err(|_| Failure::InvalidKeystore)?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| Failure::InvalidKeystore)?;
    if &magic != b"regf" {
        return Err(Failure::InvalidKeystore);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| Failure::InvalidKeystore)?;

    let mut builder = ParserBuilder::from_file(file);
    builder.recover_deleted(false);
    for log_path in log_paths {
        check_cancelled(cancelled)?;
        let log_size = regular(log_path, MAX_LOG)?;
        if log_size > 0 {
            let log_file = File::open(log_path).map_err(|_| Failure::InvalidKeystore)?;
            builder.with_transaction_log(log_file);
        }
    }

    let mut parser = builder.build().map_err(|_| Failure::InvalidKeystore)?;
    check_cancelled(cancelled)?;

    let key_node = match parser
        .get_key(r"Software\Dropbox\ks", false)
        .map_err(|_| Failure::InvalidKeystore)?
    {
        Some(node) => node,
        None => parser
            .get_key(r"Software\Dropbox\ks1", false)
            .map_err(|_| Failure::InvalidKeystore)?
            .ok_or(Failure::InvalidKeystore)?,
    };

    let mut found: Option<Zeroizing<Vec<u8>>> = None;
    for value in key_node.value_iter().take(256) {
        let name = value.detail.value_name();
        if !name.eq_ignore_ascii_case("Client") {
            continue;
        }
        if found.is_some() {
            return Err(Failure::InvalidKeystore);
        }
        let declared = (value.detail.data_size_raw() & 0x7fff_ffff) as usize;
        if declared == 0 || declared > MAX_KS as usize {
            return Err(Failure::InvalidKeystore);
        }
        match value.get_content().0 {
            CellValue::Binary(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_KS as usize {
                    return Err(Failure::InvalidKeystore);
                }
                found = Some(Zeroizing::new(bytes));
            }
            _ => return Err(Failure::InvalidKeystore),
        }
    }

    found.ok_or(Failure::InvalidKeystore)
}

fn recover_keys(
    validated: &Validated,
    config: &Config,
    cancelled: &AtomicBool,
) -> Result<RecoveredKeys, Failure> {
    check_cancelled(cancelled)?;
    if let Some(key_hex) = &config.dropbox_dbx_key_hex {
        let key = decode_fixed_hex::<32>(key_hex)?;
        return Ok(RecoveredKeys {
            method: "direct_hex_key",
            ks_envelope: None,
            candidates: vec![KeyCandidate {
                key,
                derivation: "raw_32byte_hex",
            }],
        });
    }

    let (ks_bytes, method) = if let Some(ks_hex) = &config.dropbox_ks_blob_hex {
        let decoded = Zeroizing::new(hex::decode(ks_hex).map_err(|_| Failure::InvalidConfig)?);
        (decoded, "windows_dpapi_ks_blob_hex")
    } else if let Some(hive_path) = &validated.ntuser {
        let bytes = read_ks_from_ntuser(hive_path, &validated.ntuser_logs, cancelled)?;
        (bytes, "windows_dpapi_ntuser_ks")
    } else if let Some(ks_path) = &validated.ks_companion {
        regular(ks_path, MAX_KS)?;
        let bytes = Zeroizing::new(fs::read(ks_path).map_err(|_| Failure::InvalidKeystore)?);
        (bytes, "windows_dpapi_ks_companion")
    } else {
        return Err(Failure::MissingKey);
    };

    let (dpapi_blob, envelope_kind) = parse_dropbox_ks_envelope(&ks_bytes)?;
    let blob_meta =
        parse_classic_dpapi_blob_metadata(dpapi_blob).map_err(|_| Failure::InvalidKeystore)?;

    let master_companion = validated
        .masters
        .iter()
        .find(|m| m.guid.eq_ignore_ascii_case(&blob_meta.masterkey_guid))
        .ok_or(Failure::MissingKey)?;

    regular(&master_companion.path, MAX_KEY)?;
    let master_bytes =
        Zeroizing::new(fs::read(&master_companion.path).map_err(|_| Failure::UnsafeCompanions)?);
    if master_bytes.len() > MAX_KEY as usize {
        return Err(Failure::InputTooLarge);
    }
    let master_meta =
        parse_dpapi_masterkey_file(&master_bytes).map_err(|_| Failure::UnsafeCompanions)?;
    let parsed_guid = normalize_guid(&master_meta.guid).ok_or(Failure::UnsafeCompanions)?;
    if !parsed_guid.eq_ignore_ascii_case(&blob_meta.masterkey_guid)
        || !parsed_guid.eq_ignore_ascii_case(&master_companion.guid)
    {
        return Err(Failure::UnsafeCompanions);
    }

    let mut prekey_candidates: Vec<Zeroizing<[u8; 20]>> = Vec::new();
    if let Some(password) = &config.dpapi_password {
        let derived = derive_dpapi_prekeys_from_password(password, &master_companion.sid)
            .map_err(|_| Failure::RecoveryFailed)?;
        prekey_candidates.push(derived.local);
        prekey_candidates.push(derived.domain);
        prekey_candidates.push(derived.protected_user);
    }
    if let Some(nt_hex) = &config.dpapi_nt_hash_hex {
        let nt_hash = decode_fixed_hex::<16>(nt_hex)?;
        let derived = derive_dpapi_prekeys_from_nt_hash(&nt_hash, &master_companion.sid)
            .map_err(|_| Failure::RecoveryFailed)?;
        prekey_candidates.push(derived.domain);
        prekey_candidates.push(derived.protected_user);
    }
    if let Some(prekey_hex) = &config.dpapi_prekey_hex {
        prekey_candidates.push(decode_fixed_hex::<20>(prekey_hex)?);
    }
    if prekey_candidates.is_empty() {
        return Err(Failure::MissingKey);
    }

    // Ordered, deterministic DPAPI entropy candidates documented for Windows Dropbox ks.
    let entropy_candidates: [Option<&[u8]>; 3] = [
        Some(&DROPBOX_KS_DPAPI_ENTROPY),
        Some(&DROPBOX_KS_DV0_ENTROPY),
        None,
    ];

    let mut unwrapped_plaintext: Option<Zeroizing<Vec<u8>>> = None;
    for prekey in &prekey_candidates {
        check_cancelled(cancelled)?;
        let Ok(decrypted_mk) = decrypt_dpapi_masterkey_file(&master_bytes, prekey) else {
            continue;
        };
        for entropy in entropy_candidates {
            if let Ok(clear) = decrypt_classic_dpapi_blob(dpapi_blob, &decrypted_mk.key, entropy) {
                unwrapped_plaintext = Some(clear);
                break;
            }
        }
        if unwrapped_plaintext.is_some() {
            break;
        }
    }

    let clear = unwrapped_plaintext.ok_or(Failure::RecoveryFailed)?;
    let candidates = derive_candidates_from_ks_plaintext(&clear)?;

    Ok(RecoveredKeys {
        method,
        ks_envelope: Some(envelope_kind),
        candidates,
    })
}

fn derive_candidates_from_ks_plaintext(clear: &[u8]) -> Result<Vec<KeyCandidate>, Failure> {
    if clear.len() == 32 {
        let mut raw = Zeroizing::new([0_u8; 32]);
        raw.copy_from_slice(clear);
        Ok(vec![KeyCandidate {
            key: raw,
            derivation: "dpapi_direct_32byte_key",
        }])
    } else if clear.len() == 16 {
        let mut user_key = Zeroizing::new([0_u8; 16]);
        user_key.copy_from_slice(clear);
        Ok(vec![
            KeyCandidate {
                key: derive_dbx_key_pbkdf2_sha512(&user_key, DROPBOX_DBX_PEPPER),
                derivation: "pbkdf2_hmac_sha512_1066_dbx",
            },
            KeyCandidate {
                key: derive_dbx_key_pbkdf2_sha512(&user_key, &DROPBOX_DBX_FIXED_SALT),
                derivation: "pbkdf2_hmac_sha512_1066_fixed_salt",
            },
            KeyCandidate {
                key: derive_dbx_key_pbkdf2_sha1(&user_key, &DROPBOX_DBX_FIXED_SALT),
                derivation: "pbkdf2_hmac_sha1_1066_fixed_salt",
            },
        ])
    } else {
        Err(Failure::RecoveryFailed)
    }
}

fn copy_file(from: &Path, to: &Path, limit: u64, cancelled: &AtomicBool) -> Result<(), Failure> {
    regular(from, limit)?;
    let mut reader = File::open(from).map_err(|_| Failure::UnsafeCompanions)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)
        .map_err(|_| Failure::ExportFailed)?;
    let mut buf = vec![0u8; 128 * 1024];
    let mut count = 0u64;
    loop {
        check_cancelled(cancelled)?;
        let n = reader.read(&mut buf).map_err(|_| Failure::ExportFailed)?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .filter(|c| *c <= limit)
            .ok_or(Failure::InputTooLarge)?;
        writer
            .write_all(&buf[..n])
            .map_err(|_| Failure::ExportFailed)?;
    }
    writer.sync_all().map_err(|_| Failure::ExportFailed)?;
    Ok(())
}

fn private_copy(
    input: &Input,
    validated: &Validated,
    cancelled: &AtomicBool,
) -> Result<(TempDir, PathBuf), Failure> {
    let temp = tempfile::Builder::new()
        .prefix("martyrdom-dropbox-")
        .tempdir()
        .map_err(|_| Failure::ExportFailed)?;
    let db = temp.path().join(validated.family.filename());
    copy_file(&input.staged_path, &db, MAX_DB, cancelled)?;
    if let Some(wal) = &validated.wal {
        copy_file(
            wal,
            &temp.path().join(format!("{}-wal", validated.family.filename())),
            MAX_DB,
            cancelled,
        )?;
    }
    // SQLite recreates its own SHM in the private temp directory; never copy evidence SHM.
    Ok((temp, db))
}

fn has_plaintext_sqlite_header(path: &Path) -> Result<bool, Failure> {
    let mut file = File::open(path).map_err(|_| Failure::VerificationFailed)?;
    let mut header = [0u8; 16];
    match file.read_exact(&mut header) {
        Ok(()) => Ok(header == *b"SQLite format 3\0"),
        Err(_) => Ok(false),
    }
}

fn verify_schema(conn: &Connection) -> Result<SchemaSummary, Failure> {
    let okay = conn
        .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
        .map_err(|_| Failure::VerificationFailed)?;
    if okay != "ok" {
        return Err(Failure::VerificationFailed);
    }

    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type='table' \
               AND name NOT LIKE 'sqlite_%' \
               AND (sql IS NULL OR upper(ltrim(sql)) NOT LIKE 'CREATE VIRTUAL TABLE%') \
             ORDER BY name ASC LIMIT ?1",
        )
        .map_err(|_| Failure::VerificationFailed)?;
    let rows = stmt
        .query_map([MAX_TABLES_INSPECTED as i64], |r| r.get::<_, String>(0))
        .map_err(|_| Failure::VerificationFailed)?;
    let mut table_names = Vec::new();
    for row in rows {
        let name = row.map_err(|_| Failure::VerificationFailed)?;
        if !name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control) {
            table_names.push(name);
        }
    }

    let mut non_empty_table_count = 0usize;
    for name in &table_names {
        let escaped = name.replace('"', "\"\"");
        let query = format!("SELECT 1 FROM \"{escaped}\" LIMIT 1");
        let exists = conn
            .query_row(&query, [], |r| r.get::<_, i64>(0))
            .optional()
            .map_err(|_| Failure::VerificationFailed)?;
        if exists.is_some() {
            non_empty_table_count += 1;
        }
    }

    let table_count = table_names.len();
    table_names.truncate(MAX_TABLE_NAMES_REPORTED);

    Ok(SchemaSummary {
        table_count,
        non_empty_table_count,
        table_names,
    })
}

fn open_verified(
    db: &Path,
    candidates: &[KeyCandidate],
    cancelled: &AtomicBool,
) -> Result<VerifiedDatabase, Failure> {
    if has_plaintext_sqlite_header(db)? {
        return Err(Failure::VerificationFailed);
    }

    let mut saw_authenticated_empty_schema = false;

    for candidate in candidates {
        let key_hex = Zeroizing::new(hex::encode(candidate.key.as_slice()));
        for &profile in SQLCIPHER_PROFILES {
            check_cancelled(cancelled)?;
            let Ok(conn) = Connection::open_with_flags(
                db,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) else {
                continue;
            };
            let command = Zeroizing::new(format!(
                "PRAGMA cipher_log_level=NONE; \
                 PRAGMA cipher_log_source=NONE; \
                 PRAGMA key = \"x'{}'\"; \
                 PRAGMA cipher_compatibility = {}; \
                 PRAGMA cipher_page_size = {}; \
                 PRAGMA kdf_iter = {}; \
                 PRAGMA trusted_schema = OFF; \
                 PRAGMA cell_size_check = ON;",
                key_hex.as_str(),
                profile.compatibility,
                profile.page_size,
                profile.kdf_iter,
            ));
            if conn.execute_batch(&command).is_err() {
                continue;
            }
            match conn.query_row("PRAGMA cipher_status", [], |r| r.get::<_, i64>(0)) {
                Ok(1) => {}
                Err(rusqlite::Error::QueryReturnedNoRows) => {
                    // Bundled SQLCipher 4.10.0 predates PRAGMA cipher_status (4.12+).
                    // Pin exact known provider version; plaintext header and keyed HMAC
                    // verification are checked separately.
                    if conn
                        .query_row("PRAGMA cipher_version", [], |r| r.get::<_, String>(0))
                        .ok()
                        .as_deref()
                        != Some("4.10.0 community")
                    {
                        continue;
                    }
                }
                _ => continue,
            }
            if conn
                .query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                })
                .is_err()
            {
                continue;
            }
            match verify_schema(&conn) {
                Ok(schema) if schema.non_empty_table_count >= 1 => {
                    return Ok(VerifiedDatabase {
                        conn,
                        profile,
                        derivation: candidate.derivation,
                        schema,
                    });
                }
                Ok(_) => {
                    saw_authenticated_empty_schema = true;
                }
                Err(_) => continue,
            }
        }
    }

    if saw_authenticated_empty_schema {
        Err(Failure::UnsupportedSchema)
    } else {
        Err(Failure::VerificationFailed)
    }
}

fn exported_path(root: &Path, input_id: &str, family: DbFamily) -> Result<(String, PathBuf, PathBuf), Failure> {
    let hash = hex::encode(Sha256::digest(input_id.as_bytes()));
    let component = format!("dropbox-{}", &hash[..24]);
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
    let name = format!("{}.sqlite", family.filename());
    let target = dir.join(&name);
    Ok((format!("{component}/{name}"), dir, target))
}

fn export(
    conn: &Connection,
    root: &Path,
    input_id: &str,
    family: DbFamily,
    source: &str,
    cancelled: &AtomicBool,
) -> Result<DerivedFile, Failure> {
    check_cancelled(cancelled)?;
    let (relative, dir, target) = exported_path(root, input_id, family)?;

    let result = (|| {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|_| Failure::ExportFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| Failure::ExportFailed)?;
        }
        drop(f);

        let escaped = target.to_string_lossy().replace('\'', "''");
        let command = format!(
            "ATTACH DATABASE '{escaped}' AS martyrdom_plaintext KEY ''; \
             SELECT sqlcipher_export('martyrdom_plaintext'); \
             DETACH DATABASE martyrdom_plaintext;"
        );
        conn.execute_batch(&command)
            .map_err(|_| Failure::ExportFailed)?;
        check_cancelled(cancelled)?;
        regular(&target, MAX_DB)?;

        let mut file = File::open(&target).map_err(|_| Failure::ExportFailed)?;
        let mut header = [0u8; 16];
        file.read_exact(&mut header)
            .map_err(|_| Failure::ExportFailed)?;
        if header != *b"SQLite format 3\0" {
            return Err(Failure::ExportFailed);
        }

        let plain = Connection::open_with_flags(
            &target,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| Failure::ExportFailed)?;
        plain
            .execute_batch(
                "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;",
            )
            .map_err(|_| Failure::ExportFailed)?;
        let exported_schema = verify_schema(&plain).map_err(|_| Failure::ExportFailed)?;
        if exported_schema.non_empty_table_count < 1 {
            return Err(Failure::ExportFailed);
        }
        drop(plain);

        file.seek(SeekFrom::Start(0))
            .map_err(|_| Failure::ExportFailed)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 128 * 1024];
        let mut total = 0u64;
        loop {
            check_cancelled(cancelled)?;
            let n = file.read(&mut buf).map_err(|_| Failure::ExportFailed)?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .filter(|v| *v <= MAX_DB)
                .ok_or(Failure::InputTooLarge)?;
            hasher.update(&buf[..n]);
        }
        File::options()
            .write(true)
            .open(&target)
            .and_then(|f| f.sync_all())
            .map_err(|_| Failure::ExportFailed)?;

        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Failure::ExportFailed)?
            .to_owned();

        Ok(DerivedFile {
            path: target.clone(),
            relative_path: relative,
            name,
            relationship: "decrypted_copy",
            parent_container: source.to_owned(),
            size: total,
            sha256: hex::encode(hasher.finalize()),
        })
    })();

    if result.is_err() {
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&dir);
    }
    result
}

pub fn process(
    input: &Input,
    config: &Config,
    cancelled: &AtomicBool,
) -> Result<ResultFrames, Failure> {
    validate_config(config)?;
    check_cancelled(cancelled)?;
    let validated = validate(input, config)?;
    let limit = config.max_input_bytes.unwrap_or(MAX_GROUP).min(MAX_GROUP);
    if validated.bytes > limit {
        return Err(Failure::InputTooLarge);
    }

    if !config.dropbox_decrypt {
        let encrypted_header = !has_plaintext_sqlite_header(&input.staged_path)?;
        let mut attrs = Map::new();
        attrs.insert("application".into(), json!("Dropbox"));
        attrs.insert("database_family".into(), json!(validated.family.filename()));
        attrs.insert("decryption_state".into(), json!("decryption_disabled"));
        attrs.insert("state".into(), json!("decryption_disabled"));
        attrs.insert("encrypted_header".into(), json!(encrypted_header));
        attrs.insert("source_bytes".into(), json!(validated.bytes));
        attrs.insert("has_wal_companion".into(), json!(validated.wal.is_some()));
        attrs.insert(
            "has_ntuser_companion".into(),
            json!(validated.ntuser.is_some()),
        );
        attrs.insert(
            "has_ks_companion".into(),
            json!(validated.ks_companion.is_some()),
        );
        attrs.insert(
            "has_masterkey_companion".into(),
            json!(!validated.masters.is_empty()),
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
                "locator": "dropbox_encrypted_sqlite_database",
            }),
            sensitivity: "restricted",
        };
        return Ok(ResultFrames {
            artifact,
            derived: None,
            stats: Stats {
                bytes_read: validated.bytes,
                records_seen: 1,
                artifacts: 1,
                ..Stats::default()
            },
        });
    }

    let recovered = recover_keys(&validated, config, cancelled)?;
    let (_temp, db_copy) = private_copy(input, &validated, cancelled)?;
    let verified = open_verified(&db_copy, &recovered.candidates, cancelled)?;
    let output_root = config
        .output_directory
        .as_ref()
        .ok_or(Failure::InvalidConfig)?;
    let derived = export(
        &verified.conn,
        output_root,
        &input.input_id,
        validated.family,
        &validated.source,
        cancelled,
    )?;

    let mut attrs = Map::new();
    attrs.insert("application".into(), json!("Dropbox"));
    attrs.insert("database_family".into(), json!(validated.family.filename()));
    attrs.insert("format".into(), json!("sqlite"));
    attrs.insert("source_encryption".into(), json!("sqlcipher"));
    attrs.insert("decryption_state".into(), json!("decrypted"));
    attrs.insert("state".into(), json!("decrypted"));
    attrs.insert("decryption_authenticated".into(), json!(true));
    attrs.insert("key_recovery_method".into(), json!(recovered.method));
    attrs.insert("key_derivation".into(), json!(verified.derivation));
    if let Some(envelope) = recovered.ks_envelope {
        attrs.insert("ks_envelope".into(), json!(envelope.as_str()));
    }
    attrs.insert("sqlcipher_profile".into(), json!(verified.profile.name));
    attrs.insert(
        "sqlcipher_compatibility".into(),
        json!(verified.profile.compatibility),
    );
    attrs.insert(
        "sqlcipher_page_size".into(),
        json!(verified.profile.page_size),
    );
    attrs.insert(
        "sqlcipher_kdf_iter".into(),
        json!(verified.profile.kdf_iter),
    );
    attrs.insert(
        "validation".into(),
        json!("sqlcipher_hmac_quick_check_and_nonempty_user_table"),
    );
    attrs.insert("table_count".into(), json!(verified.schema.table_count));
    attrs.insert(
        "non_empty_table_count".into(),
        json!(verified.schema.non_empty_table_count),
    );
    attrs.insert("table_names".into(), json!(verified.schema.table_names));
    attrs.insert("derived_name".into(), json!(derived.name));
    attrs.insert("derived_relative_path".into(), json!(derived.relative_path));
    attrs.insert("plaintext_bytes".into(), json!(derived.size));
    attrs.insert("plaintext_sha256".into(), json!(derived.sha256));
    attrs.insert("materialized".into(), json!(true));

    let artifact = Artifact {
        kind: "file.decrypted",
        category: "file",
        attributes: attrs,
        provenance: json!({
            "source": validated.source,
            "parser": ID,
            "parserVersion": VERSION,
            "locator": "dropbox_encrypted_sqlite_database",
        }),
        sensitivity: "restricted",
    };

    Ok(ResultFrames {
        artifact,
        derived: Some(derived),
        stats: Stats {
            bytes_read: validated.bytes,
            records_seen: 1,
            artifacts: 1,
            derived_files: 1,
            ..Stats::default()
        },
    })
}
