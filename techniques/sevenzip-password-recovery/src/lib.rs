//! Opt-in, bounded offline recovery of password-protected 7-Zip (`.7z`) archives
//! encrypted with 7zAES (SHA-256 iterated KDF + AES-256-CBC).

pub mod crypto;
pub mod format;

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{MAX_KDF_CYCLES_POWER, SevenZAesProperties};
use crate::format::{
    ArchiveHeader, CODEC_7ZAES, CODEC_COPY, CODEC_DEFLATE, CODEC_LZMA, CODEC_LZMA2, FileEntry,
    Folder, FormatError, HeaderReader, KeyCache, MAX_HEADER_BYTES, NextHeader, SubStream,
    build_folder_reader, open_folder_pack_slice, read_exact_bounded,
    read_signature_and_next_header, stream_exact, verify_reader_eof,
};

pub const PLUGIN_ID: &str = "org.martyrdom.archive.sevenzip-recovery";
pub const MAX_INPUT: u64 = 512 * 1024 * 1024;
pub const MAX_MEMBER: u64 = 64 * 1024 * 1024;
pub const MAX_TOTAL: u64 = 256 * 1024 * 1024;
pub const MAX_MEMBERS: usize = 10_000;
pub const MAX_RATIO: u64 = 200;
const RATIO_THRESHOLD_BYTES: u64 = 1024 * 1024;

// Windows / POSIX attribute masks stored in 7-Zip `kWinAttributes`.
const WIN_ATTR_DIRECTORY: u32 = 0x0000_0010;
const WIN_ATTR_REPARSE_POINT: u32 = 0x0000_0400;
const UNIX_MODE_TYPE_MASK: u32 = 0o170000;
const UNIX_MODE_REGULAR: u32 = 0o100000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RequestedConfig {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    output_directory: Option<PathBuf>,
    max_input_bytes: Option<u64>,
    max_member_bytes: Option<u64>,
    max_total_extracted_bytes: Option<u64>,
    max_members: Option<usize>,
    max_compression_ratio: Option<u64>,
}

pub struct Config {
    password: Option<Zeroizing<String>>,
    output_directory: Option<PathBuf>,
    max_input_bytes: u64,
    max_member_bytes: u64,
    max_total_bytes: u64,
    max_members: usize,
    max_ratio: u64,
}

impl Config {
    pub fn from_json(value: Value) -> Result<Self, Error> {
        // Never log or reflect `value` or serde error details that might contain secrets.
        let raw: RequestedConfig = serde_json::from_value(value).map_err(|_| Error::Config)?;
        let password = match raw.password {
            Some(pw) => {
                if pw.is_empty() || pw.len() > 1024 || pw.contains('\0') {
                    return Err(Error::Config);
                }
                Some(Zeroizing::new(pw))
            }
            None => None,
        };
        if let Some(dir) = &raw.output_directory
            && !dir.is_absolute()
        {
            return Err(Error::Config);
        }
        if password.is_some() && raw.output_directory.is_none() {
            return Err(Error::Config);
        }
        fn bounded(requested: Option<u64>, default: u64, hard: u64) -> Result<u64, Error> {
            let v = requested.unwrap_or(default);
            if v == 0 || v > hard {
                return Err(Error::Config);
            }
            Ok(v)
        }
        let max_members = raw.max_members.unwrap_or(MAX_MEMBERS);
        if max_members == 0 || max_members > MAX_MEMBERS {
            return Err(Error::Config);
        }
        Ok(Self {
            password,
            output_directory: raw.output_directory,
            max_input_bytes: bounded(raw.max_input_bytes, MAX_INPUT, MAX_INPUT)?,
            max_member_bytes: bounded(raw.max_member_bytes, MAX_MEMBER, MAX_MEMBER)?,
            max_total_bytes: bounded(raw.max_total_extracted_bytes, MAX_TOTAL, MAX_TOTAL)?,
            max_members,
            max_ratio: bounded(raw.max_compression_ratio, MAX_RATIO, MAX_RATIO)?,
        })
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
pub struct Recovered {
    pub artifact: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived_file: Option<Value>,
}

#[derive(Serialize)]
pub struct Stats {
    pub artifacts: usize,
    pub derived_files: usize,
    pub warnings: usize,
    pub bytes_extracted: u64,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    #[error("invalid ephemeral 7-Zip recovery configuration")]
    Config,
    #[error("input is not a supported regular 7-Zip archive")]
    Input,
    #[error("coordinator-controlled output directory is invalid")]
    Output,
    #[error("7-Zip recovery exceeded a configured limit")]
    Limit,
    #[error("archive uses an unsupported 7-Zip codec, entry type, or contains no 7zAES encrypted streams")]
    Unsupported,
    #[error("7-Zip decryption or CRC32 integrity verification failed")]
    Authentication,
    #[error("recovery cancelled")]
    Cancelled,
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config => "INVALID_CONFIG",
            Self::Input => "INVALID_INPUT",
            Self::Output => "INVALID_OUTPUT_DIRECTORY",
            Self::Limit => "RECOVERY_LIMIT",
            Self::Unsupported => "UNSUPPORTED_ARCHIVE",
            Self::Authentication => "AUTHENTICATION_FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::Config => "invalid ephemeral 7-Zip recovery configuration",
            Self::Input => "input is not a supported regular 7-Zip archive",
            Self::Output => "coordinator-controlled output directory is invalid",
            Self::Limit => "7-Zip recovery exceeded a configured limit",
            Self::Unsupported => {
                "archive uses an unsupported 7-Zip codec, entry type, or contains no 7zAES encrypted streams"
            }
            Self::Authentication => "7-Zip decryption or CRC32 integrity verification failed",
            Self::Cancelled => "recovery cancelled",
        }
    }
}

fn map_format_error(err: FormatError, encrypted_context: bool) -> Error {
    match err {
        FormatError::Cancelled => Error::Cancelled,
        FormatError::Limit => Error::Limit,
        FormatError::Unsupported => Error::Unsupported,
        FormatError::Authentication => Error::Authentication,
        FormatError::Malformed => {
            if encrypted_context {
                Error::Authentication
            } else {
                Error::Input
            }
        }
        FormatError::Io => Error::Input,
    }
}

fn check(cancel: &AtomicBool) -> Result<(), Error> {
    if cancel.load(Ordering::Relaxed) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

/// Validate and normalize an archive member path, rejecting absolute paths, traversal,
/// drive letters, NUL bytes, and control characters.
pub fn member_path(raw: &str) -> Result<String, Error> {
    if raw.is_empty()
        || raw.len() > 4096
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\0')
        || raw.as_bytes().get(1) == Some(&b':')
    {
        return Err(Error::Input);
    }
    let mut parts = Vec::new();
    for component in raw.replace('\\', "/").split('/') {
        if matches!(component, "" | ".") {
            continue;
        }
        if component == ".." || component.chars().any(char::is_control) {
            return Err(Error::Input);
        }
        parts.push(component.to_string());
    }
    if parts.is_empty() {
        return Err(Error::Input);
    }
    Ok(parts.join("/"))
}

fn leaf_name(path: &str) -> String {
    let mut name = path
        .rsplit('/')
        .next()
        .unwrap_or("member")
        .chars()
        .take(80)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    while name.starts_with('.') {
        name.remove(0);
    }
    if name.is_empty() {
        "member.bin".into()
    } else {
        name
    }
}

fn open_regular(path: &Path, max_bytes: u64) -> Result<(File, u64), Error> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Input)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() == 0 {
        return Err(Error::Input);
    }
    if meta.len() > max_bytes {
        return Err(Error::Limit);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|_| Error::Input)?;
    let fm = file.metadata().map_err(|_| Error::Input)?;
    if !fm.is_file() || fm.len() == 0 {
        return Err(Error::Input);
    }
    if fm.len() > max_bytes {
        return Err(Error::Limit);
    }
    Ok((file, fm.len()))
}

fn check_entry_is_regular_file(entry: &FileEntry) -> Result<(), Error> {
    if entry.is_anti {
        return Err(Error::Unsupported);
    }
    if let Some(attr) = entry.win_attributes {
        if (attr & WIN_ATTR_REPARSE_POINT) != 0 || (attr & WIN_ATTR_DIRECTORY) != 0 {
            return Err(Error::Unsupported);
        }
        let unix_type = (attr >> 16) & UNIX_MODE_TYPE_MASK;
        if unix_type != 0 && unix_type != UNIX_MODE_REGULAR {
            return Err(Error::Unsupported);
        }
    }
    Ok(())
}

fn check_non_stream_entry_safe(entry: &FileEntry) -> Result<(), Error> {
    if let Some(attr) = entry.win_attributes {
        if (attr & WIN_ATTR_REPARSE_POINT) != 0 {
            return Err(Error::Unsupported);
        }
        let unix_type = (attr >> 16) & UNIX_MODE_TYPE_MASK;
        if unix_type == 0o120000 {
            return Err(Error::Unsupported);
        }
    }
    Ok(())
}

fn validate_folder_codecs(folder: &Folder) -> Result<(), Error> {
    let _ = folder
        .ordered_coder_indices()
        .map_err(|e| map_format_error(e, false))?;
    for coder in &folder.coders {
        match coder.codec_id.as_slice() {
            CODEC_7ZAES => {
                let props = SevenZAesProperties::parse(&coder.properties)
                    .map_err(|e| map_format_error(e.into(), false))?;
                if props.num_cycles_power > MAX_KDF_CYCLES_POWER {
                    return Err(Error::Limit);
                }
            }
            CODEC_COPY | CODEC_LZMA | CODEC_LZMA2 | CODEC_DEFLATE => {}
            _ => return Err(Error::Unsupported),
        }
    }
    Ok(())
}

fn filetime_to_iso8601(filetime: u64) -> Option<String> {
    const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
    let total_secs = filetime / 10_000_000;
    let unix_secs = total_secs.checked_sub(WINDOWS_TO_UNIX_EPOCH_SECS)?;
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    if !(1970..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn secret_required_result(
    source: &str,
    format_version: &str,
    header_encrypted: bool,
    kdf_cycles_power: u8,
    encrypted_folder_count: Option<usize>,
    member_count: Option<usize>,
) -> (Vec<Recovered>, Stats) {
    let name = leaf_name(source);
    let mut attributes = Map::new();
    attributes.insert("name".into(), json!(name));
    attributes.insert("parent_container".into(), json!(source));
    attributes.insert("archive_format".into(), json!("7z"));
    attributes.insert("format_version".into(), json!(format_version));
    attributes.insert("container_depth".into(), json!(0));
    attributes.insert("materialized".into(), json!(false));
    attributes.insert("encryption".into(), json!("7z-aes256-sha256"));
    attributes.insert("decryption_state".into(), json!("secret_required"));
    attributes.insert("header_encrypted".into(), json!(header_encrypted));
    attributes.insert("kdf_cycles_power".into(), json!(kdf_cycles_power));
    attributes.insert(
        "kdf_within_limit".into(),
        json!(kdf_cycles_power <= MAX_KDF_CYCLES_POWER),
    );
    if let Some(count) = encrypted_folder_count {
        attributes.insert("encrypted_folder_count".into(), json!(count));
    }
    if let Some(count) = member_count {
        attributes.insert("member_count".into(), json!(count));
    }
    attributes.insert("relationship".into(), json!("decrypted_archive_member"));

    let artifact = json!({
        "type": "file.embedded",
        "category": "data",
        "attributes": attributes,
        "provenance": {
            "source": source,
            "container": source,
            "archive_format": "7z",
            "container_depth": 0,
            "parser": PLUGIN_ID,
            "parser_version": env!("CARGO_PKG_VERSION"),
        },
        "sensitivity": "restricted",
    });

    (
        vec![Recovered {
            artifact,
            derived_file: None,
        }],
        Stats {
            artifacts: 1,
            derived_files: 0,
            warnings: 0,
            bytes_extracted: 0,
        },
    )
}

/// Recover encrypted members from a 7-Zip (`.7z`) archive.
///
/// - If the archive is encrypted and `config.password` is `None`, emits a single restricted
///   state-only `file.embedded` artifact (`decryption_state: "secret_required"`) with no
///   derived files and without creating any files in `output_directory`.
/// - If `config.password` is supplied, every extracted member must pass mandatory CRC32
///   verification before any artifact or derived file is committed or reported. Any failure
///   deletes the per-input output directory so zero plaintext files remain on disk.
pub fn recover(
    input: &Input,
    config: &Config,
    cancel: &AtomicBool,
) -> Result<(Vec<Recovered>, Stats), Error> {
    check(cancel)?;
    if !input.companions.is_empty()
        || input.input_id.is_empty()
        || input.input_id.len() > 256
        || input.input_id.chars().any(char::is_control)
    {
        return Err(Error::Input);
    }

    let (mut file, file_size) = open_regular(&input.staged_path, config.max_input_bytes)?;
    check(cancel)?;

    let (sig, next_bytes) =
        read_signature_and_next_header(&mut file, file_size).map_err(|e| map_format_error(e, false))?;
    let format_version = format!("{}.{}", sig.major_version, sig.minor_version);
    check(cancel)?;

    let source = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .unwrap_or("<unknown archive>")
        .replace('\\', "/");

    let next_header = HeaderReader::new(&next_bytes, config.max_members)
        .parse_next_header()
        .map_err(|e| map_format_error(e, false))?;

    let mut key_cache: KeyCache = Vec::new();
    let (header, header_encrypted, header_kdf_power): (ArchiveHeader, bool, Option<u8>) =
        match next_header {
            NextHeader::Plain(hdr) => (hdr, false, None),
            NextHeader::Encoded(enc_streams) => {
                if enc_streams.folders.len() != 1 {
                    return Err(if enc_streams.folders.is_empty() {
                        Error::Input
                    } else {
                        Error::Unsupported
                    });
                }
                let enc_folder = &enc_streams.folders[0];
                let enc_spans = enc_streams
                    .folder_pack_spans(file_size)
                    .map_err(|e| map_format_error(e, false))?;
                let span = enc_spans[0];
                if !span.single_pack_stream {
                    return Err(Error::Unsupported);
                }
                let header_unpack_size = enc_folder
                    .final_unpack_size()
                    .map_err(|e| map_format_error(e, false))?;
                if header_unpack_size == 0 {
                    return Err(Error::Input);
                }
                if header_unpack_size > MAX_HEADER_BYTES {
                    return Err(Error::Limit);
                }
                if header_unpack_size > RATIO_THRESHOLD_BYTES
                    && (span.size == 0 || header_unpack_size / span.size > config.max_ratio)
                {
                    return Err(Error::Limit);
                }

                let aes_props = enc_folder
                    .aes_properties()
                    .map_err(|e| map_format_error(e, false))?;

                if let Some(props) = aes_props {
                    // Encrypted header (`kEncodedHeader` with 7zAES).
                    let Some(pw) = config.password.as_deref() else {
                        return Ok(secret_required_result(
                            &source,
                            &format_version,
                            true,
                            props.num_cycles_power,
                            None,
                            None,
                        ));
                    };
                    validate_folder_codecs(enc_folder)?;
                    let packed = open_folder_pack_slice(&mut file, span)
                        .map_err(|e| map_format_error(e, false))?;
                    let mut reader = build_folder_reader(
                        packed,
                        span.size,
                        enc_folder,
                        Some(pw),
                        &mut key_cache,
                        cancel,
                    )
                    .map_err(|e| map_format_error(e, true))?;
                    let decoded =
                        read_exact_bounded(&mut *reader, header_unpack_size, cancel, true)
                            .map_err(|e| map_format_error(e, true))?;
                    verify_reader_eof(&mut *reader, true)
                        .map_err(|e| map_format_error(e, true))?;
                    let expected_crc = enc_folder.crc.or_else(|| {
                        enc_streams
                            .folder_substreams
                            .first()
                            .and_then(|subs| subs.first())
                            .and_then(|s| s.crc)
                    });
                    if let Some(crc) = expected_crc
                        && crc32fast::hash(&decoded) != crc
                    {
                        return Err(Error::Authentication);
                    }
                    let hdr = HeaderReader::new(&decoded, config.max_members)
                        .parse_plain_header_exact()
                        .map_err(|e| map_format_error(e, true))?;
                    (hdr, true, Some(props.num_cycles_power))
                } else {
                    // Unencrypted compressed header (e.g. LZMA-encoded header).
                    validate_folder_codecs(enc_folder)?;
                    let packed = open_folder_pack_slice(&mut file, span)
                        .map_err(|e| map_format_error(e, false))?;
                    let mut reader = build_folder_reader(
                        packed,
                        span.size,
                        enc_folder,
                        None,
                        &mut key_cache,
                        cancel,
                    )
                    .map_err(|e| map_format_error(e, false))?;
                    let decoded =
                        read_exact_bounded(&mut *reader, header_unpack_size, cancel, false)
                            .map_err(|e| map_format_error(e, false))?;
                    verify_reader_eof(&mut *reader, false)
                        .map_err(|e| map_format_error(e, false))?;
                    let expected_crc = enc_folder.crc.or_else(|| {
                        enc_streams
                            .folder_substreams
                            .first()
                            .and_then(|subs| subs.first())
                            .and_then(|s| s.crc)
                    });
                    if let Some(crc) = expected_crc
                        && crc32fast::hash(&decoded) != crc
                    {
                        return Err(Error::Input);
                    }
                    let hdr = HeaderReader::new(&decoded, config.max_members)
                        .parse_plain_header_exact()
                        .map_err(|e| map_format_error(e, false))?;
                    (hdr, false, None)
                }
            }
        };

    check(cancel)?;

    let streams = header.main_streams.as_ref().ok_or(Error::Unsupported)?;
    let mut encrypted_folder_count = 0usize;
    let mut first_data_kdf_power: Option<u8> = None;
    for folder in &streams.folders {
        if let Some(props) = folder
            .aes_properties()
            .map_err(|e| map_format_error(e, false))?
        {
            encrypted_folder_count += 1;
            if first_data_kdf_power.is_none() {
                first_data_kdf_power = Some(props.num_cycles_power);
            }
        }
    }

    if !header_encrypted && encrypted_folder_count == 0 {
        return Err(Error::Unsupported);
    }

    let Some(password) = config.password.as_deref() else {
        let kdf_power = first_data_kdf_power.or(header_kdf_power).unwrap_or(0);
        return Ok(secret_required_result(
            &source,
            &format_version,
            header_encrypted,
            kdf_power,
            Some(encrypted_folder_count),
            Some(header.files.len()),
        ));
    };

    // Map stream-backed FileEntry items to MainStreamsInfo folders and substreams.
    let stream_entries: Vec<(usize, &FileEntry)> = header
        .files
        .iter()
        .enumerate()
        .filter(|(_, f)| f.has_stream)
        .collect();
    let total_substreams: usize = streams.folder_substreams.iter().map(Vec::len).sum();
    if stream_entries.len() != total_substreams {
        return Err(Error::Input);
    }

    if header_encrypted {
        for entry in header.files.iter().filter(|f| !f.has_stream) {
            check_non_stream_entry_safe(entry)?;
        }
    }

    let spans = streams
        .folder_pack_spans(file_size)
        .map_err(|e| map_format_error(e, false))?;

    struct PlannedMember<'a> {
        entry_index: usize,
        entry: &'a FileEntry,
        safe_path: String,
        substream: SubStream,
    }
    struct PlannedFolder<'a> {
        folder: &'a Folder,
        span: crate::format::FolderPackSpan,
        kdf_power: Option<u8>,
        is_folder_encrypted: bool,
        members: Vec<PlannedMember<'a>>,
    }

    let mut plans = Vec::new();
    let mut entry_cursor = 0usize;
    let mut total_declared_bytes = 0u64;
    let mut selected_members = 0usize;

    for (folder_idx, folder) in streams.folders.iter().enumerate() {
        check(cancel)?;
        let subs = &streams.folder_substreams[folder_idx];
        let folder_entries = &stream_entries[entry_cursor..entry_cursor + subs.len()];
        entry_cursor += subs.len();

        let aes_props = folder
            .aes_properties()
            .map_err(|e| map_format_error(e, false))?;
        let is_folder_encrypted = aes_props.is_some();
        if !is_folder_encrypted && !header_encrypted {
            // Unencrypted members in a plain-header archive belong to embedded-extraction.
            continue;
        }
        if subs.is_empty() {
            continue;
        }

        let span = spans[folder_idx];
        if !span.single_pack_stream {
            return Err(Error::Unsupported);
        }
        validate_folder_codecs(folder)?;

        let folder_unpack = folder
            .final_unpack_size()
            .map_err(|e| map_format_error(e, false))?;
        if folder_unpack > config.max_total_bytes {
            return Err(Error::Limit);
        }
        if folder_unpack > RATIO_THRESHOLD_BYTES
            && (span.size == 0 || folder_unpack / span.size > config.max_ratio)
        {
            return Err(Error::Limit);
        }

        let mut planned_members = Vec::with_capacity(subs.len());
        for (&(entry_index, entry), &substream) in folder_entries.iter().zip(subs.iter()) {
            check_entry_is_regular_file(entry)?;
            let safe_path = member_path(&entry.name)?;
            if substream.crc.is_none() {
                // Fail closed: every extracted member must have a declared CRC32.
                return Err(Error::Authentication);
            }
            if substream.size > config.max_member_bytes {
                return Err(Error::Limit);
            }
            total_declared_bytes = total_declared_bytes
                .checked_add(substream.size)
                .filter(|&n| n <= config.max_total_bytes)
                .ok_or(Error::Limit)?;
            if substream.size > RATIO_THRESHOLD_BYTES
                && (span.size == 0 || substream.size / span.size > config.max_ratio)
            {
                return Err(Error::Limit);
            }
            selected_members += 1;
            if selected_members > config.max_members {
                return Err(Error::Limit);
            }
            planned_members.push(PlannedMember {
                entry_index,
                entry,
                safe_path,
                substream,
            });
        }

        plans.push(PlannedFolder {
            folder,
            span,
            kdf_power: aes_props.map(|p| p.num_cycles_power).or(header_kdf_power),
            is_folder_encrypted,
            members: planned_members,
        });
    }

    if selected_members == 0 {
        return Err(Error::Unsupported);
    }

    // Prepare coordinator-controlled per-input output directory (0700).
    let output_dir = config.output_directory.as_ref().ok_or(Error::Config)?;
    let output_meta = fs::symlink_metadata(output_dir).map_err(|_| Error::Output)?;
    if !output_meta.is_dir() || output_meta.file_type().is_symlink() {
        return Err(Error::Output);
    }
    let root = output_dir.canonicalize().map_err(|_| Error::Output)?;
    let id_tag = hex::encode(&Sha256::digest(input.input_id.as_bytes())[..12]);
    let input_root = root.join(format!("input-{id_tag}"));
    fs::create_dir(&input_root).map_err(|_| Error::Output)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::set_permissions(&input_root, fs::Permissions::from_mode(0o700)).is_err() {
            let _ = fs::remove_dir_all(&input_root);
            return Err(Error::Output);
        }
    }

    let result = (|| -> Result<(Vec<Recovered>, Stats), Error> {
        let mut recovered = Vec::with_capacity(selected_members);
        let mut total_written = 0u64;

        for plan in plans {
            check(cancel)?;
            let encrypted_ctx = plan.is_folder_encrypted || header_encrypted;
            let packed = open_folder_pack_slice(&mut file, plan.span)
                .map_err(|e| map_format_error(e, false))?;
            let mut folder_reader = build_folder_reader(
                packed,
                plan.span.size,
                plan.folder,
                if plan.is_folder_encrypted {
                    Some(password)
                } else {
                    None
                },
                &mut key_cache,
                cancel,
            )
            .map_err(|e| map_format_error(e, encrypted_ctx))?;

            let mut folder_crc = crc32fast::Hasher::new();
            let compression_method = plan.folder.compression_label();

            for member in plan.members {
                check(cancel)?;
                let expected_crc = member.substream.crc.ok_or(Error::Authentication)?;
                let name = leaf_name(&member.safe_path);
                let flat_filename = format!("{:08}-{name}", member.entry_index);
                let partial_path = input_root.join(format!(".{flat_filename}.partial"));
                let target_path = input_root.join(&flat_filename);

                let mut out_opts = OpenOptions::new();
                out_opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    out_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                let mut out = out_opts.open(&partial_path).map_err(|_| Error::Output)?;

                let mut member_crc = crc32fast::Hasher::new();
                let mut sha256 = Sha256::new();
                let mut written = 0u64;

                let stream_res = stream_exact(
                    &mut *folder_reader,
                    member.substream.size,
                    cancel,
                    encrypted_ctx,
                    |chunk| {
                        written = written.checked_add(chunk.len() as u64).ok_or(FormatError::Limit)?;
                        if written > member.substream.size
                            || written > config.max_member_bytes
                            || total_written
                                .checked_add(written)
                                .filter(|&n| n <= config.max_total_bytes)
                                .is_none()
                        {
                            return Err(FormatError::Limit);
                        }
                        out.write_all(chunk).map_err(|_| FormatError::Io)?;
                        member_crc.update(chunk);
                        folder_crc.update(chunk);
                        sha256.update(chunk);
                        Ok(())
                    },
                );

                let flush_res = out.flush();
                drop(out);

                if let Err(err) = stream_res {
                    return Err(match err {
                        FormatError::Io => Error::Output,
                        other => map_format_error(other, encrypted_ctx),
                    });
                }
                flush_res.map_err(|_| Error::Output)?;

                // Mandatory CRC32 authentication before committing the file.
                let actual_crc = member_crc.finalize();
                if written != member.substream.size || actual_crc != expected_crc {
                    return Err(Error::Authentication);
                }

                fs::rename(&partial_path, &target_path).map_err(|_| Error::Output)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&target_path, fs::Permissions::from_mode(0o400))
                        .map_err(|_| Error::Output)?;
                }
                #[cfg(not(unix))]
                {
                    let mut perms = fs::metadata(&target_path)
                        .map_err(|_| Error::Output)?
                        .permissions();
                    perms.set_readonly(true);
                    fs::set_permissions(&target_path, perms).map_err(|_| Error::Output)?;
                }

                let relative = target_path
                    .strip_prefix(&root)
                    .map_err(|_| Error::Output)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let digest = hex::encode(sha256.finalize());

                let mut attributes = Map::new();
                attributes.insert("name".into(), json!(name));
                attributes.insert("member_path".into(), json!(member.safe_path));
                attributes.insert("parent_container".into(), json!(source));
                attributes.insert("size".into(), json!(written));
                attributes.insert("compressed_size".into(), json!(plan.span.size));
                attributes.insert("sha256".into(), json!(digest));
                attributes.insert("crc32".into(), json!(format!("{actual_crc:08x}")));
                attributes.insert("archive_format".into(), json!("7z"));
                attributes.insert("format_version".into(), json!(format_version));
                attributes.insert("container_depth".into(), json!(0));
                attributes.insert("materialized".into(), json!(true));
                attributes.insert("output_relative_path".into(), json!(relative));
                attributes.insert("encryption".into(), json!("7z-aes256-sha256"));
                attributes.insert("decryption_state".into(), json!("decrypted"));
                attributes.insert("authentication".into(), json!("verified"));
                attributes.insert("header_encrypted".into(), json!(header_encrypted));
                if let Some(power) = plan.kdf_power {
                    attributes.insert("kdf_cycles_power".into(), json!(power));
                }
                attributes.insert("compression_method".into(), json!(compression_method));
                if let Some(iso) = member.entry.mtime.and_then(filetime_to_iso8601) {
                    attributes.insert("mtime".into(), json!(iso));
                }
                attributes.insert("relationship".into(), json!("decrypted_archive_member"));

                recovered.push(Recovered {
                    artifact: json!({
                        "type": "file.embedded",
                        "category": "data",
                        "attributes": attributes,
                        "provenance": {
                            "source": source,
                            "container": source,
                            "entry_index": member.entry_index,
                            "member_path": member.safe_path,
                            "archive_format": "7z",
                            "container_depth": 0,
                            "parser": PLUGIN_ID,
                            "parser_version": env!("CARGO_PKG_VERSION"),
                        },
                        "sensitivity": "restricted",
                    }),
                    derived_file: Some(json!({
                        "path": target_path,
                        "relative_path": relative,
                        "name": name,
                        "relationship": "decrypted_archive_member",
                        "parent_container": source,
                        "size": written,
                        "sha256": digest,
                    })),
                });
                total_written += written;
            }

            verify_reader_eof(&mut *folder_reader, encrypted_ctx)
                .map_err(|e| map_format_error(e, encrypted_ctx))?;
            if let Some(expected_folder_crc) = plan.folder.crc
                && folder_crc.finalize() != expected_folder_crc
            {
                return Err(Error::Authentication);
            }
        }

        let stats = Stats {
            artifacts: recovered.len(),
            derived_files: recovered.len(),
            warnings: 0,
            bytes_extracted: total_written,
        };
        Ok((recovered, stats))
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(&input_root);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_member_paths() {
        for bad in [
            "",
            "../escape.txt",
            "a/../../escape.txt",
            "/etc/passwd",
            "\\windows\\system32",
            "C:\\secret.txt",
            "bad\0name.txt",
            "bad\nname.txt",
            ".",
            "./",
        ] {
            assert!(member_path(bad).is_err(), "expected rejection for {bad:?}");
        }
        assert_eq!(member_path("dir\\sub/file.txt").unwrap(), "dir/sub/file.txt");
        assert_eq!(member_path("./a/./b.txt").unwrap(), "a/b.txt");
    }

    #[test]
    fn converts_windows_filetime_to_iso8601() {
        // 2026-01-01T00:00:00Z = Unix 1767225600
        let ft = (1_767_225_600u64 + 11_644_473_600u64) * 10_000_000;
        assert_eq!(
            filetime_to_iso8601(ft).as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }

    #[test]
    fn config_validation_rules() {
        // Password without outputDirectory is rejected.
        assert!(matches!(
            Config::from_json(json!({"password": "pw"})),
            Err(Error::Config)
        ));
        // Empty password is rejected.
        assert!(matches!(
            Config::from_json(json!({"password": "", "outputDirectory": "/tmp"})),
            Err(Error::Config)
        ));
        // Password with NUL or > 1024 bytes is rejected.
        assert!(matches!(
            Config::from_json(json!({"password": "a\0b", "outputDirectory": "/tmp"})),
            Err(Error::Config)
        ));
        assert!(matches!(
            Config::from_json(json!({"password": "x".repeat(1025), "outputDirectory": "/tmp"})),
            Err(Error::Config)
        ));
        // Relative outputDirectory is rejected.
        assert!(matches!(
            Config::from_json(json!({"password": "ok", "outputDirectory": "relative/dir"})),
            Err(Error::Config)
        ));
        // Unknown config field is rejected.
        assert!(matches!(
            Config::from_json(json!({"unknownField": true})),
            Err(Error::Config)
        ));
        // Inspection mode without password or outputDirectory is allowed.
        assert!(Config::from_json(json!({})).is_ok());
        // Ceiling exceeding hard cap is rejected.
        assert!(matches!(
            Config::from_json(json!({"maxCompressionRatio": 201})),
            Err(Error::Config)
        ));
    }
}
