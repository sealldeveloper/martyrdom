use std::{
    fs::{self, File},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    content::inspect_content_companion,
    model::{
        Artifact, ArtifactSink, HEADER_BYTES, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
        ParseStats, PluginError, Provenance, Warning, basename_from_source, source_name,
    },
    time::{filetime_to_rfc3339, is_plausible_modification_filetime},
    url_analysis::{
        classify_suspicious_url, compute_url_md5, extract_filename_md5, extract_user_profile,
        has_pki_extension, parse_url,
    },
};

const READ_CHUNK_BYTES: usize = 16 * 1024;
const ARTIFACT_TYPE: &str = "windows.cryptnet_cache";
const ARTIFACT_SCHEMA_VERSION: &str = "windows.cryptnet_cache/v1";

#[derive(Debug, Clone)]
pub struct ParsedMetadata<'a> {
    pub url_size: usize,
    pub flags: [u32; 3],
    pub last_download_filetime: u64,
    pub last_modification: Option<(u64, usize)>,
    pub etag_size: usize,
    pub cached_file_size: u32,
    pub file_size_offset: usize,
    pub url: String,
    pub url_utf16le_without_nul: &'a [u8],
    pub etag: Option<String>,
    pub etag_malformed: bool,
    pub url_end: usize,
    pub etag_end: usize,
    pub trailing_bytes: usize,
}

/// Parses raw bytes of a Windows `CryptnetUrlCache\MetaData\<MD5>` binary record.
pub fn parse_metadata_bytes(data: &[u8]) -> Result<ParsedMetadata<'_>, PluginError> {
    if data.len() < HEADER_BYTES {
        return Err(PluginError::Malformed(format!(
            "record is shorter than the {HEADER_BYTES}-byte (0x74) header ({} bytes)",
            data.len()
        )));
    }

    let url_size = le_u32(data, 0x00)? as usize;
    if url_size < 2 || !url_size.is_multiple_of(2) {
        return Err(PluginError::Malformed(format!(
            "url_size ({url_size}) must be a non-zero even UTF-16LE byte length"
        )));
    }

    let flags = [le_u32(data, 0x04)?, le_u32(data, 0x08)?, le_u32(data, 0x0C)?];
    let last_download_filetime = le_u64(data, 0x10)?;

    let mod_48 = le_u64(data, 0x48)?;
    let mod_50 = le_u64(data, 0x50)?;
    let last_modification = if mod_48 != 0 && is_plausible_modification_filetime(mod_48) {
        Some((mod_48, 0x48))
    } else if mod_50 != 0 && is_plausible_modification_filetime(mod_50) {
        Some((mod_50, 0x50))
    } else {
        None
    };

    let etag_size = le_u32(data, 0x58)? as usize;
    if !etag_size.is_multiple_of(2) {
        return Err(PluginError::Malformed(format!(
            "etag_size ({etag_size}) must be an even UTF-16LE byte length"
        )));
    }

    let fs_64 = le_u32(data, 0x64)?;
    let fs_68 = le_u32(data, 0x68)?;
    let fs_70 = le_u32(data, 0x70)?;
    let (cached_file_size, file_size_offset) = if fs_64 != 0 {
        (fs_64, 0x64)
    } else if fs_68 != 0 {
        (fs_68, 0x68)
    } else if fs_70 != 0 {
        (fs_70, 0x70)
    } else {
        (0, 0x64)
    };

    let url_end = HEADER_BYTES
        .checked_add(url_size)
        .ok_or_else(|| PluginError::Malformed("url_size addition overflow".into()))?;
    let etag_end = url_end
        .checked_add(etag_size)
        .ok_or_else(|| PluginError::Malformed("etag_size addition overflow".into()))?;

    if etag_end > data.len() {
        return Err(PluginError::Malformed(format!(
            "declared header+url+etag span ({etag_end} bytes: 0x74 + {url_size} + {etag_size}) exceeds file length ({} bytes)",
            data.len()
        )));
    }

    let raw_url = &data[HEADER_BYTES..url_end];
    let (url, url_utf16le_without_nul) = decode_utf16le_required(raw_url, "URL")?;

    let (etag, etag_malformed) = if etag_size == 0 {
        (None, false)
    } else {
        let raw_etag = &data[url_end..etag_end];
        match decode_utf16le_optional(raw_etag) {
            Ok(value) => (value, false),
            Err(()) => (None, true),
        }
    };

    Ok(ParsedMetadata {
        url_size,
        flags,
        last_download_filetime,
        last_modification,
        etag_size,
        cached_file_size,
        file_size_offset,
        url,
        url_utf16le_without_nul,
        etag,
        etag_malformed,
        url_end,
        etag_end,
        trailing_bytes: data.len() - etag_end,
    })
}

/// Parses a staged `CryptnetUrlCache\MetaData\<MD5>` input and optional `Content\<MD5>` companion.
pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;

    let meta = fs::symlink_metadata(&input.staged_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input must be a regular, non-symlink file".into(),
        ));
    }
    if meta.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: meta.len(),
            limit: config.max_input_bytes,
        });
    }

    let mut file = File::open(&input.staged_path)?;
    let mut data = Vec::with_capacity(meta.len() as usize);
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        check_cancelled(&cancelled)?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let next = (data.len() as u64).saturating_add(n as u64);
        if next > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: next,
                limit: config.max_input_bytes,
            });
        }
        data.extend_from_slice(&chunk[..n]);
    }

    check_cancelled(&cancelled)?;
    sink.progress(
        data.len() as u64,
        Some(data.len() as u64),
        "validating CryptnetUrlCache metadata",
    )?;

    let metadata_sha256 = hex::encode(Sha256::digest(&data));
    let parsed = parse_metadata_bytes(&data)?;
    let source = source_name(input);
    let cache_entry_name = basename_from_source(&source)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|v| v.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_default();

    let mut stats = ParseStats {
        records_seen: 1,
        bytes_scanned: data.len() as u64,
        ..ParseStats::default()
    };

    if parsed.etag_malformed {
        emit_warning(
            sink,
            &mut stats,
            "MALFORMED_ETAG",
            "ETag UTF-16LE bytes contained invalid UTF-16 or control characters and were omitted"
                .into(),
        )?;
    }

    let last_download_time = filetime_to_rfc3339(parsed.last_download_filetime);
    if last_download_time.is_none() {
        emit_warning(
            sink,
            &mut stats,
            "UNNORMALIZED_FILETIME",
            "last_download_time FILETIME is zero or outside the supported UTC range; raw value preserved"
                .into(),
        )?;
    }

    let (last_modification_time, last_modification_raw, last_modification_offset) =
        match parsed.last_modification {
            Some((raw, offset)) => (
                filetime_to_rfc3339(raw),
                Some(raw.to_string()),
                Some(offset),
            ),
            None => (None, None, None),
        };

    let computed_url_md5 = compute_url_md5(parsed.url_utf16le_without_nul);
    let filename_md5 = extract_filename_md5(&cache_entry_name);
    let url_md5_matches_filename = filename_md5
        .as_deref()
        .map(|name_md5| name_md5.eq_ignore_ascii_case(&computed_url_md5));
    if url_md5_matches_filename == Some(false) {
        emit_warning(
            sink,
            &mut stats,
            "URL_MD5_FILENAME_MISMATCH",
            format!(
                "filename MD5 ({}) does not match computed MD5(url_utf16le_without_nul) ({computed_url_md5})",
                filename_md5.as_deref().unwrap_or_default()
            ),
        )?;
    }

    let parsed_url = parse_url(&parsed.url);
    let suspicious = classify_suspicious_url(&parsed_url);
    let (user_profile, cache_scope) = extract_user_profile(&source);

    let companion = inspect_content_companion(
        input,
        &cache_entry_name,
        &computed_url_md5,
        config,
        &cancelled,
        sink,
        &mut stats,
    )?;

    if let Some(ref info) = companion
        && has_pki_extension(&parsed_url)
        && matches!(info.content_type_hint.as_str(), "PE" | "script")
    {
        emit_warning(
            sink,
            &mut stats,
            "CONTENT_TYPE_MISMATCH",
            format!(
                "URL claims a PKI extension ({}) but staged Content companion sniffed as {}",
                parsed_url.path.as_deref().unwrap_or_default(),
                info.content_type_hint
            ),
        )?;
    }

    let mut attributes = Map::new();
    attributes.insert("url".into(), Value::String(parsed.url.clone()));
    attributes.insert(
        "url_scheme".into(),
        parsed_url
            .scheme
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "url_host".into(),
        parsed_url.host.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert(
        "url_domain".into(),
        parsed_url.domain.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert(
        "url_port".into(),
        parsed_url.port.map(|p| json!(p)).unwrap_or(Value::Null),
    );
    attributes.insert(
        "url_path".into(),
        parsed_url.path.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert(
        "url_md5".into(),
        filename_md5.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert(
        "computed_url_md5".into(),
        Value::String(computed_url_md5),
    );
    attributes.insert(
        "url_md5_matches_filename".into(),
        url_md5_matches_filename
            .map(Value::Bool)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "etag".into(),
        parsed.etag.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert("cached_file_size".into(), json!(parsed.cached_file_size));
    attributes.insert(
        "last_download_time".into(),
        last_download_time
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "last_download_time_raw_filetime".into(),
        Value::String(parsed.last_download_filetime.to_string()),
    );
    attributes.insert(
        "last_modification_time".into(),
        last_modification_time
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "last_modification_time_raw_filetime".into(),
        last_modification_raw
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "is_suspicious_payload_url".into(),
        Value::Bool(suspicious.is_suspicious),
    );
    attributes.insert("suspicious_reasons".into(), json!(suspicious.reasons));
    attributes.insert("content_supplied".into(), Value::Bool(companion.is_some()));
    attributes.insert(
        "content_sha256".into(),
        companion
            .as_ref()
            .map(|c| Value::String(c.sha256.clone()))
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "content_size".into(),
        companion
            .as_ref()
            .map(|c| json!(c.size))
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "content_type_hint".into(),
        companion
            .as_ref()
            .map(|c| Value::String(c.content_type_hint.clone()))
            .unwrap_or(Value::Null),
    );
    attributes.insert(
        "user_profile".into(),
        user_profile.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert(
        "cache_scope".into(),
        cache_scope.map(Value::String).unwrap_or(Value::Null),
    );
    attributes.insert(
        "cache_entry_name".into(),
        Value::String(cache_entry_name),
    );
    attributes.insert("header_flags".into(), json!(parsed.flags));
    attributes.insert(
        "metadata_sha256".into(),
        Value::String(metadata_sha256.clone()),
    );
    attributes.insert("metadata_size_bytes".into(), json!(data.len() as u64));
    attributes.insert("trailing_bytes".into(), json!(parsed.trailing_bytes as u64));

    let mut timestamps = Map::new();
    timestamps.insert(
        "last_download".into(),
        json!({
            "raw": parsed.last_download_filetime.to_string(),
            "sourceField": "CryptnetUrlCache MetaData 0x10 last_download_time FILETIME",
            "epoch": "windows_filetime",
            "unit": "100ns",
            "precision": "100ns",
            "timezone": "UTC",
            "normalizedUtc": last_download_time
        }),
    );
    if let (Some(raw), Some(offset)) = (last_modification_raw, last_modification_offset) {
        timestamps.insert(
            "last_modification".into(),
            json!({
                "raw": raw,
                "sourceField": format!("CryptnetUrlCache MetaData 0x{offset:02x} last_modification_time FILETIME"),
                "epoch": "windows_filetime",
                "unit": "100ns",
                "precision": "100ns",
                "timezone": "UTC",
                "normalizedUtc": last_modification_time
            }),
        );
    }
    attributes.insert("timestamps".into(), Value::Object(timestamps));

    attributes.insert(
        "field_sources".into(),
        json!({
            "url_size": {"byteOffset": 0x00, "byteLength": 4, "encoding": "little-endian u32"},
            "last_download_time": {"byteOffset": 0x10, "byteLength": 8, "encoding": "little-endian u64 FILETIME"},
            "last_modification_time": last_modification_offset.map(|off| json!({
                "byteOffset": off,
                "byteLength": 8,
                "encoding": "little-endian u64 FILETIME"
            })),
            "etag_size": {"byteOffset": 0x58, "byteLength": 4, "encoding": "little-endian u32"},
            "cached_file_size": {"byteOffset": parsed.file_size_offset, "byteLength": 4, "encoding": "little-endian u32"},
            "url": {"byteOffset": HEADER_BYTES, "byteLength": parsed.url_size, "encoding": "UTF-16LE"},
            "etag": if parsed.etag_size > 0 {
                json!({"byteOffset": parsed.url_end, "byteLength": parsed.etag_size, "encoding": "UTF-16LE"})
            } else {
                Value::Null
            }
        }),
    );

    let locator = if parsed.etag_size > 0 {
        format!(
            "MetaData:header[0..0x74];url[0x74..0x{:x}];etag[0x{:x}..0x{:x}]",
            parsed.url_end, parsed.url_end, parsed.etag_end
        )
    } else {
        format!("MetaData:header[0..0x74];url[0x74..0x{:x}]", parsed.url_end)
    };

    let artifact = Artifact {
        artifact_type: ARTIFACT_TYPE.into(),
        category: "network".into(),
        timestamp: last_download_time,
        attributes,
        provenance: Provenance {
            source,
            source_object_id: input.object_id.clone(),
            input_id: input.input_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: "windows-cryptnet-url-cache-metadata".into(),
            locator,
            schema_version: ARTIFACT_SCHEMA_VERSION.into(),
            sha256: metadata_sha256,
            byte_offset: 0,
            byte_length: parsed.etag_end as u64,
        },
        sensitivity: "private".into(),
    };

    sink.artifact(artifact)?;
    stats.record(ARTIFACT_TYPE);
    sink.progress(
        data.len() as u64,
        Some(data.len() as u64),
        "CryptnetUrlCache metadata parsed",
    )?;
    Ok(stats)
}

fn decode_utf16le_required<'a>(bytes: &'a [u8], label: &str) -> Result<(String, &'a [u8]), PluginError> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut end = units.len();
    while end > 0 && units[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(PluginError::Malformed(format!("{label} is empty")));
    }
    if units[..end].contains(&0) {
        return Err(PluginError::Malformed(format!(
            "{label} contains an embedded NUL character"
        )));
    }
    let decoded = String::from_utf16(&units[..end])
        .map_err(|_| PluginError::Malformed(format!("{label} contains invalid UTF-16LE")))?;
    if decoded.chars().any(char::is_control) {
        return Err(PluginError::Malformed(format!(
            "{label} contains control characters"
        )));
    }
    Ok((decoded, &bytes[..end * 2]))
}

fn decode_utf16le_optional(bytes: &[u8]) -> Result<Option<String>, ()> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut end = units.len();
    while end > 0 && units[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Ok(None);
    }
    if units[..end].contains(&0) {
        return Err(());
    }
    let decoded = String::from_utf16(&units[..end]).map_err(|_| ())?;
    if decoded.chars().any(char::is_control) {
        return Err(());
    }
    Ok(Some(decoded))
}

fn emit_warning(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: String,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message,
    })?;
    stats.warnings += 1;
    Ok(())
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn le_u32(data: &[u8], offset: usize) -> Result<u32, PluginError> {
    let slice = data
        .get(offset..offset + 4)
        .ok_or_else(|| PluginError::Malformed(format!("truncated u32 at 0x{offset:x}")))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_u64(data: &[u8], offset: usize) -> Result<u64, PluginError> {
    let slice = data
        .get(offset..offset + 8)
        .ok_or_else(|| PluginError::Malformed(format!("truncated u64 at 0x{offset:x}")))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
