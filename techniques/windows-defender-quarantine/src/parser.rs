use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    model::{
        Artifact, CONTAINER_HEADER_LEN, DerivedFile, HARD_MAX_ENTRIES_INPUT_BYTES, InputMessage,
        PLUGIN_ID, PLUGIN_VERSION, ParseStats, PluginError, Provenance, QuarantineConfig,
        RecordKind, Warning, source_name, validate_output_directory,
    },
    rc4::Rc4,
};

const CONTAINER_MAGIC_LE: u32 = 0x0000_0B0B;
const CONTAINER_MAGIC_ALT: u32 = 0x0B0B_0000;
const ENTRIES_DATA1_MIN_LEN: usize = 0x35;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const WINDOWS_TO_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;
const MAX_REASONABLE_FILETIME_YEAR: i64 = 2200;
const MIN_REASONABLE_FILETIME_YEAR: i64 = 1995;

pub trait QuarantineSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub derived_files: Vec<DerivedFile>,
    pub warnings: Vec<Warning>,
}

impl QuarantineSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(file);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathHint {
    Entries,
    ResourceData,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct ContainerHeader {
    magic: u32,
    data1_len: u64,
    data2_len: u64,
}

pub fn parse_input(
    input: &InputMessage,
    config: &QuarantineConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn QuarantineSink,
) -> Result<ParseStats, PluginError> {
    config.validate()?;
    check_cancelled(&cancelled)?;

    let metadata = fs::symlink_metadata(&input.staged_path).map_err(|error| {
        PluginError::UnsupportedInput(format!("unable to stat staged input: {error}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged input must be a regular non-symlink file".into(),
        ));
    }

    let file_size = metadata.len();
    if file_size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: file_size,
            limit: config.max_input_bytes,
        });
    }
    if file_size < CONTAINER_HEADER_LEN as u64 {
        return Err(PluginError::Malformed(format!(
            "quarantine file is smaller than the minimum {CONTAINER_HEADER_LEN}-byte header ({file_size} bytes)"
        )));
    }

    let mut file = File::open(&input.staged_path)?;
    let mut header_buf = Zeroizing::new([0u8; CONTAINER_HEADER_LEN]);
    file.read_exact(&mut *header_buf).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            PluginError::Malformed("truncated Windows Defender quarantine header".into())
        } else {
            PluginError::Io(error)
        }
    })?;

    let mut cipher = Rc4::new_defender();
    cipher.apply_keystream(&mut *header_buf);

    let header = parse_header(&header_buf, file_size, config.max_input_bytes)?;
    let declared_total = (CONTAINER_HEADER_LEN as u64)
        .checked_add(header.data1_len)
        .and_then(|v| v.checked_add(header.data2_len))
        .ok_or_else(|| PluginError::Malformed("container section lengths overflow".into()))?;

    let source = source_name(input);
    let hint = classify_path(&source, &input.staged_path);

    let mut stats = ParseStats {
        bytes_read: CONTAINER_HEADER_LEN as u64,
        ..ParseStats::default()
    };

    if file_size > declared_total {
        stats.warnings += 1;
        sink.warning(Warning {
            code: "TRAILING_BYTES".into(),
            message: format!(
                "quarantine file has {} trailing bytes beyond declared container length ({declared_total})",
                file_size - declared_total
            ),
        })?;
    }

    match hint {
        PathHint::Entries => {
            if declared_total > HARD_MAX_ENTRIES_INPUT_BYTES {
                return Err(PluginError::InputTooLarge {
                    actual: declared_total,
                    limit: HARD_MAX_ENTRIES_INPUT_BYTES,
                });
            }
            let data1 = read_decrypted_section(
                &mut file,
                &mut cipher,
                header.data1_len as usize,
                &cancelled,
                &mut stats,
            )?;
            let data2 = read_decrypted_section(
                &mut file,
                &mut cipher,
                header.data2_len as usize,
                &cancelled,
                &mut stats,
            )?;
            parse_entries_sections(
                input,
                &source,
                header,
                &data1,
                &data2,
                config,
                &cancelled,
                sink,
                &mut stats,
            )?;
        }
        PathHint::ResourceData => {
            parse_resource_data_stream(
                input,
                &source,
                header,
                None,
                &mut file,
                &mut cipher,
                config,
                &cancelled,
                sink,
                &mut stats,
            )?;
        }
        PathHint::Unknown => {
            if header.data1_len >= ENTRIES_DATA1_MIN_LEN as u64
                && header.data1_len <= 1024 * 1024
                && header.data2_len >= 4
                && declared_total <= HARD_MAX_ENTRIES_INPUT_BYTES
            {
                let data1 = read_decrypted_section(
                    &mut file,
                    &mut cipher,
                    header.data1_len as usize,
                    &cancelled,
                    &mut stats,
                )?;
                if looks_like_entries_data1(&data1) {
                    let data2 = read_decrypted_section(
                        &mut file,
                        &mut cipher,
                        header.data2_len as usize,
                        &cancelled,
                        &mut stats,
                    )?;
                    parse_entries_sections(
                        input,
                        &source,
                        header,
                        &data1,
                        &data2,
                        config,
                        &cancelled,
                        sink,
                        &mut stats,
                    )?;
                } else {
                    parse_resource_data_stream(
                        input,
                        &source,
                        header,
                        Some(&data1),
                        &mut file,
                        &mut cipher,
                        config,
                        &cancelled,
                        sink,
                        &mut stats,
                    )?;
                }
            } else {
                parse_resource_data_stream(
                    input,
                    &source,
                    header,
                    None,
                    &mut file,
                    &mut cipher,
                    config,
                    &cancelled,
                    sink,
                    &mut stats,
                )?;
            }
        }
    }

    Ok(stats)
}

fn parse_header(
    header_bytes: &[u8; CONTAINER_HEADER_LEN],
    file_size: u64,
    max_input_bytes: u64,
) -> Result<ContainerHeader, PluginError> {
    let magic = u32::from_le_bytes(header_bytes[0..4].try_into().unwrap());
    if magic != CONTAINER_MAGIC_LE && magic != CONTAINER_MAGIC_ALT {
        return Err(PluginError::Malformed(format!(
            "invalid container magic 0x{magic:08x} (expected 0x{CONTAINER_MAGIC_LE:08x})"
        )));
    }
    let data1_len = u64::from(u32::from_le_bytes(header_bytes[0x28..0x2C].try_into().unwrap()));
    let data2_len = u64::from(u32::from_le_bytes(header_bytes[0x2C..0x30].try_into().unwrap()));
    let total = (CONTAINER_HEADER_LEN as u64)
        .checked_add(data1_len)
        .and_then(|v| v.checked_add(data2_len))
        .ok_or_else(|| PluginError::Malformed("container section lengths overflow".into()))?;
    if total > max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: total,
            limit: max_input_bytes,
        });
    }
    if total > file_size {
        return Err(PluginError::Malformed(format!(
            "truncated container: header declares {total} bytes (0x3c + {data1_len} + {data2_len}), file has {file_size} bytes"
        )));
    }
    Ok(ContainerHeader {
        magic,
        data1_len,
        data2_len,
    })
}

fn classify_path(source: &str, staged_path: &Path) -> PathHint {
    let normalized = source.replace('\\', "/").to_ascii_lowercase();
    let staged_norm = staged_path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();

    if normalized.contains("/quarantine/entries/")
        || normalized.contains("quarantine/entries/")
        || staged_norm.contains("/quarantine/entries/")
    {
        return PathHint::Entries;
    }
    if normalized.contains("/quarantine/resourcedata/")
        || normalized.contains("quarantine/resourcedata/")
        || staged_norm.contains("/quarantine/resourcedata/")
    {
        return PathHint::ResourceData;
    }

    let basename = extract_basename(source, staged_path);
    if is_guid_basename(&basename) {
        return PathHint::Entries;
    }
    if is_sha1_hex(&basename) {
        return PathHint::ResourceData;
    }

    PathHint::Unknown
}

fn extract_basename(source: &str, staged_path: &Path) -> String {
    let normalized = source.replace('\\', "/");
    normalized
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            staged_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_default()
}

fn is_guid_basename(name: &str) -> bool {
    name.starts_with('{') && name.ends_with('}') && name.len() == 38
}

fn is_sha1_hex(name: &str) -> bool {
    name.len() == 40 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_decrypted_section(
    file: &mut File,
    cipher: &mut Rc4,
    len: usize,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let mut out = Zeroizing::new(vec![0u8; len]);
    let mut offset = 0usize;
    while offset < len {
        check_cancelled(cancelled)?;
        let chunk_len = (len - offset).min(STREAM_CHUNK_BYTES);
        file.read_exact(&mut out[offset..offset + chunk_len])
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    PluginError::Malformed("truncated quarantine section payload".into())
                } else {
                    PluginError::Io(error)
                }
            })?;
        cipher.apply_keystream(&mut out[offset..offset + chunk_len]);
        offset += chunk_len;
        stats.bytes_read += chunk_len as u64;
    }
    Ok(out)
}

fn looks_like_entries_data1(data1: &[u8]) -> bool {
    if data1.len() < ENTRIES_DATA1_MIN_LEN {
        return false;
    }
    let filetime = u64::from_le_bytes(data1[0x20..0x28].try_into().unwrap());
    if !is_reasonable_defender_filetime(filetime) {
        return false;
    }
    let rest = &data1[0x34..];
    let Some(nul) = rest.iter().position(|&b| b == 0) else {
        return false;
    };
    if nul == 0 {
        return false;
    }
    std::str::from_utf8(&rest[..nul])
        .is_ok_and(|s| s.bytes().all(|b| (0x20..=0x7E).contains(&b)))
}

#[allow(clippy::too_many_arguments)]
fn parse_entries_sections(
    input: &InputMessage,
    source: &str,
    header: ContainerHeader,
    data1: &[u8],
    data2: &[u8],
    config: &QuarantineConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn QuarantineSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    check_cancelled(cancelled)?;
    stats.record_kind = Some(RecordKind::Entry);

    if data1.len() < ENTRIES_DATA1_MIN_LEN {
        return Err(PluginError::Malformed(format!(
            "Entries data1 section is too small ({} bytes, minimum {ENTRIES_DATA1_MIN_LEN})",
            data1.len()
        )));
    }

    let detection_guid = format_mixed_endian_guid(data1[0x00..0x10].try_into().unwrap());
    let secondary_id_hex = hex::encode(&data1[0x10..0x20]);
    let detection_filetime = u64::from_le_bytes(data1[0x20..0x28].try_into().unwrap());
    let threat_id = u64::from_le_bytes(data1[0x28..0x30].try_into().unwrap());
    let threat_flags = u32::from_le_bytes(data1[0x30..0x34].try_into().unwrap());

    let timestamp = if detection_filetime == 0 {
        None
    } else {
        match filetime_to_rfc3339(detection_filetime) {
            Some(ts) => Some(ts),
            None => {
                stats.warnings += 1;
                sink.warning(Warning {
                    code: "INVALID_DETECTION_TIMESTAMP".into(),
                    message: format!(
                        "Entries detection_time FILETIME {detection_filetime} is outside valid range"
                    ),
                })?;
                None
            }
        }
    };

    let threat_name_bytes = &data1[0x34..];
    let nul_pos = threat_name_bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| {
            PluginError::Malformed("unterminated threat_name in Entries data1".into())
        })?;
    let threat_name = std::str::from_utf8(&threat_name_bytes[..nul_pos])
        .map_err(|_| PluginError::Malformed("non-UTF-8 threat_name in Entries data1".into()))?
        .to_owned();

    if data2.len() < 4 {
        return Err(PluginError::Malformed(
            "Entries data2 section is smaller than 4-byte entry count".into(),
        ));
    }
    let entry_count = u32::from_le_bytes(data2[0..4].try_into().unwrap()) as usize;
    let table_bytes = entry_count
        .checked_mul(4)
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| PluginError::Malformed("Entries offset table size overflow".into()))?;
    if table_bytes > data2.len() {
        return Err(PluginError::Malformed(format!(
            "Entries offset table ({table_bytes} bytes for {entry_count} entries) exceeds data2 size ({})",
            data2.len()
        )));
    }

    let parse_limit = entry_count.min(config.max_entries_records);
    if entry_count > config.max_entries_records {
        stats.warnings += 1;
        sink.warning(Warning {
            code: "ENTRIES_LIMIT_REACHED".into(),
            message: format!(
                "Entries file declares {entry_count} records; truncating to configured maxEntriesRecords ({})",
                config.max_entries_records
            ),
        })?;
    }

    let mut offsets = Vec::with_capacity(parse_limit);
    for idx in 0..parse_limit {
        let off = u32::from_le_bytes(data2[4 + idx * 4..8 + idx * 4].try_into().unwrap()) as usize;
        if off < table_bytes || off >= data2.len() {
            return Err(PluginError::Malformed(format!(
                "Entries record {idx} offset 0x{off:x} is outside data2 bounds (0x{table_bytes:x}..0x{:x})",
                data2.len()
            )));
        }
        offsets.push(off);
    }

    let mut sorted_offsets = offsets.clone();
    sorted_offsets.sort_unstable();
    sorted_offsets.dedup();

    let mut original_paths = Vec::with_capacity(offsets.len());
    let mut resource_sha1s = Vec::new();
    let mut entry_details = Vec::with_capacity(offsets.len());

    for (idx, &start) in offsets.iter().enumerate() {
        check_cancelled(cancelled)?;
        let end = sorted_offsets
            .iter()
            .copied()
            .find(|&candidate| candidate > start)
            .unwrap_or(data2.len());
        let record_slice = &data2[start..end];
        let parsed = parse_data2_entry(record_slice, idx, stats, sink)?;
        original_paths.push(parsed.original_path.clone());
        if let Some(sha1) = &parsed.resource_sha1
            && !resource_sha1s.contains(sha1)
        {
            resource_sha1s.push(sha1.clone());
        }
        let mut detail = Map::new();
        detail.insert("original_path".into(), json!(parsed.original_path));
        detail.insert("raw_path".into(), json!(parsed.raw_path));
        detail.insert("entry_type".into(), json!(parsed.entry_type));
        detail.insert("sub_entry_count".into(), json!(parsed.entry_count_sub));
        if let Some(sha1) = parsed.resource_sha1 {
            let upper = sha1.to_ascii_uppercase();
            let resource_rel = format!("ResourceData/{}/{}", &upper[..2], upper);
            detail.insert("resource_sha1".into(), json!(sha1));
            detail.insert("resource_data_relative_path".into(), json!(resource_rel));
        }
        entry_details.push(Value::Object(detail));
        stats.entries_parsed += 1;
    }

    let mut attributes = Map::new();
    attributes.insert("record_kind".into(), json!(RecordKind::Entry.as_str()));
    attributes.insert("detection_guid".into(), json!(detection_guid));
    attributes.insert("secondary_id_hex".into(), json!(secondary_id_hex));
    attributes.insert("threat_name".into(), json!(threat_name));
    attributes.insert("threat_id".into(), json!(threat_id));
    attributes.insert("threat_flags".into(), json!(threat_flags));
    attributes.insert("detection_filetime".into(), json!(detection_filetime));
    if let Some(ts) = &timestamp {
        attributes.insert("detection_time_utc".into(), json!(ts));
    }
    attributes.insert("original_paths".into(), json!(original_paths));
    attributes.insert("resource_sha1s".into(), json!(resource_sha1s));
    attributes.insert("entries".into(), json!(entry_details));
    attributes.insert("sample_sha256".into(), Value::Null);
    attributes.insert("sample_size".into(), Value::Null);
    attributes.insert("materialized".into(), json!(false));
    attributes.insert(
        "container_magic".into(),
        json!(format!("0x{:08x}", header.magic)),
    );
    attributes.insert("data1_bytes".into(), json!(header.data1_len));
    attributes.insert("data2_bytes".into(), json!(header.data2_len));

    let artifact = Artifact {
        artifact_type: "windows.defender_quarantine".into(),
        category: "malware".into(),
        timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: RecordKind::Entry.format_name().into(),
            schema_version: "1".into(),
            locator: format!("entries[{}]@0x{:08x}", entry_count, CONTAINER_HEADER_LEN),
            byte_offset: 0,
            byte_length: CONTAINER_HEADER_LEN as u64 + header.data1_len + header.data2_len,
            data_byte_offset: CONTAINER_HEADER_LEN as u64,
            data_byte_length: header.data1_len + header.data2_len,
        },
        sensitivity: "restricted".into(),
    };

    sink.artifact(artifact)?;
    stats.artifacts += 1;
    Ok(())
}

struct ParsedData2Entry {
    raw_path: String,
    original_path: String,
    entry_count_sub: u32,
    entry_type: String,
    resource_sha1: Option<String>,
}

fn parse_data2_entry(
    slice: &[u8],
    index: usize,
    stats: &mut ParseStats,
    sink: &mut dyn QuarantineSink,
) -> Result<ParsedData2Entry, PluginError> {
    let mut utf16_units = Vec::new();
    let mut pos = 0usize;
    let mut found_nul = false;
    while pos + 2 <= slice.len() {
        let unit = u16::from_le_bytes([slice[pos], slice[pos + 1]]);
        pos += 2;
        if unit == 0 {
            found_nul = true;
            break;
        }
        utf16_units.push(unit);
    }
    if !found_nul {
        return Err(PluginError::Malformed(format!(
            "Entries record {index} has unterminated UTF-16LE original_path"
        )));
    }

    let raw_path = match String::from_utf16(&utf16_units) {
        Ok(text) => text,
        Err(_) => {
            stats.warnings += 1;
            sink.warning(Warning {
                code: "LOSSY_UTF16_PATH".into(),
                message: format!(
                    "Entries record {index} original_path contained invalid UTF-16 surrogate units"
                ),
            })?;
            String::from_utf16_lossy(&utf16_units)
        }
    };
    let original_path = strip_windows_extended_prefix(&raw_path);

    let rem = &slice[pos..];
    let (entry_count_sub, type_start_rel) = if rem.len() >= 3 && rem[2].is_ascii_alphabetic() {
        let count = u32::from(u16::from_le_bytes([rem[0], rem[1]]));
        (count, 2usize)
    } else if rem.len() >= 5 && rem[4].is_ascii_alphabetic() {
        let count = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
        (count, 4usize)
    } else {
        return Err(PluginError::Malformed(format!(
            "Entries record {index} is missing valid sub-entry count and type string"
        )));
    };

    pos += type_start_rel;
    let type_rem = &slice[pos..];
    let type_nul = type_rem.iter().position(|&b| b == 0).ok_or_else(|| {
        PluginError::Malformed(format!(
            "Entries record {index} has unterminated entry type string"
        ))
    })?;
    if type_nul == 0 {
        return Err(PluginError::Malformed(format!(
            "Entries record {index} has empty entry type string"
        )));
    }
    let entry_type = std::str::from_utf8(&type_rem[..type_nul])
        .map_err(|_| {
            PluginError::Malformed(format!(
                "Entries record {index} has non-UTF-8 entry type string"
            ))
        })?
        .to_owned();
    pos += type_nul + 1;

    // Pad to 4-byte boundary relative to the start of the entry.
    pos = (pos + 3) & !3;

    let resource_sha1 = if entry_type.eq_ignore_ascii_case("file") && pos < slice.len() {
        extract_entry_resource_sha1(&slice[pos..])
    } else {
        None
    };

    Ok(ParsedData2Entry {
        raw_path,
        original_path,
        entry_count_sub,
        entry_type,
        resource_sha1,
    })
}

fn extract_entry_resource_sha1(meta: &[u8]) -> Option<String> {
    if meta.len() >= 24 {
        // Standard Defender Entries file record: 4-byte metadata tag/length header followed by 20-byte SHA-1.
        let sha1 = &meta[4..24];
        if !sha1.iter().all(|&b| b == 0) {
            return Some(hex::encode(sha1));
        }
    }
    if meta.len() >= 20 {
        let sha1 = &meta[..20];
        if !sha1.iter().all(|&b| b == 0) {
            return Some(hex::encode(sha1));
        }
    }
    None
}

fn strip_windows_extended_prefix(path: &str) -> String {
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = path.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        path.to_owned()
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_resource_data_stream(
    input: &InputMessage,
    source: &str,
    header: ContainerHeader,
    pre_read_sd: Option<&[u8]>,
    file: &mut File,
    cipher: &mut Rc4,
    config: &QuarantineConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn QuarantineSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    check_cancelled(cancelled)?;
    stats.record_kind = Some(RecordKind::ResourceData);

    // Advance RC4 stream across the security descriptor / metadata section (data1) if not already read.
    let mut sd_head = Zeroizing::new(Vec::new());
    if let Some(sd) = pre_read_sd {
        sd_head.extend_from_slice(&sd[..sd.len().min(64)]);
    } else {
        let mut remaining_sd = header.data1_len as usize;
        let mut scratch = Zeroizing::new(vec![0u8; STREAM_CHUNK_BYTES.min(remaining_sd.max(1))]);
        while remaining_sd > 0 {
            check_cancelled(cancelled)?;
            let take = remaining_sd.min(scratch.len());
            file.read_exact(&mut scratch[..take]).map_err(|error| {
                if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    PluginError::Malformed("truncated ResourceData security descriptor section".into())
                } else {
                    PluginError::Io(error)
                }
            })?;
            cipher.apply_keystream(&mut scratch[..take]);
            if sd_head.len() < 64 {
                let need = (64 - sd_head.len()).min(take);
                sd_head.extend_from_slice(&scratch[..need]);
            }
            remaining_sd -= take;
            stats.bytes_read += take as u64;
        }
    }

    let payload_offset = CONTAINER_HEADER_LEN as u64 + header.data1_len;
    let mal_len = header.data2_len;

    // Peek up to 0x38 bytes of payload to detect an optional inner 0x28 or 0x38 metadata block.
    let peek_len = (mal_len as usize).min(0x38);
    let mut prefix = Zeroizing::new(vec![0u8; peek_len]);
    if peek_len > 0 {
        check_cancelled(cancelled)?;
        file.read_exact(&mut prefix).map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                PluginError::Malformed("truncated ResourceData payload prefix".into())
            } else {
                PluginError::Io(error)
            }
        })?;
        cipher.apply_keystream(&mut prefix);
        stats.bytes_read += peek_len as u64;
    }

    let (inner_metadata_len, verified_original_file_size) =
        if let Some((inner_len, orig_size)) = detect_inner_metadata_block(&prefix, mal_len) {
            (inner_len, Some(orig_size))
        } else {
            (0usize, detect_sd_original_file_size(&sd_head, mal_len))
        };

    let sample_offset = payload_offset + inner_metadata_len as u64;
    let sample_size = mal_len - inner_metadata_len as u64;

    let should_materialize = match (config.extract_quarantined_sample, &config.output_directory) {
        (true, Some(_)) => true,
        (true, None) => {
            stats.warnings += 1;
            sink.warning(Warning {
                code: "OUTPUT_DIRECTORY_REQUIRED".into(),
                message: "extractQuarantinedSample is enabled without outputDirectory; emitting metadata and hashes only".into(),
            })?;
            false
        }
        (false, _) => false,
    };

    if should_materialize && sample_size > config.max_derived_bytes {
        return Err(PluginError::ExportFailed(format!(
            "quarantined sample ({sample_size} bytes) exceeds configured maxDerivedBytes ({})",
            config.max_derived_bytes
        )));
    }

    let basename = extract_basename(source, &input.staged_path);
    let resource_sha1 = if is_sha1_hex(&basename) {
        Some(basename.to_ascii_lowercase())
    } else {
        None
    };

    let mut derived_writer = if should_materialize {
        let root = config
            .output_directory
            .as_ref()
            .expect("checked output_directory");
        let filename = match &resource_sha1 {
            Some(sha1) => format!("{sha1}.quarantined"),
            None => {
                let id_hash = hex::encode(Sha256::digest(input.input_id.as_bytes()));
                format!("sample-{}.quarantined", &id_hash[..16])
            }
        };
        let mut dir = PerInputOutputDir::new(root, &input.input_id);
        Some(dir.create_sample_writer(&filename)?)
    } else {
        None
    };

    let mut hasher = Sha256::new();
    let initial_sample = &prefix[inner_metadata_len..];
    if !initial_sample.is_empty() {
        hasher.update(initial_sample);
        if let Some(writer) = derived_writer.as_mut()
            && let Err(error) = writer.write_all(initial_sample)
        {
            writer.abort();
            return Err(error);
        }
    }

    let mut remaining_payload = mal_len - peek_len as u64;
    let mut chunk = Zeroizing::new(vec![0u8; STREAM_CHUNK_BYTES]);
    while remaining_payload > 0 {
        if let Err(error) = check_cancelled(cancelled) {
            if let Some(writer) = derived_writer.as_mut() {
                writer.abort();
            }
            return Err(error);
        }
        let take = (remaining_payload as usize).min(chunk.len());
        if let Err(error) = file.read_exact(&mut chunk[..take]) {
            if let Some(writer) = derived_writer.as_mut() {
                writer.abort();
            }
            return Err(if error.kind() == std::io::ErrorKind::UnexpectedEof {
                PluginError::Malformed("truncated ResourceData payload stream".into())
            } else {
                PluginError::Io(error)
            });
        }
        cipher.apply_keystream(&mut chunk[..take]);
        hasher.update(&chunk[..take]);
        if let Some(writer) = derived_writer.as_mut()
            && let Err(error) = writer.write_all(&chunk[..take])
        {
            writer.abort();
            return Err(error);
        }
        remaining_payload -= take as u64;
        stats.bytes_read += take as u64;
    }

    let sample_sha256 = hex::encode(hasher.finalize());

    let mut derived_relative_path = None;
    if let Some(writer) = derived_writer {
        let (relative_path, full_path, filename) = writer.finish_readonly()?;
        stats.derived_bytes += sample_size;
        stats.derived_files += 1;
        stats.materialized = true;
        derived_relative_path = Some(relative_path.clone());

        sink.derived_file(DerivedFile {
            path: full_path,
            relative_path,
            name: filename,
            relationship: "defender_quarantine_sample",
            mime_type: "application/octet-stream",
            sensitivity: "restricted",
            parent_container: source.to_owned(),
            size: sample_size,
            sha256: sample_sha256.clone(),
            source_offset: sample_offset,
            source_length: sample_size,
        })?;
    }

    let resource_sha1s: Vec<String> = resource_sha1.into_iter().collect();

    let mut attributes = Map::new();
    attributes.insert("record_kind".into(), json!(RecordKind::ResourceData.as_str()));
    attributes.insert("detection_guid".into(), Value::Null);
    attributes.insert("threat_name".into(), Value::Null);
    attributes.insert("threat_id".into(), Value::Null);
    attributes.insert("original_paths".into(), json!(Vec::<String>::new()));
    attributes.insert("resource_sha1s".into(), json!(resource_sha1s));
    attributes.insert("sample_sha256".into(), json!(sample_sha256));
    attributes.insert("sample_size".into(), json!(sample_size));
    if let Some(orig) = verified_original_file_size {
        attributes.insert("original_file_size".into(), json!(orig));
    }
    attributes.insert("inner_metadata_bytes".into(), json!(inner_metadata_len as u64));
    attributes.insert("security_descriptor_bytes".into(), json!(header.data1_len));
    attributes.insert("payload_bytes".into(), json!(mal_len));
    attributes.insert("materialized".into(), json!(should_materialize));
    if let Some(rel) = derived_relative_path {
        attributes.insert("derived_relative_path".into(), json!(rel));
    }
    attributes.insert(
        "container_magic".into(),
        json!(format!("0x{:08x}", header.magic)),
    );

    let artifact = Artifact {
        artifact_type: "windows.defender_quarantine".into(),
        category: "malware".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: RecordKind::ResourceData.format_name().into(),
            schema_version: "1".into(),
            locator: format!("payload@0x{sample_offset:08x}"),
            byte_offset: 0,
            byte_length: CONTAINER_HEADER_LEN as u64 + header.data1_len + mal_len,
            data_byte_offset: sample_offset,
            data_byte_length: sample_size,
        },
        sensitivity: "restricted".into(),
    };

    sink.artifact(artifact)?;
    stats.artifacts += 1;
    Ok(())
}

/// Detects an optional inner `0x28` or `0x38` byte metadata block at the start of a
/// `ResourceData` payload by checking both the inner block length marker and `original_file_size`.
fn detect_inner_metadata_block(prefix: &[u8], mal_len: u64) -> Option<(usize, u64)> {
    if prefix.len() < 0x28 {
        return None;
    }
    let candidate_len = u32::from_le_bytes(prefix[0..4].try_into().unwrap()) as usize;
    if (candidate_len == 0x28 || candidate_len == 0x38)
        && prefix.len() >= candidate_len
        && mal_len >= candidate_len as u64
    {
        let remaining = mal_len - candidate_len as u64;
        let size_at_8 = u64::from_le_bytes(prefix[0x08..0x10].try_into().unwrap());
        let size_at_end =
            u64::from_le_bytes(prefix[candidate_len - 8..candidate_len].try_into().unwrap());
        if size_at_8 == remaining || size_at_end == remaining {
            return Some((candidate_len, remaining));
        }
    }
    None
}

/// Checks whether the `sd` metadata header records `original_file_size == mal_len`.
fn detect_sd_original_file_size(sd_head: &[u8], mal_len: u64) -> Option<u64> {
    if sd_head.len() >= 0x10 {
        let size_at_8 = u64::from_le_bytes(sd_head[0x08..0x10].try_into().unwrap());
        if size_at_8 == mal_len {
            return Some(mal_len);
        }
    }
    if sd_head.len() >= 0x28 {
        let size_at_20 = u64::from_le_bytes(sd_head[0x20..0x28].try_into().unwrap());
        if size_at_20 == mal_len {
            return Some(mal_len);
        }
    }
    None
}

/// Formats a 16-byte Windows mixed-endian GUID into lowercase canonical UUID format.
pub fn format_mixed_endian_guid(bytes: [u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Converts a Windows FILETIME (100-ns intervals since 1601-01-01T00:00:00Z) to RFC 3339 UTC.
pub fn filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if ticks < WINDOWS_TO_UNIX_EPOCH_TICKS {
        return None;
    }
    let unix_ticks = ticks - WINDOWS_TO_UNIX_EPOCH_TICKS;
    let unix_secs = unix_ticks / TICKS_PER_SECOND;
    let subsec_100ns = unix_ticks % TICKS_PER_SECOND;
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return None;
    }
    if subsec_100ns == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        let frac = format!("{subsec_100ns:07}");
        let trimmed = frac.trim_end_matches('0');
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{trimmed}Z"
        ))
    }
}

fn is_reasonable_defender_filetime(ticks: u64) -> bool {
    if ticks < WINDOWS_TO_UNIX_EPOCH_TICKS {
        return false;
    }
    let unix_secs = (ticks - WINDOWS_TO_UNIX_EPOCH_TICKS) / TICKS_PER_SECOND;
    let days = (unix_secs / 86_400) as i64;
    let (year, _, _) = civil_from_days(days);
    (MIN_REASONABLE_FILETIME_YEAR..=MAX_REASONABLE_FILETIME_YEAR).contains(&year)
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

struct PerInputOutputDir {
    root: PathBuf,
    dir_name: String,
    dir_path: PathBuf,
    created: bool,
}

impl PerInputOutputDir {
    fn new(root: &Path, input_id: &str) -> Self {
        let digest = hex::encode(Sha256::digest(input_id.as_bytes()));
        let dir_name = format!("defender-quarantine-{}", &digest[..24]);
        let dir_path = root.join(&dir_name);
        Self {
            root: root.to_path_buf(),
            dir_name,
            dir_path,
            created: false,
        }
    }

    fn ensure_created(&mut self) -> Result<(), PluginError> {
        if self.created {
            return Ok(());
        }
        validate_output_directory(&self.root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&self.dir_path)
                .map_err(|error| {
                    PluginError::ExportFailed(format!(
                        "unable to create per-input output directory: {error}"
                    ))
                })?;
            let meta = fs::symlink_metadata(&self.dir_path).map_err(|error| {
                PluginError::ExportFailed(format!("unable to stat output directory: {error}"))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PluginError::ExportFailed(
                    "per-input output path is not a regular directory".into(),
                ));
            }
            fs::set_permissions(&self.dir_path, fs::Permissions::from_mode(0o700)).map_err(
                |error| {
                    PluginError::ExportFailed(format!(
                        "unable to restrict output directory permissions: {error}"
                    ))
                },
            )?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&self.dir_path).map_err(|error| {
                PluginError::ExportFailed(format!(
                    "unable to create per-input output directory: {error}"
                ))
            })?;
            let meta = fs::symlink_metadata(&self.dir_path).map_err(|error| {
                PluginError::ExportFailed(format!("unable to stat output directory: {error}"))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(PluginError::ExportFailed(
                    "per-input output path is not a regular directory".into(),
                ));
            }
        }
        self.created = true;
        Ok(())
    }

    fn create_sample_writer(&mut self, filename: &str) -> Result<QuarantinedSampleWriter, PluginError> {
        self.ensure_created()?;
        if !filename.ends_with(".quarantined")
            || filename.contains(['/', '\\', '\0'])
            || filename.chars().any(char::is_control)
        {
            return Err(PluginError::ExportFailed(
                "quarantined sample filename is invalid".into(),
            ));
        }
        let target = self.dir_path.join(filename);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Create owner-write-only/read-write while streaming; locked down to 0400 before close.
            options.mode(0o600);
        }
        let file = options.open(&target).map_err(|error| {
            PluginError::ExportFailed(format!("unable to create quarantined sample file: {error}"))
        })?;
        Ok(QuarantinedSampleWriter {
            file: Some(file),
            path: target,
            relative_path: format!("{}/{filename}", self.dir_name),
            filename: filename.to_owned(),
        })
    }
}

struct QuarantinedSampleWriter {
    file: Option<File>,
    path: PathBuf,
    relative_path: String,
    filename: String,
}

impl QuarantinedSampleWriter {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), PluginError> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| PluginError::ExportFailed("sample writer already closed".into()))?;
        file.write_all(bytes).map_err(|error| {
            PluginError::ExportFailed(format!("unable to write quarantined sample: {error}"))
        })
    }

    fn finish_readonly(mut self) -> Result<(String, PathBuf, String), PluginError> {
        let file = self
            .file
            .take()
            .ok_or_else(|| PluginError::ExportFailed("sample writer already closed".into()))?;
        let finalize = (|| -> std::io::Result<()> {
            file.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o400))?;
            }
            #[cfg(not(unix))]
            {
                let mut perms = file.metadata()?.permissions();
                perms.set_readonly(true);
                file.set_permissions(perms)?;
            }
            Ok(())
        })();
        if let Err(error) = finalize {
            drop(file);
            let _ = fs::remove_file(&self.path);
            return Err(PluginError::ExportFailed(format!(
                "unable to finalize read-only quarantined sample: {error}"
            )));
        }
        Ok((self.relative_path, self.path, self.filename))
    }

    fn abort(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}
