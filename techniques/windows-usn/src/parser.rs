use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::{
    model::{
        Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
        Provenance, Warning, source_name,
    },
    time::filetime_to_rfc3339,
};

const ZERO_SCAN_BYTES: usize = 1024 * 1024;
const PROGRESS_INTERVAL_BYTES: u64 = 16 * 1024 * 1024;
const V2_MINIMUM_BYTES: usize = 60;
const V3_MINIMUM_BYTES: usize = 76;

const REASON_FLAGS: &[(u32, &str)] = &[
    (0x0000_0001, "USN_REASON_DATA_OVERWRITE"),
    (0x0000_0002, "USN_REASON_DATA_EXTEND"),
    (0x0000_0004, "USN_REASON_DATA_TRUNCATION"),
    (0x0000_0010, "USN_REASON_NAMED_DATA_OVERWRITE"),
    (0x0000_0020, "USN_REASON_NAMED_DATA_EXTEND"),
    (0x0000_0040, "USN_REASON_NAMED_DATA_TRUNCATION"),
    (0x0000_0100, "USN_REASON_FILE_CREATE"),
    (0x0000_0200, "USN_REASON_FILE_DELETE"),
    (0x0000_0400, "USN_REASON_EA_CHANGE"),
    (0x0000_0800, "USN_REASON_SECURITY_CHANGE"),
    (0x0000_1000, "USN_REASON_RENAME_OLD_NAME"),
    (0x0000_2000, "USN_REASON_RENAME_NEW_NAME"),
    (0x0000_4000, "USN_REASON_INDEXABLE_CHANGE"),
    (0x0000_8000, "USN_REASON_BASIC_INFO_CHANGE"),
    (0x0001_0000, "USN_REASON_HARD_LINK_CHANGE"),
    (0x0002_0000, "USN_REASON_COMPRESSION_CHANGE"),
    (0x0004_0000, "USN_REASON_ENCRYPTION_CHANGE"),
    (0x0008_0000, "USN_REASON_OBJECT_ID_CHANGE"),
    (0x0010_0000, "USN_REASON_REPARSE_POINT_CHANGE"),
    (0x0020_0000, "USN_REASON_STREAM_CHANGE"),
    (0x0040_0000, "USN_REASON_TRANSACTED_CHANGE"),
    (0x0080_0000, "USN_REASON_INTEGRITY_CHANGE"),
    (0x8000_0000, "USN_REASON_CLOSE"),
];

const SOURCE_FLAGS: &[(u32, &str)] = &[
    (0x0000_0001, "USN_SOURCE_DATA_MANAGEMENT"),
    (0x0000_0002, "USN_SOURCE_AUXILIARY_DATA"),
    (0x0000_0004, "USN_SOURCE_REPLICATION_MANAGEMENT"),
    (0x0000_0008, "USN_SOURCE_CLIENT_REPLICATION_MANAGEMENT"),
];

const FILE_ATTRIBUTE_FLAGS: &[(u32, &str)] = &[
    (0x0000_0001, "FILE_ATTRIBUTE_READONLY"),
    (0x0000_0002, "FILE_ATTRIBUTE_HIDDEN"),
    (0x0000_0004, "FILE_ATTRIBUTE_SYSTEM"),
    (0x0000_0010, "FILE_ATTRIBUTE_DIRECTORY"),
    (0x0000_0020, "FILE_ATTRIBUTE_ARCHIVE"),
    (0x0000_0040, "FILE_ATTRIBUTE_DEVICE"),
    (0x0000_0080, "FILE_ATTRIBUTE_NORMAL"),
    (0x0000_0100, "FILE_ATTRIBUTE_TEMPORARY"),
    (0x0000_0200, "FILE_ATTRIBUTE_SPARSE_FILE"),
    (0x0000_0400, "FILE_ATTRIBUTE_REPARSE_POINT"),
    (0x0000_0800, "FILE_ATTRIBUTE_COMPRESSED"),
    (0x0000_1000, "FILE_ATTRIBUTE_OFFLINE"),
    (0x0000_2000, "FILE_ATTRIBUTE_NOT_CONTENT_INDEXED"),
    (0x0000_4000, "FILE_ATTRIBUTE_ENCRYPTED"),
    (0x0000_8000, "FILE_ATTRIBUTE_INTEGRITY_STREAM"),
    (0x0001_0000, "FILE_ATTRIBUTE_VIRTUAL"),
    (0x0002_0000, "FILE_ATTRIBUTE_NO_SCRUB_DATA"),
    (0x0004_0000, "FILE_ATTRIBUTE_RECALL_ON_OPEN_OR_EA"),
    (0x0008_0000, "FILE_ATTRIBUTE_PINNED"),
    (0x0010_0000, "FILE_ATTRIBUTE_UNPINNED"),
    (0x0040_0000, "FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS"),
];

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ByteLocation {
    coordinate_space: &'static str,
    byte_offset: String,
    byte_length: String,
    record_relative_offset: String,
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    let file_length = metadata.len();
    if file_length > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: file_length,
            limit: config.max_input_bytes,
        });
    }

    let file = File::open(&input.staged_path)?;
    let mut reader = BufReader::with_capacity(ZERO_SCAN_BYTES, file);
    let mut stats = ParseStats::default();
    let mut cursor = 0u64;
    let mut record_index = 0u64;
    let mut next_progress = PROGRESS_INTERVAL_BYTES;
    let mut unsupported_versions = BTreeSet::new();
    let mut invalid_timestamp_warning_emitted = false;
    // Keep the validated record envelope's storage across records. Every byte of
    // the reused slice is overwritten by the header or read_exact before parsing.
    let mut record = Vec::new();

    sink.progress(0, Some(file_length), "scanning NTFS USN journal")?;

    while cursor < file_length {
        check_cancelled(&cancelled)?;
        if stats.artifacts >= config.max_records {
            let emitted = stats.artifacts;
            stats.partial = true;
            stats.partial_reason = Some("record_limit".into());
            warn(
                sink,
                &mut stats,
                "USN_RECORD_LIMIT",
                format!(
                    "stopped after {emitted} emitted records at byte offset {cursor}; maxRecords is {}",
                    config.max_records
                ),
            )?;
            break;
        }

        let remaining = file_length - cursor;
        if remaining < 8 {
            let mut tail = vec![0u8; remaining as usize];
            reader.read_exact(&mut tail)?;
            if tail.iter().all(|byte| *byte == 0) {
                stats.zero_padding_bytes += remaining;
                cursor = file_length;
                break;
            }
            stats.bytes_scanned = file_length;
            return stop_on_malformed(
                stats,
                sink,
                cursor,
                format!("non-zero trailing fragment is only {remaining} bytes"),
            );
        }

        let mut header = [0u8; 8];
        reader.read_exact(&mut header)?;
        let record_length = u32::from_le_bytes(header[0..4].try_into().expect("four bytes"));

        if record_length == 0 {
            if header[4..].iter().any(|byte| *byte != 0) {
                stats.bytes_scanned = cursor + 8;
                return stop_on_malformed(
                    stats,
                    sink,
                    cursor,
                    "zero record length is followed by non-zero bytes in the same aligned slot"
                        .into(),
                );
            }
            cursor = skip_zero_padding(&mut reader, cursor, file_length, &cancelled, &mut stats)?;
            stats.bytes_scanned = cursor;
            emit_progress_if_needed(
                sink,
                cursor,
                file_length,
                &mut next_progress,
                "skipping sparse USN journal padding",
            )?;
            continue;
        }

        let record_length_u64 = u64::from(record_length);
        if record_length_u64 % 8 != 0
            || record_length_u64 < V2_MINIMUM_BYTES as u64
            || record_length_u64 > config.max_record_bytes
            || record_length_u64 > remaining
        {
            stats.bytes_scanned = cursor + 8;
            return stop_on_malformed(
                stats,
                sink,
                cursor,
                format!(
                    "record length {record_length} is not an aligned, bounded range within the remaining {remaining} bytes"
                ),
            );
        }

        record.resize(record_length as usize, 0);
        record[..8].copy_from_slice(&header);
        reader.read_exact(&mut record[8..])?;
        stats.records_seen += 1;

        let major = u16::from_le_bytes(record[4..6].try_into().expect("two bytes"));
        let minor = u16::from_le_bytes(record[6..8].try_into().expect("two bytes"));
        if major == 4 || ((major == 2 || major == 3) && minor != 0) {
            stats.unsupported_records += 1;
            if unsupported_versions.insert((major, minor)) {
                warn(
                    sink,
                    &mut stats,
                    "UNSUPPORTED_USN_RECORD_VERSION",
                    format!(
                        "USN record version {major}.{minor} is not parsed; its validated {record_length}-byte envelope was skipped"
                    ),
                )?;
            }
        } else if major != 2 && major != 3 {
            stats.bytes_scanned = cursor + record_length_u64;
            return stop_on_malformed(
                stats,
                sink,
                cursor,
                format!("unrecognized USN record version {major}.{minor}"),
            );
        } else {
            match parse_record(
                input,
                &record,
                cursor,
                record_index,
                config,
                sink,
                &mut stats,
                &mut invalid_timestamp_warning_emitted,
            ) {
                Ok(artifact) => {
                    sink.artifact(artifact)?;
                    stats.record("fs.usn_record");
                }
                Err(error) => {
                    stats.bytes_scanned = cursor + record_length_u64;
                    return stop_on_malformed(stats, sink, cursor, error);
                }
            }
        }

        cursor += record_length_u64;
        record_index += 1;
        stats.bytes_scanned = cursor;
        emit_progress_if_needed(
            sink,
            cursor,
            file_length,
            &mut next_progress,
            "parsing NTFS USN records",
        )?;
    }

    stats.bytes_scanned = cursor;
    sink.progress(cursor, Some(file_length), "NTFS USN journal scan complete")?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_record(
    input: &InputMessage,
    record: &[u8],
    record_offset: u64,
    record_index: u64,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    invalid_timestamp_warning_emitted: &mut bool,
) -> Result<Artifact, String> {
    let record_length = record.len();
    let major = u16_at(record, 4, "major version")?;
    let minor = u16_at(record, 6, "minor version")?;
    let (
        minimum,
        file_reference,
        parent_reference,
        usn_offset,
        timestamp_offset,
        reason_offset,
        source_offset,
        security_offset,
        attributes_offset,
        name_length_offset,
        name_offset_offset,
    ) = match major {
        2 => (
            V2_MINIMUM_BYTES,
            reference_v2(record, 8, record_offset)?,
            reference_v2(record, 16, record_offset)?,
            24usize,
            32usize,
            40usize,
            44usize,
            48usize,
            52usize,
            56usize,
            58usize,
        ),
        3 => (
            V3_MINIMUM_BYTES,
            reference_v3(record, 8, record_offset)?,
            reference_v3(record, 24, record_offset)?,
            40usize,
            48usize,
            56usize,
            60usize,
            64usize,
            68usize,
            72usize,
            74usize,
        ),
        _ => return Err(format!("unsupported record major version {major}")),
    };
    if record_length < minimum {
        return Err(format!(
            "USN_RECORD_V{major} requires at least {minimum} bytes, record has {record_length}"
        ));
    }

    let usn = i64_at(record, usn_offset, "USN")?;
    let usn_unsigned = u64_at(record, usn_offset, "USN")?;
    let timestamp_raw = u64_at(record, timestamp_offset, "timestamp")?;
    let reason = u32_at(record, reason_offset, "reason")?;
    let source_info = u32_at(record, source_offset, "source information")?;
    let security_id = u32_at(record, security_offset, "security identifier")?;
    let file_attributes = u32_at(record, attributes_offset, "file attributes")?;
    let filename_length = usize::from(u16_at(record, name_length_offset, "filename length")?);
    let filename_offset = usize::from(u16_at(record, name_offset_offset, "filename offset")?);

    if filename_length % 2 != 0 {
        return Err(format!(
            "filename length {filename_length} is not valid UTF-16LE"
        ));
    }
    if filename_length as u64 > config.max_filename_bytes {
        return Err(format!(
            "filename is {filename_length} bytes, above maxFilenameBytes {}",
            config.max_filename_bytes
        ));
    }
    if filename_offset < minimum {
        return Err(format!(
            "filename offset {filename_offset} overlaps the USN_RECORD_V{major} header"
        ));
    }
    let filename_end = filename_offset
        .checked_add(filename_length)
        .ok_or_else(|| "filename range overflows".to_owned())?;
    let filename_bytes = record.get(filename_offset..filename_end).ok_or_else(|| {
        format!(
            "filename range {filename_offset}..{filename_end} exceeds {record_length}-byte record"
        )
    })?;
    let filename = decode_utf16_strict(filename_bytes)?;
    if filename.contains('\0') {
        return Err("filename contains an embedded NUL code point".into());
    }

    let timestamp_utc = filetime_to_rfc3339(timestamp_raw);
    if timestamp_raw != 0 && timestamp_utc.is_none() && !*invalid_timestamp_warning_emitted {
        warn(
            sink,
            stats,
            "INVALID_FILETIME",
            format!(
                "USN record at byte offset {record_offset} contains out-of-range FILETIME {timestamp_raw}; raw evidence was retained"
            ),
        )
        .map_err(|error| error.to_string())?;
        *invalid_timestamp_warning_emitted = true;
    }

    let reason_value = bitmask_value(reason, REASON_FLAGS);
    let source_value = bitmask_value(source_info, SOURCE_FLAGS);
    let attributes_value = bitmask_value(file_attributes, FILE_ATTRIBUTE_FLAGS);
    let lifecycle = lifecycle_value(reason);
    let rename = rename_value(reason, &filename, &parent_reference);

    let timestamp_location = byte_location(record_offset, timestamp_offset, 8);
    let mut canonical_timestamp = Map::new();
    canonical_timestamp.insert("raw".into(), Value::String(timestamp_raw.to_string()));
    canonical_timestamp.insert(
        "sourceField".into(),
        Value::String(format!("USN_RECORD_V{major}.TimeStamp")),
    );
    canonical_timestamp.insert("epoch".into(), Value::String("windows-filetime".into()));
    canonical_timestamp.insert("unit".into(), Value::String("100ns".into()));
    canonical_timestamp.insert("precision".into(), Value::String("100ns".into()));
    canonical_timestamp.insert("timezone".into(), Value::String("UTC".into()));
    if let Some(normalized) = timestamp_utc.as_ref() {
        canonical_timestamp.insert("normalizedUtc".into(), Value::String(normalized.clone()));
    }
    canonical_timestamp.insert("provenance".into(), json!(timestamp_location));
    let mut timestamps = Map::new();
    timestamps.insert(
        "journal_recorded".into(),
        Value::Object(canonical_timestamp),
    );

    let mut field_provenance = Map::new();
    field_provenance.insert(
        "recordLength".into(),
        json!(byte_location(record_offset, 0, 4)),
    );
    field_provenance.insert("version".into(), json!(byte_location(record_offset, 4, 4)));
    field_provenance.insert(
        "fileReference".into(),
        json!(byte_location(
            record_offset,
            8,
            if major == 2 { 8 } else { 16 }
        )),
    );
    field_provenance.insert(
        "parentFileReference".into(),
        json!(byte_location(
            record_offset,
            if major == 2 { 16 } else { 24 },
            if major == 2 { 8 } else { 16 }
        )),
    );
    field_provenance.insert(
        "usn".into(),
        json!(byte_location(record_offset, usn_offset, 8)),
    );
    field_provenance.insert("timestamp".into(), json!(timestamp_location));
    field_provenance.insert(
        "reason".into(),
        json!(byte_location(record_offset, reason_offset, 4)),
    );
    field_provenance.insert(
        "sourceInfo".into(),
        json!(byte_location(record_offset, source_offset, 4)),
    );
    field_provenance.insert(
        "securityId".into(),
        json!(byte_location(record_offset, security_offset, 4)),
    );
    field_provenance.insert(
        "fileAttributes".into(),
        json!(byte_location(record_offset, attributes_offset, 4)),
    );
    field_provenance.insert(
        "filename".into(),
        json!(byte_location(
            record_offset,
            filename_offset,
            filename_length
        )),
    );

    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), json!("fs.usn_record"));
    attributes.insert("evidenceKind".into(), json!("ntfs-usn-journal"));
    attributes.insert("platform".into(), json!("windows"));
    attributes.insert("recordVersion".into(), json!({"major":major,"minor":minor}));
    attributes.insert(
        "recordIndex".into(),
        Value::String(record_index.to_string()),
    );
    attributes.insert(
        "recordLength".into(),
        Value::String(record_length.to_string()),
    );
    attributes.insert("usn".into(), Value::String(usn.to_string()));
    attributes.insert(
        "usnRawUnsigned".into(),
        Value::String(usn_unsigned.to_string()),
    );
    attributes.insert("fileReference".into(), file_reference);
    attributes.insert("parentFileReference".into(), parent_reference);
    attributes.insert("filename".into(), Value::String(filename));
    attributes.insert("filenameScope".into(), json!("basename-only"));
    attributes.insert("pathResolved".into(), Value::Bool(false));
    attributes.insert("reason".into(), reason_value);
    attributes.insert("sourceInfo".into(), source_value);
    attributes.insert("securityId".into(), Value::String(security_id.to_string()));
    attributes.insert("fileAttributes".into(), attributes_value);
    attributes.insert("lifecycle".into(), lifecycle);
    if let Some(rename) = rename {
        attributes.insert("rename".into(), rename);
    }
    attributes.insert("timestamps".into(), Value::Object(timestamps));
    attributes.insert(
        "recordProvenance".into(),
        json!({
            "coordinateSpace":"source",
            "byteOffset":record_offset.to_string(),
            "byteLength":record_length.to_string(),
            "recordIndex":record_index.to_string()
        }),
    );
    attributes.insert("fieldProvenance".into(), Value::Object(field_provenance));

    Ok(Artifact {
        artifact_type: "fs.usn_record".into(),
        category: "file-system".into(),
        timestamp: timestamp_utc,
        attributes,
        provenance: Provenance {
            source: source_name(input),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: format!("NTFS USN_RECORD_V{major}"),
            locator: format!(
                "$UsnJrnl:$J record {record_index} at source byte offset {record_offset}"
            ),
            schema_version: "1".into(),
            byte_offset: record_offset,
            byte_length: record_length as u64,
        },
        sensitivity: "internal".into(),
    })
}

fn reference_v2(record: &[u8], offset: usize, record_offset: u64) -> Result<Value, String> {
    let raw = u64_at(record, offset, "file reference")?;
    Ok(json!({
        "kind":"ntfs-file-reference-64",
        "raw":raw.to_string(),
        "rawHex":format!("{raw:016X}"),
        "recordNumber":(raw & 0x0000_FFFF_FFFF_FFFF).to_string(),
        "sequenceNumber":(raw >> 48).to_string(),
        "widthBits":64,
        "provenance":byte_location(record_offset, offset, 8)
    }))
}

fn reference_v3(record: &[u8], offset: usize, record_offset: u64) -> Result<Value, String> {
    let bytes = record
        .get(offset..offset + 16)
        .ok_or_else(|| "128-bit file reference exceeds the record".to_owned())?;
    let low = u64::from_le_bytes(bytes[0..8].try_into().expect("eight bytes"));
    let high = u64::from_le_bytes(bytes[8..16].try_into().expect("eight bytes"));
    Ok(json!({
        "kind":"ntfs-file-id-128",
        "rawLittleEndianHex":hex_bytes(bytes),
        "low64":low.to_string(),
        "high64":high.to_string(),
        "widthBits":128,
        "provenance":byte_location(record_offset, offset, 16)
    }))
}

fn bitmask_value(raw: u32, definitions: &[(u32, &str)]) -> Value {
    let mut known_mask = 0u32;
    let flags: Vec<Value> = definitions
        .iter()
        .filter_map(|(mask, name)| {
            known_mask |= mask;
            (raw & mask != 0).then(|| Value::String((*name).to_owned()))
        })
        .collect();
    let unknown = raw & !known_mask;
    json!({
        "raw":raw.to_string(),
        "rawHex":format!("0x{raw:08X}"),
        "flags":flags,
        "unknownMask":unknown.to_string(),
        "unknownMaskHex":format!("0x{unknown:08X}")
    })
}

fn lifecycle_value(reason: u32) -> Value {
    let content_mask =
        0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0010 | 0x0000_0020 | 0x0000_0040;
    let metadata_mask = 0x0000_0400
        | 0x0000_0800
        | 0x0000_4000
        | 0x0000_8000
        | 0x0001_0000
        | 0x0002_0000
        | 0x0004_0000
        | 0x0008_0000
        | 0x0010_0000
        | 0x0020_0000
        | 0x0040_0000
        | 0x0080_0000;
    json!({
        "fileCreateReasonPresent":reason & 0x0000_0100 != 0,
        "fileDeleteReasonPresent":reason & 0x0000_0200 != 0,
        "renameReasonPresent":reason & 0x0000_3000 != 0,
        "contentChangeReasonPresent":reason & content_mask != 0,
        "metadataChangeReasonPresent":reason & metadata_mask != 0,
        "closeReasonPresent":reason & 0x8000_0000 != 0,
        "basis":"USN reason bitmask only; not current file state",
        "pathResolved":false
    })
}

fn rename_value(reason: u32, filename: &str, parent_reference: &Value) -> Option<Value> {
    let mut roles = Vec::new();
    if reason & 0x0000_1000 != 0 {
        roles.push("old-name");
    }
    if reason & 0x0000_2000 != 0 {
        roles.push("new-name");
    }
    if roles.is_empty() {
        return None;
    }
    let role = (roles.len() == 1).then_some(roles[0]);
    Some(json!({
        "role":role,
        "roles":roles,
        "name":filename,
        "parentFileReference":parent_reference,
        "paired":false,
        "pairingStatus":"not-attempted",
        "pathResolved":false
    }))
}

fn skip_zero_padding(
    reader: &mut BufReader<File>,
    start: u64,
    file_length: u64,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
) -> Result<u64, PluginError> {
    let mut cursor = start + 8;
    let mut buffer = vec![0u8; ZERO_SCAN_BYTES];
    while cursor < file_length {
        check_cancelled(cancelled)?;
        let length = usize::try_from((file_length - cursor).min(ZERO_SCAN_BYTES as u64))
            .expect("bounded scan length");
        reader.read_exact(&mut buffer[..length])?;
        if let Some(first_nonzero) = buffer[..length].iter().position(|byte| *byte != 0) {
            let candidate_relative = first_nonzero & !7usize;
            let candidate = cursor + candidate_relative as u64;
            reader.seek(SeekFrom::Start(candidate))?;
            stats.zero_padding_bytes += candidate - start;
            return Ok(candidate);
        }
        cursor += length as u64;
    }
    stats.zero_padding_bytes += file_length - start;
    Ok(file_length)
}

fn stop_on_malformed(
    mut stats: ParseStats,
    sink: &mut dyn ArtifactSink,
    offset: u64,
    detail: String,
) -> Result<ParseStats, PluginError> {
    stats.malformed_records += 1;
    stats.partial = stats.artifacts > 0;
    stats.partial_reason = Some("malformed_record".into());
    warn(
        sink,
        &mut stats,
        "MALFORMED_USN_RECORD",
        format!(
            "stopped at source byte offset {offset}: {detail}; no resynchronization into possible slack was attempted"
        ),
    )?;
    if stats.artifacts == 0 {
        Err(PluginError::Malformed(format!(
            "record at byte offset {offset}: {detail}"
        )))
    } else {
        Ok(stats)
    }
}

fn emit_progress_if_needed(
    sink: &mut dyn ArtifactSink,
    completed: u64,
    total: u64,
    next: &mut u64,
    message: &str,
) -> Result<(), PluginError> {
    if completed >= *next {
        sink.progress(completed, Some(total), message)?;
        *next = completed.saturating_add(PROGRESS_INTERVAL_BYTES);
    }
    Ok(())
}

fn byte_location(record_offset: u64, relative_offset: usize, length: usize) -> ByteLocation {
    ByteLocation {
        coordinate_space: "source",
        byte_offset: (record_offset + relative_offset as u64).to_string(),
        byte_length: length.to_string(),
        record_relative_offset: relative_offset.to_string(),
    }
}

fn decode_utf16_strict(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() % 2 != 0 {
        return Err("UTF-16LE byte length is odd".into());
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16(&units).map_err(|error| format!("filename is invalid UTF-16LE: {error}"))
}

fn checked_range<'a>(
    data: &'a [u8],
    offset: usize,
    length: usize,
    label: &str,
) -> Result<&'a [u8], String> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| format!("{label} byte range overflows"))?;
    data.get(offset..end)
        .ok_or_else(|| format!("{label} range {offset}..{end} exceeds {} bytes", data.len()))
}

fn u16_at(data: &[u8], offset: usize, label: &str) -> Result<u16, String> {
    let bytes = checked_range(data, offset, 2, label)?;
    Ok(u16::from_le_bytes(
        bytes.try_into().expect("two-byte range"),
    ))
}

fn u32_at(data: &[u8], offset: usize, label: &str) -> Result<u32, String> {
    let bytes = checked_range(data, offset, 4, label)?;
    Ok(u32::from_le_bytes(
        bytes.try_into().expect("four-byte range"),
    ))
}

fn u64_at(data: &[u8], offset: usize, label: &str) -> Result<u64, String> {
    let bytes = checked_range(data, offset, 8, label)?;
    Ok(u64::from_le_bytes(
        bytes.try_into().expect("eight-byte range"),
    ))
}

fn i64_at(data: &[u8], offset: usize, label: &str) -> Result<i64, String> {
    let bytes = checked_range(data, offset, 8, label)?;
    Ok(i64::from_le_bytes(
        bytes.try_into().expect("eight-byte range"),
    ))
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn warn(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: impl Into<String>,
    message: impl Into<String>,
) -> Result<(), PluginError> {
    stats.warnings += 1;
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
    })
}
