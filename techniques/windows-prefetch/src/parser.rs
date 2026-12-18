use std::{
    fs::File,
    io::Read,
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

const SUPPORTED_VERSIONS: &[u32] = &[17, 23, 26, 30, 31];
const SCCA_HEADER_SIZE: usize = 84;
const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;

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
    byte_offset: u64,
    byte_length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_byte_length: Option<u64>,
}

#[derive(Debug, Clone)]
struct CoordinateContext {
    compressed: bool,
    physical_payload_offset: u64,
    physical_payload_length: u64,
}

impl CoordinateContext {
    fn location(&self, offset: usize, length: usize) -> ByteLocation {
        if self.compressed {
            ByteLocation {
                coordinate_space: "decompressedPrefetch",
                byte_offset: offset as u64,
                byte_length: length as u64,
                container_byte_offset: Some(self.physical_payload_offset),
                container_byte_length: Some(self.physical_payload_length),
            }
        } else {
            ByteLocation {
                coordinate_space: "source",
                byte_offset: offset as u64,
                byte_length: length as u64,
                container_byte_offset: None,
                container_byte_length: None,
            }
        }
    }
}

struct DecodedPrefetch {
    bytes: Vec<u8>,
    coordinates: CoordinateContext,
    compression: Value,
}

#[derive(Debug)]
struct ParsedPrefetch {
    version: u32,
    executable_name: String,
    executable_path: Option<String>,
    prefetch_hash: u32,
    declared_file_size: u32,
    run_count: u32,
    last_run_times: Vec<Value>,
    timestamps: Map<String, Value>,
    referenced_files: Vec<Value>,
    volumes: Vec<Value>,
    field_provenance: Map<String, Value>,
    most_recent_timestamp: Option<String>,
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
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }

    let mut file = File::open(&input.staged_path)?;
    let mut bytes = Vec::with_capacity(metadata.len().min(1024 * 1024) as usize);
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancelled(&cancelled)?;
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        let next_size =
            (bytes.len() as u64)
                .checked_add(read as u64)
                .ok_or(PluginError::InputTooLarge {
                    actual: u64::MAX,
                    limit: config.max_input_bytes,
                })?;
        if next_size > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: next_size,
                limit: config.max_input_bytes,
            });
        }
        bytes.extend_from_slice(&chunk[..read]);
    }

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        records_seen: 1,
        ..ParseStats::default()
    };
    sink.progress(0, Some(bytes.len() as u64), "reading Windows Prefetch")?;
    let decoded = decode_container(bytes, config, &cancelled, sink, &mut stats)?;
    check_cancelled(&cancelled)?;
    let parsed = parse_scca(
        &decoded.bytes,
        &decoded.coordinates,
        config,
        &cancelled,
        sink,
        &mut stats,
    )?;

    let semantic_program = parsed
        .executable_path
        .as_ref()
        .unwrap_or(&parsed.executable_name)
        .clone();
    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), json!("os.program_execution"));
    attributes.insert("evidence_kind".into(), json!("prefetch"));
    attributes.insert("program".into(), json!(semantic_program));
    attributes.insert("platform".into(), json!("windows"));
    attributes.insert("run_count".into(), json!(parsed.run_count));
    attributes.insert("formatVersion".into(), json!(parsed.version));
    attributes.insert("executableName".into(), json!(parsed.executable_name));
    if let Some(path) = parsed.executable_path {
        attributes.insert("executablePath".into(), json!(path));
        attributes.insert(
            "executablePathBasis".into(),
            json!("matching referenced filename string"),
        );
    }
    attributes.insert(
        "prefetchHash".into(),
        json!(format!("{:08X}", parsed.prefetch_hash)),
    );
    attributes.insert("prefetchHashRaw".into(), json!(parsed.prefetch_hash));
    attributes.insert("declaredFileSize".into(), json!(parsed.declared_file_size));
    attributes.insert("runCount".into(), json!(parsed.run_count));
    attributes.insert("lastRunTimes".into(), Value::Array(parsed.last_run_times));
    attributes.insert("timestamps".into(), Value::Object(parsed.timestamps));
    attributes.insert("volumes".into(), Value::Array(parsed.volumes));
    attributes.insert(
        "referencedFiles".into(),
        Value::Array(parsed.referenced_files),
    );
    attributes.insert("compression".into(), decoded.compression);
    attributes.insert(
        "fieldProvenance".into(),
        Value::Object(parsed.field_provenance),
    );

    let artifact = Artifact {
        artifact_type: "os.prefetch_execution".into(),
        category: "operating-system".into(),
        timestamp: parsed.most_recent_timestamp,
        attributes,
        provenance: Provenance {
            source: source_name(input),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: if decoded.coordinates.compressed {
                "Windows Prefetch (MAM/Xpress-Huffman)".into()
            } else {
                "Windows Prefetch".into()
            },
            locator: if decoded.coordinates.compressed {
                "MAM container -> decompressed SCCA payload".into()
            } else {
                "SCCA payload".into()
            },
            schema_version: "1".into(),
            byte_offset: 0,
            byte_length: stats.bytes_read,
        },
        sensitivity: "internal".into(),
    };

    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, &artifact)?;
    if counter.0 as u64 > MAX_OUTPUT_BYTES {
        return Err(PluginError::OutputLimit(MAX_OUTPUT_BYTES));
    }
    sink.artifact(artifact)?;
    stats.record("os.prefetch_execution");
    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "Windows Prefetch parsed",
    )?;
    Ok(stats)
}

fn decode_container(
    bytes: Vec<u8>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<DecodedPrefetch, PluginError> {
    if bytes.len() < 3 || &bytes[..3] != b"MAM" {
        return Ok(DecodedPrefetch {
            bytes,
            coordinates: CoordinateContext {
                compressed: false,
                physical_payload_offset: 0,
                physical_payload_length: 0,
            },
            compression: json!({"kind":"none"}),
        });
    }
    if bytes.len() < 8 {
        warn(
            sink,
            stats,
            "TRUNCATED_MAM_HEADER",
            "MAM-prefixed input is shorter than the 8-byte container header",
        )?;
        return Err(PluginError::Malformed("truncated MAM header".into()));
    }

    let flags = bytes[3];
    let algorithm = flags & 0x0f;
    let has_crc = flags >> 4 != 0;
    let decompressed_size = u32_at(&bytes, 4, "MAM decompressed size")? as u64;
    if decompressed_size > config.max_decompressed_bytes {
        warn(
            sink,
            stats,
            "MAM_OUTPUT_LIMIT",
            format!(
                "MAM declares {decompressed_size} decompressed bytes, above the configured limit {}",
                config.max_decompressed_bytes
            ),
        )?;
        return Err(PluginError::DecompressedTooLarge {
            actual: decompressed_size,
            limit: config.max_decompressed_bytes,
        });
    }
    if algorithm != 4 {
        warn(
            sink,
            stats,
            "UNSUPPORTED_MAM_COMPRESSION",
            format!(
                "MAM compression algorithm {algorithm} is not Xpress-Huffman (4); input was not parsed"
            ),
        )?;
        return Err(PluginError::UnsupportedFormat(format!(
            "MAM compression algorithm {algorithm}"
        )));
    }

    let payload_offset = if has_crc { 12usize } else { 8usize };
    if bytes.len() < payload_offset {
        warn(
            sink,
            stats,
            "TRUNCATED_MAM_HEADER",
            "MAM CRC flag is set but the checksum field is absent",
        )?;
        return Err(PluginError::Malformed("truncated MAM CRC header".into()));
    }

    let checksum = if has_crc {
        let expected = u32_at(&bytes, 8, "MAM CRC-32")?;
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&bytes[..8]);
        hasher.update(&[0, 0, 0, 0]);
        hasher.update(&bytes[12..]);
        let actual = hasher.finalize();
        if actual != expected {
            warn(
                sink,
                stats,
                "MAM_CRC_MISMATCH",
                format!(
                    "MAM CRC-32 mismatch: stored {expected:08X}, calculated {actual:08X}; input was not decompressed"
                ),
            )?;
            return Err(PluginError::Malformed("MAM CRC-32 mismatch".into()));
        }
        Some(format!("{expected:08X}"))
    } else {
        None
    };

    check_cancelled(cancelled)?;
    let payload = &bytes[payload_offset..];
    let decoded = xpress_huffman::decompress(payload, decompressed_size as usize)
        .map_err(|error| PluginError::Compression(error.to_string()));
    let decoded = match decoded {
        Ok(decoded) => decoded,
        Err(error) => {
            warn(
                sink,
                stats,
                "MAM_DECOMPRESSION_FAILED",
                format!("Xpress-Huffman decompression failed closed: {error}"),
            )?;
            return Err(error);
        }
    };
    check_cancelled(cancelled)?;
    if decoded.len() as u64 != decompressed_size {
        warn(
            sink,
            stats,
            "MAM_SIZE_MISMATCH",
            format!(
                "MAM produced {} bytes, not the declared {decompressed_size}; truncated output was rejected",
                decoded.len()
            ),
        )?;
        return Err(PluginError::Compression(format!(
            "decompressed size mismatch ({} != {decompressed_size})",
            decoded.len()
        )));
    }

    Ok(DecodedPrefetch {
        bytes: decoded,
        coordinates: CoordinateContext {
            compressed: true,
            physical_payload_offset: payload_offset as u64,
            physical_payload_length: payload.len() as u64,
        },
        compression: json!({
            "kind":"MAM",
            "algorithm":"Xpress-Huffman",
            "algorithmId":algorithm,
            "declaredDecompressedSize":decompressed_size,
            "crc32":checksum,
            "headerProvenance":{
                "coordinateSpace":"source",
                "byteOffset":0,
                "byteLength":payload_offset
            },
            "payloadProvenance":{
                "coordinateSpace":"source",
                "byteOffset":payload_offset,
                "byteLength":payload.len()
            }
        }),
    })
}

fn parse_scca(
    input: &[u8],
    coordinates: &CoordinateContext,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<ParsedPrefetch, PluginError> {
    if input.len() < SCCA_HEADER_SIZE {
        return Err(PluginError::Malformed(format!(
            "SCCA payload is {} bytes; at least {SCCA_HEADER_SIZE} are required",
            input.len()
        )));
    }
    let version = u32_at(input, 0, "format version")?;
    if &input[4..8] != b"SCCA" {
        return Err(PluginError::UnsupportedInput(
            "missing SCCA Prefetch signature".into(),
        ));
    }
    if !SUPPORTED_VERSIONS.contains(&version) {
        warn(
            sink,
            stats,
            "UNSUPPORTED_PREFETCH_VERSION",
            format!("Prefetch format version {version} is not supported"),
        )?;
        return Err(PluginError::UnsupportedFormat(format!("version {version}")));
    }

    let declared_file_size = u32_at(input, 12, "declared file size")?;
    if declared_file_size < SCCA_HEADER_SIZE as u32 {
        return Err(PluginError::Malformed(format!(
            "declared file size {declared_file_size} is smaller than the SCCA header"
        )));
    }
    if declared_file_size as usize > input.len() {
        return Err(PluginError::Malformed(format!(
            "declared file size {declared_file_size} exceeds available {} bytes",
            input.len()
        )));
    }
    if declared_file_size as usize != input.len() {
        warn(
            sink,
            stats,
            "PREFETCH_TRAILING_BYTES",
            format!(
                "Prefetch declares {declared_file_size} bytes but the decoded input contains {}; trailing bytes were ignored",
                input.len()
            ),
        )?;
    }
    let data = &input[..declared_file_size as usize];
    let executable_name = decode_utf16_fixed(&data[16..76]);
    if executable_name.is_empty() {
        return Err(PluginError::Malformed(
            "header executable name is empty".into(),
        ));
    }
    let prefetch_hash = u32_at(data, 76, "Prefetch hash")?;

    let info = SCCA_HEADER_SIZE;
    let metrics_offset = u32_at(data, info, "metrics offset")? as usize;
    let metrics_count = u32_at(data, info + 4, "metrics count")? as usize;
    let filename_strings_offset = u32_at(data, info + 16, "filename strings offset")? as usize;
    let filename_strings_size = u32_at(data, info + 20, "filename strings size")? as usize;
    let volume_information_offset = u32_at(data, info + 24, "volume information offset")? as usize;
    let volume_count = u32_at(data, info + 28, "volume count")? as usize;
    let volume_information_size = u32_at(data, info + 32, "volume information size")? as usize;

    if metrics_offset < SCCA_HEADER_SIZE || metrics_offset > data.len() {
        return Err(PluginError::Malformed(format!(
            "metrics offset {metrics_offset} is outside the Prefetch payload"
        )));
    }
    let minimum_metric_bytes = match version {
        17 => metrics_count.checked_mul(20),
        _ => metrics_count.checked_mul(32),
    }
    .ok_or_else(|| PluginError::Malformed("metrics count overflows byte range".into()))?;
    checked_range(data, metrics_offset, minimum_metric_bytes, "metrics array")?;

    let run_count_offset = match version {
        17 => info + 60,
        23 => info + 68,
        26 => info + 124,
        30 | 31 if metrics_offset == 304 => info + 124,
        30 | 31 => info + 116,
        _ => unreachable!(),
    };
    let run_count = u32_at(data, run_count_offset, "run count")?;

    let time_offsets: Vec<usize> = match version {
        17 => vec![info + 36],
        23 => vec![info + 44],
        26 | 30 | 31 => (0..8).map(|slot| info + 44 + slot * 8).collect(),
        _ => unreachable!(),
    };
    let mut last_run_times = Vec::with_capacity(time_offsets.len());
    let mut timestamps = Map::new();
    let mut most_recent_timestamp: Option<String> = None;
    for (slot, offset) in time_offsets.into_iter().enumerate() {
        let raw = u64_at(data, offset, "last run time")?;
        let utc = filetime_to_rfc3339(raw);
        if let Some(candidate) = utc.as_ref() {
            if most_recent_timestamp
                .as_ref()
                .is_none_or(|current| candidate > current)
            {
                most_recent_timestamp = Some(candidate.clone());
            }
        } else if raw != 0 {
            warn(
                sink,
                stats,
                "INVALID_FILETIME",
                format!("last-run slot {slot} contains out-of-range FILETIME {raw}"),
            )?;
        }
        let timestamp_provenance = coordinates.location(offset, 8);
        let mut canonical = Map::new();
        canonical.insert("raw".into(), Value::String(raw.to_string()));
        canonical.insert(
            "sourceField".into(),
            Value::String(format!("file_information.last_run_times[{slot}]")),
        );
        canonical.insert("epoch".into(), Value::String("windows-filetime".into()));
        canonical.insert("unit".into(), Value::String("100ns".into()));
        canonical.insert("precision".into(), Value::String("100ns".into()));
        canonical.insert("timezone".into(), Value::String("UTC".into()));
        if let Some(normalized) = utc.as_ref() {
            canonical.insert("normalizedUtc".into(), Value::String(normalized.clone()));
        }
        canonical.insert("provenance".into(), json!(timestamp_provenance.clone()));
        timestamps.insert(format!("last_run_{slot}"), Value::Object(canonical));
        last_run_times.push(json!({
            "slot":slot,
            "rawFiletime":raw.to_string(),
            "rawHex":format!("{raw:016X}"),
            "utc":utc,
            "provenance":timestamp_provenance
        }));
    }

    checked_range(
        data,
        filename_strings_offset,
        filename_strings_size,
        "filename strings section",
    )?;
    if filename_strings_size % 2 != 0 {
        return Err(PluginError::Malformed(
            "filename strings section has odd byte length".into(),
        ));
    }
    let referenced_files = parse_utf16_string_table(
        data,
        filename_strings_offset,
        filename_strings_size,
        config.max_referenced_paths,
        config.max_string_bytes,
        coordinates,
        cancelled,
    )?;

    if volume_count > config.max_volumes {
        return Err(PluginError::Malformed(format!(
            "volume count {volume_count} exceeds configured limit {}",
            config.max_volumes
        )));
    }
    checked_range(
        data,
        volume_information_offset,
        volume_information_size,
        "volume information section",
    )?;
    let volume_record_size = match version {
        17 => 40,
        23 | 26 => 104,
        30 | 31 => 96,
        _ => unreachable!(),
    };
    let records_size = volume_count
        .checked_mul(volume_record_size)
        .ok_or_else(|| PluginError::Malformed("volume record count overflows byte range".into()))?;
    if records_size > volume_information_size {
        return Err(PluginError::Malformed(format!(
            "{volume_count} volume records require {records_size} bytes, section has {volume_information_size}"
        )));
    }

    let volume_section_end = volume_information_offset
        .checked_add(volume_information_size)
        .ok_or_else(|| PluginError::Malformed("volume section end overflows".into()))?;
    let mut directory_strings_seen = 0usize;
    let mut volumes = Vec::with_capacity(volume_count);
    for index in 0..volume_count {
        check_cancelled(cancelled)?;
        let record_offset = volume_information_offset + index * volume_record_size;
        let relative_device_offset =
            u32_at(data, record_offset, "volume device path offset")? as usize;
        let device_characters =
            u32_at(data, record_offset + 4, "volume device path characters")? as usize;
        let creation_raw = u64_at(data, record_offset + 8, "volume creation time")?;
        let serial = u32_at(data, record_offset + 16, "volume serial number")?;
        let file_references_offset =
            u32_at(data, record_offset + 20, "file references offset")? as usize;
        let file_references_size =
            u32_at(data, record_offset + 24, "file references size")? as usize;
        let relative_directory_offset =
            u32_at(data, record_offset + 28, "directory strings offset")? as usize;
        let directory_count = u32_at(data, record_offset + 32, "directory strings count")? as usize;

        let device_bytes = device_characters
            .checked_mul(2)
            .ok_or_else(|| PluginError::Malformed("device path length overflow".into()))?;
        let device_offset = volume_information_offset
            .checked_add(relative_device_offset)
            .ok_or_else(|| PluginError::Malformed("device path offset overflow".into()))?;
        let device_slice = checked_subrange(
            data,
            device_offset,
            device_bytes,
            volume_information_offset,
            volume_section_end,
            "volume device path",
        )?;
        if device_bytes > config.max_string_bytes {
            return Err(PluginError::Malformed(format!(
                "volume device path is {device_bytes} bytes, above configured string limit {}",
                config.max_string_bytes
            )));
        }
        let device_path = decode_utf16_fixed(device_slice);

        if file_references_size > 0 {
            let absolute = volume_information_offset
                .checked_add(file_references_offset)
                .ok_or_else(|| PluginError::Malformed("file references offset overflow".into()))?;
            checked_subrange(
                data,
                absolute,
                file_references_size,
                volume_information_offset,
                volume_section_end,
                "volume file references",
            )?;
        }

        directory_strings_seen = directory_strings_seen
            .checked_add(directory_count)
            .ok_or_else(|| PluginError::Malformed("directory string count overflow".into()))?;
        if directory_strings_seen > config.max_directory_strings {
            return Err(PluginError::Malformed(format!(
                "directory string count exceeds configured limit {}",
                config.max_directory_strings
            )));
        }
        let directory_offset = volume_information_offset
            .checked_add(relative_directory_offset)
            .ok_or_else(|| PluginError::Malformed("directory strings offset overflow".into()))?;
        if directory_offset > volume_section_end {
            return Err(PluginError::Malformed(format!(
                "volume {index} directory strings offset is outside the volume section"
            )));
        }
        let directories = parse_directory_strings(
            data,
            directory_offset,
            directory_count,
            config.max_string_bytes,
            volume_section_end,
            coordinates,
            cancelled,
        )?;
        let creation_utc = filetime_to_rfc3339(creation_raw);
        if creation_raw != 0 && creation_utc.is_none() {
            warn(
                sink,
                stats,
                "INVALID_FILETIME",
                format!("volume {index} contains out-of-range creation FILETIME {creation_raw}"),
            )?;
        }
        let mut canonical_creation = Map::new();
        canonical_creation.insert("raw".into(), Value::String(creation_raw.to_string()));
        canonical_creation.insert(
            "sourceField".into(),
            Value::String(format!("volumes[{index}].creation_time")),
        );
        canonical_creation.insert("epoch".into(), Value::String("windows-filetime".into()));
        canonical_creation.insert("unit".into(), Value::String("100ns".into()));
        canonical_creation.insert("precision".into(), Value::String("100ns".into()));
        canonical_creation.insert("timezone".into(), Value::String("UTC".into()));
        if let Some(normalized) = creation_utc.as_ref() {
            canonical_creation.insert("normalizedUtc".into(), Value::String(normalized.clone()));
        }
        canonical_creation.insert(
            "provenance".into(),
            json!(coordinates.location(record_offset + 8, 8)),
        );
        timestamps.insert(
            format!("volume_{index}_creation"),
            Value::Object(canonical_creation),
        );
        volumes.push(json!({
            "index":index,
            "devicePath":device_path,
            "creationTime":{
                "rawFiletime":creation_raw.to_string(),
                "rawHex":format!("{creation_raw:016X}"),
                "utc":creation_utc,
                "provenance":coordinates.location(record_offset + 8, 8)
            },
            "serialNumber":format!("{serial:08X}"),
            "serialNumberRaw":serial,
            "directoryStrings":directories,
            "fileReferences":{
                "relativeOffset":file_references_offset,
                "byteLength":file_references_size
            },
            "provenance":coordinates.location(record_offset, volume_record_size),
            "devicePathProvenance":coordinates.location(device_offset, device_bytes),
            "serialNumberProvenance":coordinates.location(record_offset + 16, 4)
        }));
    }

    let executable_path = referenced_files.iter().find_map(|entry| {
        let path = entry.get("path")?.as_str()?;
        let basename = path.rsplit(['\\', '/']).next().unwrap_or(path);
        if basename.eq_ignore_ascii_case(&executable_name) && path != executable_name {
            Some(path.to_owned())
        } else {
            None
        }
    });

    let mut field_provenance = Map::new();
    field_provenance.insert("formatVersion".into(), json!(coordinates.location(0, 4)));
    field_provenance.insert("signature".into(), json!(coordinates.location(4, 4)));
    field_provenance.insert(
        "declaredFileSize".into(),
        json!(coordinates.location(12, 4)),
    );
    field_provenance.insert("executableName".into(), json!(coordinates.location(16, 60)));
    field_provenance.insert("prefetchHash".into(), json!(coordinates.location(76, 4)));
    field_provenance.insert(
        "runCount".into(),
        json!(coordinates.location(run_count_offset, 4)),
    );
    field_provenance.insert(
        "filenameStringsSection".into(),
        json!(coordinates.location(filename_strings_offset, filename_strings_size)),
    );
    field_provenance.insert(
        "volumeInformationSection".into(),
        json!(coordinates.location(volume_information_offset, volume_information_size)),
    );

    Ok(ParsedPrefetch {
        version,
        executable_name,
        executable_path,
        prefetch_hash,
        declared_file_size,
        run_count,
        last_run_times,
        timestamps,
        referenced_files,
        volumes,
        field_provenance,
        most_recent_timestamp,
    })
}

fn parse_utf16_string_table(
    data: &[u8],
    offset: usize,
    size: usize,
    max_strings: usize,
    max_string_bytes: usize,
    coordinates: &CoordinateContext,
    cancelled: &AtomicBool,
) -> Result<Vec<Value>, PluginError> {
    let end = offset + size;
    let mut cursor = offset;
    let mut values = Vec::new();
    while cursor < end {
        check_cancelled(cancelled)?;
        while cursor + 1 < end && data[cursor] == 0 && data[cursor + 1] == 0 {
            cursor += 2;
        }
        if cursor >= end {
            break;
        }
        let start = cursor;
        let mut terminated = false;
        while cursor + 1 < end {
            if data[cursor] == 0 && data[cursor + 1] == 0 {
                terminated = true;
                break;
            }
            cursor += 2;
        }
        let string_end = cursor.min(end);
        let string_bytes = string_end.saturating_sub(start);
        if string_bytes > max_string_bytes {
            return Err(PluginError::Malformed(format!(
                "referenced path is {string_bytes} bytes, above configured string limit {max_string_bytes}"
            )));
        }
        if !terminated {
            return Err(PluginError::Malformed(
                "filename strings section ends with an unterminated UTF-16 string".into(),
            ));
        }
        let path = decode_utf16_fixed(&data[start..string_end]);
        let encoded_length = string_bytes + 2;
        if !path.is_empty() {
            if values.len() >= max_strings {
                return Err(PluginError::Malformed(format!(
                    "referenced path count exceeds configured limit {max_strings}"
                )));
            }
            values.push(json!({
                "path":path,
                "provenance":coordinates.location(start, encoded_length)
            }));
        }
        cursor = if terminated { cursor + 2 } else { end };
    }
    Ok(values)
}

fn parse_directory_strings(
    data: &[u8],
    mut cursor: usize,
    count: usize,
    max_string_bytes: usize,
    section_end: usize,
    coordinates: &CoordinateContext,
    cancelled: &AtomicBool,
) -> Result<Vec<Value>, PluginError> {
    let mut values = Vec::with_capacity(count);
    for index in 0..count {
        check_cancelled(cancelled)?;
        let count_bytes = checked_subrange(
            data,
            cursor,
            2,
            cursor,
            section_end,
            "directory string character count",
        )?;
        let characters = u16::from_le_bytes([count_bytes[0], count_bytes[1]]) as usize;
        let string_bytes = characters
            .checked_mul(2)
            .ok_or_else(|| PluginError::Malformed("directory string length overflow".into()))?;
        if string_bytes > max_string_bytes {
            return Err(PluginError::Malformed(format!(
                "directory string {index} is {string_bytes} bytes, above configured string limit {max_string_bytes}"
            )));
        }
        let string_offset = cursor + 2;
        let text = checked_subrange(
            data,
            string_offset,
            string_bytes,
            cursor,
            section_end,
            "directory string",
        )?;
        let terminator_offset = string_offset
            .checked_add(string_bytes)
            .ok_or_else(|| PluginError::Malformed("directory string terminator overflow".into()))?;
        let terminator = checked_subrange(
            data,
            terminator_offset,
            2,
            cursor,
            section_end,
            "directory string terminator",
        )?;
        if terminator != [0, 0] {
            return Err(PluginError::Malformed(format!(
                "directory string {index} is not NUL terminated"
            )));
        }
        values.push(json!({
            "path":decode_utf16_fixed(text),
            "provenance":coordinates.location(cursor, string_bytes + 4)
        }));
        cursor = terminator_offset + 2;
    }
    Ok(values)
}

fn decode_utf16_fixed(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn checked_range<'a>(
    data: &'a [u8],
    offset: usize,
    length: usize,
    label: &str,
) -> Result<&'a [u8], PluginError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| PluginError::Malformed(format!("{label} byte range overflows")))?;
    data.get(offset..end).ok_or_else(|| {
        PluginError::Malformed(format!(
            "{label} range {offset}..{end} exceeds {} bytes",
            data.len()
        ))
    })
}

fn checked_subrange<'a>(
    data: &'a [u8],
    offset: usize,
    length: usize,
    section_start: usize,
    section_end: usize,
    label: &str,
) -> Result<&'a [u8], PluginError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| PluginError::Malformed(format!("{label} byte range overflows")))?;
    if offset < section_start || end > section_end {
        return Err(PluginError::Malformed(format!(
            "{label} range {offset}..{end} is outside section {section_start}..{section_end}"
        )));
    }
    checked_range(data, offset, length, label)
}

fn u32_at(data: &[u8], offset: usize, label: &str) -> Result<u32, PluginError> {
    let bytes = checked_range(data, offset, 4, label)?;
    Ok(u32::from_le_bytes(
        bytes.try_into().expect("checked four-byte range"),
    ))
}

fn u64_at(data: &[u8], offset: usize, label: &str) -> Result<u64, PluginError> {
    let bytes = checked_range(data, offset, 8, label)?;
    Ok(u64::from_le_bytes(
        bytes.try_into().expect("checked eight-byte range"),
    ))
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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
