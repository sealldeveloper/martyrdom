use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, json};
use sha2::{Digest, Sha256};

use crate::{
    model::{
        Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
        Provenance, Warning, source_name,
    },
    raster::{RasterInspection, inspect_raster},
};

const OUTPUT_TYPE: &str = "media.thumbnail_cache_entry";
const SUPPORTED_VERSIONS: &[u32] = &[20, 21, 26, 28, 30, 31, 32];
const MAX_ARTIFACT_BYTES: u64 = (i64::MAX - 1) as u64;

// Cache entries are consecutive. Track the logical position to avoid seeking
// separately for every header, identifier and payload read.
struct PositionedFile {
    reader: BufReader<File>,
    offset: u64,
}

impl PositionedFile {
    fn new(file: File) -> Self {
        Self {
            reader: BufReader::new(file),
            offset: 0,
        }
    }

    fn seek_to(&mut self, target: u64) -> io::Result<()> {
        if target > self.offset && target - self.offset <= i64::MAX as u64 {
            self.reader.seek_relative((target - self.offset) as i64)?;
        } else if target != self.offset {
            self.reader.seek(SeekFrom::Start(target))?;
        }
        self.offset = target;
        Ok(())
    }
}

impl Read for PositionedFile {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.reader.read(bytes)?;
        self.offset += count as u64;
        Ok(count)
    }
}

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

#[derive(Debug, Clone, Copy)]
struct DatabaseHeader {
    version: u32,
    cache_type: u32,
    header_size: u64,
    first_entry_offset: u64,
    available_entry_offset: u64,
    declared_entry_count: Option<u64>,
}

#[derive(Debug)]
struct EntryHeader {
    header_size: u64,
    entry_size: u64,
    entry_hash: u64,
    identifier_size: u64,
    padding_size: u64,
    data_size: u64,
    stored_width: Option<u32>,
    stored_height: Option<u32>,
    unknown: u32,
    data_checksum: u64,
    header_checksum: u64,
    vista_extension: Option<String>,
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
    let mut file = PositionedFile::new(File::open(&input.staged_path)?);
    let mut prefix = [0u8; 28];
    let prefix_len = metadata.len().min(prefix.len() as u64) as usize;
    read_exact_at(&mut file, 0, &mut prefix[..prefix_len])?;
    let mut stats = ParseStats {
        bytes_read: metadata.len(),
        ..ParseStats::default()
    };
    if prefix_len >= 4 && &prefix[..4] == b"IMMM" {
        warn(
            sink,
            &mut stats,
            "INDEX_DATABASE_SKIPPED",
            "thumbcache_idx.db is an index database and contains no raster payload entries; it was not promoted as thumbnail evidence",
        )?;
        sink.progress(
            metadata.len(),
            Some(metadata.len()),
            "thumbnail-cache index skipped",
        )?;
        return Ok(stats);
    }
    let header = parse_database_header(&prefix[..prefix_len], metadata.len())?;
    if header
        .declared_entry_count
        .is_some_and(|count| count > config.max_entries)
    {
        return Err(PluginError::EntryLimit(
            header.declared_entry_count.unwrap(),
        ));
    }
    let parse_end = if header.available_entry_offset == 0 {
        metadata.len()
    } else {
        header.available_entry_offset
    };
    if header.first_entry_offset < header.header_size
        || header.first_entry_offset > metadata.len()
        || parse_end < header.first_entry_offset
        || parse_end > metadata.len()
    {
        return Err(PluginError::Malformed(format!(
            "database entry bounds {}..{} are outside the {}-byte file",
            header.first_entry_offset,
            parse_end,
            metadata.len()
        )));
    }

    sink.progress(0, Some(parse_end), "parsing Windows thumbnail cache")?;
    let source = source_name(input);
    let profile = profile_context(&source);
    let cache_name = source.rsplit(['/', '\\']).next().unwrap_or("thumbcache.db");
    let cache_description = cache_type_description(header.version, header.cache_type);
    let mut offset = header.first_entry_offset;
    let mut entry_index = 0u64;

    while offset < parse_end
        && header
            .declared_entry_count
            .is_none_or(|count| entry_index < count)
    {
        check_cancelled(&cancelled)?;
        if entry_index >= config.max_entries {
            return Err(PluginError::EntryLimit(config.max_entries));
        }
        let minimum = entry_header_size(header.version)?;
        if parse_end - offset < minimum {
            return Err(PluginError::Malformed(format!(
                "entry {entry_index} at offset {offset} has fewer than {minimum} header bytes"
            )));
        }
        let entry = read_entry_header(&mut file, offset, header.version)?;
        let entry_end = offset
            .checked_add(entry.entry_size)
            .ok_or_else(|| PluginError::Malformed("entry range overflow".into()))?;
        if entry.entry_size < entry.header_size || entry_end > parse_end {
            return Err(PluginError::Malformed(format!(
                "entry {entry_index} range {offset}..{entry_end} exceeds allocated cache range ending at {parse_end}"
            )));
        }
        let identifier_offset = offset + entry.header_size;
        let data_offset = identifier_offset
            .checked_add(entry.identifier_size)
            .and_then(|value| value.checked_add(entry.padding_size))
            .ok_or_else(|| PluginError::Malformed("entry component offset overflow".into()))?;
        let exact_entry_size = entry
            .header_size
            .checked_add(entry.identifier_size)
            .and_then(|value| value.checked_add(entry.padding_size))
            .and_then(|value| value.checked_add(entry.data_size))
            .ok_or_else(|| PluginError::Malformed("entry component size overflow".into()))?;
        if exact_entry_size != entry.entry_size || data_offset + entry.data_size != entry_end {
            return Err(PluginError::Malformed(format!(
                "entry {entry_index} component sizes do not equal its declared {} bytes",
                entry.entry_size
            )));
        }

        let (identifier, identifier_valid) = read_identifier(
            &mut file,
            identifier_offset,
            entry.identifier_size,
            config.max_identifier_bytes,
            entry_index,
            sink,
            &mut stats,
        )?;
        let payload = inspect_payload(
            &mut file,
            data_offset,
            entry.data_size,
            config,
            entry_index,
            &cancelled,
            sink,
            &mut stats,
        )?;

        let mut attributes = Map::new();
        attributes.insert("semantic_type".into(), json!("os.thumbnail_cache"));
        attributes.insert("evidence_kind".into(), json!("windows_thumbcache"));
        attributes.insert("platform".into(), json!("windows"));
        attributes.insert("cache_file".into(), json!(cache_name));
        attributes.insert("cache_format_version".into(), json!(header.version));
        attributes.insert(
            "cache_format".into(),
            json!(format_version_name(header.version)),
        );
        attributes.insert("cache_type_index".into(), json!(header.cache_type));
        attributes.insert("cache_type".into(), json!(cache_description.name));
        if let Some(width) = cache_description.nominal_width {
            attributes.insert("cache_nominal_width".into(), json!(width));
        }
        if let Some(height) = cache_description.nominal_height {
            attributes.insert("cache_nominal_height".into(), json!(height));
        }
        attributes.insert("database_header_size".into(), json!(header.header_size));
        attributes.insert(
            "database_first_entry_offset".into(),
            json!(header.first_entry_offset),
        );
        attributes.insert(
            "database_available_entry_offset".into(),
            json!(header.available_entry_offset),
        );
        if let Some(count) = header.declared_entry_count {
            attributes.insert("database_declared_entry_count".into(), json!(count));
        }
        attributes.insert("entry_index".into(), json!(entry_index));
        attributes.insert(
            "entry_id".into(),
            json!(format!("{:016X}", entry.entry_hash)),
        );
        attributes.insert(
            "entry_hash".into(),
            json!(format!("{:016X}", entry.entry_hash)),
        );
        attributes.insert("entry_size".into(), json!(entry.entry_size));
        attributes.insert("identifier_size".into(), json!(entry.identifier_size));
        attributes.insert("identifier_valid".into(), json!(identifier_valid));
        if let Some(identifier) = identifier {
            attributes.insert("identifier".into(), json!(identifier));
        }
        attributes.insert("padding_size".into(), json!(entry.padding_size));
        attributes.insert("data_size".into(), json!(entry.data_size));
        attributes.insert("has_thumbnail".into(), json!(entry.data_size > 0));
        attributes.insert(
            "unknown_raw".into(),
            json!(format!("{:08X}", entry.unknown)),
        );
        attributes.insert(
            "data_checksum".into(),
            json!(format!("{:016X}", entry.data_checksum)),
        );
        attributes.insert(
            "header_checksum".into(),
            json!(format!("{:016X}", entry.header_checksum)),
        );
        if let Some(extension) = entry.vista_extension {
            attributes.insert("vista_extension".into(), json!(extension));
        }
        if let Some(width) = entry.stored_width.filter(|value| *value > 0) {
            attributes.insert("stored_width".into(), json!(width));
        }
        if let Some(height) = entry.stored_height.filter(|value| *value > 0) {
            attributes.insert("stored_height".into(), json!(height));
        }
        if let Some(sha256) = payload.sha256 {
            attributes.insert("data_sha256".into(), json!(sha256));
        }
        if let Some(inspection) = payload.inspection {
            if let Some(mime) = inspection.detected_mime {
                attributes.insert("detected_mime".into(), json!(mime));
            }
            if let Some(format) = inspection.format {
                attributes.insert("raster_format".into(), json!(format));
            }
            attributes.insert("raster_valid".into(), json!(inspection.valid));
            attributes.insert("raster_validation".into(), json!(inspection.validation));
            if let Some(width) = inspection.width {
                attributes.insert("width".into(), json!(width));
            }
            if let Some(height) = inspection.height {
                attributes.insert("height".into(), json!(height));
            }
        } else if entry.data_size > 0 {
            attributes.insert("raster_valid".into(), json!(false));
            attributes.insert(
                "raster_validation".into(),
                json!("skipped because payload exceeds configured validation bound"),
            );
        }
        attributes.insert("materialization".into(), json!("metadata_only"));
        attributes.insert("derived_file_emitted".into(), json!(false));
        attributes.insert(
            "timestamp_basis".into(),
            json!("thumbnail cache entries do not store a canonical timestamp"),
        );
        if let Some((profile_name, profile_path)) = &profile {
            attributes.insert("profile_name".into(), json!(profile_name));
            attributes.insert("profile_path".into(), json!(profile_path));
        }

        let artifact = Artifact {
            artifact_type: OUTPUT_TYPE.into(),
            category: "media".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: source.clone(),
                source_object_id: input.object_id.clone(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                format: format!("Windows Explorer thumbnail cache v{}", header.version),
                schema_version: "1".into(),
                locator: format!("cache entry {entry_index} at byte offset {offset}"),
                byte_offset: offset,
                byte_length: entry.entry_size,
                identifier_byte_offset: identifier_offset,
                identifier_byte_length: entry.identifier_size,
                data_byte_offset: data_offset,
                data_byte_length: entry.data_size,
            },
            sensitivity: "private".into(),
        };
        let mut counter = CountingWriter(0);
        serde_json::to_writer(&mut counter, &artifact)?;
        if counter.0 as u64 > MAX_ARTIFACT_BYTES {
            return Err(PluginError::OutputLimit(MAX_ARTIFACT_BYTES));
        }
        sink.artifact(artifact)?;
        stats.record_artifact(OUTPUT_TYPE);
        stats.records_seen += 1;
        offset = entry_end;
        entry_index += 1;
        if entry_index % config.progress_interval == 0 {
            sink.progress(offset, Some(parse_end), "parsing Windows thumbnail cache")?;
        }
    }

    if let Some(declared) = header.declared_entry_count {
        if entry_index != declared {
            warn(
                sink,
                &mut stats,
                "ENTRY_COUNT_MISMATCH",
                format!(
                    "database header declares {declared} entries but {entry_index} allocated entries were parsed"
                ),
            )?;
        }
    }
    if offset != parse_end {
        warn(
            sink,
            &mut stats,
            "ALLOCATED_RANGE_REMAINDER",
            format!(
                "{} bytes remain between the last parsed entry and the first available entry",
                parse_end - offset
            ),
        )?;
    }
    sink.progress(parse_end, Some(parse_end), "Windows thumbnail cache parsed")?;
    Ok(stats)
}

struct PayloadMetadata {
    sha256: Option<String>,
    inspection: Option<RasterInspection>,
}

#[allow(clippy::too_many_arguments)]
fn inspect_payload(
    file: &mut PositionedFile,
    offset: u64,
    size: u64,
    config: ParseConfig,
    entry_index: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<PayloadMetadata, PluginError> {
    if size == 0 {
        stats.empty_entries += 1;
        stats.record_media("empty");
        return Ok(PayloadMetadata {
            sha256: None,
            inspection: None,
        });
    }
    file.seek_to(offset)?;
    let mut hasher = Sha256::new();
    if size <= config.max_thumbnail_bytes {
        let allocation = usize::try_from(size).map_err(|_| {
            PluginError::Malformed("thumbnail size cannot fit memory bounds".into())
        })?;
        let mut bytes = vec![0u8; allocation];
        read_cancelled(file, &mut bytes, cancelled)?;
        hasher.update(&bytes);
        stats.thumbnail_bytes_hashed += size;
        let inspection = inspect_raster(&bytes, config.max_dimension);
        if inspection.valid {
            stats.valid_rasters += 1;
        }
        stats.record_media(inspection.detected_mime.unwrap_or("unrecognized"));
        Ok(PayloadMetadata {
            sha256: Some(format!("{:x}", hasher.finalize())),
            inspection: Some(inspection),
        })
    } else {
        let mut remaining = size;
        let mut chunk = [0u8; 64 * 1024];
        while remaining > 0 {
            check_cancelled(cancelled)?;
            let wanted = remaining.min(chunk.len() as u64) as usize;
            file.read_exact(&mut chunk[..wanted])?;
            hasher.update(&chunk[..wanted]);
            remaining -= wanted as u64;
        }
        stats.thumbnail_bytes_hashed += size;
        stats.record_media("validation-skipped");
        warn(
            sink,
            stats,
            "THUMBNAIL_VALIDATION_LIMIT",
            format!(
                "entry {entry_index} payload of {size} bytes was hashed but not loaded or raster-validated because it exceeds maxThumbnailBytes {}",
                config.max_thumbnail_bytes
            ),
        )?;
        Ok(PayloadMetadata {
            sha256: Some(format!("{:x}", hasher.finalize())),
            inspection: None,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn read_identifier(
    file: &mut PositionedFile,
    offset: u64,
    size: u64,
    limit: u64,
    entry_index: u64,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(Option<String>, bool), PluginError> {
    if size == 0 {
        return Ok((Some(String::new()), true));
    }
    if size > limit {
        warn(
            sink,
            stats,
            "IDENTIFIER_LIMIT",
            format!(
                "entry {entry_index} identifier of {size} bytes was omitted because it exceeds maxIdentifierBytes {limit}"
            ),
        )?;
        return Ok((None, false));
    }
    if size % 2 != 0 {
        warn(
            sink,
            stats,
            "INVALID_IDENTIFIER_UTF16",
            format!("entry {entry_index} identifier has an odd UTF-16LE byte length"),
        )?;
        return Ok((None, false));
    }
    let mut bytes = vec![0u8; size as usize];
    read_exact_at(file, offset, &mut bytes)?;
    let units = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect::<Vec<_>>();
    match String::from_utf16(&units) {
        Ok(value)
            if !value
                .chars()
                .any(|character| character.is_control() && character != '\t') =>
        {
            Ok((Some(value), true))
        }
        _ => {
            warn(
                sink,
                stats,
                "INVALID_IDENTIFIER_UTF16",
                format!("entry {entry_index} identifier is not safe valid UTF-16LE"),
            )?;
            Ok((None, false))
        }
    }
}

fn parse_database_header(bytes: &[u8], file_size: u64) -> Result<DatabaseHeader, PluginError> {
    if bytes.len() < 24 {
        return Err(PluginError::Malformed(
            "database header is shorter than 24 bytes".into(),
        ));
    }
    if &bytes[..4] != b"CMMM" {
        return Err(PluginError::UnsupportedInput(
            "file does not have a CMMM thumbnail-cache signature".into(),
        ));
    }
    let version = u32_at(bytes, 4)?;
    if !SUPPORTED_VERSIONS.contains(&version) {
        return Err(PluginError::UnsupportedFormat(format!("version {version}")));
    }
    let cache_type = u32_at(bytes, 8)?;
    let (header_size, first_entry_offset, available_entry_offset, declared_entry_count) =
        match version {
            28 => {
                if bytes.len() < 28 || file_size < 28 {
                    return Err(PluginError::Malformed(
                        "version 28 database header is shorter than 28 bytes".into(),
                    ));
                }
                (
                    28,
                    u32_at(bytes, 16)? as u64,
                    u32_at(bytes, 20)? as u64,
                    Some(u32_at(bytes, 24)? as u64),
                )
            }
            30..=32 => (
                24,
                u32_at(bytes, 16)? as u64,
                u32_at(bytes, 20)? as u64,
                None,
            ),
            _ => (
                24,
                u32_at(bytes, 12)? as u64,
                u32_at(bytes, 16)? as u64,
                Some(u32_at(bytes, 20)? as u64),
            ),
        };
    Ok(DatabaseHeader {
        version,
        cache_type,
        header_size,
        first_entry_offset: if first_entry_offset == 0 {
            header_size
        } else {
            first_entry_offset
        },
        available_entry_offset,
        declared_entry_count,
    })
}

fn read_entry_header(
    file: &mut PositionedFile,
    offset: u64,
    version: u32,
) -> Result<EntryHeader, PluginError> {
    let header_size = entry_header_size(version)?;
    // All supported layouts have a fixed header of at most 56 bytes.
    let mut header_bytes = [0u8; 56];
    let bytes = &mut header_bytes[..header_size as usize];
    read_exact_at(file, offset, bytes)?;
    if &bytes[..4] != b"CMMM" {
        return Err(PluginError::Malformed(format!(
            "cache entry at offset {offset} does not have a CMMM signature"
        )));
    }
    let entry_size = u32_at(bytes, 4)? as u64;
    let entry_hash = u64_at(bytes, 8)?;
    match version {
        20 => {
            let extension_units = [
                u16_at(&bytes, 16)?,
                u16_at(&bytes, 18)?,
                u16_at(&bytes, 20)?,
                u16_at(&bytes, 22)?,
            ];
            let extension = String::from_utf16_lossy(&extension_units)
                .trim_end_matches('\0')
                .to_owned();
            Ok(EntryHeader {
                header_size,
                entry_size,
                entry_hash,
                identifier_size: u32_at(&bytes, 24)? as u64,
                padding_size: u32_at(&bytes, 28)? as u64,
                data_size: u32_at(&bytes, 32)? as u64,
                stored_width: None,
                stored_height: None,
                unknown: u32_at(&bytes, 36)?,
                data_checksum: u64_at(&bytes, 40)?,
                header_checksum: u64_at(&bytes, 48)?,
                vista_extension: (!extension.is_empty()).then_some(extension),
            })
        }
        21 => Ok(EntryHeader {
            header_size,
            entry_size,
            entry_hash,
            identifier_size: u32_at(&bytes, 16)? as u64,
            padding_size: u32_at(&bytes, 20)? as u64,
            data_size: u32_at(&bytes, 24)? as u64,
            stored_width: None,
            stored_height: None,
            unknown: u32_at(&bytes, 28)?,
            data_checksum: u64_at(&bytes, 32)?,
            header_checksum: u64_at(&bytes, 40)?,
            vista_extension: None,
        }),
        _ => Ok(EntryHeader {
            header_size,
            entry_size,
            entry_hash,
            identifier_size: u32_at(&bytes, 16)? as u64,
            padding_size: u32_at(&bytes, 20)? as u64,
            data_size: u32_at(&bytes, 24)? as u64,
            stored_width: Some(u32_at(&bytes, 28)?),
            stored_height: Some(u32_at(&bytes, 32)?),
            unknown: u32_at(&bytes, 36)?,
            data_checksum: u64_at(&bytes, 40)?,
            header_checksum: u64_at(&bytes, 48)?,
            vista_extension: None,
        }),
    }
}

fn entry_header_size(version: u32) -> Result<u64, PluginError> {
    match version {
        20 | 26 | 28 | 30 | 31 | 32 => Ok(56),
        21 => Ok(48),
        _ => Err(PluginError::UnsupportedFormat(format!("version {version}"))),
    }
}

#[derive(Debug, Clone, Copy)]
struct CacheDescription {
    name: &'static str,
    nominal_width: Option<u32>,
    nominal_height: Option<u32>,
}

fn cache_type_description(version: u32, cache_type: u32) -> CacheDescription {
    let dimensions = |name, width, height| CacheDescription {
        name,
        nominal_width: Some(width),
        nominal_height: Some(height),
    };
    let named = |name| CacheDescription {
        name,
        nominal_width: None,
        nominal_height: None,
    };
    match version {
        20 | 21 => match cache_type {
            0 => dimensions("thumbcache_32", 32, 32),
            1 => dimensions("thumbcache_96", 96, 96),
            2 => dimensions("thumbcache_256", 256, 256),
            3 => dimensions("thumbcache_1024", 1024, 768),
            4 => named("thumbcache_sr"),
            _ => named("unknown"),
        },
        31 => match cache_type {
            0 => dimensions("thumbcache_16", 16, 16),
            1 => dimensions("thumbcache_32", 32, 32),
            2 => dimensions("thumbcache_48", 48, 48),
            3 => dimensions("thumbcache_96", 96, 96),
            4 => dimensions("thumbcache_256", 256, 256),
            5 => dimensions("thumbcache_1024", 1024, 1024),
            6 => dimensions("thumbcache_1600", 1600, 1600),
            7 => named("thumbcache_sr"),
            8 => named("thumbcache_wide"),
            9 => named("thumbcache_exif"),
            10 => named("thumbcache_wide_alternate"),
            _ => named("unknown"),
        },
        32 => match cache_type {
            0 => dimensions("thumbcache_16", 16, 16),
            1 => dimensions("thumbcache_32", 32, 32),
            2 => dimensions("thumbcache_48", 48, 48),
            3 => dimensions("thumbcache_96", 96, 96),
            4 => dimensions("thumbcache_256", 256, 256),
            5 => dimensions("thumbcache_768", 768, 768),
            6 => dimensions("thumbcache_1280", 1280, 1280),
            7 => dimensions("thumbcache_1920", 1920, 1920),
            8 => dimensions("thumbcache_2560", 2560, 2560),
            9 => named("thumbcache_sr"),
            10 => named("thumbcache_wide"),
            11 => named("thumbcache_exif"),
            12 => named("thumbcache_wide_alternate"),
            13 => named("thumbcache_custom_stream"),
            _ => named("unknown"),
        },
        _ => match cache_type {
            0 => dimensions("thumbcache_16", 16, 16),
            1 => dimensions("thumbcache_32", 32, 32),
            2 => dimensions("thumbcache_48", 48, 48),
            3 => dimensions("thumbcache_96", 96, 96),
            4 => dimensions("thumbcache_256", 256, 256),
            5 => dimensions("thumbcache_1024", 1024, 768),
            6 => named("thumbcache_sr"),
            7 => named("thumbcache_wide"),
            8 => named("thumbcache_exif"),
            _ => named("unknown"),
        },
    }
}

fn format_version_name(version: u32) -> &'static str {
    match version {
        20 => "Windows Vista",
        21 => "Windows 7",
        26 | 28 | 30 => "Windows 8",
        31 => "Windows 8.1",
        32 => "Windows 10/11",
        _ => "unknown",
    }
}

fn profile_context(source: &str) -> Option<(String, String)> {
    let normalized = source.replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    for (index, part) in parts.iter().enumerate() {
        if part.eq_ignore_ascii_case("Users") && index + 1 < parts.len() {
            let name = parts[index + 1];
            if !name.is_empty() {
                return Some((name.to_owned(), format!("/Users/{name}")));
            }
        }
        if part.eq_ignore_ascii_case("Documents and Settings") && index + 1 < parts.len() {
            let name = parts[index + 1];
            if !name.is_empty() {
                return Some((name.to_owned(), format!("/Documents and Settings/{name}")));
            }
        }
    }
    None
}

fn read_cancelled(
    file: &mut PositionedFile,
    bytes: &mut [u8],
    cancelled: &AtomicBool,
) -> Result<(), PluginError> {
    let mut completed = 0usize;
    while completed < bytes.len() {
        check_cancelled(cancelled)?;
        let end = (completed + 64 * 1024).min(bytes.len());
        file.read_exact(&mut bytes[completed..end])?;
        completed = end;
    }
    Ok(())
}

fn read_exact_at(
    file: &mut PositionedFile,
    offset: u64,
    bytes: &mut [u8],
) -> Result<(), PluginError> {
    file.seek_to(offset)?;
    file.read_exact(bytes)?;
    Ok(())
}

struct CountingWriter(usize);

impl io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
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

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, PluginError> {
    let range = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| PluginError::Malformed(format!("missing u16 at byte offset {offset}")))?;
    Ok(u16::from_le_bytes(range.try_into().unwrap()))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    let range = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PluginError::Malformed(format!("missing u32 at byte offset {offset}")))?;
    Ok(u32::from_le_bytes(range.try_into().unwrap()))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, PluginError> {
    let range = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| PluginError::Malformed(format!("missing u64 at byte offset {offset}")))?;
    Ok(u64::from_le_bytes(range.try_into().unwrap()))
}
