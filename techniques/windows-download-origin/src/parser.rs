use std::{
    borrow::Cow,
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Provenance, Warning,
};

const MAX_OUTPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const ZONE_IDENTIFIER_SUFFIX: &str = ":zone.identifier";
const ZONE_IDENTIFIER_SIDECAR_SUFFIX: &str = ".zone.identifier";

#[derive(Default)]
struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialized_len<T: serde::Serialize>(value: &T) -> Result<u64, PluginError> {
    let mut counter = CountingWriter::default();
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.0 as u64)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl TextEncoding {
    fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf16Le => "utf-16le",
            Self::Utf16Be => "utf-16be",
        }
    }
}

#[derive(Debug, Clone)]
struct FieldLocation {
    line_number: usize,
    line_offset: usize,
    line_length: usize,
    value_offset: usize,
    value_length: usize,
}

#[derive(Debug, Clone)]
struct ParsedField {
    source_name: &'static str,
    value: String,
    location: FieldLocation,
}

type ParsedFields = BTreeMap<&'static str, Vec<ParsedField>>;

#[derive(Debug)]
struct ParsedIni {
    encoding: TextEncoding,
    fields: ParsedFields,
    zone_section_offset: usize,
    zone_section_length: usize,
    lines: usize,
}

#[derive(Debug)]
struct InputIdentity {
    source: String,
    representation: &'static str,
    parent_path: Option<String>,
    parent_object_id: Option<Value>,
    basis: &'static str,
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let identity = identify_input(input)?;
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

    let mut bytes = Vec::with_capacity(metadata.len().min(1024 * 1024) as usize);
    let mut file = File::open(&input.staged_path)?;
    let mut chunk = [0u8; 16 * 1024];
    loop {
        check_cancelled(&cancelled)?;
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        let next =
            (bytes.len() as u64)
                .checked_add(read as u64)
                .ok_or(PluginError::InputTooLarge {
                    actual: u64::MAX,
                    limit: config.max_input_bytes,
                })?;
        if next > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: next,
                limit: config.max_input_bytes,
            });
        }
        bytes.extend_from_slice(&chunk[..read]);
    }

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..ParseStats::default()
    };
    sink.progress(0, Some(bytes.len() as u64), "reading Zone.Identifier")?;
    let parsed = parse_ini(&bytes, config, sink, &mut stats, &cancelled)?;
    stats.records_seen = parsed.lines as u64;

    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), json!("os.download_origin"));
    attributes.insert("evidenceKind".into(), json!("mark-of-the-web"));
    attributes.insert("platform".into(), json!("windows"));
    attributes.insert("streamName".into(), json!("Zone.Identifier"));
    attributes.insert(
        "streamRepresentation".into(),
        json!(identity.representation),
    );
    attributes.insert("encoding".into(), json!(parsed.encoding.name()));
    attributes.insert("networkAccessed".into(), json!(false));

    let mut field_provenance = Map::new();
    add_zone_id(
        &parsed.fields,
        &mut attributes,
        &mut field_provenance,
        sink,
        &mut stats,
    )?;
    add_app_zone_id(
        &parsed.fields,
        &mut attributes,
        &mut field_provenance,
        sink,
        &mut stats,
    )?;
    add_url_field(
        "hostUrl",
        "HostUrl",
        &parsed.fields,
        &mut attributes,
        &mut field_provenance,
        sink,
        &mut stats,
    )?;
    add_url_field(
        "referrerUrl",
        "ReferrerUrl",
        &parsed.fields,
        &mut attributes,
        &mut field_provenance,
        sink,
        &mut stats,
    )?;
    add_package_family(
        &parsed.fields,
        &mut attributes,
        &mut field_provenance,
        sink,
        &mut stats,
    )?;

    if field_provenance.is_empty() {
        return Err(PluginError::Malformed(
            "[ZoneTransfer] contained no supported fields".into(),
        ));
    }
    attributes.insert("fieldProvenance".into(), Value::Object(field_provenance));
    attributes.insert(
        "sectionProvenance".into(),
        json!({
            "coordinateSpace":"source",
            "sourceSection":"ZoneTransfer",
            "byteOffset":parsed.zone_section_offset.to_string(),
            "byteLength":parsed.zone_section_length.to_string()
        }),
    );

    let mut parent = Map::new();
    parent.insert("relationship".into(), json!("download_origin_of"));
    parent.insert("sourceRole".into(), json!("zone_identifier"));
    parent.insert("targetRole".into(), json!("downloaded_file"));
    parent.insert("basis".into(), json!(identity.basis));
    if let Some(path) = identity.parent_path {
        parent.insert("path".into(), json!(path));
    }
    if let Some(object_id) = identity.parent_object_id {
        parent.insert("objectId".into(), object_id);
    }
    let target_resolved = parent.contains_key("path") || parent.contains_key("objectId");
    parent.insert("targetResolved".into(), json!(target_resolved));
    if !target_resolved {
        warn(
            sink,
            &mut stats,
            "PARENT_EVIDENCE_UNRESOLVED",
            "Zone.Identifier parsed, but no parent object ID or parent evidence path was supplied or derivable",
        )?;
    }
    attributes.insert("parentEvidence".into(), Value::Object(parent));

    let (timestamps, top_timestamp) = extract_timestamps(&input.metadata);
    if !timestamps.is_empty() {
        attributes.insert("timestamps".into(), Value::Object(timestamps));
    }

    let artifact = Artifact {
        artifact_type: "os.download_origin".into(),
        category: "operating-system".into(),
        timestamp: top_timestamp,
        attributes,
        provenance: Provenance {
            source: identity.source,
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: "Windows Zone.Identifier".into(),
            locator: "[ZoneTransfer]".into(),
            schema_version: "1".into(),
            byte_offset: 0,
            byte_length: bytes.len() as u64,
        },
        sensitivity: "private".into(),
    };
    if serialized_len(&artifact)? > MAX_OUTPUT_BYTES {
        return Err(PluginError::OutputLimit(MAX_OUTPUT_BYTES));
    }
    sink.artifact(artifact)?;
    stats.record("os.download_origin");
    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "Zone.Identifier parsed",
    )?;
    Ok(stats)
}

fn identify_input(input: &InputMessage) -> Result<InputIdentity, PluginError> {
    let explicit_source = metadata_string(
        &input.metadata,
        &[
            "stream_source_path",
            "streamSourcePath",
            "source_path",
            "sourcePath",
        ],
    );
    let source = explicit_source
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("input:{}", input.input_id));
    let lower = source.to_ascii_lowercase().replace('\\', "/");
    let stream_name = metadata_string(
        &input.metadata,
        &["stream_name", "streamName", "ads_name", "adsName"],
    );
    let stream_declared = stream_name
        .map(|name| name.eq_ignore_ascii_case("Zone.Identifier"))
        .unwrap_or(false)
        || input
            .metadata
            .get("is_ntfs_ads")
            .or_else(|| input.metadata.get("isNtfsAds"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let explicit_parent_path = metadata_string(
        &input.metadata,
        &[
            "parent_source_path",
            "parentSourcePath",
            "parent_path",
            "parentPath",
            "downloaded_file_path",
            "downloadedFilePath",
        ],
    )
    .map(ToOwned::to_owned)
    .or_else(|| {
        input
            .metadata
            .get("parent")
            .and_then(Value::as_object)
            .and_then(|parent| metadata_string(parent, &["source_path", "sourcePath", "path"]))
            .map(ToOwned::to_owned)
    });
    let parent_object_id = metadata_value(
        &input.metadata,
        &[
            "parent_object_id",
            "parentObjectId",
            "downloaded_file_object_id",
            "downloadedFileObjectId",
        ],
    )
    .cloned()
    .or_else(|| {
        input
            .metadata
            .get("parent")
            .and_then(Value::as_object)
            .and_then(|parent| metadata_value(parent, &["object_id", "objectId"]))
            .cloned()
    });

    if lower.ends_with(ZONE_IDENTIFIER_SUFFIX) {
        let derived = source[..source.len() - ZONE_IDENTIFIER_SUFFIX.len()].to_owned();
        let has_explicit_parent = explicit_parent_path.is_some();
        return Ok(InputIdentity {
            source,
            representation: "ntfs-alternate-data-stream",
            parent_path: explicit_parent_path.or(Some(derived)),
            parent_object_id,
            basis: if has_explicit_parent {
                "coordinator metadata"
            } else {
                "logical ADS path"
            },
        });
    }
    if lower.ends_with(ZONE_IDENTIFIER_SIDECAR_SUFFIX) {
        let derived = source[..source.len() - ZONE_IDENTIFIER_SIDECAR_SUFFIX.len()].to_owned();
        let has_explicit_parent = explicit_parent_path.is_some();
        return Ok(InputIdentity {
            source,
            representation: "sidecar",
            parent_path: explicit_parent_path.or(Some(derived)),
            parent_object_id,
            basis: if has_explicit_parent {
                "coordinator metadata"
            } else {
                "sidecar filename"
            },
        });
    }
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    if stream_declared || (basename == "zone.identifier" && explicit_parent_path.is_some()) {
        return Ok(InputIdentity {
            source,
            representation: "coordinator-staged-ads",
            parent_path: explicit_parent_path,
            parent_object_id,
            basis: "coordinator metadata",
        });
    }
    Err(PluginError::UnsupportedInput(
        "input is not identified as a Zone.Identifier ADS or explicit sidecar".into(),
    ))
}

fn parse_ini(
    bytes: &[u8],
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    cancelled: &AtomicBool,
) -> Result<ParsedIni, PluginError> {
    if bytes.is_empty() {
        return Err(PluginError::Malformed("empty input".into()));
    }
    let (encoding, body_offset) = detect_encoding(bytes);
    let lines = split_lines(bytes, encoding, body_offset)?;
    if lines.len() > config.max_lines {
        return Err(PluginError::Malformed(format!(
            "line count exceeds configured limit ({} > {})",
            lines.len(),
            config.max_lines
        )));
    }

    let mut active = false;
    let mut found_section = false;
    let mut section_offset = 0usize;
    let mut section_length = 0usize;
    let mut fields: ParsedFields = BTreeMap::new();
    for (index, (offset, length)) in lines.iter().copied().enumerate() {
        check_cancelled(cancelled)?;
        let text = decode_range(bytes, encoding, offset, length)?;
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed[1..trimmed.len() - 1].trim();
            active = section.eq_ignore_ascii_case("ZoneTransfer");
            if active && !found_section {
                found_section = true;
                section_offset = offset;
                section_length = length;
            }
            continue;
        }
        if !active {
            continue;
        }
        let Some((canonical, value, value_offset, value_length)) =
            parse_assignment(bytes, encoding, offset, length)?
        else {
            continue;
        };
        if value_length > config.max_field_bytes {
            warn(
                sink,
                stats,
                "FIELD_LIMIT",
                format!(
                    "{} value at line {} exceeds the configured field limit and was ignored",
                    canonical,
                    index + 1
                ),
            )?;
            continue;
        }
        fields.entry(canonical).or_default().push(ParsedField {
            source_name: canonical,
            value,
            location: FieldLocation {
                line_number: index + 1,
                line_offset: offset,
                line_length: length,
                value_offset,
                value_length,
            },
        });
    }
    if !found_section {
        return Err(PluginError::Malformed(
            "missing [ZoneTransfer] section".into(),
        ));
    }
    Ok(ParsedIni {
        encoding,
        fields,
        zone_section_offset: section_offset,
        zone_section_length: section_length,
        lines: lines.len(),
    })
}

fn detect_encoding(bytes: &[u8]) -> (TextEncoding, usize) {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return (TextEncoding::Utf8, 3);
    }
    if bytes.starts_with(&[0xff, 0xfe]) {
        return (TextEncoding::Utf16Le, 2);
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        return (TextEncoding::Utf16Be, 2);
    }
    let sample = &bytes[..bytes.len().min(128)];
    let pairs = sample.len() / 2;
    if pairs >= 4 {
        let zero_even = (0..pairs).filter(|index| sample[index * 2] == 0).count();
        let zero_odd = (0..pairs)
            .filter(|index| sample[index * 2 + 1] == 0)
            .count();
        if zero_odd * 2 >= pairs && zero_even * 4 < pairs {
            return (TextEncoding::Utf16Le, 0);
        }
        if zero_even * 2 >= pairs && zero_odd * 4 < pairs {
            return (TextEncoding::Utf16Be, 0);
        }
    }
    (TextEncoding::Utf8, 0)
}

fn split_lines(
    bytes: &[u8],
    encoding: TextEncoding,
    body_offset: usize,
) -> Result<Vec<(usize, usize)>, PluginError> {
    let mut result = Vec::new();
    match encoding {
        TextEncoding::Utf8 => {
            let mut start = body_offset;
            for index in body_offset..bytes.len() {
                if bytes[index] == b'\n' {
                    let mut end = index;
                    if end > start && bytes[end - 1] == b'\r' {
                        end -= 1;
                    }
                    result.push((start, end - start));
                    start = index + 1;
                }
            }
            if start < bytes.len() {
                result.push((start, bytes.len() - start));
            }
        }
        TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
            if (bytes.len() - body_offset) % 2 != 0 {
                return Err(PluginError::Malformed(
                    "UTF-16 input has an odd byte length".into(),
                ));
            }
            let mut start = body_offset;
            let mut index = body_offset;
            while index < bytes.len() {
                let unit = read_u16(bytes, encoding, index);
                if unit == 0x000a {
                    let mut end = index;
                    if end >= start + 2 && read_u16(bytes, encoding, end - 2) == 0x000d {
                        end -= 2;
                    }
                    result.push((start, end - start));
                    start = index + 2;
                }
                index += 2;
            }
            if start < bytes.len() {
                result.push((start, bytes.len() - start));
            }
        }
    }
    Ok(result)
}

fn parse_assignment(
    bytes: &[u8],
    encoding: TextEncoding,
    offset: usize,
    length: usize,
) -> Result<Option<(&'static str, String, usize, usize)>, PluginError> {
    let end = offset + length;
    let (equals, unit_width) = match encoding {
        TextEncoding::Utf8 => {
            let Some(relative) = bytes[offset..end].iter().position(|byte| *byte == b'=') else {
                return Ok(None);
            };
            (offset + relative, 1)
        }
        TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
            let mut cursor = offset;
            let mut found = None;
            while cursor < end {
                if read_u16(bytes, encoding, cursor) == 0x003d {
                    found = Some(cursor);
                    break;
                }
                cursor += 2;
            }
            let Some(found) = found else {
                return Ok(None);
            };
            (found, 2)
        }
    };
    let key = decode_range(bytes, encoding, offset, equals - offset)?;
    let key = key.trim();
    if key.is_empty() {
        return Ok(None);
    }
    let Some(canonical) = canonical_field(key) else {
        return Ok(None);
    };
    let mut value_start = equals + unit_width;
    let mut value_end = end;
    match encoding {
        TextEncoding::Utf8 => {
            while value_start < value_end && matches!(bytes[value_start], b' ' | b'\t') {
                value_start += 1;
            }
            while value_end > value_start && matches!(bytes[value_end - 1], b' ' | b'\t') {
                value_end -= 1;
            }
        }
        TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
            while value_start < value_end
                && matches!(read_u16(bytes, encoding, value_start), 0x0020 | 0x0009)
            {
                value_start += 2;
            }
            while value_end > value_start
                && matches!(read_u16(bytes, encoding, value_end - 2), 0x0020 | 0x0009)
            {
                value_end -= 2;
            }
        }
    }
    let value = decode_range(bytes, encoding, value_start, value_end - value_start)?.into_owned();
    Ok(Some((canonical, value, value_start, value_end - value_start)))
}

fn decode_range(
    bytes: &[u8],
    encoding: TextEncoding,
    offset: usize,
    length: usize,
) -> Result<Cow<'_, str>, PluginError> {
    let range = bytes
        .get(offset..offset + length)
        .ok_or_else(|| PluginError::Malformed("text range is outside input".into()))?;
    match encoding {
        TextEncoding::Utf8 => std::str::from_utf8(range)
            .map(Cow::Borrowed)
            .map_err(|_| PluginError::Malformed("input is not valid UTF-8".into())),
        TextEncoding::Utf16Le | TextEncoding::Utf16Be => {
            if range.len() % 2 != 0 {
                return Err(PluginError::Malformed(
                    "UTF-16 text range has an odd byte length".into(),
                ));
            }
            let mut out = String::with_capacity(range.len() / 2);
            let iter = range.chunks_exact(2).map(|pair| match encoding {
                TextEncoding::Utf16Le => u16::from_le_bytes([pair[0], pair[1]]),
                TextEncoding::Utf16Be => u16::from_be_bytes([pair[0], pair[1]]),
                TextEncoding::Utf8 => unreachable!(),
            });
            for decoded in char::decode_utf16(iter) {
                out.push(
                    decoded
                        .map_err(|_| PluginError::Malformed("input is not valid UTF-16".into()))?,
                );
            }
            Ok(Cow::Owned(out))
        }
    }
}

fn read_u16(bytes: &[u8], encoding: TextEncoding, offset: usize) -> u16 {
    match encoding {
        TextEncoding::Utf16Le => u16::from_le_bytes([bytes[offset], bytes[offset + 1]]),
        TextEncoding::Utf16Be => u16::from_be_bytes([bytes[offset], bytes[offset + 1]]),
        TextEncoding::Utf8 => unreachable!(),
    }
}

fn canonical_field(key: &str) -> Option<&'static str> {
    if key.eq_ignore_ascii_case("ZoneId") {
        Some("ZoneId")
    } else if key.eq_ignore_ascii_case("AppZoneId") {
        Some("AppZoneId")
    } else if key.eq_ignore_ascii_case("HostUrl") {
        Some("HostUrl")
    } else if key.eq_ignore_ascii_case("ReferrerUrl") {
        Some("ReferrerUrl")
    } else if key.eq_ignore_ascii_case("LastWriterPackageFamilyName") {
        Some("LastWriterPackageFamilyName")
    } else {
        None
    }
}

fn effective_field<'a>(
    fields: &'a ParsedFields,
    name: &str,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<Option<&'a ParsedField>, PluginError> {
    let Some(values) = fields.get(name) else {
        return Ok(None);
    };
    if values.len() > 1 {
        warn(
            sink,
            stats,
            "DUPLICATE_ZONE_FIELD",
            format!(
                "{name} occurs {} times; Windows INI last-value semantics were applied",
                values.len()
            ),
        )?;
    }
    Ok(values.last())
}

fn add_zone_id(
    fields: &ParsedFields,
    attributes: &mut Map<String, Value>,
    provenance: &mut Map<String, Value>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let Some(field) = effective_field(fields, "ZoneId", sink, stats)? else {
        return Ok(());
    };
    provenance.insert("zoneId".into(), field_provenance(fields, field));
    attributes.insert("zoneIdRaw".into(), json!(field.value));
    match field.value.parse::<u32>() {
        Ok(value) => {
            attributes.insert("zoneId".into(), json!(value));
            attributes.insert("zoneName".into(), json!(zone_name(value)));
        }
        Err(_) => warn(
            sink,
            stats,
            "INVALID_ZONE_ID",
            "ZoneId is not an unsigned decimal integer; the exact raw value was retained",
        )?,
    }
    Ok(())
}

fn add_app_zone_id(
    fields: &ParsedFields,
    attributes: &mut Map<String, Value>,
    provenance: &mut Map<String, Value>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let Some(field) = effective_field(fields, "AppZoneId", sink, stats)? else {
        return Ok(());
    };
    provenance.insert("appZoneId".into(), field_provenance(fields, field));
    if has_disallowed_control(&field.value) {
        attributes.insert(
            "appZoneId".into(),
            secret_safe_unparsed(&field.value, "control-characters-redacted"),
        );
        warn(
            sink,
            stats,
            "INVALID_APP_ZONE_ID",
            "AppZoneId contained control characters and was represented by a secret-safe fingerprint",
        )?;
    } else {
        attributes.insert("appZoneId".into(), json!(field.value));
        if let Ok(value) = field.value.parse::<u32>() {
            attributes.insert("appZoneIdNumber".into(), json!(value));
        }
    }
    Ok(())
}

fn add_url_field(
    attribute_name: &str,
    source_name: &str,
    fields: &ParsedFields,
    attributes: &mut Map<String, Value>,
    provenance: &mut Map<String, Value>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let Some(field) = effective_field(fields, source_name, sink, stats)? else {
        return Ok(());
    };
    provenance.insert(attribute_name.into(), field_provenance(fields, field));
    let summary = safe_url_summary(&field.value);
    if summary["parseStatus"] != "parsed" {
        warn(
            sink,
            stats,
            "INVALID_OR_REDACTED_URL",
            format!(
                "{source_name} could not be represented as a parsed URL; only a secret-safe fingerprint was emitted"
            ),
        )?;
    }
    attributes.insert(attribute_name.into(), summary);
    Ok(())
}

fn add_package_family(
    fields: &ParsedFields,
    attributes: &mut Map<String, Value>,
    provenance: &mut Map<String, Value>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let Some(field) = effective_field(fields, "LastWriterPackageFamilyName", sink, stats)? else {
        return Ok(());
    };
    provenance.insert(
        "lastWriterPackageFamilyName".into(),
        field_provenance(fields, field),
    );
    if field.value.len() > 4096 || has_disallowed_control(&field.value) {
        attributes.insert(
            "lastWriterPackageFamilyName".into(),
            secret_safe_unparsed(&field.value, "invalid-package-family-name-redacted"),
        );
        warn(
            sink,
            stats,
            "INVALID_PACKAGE_FAMILY_NAME",
            "LastWriterPackageFamilyName was unsafe to emit verbatim and was represented by a fingerprint",
        )?;
    } else {
        attributes.insert("lastWriterPackageFamilyName".into(), json!(field.value));
    }
    Ok(())
}

fn field_provenance(fields: &ParsedFields, field: &ParsedField) -> Value {
    let occurrences = fields
        .get(field.source_name)
        .map(|values| {
            values
                .iter()
                .map(|value| location_json(&value.location))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json!({
        "coordinateSpace":"source",
        "sourceField":format!("ZoneTransfer.{}", field.source_name),
        "selection":"last occurrence",
        "occurrenceCount":occurrences.len(),
        "effective":location_json(&field.location),
        "occurrences":occurrences
    })
}

fn location_json(location: &FieldLocation) -> Value {
    json!({
        "coordinateSpace":"source",
        "lineNumber":location.line_number.to_string(),
        "lineByteOffset":location.line_offset.to_string(),
        "lineByteLength":location.line_length.to_string(),
        "byteOffset":location.value_offset.to_string(),
        "byteLength":location.value_length.to_string()
    })
}

fn zone_name(value: u32) -> &'static str {
    match value {
        0 => "local-machine",
        1 => "local-intranet",
        2 => "trusted-sites",
        3 => "internet",
        4 => "restricted-sites",
        _ => "unknown",
    }
}

fn safe_url_summary(value: &str) -> Value {
    let fingerprint = hex_sha256(value.as_bytes());
    let mut object = Map::new();
    object.insert("rawValueEmitted".into(), Value::Bool(false));
    object.insert("valueSha256".into(), Value::String(fingerprint));
    object.insert(
        "valueLengthBytes".into(),
        Value::String(value.len().to_string()),
    );
    object.insert(
        "redactionPolicy".into(),
        Value::String("userinfo, path, query, and fragment values are never emitted".into()),
    );
    if value.is_empty() || has_disallowed_control(value) {
        object.insert("parseStatus".into(), json!("invalid"));
        object.insert("safeDisplay".into(), json!("[redacted-invalid-url]"));
        return Value::Object(object);
    }
    let Ok(url) = Url::parse(value) else {
        object.insert("parseStatus".into(), json!("invalid"));
        object.insert("safeDisplay".into(), json!("[redacted-invalid-url]"));
        return Value::Object(object);
    };
    let scheme = url.scheme().to_ascii_lowercase();
    object.insert("parseStatus".into(), json!("parsed"));
    object.insert("scheme".into(), Value::String(scheme.clone()));
    let userinfo_redacted = !url.username().is_empty() || url.password().is_some();
    let path_redacted = !url.path().is_empty() && url.path() != "/";
    let query_redacted = url.query().is_some();
    let fragment_redacted = url.fragment().is_some();
    object.insert("userinfoRedacted".into(), json!(userinfo_redacted));
    object.insert("pathRedacted".into(), json!(path_redacted));
    object.insert("queryRedacted".into(), json!(query_redacted));
    object.insert("fragmentRedacted".into(), json!(fragment_redacted));

    if let Some(host) = url.host_str() {
        let lower_host = host.to_ascii_lowercase();
        object.insert("host".into(), Value::String(lower_host.clone()));
        let mut origin = format!("{scheme}://{lower_host}");
        if let Some(port) = url.port() {
            object.insert("port".into(), json!(port));
            use std::fmt::Write as _;
            let _ = write!(&mut origin, ":{port}");
        }
        let mut display = format!("{origin}/");
        object.insert("origin".into(), Value::String(origin));
        if path_redacted {
            display.push_str("[path-redacted]");
        }
        if query_redacted {
            display.push_str("?[query-redacted]");
        }
        if fragment_redacted {
            display.push_str("#[fragment-redacted]");
        }
        object.insert("safeDisplay".into(), Value::String(display));
    } else {
        object.insert(
            "safeDisplay".into(),
            Value::String(format!("{scheme}:[resource-redacted]")),
        );
    }
    Value::Object(object)
}

fn secret_safe_unparsed(value: &str, reason: &str) -> Value {
    json!({
        "rawValueEmitted":false,
        "valueSha256":hex_sha256(value.as_bytes()),
        "valueLengthBytes":value.len().to_string(),
        "redactionReason":reason
    })
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("{digest:x}")
}

fn has_disallowed_control(value: &str) -> bool {
    value
        .chars()
        .any(|character| character.is_control() || character == '\u{7f}')
}

fn extract_timestamps(metadata: &Map<String, Value>) -> (Map<String, Value>, Option<String>) {
    let mut output = Map::new();
    let mut downloaded = None;
    if let Some(timestamps) = metadata.get("timestamps").and_then(Value::as_object) {
        for name in ["downloaded", "created", "modified", "accessed", "changed"] {
            if let Some(value) = timestamps.get(name) {
                if let Some(timestamp) = canonical_timestamp(value, &format!("timestamps.{name}")) {
                    if name == "downloaded" {
                        downloaded = timestamp
                            .get("normalizedUtc")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                    }
                    output.insert(name.into(), timestamp);
                }
            }
        }
    }
    for (name, aliases) in [
        ("downloaded", &["download_time", "downloadTime"][..]),
        ("created", &["source_created_time", "sourceCreatedTime"][..]),
        (
            "modified",
            &["source_modified_time", "sourceModifiedTime"][..],
        ),
        (
            "accessed",
            &["source_accessed_time", "sourceAccessedTime"][..],
        ),
        ("changed", &["source_changed_time", "sourceChangedTime"][..]),
    ] {
        if output.contains_key(name) {
            continue;
        }
        for alias in aliases {
            if let Some(value) = metadata.get(*alias) {
                if let Some(timestamp) = canonical_timestamp(value, alias) {
                    if name == "downloaded" {
                        downloaded = timestamp
                            .get("normalizedUtc")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                    }
                    output.insert(name.into(), timestamp);
                    break;
                }
            }
        }
    }
    (output, downloaded)
}

fn canonical_timestamp(value: &Value, metadata_key: &str) -> Option<Value> {
    let mut result = Map::new();
    let (raw, normalized, epoch, unit, precision, timezone) =
        if let Some(object) = value.as_object() {
            let raw = object.get("raw").and_then(raw_scalar_string);
            let normalized = object
                .get("normalizedUtc")
                .or_else(|| object.get("normalized_utc"))
                .and_then(Value::as_str)
                .and_then(normalize_rfc3339);
            let epoch = object
                .get("epoch")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let unit = object
                .get("unit")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let precision = object
                .get("precision")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let timezone = object
                .get("timezone")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let calculated = normalized.or_else(|| {
                raw.as_deref()
                    .and_then(|raw| normalize_epoch(raw, epoch.as_deref(), unit.as_deref()))
            });
            (raw, calculated, epoch, unit, precision, timezone)
        } else {
            let raw = raw_scalar_string(value)?;
            let normalized = normalize_rfc3339(&raw);
            (Some(raw), normalized, None, None, None, None)
        };
    if raw.is_none() && normalized.is_none() {
        return None;
    }
    if let Some(raw) = raw {
        if raw.len() <= 256 {
            result.insert("raw".into(), json!(raw));
        }
    }
    if let Some(normalized) = normalized {
        result.insert("normalizedUtc".into(), json!(normalized));
    }
    for (name, value) in [
        ("epoch", epoch),
        ("unit", unit),
        ("precision", precision),
        ("timezone", timezone),
    ] {
        if let Some(value) = value.filter(|value| value.len() <= 64) {
            result.insert(name.into(), json!(value));
        }
    }
    result.insert("sourceField".into(), json!(metadata_key));
    result.insert(
        "provenance".into(),
        json!({
            "coordinateSpace":"inputMetadata",
            "metadataKey":metadata_key
        }),
    );
    Some(Value::Object(result))
}

fn normalize_rfc3339(value: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(value).ok().map(|timestamp| {
        timestamp
            .with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Nanos, true)
    })
}

fn normalize_epoch(raw: &str, epoch: Option<&str>, unit: Option<&str>) -> Option<String> {
    let value = raw.parse::<i128>().ok()?;
    let (seconds, nanos) = match (epoch?, unit?) {
        ("windows-filetime", "100ns") => {
            let unix_100ns = value.checked_sub(116_444_736_000_000_000)?;
            let seconds = unix_100ns.div_euclid(10_000_000);
            let nanos = unix_100ns.rem_euclid(10_000_000).checked_mul(100)?;
            (seconds, nanos)
        }
        ("unix", "seconds") => (value, 0),
        ("unix", "milliseconds") => (value.div_euclid(1_000), value.rem_euclid(1_000) * 1_000_000),
        ("unix", "microseconds") => (
            value.div_euclid(1_000_000),
            value.rem_euclid(1_000_000) * 1_000,
        ),
        ("unix", "nanoseconds") => (
            value.div_euclid(1_000_000_000),
            value.rem_euclid(1_000_000_000),
        ),
        _ => return None,
    };
    let seconds = i64::try_from(seconds).ok()?;
    let nanos = u32::try_from(nanos).ok()?;
    DateTime::<Utc>::from_timestamp(seconds, nanos)
        .map(|timestamp| timestamp.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

fn raw_scalar_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn metadata_string<'a>(metadata: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
}

fn metadata_value<'a>(metadata: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|key| metadata.get(*key))
}

fn warn(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: impl Into<String>,
    message: impl Into<String>,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message: message.into(),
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
