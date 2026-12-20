use std::{
    fs::File,
    io::{ErrorKind, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Number, Value};

use crate::{
    exif_metadata,
    format::{self, ImageFormat, inspect},
    iptc,
    metadata::MetadataResult,
    model::{
        Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
        Provenance, Warning,
    },
    time::TimestampEvidence,
    xmp,
};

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

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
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

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.into()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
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
    let bytes = read_bounded(input, metadata.len(), config, &cancelled, sink)?;
    parse_image_bytes(input, &bytes, metadata.len(), config, &cancelled, sink)
}

/// Zero-temp-file in-memory variant of [`parse_input`] for complete file bytes.
pub fn parse_input_bytes(
    input: &InputMessage,
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let file_size = bytes.len() as u64;
    if file_size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: file_size,
            limit: config.max_input_bytes,
        });
    }
    parse_image_bytes(input, bytes, file_size, config, &cancelled, sink)
}

fn parse_image_bytes(
    input: &InputMessage,
    bytes: &[u8],
    file_size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let mut container = inspect(bytes, config.max_xmp_bytes).ok_or_else(|| {
        PluginError::UnsupportedInput("file signature is not a supported image container".into())
    })?;
    sink.progress(file_size, Some(file_size), "Image container identified")?;

    let timezone_offset =
        metadata_timezone_offset(input).or(config.default_timezone_offset_minutes);
    let supports_exif = matches!(
        container.format,
        ImageFormat::Jpeg
            | ImageFormat::Tiff
            | ImageFormat::Png
            | ImageFormat::WebP
            | ImageFormat::Heif
            | ImageFormat::Avif
    );
    let exif = if supports_exif {
        exif_metadata::parse(bytes, config.max_text_bytes, timezone_offset)
    } else {
        MetadataResult::default()
    };
    check_cancelled(cancelled)?;
    let xmp = xmp::parse_packets(
        &container.xmp_packets,
        config.max_text_bytes,
        timezone_offset,
    );
    check_cancelled(cancelled)?;
    let iptc = iptc::parse_packets(
        &container.iptc_packets,
        config.max_text_bytes,
        timezone_offset,
    );
    check_cancelled(cancelled)?;

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..ParseStats::default()
    };
    for warning in exif
        .warnings
        .iter()
        .chain(xmp.warnings.iter())
        .chain(iptc.warnings.iter())
    {
        sink.warning(warning.clone())?;
        stats.warnings += 1;
    }

    let timestamp = exif
        .timestamp
        .clone()
        .or_else(|| xmp.timestamp.clone())
        .or_else(|| iptc.timestamp.clone());
    let geo = exif.geo.or(xmp.geo);
    let dimensions = container.dimensions.or(exif.dimensions).or(xmp.dimensions);
    let mut fields = exif.fields.clone();
    fields.extend(xmp.fields.iter().cloned());
    fields.extend(iptc.fields.iter().cloned());
    fields.sort();
    fields.dedup();

    let mut metadata_sources = Vec::new();
    if has_metadata(&exif) {
        metadata_sources.push("EXIF");
        stats.metadata_sources.insert("EXIF".into(), 1);
    }
    if has_metadata(&xmp) {
        metadata_sources.push("XMP");
        stats.metadata_sources.insert("XMP".into(), 1);
    }
    if has_metadata(&iptc) {
        metadata_sources.push("IPTC-IIM");
        stats.metadata_sources.insert("IPTC-IIM".into(), 1);
    }

    let source = source_path(input);
    let mut attributes = Map::new();
    attributes.insert("source_path".into(), Value::String(source.clone()));
    attributes.insert("file_size".into(), Value::from(file_size));
    attributes.insert(
        "container_format".into(),
        Value::String(container.format.name().into()),
    );
    attributes.insert(
        "mime_type".into(),
        Value::String(container.format.mime_type().into()),
    );
    attributes.insert(
        "metadata_sources".into(),
        Value::Array(
            metadata_sources
                .iter()
                .map(|value| Value::String((*value).into()))
                .collect(),
        ),
    );
    attributes.insert(
        "has_embedded_thumbnail".into(),
        Value::Bool(exif.has_thumbnail),
    );
    attributes.insert("geolocation_ready".into(), Value::Bool(geo.is_some()));
    if let Some(file_name) = source.rsplit('/').next().filter(|name| !name.is_empty()) {
        attributes.insert("file_name".into(), Value::String(file_name.into()));
    }
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    if let Some((width, height)) = dimensions {
        attributes.insert("width_px".into(), Value::from(width));
        attributes.insert("height_px".into(), Value::from(height));
        if let Some(value) = Number::from_f64(width as f64 / height as f64) {
            attributes.insert("aspect_ratio".into(), Value::Number(value));
        }
        if let Some(value) = Number::from_f64(width as f64 * height as f64 / 1_000_000.0) {
            attributes.insert("megapixels".into(), Value::Number(value));
        }
    }
    if !exif.values.is_empty() {
        attributes.insert("exif".into(), Value::Object(exif.values.clone()));
    }
    if !xmp.values.is_empty() {
        attributes.insert("xmp".into(), Value::Object(xmp.values.clone()));
    }
    if !iptc.values.is_empty() {
        attributes.insert("iptc".into(), Value::Object(iptc.values.clone()));
    }
    copy_canonical_text(&mut attributes, "camera_make", [&exif, &xmp]);
    copy_canonical_text(&mut attributes, "camera_model", [&exif, &xmp]);
    copy_canonical_text(&mut attributes, "lens_make", [&exif, &xmp]);
    copy_canonical_text(&mut attributes, "lens_model", [&exif, &xmp]);
    copy_canonical_text(&mut attributes, "software", [&exif, &xmp]);
    add_timestamp_attributes(&mut attributes, timestamp.as_ref());
    if let Some(point) = geo {
        insert_float(&mut attributes, "latitude", point.latitude);
        insert_float(&mut attributes, "longitude", point.longitude);
        if let Some(altitude) = point.altitude_m {
            insert_float(&mut attributes, "altitude_m", altitude);
        }
        attributes.insert("coordinate_system".into(), Value::String("WGS84".into()));
    }

    let provenance = Provenance {
        source: source.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        container_format: container.format.name().into(),
        metadata_blocks: std::mem::take(&mut container.blocks),
        fields,
    };
    let artifact = Artifact {
        artifact_type: "media.image.metadata".into(),
        category: "media".into(),
        timestamp: timestamp
            .as_ref()
            .and_then(|timestamp| timestamp.utc.clone()),
        attributes: attributes.clone(),
        provenance: provenance.clone(),
        sensitivity: if geo.is_some() || !metadata_sources.is_empty() {
            "private".into()
        } else {
            "none".into()
        },
    };
    sink.artifact(artifact)?;
    stats.artifacts += 1;

    if let Some(point) = geo {
        let mut location = Map::new();
        location.insert("latitude".into(), number(point.latitude));
        location.insert("longitude".into(), number(point.longitude));
        if let Some(altitude) = point.altitude_m {
            location.insert("altitude_m".into(), number(altitude));
        }
        location.insert("coordinate_system".into(), Value::String("WGS84".into()));
        location.insert("source_media_path".into(), Value::String(source));
        location.insert(
            "location_kind".into(),
            Value::String("image_capture".into()),
        );
        add_timestamp_attributes(&mut location, timestamp.as_ref());
        if let Some(value) = attributes.get("camera_make") {
            location.insert("camera_make".into(), value.clone());
        }
        if let Some(value) = attributes.get("camera_model") {
            location.insert("camera_model".into(), value.clone());
        }
        sink.artifact(Artifact {
            artifact_type: "geo.location".into(),
            category: "location".into(),
            timestamp: timestamp
                .as_ref()
                .and_then(|timestamp| timestamp.utc.clone()),
            attributes: location,
            provenance,
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;
    }
    stats.formats.insert(container.format.name().to_owned(), 1);
    sink.progress(file_size, Some(file_size), "Image metadata parsed")?;
    Ok(stats)
}

fn read_bounded(
    input: &InputMessage,
    size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<Vec<u8>, PluginError> {
    const HEADER_PROBE_LEN: usize = 64;
    const READ_CHUNK: usize = 256 * 1024;

    let mut file = File::open(&input.staged_path)?;
    let mut header = [0u8; HEADER_PROBE_LEN];
    let mut header_len = 0usize;
    let mut eof_reached = false;
    while header_len < header.len() {
        check_cancelled(cancelled)?;
        match file.read(&mut header[header_len..]) {
            Ok(0) => {
                eof_reached = true;
                break;
            }
            Ok(count) => header_len += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(PluginError::Io(error)),
        }
    }
    if header_len as u64 > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: header_len as u64,
            limit: config.max_input_bytes,
        });
    }
    let needs_more_ftyp = !eof_reached
        && header_len == HEADER_PROBE_LEN
        && &header[4..8] == b"ftyp"
        && u32::from_be_bytes([header[0], header[1], header[2], header[3]]) > header_len as u32;
    if !needs_more_ftyp && format::detect(&header[..header_len]).is_none() {
        return Err(PluginError::UnsupportedInput(
            "file signature is not a supported image container".into(),
        ));
    }

    let capacity = usize::try_from(size)
        .map_err(|_| PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        })?
        .max(header_len);
    let mut output = vec![0u8; capacity];
    output[..header_len].copy_from_slice(&header[..header_len]);
    let mut pos = header_len;
    let mut next_progress = config.progress_interval_bytes;
    if pos >= next_progress {
        sink.progress(pos as u64, Some(size), "Reading bounded image input")?;
        next_progress = next_progress.saturating_add(config.progress_interval_bytes);
    }

    if !eof_reached {
        loop {
            check_cancelled(cancelled)?;
            if pos == output.len() {
                if pos as u64 >= config.max_input_bytes {
                    let mut probe = [0u8; 1];
                    match file.read(&mut probe) {
                        Ok(0) => break,
                        Ok(_) => {
                            return Err(PluginError::InputTooLarge {
                                actual: (pos as u64).saturating_add(1),
                                limit: config.max_input_bytes,
                            });
                        }
                        Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(error) => return Err(PluginError::Io(error)),
                    }
                }
                let max_remaining = (config.max_input_bytes - pos as u64) as usize;
                let extra = READ_CHUNK.min(max_remaining);
                output.resize(pos + extra, 0);
            }
            let end = (pos + READ_CHUNK).min(output.len());
            let count = match file.read(&mut output[pos..end]) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(PluginError::Io(error)),
            };
            pos += count;
            if pos as u64 > config.max_input_bytes {
                return Err(PluginError::InputTooLarge {
                    actual: pos as u64,
                    limit: config.max_input_bytes,
                });
            }
            if pos >= next_progress {
                sink.progress(pos as u64, Some(size), "Reading bounded image input")?;
                next_progress = next_progress.saturating_add(config.progress_interval_bytes);
            }
        }
    }
    output.truncate(pos);
    Ok(output)
}

fn has_metadata(metadata: &MetadataResult) -> bool {
    !metadata.values.is_empty()
        || metadata.timestamp.is_some()
        || metadata.geo.is_some()
        || metadata.has_thumbnail
}

fn copy_canonical_text<const N: usize>(
    target: &mut Map<String, Value>,
    key: &str,
    sources: [&MetadataResult; N],
) {
    if let Some(value) = sources
        .iter()
        .find_map(|source| source.values.get(key))
        .and_then(Value::as_str)
    {
        target.insert(key.into(), Value::String(value.into()));
    }
}

fn add_timestamp_attributes(
    target: &mut Map<String, Value>,
    timestamp: Option<&TimestampEvidence>,
) {
    let Some(timestamp) = timestamp else { return };
    target.insert(
        "captured_at_raw".into(),
        Value::String(timestamp.raw.clone()),
    );
    target.insert(
        "captured_at_normalized".into(),
        Value::String(timestamp.normalized.clone()),
    );
    target.insert(
        "captured_at_timezone_known".into(),
        Value::Bool(timestamp.timezone_known),
    );
    target.insert(
        "captured_at_source".into(),
        Value::String(timestamp.source.clone()),
    );
}

fn metadata_timezone_offset(input: &InputMessage) -> Option<i32> {
    ["timezone_offset_minutes", "timezoneOffsetMinutes"]
        .iter()
        .find_map(|key| input.metadata.get(*key))
        .and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
        })
        .and_then(|value| i32::try_from(value).ok())
        .filter(|value| (-1439..=1439).contains(value))
}

fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            input
                .staged_path
                .to_str()
                .unwrap_or("<non-utf8-staged-path>")
        })
        .replace('\\', "/")
}

fn insert_float(target: &mut Map<String, Value>, key: &str, value: f64) {
    if let Some(value) = Number::from_f64(value) {
        target.insert(key.into(), Value::Number(value));
    }
}

fn number(value: f64) -> Value {
    Number::from_f64(value)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn parse_input_bytes_matches_parse_input_for_png() {
        // Minimal valid 1x1 PNG header + IHDR + IEND.
        let png: Vec<u8> = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // signature
            0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', // IHDR length + type
            0x00, 0x00, 0x00, 0x01, // width = 1
            0x00, 0x00, 0x00, 0x01, // height = 1
            0x08, 0x02, 0x00, 0x00, 0x00, // 8-bit RGB
            0x90, 0x77, 0x53, 0xDE, // CRC
            0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', // IEND
            0xAE, 0x42, 0x60, 0x82, // CRC
        ];
        let mut fixture = NamedTempFile::new().unwrap();
        fixture.write_all(&png).unwrap();
        let config = ParseConfig::default();
        let input = InputMessage {
            input_id: "img-1".into(),
            object_id: Some(Value::from(7)),
            staged_path: fixture.path().to_path_buf(),
            companions: Vec::new(),
            metadata: Map::from_iter([(
                "source_path".into(),
                Value::String("/evidence/pixel.png".into()),
            )]),
        };
        let mut file_sink = CollectingSink::default();
        let file_stats =
            parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut file_sink).unwrap();
        let mut mem_sink = CollectingSink::default();
        let mem_stats = parse_input_bytes(
            &input,
            &png,
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut mem_sink,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&file_stats).unwrap(),
            serde_json::to_value(&mem_stats).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&file_sink.artifacts).unwrap(),
            serde_json::to_value(&mem_sink.artifacts).unwrap()
        );
    }
}
