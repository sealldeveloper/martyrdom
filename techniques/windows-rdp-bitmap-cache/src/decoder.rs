use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, json};
use sha2::{Digest, Sha256};

use crate::{
    model::{
        Artifact, CacheFormat, DecodeConfig, DecodeStats, DerivedFile, InputMessage,
        MAX_TILE_DIMENSION, PLUGIN_ID, PLUGIN_VERSION, PixelFormat, PluginError, Provenance,
        Warning, source_name, validate_output_directory,
    },
    rle::{decode_interleaved_rle, raw_to_rgba8888},
};

const RDP8_MAGIC: &[u8; 8] = b"RDP8bmp\0";
const RDP8_HEADER_LEN: usize = 12;
const RDP8_TILE_HEADER_LEN: usize = 12;
const BMC_FILE_HEADER_LEN: usize = 12;
const BMC_TILE_HEADER_LEN: usize = 16;

pub trait TileSink {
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

impl TileSink for CollectingSink {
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

pub fn decode_input(
    input: &InputMessage,
    config: &DecodeConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn TileSink,
) -> Result<DecodeStats, PluginError> {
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
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    if metadata.len() < RDP8_HEADER_LEN as u64 {
        return Err(PluginError::Malformed(
            "RDP bitmap cache file is smaller than the minimum 12-byte header".into(),
        ));
    }

    let file = File::open(&input.staged_path)?;
    let mut data = Vec::with_capacity((metadata.len() as usize).min(16 * 1024 * 1024));
    let mut limited = file.take(config.max_input_bytes + 1);
    limited.read_to_end(&mut data)?;
    if data.len() as u64 > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: data.len() as u64,
            limit: config.max_input_bytes,
        });
    }
    check_cancelled(&cancelled)?;

    let mut stats = DecodeStats {
        bytes_read: data.len() as u64,
        ..DecodeStats::default()
    };
    let source = source_name(input);
    let mut output_dir = config
        .output_directory
        .as_ref()
        .map(|root| PerInputOutputDir::new(root, &input.input_id));

    if data.starts_with(RDP8_MAGIC) {
        stats.cache_format = Some(CacheFormat::Rdp8PersistentCache);
        decode_rdp8(
            &data,
            input,
            &source,
            config,
            &cancelled,
            output_dir.as_mut(),
            sink,
            &mut stats,
        )?;
    } else if is_bin_filename(&input.staged_path, &source) {
        return Err(PluginError::Malformed(
            "invalid RDP8 persistent cache magic (expected \"RDP8bmp\\0\")".into(),
        ));
    } else {
        stats.cache_format = Some(CacheFormat::ClassicBmc);
        decode_classic_bmc(
            &data,
            input,
            &source,
            config,
            &cancelled,
            output_dir.as_mut(),
            sink,
            &mut stats,
        )?;
    }

    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn decode_rdp8(
    data: &[u8],
    input: &InputMessage,
    source: &str,
    config: &DecodeConfig,
    cancelled: &AtomicBool,
    mut output_dir: Option<&mut PerInputOutputDir>,
    sink: &mut dyn TileSink,
    stats: &mut DecodeStats,
) -> Result<(), PluginError> {
    let version = u32::from_le_bytes(data[8..12].try_into().unwrap());
    if !matches!(version, 1 | 0x0001_0000) {
        return Err(PluginError::Malformed(format!(
            "unsupported RDP8 persistent cache version 0x{version:08x}"
        )));
    }
    let schema_version = if version == 1 {
        "1".to_owned()
    } else {
        format!("0x{version:08x}")
    };

    let mut offset = RDP8_HEADER_LEN;
    let mut tile_index: u64 = 0;

    while offset < data.len() {
        check_cancelled(cancelled)?;
        if data.len() - offset < RDP8_TILE_HEADER_LEN {
            if stats.tiles_decoded > 0 && data[offset..].iter().all(|&b| b == 0) {
                break;
            }
            return Err(PluginError::Malformed(format!(
                "truncated RDP8 tile header at offset 0x{offset:x}"
            )));
        }

        let key = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        let width = u16::from_le_bytes(data[offset + 8..offset + 10].try_into().unwrap());
        let height = u16::from_le_bytes(data[offset + 10..offset + 12].try_into().unwrap());

        if key == 0 && width == 0 && height == 0 {
            if data[offset..].iter().all(|&b| b == 0) {
                stats.empty_tiles += 1;
                break;
            }
            return Err(PluginError::Malformed(format!(
                "zero-dimension RDP8 sentinel at offset 0x{offset:x} followed by non-zero data"
            )));
        }

        if width == 0 || height == 0 || width > MAX_TILE_DIMENSION || height > MAX_TILE_DIMENSION {
            return Err(PluginError::Malformed(format!(
                "RDP8 tile {tile_index} at offset 0x{offset:x} has out-of-bounds dimensions {width}x{height} (limit 1..={MAX_TILE_DIMENSION})"
            )));
        }

        let payload_len = (width as usize) * (height as usize) * 4;
        let data_offset = offset + RDP8_TILE_HEADER_LEN;
        let end_offset = data_offset
            .checked_add(payload_len)
            .ok_or_else(|| PluginError::Malformed("RDP8 tile offset overflow".into()))?;
        if end_offset > data.len() {
            return Err(PluginError::Malformed(format!(
                "truncated RDP8 tile {tile_index} pixel payload at offset 0x{offset:x} (need {payload_len} bytes, have {})",
                data.len() - data_offset
            )));
        }

        stats.records_seen += 1;
        if stats.tiles_decoded >= config.max_tiles {
            emit_tile_limit_warning(sink, stats, config.max_tiles)?;
            break;
        }

        let payload = &data[data_offset..end_offset];
        let (rgba, pixel_format) = raw_to_rgba8888(payload, width, height, 4, false)?;

        emit_decoded_tile(
            DecodedTile {
                cache_format: CacheFormat::Rdp8PersistentCache,
                schema_version: &schema_version,
                tile_index,
                key,
                width,
                height,
                pixel_format,
                compressed: false,
                entry_offset: offset as u64,
                entry_length: (RDP8_TILE_HEADER_LEN + payload_len) as u64,
                data_offset: data_offset as u64,
                data_length: payload_len as u64,
                rgba: &rgba,
            },
            input,
            source,
            config,
            cancelled,
            output_dir.as_deref_mut(),
            sink,
            stats,
        )?;

        tile_index += 1;
        offset = end_offset;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decode_classic_bmc(
    data: &[u8],
    input: &InputMessage,
    source: &str,
    config: &DecodeConfig,
    cancelled: &AtomicBool,
    mut output_dir: Option<&mut PerInputOutputDir>,
    sink: &mut dyn TileSink,
    stats: &mut DecodeStats,
) -> Result<(), PluginError> {
    let (mut offset, has_file_header, header_bpp_hint, schema_version) =
        parse_optional_bmc_file_header(data);
    let bpp_candidates = bpp_priority_from_name(&input.staged_path, source);

    if data.len() - offset < BMC_TILE_HEADER_LEN {
        if has_file_header && offset == data.len() {
            return Ok(());
        }
        return Err(PluginError::Malformed(
            "classic .bmc cache is smaller than a 16-byte tile cell header".into(),
        ));
    }

    let mut tile_index: u64 = 0;

    while offset < data.len() {
        check_cancelled(cancelled)?;
        if data.len() - offset < BMC_TILE_HEADER_LEN {
            if stats.tiles_decoded > 0 && data[offset..].iter().all(|&b| b == 0) {
                break;
            }
            return Err(PluginError::Malformed(format!(
                "truncated classic .bmc tile header at offset 0x{offset:x}"
            )));
        }

        let key = u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap());
        let width = u16::from_le_bytes(data[offset + 8..offset + 10].try_into().unwrap());
        let height = u16::from_le_bytes(data[offset + 10..offset + 12].try_into().unwrap());
        let size_field = u32::from_le_bytes(data[offset + 12..offset + 16].try_into().unwrap());

        if key == 0 && width == 0 && height == 0 && size_field == 0 {
            if data[offset..].iter().all(|&b| b == 0) && (stats.tiles_decoded > 0 || has_file_header)
            {
                stats.empty_tiles += 1;
                break;
            }
            return Err(PluginError::Malformed(format!(
                "invalid zero classic .bmc cell header at offset 0x{offset:x}"
            )));
        }

        if width == 0 || height == 0 || width > MAX_TILE_DIMENSION || height > MAX_TILE_DIMENSION {
            return Err(PluginError::Malformed(format!(
                "classic .bmc tile {tile_index} at offset 0x{offset:x} has out-of-bounds dimensions {width}x{height} (limit 1..={MAX_TILE_DIMENSION})"
            )));
        }

        let pixels = (width as usize) * (height as usize);
        let max_raw = pixels * 4;
        let (payload_len, field_bpp_hint, field_compressed_hint) =
            parse_bmc_size_field(size_field, max_raw)?;

        if payload_len == 0 {
            stats.records_seen += 1;
            stats.empty_tiles += 1;
            offset += BMC_TILE_HEADER_LEN;
            continue;
        }

        let data_offset = offset + BMC_TILE_HEADER_LEN;
        let end_offset = data_offset
            .checked_add(payload_len)
            .ok_or_else(|| PluginError::Malformed("classic .bmc tile offset overflow".into()))?;
        if end_offset > data.len() {
            return Err(PluginError::Malformed(format!(
                "truncated classic .bmc tile {tile_index} payload at offset 0x{offset:x} (need {payload_len} bytes, have {})",
                data.len() - data_offset
            )));
        }

        stats.records_seen += 1;
        if stats.tiles_decoded >= config.max_tiles {
            emit_tile_limit_warning(sink, stats, config.max_tiles)?;
            break;
        }

        let payload = &data[data_offset..end_offset];
        let effective_bpp_hint = field_bpp_hint.or(header_bpp_hint);
        let (rgba, pixel_format, compressed) = decode_bmc_tile_payload(
            payload,
            width,
            height,
            effective_bpp_hint,
            field_compressed_hint,
            bpp_candidates,
        )?;

        emit_decoded_tile(
            DecodedTile {
                cache_format: CacheFormat::ClassicBmc,
                schema_version: &schema_version,
                tile_index,
                key,
                width,
                height,
                pixel_format,
                compressed,
                entry_offset: offset as u64,
                entry_length: (BMC_TILE_HEADER_LEN + payload_len) as u64,
                data_offset: data_offset as u64,
                data_length: payload_len as u64,
                rgba: &rgba,
            },
            input,
            source,
            config,
            cancelled,
            output_dir.as_deref_mut(),
            sink,
            stats,
        )?;

        tile_index += 1;
        offset = end_offset;
    }

    Ok(())
}

fn parse_optional_bmc_file_header(data: &[u8]) -> (usize, bool, Option<usize>, String) {
    if data.len() >= BMC_FILE_HEADER_LEN
        && (data.starts_with(b"BMC\0") || data.starts_with(b"BMC1") || data.starts_with(b"BMC2"))
    {
        let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let flags = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let bpp_hint = match flags & 0xFF {
            2 | 16 => Some(2),
            3 | 24 => Some(3),
            4 | 32 => Some(4),
            _ => None,
        };
        return (BMC_FILE_HEADER_LEN, true, bpp_hint, format!("bmc-v{version}"));
    }
    (0, false, None, "bmc".to_owned())
}

fn parse_bmc_size_field(
    size_field: u32,
    max_raw: usize,
) -> Result<(usize, Option<usize>, Option<bool>), PluginError> {
    if (size_field as usize) <= max_raw {
        return Ok((size_field as usize, None, None));
    }

    // Check high-byte flags/bpp encoding: [flags/bpp: u8 | payload_len: u24]
    let high8 = (size_field >> 24) as u8;
    let low24 = (size_field & 0x00FF_FFFF) as usize;
    if high8 != 0 && low24 > 0 && low24 <= max_raw {
        let compressed_flag = (high8 & 0x80) != 0;
        let bpp_code = high8 & 0x3F;
        let bpp = match bpp_code {
            2 | 16 => Some(2),
            3 | 24 => Some(3),
            4 | 32 => Some(4),
            0 if compressed_flag => None,
            _ => {
                return Err(PluginError::Malformed(format!(
                    "unrecognized classic .bmc high-byte flags 0x{high8:02x}"
                )));
            }
        };
        return Ok((
            low24,
            bpp,
            if compressed_flag { Some(true) } else { None },
        ));
    }

    // Check high-16 flags/bpp encoding: [flags/bpp: u16 | payload_len: u16]
    let high16 = (size_field >> 16) as u16;
    let low16 = (size_field & 0xFFFF) as usize;
    if high16 != 0 && low16 > 0 && low16 <= max_raw {
        let compressed_flag = (high16 & 0x8000) != 0 || (high16 & 0x0100) != 0;
        let bpp_code = high16 & 0x00FF;
        let bpp = match bpp_code {
            2 | 16 => Some(2),
            3 | 24 => Some(3),
            4 | 32 => Some(4),
            0 if compressed_flag => None,
            _ => {
                return Err(PluginError::Malformed(format!(
                    "unrecognized classic .bmc high-word flags 0x{high16:04x}"
                )));
            }
        };
        return Ok((
            low16,
            bpp,
            if compressed_flag { Some(true) } else { None },
        ));
    }

    Err(PluginError::Malformed(format!(
        "classic .bmc tile size 0x{size_field:08x} exceeds maximum tile payload ({max_raw} bytes)"
    )))
}

fn decode_bmc_tile_payload(
    payload: &[u8],
    width: u16,
    height: u16,
    bpp_hint: Option<usize>,
    compressed_hint: Option<bool>,
    bpp_candidates: [usize; 3],
) -> Result<(Vec<u8>, PixelFormat, bool), PluginError> {
    let pixels = (width as usize) * (height as usize);

    if compressed_hint == Some(true) {
        if let Some(bpp) = bpp_hint {
            let raw = decode_interleaved_rle(payload, width, height, bpp)?;
            let (rgba, format) = raw_to_rgba8888(&raw, width, height, bpp, true)?;
            return Ok((rgba, format, true));
        }
        return try_rle_candidates(payload, width, height, bpp_candidates);
    }

    if let Some(bpp) = bpp_hint {
        let uncompressed_len = pixels * bpp;
        if payload.len() == uncompressed_len {
            let (rgba, format) = raw_to_rgba8888(payload, width, height, bpp, true)?;
            return Ok((rgba, format, false));
        }
        if payload.len() < uncompressed_len {
            let raw = decode_interleaved_rle(payload, width, height, bpp)?;
            let (rgba, format) = raw_to_rgba8888(&raw, width, height, bpp, true)?;
            return Ok((rgba, format, true));
        }
        return Err(PluginError::Malformed(format!(
            "classic .bmc tile payload ({} bytes) exceeds uncompressed {}x{}x{} ({uncompressed_len} bytes)",
            payload.len(),
            width,
            height,
            bpp
        )));
    }

    // Infer bpp from exact uncompressed size match first.
    if payload.len() == pixels * 4 {
        let (rgba, format) = raw_to_rgba8888(payload, width, height, 4, true)?;
        return Ok((rgba, format, false));
    }
    if payload.len() == pixels * 3 {
        let (rgba, format) = raw_to_rgba8888(payload, width, height, 3, true)?;
        return Ok((rgba, format, false));
    }
    if payload.len() == pixels * 2 {
        let (rgba, format) = raw_to_rgba8888(payload, width, height, 2, true)?;
        return Ok((rgba, format, false));
    }

    // Payload is smaller than uncompressed size: attempt MS-RDPBCGR Interleaved RLE.
    try_rle_candidates(payload, width, height, bpp_candidates)
}

fn try_rle_candidates(
    payload: &[u8],
    width: u16,
    height: u16,
    bpp_candidates: [usize; 3],
) -> Result<(Vec<u8>, PixelFormat, bool), PluginError> {
    let pixels = (width as usize) * (height as usize);
    let mut last_error: Option<PluginError> = None;

    for bpp in bpp_candidates {
        if payload.len() >= pixels * bpp {
            continue;
        }
        match decode_interleaved_rle(payload, width, height, bpp) {
            Ok(raw) => {
                let (rgba, format) = raw_to_rgba8888(&raw, width, height, bpp, true)?;
                return Ok((rgba, format, true));
            }
            Err(error) => last_error = Some(error),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        PluginError::Malformed(format!(
            "classic .bmc tile payload ({} bytes) does not match raw or RLE encoding for {}x{}",
            payload.len(),
            width,
            height
        ))
    }))
}

fn bpp_priority_from_name(staged_path: &Path, source: &str) -> [usize; 3] {
    let candidate = Path::new(source)
        .file_name()
        .or_else(|| staged_path.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if candidate.contains("bcache22") || candidate.contains("16bpp") {
        [2, 4, 3]
    } else if candidate.contains("bcache23") || candidate.contains("24bpp") {
        [3, 4, 2]
    } else if candidate.contains("bcache24") || candidate.contains("32bpp") {
        [4, 3, 2]
    } else {
        [2, 3, 4]
    }
}

fn is_bin_filename(staged_path: &Path, source: &str) -> bool {
    let ext_matches = |path: &Path| {
        path.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
    };
    ext_matches(Path::new(source)) || ext_matches(staged_path)
}

struct DecodedTile<'a> {
    cache_format: CacheFormat,
    schema_version: &'a str,
    tile_index: u64,
    key: u64,
    width: u16,
    height: u16,
    pixel_format: PixelFormat,
    compressed: bool,
    entry_offset: u64,
    entry_length: u64,
    data_offset: u64,
    data_length: u64,
    rgba: &'a [u8],
}

#[allow(clippy::too_many_arguments)]
fn emit_decoded_tile(
    tile: DecodedTile<'_>,
    input: &InputMessage,
    source: &str,
    config: &DecodeConfig,
    cancelled: &AtomicBool,
    output_dir: Option<&mut PerInputOutputDir>,
    sink: &mut dyn TileSink,
    stats: &mut DecodeStats,
) -> Result<(), PluginError> {
    check_cancelled(cancelled)?;
    let key_hex = format!("{:016x}", tile.key);

    let mut attributes = Map::new();
    attributes.insert("cache_format".into(), json!(tile.cache_format.as_str()));
    attributes.insert("tile_index".into(), json!(tile.tile_index));
    attributes.insert("tile_key_hex".into(), json!(key_hex));
    attributes.insert("width".into(), json!(tile.width));
    attributes.insert("height".into(), json!(tile.height));
    attributes.insert("bpp".into(), json!(tile.pixel_format.bits_per_pixel()));
    attributes.insert(
        "bytes_per_pixel".into(),
        json!(tile.pixel_format.bytes_per_pixel()),
    );
    attributes.insert("pixel_format".into(), json!(tile.pixel_format.as_str()));
    attributes.insert("compressed".into(), json!(tile.compressed));
    attributes.insert("raw_payload_bytes".into(), json!(tile.data_length));

    if let Some(dir) = output_dir {
        let png_bytes = encode_png(tile.rgba, tile.width, tile.height)?;
        let projected_bytes = stats
            .derived_bytes
            .checked_add(png_bytes.len() as u64)
            .ok_or_else(|| PluginError::ExportFailed("derived byte count overflow".into()))?;
        if projected_bytes > config.max_derived_bytes {
            return Err(PluginError::ExportFailed(format!(
                "derived PNG output exceeds configured {} byte limit",
                config.max_derived_bytes
            )));
        }

        let sha256 = hex::encode(Sha256::digest(&png_bytes));
        let filename = format!("tile-{:06}-{key_hex}.png", tile.tile_index);
        let (relative_path, full_path) = dir.write_tile_file(&filename, &png_bytes)?;
        stats.derived_bytes = projected_bytes;
        stats.derived_files += 1;

        sink.derived_file(DerivedFile {
            path: full_path,
            relative_path: relative_path.clone(),
            name: filename,
            relationship: "rdp_cache_tile",
            mime_type: "image/png",
            parent_container: source.to_owned(),
            size: png_bytes.len() as u64,
            sha256: sha256.clone(),
            source_offset: tile.entry_offset,
            source_length: tile.entry_length,
        })?;

        attributes.insert("sha256".into(), json!(sha256));
        attributes.insert("png_bytes".into(), json!(png_bytes.len() as u64));
        attributes.insert("derived_relative_path".into(), json!(relative_path));
        attributes.insert("materialized".into(), json!(true));
    } else {
        let sha256 = hex::encode(Sha256::digest(tile.rgba));
        attributes.insert("sha256".into(), json!(sha256));
        attributes.insert("materialized".into(), json!(false));
    }

    let artifact = Artifact {
        artifact_type: "windows.rdp_bitmap_tile".into(),
        category: "remote-access".into(),
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            source_object_id: input.object_id.clone(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: tile.cache_format.as_str().into(),
            schema_version: tile.schema_version.to_owned(),
            locator: format!("tile[{}]@0x{:08x}", tile.tile_index, tile.entry_offset),
            byte_offset: tile.entry_offset,
            byte_length: tile.entry_length,
            data_byte_offset: tile.data_offset,
            data_byte_length: tile.data_length,
        },
        sensitivity: "private".into(),
    };

    sink.artifact(artifact)?;
    stats.artifacts += 1;
    stats.tiles_decoded += 1;

    if stats.tiles_decoded % config.progress_interval == 0 {
        sink.progress(
            stats.tiles_decoded,
            None,
            &format!("decoded {} RDP bitmap tiles", stats.tiles_decoded),
        )?;
    }

    Ok(())
}

fn encode_png(rgba: &[u8], width: u16, height: u16) -> Result<Vec<u8>, PluginError> {
    let mut buffer = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut buffer, u32::from(width), u32::from(height));
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|error| PluginError::ExportFailed(format!("PNG header encode failed: {error}")))?;
        writer
            .write_image_data(rgba)
            .map_err(|error| PluginError::ExportFailed(format!("PNG image encode failed: {error}")))?;
    }
    Ok(buffer)
}

fn emit_tile_limit_warning(
    sink: &mut dyn TileSink,
    stats: &mut DecodeStats,
    limit: u64,
) -> Result<(), PluginError> {
    stats.truncated = true;
    stats.warnings += 1;
    sink.warning(Warning {
        code: "TILE_LIMIT_REACHED".into(),
        message: format!("stopped decoding after reaching configured maxTiles limit ({limit})"),
    })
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
        let dir_name = format!("rdp-{}", &digest[..24]);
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

    fn write_tile_file(
        &mut self,
        filename: &str,
        bytes: &[u8],
    ) -> Result<(String, PathBuf), PluginError> {
        self.ensure_created()?;
        let target = self.dir_path.join(filename);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&target).map_err(|error| {
            PluginError::ExportFailed(format!("unable to create derived PNG file: {error}"))
        })?;
        let write_result = (|| -> std::io::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(error) = write_result {
            drop(file);
            let _ = fs::remove_file(&target);
            return Err(PluginError::ExportFailed(format!(
                "unable to write derived PNG file: {error}"
            )));
        }
        Ok((format!("{}/{filename}", self.dir_name), target))
    }
}
