//! Bounded, inert native Application/Preview materialization from evidence bytes.
//!
//! This module has no filesystem, URL, browser, or HTML-rendering operations.
//! Integration contract (run on the native worker, **not** the GUI render thread):
//! 1. Require an indexed regular file. Raster images need a known
//!    `FileRecord.size` and reject files above `MAX_IMAGE_BYTES` before reads;
//!    HTML reads at most `MAX_HTML_BYTES` even when indexed size is unknown.
//! 2. Call `core.read_file_range(case_id, file_id, 0, requested)` and pass
//!    its `ContentSlice.bytes`, `.total`, `.offset`, `.mime_type` and indexed
//!    size/MIME to `PreviewEvidence`. A smaller range cap, changed file, short
//!    read, or MIME disagreement fails closed. Never silently omit bytes.
//! 3. Present HTML exclusively as literal source text, never as web content.

use std::collections::HashSet;
use std::io::Cursor;

use image::{ImageFormat, ImageReader, Limits};
use martyrdom_api::{
    NativeCore,
    models::{FileQuery, FileRecord},
};

use crate::bmp_preflight::{BmpPreflightError, check_bmp};
use crate::tiff_preflight::{TiffPreflightError, check_tiff};

pub const MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_HTML_BYTES: u64 = 1024 * 1024;
pub const MAX_DIMENSION: u32 = 4096;
pub const MAX_PIXELS: u64 = 1_048_576;
const MAX_DECODER_ALLOC: u64 = 32 * 1024 * 1024;

/// Metadata comes from the worker's `NativeCore::read_file_range`
/// result and the indexed file record, not a path or caller-supplied URL.
/// If the HTML index has no size, use the pinned reader's returned total as
/// `indexed_size`; raster images still require a known indexed size.
pub struct PreviewEvidence<'a> {
    pub bytes: &'a [u8],
    pub indexed_size: u64,
    pub returned_total: u64,
    pub returned_offset: u64,
    pub indexed_mime: &'a str,
    pub returned_mime: &'a str,
}

/// Straight (unpremultiplied) row-major RGBA8.
/// All lengths and dimensions are checked before this value can be returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RgbaPreview {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafePreview {
    Image(RgbaPreview),
    /// The original UTF-8 source. No parser, script interpreter or navigation.
    HtmlSource(String),
}

/// Explicitly bounded source preview, including a truthful partial-coverage
/// marker. The live web application reads only the first 1 MiB of large HTML
/// files; it does not require their whole contents before showing that prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlSourcePreview {
    pub text: String,
    pub byte_length: u64,
    pub total_length: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewError {
    UnsupportedMime,
    EvidenceMismatch,
    EncodedLimit,
    FormatMismatch,
    TruncatedOrMalformed,
    DimensionLimit,
    DecodeFailed,
    InvalidUtf8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Image(ImageFormat),
    Html,
}

/// A MIME-gated preflight limit. Call before any evidence read on both the
/// GUI scheduling path and the worker; the decoder checks it again.
pub fn max_bytes_for_mime(mime: &str) -> Option<u64> {
    max_bytes_for_file(mime, "")
}

/// The live Application dispatcher permits extension fallback only for a
/// generic MIME. An extension is a hint, not evidence that decoding is safe:
/// the bounded decoder still checks the actual byte signature/container.
pub fn max_bytes_for_file(mime: &str, name: &str) -> Option<u64> {
    match mime_kind_for_file(mime, name)? {
        Kind::Image(_) => Some(MAX_IMAGE_BYTES),
        Kind::Html => Some(MAX_HTML_BYTES),
    }
}

/// Pure, synchronous operation: caller MUST schedule it off the GUI render thread.
pub fn decode_preview(input: PreviewEvidence<'_>) -> Result<SafePreview, PreviewError> {
    decode_preview_for_file(input, "")
}

/// Decode a known regular file with a generic-MIME filename fallback. The
/// original indexed and returned MIME values remain separate and must both
/// resolve to the same bounded decoder; neither is rewritten or fabricated.
pub fn decode_preview_for_file(
    input: PreviewEvidence<'_>,
    name: &str,
) -> Result<SafePreview, PreviewError> {
    let kind = mime_kind_for_file(input.indexed_mime, name).ok_or(PreviewError::UnsupportedMime)?;
    if mime_kind_for_file(input.returned_mime, name) != Some(kind) {
        return Err(PreviewError::EvidenceMismatch);
    }
    let limit = match kind {
        Kind::Image(_) => MAX_IMAGE_BYTES,
        Kind::Html => MAX_HTML_BYTES,
    };
    if input.indexed_size > limit || input.bytes.len() as u64 > limit {
        return Err(PreviewError::EncodedLimit);
    }
    if input.returned_offset != 0
        || input.returned_total != input.indexed_size
        || u64::try_from(input.bytes.len()).ok() != Some(input.indexed_size)
    {
        return Err(PreviewError::EvidenceMismatch);
    }

    match kind {
        Kind::Html => {
            // A forged text/html label must not smuggle a recognized image into
            // the source-text path (notably GIF, whose magic is valid UTF-8).
            if image::guess_format(input.bytes).is_ok() {
                return Err(PreviewError::FormatMismatch);
            }
            let text = std::str::from_utf8(input.bytes).map_err(|_| PreviewError::InvalidUtf8)?;
            Ok(SafePreview::HtmlSource(text.to_owned()))
        }
        Kind::Image(format) => decode_image(input.bytes, format).map(SafePreview::Image),
    }
}

/// Decode at most the first `MAX_HTML_BYTES` from a trusted, positioned
/// content-range reply. Reject short/clamped reads and changed known indexed
/// size even if a plausible prefix was returned. An unknown HTML size is
/// bound to the pinned reader's total. The output is *literal source*;
/// a GUI must never interpret it as an HTML document or load its URLs.
pub fn decode_html_source(input: PreviewEvidence<'_>) -> Result<HtmlSourcePreview, PreviewError> {
    decode_html_source_for_file(input, "")
}

pub fn decode_html_source_for_file(
    input: PreviewEvidence<'_>,
    name: &str,
) -> Result<HtmlSourcePreview, PreviewError> {
    if mime_kind_for_file(input.indexed_mime, name) != Some(Kind::Html) {
        return Err(PreviewError::UnsupportedMime);
    }
    if mime_kind_for_file(input.returned_mime, name) != Some(Kind::Html)
        || input.returned_offset != 0
        || input.returned_total != input.indexed_size
    {
        return Err(PreviewError::EvidenceMismatch);
    }
    let requested = input.indexed_size.min(MAX_HTML_BYTES);
    if u64::try_from(input.bytes.len()).ok() != Some(requested) {
        return Err(PreviewError::EvidenceMismatch);
    }
    // Do not render a mislabeled recognized image as apparent HTML source.
    if image::guess_format(input.bytes).is_ok() {
        return Err(PreviewError::FormatMismatch);
    }
    // The live TextDecoder uses non-fatal UTF-8 decoding for forensic source;
    // preserving replacement characters prevents losing the rest of a page
    // just because the bounded prefix ends inside a multibyte sequence.
    Ok(HtmlSourcePreview {
        text: String::from_utf8_lossy(input.bytes).into_owned(),
        byte_length: requested,
        total_length: input.indexed_size,
        truncated: requested < input.indexed_size,
    })
}

/// Look up an indexed regular file in `core`, read its bounded bytes, and
/// materialize a safe raster image or inert HTML source preview.
pub fn decode_indexed_file(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    max_bytes: u64,
) -> Result<SafePreview, String> {
    if max_bytes == 0 {
        return Err("Byte reads are disabled".into());
    }
    let file = lookup_file(core, case_id, file_id)?;
    if file.kind != "file" {
        return Err("Preview requires a regular file".into());
    }
    let kind = mime_kind_for_file(&file.mime_type, &file.name)
        .ok_or_else(|| "Unsupported preview format".to_owned())?;
    let format_limit = match kind {
        Kind::Image(_) => MAX_IMAGE_BYTES,
        Kind::Html => MAX_HTML_BYTES,
    };
    let effective_limit = format_limit.min(max_bytes);

    match kind {
        Kind::Image(_) => {
            let size = file
                .size
                .ok_or_else(|| "Image preview requires a known file size".to_owned())?;
            if size > effective_limit {
                return Err(format!(
                    "Image exceeds preview byte limit ({effective_limit} bytes)"
                ));
            }
            if size == 0 {
                return Err("Image is empty".into());
            }
            let mut bytes = Vec::with_capacity(size as usize);
            let mut returned_mime = String::new();
            while (bytes.len() as u64) < size {
                let offset = bytes.len() as u64;
                let length = (size - offset).min(effective_limit).min(1024 * 1024);
                let part = core
                    .read_file_range(case_id, file_id, offset, length)
                    .map_err(|e| e.to_string())?;
                if part.offset != offset
                    || part.total != size
                    || part.bytes.is_empty()
                    || part.bytes.len() as u64 > length
                {
                    return Err("Inconsistent evidence range".into());
                }
                if offset == 0 {
                    returned_mime = part.mime_type;
                } else if returned_mime != part.mime_type {
                    return Err("Evidence MIME changed".into());
                }
                bytes.extend_from_slice(&part.bytes);
            }
            decode_preview_for_file(
                PreviewEvidence {
                    bytes: &bytes,
                    indexed_size: size,
                    returned_total: size,
                    returned_offset: 0,
                    indexed_mime: &file.mime_type,
                    returned_mime: &returned_mime,
                },
                &file.name,
            )
            .map_err(|e| format!("Preview unavailable: {e:?}"))
        }
        Kind::Html => {
            if let Some(size) = file.size
                && size > max_bytes
                && max_bytes < MAX_HTML_BYTES
            {
                return Err(format!(
                    "HTML exceeds preview byte limit ({max_bytes} bytes)"
                ));
            }
            let first_req = file
                .size
                .map_or(effective_limit, |s| s.min(effective_limit))
                .max(1)
                .min(1024 * 1024);
            let first = core
                .read_file_range(case_id, file_id, 0, first_req)
                .map_err(|e| e.to_string())?;
            if first.offset != 0 || first.bytes.len() as u64 > first_req {
                return Err("Inconsistent evidence range".into());
            }
            if file.size.is_some_and(|s| s != first.total) {
                return Err("Evidence size changed".into());
            }
            let total = first.total;
            if total > max_bytes && max_bytes < MAX_HTML_BYTES {
                return Err(format!(
                    "HTML exceeds preview byte limit ({max_bytes} bytes)"
                ));
            }
            let returned_mime = first.mime_type;
            let target = total.min(effective_limit);
            let mut bytes = Vec::with_capacity(target as usize);
            bytes.extend_from_slice(&first.bytes);
            while (bytes.len() as u64) < target {
                let offset = bytes.len() as u64;
                let length = (target - offset).min(1024 * 1024);
                let part = core
                    .read_file_range(case_id, file_id, offset, length)
                    .map_err(|e| e.to_string())?;
                if part.offset != offset
                    || part.total != total
                    || part.mime_type != returned_mime
                    || part.bytes.is_empty()
                    || part.bytes.len() as u64 > length
                {
                    return Err("Inconsistent evidence range".into());
                }
                bytes.extend_from_slice(&part.bytes);
            }
            decode_html_source_for_file(
                PreviewEvidence {
                    bytes: &bytes,
                    indexed_size: total,
                    returned_total: total,
                    returned_offset: 0,
                    indexed_mime: &file.mime_type,
                    returned_mime: &returned_mime,
                },
                &file.name,
            )
            .map(|preview| SafePreview::HtmlSource(preview.text))
            .map_err(|e| format!("Preview unavailable: {e:?}"))
        }
    }
}

fn lookup_file(core: &NativeCore, case_id: &str, file_id: &str) -> Result<FileRecord, String> {
    if file_id.is_empty() {
        return Err("File ID is required".into());
    }
    let mut cursor = None;
    let mut seen = HashSet::new();
    loop {
        let page = core
            .list_files(
                case_id,
                FileQuery {
                    cursor: cursor.take(),
                    limit: Some(500),
                    ..Default::default()
                },
            )
            .map_err(|e| format!("Cannot look up file: {e}"))?;
        if let Some(file) = page.items.into_iter().find(|f| f.id == file_id) {
            return Ok(file);
        }
        let Some(next) = page.next_cursor else {
            return Err(format!("File not found: {file_id}"));
        };
        if next.is_empty() || !seen.insert(next.clone()) {
            return Err("Invalid file listing cursor".into());
        }
        cursor = Some(next);
    }
}

fn mime_kind_for_file(mime: &str, name: &str) -> Option<Kind> {
    if let Some(kind) = mime_kind(mime) {
        return Some(kind);
    }
    use crate::application_dispatch::{ApplicationViewerKind, infer_application_viewer_kind};
    match infer_application_viewer_kind(mime, name) {
        ApplicationViewerKind::Html => Some(Kind::Html),
        ApplicationViewerKind::Image => {
            let base = name.rsplit(['/', '\\']).next()?;
            let ext = base.rsplit_once('.')?.1.to_ascii_lowercase();
            let format = match ext.as_str() {
                "bmp" => ImageFormat::Bmp,
                "gif" => ImageFormat::Gif,
                "jpeg" | "jpg" => ImageFormat::Jpeg,
                "png" => ImageFormat::Png,
                "tif" | "tiff" => ImageFormat::Tiff,
                "webp" => ImageFormat::WebP,
                _ => return None,
            };
            Some(Kind::Image(format))
        }
        // The dispatch model lists several additional viewers. This module
        // must not pretend that unsupported native parsers/playback exist.
        _ => None,
    }
}

fn mime_kind(mime: &str) -> Option<Kind> {
    // Match the live application dispatcher: only the normalized media type
    // determines the viewer. Parameters never grant execution, URL loading or
    // a different decoder; HTML remains literal non-fatal UTF-8 source text.
    let media_type = mime.split(';').next()?.trim();
    let kind = if media_type.eq_ignore_ascii_case("image/bmp")
        || media_type.eq_ignore_ascii_case("image/x-ms-bmp")
    {
        Kind::Image(ImageFormat::Bmp)
    } else if media_type.eq_ignore_ascii_case("image/png") {
        Kind::Image(ImageFormat::Png)
    } else if media_type.eq_ignore_ascii_case("image/jpeg")
        || media_type.eq_ignore_ascii_case("image/jpg")
    {
        Kind::Image(ImageFormat::Jpeg)
    } else if media_type.eq_ignore_ascii_case("image/gif") {
        Kind::Image(ImageFormat::Gif)
    } else if media_type.eq_ignore_ascii_case("image/webp") {
        Kind::Image(ImageFormat::WebP)
    } else if media_type.eq_ignore_ascii_case("image/tiff") {
        Kind::Image(ImageFormat::Tiff)
    } else if media_type.eq_ignore_ascii_case("image/x-icon")
        || media_type.eq_ignore_ascii_case("image/vnd.microsoft.icon")
        || media_type.eq_ignore_ascii_case("image/ico")
    {
        Kind::Image(ImageFormat::Ico)
    } else if media_type.eq_ignore_ascii_case("text/html")
        || media_type.eq_ignore_ascii_case("application/xhtml+xml")
    {
        Kind::Html
    } else {
        return None;
    };
    Some(kind)
}

fn decoder_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIMENSION);
    limits.max_image_height = Some(MAX_DIMENSION);
    // Allocation limit is best effort in image 0.25.10; the strict dimension
    // limits, pre-decode pixel check and encoded cap are separately mandatory.
    limits.max_alloc = Some(MAX_DECODER_ALLOC);
    limits
}

fn dimensions_len(width: u32, height: u32) -> Result<usize, PreviewError> {
    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(PreviewError::DimensionLimit);
    }
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or(PreviewError::DimensionLimit)?;
    if pixels > MAX_PIXELS {
        return Err(PreviewError::DimensionLimit);
    }
    let bytes = pixels.checked_mul(4).ok_or(PreviewError::DimensionLimit)?;
    usize::try_from(bytes).map_err(|_| PreviewError::DimensionLimit)
}

fn decode_image(bytes: &[u8], expected: ImageFormat) -> Result<RgbaPreview, PreviewError> {
    // image::guess_format only recognizes signatures; it does NOT prove file
    // integrity. The container checks and bounded decoder below are both needed.
    if image::guess_format(bytes).ok() != Some(expected) {
        return Err(PreviewError::FormatMismatch);
    }
    // TIFF's decoder parses and materializes its IFD during construction,
    // before ImageReader can apply its allocation limits. Preflight the
    // complete container before either decoder pass, just as for BMP.
    let checked_dimensions = match expected {
        ImageFormat::Bmp => Some(check_bmp(bytes).map_err(|error| match error {
            BmpPreflightError::EncodedLimit => PreviewError::EncodedLimit,
            BmpPreflightError::DimensionLimit => PreviewError::DimensionLimit,
            _ => PreviewError::TruncatedOrMalformed,
        })?),
        ImageFormat::Tiff => Some(check_tiff(bytes).map_err(|error| match error {
            TiffPreflightError::EncodedLimit => PreviewError::EncodedLimit,
            TiffPreflightError::DimensionLimit => PreviewError::DimensionLimit,
            _ => PreviewError::TruncatedOrMalformed,
        })?),
        _ => None,
    };
    let (payload, format) = match expected {
        ImageFormat::Bmp | ImageFormat::Tiff => (bytes, expected),
        ImageFormat::Png => {
            check_png(bytes)?;
            (bytes, expected)
        }
        ImageFormat::Jpeg => {
            if bytes.len() < 4 || !bytes.ends_with(&[0xff, 0xd9]) {
                return Err(PreviewError::TruncatedOrMalformed);
            }
            (bytes, expected)
        }
        ImageFormat::Gif => {
            if bytes.len() < 14 || !bytes.ends_with(&[0x3b]) {
                return Err(PreviewError::TruncatedOrMalformed);
            }
            (bytes, expected)
        }
        ImageFormat::WebP => {
            if bytes.len() < 20
                || u32::from_le_bytes(bytes[4..8].try_into().unwrap())
                    .checked_add(8)
                    .map(u64::from)
                    != Some(bytes.len() as u64)
            {
                return Err(PreviewError::TruncatedOrMalformed);
            }
            (bytes, expected)
        }
        ImageFormat::Ico => ico_payload(bytes)?,
        _ => return Err(PreviewError::FormatMismatch),
    };

    // A first pass asks image's actual decoder for dimensions using strict
    // Limits; do not allocate the decoded image or RGBA buffer before checking
    // BOTH the width/height and the smaller total-pixel ceiling.
    let mut reader = ImageReader::with_format(Cursor::new(payload), format);
    reader.limits(decoder_limits());
    let (width, height) = reader
        .into_dimensions()
        .map_err(|_| PreviewError::DecodeFailed)?;
    if checked_dimensions.is_some_and(|checked| checked != (width, height)) {
        return Err(PreviewError::FormatMismatch);
    }
    let expected_rgba_len = dimensions_len(width, height)?;

    let mut reader = ImageReader::with_format(Cursor::new(payload), format);
    reader.limits(decoder_limits());
    let decoded = reader.decode().map_err(|_| PreviewError::DecodeFailed)?;
    if decoded.width() != width
        || decoded.height() != height
        || dimensions_len(decoded.width(), decoded.height())? != expected_rgba_len
    {
        return Err(PreviewError::DimensionLimit);
    }
    let rgba = decoded.to_rgba8().into_raw();
    if rgba.len() != expected_rgba_len {
        return Err(PreviewError::DecodeFailed);
    }
    Ok(RgbaPreview {
        width,
        height,
        rgba,
    })
}

fn check_png(bytes: &[u8]) -> Result<(), PreviewError> {
    const IEND: &[u8; 12] = b"\0\0\0\0IEND\xae\x42\x60\x82";
    if bytes.len() < 45
        || !bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || &bytes[12..16] != b"IHDR"
        || !bytes.ends_with(IEND)
    {
        return Err(PreviewError::TruncatedOrMalformed);
    }
    Ok(())
}

/// image 0.25.10's ICO decoder constructs embedded PNGs with
/// `PngDecoder::new` (no limits) before its outer `set_limits`. For PNG ICOs,
/// select the same best entry as image's ICO decoder and decode that PNG via
/// `ImageReader` with limits *before construction*. For BMP ICOs, reject
/// implausible DIB dimensions before constructing image's ICO decoder.
fn ico_payload(bytes: &[u8]) -> Result<(&[u8], ImageFormat), PreviewError> {
    if bytes.len() < 22 || &bytes[..4] != b"\0\0\x01\0" {
        return Err(PreviewError::TruncatedOrMalformed);
    }
    let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
    let directory_end = count
        .checked_mul(16)
        .and_then(|n| n.checked_add(6))
        .ok_or(PreviewError::TruncatedOrMalformed)?;
    if count == 0 || directory_end > bytes.len() {
        return Err(PreviewError::TruncatedOrMalformed);
    }
    // image's `best_entry` starts with the last entry and replaces it only
    // when an earlier entry has a strictly higher (bits_per_pixel, area).
    let mut best: Option<(&[u8], (u16, u32), u32, u32)> = None;
    for i in (0..count).rev() {
        let entry = &bytes[6 + i * 16..6 + (i + 1) * 16];
        let width = if entry[0] == 0 {
            256
        } else {
            u32::from(entry[0])
        };
        let height = if entry[1] == 0 {
            256
        } else {
            u32::from(entry[1])
        };
        let bpp = u16::from_le_bytes([entry[6], entry[7]]);
        if u16::from_le_bytes([entry[4], entry[5]]) > 256 || bpp > 256 {
            return Err(PreviewError::TruncatedOrMalformed);
        }
        let length = usize::try_from(u32::from_le_bytes(entry[8..12].try_into().unwrap()))
            .map_err(|_| PreviewError::TruncatedOrMalformed)?;
        let start = usize::try_from(u32::from_le_bytes(entry[12..16].try_into().unwrap()))
            .map_err(|_| PreviewError::TruncatedOrMalformed)?;
        let end = start
            .checked_add(length)
            .ok_or(PreviewError::TruncatedOrMalformed)?;
        if length == 0 || start < directory_end || end > bytes.len() {
            return Err(PreviewError::TruncatedOrMalformed);
        }
        let score = (bpp, width * height);
        if best
            .as_ref()
            .is_none_or(|(_, previous, _, _)| score > *previous)
        {
            best = Some((&bytes[start..end], score, width, height));
        }
    }
    let (payload, _, width, height) = best.ok_or(PreviewError::TruncatedOrMalformed)?;
    if payload.starts_with(b"\x89PNG\r\n\x1a\n") {
        check_png(payload)?;
        let png_width = u32::from_be_bytes(payload[16..20].try_into().unwrap());
        let png_height = u32::from_be_bytes(payload[20..24].try_into().unwrap());
        if png_width != width || png_height != height {
            return Err(PreviewError::TruncatedOrMalformed);
        }
        dimensions_len(png_width, png_height)?;
        Ok((payload, ImageFormat::Png))
    } else {
        // The ICO BMP payload begins with a BITMAPINFOHEADER. Its height
        // includes the XOR and AND masks and is therefore twice the icon's.
        if payload.len() < 40
            || u32::from_le_bytes(payload[0..4].try_into().unwrap()) < 40
            || u32::from_le_bytes(payload[4..8].try_into().unwrap()) != width
            || u32::from_le_bytes(payload[8..12].try_into().unwrap()) != height * 2
        {
            return Err(PreviewError::TruncatedOrMalformed);
        }
        Ok((bytes, ImageFormat::Ico))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{
        ExtendedColorType, ImageEncoder,
        codecs::{bmp::BmpEncoder, png::PngEncoder, tiff::TiffEncoder},
    };

    fn png() -> Vec<u8> {
        let mut bytes = Vec::new();
        PngEncoder::new(&mut bytes)
            .write_image(&[3, 5, 7, 255], 1, 1, ExtendedColorType::Rgba8)
            .unwrap();
        bytes
    }

    fn preview<'a>(bytes: &'a [u8], mime: &'a str) -> PreviewEvidence<'a> {
        PreviewEvidence {
            bytes,
            indexed_size: bytes.len() as u64,
            returned_total: bytes.len() as u64,
            returned_offset: 0,
            indexed_mime: mime,
            returned_mime: mime,
        }
    }

    #[test]
    fn decodes_bmp_with_checked_header_and_exact_pixels() {
        let mut bmp = Vec::new();
        BmpEncoder::new(&mut bmp)
            .write_image(&[3, 5, 7], 1, 1, ExtendedColorType::Rgb8)
            .unwrap();
        assert_eq!(
            decode_preview(preview(&bmp, "image/bmp")),
            Ok(SafePreview::Image(RgbaPreview {
                width: 1,
                height: 1,
                rgba: vec![3, 5, 7, 255],
            }))
        );
        let short = &bmp[..bmp.len() - 1];
        assert_eq!(
            decode_preview(preview(short, "image/bmp")),
            Err(PreviewError::TruncatedOrMalformed)
        );
    }

    #[test]
    fn bmp_container_rejections_happen_on_the_integrated_preview_path() {
        let mut bmp = Vec::new();
        BmpEncoder::new(&mut bmp)
            .write_image(&[3, 5, 7], 1, 1, ExtendedColorType::Rgb8)
            .unwrap();
        assert_eq!(max_bytes_for_mime("image/bmp"), Some(MAX_IMAGE_BYTES));
        assert_eq!(max_bytes_for_mime("image/x-ms-bmp"), Some(MAX_IMAGE_BYTES));
        assert_eq!(
            decode_preview(preview(&bmp, "image/x-ms-bmp")),
            decode_preview(preview(&bmp, "image/bmp"))
        );

        // A valid BMP mislabeled as a different supported image must not be
        // sent to that format's decoder or displayed as HTML source.
        assert_eq!(
            decode_preview(preview(&bmp, "image/png")),
            Err(PreviewError::FormatMismatch)
        );
        let mut changed_mime = preview(&bmp, "image/bmp");
        changed_mime.returned_mime = "image/png";
        assert_eq!(
            decode_preview(changed_mime),
            Err(PreviewError::EvidenceMismatch)
        );

        // The tiny encoded payload cannot represent the claimed decoded size.
        // The preflight dimension limit must reject it before ImageReader is
        // constructed, even if the file header still declares the exact size.
        let mut huge_axis = bmp.clone();
        huge_axis[18..22].copy_from_slice(&4097_i32.to_le_bytes());
        assert_eq!(
            decode_preview(preview(&huge_axis, "image/bmp")),
            Err(PreviewError::DimensionLimit)
        );
        let mut huge_pixels = bmp.clone();
        huge_pixels[18..22].copy_from_slice(&1025_i32.to_le_bytes());
        huge_pixels[22..26].copy_from_slice(&1024_i32.to_le_bytes());
        assert_eq!(
            decode_preview(preview(&huge_pixels, "image/bmp")),
            Err(PreviewError::DimensionLimit)
        );

        let mut compressed = bmp.clone();
        compressed[30..34].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            decode_preview(preview(&compressed, "image/bmp")),
            Err(PreviewError::TruncatedOrMalformed)
        );
        let mut shortened = bmp[..bmp.len() - 1].to_vec();
        let declared_size = shortened.len() as u32;
        shortened[2..6].copy_from_slice(&declared_size.to_le_bytes());
        assert_eq!(
            decode_preview(preview(&shortened, "image/bmp")),
            Err(PreviewError::TruncatedOrMalformed)
        );
    }

    #[test]
    fn decodes_preflighted_tiff_and_rejects_mismatch_before_decoder() {
        let mut output = std::io::Cursor::new(Vec::new());
        TiffEncoder::new(&mut output)
            .write_image(&[3, 5, 7], 1, 1, ExtendedColorType::Rgb8)
            .unwrap();
        let tiff = output.into_inner();
        assert_eq!(check_tiff(&tiff), Ok((1, 1)));
        assert_eq!(max_bytes_for_mime("image/tiff"), Some(MAX_IMAGE_BYTES));
        assert_eq!(
            decode_preview(preview(&tiff, "image/tiff")),
            Ok(SafePreview::Image(RgbaPreview {
                width: 1,
                height: 1,
                rgba: vec![3, 5, 7, 255],
            }))
        );
        assert_eq!(
            decode_preview(preview(&tiff, "image/png")),
            Err(PreviewError::FormatMismatch)
        );
        let mut changed_mime = preview(&tiff, "image/tiff");
        changed_mime.returned_mime = "image/png";
        assert_eq!(
            decode_preview(changed_mime),
            Err(PreviewError::EvidenceMismatch)
        );
        assert_eq!(
            decode_preview(preview(&tiff[..8], "image/tiff")),
            Err(PreviewError::TruncatedOrMalformed)
        );
    }

    #[test]
    fn decodes_png_into_bounded_rgba() {
        assert_eq!(
            decode_preview(preview(&png(), "image/png")),
            Ok(SafePreview::Image(RgbaPreview {
                width: 1,
                height: 1,
                rgba: vec![3, 5, 7, 255],
            }))
        );
    }

    #[test]
    fn refuses_short_read_offset_total_and_mime_disagreement() {
        let png = png();
        let mut evidence = preview(&png, "image/png");
        evidence.indexed_size += 1;
        assert_eq!(
            decode_preview(evidence),
            Err(PreviewError::EvidenceMismatch)
        );
        let mut evidence = preview(&png, "image/png");
        evidence.returned_offset = 1;
        assert_eq!(
            decode_preview(evidence),
            Err(PreviewError::EvidenceMismatch)
        );
        let mut evidence = preview(&png, "image/png");
        evidence.returned_total += 1;
        assert_eq!(
            decode_preview(evidence),
            Err(PreviewError::EvidenceMismatch)
        );
        let mut evidence = preview(&png, "image/png");
        evidence.returned_mime = "text/html";
        assert_eq!(
            decode_preview(evidence),
            Err(PreviewError::EvidenceMismatch)
        );
    }

    #[test]
    fn limits_magic_and_truncation_fail_closed() {
        let png = png();
        assert_eq!(
            decode_preview(preview(&png, "image/gif")),
            Err(PreviewError::FormatMismatch)
        );
        assert_eq!(
            decode_preview(preview(&png[..png.len() - 1], "image/png")),
            Err(PreviewError::TruncatedOrMalformed)
        );
        let mut too_large = preview(&png, "image/png");
        too_large.indexed_size = MAX_IMAGE_BYTES + 1;
        assert_eq!(decode_preview(too_large), Err(PreviewError::EncodedLimit));
        let mut huge_header = png.clone();
        huge_header[16..20].copy_from_slice(&4097u32.to_be_bytes());
        assert!(matches!(
            decode_preview(preview(&huge_header, "image/png")),
            Err(PreviewError::DecodeFailed | PreviewError::DimensionLimit)
        ));
        // A correctly encoded, highly compressible image must hit the pixel
        // ceiling even though each individual dimension and encoded size pass.
        let mut many_pixels = Vec::new();
        PngEncoder::new(&mut many_pixels)
            .write_image(
                &vec![0; 1025 * 1024 * 4],
                1025,
                1024,
                ExtendedColorType::Rgba8,
            )
            .unwrap();
        assert!(many_pixels.len() as u64 <= MAX_IMAGE_BYTES);
        assert_eq!(
            decode_preview(preview(&many_pixels, "image/png")),
            Err(PreviewError::DimensionLimit)
        );
        assert_eq!(
            decode_preview(preview(b"BMnot an image", "image/bmp")),
            Err(PreviewError::TruncatedOrMalformed)
        );
        assert_eq!(
            decode_preview(preview(b"\xff\xd8\xff\xe0", "image/jpeg")),
            Err(PreviewError::TruncatedOrMalformed)
        );
        assert_eq!(
            decode_preview(preview(b"GIF89a\x01\0\x01\0\x80\0\0", "image/gif")),
            Err(PreviewError::TruncatedOrMalformed)
        );
        assert_eq!(
            decode_preview(preview(b"RIFF\x10\0\0\0WEBPVP8 \0\0\0\0", "image/webp")),
            Err(PreviewError::TruncatedOrMalformed)
        );
    }

    #[test]
    fn generic_mime_filename_fallback_keeps_original_mimes_and_checks_bytes() {
        let bytes = png();
        assert_eq!(
            max_bytes_for_file("application/octet-stream", r"C:\\evidence\\PHOTO.PNG"),
            Some(MAX_IMAGE_BYTES)
        );
        assert_eq!(
            decode_preview_for_file(
                preview(&bytes, "application/octet-stream"),
                r"C:\\evidence\\PHOTO.PNG",
            ),
            Ok(SafePreview::Image(RgbaPreview {
                width: 1,
                height: 1,
                rgba: vec![3, 5, 7, 255],
            }))
        );
        assert_eq!(
            decode_preview_for_file(preview(&bytes, "application/octet-stream"), "fake.jpg"),
            Err(PreviewError::FormatMismatch)
        );
        assert_eq!(max_bytes_for_file("application/pdf", "photo.png"), None);
        let changed_reply = PreviewEvidence {
            returned_mime: "application/pdf",
            ..preview(&bytes, "application/octet-stream")
        };
        assert_eq!(
            decode_preview_for_file(changed_reply, "photo.png"),
            Err(PreviewError::EvidenceMismatch)
        );
        let source = b"<script>never execute()</script>";
        let preview =
            decode_html_source_for_file(preview(source, "text/plain"), "page.html").unwrap();
        assert_eq!(preview.text, std::str::from_utf8(source).unwrap());
        assert_eq!(
            max_bytes_for_file("text/plain", "page.html"),
            Some(MAX_HTML_BYTES)
        );
        assert_eq!(max_bytes_for_file("text/plain", "page.sqlite"), None);
    }

    #[test]
    fn html_is_inert_literal_utf8_only() {
        assert_eq!(max_bytes_for_mime("text/html"), Some(MAX_HTML_BYTES));
        assert_eq!(
            max_bytes_for_mime("application/xhtml+xml"),
            Some(MAX_HTML_BYTES)
        );
        assert_eq!(max_bytes_for_mime("image/webp"), Some(MAX_IMAGE_BYTES));
        assert_eq!(max_bytes_for_mime("application/x-sqlite3"), None);
        let source =
            "<script>fetch('https://example.invalid/')</script><img src='file:///secrets'>";
        assert_eq!(
            decode_preview(preview(source.as_bytes(), "text/html; charset=UTF-8")),
            Ok(SafePreview::HtmlSource(source.into()))
        );
        assert_eq!(
            decode_html_source(preview(source.as_bytes(), "application/xhtml+xml"))
                .unwrap()
                .text,
            source
        );
        assert_eq!(
            decode_preview(preview(b"<script>\xff</script>", "text/html")),
            Err(PreviewError::InvalidUtf8)
        );
        assert_eq!(
            decode_preview(preview(b"GIF89a?", "text/html")),
            Err(PreviewError::FormatMismatch)
        );
        assert_eq!(
            decode_html_source(preview(source.as_bytes(), "text/html; charset=iso-8859-1"))
                .unwrap()
                .text,
            source
        );
        assert_eq!(
            max_bytes_for_mime("image/png; ignored=parameter"),
            Some(MAX_IMAGE_BYTES)
        );
        let mut huge = preview(source.as_bytes(), "text/html");
        huge.indexed_size = MAX_HTML_BYTES + 1;
        assert_eq!(decode_preview(huge), Err(PreviewError::EncodedLimit));
    }

    #[test]
    fn large_html_prefix_is_explicitly_truncated_and_rejects_partial_or_mismatched_reads() {
        let bytes = vec![b'a'; MAX_HTML_BYTES as usize];
        let mut input = PreviewEvidence {
            bytes: &bytes,
            indexed_size: MAX_HTML_BYTES + 7,
            returned_total: MAX_HTML_BYTES + 7,
            returned_offset: 0,
            indexed_mime: "text/html",
            returned_mime: "text/html",
        };
        let preview = decode_html_source(PreviewEvidence { ..input }).unwrap();
        assert_eq!(preview.byte_length, MAX_HTML_BYTES);
        assert_eq!(preview.total_length, MAX_HTML_BYTES + 7);
        assert!(preview.truncated);
        assert_eq!(preview.text.len(), MAX_HTML_BYTES as usize);
        input.bytes = &bytes[..bytes.len() - 1];
        assert_eq!(
            decode_html_source(PreviewEvidence { ..input }),
            Err(PreviewError::EvidenceMismatch)
        );
        input.bytes = &bytes;
        input.returned_total += 1;
        assert_eq!(
            decode_html_source(input),
            Err(PreviewError::EvidenceMismatch)
        );
        assert_eq!(
            decode_html_source(PreviewEvidence {
                bytes: b"<div>\xff</div>",
                indexed_size: 12,
                returned_total: 12,
                returned_offset: 0,
                indexed_mime: "text/html",
                returned_mime: "text/html",
            })
            .unwrap()
            .text,
            "<div>\u{fffd}</div>"
        );
    }

    #[test]
    fn embedded_png_ico_decodes_with_limits() {
        let png = png();
        let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 32, 0];
        ico.extend_from_slice(&(png.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&png);
        assert_eq!(
            decode_preview(preview(&ico, "image/x-icon")),
            decode_preview(preview(&png, "image/png"))
        );
        ico.pop();
        assert_eq!(
            decode_preview(preview(&ico, "image/x-icon")),
            Err(PreviewError::TruncatedOrMalformed)
        );
    }
}
