#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RasterInspection {
    pub detected_mime: Option<&'static str>,
    pub format: Option<&'static str>,
    pub valid: bool,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub validation: &'static str,
}

impl RasterInspection {
    fn unknown() -> Self {
        Self {
            detected_mime: None,
            format: None,
            valid: false,
            width: None,
            height: None,
            validation: "unrecognized raster signature",
        }
    }

    fn invalid(mime: &'static str, format: &'static str, validation: &'static str) -> Self {
        Self {
            detected_mime: Some(mime),
            format: Some(format),
            valid: false,
            width: None,
            height: None,
            validation,
        }
    }

    fn valid(mime: &'static str, format: &'static str, width: u32, height: u32) -> Self {
        Self {
            detected_mime: Some(mime),
            format: Some(format),
            valid: true,
            width: Some(width),
            height: Some(height),
            validation: "bounded structural validation passed",
        }
    }
}

pub fn inspect_raster(bytes: &[u8], max_dimension: u32) -> RasterInspection {
    if bytes.starts_with(b"BM") {
        inspect_bmp(bytes, max_dimension)
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        inspect_png(bytes, max_dimension)
    } else if bytes.starts_with(&[0xff, 0xd8]) {
        inspect_jpeg(bytes, max_dimension)
    } else {
        RasterInspection::unknown()
    }
}

fn inspect_bmp(bytes: &[u8], max_dimension: u32) -> RasterInspection {
    const MIME: &str = "image/bmp";
    const FORMAT: &str = "bmp";
    if bytes.len() < 54 {
        return RasterInspection::invalid(MIME, FORMAT, "truncated BMP header");
    }
    let declared_size = le_u32(bytes, 2).unwrap_or_default() as usize;
    let pixel_offset = le_u32(bytes, 10).unwrap_or_default() as usize;
    let dib_size = le_u32(bytes, 14).unwrap_or_default() as usize;
    if declared_size != bytes.len() || dib_size < 40 || 14usize.checked_add(dib_size).is_none() {
        return RasterInspection::invalid(MIME, FORMAT, "inconsistent BMP file or DIB size");
    }
    if 14 + dib_size > bytes.len() || pixel_offset < 14 + dib_size || pixel_offset > bytes.len() {
        return RasterInspection::invalid(MIME, FORMAT, "BMP pixel offset is outside the payload");
    }
    let width_raw = le_i32(bytes, 18).unwrap_or_default();
    let height_raw = le_i32(bytes, 22).unwrap_or_default();
    if width_raw <= 0 || height_raw == 0 || height_raw == i32::MIN {
        return RasterInspection::invalid(MIME, FORMAT, "BMP dimensions are invalid");
    }
    let width = width_raw as u32;
    let height = height_raw.unsigned_abs();
    if width > max_dimension || height > max_dimension {
        return RasterInspection::invalid(
            MIME,
            FORMAT,
            "BMP dimensions exceed the configured bound",
        );
    }
    let planes = le_u16(bytes, 26).unwrap_or_default();
    let bits_per_pixel = le_u16(bytes, 28).unwrap_or_default();
    let compression = le_u32(bytes, 30).unwrap_or(u32::MAX);
    if planes != 1 || !matches!(bits_per_pixel, 1 | 4 | 8 | 16 | 24 | 32) {
        return RasterInspection::invalid(MIME, FORMAT, "unsupported BMP plane or bit depth");
    }
    if !matches!(compression, 0 | 3 | 6) {
        return RasterInspection::invalid(MIME, FORMAT, "unsupported BMP compression");
    }
    if compression == 0 {
        let row_bits = (width as u64).checked_mul(bits_per_pixel as u64);
        let row_bytes = row_bits
            .and_then(|value| value.checked_add(31))
            .map(|value| (value / 32) * 4);
        let pixel_bytes = row_bytes.and_then(|value| value.checked_mul(height as u64));
        let available = (bytes.len() - pixel_offset) as u64;
        if pixel_bytes.is_none_or(|value| value > available) {
            return RasterInspection::invalid(MIME, FORMAT, "truncated BMP pixel array");
        }
    }
    RasterInspection::valid(MIME, FORMAT, width, height)
}

fn inspect_png(bytes: &[u8], max_dimension: u32) -> RasterInspection {
    const MIME: &str = "image/png";
    const FORMAT: &str = "png";
    let mut offset = 8usize;
    let mut width = None;
    let mut height = None;
    let mut saw_idat = false;
    let mut saw_iend = false;
    while offset < bytes.len() {
        if bytes.len() - offset < 12 {
            return RasterInspection::invalid(MIME, FORMAT, "truncated PNG chunk");
        }
        let length = be_u32(bytes, offset).unwrap_or_default() as usize;
        let data_start = offset + 8;
        let data_end = match data_start.checked_add(length) {
            Some(value) => value,
            None => return RasterInspection::invalid(MIME, FORMAT, "PNG chunk length overflow"),
        };
        let chunk_end = match data_end.checked_add(4) {
            Some(value) if value <= bytes.len() => value,
            _ => {
                return RasterInspection::invalid(MIME, FORMAT, "PNG chunk extends beyond payload");
            }
        };
        let chunk_type = &bytes[offset + 4..offset + 8];
        let stored_crc = be_u32(bytes, data_end).unwrap_or_default();
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(chunk_type);
        hasher.update(&bytes[data_start..data_end]);
        if hasher.finalize() != stored_crc {
            return RasterInspection::invalid(MIME, FORMAT, "PNG chunk CRC mismatch");
        }
        if width.is_none() {
            if chunk_type != b"IHDR" || length != 13 {
                return RasterInspection::invalid(
                    MIME,
                    FORMAT,
                    "PNG does not begin with a valid IHDR",
                );
            }
            let parsed_width = be_u32(bytes, data_start).unwrap_or_default();
            let parsed_height = be_u32(bytes, data_start + 4).unwrap_or_default();
            if parsed_width == 0
                || parsed_height == 0
                || parsed_width > max_dimension
                || parsed_height > max_dimension
            {
                return RasterInspection::invalid(
                    MIME,
                    FORMAT,
                    "PNG dimensions are invalid or exceed bounds",
                );
            }
            if bytes[data_start + 10] != 0
                || bytes[data_start + 11] != 0
                || bytes[data_start + 12] > 1
            {
                return RasterInspection::invalid(
                    MIME,
                    FORMAT,
                    "PNG uses unsupported compression, filter, or interlace values",
                );
            }
            width = Some(parsed_width);
            height = Some(parsed_height);
        } else if chunk_type == b"IDAT" {
            saw_idat = true;
        } else if chunk_type == b"IEND" {
            if length != 0 || chunk_end != bytes.len() {
                return RasterInspection::invalid(
                    MIME,
                    FORMAT,
                    "PNG IEND is malformed or followed by trailing data",
                );
            }
            saw_iend = true;
            break;
        }
        offset = chunk_end;
    }
    if !saw_idat || !saw_iend {
        return RasterInspection::invalid(MIME, FORMAT, "PNG lacks IDAT or IEND");
    }
    RasterInspection::valid(MIME, FORMAT, width.unwrap(), height.unwrap())
}

fn inspect_jpeg(bytes: &[u8], max_dimension: u32) -> RasterInspection {
    const MIME: &str = "image/jpeg";
    const FORMAT: &str = "jpeg";
    if bytes.len() < 4 || !bytes.ends_with(&[0xff, 0xd9]) {
        return RasterInspection::invalid(MIME, FORMAT, "JPEG lacks a complete SOI/EOI envelope");
    }
    let mut offset = 2usize;
    let mut dimensions = None;
    while offset + 1 < bytes.len() {
        if bytes[offset] != 0xff {
            return RasterInspection::invalid(MIME, FORMAT, "JPEG marker stream is malformed");
        }
        while offset < bytes.len() && bytes[offset] == 0xff {
            offset += 1;
        }
        if offset >= bytes.len() {
            break;
        }
        let marker = bytes[offset];
        offset += 1;
        if marker == 0xd9 {
            break;
        }
        if marker == 0xda {
            if offset + 2 > bytes.len() {
                return RasterInspection::invalid(MIME, FORMAT, "truncated JPEG scan header");
            }
            let length = be_u16(bytes, offset).unwrap_or_default() as usize;
            if length < 2
                || offset
                    .checked_add(length)
                    .is_none_or(|end| end > bytes.len() - 2)
            {
                return RasterInspection::invalid(
                    MIME,
                    FORMAT,
                    "JPEG scan header is out of bounds",
                );
            }
            break;
        }
        if marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        if offset + 2 > bytes.len() {
            return RasterInspection::invalid(MIME, FORMAT, "truncated JPEG segment length");
        }
        let length = be_u16(bytes, offset).unwrap_or_default() as usize;
        if length < 2 {
            return RasterInspection::invalid(MIME, FORMAT, "invalid JPEG segment length");
        }
        let end = match offset.checked_add(length) {
            Some(value) if value <= bytes.len() => value,
            _ => {
                return RasterInspection::invalid(
                    MIME,
                    FORMAT,
                    "JPEG segment extends beyond payload",
                );
            }
        };
        if is_sof(marker) {
            if length < 8 {
                return RasterInspection::invalid(MIME, FORMAT, "truncated JPEG frame header");
            }
            let height = be_u16(bytes, offset + 3).unwrap_or_default() as u32;
            let width = be_u16(bytes, offset + 5).unwrap_or_default() as u32;
            if width == 0 || height == 0 || width > max_dimension || height > max_dimension {
                return RasterInspection::invalid(
                    MIME,
                    FORMAT,
                    "JPEG dimensions are invalid or exceed bounds",
                );
            }
            dimensions = Some((width, height));
        }
        offset = end;
    }
    match dimensions {
        Some((width, height)) => RasterInspection::valid(MIME, FORMAT, width, height),
        None => RasterInspection::invalid(MIME, FORMAT, "JPEG has no supported frame header"),
    }
}

fn is_sof(marker: u8) -> bool {
    matches!(
        marker,
        0xc0 | 0xc1 | 0xc2 | 0xc3 | 0xc5 | 0xc6 | 0xc7 | 0xc9 | 0xca | 0xcb | 0xcd | 0xce | 0xcf
    )
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn le_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_arbitrary_bytes() {
        assert!(!inspect_raster(b"not an image", 1024).valid);
    }
}
