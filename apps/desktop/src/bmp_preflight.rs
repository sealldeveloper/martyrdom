//! Allocation-free, conservative BMP container preflight for native evidence preview.
//!
//! These constants mirror `safe_preview.rs`: at most 4 MiB encoded, 4096 on
//! either axis, and 1,048,576 pixels. This module is deliberately standalone
//! and has no dependency on image, egui, paths, or the desktop crate; it must
//! run before constructing image's BMP decoder. It is not a decoder or proof
//! that a BMP's contents are valid: the bounded image decoder must still run
//! off the GUI thread, with its Limits applied, and verify decoded dimensions.

const MAX_ENCODED_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIMENSION: u32 = 4096;
const MAX_PIXELS: u64 = 1_048_576;
const FILE_HEADER_BYTES: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BmpPreflightError {
    EncodedLimit,
    TruncatedHeader,
    InvalidMagic,
    LengthMismatch,
    UnsupportedDib,
    InvalidHeader,
    UnsupportedCompression,
    DimensionLimit,
    PixelDataTruncated,
}

/// Validate one complete BMP byte slice before creating a decoder. Only
/// uncompressed BI_RGB bitmap-file records (including OS/2 CORE headers) are
/// accepted. The returned width and height are positive, checked dimensions;
/// an INFO-header negative height (top-down BMP) is converted to its magnitude.
///
/// Call only after the caller has proved that this is the complete evidence
/// file (expected indexed size, returned total/offset, and exact byte count).
/// This function independently requires `bfSize == bytes.len()` and enough
/// bytes for all padded rows; it cannot authenticate unused trailing metadata.
pub fn check_bmp(bytes: &[u8]) -> Result<(u32, u32), BmpPreflightError> {
    if bytes.len() > MAX_ENCODED_BYTES {
        return Err(BmpPreflightError::EncodedLimit);
    }
    if bytes.len() < FILE_HEADER_BYTES + 4 {
        return Err(BmpPreflightError::TruncatedHeader);
    }
    if !bytes.starts_with(b"BM") {
        return Err(BmpPreflightError::InvalidMagic);
    }
    if u64::from(le_u32(bytes, 2)) != bytes.len() as u64 {
        return Err(BmpPreflightError::LengthMismatch);
    }
    // Reserved fields are required to be zero for a bitmap-file record.
    if bytes[6..10] != [0; 4] {
        return Err(BmpPreflightError::InvalidHeader);
    }
    let pixel_offset =
        usize::try_from(le_u32(bytes, 10)).map_err(|_| BmpPreflightError::InvalidHeader)?;
    let dib_size = le_u32(bytes, FILE_HEADER_BYTES);
    let dib_size_usize = usize::try_from(dib_size).map_err(|_| BmpPreflightError::InvalidHeader)?;
    let dib_end = FILE_HEADER_BYTES
        .checked_add(dib_size_usize)
        .ok_or(BmpPreflightError::InvalidHeader)?;
    if dib_end > bytes.len() {
        return Err(BmpPreflightError::TruncatedHeader);
    }
    if pixel_offset < dib_end || pixel_offset > bytes.len() {
        return Err(BmpPreflightError::InvalidHeader);
    }

    let (width, height, bits_per_pixel, palette_entry_bytes, colors_used) = match dib_size {
        12 => {
            let width = u32::from(le_u16(bytes, FILE_HEADER_BYTES + 4));
            let height = u32::from(le_u16(bytes, FILE_HEADER_BYTES + 6));
            if le_u16(bytes, FILE_HEADER_BYTES + 8) != 1 {
                return Err(BmpPreflightError::InvalidHeader);
            }
            let bits = le_u16(bytes, FILE_HEADER_BYTES + 10);
            if !matches!(bits, 1 | 4 | 8 | 24) {
                return Err(BmpPreflightError::InvalidHeader);
            }
            (width, height, bits, 3_u64, 0_u32)
        }
        40 | 52 | 56 | 108 | 124 => {
            let signed_width = le_i32(bytes, FILE_HEADER_BYTES + 4);
            let signed_height = le_i32(bytes, FILE_HEADER_BYTES + 8);
            if signed_width <= 0 || signed_height == 0 || signed_height == i32::MIN {
                return Err(BmpPreflightError::DimensionLimit);
            }
            if le_u16(bytes, FILE_HEADER_BYTES + 12) != 1 {
                return Err(BmpPreflightError::InvalidHeader);
            }
            let bits = le_u16(bytes, FILE_HEADER_BYTES + 14);
            if !matches!(bits, 1 | 2 | 4 | 8 | 16 | 24 | 32) {
                return Err(BmpPreflightError::InvalidHeader);
            }
            if le_u32(bytes, FILE_HEADER_BYTES + 16) != 0 {
                return Err(BmpPreflightError::UnsupportedCompression);
            }
            // Image size may be zero for BI_RGB. Otherwise require the exact
            // computed row count, rather than trusting an attacker-supplied size.
            (
                u32::try_from(signed_width).map_err(|_| BmpPreflightError::DimensionLimit)?,
                signed_height.unsigned_abs(),
                bits,
                4_u64,
                le_u32(bytes, FILE_HEADER_BYTES + 32),
            )
        }
        _ => return Err(BmpPreflightError::UnsupportedDib),
    };

    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(BmpPreflightError::DimensionLimit);
    }
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or(BmpPreflightError::DimensionLimit)?;
    if pixels > MAX_PIXELS {
        return Err(BmpPreflightError::DimensionLimit);
    }

    // Indexed BMPs need their full color table before pixel_offset. The
    // default color count is 2^bpp, matching image 0.25.10's BMP decoder.
    if bits_per_pixel <= 8 {
        let max_colors = 1_u64
            .checked_shl(u32::from(bits_per_pixel))
            .ok_or(BmpPreflightError::InvalidHeader)?;
        let colors = if colors_used == 0 {
            max_colors
        } else {
            u64::from(colors_used)
        };
        if colors > max_colors {
            return Err(BmpPreflightError::InvalidHeader);
        }
        let palette_bytes = colors
            .checked_mul(palette_entry_bytes)
            .ok_or(BmpPreflightError::InvalidHeader)?;
        let table_end = u64::try_from(dib_end)
            .ok()
            .and_then(|n| n.checked_add(palette_bytes))
            .ok_or(BmpPreflightError::InvalidHeader)?;
        if table_end > pixel_offset as u64 {
            return Err(BmpPreflightError::TruncatedHeader);
        }
    }

    // BMP rows are 32-bit aligned, including 1/2/4-bit indexed cases.
    let bits_per_row = u64::from(width)
        .checked_mul(u64::from(bits_per_pixel))
        .ok_or(BmpPreflightError::DimensionLimit)?;
    let padded_row_bytes = bits_per_row
        .checked_add(31)
        .and_then(|bits| (bits / 32).checked_mul(4))
        .ok_or(BmpPreflightError::DimensionLimit)?;
    let required_bytes = padded_row_bytes
        .checked_mul(u64::from(height))
        .ok_or(BmpPreflightError::DimensionLimit)?;
    if dib_size != 12 {
        let declared_image_size = u64::from(le_u32(bytes, FILE_HEADER_BYTES + 20));
        if declared_image_size != 0 && declared_image_size != required_bytes {
            return Err(BmpPreflightError::LengthMismatch);
        }
    }
    if (pixel_offset as u64)
        .checked_add(required_bytes)
        .is_none_or(|end| end > bytes.len() as u64)
    {
        return Err(BmpPreflightError::PixelDataTruncated);
    }
    Ok((width, height))
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn le_i32(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bmp(width: i32, height: i32, bits: u16) -> Vec<u8> {
        let row_bits = u64::from(width.unsigned_abs()) * u64::from(bits);
        let rows = ((row_bits + 31) / 32) * 4 * u64::from(height.unsigned_abs());
        let palette = if bits <= 8 { (1_usize << bits) * 4 } else { 0 };
        let offset = 54 + palette;
        let length = offset + rows as usize;
        let mut file = vec![0_u8; length];
        file[..2].copy_from_slice(b"BM");
        file[2..6].copy_from_slice(&(length as u32).to_le_bytes());
        file[10..14].copy_from_slice(&(offset as u32).to_le_bytes());
        file[14..18].copy_from_slice(&40_u32.to_le_bytes());
        file[18..22].copy_from_slice(&width.to_le_bytes());
        file[22..26].copy_from_slice(&height.to_le_bytes());
        file[26..28].copy_from_slice(&1_u16.to_le_bytes());
        file[28..30].copy_from_slice(&bits.to_le_bytes());
        file
    }

    #[test]
    fn accepts_uncompressed_bottom_up_top_down_and_palette() {
        assert_eq!(check_bmp(&bmp(2, 3, 24)), Ok((2, 3)));
        assert_eq!(check_bmp(&bmp(2, -3, 32)), Ok((2, 3)));
        assert_eq!(check_bmp(&bmp(2, 3, 8)), Ok((2, 3)));
    }

    #[test]
    fn accepts_all_whitelisted_dib_headers() {
        // OS/2 BITMAPCOREHEADER, 1×1, 24-bit, one padded four-byte row.
        let mut core = vec![0_u8; 30];
        core[..2].copy_from_slice(b"BM");
        core[2..6].copy_from_slice(&30_u32.to_le_bytes());
        core[10..14].copy_from_slice(&26_u32.to_le_bytes());
        core[14..18].copy_from_slice(&12_u32.to_le_bytes());
        core[18..20].copy_from_slice(&1_u16.to_le_bytes());
        core[20..22].copy_from_slice(&1_u16.to_le_bytes());
        core[22..24].copy_from_slice(&1_u16.to_le_bytes());
        core[24..26].copy_from_slice(&24_u16.to_le_bytes());
        assert_eq!(check_bmp(&core), Ok((1, 1)));

        for dib_size in [40_u32, 52, 56, 108, 124] {
            let mut file = bmp(2, 3, 24);
            let extension = dib_size as usize - 40;
            file.splice(54..54, std::iter::repeat_n(0_u8, extension));
            let length = file.len() as u32;
            file[2..6].copy_from_slice(&length.to_le_bytes());
            file[10..14].copy_from_slice(&(54_u32 + extension as u32).to_le_bytes());
            file[14..18].copy_from_slice(&dib_size.to_le_bytes());
            assert_eq!(check_bmp(&file), Ok((2, 3)), "DIB size {dib_size}");
        }
    }

    #[test]
    fn rejects_truncated_pixels_and_declared_length_forgery() {
        let mut file = bmp(3, 2, 24);
        file.pop();
        assert_eq!(check_bmp(&file), Err(BmpPreflightError::LengthMismatch));
        let shortened_length = file.len() as u32;
        file[2..6].copy_from_slice(&shortened_length.to_le_bytes());
        assert_eq!(check_bmp(&file), Err(BmpPreflightError::PixelDataTruncated));
        let mut forged = bmp(2, 2, 24);
        forged[2..6].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(check_bmp(&forged), Err(BmpPreflightError::LengthMismatch));
        let forged_length = forged.len() as u32;
        forged[2..6].copy_from_slice(&forged_length.to_le_bytes());
        forged[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(check_bmp(&forged), Err(BmpPreflightError::InvalidHeader));
    }

    #[test]
    fn rejects_invalid_headers_compression_and_metadata() {
        assert_eq!(check_bmp(b"BM"), Err(BmpPreflightError::TruncatedHeader));
        let mut file = bmp(2, 2, 24);
        file[0] = b'X';
        assert_eq!(check_bmp(&file), Err(BmpPreflightError::InvalidMagic));
        file[0] = b'B';
        file[14..18].copy_from_slice(&64_u32.to_le_bytes());
        assert_eq!(check_bmp(&file), Err(BmpPreflightError::TruncatedHeader));
        file[14..18].copy_from_slice(&40_u32.to_le_bytes());
        file[30..34].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            check_bmp(&file),
            Err(BmpPreflightError::UnsupportedCompression)
        );
        file[30..34].copy_from_slice(&0_u32.to_le_bytes());
        file[34..38].copy_from_slice(&999_u32.to_le_bytes());
        assert_eq!(check_bmp(&file), Err(BmpPreflightError::LengthMismatch));
        let mut palette = bmp(1, 1, 8);
        palette[10..14].copy_from_slice(&54_u32.to_le_bytes());
        assert_eq!(check_bmp(&palette), Err(BmpPreflightError::TruncatedHeader));
    }

    #[test]
    fn rejects_dimensions_and_pixel_bombs_before_decode() {
        assert_eq!(
            check_bmp(&bmp(4097, 1, 24)),
            Err(BmpPreflightError::DimensionLimit)
        );
        let mut huge = bmp(1, 1, 24);
        huge[18..22].copy_from_slice(&2048_i32.to_le_bytes());
        huge[22..26].copy_from_slice(&2048_i32.to_le_bytes());
        assert_eq!(check_bmp(&huge), Err(BmpPreflightError::DimensionLimit));
        huge[18..22].copy_from_slice(&1_i32.to_le_bytes());
        huge[22..26].copy_from_slice(&i32::MIN.to_le_bytes());
        assert_eq!(check_bmp(&huge), Err(BmpPreflightError::DimensionLimit));
        let mut encoded = bmp(1, 1, 24);
        encoded.resize(MAX_ENCODED_BYTES + 1, 0);
        assert_eq!(check_bmp(&encoded), Err(BmpPreflightError::EncodedLimit));
    }
}
