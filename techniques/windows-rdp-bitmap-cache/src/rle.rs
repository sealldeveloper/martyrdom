use crate::model::{MAX_TILE_DIMENSION, PixelFormat, PluginError};

/// Convert raw uncompressed RDP bitmap pixel bytes into top-down RGBA8888.
///
/// - `bytes_per_pixel == 2`: RGB565 little-endian (`RRRRRGGGGGGBBBBB`)
/// - `bytes_per_pixel == 3`: BGR24 (`[B, G, R]`)
/// - `bytes_per_pixel == 4`: BGRA32 or BGRX32 (`[B, G, R, A]`; if all alpha bytes
///   are `0x00`, sets alpha to opaque `0xFF` and reports `PixelFormat::Bgrx32`)
/// - If `bottom_up` is `true`, flips scanlines vertically to standard top-down order.
pub fn raw_to_rgba8888(
    raw: &[u8],
    width: u16,
    height: u16,
    bytes_per_pixel: usize,
    bottom_up: bool,
) -> Result<(Vec<u8>, PixelFormat), PluginError> {
    if width == 0 || height == 0 || width > MAX_TILE_DIMENSION || height > MAX_TILE_DIMENSION {
        return Err(PluginError::Malformed(format!(
            "tile dimensions {width}x{height} out of bounds (1..={MAX_TILE_DIMENSION})"
        )));
    }
    if !matches!(bytes_per_pixel, 2 | 3 | 4) {
        return Err(PluginError::Malformed(format!(
            "unsupported bytes per pixel: {bytes_per_pixel}"
        )));
    }

    let w = width as usize;
    let h = height as usize;
    let expected = w
        .checked_mul(h)
        .and_then(|pixels| pixels.checked_mul(bytes_per_pixel))
        .ok_or_else(|| PluginError::Malformed("tile buffer size overflow".into()))?;
    if raw.len() != expected {
        return Err(PluginError::Malformed(format!(
            "raw tile length {} does not match {}x{}x{} ({expected})",
            raw.len(),
            width,
            height,
            bytes_per_pixel
        )));
    }

    let (pixel_format, opaque_bgrx) = match bytes_per_pixel {
        2 => (PixelFormat::Rgb565, false),
        3 => (PixelFormat::Bgr24, false),
        4 => {
            let all_alpha_zero = raw.chunks_exact(4).all(|px| px[3] == 0);
            if all_alpha_zero {
                (PixelFormat::Bgrx32, true)
            } else {
                (PixelFormat::Bgra32, false)
            }
        }
        _ => unreachable!(),
    };

    let mut rgba = vec![0u8; w * h * 4];
    let src_row_bytes = w * bytes_per_pixel;
    let dst_row_bytes = w * 4;

    for src_y in 0..h {
        let dst_y = if bottom_up { h - 1 - src_y } else { src_y };
        let src_row = &raw[src_y * src_row_bytes..(src_y + 1) * src_row_bytes];
        let dst_row = &mut rgba[dst_y * dst_row_bytes..(dst_y + 1) * dst_row_bytes];

        match bytes_per_pixel {
            2 => {
                for (src_px, dst_px) in src_row.chunks_exact(2).zip(dst_row.chunks_exact_mut(4)) {
                    let v = u16::from_le_bytes([src_px[0], src_px[1]]);
                    let r5 = ((v >> 11) & 0x1F) as u8;
                    let g6 = ((v >> 5) & 0x3F) as u8;
                    let b5 = (v & 0x1F) as u8;
                    dst_px[0] = (r5 << 3) | (r5 >> 2);
                    dst_px[1] = (g6 << 2) | (g6 >> 4);
                    dst_px[2] = (b5 << 3) | (b5 >> 2);
                    dst_px[3] = 0xFF;
                }
            }
            3 => {
                for (src_px, dst_px) in src_row.chunks_exact(3).zip(dst_row.chunks_exact_mut(4)) {
                    dst_px[0] = src_px[2];
                    dst_px[1] = src_px[1];
                    dst_px[2] = src_px[0];
                    dst_px[3] = 0xFF;
                }
            }
            4 => {
                for (src_px, dst_px) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    dst_px[0] = src_px[2];
                    dst_px[1] = src_px[1];
                    dst_px[2] = src_px[0];
                    dst_px[3] = if opaque_bgrx { 0xFF } else { src_px[3] };
                }
            }
            _ => unreachable!(),
        }
    }

    Ok((rgba, pixel_format))
}

/// Decompress Microsoft MS-RDPBCGR Interleaved RLE (section 2.2.9.1.1.3.1.2.4 / 3.1.9)
/// into raw bottom-up pixel bytes of length `width * height * bytes_per_pixel`.
///
/// Supports 16-bit (`bytes_per_pixel == 2`), 24-bit (`bytes_per_pixel == 3`),
/// and 32-bit (`bytes_per_pixel == 4`) pixel streams. Fails closed without panicking
/// on truncated streams, unknown opcodes, zero-length mega runs, output overflow,
/// or trailing unconsumed bytes.
pub fn decode_interleaved_rle(
    compressed: &[u8],
    width: u16,
    height: u16,
    bytes_per_pixel: usize,
) -> Result<Vec<u8>, PluginError> {
    if width == 0 || height == 0 || width > MAX_TILE_DIMENSION || height > MAX_TILE_DIMENSION {
        return Err(PluginError::Malformed(format!(
            "RLE tile dimensions {width}x{height} out of bounds (1..={MAX_TILE_DIMENSION})"
        )));
    }
    if !matches!(bytes_per_pixel, 2 | 3 | 4) {
        return Err(PluginError::Malformed(format!(
            "unsupported RLE bytes per pixel: {bytes_per_pixel}"
        )));
    }
    if compressed.is_empty() {
        return Err(PluginError::Malformed("empty RLE stream".into()));
    }

    let w = width as usize;
    let h = height as usize;
    let total_pixels = w
        .checked_mul(h)
        .ok_or_else(|| PluginError::Malformed("RLE pixel count overflow".into()))?;
    let total_bytes = total_pixels
        .checked_mul(bytes_per_pixel)
        .ok_or_else(|| PluginError::Malformed("RLE byte count overflow".into()))?;

    let mut out = vec![0u8; total_bytes];
    let mut cursor = RleCursor::new(compressed);
    let mut fg_pel = [0xFFu8; 4];
    let mut insert_fg_pel = false;
    let mut pixel_pos: usize = 0;

    while pixel_pos < total_pixels {
        let hdr = cursor.read_u8()?;
        let code3 = hdr >> 5;

        match code3 {
            // REGULAR_BG_RUN (0x00..=0x1F)
            0x0 => {
                let mut run = extract_regular_run(hdr, &mut cursor)?;
                check_pixel_capacity(pixel_pos, run, total_pixels)?;
                if insert_fg_pel {
                    write_fg_pixel(&mut out, pixel_pos, w, bytes_per_pixel, &fg_pel)?;
                    pixel_pos += 1;
                    run -= 1;
                }
                write_bg_run(&mut out, &mut pixel_pos, total_pixels, w, bytes_per_pixel, run)?;
                insert_fg_pel = true;
            }
            // REGULAR_FG_RUN (0x20..=0x3F)
            0x1 => {
                let run = extract_regular_run(hdr, &mut cursor)?;
                write_fg_run(
                    &mut out,
                    &mut pixel_pos,
                    total_pixels,
                    w,
                    bytes_per_pixel,
                    &fg_pel,
                    run,
                )?;
                insert_fg_pel = false;
            }
            // REGULAR_FGBG_IMAGE (0x40..=0x5F)
            0x2 => {
                let run = extract_regular_fgbg_run(hdr, &mut cursor)?;
                write_fgbg_image(
                    &mut out,
                    &mut pixel_pos,
                    total_pixels,
                    w,
                    bytes_per_pixel,
                    &fg_pel,
                    run,
                    &mut cursor,
                )?;
                insert_fg_pel = false;
            }
            // REGULAR_COLOR_RUN (0x60..=0x7F)
            0x3 => {
                let run = extract_regular_run(hdr, &mut cursor)?;
                let color = cursor.read_pixel(bytes_per_pixel)?;
                write_color_run(
                    &mut out,
                    &mut pixel_pos,
                    total_pixels,
                    bytes_per_pixel,
                    &color,
                    run,
                )?;
                insert_fg_pel = false;
            }
            // REGULAR_COLOR_IMAGE (0x80..=0x9F)
            0x4 => {
                let run = extract_regular_run(hdr, &mut cursor)?;
                write_color_image(
                    &mut out,
                    &mut pixel_pos,
                    total_pixels,
                    bytes_per_pixel,
                    run,
                    &mut cursor,
                )?;
                insert_fg_pel = false;
            }
            _ => match hdr >> 4 {
                // LITE_SET_FG_FG_RUN (0xC0..=0xCF)
                0xC => {
                    let run = extract_lite_run(hdr, &mut cursor)?;
                    fg_pel = cursor.read_pixel(bytes_per_pixel)?;
                    write_fg_run(
                        &mut out,
                        &mut pixel_pos,
                        total_pixels,
                        w,
                        bytes_per_pixel,
                        &fg_pel,
                        run,
                    )?;
                    insert_fg_pel = false;
                }
                // LITE_SET_FG_FGBG_IMAGE (0xD0..=0xDF)
                0xD => {
                    let run = extract_lite_fgbg_run(hdr, &mut cursor)?;
                    fg_pel = cursor.read_pixel(bytes_per_pixel)?;
                    write_fgbg_image(
                        &mut out,
                        &mut pixel_pos,
                        total_pixels,
                        w,
                        bytes_per_pixel,
                        &fg_pel,
                        run,
                        &mut cursor,
                    )?;
                    insert_fg_pel = false;
                }
                // LITE_DITHERED_RUN (0xE0..=0xEF)
                0xE => {
                    let pairs = extract_lite_run(hdr, &mut cursor)?;
                    let pel_a = cursor.read_pixel(bytes_per_pixel)?;
                    let pel_b = cursor.read_pixel(bytes_per_pixel)?;
                    write_dithered_run(
                        &mut out,
                        &mut pixel_pos,
                        total_pixels,
                        bytes_per_pixel,
                        &pel_a,
                        &pel_b,
                        pairs,
                    )?;
                    insert_fg_pel = false;
                }
                // MEGA_MEGA_* and SPECIAL_* (0xF0..=0xFF)
                0xF => match hdr {
                    // MEGA_MEGA_BG_RUN
                    0xF0 => {
                        let mut run = read_mega_run(&mut cursor)?;
                        check_pixel_capacity(pixel_pos, run, total_pixels)?;
                        if insert_fg_pel {
                            write_fg_pixel(&mut out, pixel_pos, w, bytes_per_pixel, &fg_pel)?;
                            pixel_pos += 1;
                            run -= 1;
                        }
                        write_bg_run(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            w,
                            bytes_per_pixel,
                            run,
                        )?;
                        insert_fg_pel = true;
                    }
                    // MEGA_MEGA_FG_RUN
                    0xF1 => {
                        let run = read_mega_run(&mut cursor)?;
                        write_fg_run(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            w,
                            bytes_per_pixel,
                            &fg_pel,
                            run,
                        )?;
                        insert_fg_pel = false;
                    }
                    // MEGA_MEGA_FGBG_IMAGE
                    0xF2 => {
                        let run = read_mega_run(&mut cursor)?;
                        write_fgbg_image(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            w,
                            bytes_per_pixel,
                            &fg_pel,
                            run,
                            &mut cursor,
                        )?;
                        insert_fg_pel = false;
                    }
                    // MEGA_MEGA_COLOR_RUN
                    0xF3 => {
                        let run = read_mega_run(&mut cursor)?;
                        let color = cursor.read_pixel(bytes_per_pixel)?;
                        write_color_run(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            bytes_per_pixel,
                            &color,
                            run,
                        )?;
                        insert_fg_pel = false;
                    }
                    // MEGA_MEGA_COLOR_IMAGE
                    0xF4 => {
                        let run = read_mega_run(&mut cursor)?;
                        write_color_image(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            bytes_per_pixel,
                            run,
                            &mut cursor,
                        )?;
                        insert_fg_pel = false;
                    }
                    // MEGA_MEGA_SET_FG_RUN
                    0xF6 => {
                        let run = read_mega_run(&mut cursor)?;
                        fg_pel = cursor.read_pixel(bytes_per_pixel)?;
                        write_fg_run(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            w,
                            bytes_per_pixel,
                            &fg_pel,
                            run,
                        )?;
                        insert_fg_pel = false;
                    }
                    // MEGA_MEGA_SET_FG_FGBG_IMAGE
                    0xF7 => {
                        let run = read_mega_run(&mut cursor)?;
                        fg_pel = cursor.read_pixel(bytes_per_pixel)?;
                        write_fgbg_image(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            w,
                            bytes_per_pixel,
                            &fg_pel,
                            run,
                            &mut cursor,
                        )?;
                        insert_fg_pel = false;
                    }
                    // MEGA_MEGA_DITHERED_RUN
                    0xF8 => {
                        let pairs = read_mega_run(&mut cursor)?;
                        let pel_a = cursor.read_pixel(bytes_per_pixel)?;
                        let pel_b = cursor.read_pixel(bytes_per_pixel)?;
                        write_dithered_run(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            bytes_per_pixel,
                            &pel_a,
                            &pel_b,
                            pairs,
                        )?;
                        insert_fg_pel = false;
                    }
                    // SPECIAL_FGBG_1 (mask 0x03)
                    0xF9 => {
                        write_fixed_mask_8(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            w,
                            bytes_per_pixel,
                            &fg_pel,
                            0x03,
                        )?;
                        insert_fg_pel = false;
                    }
                    // SPECIAL_FGBG_2 (mask 0x05)
                    0xFA => {
                        write_fixed_mask_8(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            w,
                            bytes_per_pixel,
                            &fg_pel,
                            0x05,
                        )?;
                        insert_fg_pel = false;
                    }
                    // SPECIAL_WHITE
                    0xFD => {
                        let white = [0xFFu8; 4];
                        write_color_run(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            bytes_per_pixel,
                            &white,
                            1,
                        )?;
                        insert_fg_pel = false;
                    }
                    // SPECIAL_BLACK
                    0xFE => {
                        let black = [0x00u8; 4];
                        write_color_run(
                            &mut out,
                            &mut pixel_pos,
                            total_pixels,
                            bytes_per_pixel,
                            &black,
                            1,
                        )?;
                        insert_fg_pel = false;
                    }
                    _ => {
                        return Err(PluginError::Malformed(format!(
                            "invalid MS-RDPBCGR RLE opcode 0x{hdr:02x}"
                        )));
                    }
                },
                _ => {
                    return Err(PluginError::Malformed(format!(
                        "invalid MS-RDPBCGR RLE opcode 0x{hdr:02x}"
                    )));
                }
            },
        }
    }

    if !cursor.is_eof() {
        return Err(PluginError::Malformed(format!(
            "RLE stream has {} trailing unconsumed bytes",
            cursor.remaining()
        )));
    }

    Ok(out)
}

struct RleCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> RleCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.data.len()
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, PluginError> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| PluginError::Malformed("truncated RLE stream".into()))?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_u16_le(&mut self) -> Result<u16, PluginError> {
        let slice = self.read_slice(2)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], PluginError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| PluginError::Malformed("RLE offset overflow".into()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| PluginError::Malformed("truncated RLE stream".into()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_pixel(&mut self, bpp: usize) -> Result<[u8; 4], PluginError> {
        let slice = self.read_slice(bpp)?;
        let mut pel = [0u8; 4];
        pel[..bpp].copy_from_slice(slice);
        Ok(pel)
    }
}

fn extract_regular_run(hdr: u8, cursor: &mut RleCursor<'_>) -> Result<usize, PluginError> {
    let low = (hdr & 0x1F) as usize;
    if low == 0 {
        Ok(cursor.read_u8()? as usize + 32)
    } else {
        Ok(low)
    }
}

fn extract_regular_fgbg_run(hdr: u8, cursor: &mut RleCursor<'_>) -> Result<usize, PluginError> {
    let low = (hdr & 0x1F) as usize;
    if low == 0 {
        Ok(cursor.read_u8()? as usize + 1)
    } else {
        Ok(low * 8)
    }
}

fn extract_lite_run(hdr: u8, cursor: &mut RleCursor<'_>) -> Result<usize, PluginError> {
    let low = (hdr & 0x0F) as usize;
    if low == 0 {
        Ok(cursor.read_u8()? as usize + 16)
    } else {
        Ok(low)
    }
}

fn extract_lite_fgbg_run(hdr: u8, cursor: &mut RleCursor<'_>) -> Result<usize, PluginError> {
    let low = (hdr & 0x0F) as usize;
    if low == 0 {
        Ok(cursor.read_u8()? as usize + 1)
    } else {
        Ok(low * 8)
    }
}

fn read_mega_run(cursor: &mut RleCursor<'_>) -> Result<usize, PluginError> {
    let run = cursor.read_u16_le()? as usize;
    if run == 0 {
        return Err(PluginError::Malformed(
            "zero-length mega RLE run is invalid".into(),
        ));
    }
    Ok(run)
}

fn check_pixel_capacity(
    pixel_pos: usize,
    add: usize,
    total_pixels: usize,
) -> Result<(), PluginError> {
    let end = pixel_pos
        .checked_add(add)
        .ok_or_else(|| PluginError::Malformed("RLE pixel position overflow".into()))?;
    if end > total_pixels {
        return Err(PluginError::Malformed(format!(
            "RLE run overflows tile pixel buffer ({end} > {total_pixels})"
        )));
    }
    Ok(())
}

fn write_bg_pixel(out: &mut [u8], pixel_pos: usize, width: usize, bpp: usize) {
    let dst_off = pixel_pos * bpp;
    if pixel_pos < width {
        out[dst_off..dst_off + bpp].fill(0);
    } else {
        let prev_off = (pixel_pos - width) * bpp;
        for i in 0..bpp {
            out[dst_off + i] = out[prev_off + i];
        }
    }
}

fn write_fg_pixel(
    out: &mut [u8],
    pixel_pos: usize,
    width: usize,
    bpp: usize,
    fg_pel: &[u8; 4],
) -> Result<(), PluginError> {
    let dst_off = pixel_pos * bpp;
    if pixel_pos < width {
        out[dst_off..dst_off + bpp].copy_from_slice(&fg_pel[..bpp]);
    } else {
        let prev_off = (pixel_pos - width) * bpp;
        for i in 0..bpp {
            out[dst_off + i] = out[prev_off + i] ^ fg_pel[i];
        }
    }
    Ok(())
}

fn write_bg_run(
    out: &mut [u8],
    pixel_pos: &mut usize,
    total_pixels: usize,
    width: usize,
    bpp: usize,
    run: usize,
) -> Result<(), PluginError> {
    check_pixel_capacity(*pixel_pos, run, total_pixels)?;
    for _ in 0..run {
        write_bg_pixel(out, *pixel_pos, width, bpp);
        *pixel_pos += 1;
    }
    Ok(())
}

fn write_fg_run(
    out: &mut [u8],
    pixel_pos: &mut usize,
    total_pixels: usize,
    width: usize,
    bpp: usize,
    fg_pel: &[u8; 4],
    run: usize,
) -> Result<(), PluginError> {
    check_pixel_capacity(*pixel_pos, run, total_pixels)?;
    for _ in 0..run {
        write_fg_pixel(out, *pixel_pos, width, bpp, fg_pel)?;
        *pixel_pos += 1;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_fgbg_image(
    out: &mut [u8],
    pixel_pos: &mut usize,
    total_pixels: usize,
    width: usize,
    bpp: usize,
    fg_pel: &[u8; 4],
    run: usize,
    cursor: &mut RleCursor<'_>,
) -> Result<(), PluginError> {
    check_pixel_capacity(*pixel_pos, run, total_pixels)?;
    let mut remaining = run;
    while remaining > 0 {
        let mask = cursor.read_u8()?;
        let bits = remaining.min(8);
        for bit in 0..bits {
            if (mask & (1u8 << bit)) != 0 {
                write_fg_pixel(out, *pixel_pos, width, bpp, fg_pel)?;
            } else {
                write_bg_pixel(out, *pixel_pos, width, bpp);
            }
            *pixel_pos += 1;
        }
        remaining -= bits;
    }
    Ok(())
}

fn write_fixed_mask_8(
    out: &mut [u8],
    pixel_pos: &mut usize,
    total_pixels: usize,
    width: usize,
    bpp: usize,
    fg_pel: &[u8; 4],
    mask: u8,
) -> Result<(), PluginError> {
    check_pixel_capacity(*pixel_pos, 8, total_pixels)?;
    for bit in 0..8 {
        if (mask & (1u8 << bit)) != 0 {
            write_fg_pixel(out, *pixel_pos, width, bpp, fg_pel)?;
        } else {
            write_bg_pixel(out, *pixel_pos, width, bpp);
        }
        *pixel_pos += 1;
    }
    Ok(())
}

fn write_color_run(
    out: &mut [u8],
    pixel_pos: &mut usize,
    total_pixels: usize,
    bpp: usize,
    color: &[u8; 4],
    run: usize,
) -> Result<(), PluginError> {
    check_pixel_capacity(*pixel_pos, run, total_pixels)?;
    for _ in 0..run {
        let dst_off = *pixel_pos * bpp;
        out[dst_off..dst_off + bpp].copy_from_slice(&color[..bpp]);
        *pixel_pos += 1;
    }
    Ok(())
}

fn write_color_image(
    out: &mut [u8],
    pixel_pos: &mut usize,
    total_pixels: usize,
    bpp: usize,
    run: usize,
    cursor: &mut RleCursor<'_>,
) -> Result<(), PluginError> {
    check_pixel_capacity(*pixel_pos, run, total_pixels)?;
    let byte_len = run
        .checked_mul(bpp)
        .ok_or_else(|| PluginError::Malformed("RLE color image byte length overflow".into()))?;
    let bytes = cursor.read_slice(byte_len)?;
    let dst_off = *pixel_pos * bpp;
    out[dst_off..dst_off + byte_len].copy_from_slice(bytes);
    *pixel_pos += run;
    Ok(())
}

fn write_dithered_run(
    out: &mut [u8],
    pixel_pos: &mut usize,
    total_pixels: usize,
    bpp: usize,
    pel_a: &[u8; 4],
    pel_b: &[u8; 4],
    pairs: usize,
) -> Result<(), PluginError> {
    let pixels = pairs
        .checked_mul(2)
        .ok_or_else(|| PluginError::Malformed("RLE dithered run overflow".into()))?;
    check_pixel_capacity(*pixel_pos, pixels, total_pixels)?;
    for _ in 0..pairs {
        let off_a = *pixel_pos * bpp;
        out[off_a..off_a + bpp].copy_from_slice(&pel_a[..bpp]);
        *pixel_pos += 1;
        let off_b = *pixel_pos * bpp;
        out[off_b..off_b + bpp].copy_from_slice(&pel_b[..bpp]);
        *pixel_pos += 1;
    }
    Ok(())
}
