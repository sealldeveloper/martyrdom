//! First-frame pixel triage. Pixel positions are not encoded file offsets.
use crate::Finding;
use image::{ColorType, ImageDecoder, ImageFormat, ImageReader, Limits};
use std::io::Cursor;

const PREFIX: usize = 512 * 1024;
const ORDERS: &[(&str, &[usize])] = &[
    ("RGBA", &[0, 1, 2, 3]),
    ("RGB", &[0, 1, 2]),
    ("BGR", &[2, 1, 0]),
    ("BGRA", &[2, 1, 0, 3]),
    ("R", &[0]),
    ("G", &[1]),
    ("B", &[2]),
    ("A", &[3]),
];

pub fn scan(bytes: &[u8], out: &mut Vec<Finding>) {
    let Some((pixels, width, alpha, gray)) = decode(bytes) else {
        return;
    };
    let mut signature = None;
    let mut encoded = None;
    let mut visual = None;
    'planes: for plane in 0..=2 {
        for &(name, order) in ORDERS {
            if signature.is_some() && encoded.is_some() && visual.is_some() {
                break 'planes;
            }
            if (!alpha && order.contains(&3)) || (gray && name != "R" && name != "A") {
                continue;
            }
            let label = if gray && name == "R" { "luma" } else { name };
            if signature.is_none() || encoded.is_none() {
                scan_order_bits(
                    &pixels,
                    order,
                    plane,
                    label,
                    &mut signature,
                    &mut encoded,
                );
            }
            if order.len() == 1 && visual.is_none() && structured(&pixels, width, order[0], plane) {
                visual = Some(format!(
                    "Coherent two-dimensional pattern isolated in {label} LSB plane {plane}"
                ));
            }
        }
    }
    for (method, confidence, reason) in [
        ("pixel-lsb-signature", "high", signature),
        ("pixel-lsb-base64", "medium", encoded),
        ("pixel-low-plane", "low", visual),
    ] {
        if let Some(reason) = reason {
            out.push(Finding {
                method: method.into(),
                confidence,
                reason,
                offset: None,
            });
        }
    }
}

type Raster = (Vec<[u8; 4]>, usize, bool, bool);

fn decode(bytes: &[u8]) -> Option<Raster> {
    if bytes.len() > 32 * 1024 * 1024 {
        return None;
    }
    let format = image::guess_format(bytes).ok()?;
    use ImageFormat::{Bmp, Gif, Jpeg, Png, Tiff, WebP};
    if !matches!(format, Png | Bmp | Tiff | Gif | WebP | Jpeg) {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(96 * 1024 * 1024);
    reader.limits(limits);
    let decoder = reader.into_decoder().ok()?;
    let (w, h) = decoder.dimensions();
    if w == 0
        || h == 0
        || u64::from(w) * u64::from(h) > 12_000_000
        || decoder.total_bytes() > 64 * 1024 * 1024
    {
        return None;
    }
    let color = decoder.color_type();
    let step = match color {
        ColorType::L8 | ColorType::La8 | ColorType::Rgb8 | ColorType::Rgba8 => 1,
        ColorType::L16 | ColorType::La16 | ColorType::Rgb16 | ColorType::Rgba16 => 2,
        _ => return None,
    };
    let mut raw = vec![0; decoder.total_bytes() as usize];
    decoder.read_image(&mut raw).ok()?;
    // The decoder returns native-endian samples; downscaling would lose 16-bit LSBs.
    let low = if cfg!(target_endian = "big") {
        step - 1
    } else {
        0
    };
    let gray = color.channel_count() <= 2;
    let alpha = color.has_alpha();
    let pixels = raw
        .chunks_exact(color.bytes_per_pixel() as usize)
        .take(PREFIX)
        .map(|p| {
            let at = |i: usize| p[i * step + low];
            let a = if alpha {
                at(color.channel_count() as usize - 1)
            } else {
                255
            };
            if gray {
                [at(0), at(0), at(0), a]
            } else {
                [at(0), at(1), at(2), a]
            }
        })
        .collect();
    Some((pixels, w as usize, alpha, gray))
}

// Only a rolling magic number and aggregate alphabet statistics, never a payload buffer.
#[derive(Default)]
struct Check {
    magic: u64,
    run: usize,
    symbols: u128,
    classes: u8,
}

impl Check {
    fn observe(&mut self, b: u8) -> (Option<&'static str>, bool) {
        let openstego = self.magic == u64::from_be_bytes(*b"OPENSTEG") && b == b'O';
        self.magic = (self.magic << 8) | u64::from(b);
        let kind = match self.magic.to_be_bytes() {
            _ if openstego => Some("OPENSTEGO"),
            [137, 80, 78, 71, 13, 10, 26, 10] => Some("PNG"),
            [.., b'G', b'I', b'F', b'8', b'7' | b'9', b'a'] => Some("GIF"),
            [.., b'%', b'P', b'D', b'F', b'-', b'1' | b'2', b'.'] => Some("PDF"),
            [.., b'P', b'K', 3, 4, 10 | 20 | 45 | 63, 0] => Some("ZIP"),
            [.., 255, 216, 255, 224 | 225, 0, _, b'J' | b'E'] => Some("JPEG"),
            [.., 55, 122, 188, 175, 39, 28] => Some("7z"),
            [.., 127, b'E', b'L', b'F', 1 | 2, 1 | 2, 1] => Some("ELF"),
            _ => None,
        };
        let class = match b {
            b'A'..=b'Z' => 1,
            b'a'..=b'z' => 2,
            b'0'..=b'9' => 4,
            b'+' | b'/' | b'-' | b'_' => 8,
            _ => 0,
        };
        if class == 0 {
            self.run = 0;
            self.symbols = 0;
            self.classes = 0;
        } else {
            self.run += 1;
            self.symbols |= 1u128 << b;
            self.classes |= class;
        }
        (
            kind,
            self.run >= 32 && self.classes & 3 == 3 && self.symbols.count_ones() >= 16,
        )
    }
}

#[inline(always)]
fn observe_byte(
    byte: u8,
    checks: &mut [Check; 2],
    label: &str,
    plane: u8,
    signature: &mut Option<String>,
    encoded: &mut Option<String>,
) -> bool {
    for (i, check) in checks.iter_mut().enumerate() {
        let (value, bits) = if i == 0 {
            (byte, "MSB-first")
        } else {
            (byte.reverse_bits(), "LSB-first")
        };
        let (kind, run) = check.observe(value);
        if let Some(kind) = kind {
            signature.get_or_insert_with(|| {
                format!("{kind} file signature in {label} LSB plane {plane}, {bits}")
            });
        }
        if run {
            encoded.get_or_insert_with(|| {
                format!("Diverse Base64-like run in {label} LSB plane {plane}, {bits}")
            });
        }
    }
    signature.is_some() && encoded.is_some()
}

fn scan_order_bits(
    pixels: &[[u8; 4]],
    order: &[usize],
    plane: u8,
    label: &str,
    signature: &mut Option<String>,
    encoded: &mut Option<String>,
) {
    let mut checks = [Check::default(), Check::default()];
    match order {
        &[c0] => {
            for chunk in pixels.chunks_exact(8) {
                let byte = (((chunk[0][c0] >> plane) & 1) << 7)
                    | (((chunk[1][c0] >> plane) & 1) << 6)
                    | (((chunk[2][c0] >> plane) & 1) << 5)
                    | (((chunk[3][c0] >> plane) & 1) << 4)
                    | (((chunk[4][c0] >> plane) & 1) << 3)
                    | (((chunk[5][c0] >> plane) & 1) << 2)
                    | (((chunk[6][c0] >> plane) & 1) << 1)
                    | ((chunk[7][c0] >> plane) & 1);
                if observe_byte(byte, &mut checks, label, plane, signature, encoded) {
                    break;
                }
            }
        }
        &[c0, c1, c2, c3] => {
            for chunk in pixels.chunks_exact(2) {
                let p0 = chunk[0];
                let p1 = chunk[1];
                let byte = (((p0[c0] >> plane) & 1) << 7)
                    | (((p0[c1] >> plane) & 1) << 6)
                    | (((p0[c2] >> plane) & 1) << 5)
                    | (((p0[c3] >> plane) & 1) << 4)
                    | (((p1[c0] >> plane) & 1) << 3)
                    | (((p1[c1] >> plane) & 1) << 2)
                    | (((p1[c2] >> plane) & 1) << 1)
                    | ((p1[c3] >> plane) & 1);
                if observe_byte(byte, &mut checks, label, plane, signature, encoded) {
                    break;
                }
            }
        }
        &[c0, c1, c2] => {
            let chunks = pixels.chunks_exact(8);
            let remainder = chunks.remainder();
            for chunk in chunks {
                let b0 = (((chunk[0][c0] >> plane) & 1) << 7)
                    | (((chunk[0][c1] >> plane) & 1) << 6)
                    | (((chunk[0][c2] >> plane) & 1) << 5)
                    | (((chunk[1][c0] >> plane) & 1) << 4)
                    | (((chunk[1][c1] >> plane) & 1) << 3)
                    | (((chunk[1][c2] >> plane) & 1) << 2)
                    | (((chunk[2][c0] >> plane) & 1) << 1)
                    | ((chunk[2][c1] >> plane) & 1);
                if observe_byte(b0, &mut checks, label, plane, signature, encoded) {
                    return;
                }
                let b1 = (((chunk[2][c2] >> plane) & 1) << 7)
                    | (((chunk[3][c0] >> plane) & 1) << 6)
                    | (((chunk[3][c1] >> plane) & 1) << 5)
                    | (((chunk[3][c2] >> plane) & 1) << 4)
                    | (((chunk[4][c0] >> plane) & 1) << 3)
                    | (((chunk[4][c1] >> plane) & 1) << 2)
                    | (((chunk[4][c2] >> plane) & 1) << 1)
                    | ((chunk[5][c0] >> plane) & 1);
                if observe_byte(b1, &mut checks, label, plane, signature, encoded) {
                    return;
                }
                let b2 = (((chunk[5][c1] >> plane) & 1) << 7)
                    | (((chunk[5][c2] >> plane) & 1) << 6)
                    | (((chunk[6][c0] >> plane) & 1) << 5)
                    | (((chunk[6][c1] >> plane) & 1) << 4)
                    | (((chunk[6][c2] >> plane) & 1) << 3)
                    | (((chunk[7][c0] >> plane) & 1) << 2)
                    | (((chunk[7][c1] >> plane) & 1) << 1)
                    | ((chunk[7][c2] >> plane) & 1);
                if observe_byte(b2, &mut checks, label, plane, signature, encoded) {
                    return;
                }
            }
            let mut byte = 0u8;
            let mut count = 0;
            for pixel in remainder {
                for &channel in &[c0, c1, c2] {
                    byte = (byte << 1) | ((pixel[channel] >> plane) & 1);
                    count += 1;
                    if count == 8 {
                        count = 0;
                        if observe_byte(byte, &mut checks, label, plane, signature, encoded) {
                            return;
                        }
                    }
                }
            }
        }
        _ => {
            let mut byte = 0u8;
            let mut count = 0;
            for pixel in pixels {
                for &channel in order {
                    byte = (byte << 1) | ((pixel[channel] >> plane) & 1);
                    count += 1;
                    if count == 8 {
                        count = 0;
                        if observe_byte(byte, &mut checks, label, plane, signature, encoded) {
                            return;
                        }
                    }
                }
            }
        }
    }
}

// Require edges in both directions, mostly contiguous regions, and almost no
// corresponding changes in other bits. Balance or entropy alone is not evidence.
fn structured(pixels: &[[u8; 4]], w: usize, c: usize, plane: u8) -> bool {
    let h = pixels.len() / w;
    if w < 32 || h < 32 {
        return false;
    }
    let mask = 1 << plane;
    let mut ones = 0;
    let mut edges_x = 0usize;
    let mut edges_y = 0usize;
    let mut isolated = 0;
    for y in 1..h {
        let prev_row = &pixels[(y - 1) * w..y * w];
        let curr_row = &pixels[y * w..(y + 1) * w];
        let mut left = curr_row[0][c];
        for x in 1..w {
            let v = curr_row[x][c];
            ones += usize::from(v & mask != 0);
            let diff_x = v ^ left;
            if diff_x & mask != 0 {
                edges_x += 1;
                isolated += usize::from(diff_x == mask);
            }
            let diff_y = v ^ prev_row[x][c];
            if diff_y & mask != 0 {
                edges_y += 1;
                isolated += usize::from(diff_y == mask);
            }
            left = v;
        }
    }
    let n = (w - 1) * (h - 1);
    let minority = ones.min(n - ones);
    minority * 25 >= n
        && edges_x >= 24
        && edges_x * 4 < minority * 3
        && edges_y >= 24
        && edges_y * 4 < minority * 3
        && isolated * 100 >= 98 * (edges_x + edges_y)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Rgba, RgbaImage};

    fn check(img: RgbaImage) -> Vec<Finding> {
        let mut png = Cursor::new(Vec::new());
        img.write_to(&mut png, ImageFormat::Png).unwrap();
        let mut out = Vec::new();
        scan(png.get_ref(), &mut out);
        out
    }

    #[test]
    fn rgba_base64_without_content() {
        let mut img = RgbaImage::new(32, 32);
        for (i, b) in b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=".iter().enumerate() {
            for j in 0..8 {
                img.as_mut()[i * 8 + j] = (b >> (7 - j)) & 1;
            }
        }
        let out = check(img);
        assert!(
            out.iter()
                .any(|f| f.reason.contains("Base64") && f.reason.contains("RGBA"))
        );
        assert!(
            out.iter()
                .all(|f| !f.reason.contains("QUJD") && f.offset.is_none())
        );
    }

    #[test]
    fn openstego_first_pixels_both_bit_orders() {
        for (reverse, label) in [(false, "MSB-first"), (true, "LSB-first")] {
            let mut img = RgbaImage::new(6, 4);
            for (i, b) in b"OPENSTEGO".iter().enumerate() {
                for j in 0..8 {
                    let bit = i * 8 + j;
                    let shift = if reverse { j } else { 7 - j };
                    img.as_mut()[4 * (bit / 3) + bit % 3] = (b >> shift) & 1;
                }
            }
            assert!(
                check(img)
                    .iter()
                    .any(|f| f.reason.contains("OPENSTEGO") && f.reason.contains(label))
            );
        }
    }

    #[test]
    fn reverse_bit_order_and_channel_orders() {
        for (name, order) in [("BGR", [2, 1, 0]), ("RGB", [0, 1, 2])] {
            let mut img = RgbaImage::new(16, 16);
            for (i, b) in b"\x89PNG\r\n\x1a\n".iter().enumerate() {
                for j in 0..8 {
                    let bit = i * 8 + j;
                    img.as_mut()[4 * (bit / 3) + order[bit % 3]] = ((b >> j) & 1) << 1;
                }
            }
            assert!(check(img).iter().any(|f| f.confidence == "high"
                && f.reason.contains(name)
                && f.reason.contains("LSB-first")));
        }
    }

    #[test]
    fn isolated_structure_not_visible_edges_or_gradients() {
        let blocks = |contrast: u8| {
            RgbaImage::from_fn(96, 96, |x, y| {
                let v = ((x / 8 + y / 8) % 2) as u8 * contrast;
                Rgba([v, 0, 0, 255])
            })
        };
        assert!(check(blocks(1)).iter().any(|f| f.confidence == "low"));
        assert!(check(blocks(255)).is_empty());
        assert!(
            check(RgbaImage::from_fn(128, 128, |x, y| Rgba([
                x as u8,
                y as u8,
                (x + y) as u8,
                255
            ])))
            .is_empty()
        );
        let mut out = Vec::new();
        scan(b"\x89PNG\r\n\x1a\n", &mut out);
        assert!(out.is_empty());
    }
}
