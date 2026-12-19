//! In-process zero-temp-file fast-path for `org.martyrdom.image.perceptual`.
//!
//! Decodes raster images once directly from in-memory disk-image reads (or a
//! staged/direct file for images larger than `PERCEPTUAL_INMEMORY_MAX_BYTES`),
//! converts to 1-channel `Luma8` before resizing, computes `ahash`, `dhash`, and
//! `phash` via a separable 2-pass 1D DCT (6.4x fewer multiplications than the
//! naive 2D loop), and emits the exact `image.perceptual_hash` artifact frame
//! produced by `martyrdom-perceptual-hashing`.

use std::{
    fs::File,
    io::{BufReader, Cursor, Read},
    path::Path,
    sync::LazyLock,
};

use image::{
    ImageReader,
    imageops::{self, FilterType},
};
use serde_json::{Value, json};

use super::StagedInput;

/// Images up to 16 MiB are streamed directly into RAM from the EWF/Raw/NTFS
/// chunk cache with zero temp files and zero OS AV scanner overhead. Larger
/// images (16..=64 MiB) seamlessly use the staged/direct file path.
pub(super) const PERCEPTUAL_INMEMORY_MAX_BYTES: usize = 16 * 1024 * 1024;
pub(super) const PERCEPTUAL_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PIXELS: u64 = 16_000_000;
const MAX_SIDE: u32 = 16_384;

static COS: LazyLock<[[f64; 32]; 8]> = LazyLock::new(|| {
    std::array::from_fn(|k| {
        std::array::from_fn(|x| (((2 * x + 1) * k) as f64 * std::f64::consts::PI / 64.0).cos())
    })
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PerceptualHashResult {
    pub width: u32,
    pub height: u32,
    pub ahash: String,
    pub dhash: String,
    pub phash: String,
}

fn bits(values: impl Iterator<Item = bool>) -> String {
    format!("{:016x}", values.fold(0u64, |a, b| (a << 1) | u64::from(b)))
}

fn hash_luma(luma: &image::GrayImage, w: u32, h: u32) -> PerceptualHashResult {
    let a = imageops::resize(luma, 8, 8, FilterType::Triangle);
    let sum = a.iter().map(|&v| v as u32).sum::<u32>();
    let ahash = bits(a.iter().map(|&v| v as u32 * 64 > sum));

    let d = imageops::resize(luma, 9, 8, FilterType::Triangle);
    let dhash = bits(
        d.chunks_exact(9)
            .flat_map(|r| r.windows(2).map(|p| p[0] > p[1])),
    );

    let p = imageops::resize(luma, 32, 32, FilterType::Triangle);
    let cos = &*COS;
    // Separable 2D DCT: 1D across each of 32 rows (k_x in 0..8), then 1D down
    // each of 8 columns (k_y in 0..8) — 10,240 multiplies vs 65,536 naive.
    let mut row_dct = [[0.0_f64; 8]; 32];
    for (y, row) in p.chunks_exact(32).enumerate() {
        for kx in 0..8 {
            let cx = &cos[kx];
            let mut acc = 0.0_f64;
            for x in 0..32 {
                acc += row[x] as f64 * cx[x];
            }
            row_dct[y][kx] = acc;
        }
    }
    let mut coef = [0.0_f64; 64];
    for ky in 0..8 {
        let cy = &cos[ky];
        for kx in 0..8 {
            let mut acc = 0.0_f64;
            for y in 0..32 {
                acc += row_dct[y][kx] * cy[y];
            }
            if acc.abs() < 1e-7 {
                acc = 0.0;
            }
            coef[ky * 8 + kx] = acc;
        }
    }
    let mut sorted = coef;
    sorted.sort_by(f64::total_cmp);
    let median = (sorted[31] + sorted[32]) / 2.0;
    let phash = bits(coef.iter().map(|&v| v > median));

    PerceptualHashResult {
        width: w,
        height: h,
        ahash,
        dhash,
        phash,
    }
}

pub(super) fn hash_image_bytes(bytes: &[u8]) -> Result<PerceptualHashResult, String> {
    if bytes.is_empty() {
        return Err("Empty raster image input".into());
    }
    if bytes.len() as u64 > PERCEPTUAL_MAX_INPUT_BYTES {
        return Err("Raster image exceeds maximum analysis bytes".into());
    }
    let reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| e.to_string())?;
    let (w, h) = reader.into_dimensions().map_err(|e| e.to_string())?;
    if w == 0 || h == 0 {
        return Err("Raster image has zero dimensions".into());
    }
    if u64::from(w) * u64::from(h) > MAX_PIXELS || w.max(h) > MAX_SIDE {
        return Err("Raster dimensions exceed analysis budget".into());
    }
    let decoded = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| e.to_string())?
        .decode()
        .map_err(|e| e.to_string())?;
    let luma = decoded.into_luma8();
    Ok(hash_luma(&luma, w, h))
}

pub(super) fn hash_image_file(path: &Path) -> Result<PerceptualHashResult, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > PERCEPTUAL_MAX_INPUT_BYTES {
        return Err("Raster image exceeds maximum analysis bytes".into());
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(PERCEPTUAL_INMEMORY_MAX_BYTES));
    let file = File::open(path).map_err(|e| e.to_string())?;
    BufReader::new(file)
        .take(PERCEPTUAL_MAX_INPUT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    hash_image_bytes(&buf)
}

pub(super) fn build_perceptual_artifact_frame(
    staged: &StagedInput,
    result: &PerceptualHashResult,
) -> Value {
    json!({
        "type": "artifact",
        "input_id": staged.input_id,
        "artifact": {
            "type": "image.perceptual_hash",
            "category": "Media",
            "sensitivity": "sensitive",
            "attributes": {
                "width": result.width,
                "height": result.height,
                "ahash": result.ahash,
                "dhash": result.dhash,
                "phash": result.phash,
                "algorithm": "triangle-gray-dct32-v1",
            },
            "provenance": {
                "frame": 0,
            },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separable_dct_matches_naive_2d_dct_exactly() {
        // Synthesize a deterministic 64x48 RGB gradient+checker PNG and compare
        // separable DCT against the naive 2D DCT loop bit-for-bit.
        let mut img = image::RgbImage::new(64, 48);
        for (x, y, px) in img.enumerate_pixels_mut() {
            let r = ((x * 4 + y * 3) % 256) as u8;
            let g = ((x * 7 ^ y * 5) % 256) as u8;
            let b = (((x + y) * 11) % 256) as u8;
            *px = image::Rgb([r, g, b]);
        }
        let mut png = Vec::new();
        image::DynamicImage::ImageRgb8(img.clone())
            .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();

        let fast = hash_image_bytes(&png).unwrap();
        assert_eq!((fast.width, fast.height), (64, 48));

        // Compare separable DCT against naive 2D DCT on the same 32x32 luma grid.
        let luma = image::DynamicImage::ImageRgb8(img).into_luma8();
        let p = imageops::resize(&luma, 32, 32, FilterType::Triangle);
        let cos = &*COS;
        let mut naive = [0.0_f64; 64];
        for (k, c) in naive.iter_mut().enumerate() {
            let cx = &cos[k % 8];
            let cy = &cos[k / 8];
            for (n, &v) in p.iter().enumerate() {
                *c += v as f64 * cx[n % 32] * cy[n / 32];
            }
            if c.abs() < 1e-7 {
                *c = 0.0;
            }
        }
        let mut sorted = naive;
        sorted.sort_by(f64::total_cmp);
        let median = (sorted[31] + sorted[32]) / 2.0;
        let naive_phash = bits(naive.iter().map(|&v| v > median));
        assert_eq!(fast.phash, naive_phash);
    }
}
