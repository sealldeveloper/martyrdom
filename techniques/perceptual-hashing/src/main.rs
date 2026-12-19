use image::{
    ImageReader,
    imageops::{self, FilterType},
};
use martyrdom_recovery::{Result, run};
use serde_json::json;
use std::{io::Cursor, sync::LazyLock};

static COS: LazyLock<[[f64; 32]; 8]> = LazyLock::new(|| {
    std::array::from_fn(|k| {
        std::array::from_fn(|x| (((2 * x + 1) * k) as f64 * std::f64::consts::PI / 64.).cos())
    })
});

fn bits(values: impl Iterator<Item = bool>) -> String {
    format!("{:016x}", values.fold(0u64, |a, b| a << 1 | u64::from(b)))
}
fn main() -> Result {
    run(|i| {
        let bytes = std::fs::read(&i.path)?;
        let reader = || ImageReader::new(Cursor::new(&bytes)).with_guessed_format();
        let (w, h) = reader()?.into_dimensions()?;
        if w == 0 || h == 0 {
            return Err("Raster image has zero dimensions".into());
        }
        if w as u64 * h as u64 > 16_000_000 || w.max(h) > 16384 {
            return Err("Raster dimensions exceed analysis budget".into());
        }
        let luma = reader()?.decode()?.into_luma8();
        let a = imageops::resize(&luma, 8, 8, FilterType::Triangle);
        let sum = a.iter().map(|&v| v as u32).sum::<u32>();
        let ahash = bits(a.iter().map(|&v| v as u32 * 64 > sum));
        let d = imageops::resize(&luma, 9, 8, FilterType::Triangle);
        let dhash = bits(
            d.chunks_exact(9)
                .flat_map(|r| r.windows(2).map(|p| p[0] > p[1])),
        );
        let p = imageops::resize(&luma, 32, 32, FilterType::Triangle);
        let cos = &*COS;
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
        let mut coef = [0f64; 64];
        for ky in 0..8 {
            let cy = &cos[ky];
            for kx in 0..8 {
                let mut acc = 0.0_f64;
                for y in 0..32 {
                    acc += row_dct[y][kx] * cy[y];
                }
                if acc.abs() < 1e-7 {
                    acc = 0.;
                }
                coef[ky * 8 + kx] = acc;
            }
        }
        let mut sorted = coef;
        sorted.sort_by(f64::total_cmp);
        let median = (sorted[31] + sorted[32]) / 2.;
        let phash = bits(coef.iter().map(|&v| v > median));
        i.record("image.perceptual_hash","Media",None,json!({"width":w,"height":h,"ahash":ahash,"dhash":dhash,"phash":phash,"algorithm":"triangle-gray-dct32-v1"}),json!({"frame":0}))
    })
}

#[cfg(test)]
mod tests {
    use super::COS;

    #[test]
    fn cosine_lut_is_bit_exact() {
        for k in 0..8 {
            for x in 0..32 {
                let expected = (((2 * x + 1) * k) as f64 * std::f64::consts::PI / 64.).cos();
                assert_eq!(COS[k][x].to_bits(), expected.to_bits());
            }
        }
    }
}
