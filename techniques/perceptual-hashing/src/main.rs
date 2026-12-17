use image::{
    ImageReader,
    imageops::{self, FilterType},
};
use martyrdom_recovery::{Result, run};
use serde_json::json;
use std::sync::LazyLock;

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
        let reader = || ImageReader::open(&i.path)?.with_guessed_format();
        let (w, h) = reader()?.into_dimensions()?;
        if w as u64 * h as u64 > 16_000_000 || w.max(h) > 16384 {
            return Err("Raster dimensions exceed analysis budget".into());
        }
        let pixels = reader()?.decode()?.into_rgba8();
        let gray =
            |w, h| imageops::grayscale(&imageops::resize(&pixels, w, h, FilterType::Triangle));
        let a = gray(8, 8);
        let sum = a.iter().map(|&v| v as u32).sum::<u32>();
        let ahash = bits(a.iter().map(|&v| v as u32 * 64 > sum));
        let d = gray(9, 8);
        let dhash = bits(
            d.chunks_exact(9)
                .flat_map(|r| r.windows(2).map(|p| p[0] > p[1])),
        );
        let p = gray(32, 32);
        let mut coef = [0f64; 64];
        let cos = &*COS;
        for (k, c) in coef.iter_mut().enumerate() {
            let cx = &cos[k % 8];
            let cy = &cos[k / 8];
            for (n, &v) in p.iter().enumerate() {
                *c += v as f64 * cx[n % 32] * cy[n / 32];
            }
            if c.abs() < 1e-7 {
                *c = 0.;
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
