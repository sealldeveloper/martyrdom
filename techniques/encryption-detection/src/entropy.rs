use std::{
    io::{Read, Seek, SeekFrom},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::model::{ByteRange, EntropyRegion, ParseConfig, PluginError};

#[derive(Debug, Clone)]
pub struct EntropyAnalysis {
    pub entropy: f64,
    pub sampled_bytes: u64,
    pub regions_examined: u64,
    pub high_entropy_regions: u64,
    pub reported_regions: Vec<EntropyRegion>,
    pub sampled_ranges: Vec<ByteRange>,
}

pub fn analyze<R: Read + Seek>(
    file: &mut R,
    file_size: u64,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, u64) -> Result<(), PluginError>,
) -> Result<EntropyAnalysis, PluginError> {
    let ranges = sample_ranges(file_size, config);
    let mut histogram = [0_u64; 256];
    let mut sampled_bytes = 0_u64;
    let mut high_entropy_regions = 0_u64;
    let mut reported_regions = Vec::new();
    let mut buffer = vec![0_u8; config.region_bytes];

    for (index, range) in ranges.iter().enumerate() {
        check_cancelled(cancelled)?;
        file.seek(SeekFrom::Start(range.offset))?;
        let wanted = usize::try_from(range.length).unwrap_or(usize::MAX);
        let mut consumed = 0_usize;
        while consumed < wanted {
            check_cancelled(cancelled)?;
            let read_len = (wanted - consumed).min(buffer.len());
            let read = file.read(&mut buffer[..read_len])?;
            if read == 0 {
                break;
            }
            let mut region_histogram = [0_u64; 256];
            for &byte in &buffer[..read] {
                region_histogram[byte as usize] += 1;
            }
            for (global, &local) in histogram.iter_mut().zip(&region_histogram) {
                *global += local;
            }
            let region_entropy = entropy_from_histogram(&region_histogram, read as u64);
            if region_entropy >= config.minimum_entropy {
                high_entropy_regions += 1;
                if reported_regions.len() < config.max_reported_regions {
                    reported_regions.push(EntropyRegion {
                        offset: range.offset + consumed as u64,
                        length: read as u64,
                        entropy: round_entropy(region_entropy),
                    });
                }
            }
            consumed += read;
            sampled_bytes += read as u64;
        }
        progress((index + 1) as u64, ranges.len() as u64)?;
    }

    Ok(EntropyAnalysis {
        entropy: round_entropy(entropy_from_histogram(&histogram, sampled_bytes)),
        sampled_bytes,
        regions_examined: ranges.len() as u64,
        high_entropy_regions,
        reported_regions,
        sampled_ranges: ranges,
    })
}

pub fn analyze_slice(
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, u64) -> Result<(), PluginError>,
) -> Result<EntropyAnalysis, PluginError> {
    let file_size = bytes.len() as u64;
    let ranges = sample_ranges(file_size, config);
    let mut histogram = [0_u64; 256];
    let mut sampled_bytes = 0_u64;
    let mut high_entropy_regions = 0_u64;
    let mut reported_regions = Vec::new();
    let region_chunk = config.region_bytes.max(1);

    for (index, range) in ranges.iter().enumerate() {
        check_cancelled(cancelled)?;
        let start = usize::try_from(range.offset)
            .unwrap_or(bytes.len())
            .min(bytes.len());
        let wanted = usize::try_from(range.length)
            .unwrap_or(bytes.len())
            .min(bytes.len().saturating_sub(start));
        let mut consumed = 0_usize;
        while consumed < wanted {
            check_cancelled(cancelled)?;
            let read_len = (wanted - consumed).min(region_chunk);
            let slice = &bytes[start + consumed..start + consumed + read_len];
            if slice.is_empty() {
                break;
            }
            let mut region_histogram = [0_u64; 256];
            for &byte in slice {
                region_histogram[byte as usize] += 1;
            }
            for (global, &local) in histogram.iter_mut().zip(&region_histogram) {
                *global += local;
            }
            let region_entropy = entropy_from_histogram(&region_histogram, slice.len() as u64);
            if region_entropy >= config.minimum_entropy {
                high_entropy_regions += 1;
                if reported_regions.len() < config.max_reported_regions {
                    reported_regions.push(EntropyRegion {
                        offset: range.offset + consumed as u64,
                        length: slice.len() as u64,
                        entropy: round_entropy(region_entropy),
                    });
                }
            }
            consumed += slice.len();
            sampled_bytes += slice.len() as u64;
        }
        progress((index + 1) as u64, ranges.len() as u64)?;
    }

    Ok(EntropyAnalysis {
        entropy: round_entropy(entropy_from_histogram(&histogram, sampled_bytes)),
        sampled_bytes,
        regions_examined: ranges.len() as u64,
        high_entropy_regions,
        reported_regions,
        sampled_ranges: ranges,
    })
}

fn sample_ranges(file_size: u64, config: &ParseConfig) -> Vec<ByteRange> {
    if file_size == 0 {
        return Vec::new();
    }
    let byte_budget = (config.max_sample_bytes as u64).min(file_size);
    let region = (config.region_bytes as u64).min(byte_budget).min(file_size);
    let by_bytes = byte_budget.div_ceil(region).max(1);
    let count = by_bytes.min(config.max_regions as u64);
    if count == 1 {
        return vec![ByteRange {
            offset: 0,
            length: region,
        }];
    }
    if file_size <= byte_budget && count * region >= file_size {
        let mut ranges = Vec::new();
        let mut offset = 0_u64;
        while offset < file_size && ranges.len() < config.max_regions {
            let length = region.min(file_size - offset);
            ranges.push(ByteRange { offset, length });
            offset += length;
        }
        return ranges;
    }

    let last_offset = file_size.saturating_sub(region);
    let denominator = count - 1;
    let mut ranges = Vec::with_capacity(count as usize);
    for index in 0..count {
        let offset = ((last_offset as u128 * index as u128) / denominator as u128) as u64;
        if ranges
            .last()
            .is_some_and(|prior: &ByteRange| prior.offset == offset)
        {
            continue;
        }
        ranges.push(ByteRange {
            offset,
            length: region.min(file_size - offset),
        });
    }
    ranges
}

#[cfg(test)]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut histogram = [0_u64; 256];
    for byte in bytes {
        histogram[*byte as usize] += 1;
    }
    entropy_from_histogram(&histogram, bytes.len() as u64)
}

fn entropy_from_histogram(histogram: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    histogram
        .iter()
        .filter(|count| **count > 0)
        .fold(0.0, |entropy, count| {
            let probability = *count as f64 / total as f64;
            entropy - probability * probability.log2()
        })
}

fn round_entropy(value: f64) -> f64 {
    (value * 1_000_000.0).round() / 1_000_000.0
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
    use serde_json::json;
    use std::fs::File;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn entropy_has_expected_extremes() {
        assert_eq!(shannon_entropy(&[0; 4096]), 0.0);
        let uniform: Vec<u8> = (0_u8..=255).cycle().take(4096).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 0.0001);
    }

    #[test]
    fn sample_budget_caps_a_larger_region_setting() {
        let mut fixture = NamedTempFile::new().unwrap();
        fixture.write_all(&vec![0x55; 1024 * 1024]).unwrap();
        let config = ParseConfig::from_json(&json!({
            "maxSampleBytes": 4096,
            "regionBytes": 65536,
            "maxRegions": 4
        }))
        .unwrap();
        let mut file = File::open(fixture.path()).unwrap();
        let analysis = analyze(
            &mut file,
            1024 * 1024,
            &config,
            &AtomicBool::new(false),
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(analysis.sampled_bytes, 4096);
        assert_eq!(analysis.sampled_ranges[0].length, 4096);
    }

    #[test]
    fn large_inputs_use_bounded_even_samples() {
        let mut fixture = NamedTempFile::new().unwrap();
        fixture.write_all(&vec![0x55; 1024 * 1024]).unwrap();
        let config = ParseConfig::from_json(&json!({
            "maxSampleBytes": 65536,
            "regionBytes": 16384,
            "maxRegions": 4
        }))
        .unwrap();
        let mut file = File::open(fixture.path()).unwrap();
        let analysis = analyze(
            &mut file,
            1024 * 1024,
            &config,
            &AtomicBool::new(false),
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(analysis.sampled_bytes, 65536);
        assert_eq!(analysis.regions_examined, 4);
        assert_eq!(analysis.sampled_ranges.first().unwrap().offset, 0);
        assert_eq!(analysis.sampled_ranges.last().unwrap().offset, 1032192);
    }
}
