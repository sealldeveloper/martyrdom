use std::{
    fs::File,
    io::{Cursor, Read},
    sync::atomic::{AtomicBool, Ordering},
};

use image::{GenericImageView, ImageReader, imageops::FilterType};

use crate::model::{Dimensions, InputMessage, ParseConfig, PluginError, PreparedImage};

const READ_CHUNK_BYTES: usize = 256 * 1024;
const HARD_DIMENSION_EDGE: u32 = 65_535;

pub fn prepare_image(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<PreparedImage, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let bytes = read_bounded(input, metadata.len(), cancelled)?;
    check_cancelled(cancelled)?;

    let reader = ImageReader::new(Cursor::new(&bytes)).with_guessed_format()?;
    let format = reader.format().ok_or_else(|| {
        PluginError::UnsupportedInput("file signature is not a supported image container".into())
    })?;
    let (width, height) =
        ImageReader::with_format(Cursor::new(&bytes), format).into_dimensions()?;
    if width == 0 || height == 0 || width > HARD_DIMENSION_EDGE || height > HARD_DIMENSION_EDGE {
        return Err(PluginError::UnsupportedInput(format!(
            "image dimensions {width}x{height} are unsupported"
        )));
    }
    let pixels =
        u64::from(width)
            .checked_mul(u64::from(height))
            .ok_or(PluginError::PixelLimit {
                actual: u64::MAX,
                limit: config.max_pixels,
            })?;
    if pixels > config.max_pixels {
        return Err(PluginError::PixelLimit {
            actual: pixels,
            limit: config.max_pixels,
        });
    }
    check_cancelled(cancelled)?;
    let decoded = ImageReader::with_format(Cursor::new(&bytes), format).decode()?;
    check_cancelled(cancelled)?;
    let original = Dimensions { width, height };
    let resized =
        if width > config.max_inference_dimension || height > config.max_inference_dimension {
            decoded.resize(
                config.max_inference_dimension,
                config.max_inference_dimension,
                FilterType::Triangle,
            )
        } else {
            decoded
        };
    let (inference_width, inference_height) = resized.dimensions();
    let expected_rgb_bytes = u64::from(inference_width)
        .checked_mul(u64::from(inference_height))
        .and_then(|pixels| pixels.checked_mul(3))
        .ok_or_else(|| PluginError::UnsupportedInput("RGB allocation overflow".into()))?;
    if expected_rgb_bytes > config.max_pixels.saturating_mul(3) {
        return Err(PluginError::PixelLimit {
            actual: expected_rgb_bytes / 3,
            limit: config.max_pixels,
        });
    }
    let rgb = resized.into_rgb8().into_raw();
    if rgb.len() as u64 != expected_rgb_bytes {
        return Err(PluginError::UnsupportedInput(
            "decoded RGB length did not match image dimensions".into(),
        ));
    }
    check_cancelled(cancelled)?;
    Ok(PreparedImage {
        input: input.clone(),
        source: source_path(input),
        original,
        inference: Dimensions {
            width: inference_width,
            height: inference_height,
        },
        rgb,
        bytes_read: metadata.len(),
    })
}

fn read_bounded(
    input: &InputMessage,
    size: u64,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, PluginError> {
    let capacity = usize::try_from(size).map_err(|_| PluginError::InputTooLarge {
        actual: size,
        limit: size,
    })?;
    let mut output = Vec::with_capacity(capacity);
    let mut file = File::open(&input.staged_path)?;
    let mut buffer = vec![0; READ_CHUNK_BYTES];
    loop {
        check_cancelled(cancelled)?;
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        output.extend_from_slice(&buffer[..count]);
        if output.len() > capacity {
            return Err(PluginError::UnsupportedInput(
                "staged input grew while it was being read".into(),
            ));
        }
    }
    if output.len() != capacity {
        return Err(PluginError::UnsupportedInput(
            "staged input changed size while it was being read".into(),
        ));
    }
    Ok(output)
}

pub fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.to_string_lossy().into_owned())
}

pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
