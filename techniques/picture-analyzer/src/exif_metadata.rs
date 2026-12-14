use std::io::{BufReader, Cursor};

use exif::{Exif, Field, In, Reader, Tag, Value as ExifValue};
use serde_json::Value;

use crate::{
    metadata::{GeoPoint, MetadataResult, clean_text},
    model::Warning,
    time::normalize_timestamp,
};

pub fn parse(
    bytes: &[u8],
    max_text_bytes: usize,
    fallback_offset_minutes: Option<i32>,
) -> MetadataResult {
    let mut result = MetadataResult::default();
    let mut reader = Reader::new();
    reader.continue_on_error(true);
    let mut input = BufReader::new(Cursor::new(bytes));
    let exif = match reader.read_from_container(&mut input) {
        Ok(exif) => Some(exif),
        Err(error) => {
            let mut partial_errors = Vec::new();
            match error.distill_partial_result(|errors| {
                partial_errors = errors;
            }) {
                Ok(exif) => {
                    result.warnings.push(Warning {
                        code: "PARTIAL_EXIF".into(),
                        message: format!(
                            "EXIF metadata was partially recovered; {} field errors were ignored",
                            partial_errors.len()
                        ),
                    });
                    Some(exif)
                }
                Err(exif::Error::NotFound(_)) => None,
                Err(error) => {
                    result.warnings.push(Warning {
                        code: "EXIF_PARSE_FAILED".into(),
                        message: format!("EXIF metadata could not be parsed: {error}"),
                    });
                    None
                }
            }
        }
    };
    let Some(exif) = exif else {
        return result;
    };

    result.dimensions = exif_dimensions(&exif);
    result.has_thumbnail = exif.fields().any(|field| field.ifd_num == In::THUMBNAIL);

    insert_text(
        &mut result,
        "camera_make",
        field_text(&exif, Tag::Make, In::PRIMARY, max_text_bytes),
        "EXIF:IFD0/Make",
    );
    insert_text(
        &mut result,
        "camera_model",
        field_text(&exif, Tag::Model, In::PRIMARY, max_text_bytes),
        "EXIF:IFD0/Model",
    );
    insert_text(
        &mut result,
        "software",
        field_text(&exif, Tag::Software, In::PRIMARY, max_text_bytes),
        "EXIF:IFD0/Software",
    );
    insert_text(
        &mut result,
        "lens_make",
        field_text(&exif, Tag::LensMake, In::PRIMARY, max_text_bytes),
        "EXIF:ExifIFD/LensMake",
    );
    insert_text(
        &mut result,
        "lens_model",
        field_text(&exif, Tag::LensModel, In::PRIMARY, max_text_bytes),
        "EXIF:ExifIFD/LensModel",
    );

    for (key, tag, path) in [
        ("orientation", Tag::Orientation, "EXIF:IFD0/Orientation"),
        (
            "exposure_time",
            Tag::ExposureTime,
            "EXIF:ExifIFD/ExposureTime",
        ),
        ("f_number", Tag::FNumber, "EXIF:ExifIFD/FNumber"),
        (
            "photographic_sensitivity",
            Tag::PhotographicSensitivity,
            "EXIF:ExifIFD/PhotographicSensitivity",
        ),
        ("focal_length", Tag::FocalLength, "EXIF:ExifIFD/FocalLength"),
        ("flash", Tag::Flash, "EXIF:ExifIFD/Flash"),
        ("color_space", Tag::ColorSpace, "EXIF:ExifIFD/ColorSpace"),
        ("x_resolution", Tag::XResolution, "EXIF:IFD0/XResolution"),
        ("y_resolution", Tag::YResolution, "EXIF:IFD0/YResolution"),
        (
            "resolution_unit",
            Tag::ResolutionUnit,
            "EXIF:IFD0/ResolutionUnit",
        ),
    ] {
        if let Some(value) = display_field(&exif, tag, In::PRIMARY, max_text_bytes) {
            result.values.insert(key.into(), Value::String(value));
            result.fields.push(path.into());
        }
    }

    let timestamp_raw = field_text(&exif, Tag::DateTimeOriginal, In::PRIMARY, max_text_bytes)
        .or_else(|| field_text(&exif, Tag::DateTimeDigitized, In::PRIMARY, max_text_bytes))
        .or_else(|| field_text(&exif, Tag::DateTime, In::PRIMARY, max_text_bytes));
    if let Some(raw) = timestamp_raw {
        let source = if exif.get_field(Tag::DateTimeOriginal, In::PRIMARY).is_some() {
            "EXIF:ExifIFD/DateTimeOriginal"
        } else if exif
            .get_field(Tag::DateTimeDigitized, In::PRIMARY)
            .is_some()
        {
            "EXIF:ExifIFD/DateTimeDigitized"
        } else {
            "EXIF:IFD0/DateTime"
        };
        let subsecond = field_text(&exif, Tag::SubSecTimeOriginal, In::PRIMARY, max_text_bytes);
        let offset = field_text(&exif, Tag::OffsetTimeOriginal, In::PRIMARY, max_text_bytes)
            .or_else(|| field_text(&exif, Tag::OffsetTime, In::PRIMARY, max_text_bytes));
        result.timestamp = normalize_timestamp(
            &raw,
            subsecond.as_deref(),
            offset.as_deref(),
            fallback_offset_minutes,
            source,
        );
        result.fields.push(source.into());
        if subsecond.is_some() {
            result.fields.push("EXIF:ExifIFD/SubSecTimeOriginal".into());
        }
        if offset.is_some() {
            result.fields.push("EXIF:ExifIFD/OffsetTimeOriginal".into());
        }
    }

    let latitude = gps_coordinate(&exif, Tag::GPSLatitude, Tag::GPSLatitudeRef, 'N', 'S');
    let longitude = gps_coordinate(&exif, Tag::GPSLongitude, Tag::GPSLongitudeRef, 'E', 'W');
    if let (Some(latitude), Some(longitude)) = (latitude, longitude) {
        let altitude = rational_first(&exif, Tag::GPSAltitude, In::PRIMARY).map(|value| {
            let below_sea_level = exif
                .get_field(Tag::GPSAltitudeRef, In::PRIMARY)
                .and_then(|field| field.value.get_uint(0))
                == Some(1);
            if below_sea_level { -value } else { value }
        });
        let point = GeoPoint {
            latitude,
            longitude,
            altitude_m: altitude,
        };
        if point.valid() {
            result.geo = Some(point);
            result.fields.extend([
                "EXIF:GPS/GPSLatitude".into(),
                "EXIF:GPS/GPSLongitude".into(),
            ]);
            if altitude.is_some() {
                result.fields.push("EXIF:GPS/GPSAltitude".into());
            }
        } else {
            result.warnings.push(Warning {
                code: "INVALID_GPS".into(),
                message: "EXIF GPS coordinates were outside valid WGS84 ranges".into(),
            });
        }
    }

    if result.has_thumbnail {
        result.fields.push("EXIF:IFD1".into());
    }
    result.fields.sort();
    result.fields.dedup();
    result
}

fn insert_text(result: &mut MetadataResult, key: &str, value: Option<String>, provenance: &str) {
    if let Some(value) = value {
        result.values.insert(key.into(), Value::String(value));
        result.fields.push(provenance.into());
    }
}

fn field_text(exif: &Exif, tag: Tag, ifd: In, max_text_bytes: usize) -> Option<String> {
    let field = exif.get_field(tag, ifd)?;
    match &field.value {
        ExifValue::Ascii(values) => values
            .iter()
            .find_map(|value| clean_text(&String::from_utf8_lossy(value), max_text_bytes)),
        _ => clean_text(&field.display_value().to_string(), max_text_bytes),
    }
}

fn display_field(exif: &Exif, tag: Tag, ifd: In, max_text_bytes: usize) -> Option<String> {
    let field = exif.get_field(tag, ifd)?;
    clean_text(
        &field.display_value().with_unit(exif).to_string(),
        max_text_bytes,
    )
}

fn exif_dimensions(exif: &Exif) -> Option<(u32, u32)> {
    let width =
        field_u32(exif, Tag::PixelXDimension).or_else(|| field_u32(exif, Tag::ImageWidth))?;
    let height =
        field_u32(exif, Tag::PixelYDimension).or_else(|| field_u32(exif, Tag::ImageLength))?;
    (width > 0 && height > 0).then_some((width, height))
}

fn field_u32(exif: &Exif, tag: Tag) -> Option<u32> {
    exif.get_field(tag, In::PRIMARY)?.value.get_uint(0)
}

fn gps_coordinate(
    exif: &Exif,
    coordinate_tag: Tag,
    reference_tag: Tag,
    positive: char,
    negative: char,
) -> Option<f64> {
    let field = exif.get_field(coordinate_tag, In::PRIMARY)?;
    let values = match &field.value {
        ExifValue::Rational(values) if values.len() >= 3 => values,
        _ => return None,
    };
    let degrees = rational(values[0].num, values[0].denom)?;
    let minutes = rational(values[1].num, values[1].denom)?;
    let seconds = rational(values[2].num, values[2].denom)?;
    let reference = field_text(exif, reference_tag, In::PRIMARY, 8)?
        .chars()
        .next()?
        .to_ascii_uppercase();
    let value = degrees + minutes / 60.0 + seconds / 3600.0;
    if reference == positive {
        Some(value)
    } else if reference == negative {
        Some(-value)
    } else {
        None
    }
}

fn rational_first(exif: &Exif, tag: Tag, ifd: In) -> Option<f64> {
    let field: &Field = exif.get_field(tag, ifd)?;
    match &field.value {
        ExifValue::Rational(values) => values
            .first()
            .and_then(|value| rational(value.num, value.denom)),
        ExifValue::SRational(values) => values.first().and_then(|value| {
            if value.denom == 0 {
                None
            } else {
                Some(value.num as f64 / value.denom as f64)
            }
        }),
        _ => None,
    }
}

fn rational(numerator: u32, denominator: u32) -> Option<f64> {
    (denominator != 0).then_some(numerator as f64 / denominator as f64)
}
