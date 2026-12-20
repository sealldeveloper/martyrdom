//! Fast header-only PNG and JPEG parsers plus bounded ScreenSketch JSON metadata parser.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::PluginError;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const MAX_PNG_CHUNKS: usize = 8_192;
const MAX_PNG_TEXT_ENTRIES: usize = 64;
const MAX_PNG_TEXT_VALUE_BYTES: usize = 4_096;
const MAX_JPEG_MARKERS: usize = 4_096;
pub const MAX_JSON_PARSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSON_REGIONS: usize = 128;
const MAX_JSON_TIMESTAMPS: usize = 64;
const MAX_JSON_ANNOTATIONS: usize = 128;
const MAX_JSON_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PngMetadata {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub color_type_name: &'static str,
    pub time_utc: Option<String>,
    pub text_chunks: BTreeMap<String, String>,
    pub text_chunks_truncated: bool,
    pub warnings: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JpegMetadata {
    pub width: u16,
    pub height: u16,
    pub bit_depth: u8,
    pub components: u8,
    pub sof_marker: &'static str,
    pub exif_present: bool,
    pub warnings: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CaptureRegion {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AnnotationSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScreenSketchJsonMetadata {
    pub primary_timestamp: Option<String>,
    pub session_timestamps: Vec<String>,
    pub capture_regions: Vec<CaptureRegion>,
    pub annotations: Vec<AnnotationSummary>,
    pub annotation_count: usize,
    pub top_level_keys: Vec<String>,
    pub truncated: bool,
}

/// Classify `capture_kind` from the source path.
pub fn classify_capture_kind(source_path: &str) -> &'static str {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    if normalized.contains("/tempstate/") || normalized.ends_with("/tempstate") {
        "unsaved_temp_snip"
    } else if normalized.contains("/pictures/screenshots/") {
        "saved_screenshot"
    } else if normalized.contains("/localstate/") || normalized.contains("microsoft.screensketch_") {
        "local_state_snip"
    } else {
        "saved_screenshot"
    }
}

/// Inspect PNG signature, `IHDR`, `tIME`, and `tEXt`/`iTXt` chunks without decoding pixel data.
pub fn parse_png_headers(bytes: &[u8]) -> Result<PngMetadata, PluginError> {
    if bytes.len() < PNG_SIGNATURE.len() || bytes[..8] != PNG_SIGNATURE {
        return Err(PluginError::Malformed("invalid PNG file signature"));
    }

    let mut off = 8usize;
    let mut ihdr: Option<(u32, u32, u8, u8)> = None;
    let mut time_utc: Option<String> = None;
    let mut text_chunks: BTreeMap<String, String> = BTreeMap::new();
    let mut text_chunks_truncated = false;
    let mut warnings = 0u64;

    for chunk_idx in 0..MAX_PNG_CHUNKS {
        if off == bytes.len() {
            break;
        }
        if bytes.len().saturating_sub(off) < 12 {
            warnings += 1;
            break;
        }
        let len = u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
            as usize;
        let chunk_type = &bytes[off + 4..off + 8];
        let data_start = off + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            return Err(PluginError::Malformed("PNG chunk length overflow"));
        };
        let Some(next_off) = data_end.checked_add(4) else {
            return Err(PluginError::Malformed("PNG chunk CRC offset overflow"));
        };
        if next_off > bytes.len() {
            if ihdr.is_some() {
                warnings += 1;
                break;
            }
            return Err(PluginError::Malformed("truncated PNG chunk"));
        }

        let data = &bytes[data_start..data_end];
        match chunk_type {
            b"IHDR" => {
                if chunk_idx != 0 || data.len() != 13 {
                    return Err(PluginError::Malformed("invalid PNG IHDR chunk"));
                }
                let width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                let height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                let bit_depth = data[8];
                let color_type = data[9];
                if width == 0 || height == 0 {
                    return Err(PluginError::Malformed("PNG IHDR has zero dimensions"));
                }
                ihdr = Some((width, height, bit_depth, color_type));
            }
            b"tIME" => {
                if data.len() == 7 {
                    let year = u16::from_be_bytes([data[0], data[1]]);
                    let month = data[2];
                    let day = data[3];
                    let hour = data[4];
                    let minute = data[5];
                    let second = data[6];
                    if is_valid_utc_parts(year, month, day, hour, minute, second) {
                        time_utc = Some(format!(
                            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
                        ));
                    } else {
                        warnings += 1;
                    }
                } else {
                    warnings += 1;
                }
            }
            b"tEXt" => {
                if let Some(nul_pos) = data.iter().position(|&b| b == 0) {
                    let key = decode_latin1(&data[..nul_pos]);
                    let val = decode_latin1(&data[nul_pos + 1..]);
                    insert_text_chunk(
                        &mut text_chunks,
                        &mut text_chunks_truncated,
                        key,
                        val,
                    );
                } else {
                    warnings += 1;
                }
            }
            b"iTXt" => {
                // keyword \0 compression_flag compression_method language \0 translated_keyword \0 text
                if let Some(nul1) = data.iter().position(|&b| b == 0)
                    && data.len() > nul1 + 3
                {
                    let compression_flag = data[nul1 + 1];
                    if compression_flag == 0 {
                        let rest = &data[nul1 + 3..];
                        if let Some(nul2) = rest.iter().position(|&b| b == 0) {
                            let rest2 = &rest[nul2 + 1..];
                            if let Some(nul3) = rest2.iter().position(|&b| b == 0) {
                                let key = decode_latin1(&data[..nul1]);
                                let val = String::from_utf8_lossy(&rest2[nul3 + 1..]).into_owned();
                                insert_text_chunk(
                                    &mut text_chunks,
                                    &mut text_chunks_truncated,
                                    key,
                                    val,
                                );
                            }
                        }
                    }
                }
            }
            b"IEND" => {
                break;
            }
            _ => {}
        }

        off = next_off;
    }

    let (width, height, bit_depth, color_type) =
        ihdr.ok_or(PluginError::Malformed("PNG missing required IHDR chunk"))?;

    Ok(PngMetadata {
        width,
        height,
        bit_depth,
        color_type,
        color_type_name: png_color_type_name(color_type),
        time_utc,
        text_chunks,
        text_chunks_truncated,
        warnings,
    })
}

fn png_color_type_name(code: u8) -> &'static str {
    match code {
        0 => "grayscale",
        2 => "rgb",
        3 => "indexed",
        4 => "grayscale_alpha",
        6 => "rgba",
        _ => "unknown",
    }
}

fn decode_latin1(slice: &[u8]) -> String {
    slice.iter().map(|&b| char::from(b)).collect()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_owned(), true)
}

fn insert_text_chunk(
    map: &mut BTreeMap<String, String>,
    truncated: &mut bool,
    key: String,
    value: String,
) {
    if key.is_empty() || key.len() > 79 {
        return;
    }
    if map.len() >= MAX_PNG_TEXT_ENTRIES && !map.contains_key(&key) {
        *truncated = true;
        return;
    }
    let (bounded, was_trunc) = truncate_utf8(&value, MAX_PNG_TEXT_VALUE_BYTES);
    if was_trunc {
        *truncated = true;
    }
    map.insert(key, bounded);
}

fn is_valid_utc_parts(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> bool {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    };
    day >= 1 && day <= max_day && hour <= 23 && minute <= 59 && second <= 60
}

/// Inspect JPEG SOI signature and scan markers for `SOF0`/`SOF2` dimensions without decoding pixels.
pub fn parse_jpeg_headers(bytes: &[u8]) -> Result<JpegMetadata, PluginError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(PluginError::Malformed("invalid JPEG SOI signature"));
    }

    let mut off = 2usize;
    let mut exif_present = false;
    let mut warnings = 0u64;

    for _ in 0..MAX_JPEG_MARKERS {
        if off >= bytes.len() {
            break;
        }
        // Advance to 0xFF marker prefix.
        if bytes[off] != 0xFF {
            return Err(PluginError::Malformed("unexpected non-marker byte in JPEG header"));
        }
        while off < bytes.len() && bytes[off] == 0xFF {
            off += 1;
        }
        if off >= bytes.len() {
            break;
        }
        let marker = bytes[off];
        off += 1;

        match marker {
            // Standalone markers without length field
            0x01 | 0xD0..=0xD8 => continue,
            // EOI or SOS (entropy-coded scan starts here)
            0xD9 | 0xDA => break,
            _ => {}
        }

        if bytes.len().saturating_sub(off) < 2 {
            return Err(PluginError::Malformed("truncated JPEG marker length"));
        }
        let seg_len = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
        if seg_len < 2 {
            return Err(PluginError::Malformed("invalid JPEG marker segment length"));
        }
        let data_start = off + 2;
        let Some(seg_end) = off.checked_add(seg_len) else {
            return Err(PluginError::Malformed("JPEG segment offset overflow"));
        };
        if seg_end > bytes.len() {
            return Err(PluginError::Malformed("truncated JPEG marker segment"));
        }
        let data = &bytes[data_start..seg_end];

        if marker == 0xE1 && data.starts_with(b"Exif\0\0") {
            exif_present = true;
        }

        if let Some(sof_name) = match marker {
            0xC0 => Some("SOF0"),
            0xC1 => Some("SOF1"),
            0xC2 => Some("SOF2"),
            0xC3 => Some("SOF3"),
            _ => None,
        } {
            if data.len() < 6 {
                return Err(PluginError::Malformed("truncated JPEG SOF segment"));
            }
            let bit_depth = data[0];
            let height = u16::from_be_bytes([data[1], data[2]]);
            let width = u16::from_be_bytes([data[3], data[4]]);
            let components = data[5];
            if width == 0 || height == 0 {
                return Err(PluginError::Malformed("JPEG SOF has zero dimensions"));
            }
            return Ok(JpegMetadata {
                width,
                height,
                bit_depth,
                components,
                sof_marker: sof_name,
                exif_present,
                warnings,
            });
        }

        off = seg_end;
    }

    warnings += 1;
    let _ = warnings;
    Err(PluginError::Malformed(
        "JPEG missing supported SOF0/SOF2 frame header",
    ))
}

/// Parse bounded ScreenSketch JSON metadata (session timestamps, capture regions, annotations).
pub fn parse_screensketch_json(bytes: &[u8]) -> Result<ScreenSketchJsonMetadata, PluginError> {
    if bytes.len() > MAX_JSON_PARSE_BYTES {
        return Err(PluginError::InputLimit);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let root: Value = serde_json::from_slice(slice)
        .map_err(|_| PluginError::Malformed("invalid ScreenSketch JSON payload"))?;
    let Some(root_obj) = root.as_object() else {
        return Err(PluginError::Malformed(
            "ScreenSketch JSON root must be an object",
        ));
    };

    let mut top_level_keys: Vec<String> = root_obj.keys().take(64).cloned().collect();
    top_level_keys.sort();

    let mut session_timestamps = Vec::new();
    let mut capture_regions = Vec::new();
    let mut annotations = Vec::new();
    let mut annotation_count = 0usize;
    let mut truncated = root_obj.len() > 64;

    walk_json(
        &root,
        None,
        0,
        &mut session_timestamps,
        &mut capture_regions,
        &mut annotations,
        &mut annotation_count,
        &mut truncated,
    );

    let primary_timestamp = session_timestamps.first().cloned();

    Ok(ScreenSketchJsonMetadata {
        primary_timestamp,
        session_timestamps,
        capture_regions,
        annotations,
        annotation_count,
        top_level_keys,
        truncated,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_json(
    value: &Value,
    key_hint: Option<&str>,
    depth: usize,
    timestamps: &mut Vec<String>,
    regions: &mut Vec<CaptureRegion>,
    annotations: &mut Vec<AnnotationSummary>,
    annotation_count: &mut usize,
    truncated: &mut bool,
) {
    if depth > MAX_JSON_DEPTH {
        *truncated = true;
        return;
    }
    match value {
        Value::Object(map) => {
            if let Some(region) = extract_region(map, key_hint) {
                if regions.len() < MAX_JSON_REGIONS {
                    regions.push(region);
                } else {
                    *truncated = true;
                }
            }
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if is_timestamp_key(&kl) {
                    if let Some(ts) = extract_timestamp_value(v) {
                        if !timestamps.contains(&ts) {
                            if timestamps.len() < MAX_JSON_TIMESTAMPS {
                                timestamps.push(ts);
                            } else {
                                *truncated = true;
                            }
                        }
                    }
                } else if is_annotation_key(&kl) {
                    collect_annotations(v, annotations, annotation_count, truncated);
                }
                walk_json(
                    v,
                    Some(k.as_str()),
                    depth + 1,
                    timestamps,
                    regions,
                    annotations,
                    annotation_count,
                    truncated,
                );
            }
        }
        Value::Array(items) => {
            for item in items.iter().take(512) {
                walk_json(
                    item,
                    key_hint,
                    depth + 1,
                    timestamps,
                    regions,
                    annotations,
                    annotation_count,
                    truncated,
                );
            }
            if items.len() > 512 {
                *truncated = true;
            }
        }
        _ => {}
    }
}

fn is_timestamp_key(kl: &str) -> bool {
    kl.contains("timestamp")
        || kl.contains("time")
        || kl.ends_with("at")
        || kl.ends_with("date")
        || kl == "created"
        || kl == "modified"
}

fn is_annotation_key(kl: &str) -> bool {
    kl.contains("annotation") || kl.contains("stroke") || kl == "ink" || kl == "drawings"
}

fn extract_timestamp_value(v: &Value) -> Option<String> {
    let s = v.as_str()?.trim();
    // Accept ISO-8601 / RFC 3339 strings like YYYY-MM-DDTHH:MM:SS...
    if s.len() >= 19
        && s.len() <= 40
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && matches!(s.as_bytes()[10], b'T' | b't' | b' ')
        && s.as_bytes()[13] == b':'
        && s.as_bytes()[16] == b':'
    {
        return Some(s.to_owned());
    }
    None
}

fn get_f64_ci(map: &Map<String, Value>, names: &[&str]) -> Option<f64> {
    for (k, v) in map {
        if names.iter().any(|n| k.eq_ignore_ascii_case(n))
            && let Some(num) = v.as_f64()
        {
            return Some(num);
        }
    }
    None
}

fn extract_region(map: &Map<String, Value>, key_hint: Option<&str>) -> Option<CaptureRegion> {
    let x = get_f64_ci(map, &["x", "left"]);
    let y = get_f64_ci(map, &["y", "top"]);
    let width = get_f64_ci(map, &["width", "w"]);
    let height = get_f64_ci(map, &["height", "h"]);
    let right = get_f64_ci(map, &["right"]);
    let bottom = get_f64_ci(map, &["bottom"]);

    let derived_w = width.or_else(|| Some(right? - x?));
    let derived_h = height.or_else(|| Some(bottom? - y?));

    if derived_w.is_some() && derived_h.is_some() && (x.is_some() || y.is_some() || key_hint.is_some()) {
        Some(CaptureRegion {
            label: key_hint.map(ToOwned::to_owned),
            x,
            y,
            width: derived_w,
            height: derived_h,
        })
    } else {
        None
    }
}

fn collect_annotations(
    value: &Value,
    annotations: &mut Vec<AnnotationSummary>,
    annotation_count: &mut usize,
    truncated: &mut bool,
) {
    let items: Vec<&Value> = match value {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![value],
        _ => return,
    };
    *annotation_count += items.len();
    for item in items {
        if annotations.len() >= MAX_JSON_ANNOTATIONS {
            *truncated = true;
            break;
        }
        if let Some(obj) = item.as_object() {
            let kind = obj
                .get("type")
                .or_else(|| obj.get("kind"))
                .or_else(|| obj.get("tool"))
                .and_then(Value::as_str)
                .map(|s| truncate_utf8(s, 128).0);
            let color = obj
                .get("color")
                .and_then(Value::as_str)
                .map(|s| truncate_utf8(s, 64).0);
            let text = obj
                .get("text")
                .or_else(|| obj.get("label"))
                .and_then(Value::as_str)
                .map(|s| truncate_utf8(s, 512).0);
            annotations.push(AnnotationSummary { kind, color, text });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_capture_kinds() {
        assert_eq!(
            classify_capture_kind(
                r"C:\Users\Alice\AppData\Local\Packages\Microsoft.ScreenSketch_8wekyb3d8bbwe\TempState\Snip.png"
            ),
            "unsaved_temp_snip"
        );
        assert_eq!(
            classify_capture_kind(
                r"C:\Users\Alice\AppData\Local\Packages\Microsoft.ScreenSketch_8wekyb3d8bbwe\LocalState\session.json"
            ),
            "local_state_snip"
        );
        assert_eq!(
            classify_capture_kind(
                r"C:\Users\Alice\Pictures\Screenshots\Screenshot 2024-05-12 142305.png"
            ),
            "saved_screenshot"
        );
    }
}
