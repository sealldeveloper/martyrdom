use std::{
    collections::BTreeMap,
    io::{BufReader, Cursor},
    sync::{Arc, atomic::AtomicBool},
};

use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use exif::{Exif, In, Reader as ExifReader, Tag, Value as ExifValue};
use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value, json};

use crate::{
    model::{Artifact, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, PluginError, Provenance, Warning},
    util::{check_cancel, safe_text, source_path},
};

#[derive(Debug)]
pub struct ParsedMedia {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Default)]
struct MediaMetadata {
    values: BTreeMap<String, String>,
    fields: Vec<String>,
    is_dji: bool,
    xmp_offset: Option<usize>,
    xmp_length: Option<usize>,
    warnings: Vec<Warning>,
}

pub fn parse(
    input: &crate::model::InputMessage,
    bytes: &[u8],
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
) -> Result<ParsedMedia, PluginError> {
    check_cancel(cancelled)?;
    let format = detect_media_format(bytes)?;
    let mut metadata = parse_exif(bytes);
    check_cancel(cancelled)?;
    if let Some((offset, packet)) = find_xmp_packet(bytes, config.max_xmp_bytes)? {
        metadata.xmp_offset = Some(offset);
        metadata.xmp_length = Some(packet.len());
        parse_xmp(packet, &mut metadata)?;
    }
    check_cancel(cancelled)?;

    if !metadata.is_dji {
        return Err(PluginError::UnsupportedInput(
            "image contains no DJI make value or DJI XMP namespace".into(),
        ));
    }

    metadata.fields.sort();
    metadata.fields.dedup();
    let source = source_path(input);
    let normalized_timestamp = timestamp(&metadata.values, config.default_timezone_offset_minutes);
    let coordinates = coordinates(&metadata);
    let mut attributes = Map::new();
    attributes.insert("vendor".into(), Value::String("DJI".into()));
    attributes.insert("media_format".into(), Value::String(format.into()));

    for (source_key, target_key) in [
        ("make", "camera_make"),
        ("model", "aircraft_or_camera_model"),
        ("serial_number", "device_serial_number"),
        ("camera_serial_number", "camera_serial_number"),
        ("body_serial_number", "aircraft_serial_number"),
        ("absolute_altitude", "absolute_altitude_m"),
        ("relative_altitude", "relative_altitude_m"),
        ("flight_x_speed", "flight_x_speed_mps"),
        ("flight_y_speed", "flight_y_speed_mps"),
        ("flight_z_speed", "flight_z_speed_mps"),
        ("flight_roll_degree", "flight_roll_deg"),
        ("flight_yaw_degree", "flight_yaw_deg"),
        ("flight_pitch_degree", "flight_pitch_deg"),
        ("gimbal_roll_degree", "gimbal_roll_deg"),
        ("gimbal_yaw_degree", "gimbal_yaw_deg"),
        ("gimbal_pitch_degree", "gimbal_pitch_deg"),
        ("calibrated_focal_length", "calibrated_focal_length_px"),
        (
            "calibrated_optical_center_x",
            "calibrated_optical_center_x_px",
        ),
        (
            "calibrated_optical_center_y",
            "calibrated_optical_center_y_px",
        ),
        ("rtk_flag", "rtk_flag"),
        ("rtk_std_lon", "rtk_longitude_std"),
        ("rtk_std_lat", "rtk_latitude_std"),
        ("rtk_std_hgt", "rtk_height_std"),
    ] {
        if let Some(value) = metadata.values.get(source_key) {
            insert_typed(&mut attributes, target_key, value);
        }
    }
    if let Some(raw) = capture_timestamp_raw(&metadata.values) {
        attributes.insert("captured_at_raw".into(), Value::String(raw.into()));
    }
    if let Some(normalized) = normalized_timestamp.as_deref() {
        attributes.insert("captured_at_utc".into(), Value::String(normalized.into()));
    }
    if let Some((latitude, longitude, source_fields)) = &coordinates {
        attributes.insert("latitude".into(), json!(latitude));
        attributes.insert("longitude".into(), json!(longitude));
        attributes.insert("coordinate_reference".into(), Value::String("WGS84".into()));
        attributes.insert(
            "coordinate_source_fields".into(),
            Value::Array(source_fields.iter().cloned().map(Value::String).collect()),
        );
    }
    attributes.insert(
        "has_dji_xmp".into(),
        Value::Bool(metadata.xmp_offset.is_some()),
    );

    let provenance = Provenance {
        source: source.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: format.into(),
        byte_offset: metadata.xmp_offset.map(|value| value as u64),
        byte_length: metadata.xmp_length.map(|value| value as u64),
        record_type: None,
        ticket_number: None,
        fields: metadata.fields.clone(),
    };
    let mut artifacts = vec![Artifact {
        artifact_type: "drone.media.capture".into(),
        category: "data".into(),
        timestamp: normalized_timestamp.clone(),
        attributes,
        provenance: provenance.clone(),
        sensitivity: "restricted".into(),
    }];

    if let Some((latitude, longitude, source_fields)) = coordinates {
        let mut attributes = Map::new();
        attributes.insert(
            "context_type".into(),
            Value::String("drone_media_capture".into()),
        );
        attributes.insert("vendor".into(), Value::String("DJI".into()));
        attributes.insert("latitude".into(), json!(latitude));
        attributes.insert("longitude".into(), json!(longitude));
        attributes.insert("coordinate_reference".into(), Value::String("WGS84".into()));
        if let Some(value) = metadata.values.get("absolute_altitude") {
            insert_typed(&mut attributes, "absolute_altitude_m", value);
        }
        if let Some(value) = metadata.values.get("relative_altitude") {
            insert_typed(&mut attributes, "relative_altitude_m", value);
        }
        if let Some(value) = metadata.values.get("gimbal_yaw_degree") {
            insert_typed(&mut attributes, "camera_heading_deg", value);
        }
        if let Some(value) = metadata.values.get("flight_yaw_degree") {
            insert_typed(&mut attributes, "aircraft_heading_deg", value);
        }
        artifacts.push(Artifact {
            artifact_type: "geo.location".into(),
            category: "data".into(),
            timestamp: normalized_timestamp,
            attributes,
            provenance: Provenance {
                fields: source_fields,
                ..provenance
            },
            sensitivity: "restricted".into(),
        });
    }

    Ok(ParsedMedia {
        artifacts,
        warnings: metadata.warnings,
    })
}

fn detect_media_format(bytes: &[u8]) -> Result<&'static str, PluginError> {
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Ok("jpeg")
    } else if bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*") {
        Ok("tiff_or_dng")
    } else {
        Err(PluginError::UnsupportedInput(
            "media input is not a supported JPEG, TIFF, or DNG container".into(),
        ))
    }
}

fn parse_exif(bytes: &[u8]) -> MediaMetadata {
    let mut metadata = MediaMetadata::default();
    let mut reader = ExifReader::new();
    reader.continue_on_error(true);
    let mut cursor = BufReader::new(Cursor::new(bytes));
    let exif = match reader.read_from_container(&mut cursor) {
        Ok(exif) => Some(exif),
        Err(error) => error
            .distill_partial_result(|errors| {
                metadata.warnings.push(Warning {
                    code: "PARTIAL_EXIF".into(),
                    message: format!(
                        "DJI media EXIF was partially recovered; {} field errors were ignored",
                        errors.len()
                    ),
                });
            })
            .ok(),
    };
    let Some(exif) = exif else {
        return metadata;
    };

    for (key, tag, field_path) in [
        ("make", Tag::Make, "EXIF:IFD0/Make"),
        ("model", Tag::Model, "EXIF:IFD0/Model"),
        (
            "body_serial_number",
            Tag::BodySerialNumber,
            "EXIF:ExifIFD/BodySerialNumber",
        ),
        (
            "date_time_original",
            Tag::DateTimeOriginal,
            "EXIF:ExifIFD/DateTimeOriginal",
        ),
        (
            "offset_time_original",
            Tag::OffsetTimeOriginal,
            "EXIF:ExifIFD/OffsetTimeOriginal",
        ),
    ] {
        if let Some(value) = exif_text(&exif, tag) {
            if key == "make" && value.to_ascii_lowercase().contains("dji") {
                metadata.is_dji = true;
            }
            metadata.values.entry(key.into()).or_insert(value);
            metadata.fields.push(field_path.into());
        }
    }

    if let (Some(latitude), Some(longitude)) = (
        exif_coordinate(&exif, Tag::GPSLatitude, Tag::GPSLatitudeRef, 'N', 'S'),
        exif_coordinate(&exif, Tag::GPSLongitude, Tag::GPSLongitudeRef, 'E', 'W'),
    ) {
        metadata
            .values
            .entry("gps_latitude".into())
            .or_insert(latitude.to_string());
        metadata
            .values
            .entry("gps_longitude".into())
            .or_insert(longitude.to_string());
        metadata.fields.extend([
            "EXIF:GPS/GPSLatitude".into(),
            "EXIF:GPS/GPSLongitude".into(),
        ]);
    }
    metadata
}

fn exif_text(exif: &Exif, tag: Tag) -> Option<String> {
    let field = exif.get_field(tag, In::PRIMARY)?;
    match &field.value {
        ExifValue::Ascii(values) => values
            .iter()
            .find_map(|value| safe_text(&String::from_utf8_lossy(value), 4096)),
        _ => safe_text(&field.display_value().to_string(), 4096),
    }
}

fn exif_coordinate(
    exif: &Exif,
    coordinate_tag: Tag,
    reference_tag: Tag,
    positive: char,
    negative: char,
) -> Option<f64> {
    let values = match &exif.get_field(coordinate_tag, In::PRIMARY)?.value {
        ExifValue::Rational(values) if values.len() >= 3 => values,
        _ => return None,
    };
    let component = |index: usize| {
        let value = values[index];
        (value.denom != 0).then_some(value.num as f64 / value.denom as f64)
    };
    let value = component(0)? + component(1)? / 60.0 + component(2)? / 3600.0;
    let reference = exif_text(exif, reference_tag)?
        .chars()
        .next()?
        .to_ascii_uppercase();
    if reference == positive {
        Some(value)
    } else if reference == negative {
        Some(-value)
    } else {
        None
    }
}

fn find_xmp_packet(bytes: &[u8], limit: usize) -> Result<Option<(usize, &[u8])>, PluginError> {
    let mut cursor = 0;
    let mut found: Option<(usize, &[u8])> = None;
    while let Some(rel) = bytes[cursor..].iter().position(|&b| b == b'<') {
        let pos = cursor + rel;
        let rest = &bytes[pos..];
        if rest.starts_with(b"<x:xmpmeta") {
            found = Some((pos, b"</x:xmpmeta>".as_slice()));
            break;
        }
        if rest.starts_with(b"<xmpmeta") {
            found = Some((pos, b"</xmpmeta>".as_slice()));
            break;
        }
        if rest.starts_with(b"<rdf:RDF") {
            found = Some((pos, b"</rdf:RDF>".as_slice()));
            break;
        }
        cursor = pos + 1;
    }
    let Some((start, closing)) = found else {
        return Ok(None);
    };
    let search = &bytes[start..];
    let Some(relative_end) = find_bytes(search, closing) else {
        return Err(PluginError::MalformedEvidence(
            "DJI image contains a truncated XMP packet".into(),
        ));
    };
    let end = start + relative_end + closing.len();
    let length = end - start;
    if length > limit {
        return Err(PluginError::MalformedEvidence(format!(
            "DJI XMP packet exceeds configured limit ({length} > {limit})"
        )));
    }
    Ok(Some((start, &bytes[start..end])))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut offset = 0;
    while offset + needle.len() <= haystack.len() {
        let rel = haystack[offset..].iter().position(|&b| b == first)?;
        let pos = offset + rel;
        if pos + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[pos + 1..pos + needle.len()] == rest {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

fn parse_xmp(packet: &[u8], metadata: &mut MediaMetadata) -> Result<(), PluginError> {
    let mut reader = Reader::from_reader(packet);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<Option<(String, String)>> = Vec::new();
    let mut events = 0_u64;
    loop {
        events += 1;
        if events > 100_000 {
            return Err(PluginError::MalformedEvidence(
                "DJI XMP packet exceeded the XML event limit".into(),
            ));
        }
        match reader.read_event()? {
            Event::Start(element) => {
                let qname = String::from_utf8_lossy(element.name().as_ref()).into_owned();
                parse_xmp_attributes(&reader, &element, metadata);
                stack.push(selected_xmp_key(&qname));
            }
            Event::Empty(element) => parse_xmp_attributes(&reader, &element, metadata),
            Event::Text(text) => {
                if let Some(Some((key, field))) = stack.last() {
                    if let Ok(decoded) = text.decode() {
                        if let Ok(unescaped) = quick_xml::escape::unescape(&decoded) {
                            insert_xmp_value(metadata, key, field, &unescaped);
                        }
                    }
                }
            }
            Event::End(_) => {
                stack.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(())
}

fn parse_xmp_attributes(
    reader: &Reader<&[u8]>,
    element: &quick_xml::events::BytesStart<'_>,
    metadata: &mut MediaMetadata,
) {
    for attribute in element.attributes().with_checks(false).flatten() {
        let qname = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
        let Ok(value) = attribute.decode_and_unescape_value(reader.decoder()) else {
            continue;
        };
        if qname.to_ascii_lowercase().starts_with("xmlns:")
            && value.to_ascii_lowercase().contains("dji.com/drone-dji")
        {
            metadata.is_dji = true;
        }
        if let Some((key, field)) = selected_xmp_key(&qname) {
            insert_xmp_value(metadata, &key, &field, &value);
        }
    }
}

fn insert_xmp_value(metadata: &mut MediaMetadata, key: &str, field: &str, value: &str) {
    let Some(value) = safe_text(value, 4096) else {
        return;
    };
    if field.to_ascii_lowercase().starts_with("drone-dji:") {
        metadata.is_dji = true;
    }
    metadata.values.entry(key.into()).or_insert(value);
    metadata.fields.push(format!("XMP:{field}"));
}

fn selected_xmp_key(qname: &str) -> Option<(String, String)> {
    let local = qname.rsplit_once(':').map_or(qname, |(_, value)| value);
    let key = match local.to_ascii_lowercase().as_str() {
        "make" => "make",
        "model" => "model",
        "serialnumber" => "serial_number",
        "cameraserialnumber" => "camera_serial_number",
        "bodyserialnumber" => "body_serial_number",
        "datetimeoriginal" => "date_time_original",
        "createdate" => "create_date",
        "modifydate" => "modify_date",
        "gpsdatetime" => "gps_date_time",
        "gpslatitude" | "latitude" => "gps_latitude",
        "gpslongitude" | "gpslongtitude" | "longitude" => "gps_longitude",
        "absolutealtitude" => "absolute_altitude",
        "relativealtitude" => "relative_altitude",
        "flightxspeed" => "flight_x_speed",
        "flightyspeed" => "flight_y_speed",
        "flightzspeed" => "flight_z_speed",
        "flightrolldegree" => "flight_roll_degree",
        "flightyawdegree" => "flight_yaw_degree",
        "flightpitchdegree" => "flight_pitch_degree",
        "gimbalrolldegree" => "gimbal_roll_degree",
        "gimbalyawdegree" => "gimbal_yaw_degree",
        "gimbalpitchdegree" => "gimbal_pitch_degree",
        "calibratedfocallength" => "calibrated_focal_length",
        "calibratedopticalcenterx" => "calibrated_optical_center_x",
        "calibratedopticalcentery" => "calibrated_optical_center_y",
        "rtkflag" => "rtk_flag",
        "rtkstdlon" => "rtk_std_lon",
        "rtkstdlat" => "rtk_std_lat",
        "rtkstdhgt" => "rtk_std_hgt",
        _ => return None,
    };
    Some((key.into(), qname.into()))
}

fn capture_timestamp_raw(values: &BTreeMap<String, String>) -> Option<&str> {
    [
        "gps_date_time",
        "date_time_original",
        "create_date",
        "modify_date",
    ]
    .iter()
    .find_map(|key| values.get(*key).map(String::as_str))
}

fn timestamp(
    values: &BTreeMap<String, String>,
    fallback_offset_minutes: Option<i32>,
) -> Option<String> {
    let raw = capture_timestamp_raw(values)?;
    if let Ok(value) = DateTime::parse_from_rfc3339(raw) {
        return Some(
            value
                .with_timezone(&Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        );
    }
    for format in ["%Y:%m:%d %H:%M:%S%:z", "%Y-%m-%d %H:%M:%S%:z"] {
        if let Ok(value) = DateTime::parse_from_str(raw, format) {
            return Some(
                value
                    .with_timezone(&Utc)
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            );
        }
    }
    let offset = values
        .get("offset_time_original")
        .and_then(|offset| parse_offset(offset))
        .or_else(|| {
            fallback_offset_minutes.and_then(|minutes| FixedOffset::east_opt(minutes * 60))
        })?;
    for format in ["%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(value) = NaiveDateTime::parse_from_str(raw, format) {
            if let Some(value) = offset.from_local_datetime(&value).single() {
                return Some(
                    value
                        .with_timezone(&Utc)
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                );
            }
        }
    }
    None
}

fn parse_offset(value: &str) -> Option<FixedOffset> {
    let bytes = value.as_bytes();
    if bytes.len() != 6 || !matches!(bytes[0], b'+' | b'-') || bytes[3] != b':' {
        return None;
    }
    let hours: i32 = value[1..3].parse().ok()?;
    let minutes: i32 = value[4..6].parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    let seconds = (hours * 60 + minutes) * 60 * if bytes[0] == b'-' { -1 } else { 1 };
    FixedOffset::east_opt(seconds)
}

fn coordinates(metadata: &MediaMetadata) -> Option<(f64, f64, Vec<String>)> {
    let latitude = metadata
        .values
        .get("gps_latitude")
        .and_then(|value| parse_coordinate(value))?;
    let longitude = metadata
        .values
        .get("gps_longitude")
        .and_then(|value| parse_coordinate(value))?;
    if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
        return None;
    }
    let fields = metadata
        .fields
        .iter()
        .filter(|field| {
            let lower = field.to_ascii_lowercase();
            lower.contains("latitude")
                || lower.contains("longitude")
                || lower.contains("longtitude")
                || lower.contains("altitude")
                || lower.contains("yawdegree")
        })
        .cloned()
        .collect();
    Some((latitude, longitude, fields))
}

fn parse_coordinate(value: &str) -> Option<f64> {
    let value = value.trim();
    if let Ok(decimal) = value.parse::<f64>() {
        return decimal.is_finite().then_some(decimal);
    }
    let direction = value.chars().last()?.to_ascii_uppercase();
    let sign = match direction {
        'N' | 'E' => 1.0,
        'S' | 'W' => -1.0,
        _ => return None,
    };
    let numeric = value[..value.len() - direction.len_utf8()].trim();
    let parts: Vec<f64> = numeric
        .split([',', ' ', '°', '\'', '"'])
        .filter(|part| !part.trim().is_empty())
        .filter_map(|part| part.trim().parse::<f64>().ok())
        .collect();
    let coordinate = match parts.as_slice() {
        [degrees] => *degrees,
        [degrees, minutes] => degrees + minutes / 60.0,
        [degrees, minutes, seconds, ..] => degrees + minutes / 60.0 + seconds / 3600.0,
        _ => return None,
    };
    Some(sign * coordinate)
}

fn insert_typed(attributes: &mut Map<String, Value>, key: &str, value: &str) {
    if let Ok(number) = value.trim().parse::<f64>() {
        if number.is_finite() {
            attributes.insert(key.into(), json!(number));
            return;
        }
    }
    attributes.insert(key.into(), Value::String(value.into()));
}

#[cfg(test)]
mod tests {
    use super::{parse_coordinate, timestamp};
    use std::collections::BTreeMap;

    #[test]
    fn parses_dji_decimal_and_directional_coordinates() {
        assert_eq!(parse_coordinate("-33.85"), Some(-33.85));
        assert_eq!(parse_coordinate("33 51 0 S"), Some(-33.85));
    }

    #[test]
    fn only_normalizes_local_capture_time_with_explicit_offset() {
        let values = BTreeMap::from([("date_time_original".into(), "2024:01:02 03:04:05".into())]);
        assert!(timestamp(&values, None).is_none());
        assert_eq!(
            timestamp(&values, Some(600)).as_deref(),
            Some("2024-01-01T17:04:05Z")
        );
    }
}
