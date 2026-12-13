use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value};

use crate::{
    format::Packet,
    metadata::{GeoPoint, MetadataResult, clean_text},
    model::Warning,
    time::normalize_timestamp,
};

pub fn parse_packets(
    packets: &[Packet],
    max_text_bytes: usize,
    fallback_offset_minutes: Option<i32>,
) -> MetadataResult {
    let mut result = MetadataResult::default();
    for packet in packets.iter().take(4) {
        parse_packet(
            &packet.data,
            max_text_bytes,
            fallback_offset_minutes,
            &mut result,
        );
    }
    result.fields.sort();
    result.fields.dedup();
    result
}

fn parse_packet(
    packet: &[u8],
    max_text_bytes: usize,
    fallback_offset_minutes: Option<i32>,
    result: &mut MetadataResult,
) {
    let mut reader = Reader::from_reader(packet);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<Option<(String, String)>> = Vec::new();
    let mut event_count = 0usize;
    loop {
        event_count += 1;
        if event_count > 100_000 {
            result.warnings.push(Warning {
                code: "XMP_EVENT_LIMIT".into(),
                message: "XMP packet exceeded the XML event limit".into(),
            });
            break;
        }
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                let qname = String::from_utf8_lossy(element.name().as_ref()).into_owned();
                parse_attributes(
                    &reader,
                    &element,
                    max_text_bytes,
                    fallback_offset_minutes,
                    result,
                );
                let inherited = if local_name(&qname).eq_ignore_ascii_case("li") {
                    stack.iter().rev().find_map(Clone::clone)
                } else {
                    None
                };
                stack.push(selected_key(&qname).or(inherited));
            }
            Ok(Event::Empty(element)) => {
                parse_attributes(
                    &reader,
                    &element,
                    max_text_bytes,
                    fallback_offset_minutes,
                    result,
                );
            }
            Ok(Event::Text(text)) => {
                if let Some(Some((key, field))) = stack.last() {
                    if let Ok(decoded) = text.decode() {
                        let decoded = quick_xml::escape::unescape(&decoded)
                            .unwrap_or_else(|_| decoded.clone());
                        if let Some(value) = clean_text(&decoded, max_text_bytes) {
                            add_value(&mut result.values, key, value.clone());
                            result.fields.push(format!("XMP:{field}"));
                            consider_canonical(key, &value, field, fallback_offset_minutes, result);
                        }
                    }
                }
            }
            Ok(Event::End(_)) => {
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => {
                result.warnings.push(Warning {
                    code: "XMP_PARSE_FAILED".into(),
                    message: format!(
                        "XMP packet at XML byte {} was malformed: {error}",
                        reader.error_position()
                    ),
                });
                break;
            }
        }
    }
}

fn parse_attributes(
    reader: &Reader<&[u8]>,
    element: &quick_xml::events::BytesStart<'_>,
    max_text_bytes: usize,
    fallback_offset_minutes: Option<i32>,
    result: &mut MetadataResult,
) {
    for attribute in element.attributes().with_checks(false).flatten() {
        let qname = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
        let Some((key, field)) = selected_key(&qname) else {
            continue;
        };
        let Ok(decoded) = attribute.decode_and_unescape_value(reader.decoder()) else {
            continue;
        };
        let Some(value) = clean_text(&decoded, max_text_bytes) else {
            continue;
        };
        add_value(&mut result.values, &key, value.clone());
        result.fields.push(format!("XMP:{field}"));
        consider_canonical(&key, &value, &field, fallback_offset_minutes, result);
    }
}

fn selected_key(qname: &str) -> Option<(String, String)> {
    let local = local_name(qname).to_ascii_lowercase();
    let key = match local.as_str() {
        "datetimeoriginal" => "date_time_original",
        "createdate" => "create_date",
        "modifydate" => "modify_date",
        "metadatadate" => "metadata_date",
        "make" => "camera_make",
        "model" => "camera_model",
        "lens" | "lensmodel" => "lens_model",
        "software" | "creatortool" => "software",
        "orientation" => "orientation",
        "rating" => "rating",
        "label" => "label",
        "title" | "objectname" => "title",
        "description" | "caption" => "description",
        "creator" | "artist" => "creator",
        "subject" | "keywords" => "keywords",
        "city" => "city",
        "state" | "province" => "state",
        "country" | "countryname" => "country",
        "location" | "sublocation" => "location",
        "headline" => "headline",
        "copyright" | "copyrightnotice" => "copyright",
        "gpslatitude" => "gps_latitude",
        "gpslongitude" => "gps_longitude",
        "gpsaltitude" => "gps_altitude",
        "pixelxdimension" | "imagewidth" => "width_px",
        "pixelydimension" | "imagelength" => "height_px",
        _ => return None,
    };
    Some((key.into(), qname.into()))
}

fn local_name(qname: &str) -> &str {
    qname.rsplit_once(':').map_or(qname, |(_, local)| local)
}

fn add_value(values: &mut Map<String, Value>, key: &str, value: String) {
    let Some(slot) = values.get_mut(key) else {
        values.insert(key.into(), Value::String(value));
        return;
    };
    match slot {
        Value::String(existing) if existing != &value => {
            let first = std::mem::take(existing);
            *slot = Value::Array(vec![Value::String(first), Value::String(value)]);
        }
        Value::Array(items) => {
            if !items.iter().any(|item| item.as_str() == Some(&value)) && items.len() < 64 {
                items.push(Value::String(value));
            }
        }
        _ => {}
    }
}

fn consider_canonical(
    key: &str,
    value: &str,
    field: &str,
    fallback_offset_minutes: Option<i32>,
    result: &mut MetadataResult,
) {
    if result.timestamp.is_none() && matches!(key, "date_time_original" | "create_date") {
        result.timestamp = normalize_timestamp(
            value,
            None,
            None,
            fallback_offset_minutes,
            &format!("XMP:{field}"),
        );
    }
    if key == "width_px" {
        let width = value.parse::<u32>().ok();
        let height = result
            .values
            .get("height_px")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<u32>().ok());
        if let (Some(width), Some(height)) = (width, height) {
            result.dimensions = Some((width, height));
        }
    } else if key == "height_px" {
        let height = value.parse::<u32>().ok();
        let width = result
            .values
            .get("width_px")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<u32>().ok());
        if let (Some(width), Some(height)) = (width, height) {
            result.dimensions = Some((width, height));
        }
    }
    let latitude = scalar_string(&result.values, "gps_latitude").and_then(parse_coordinate);
    let longitude = scalar_string(&result.values, "gps_longitude").and_then(parse_coordinate);
    if let (Some(latitude), Some(longitude)) = (latitude, longitude) {
        let altitude_m = scalar_string(&result.values, "gps_altitude")
            .and_then(|value| value.parse::<f64>().ok());
        let point = GeoPoint {
            latitude,
            longitude,
            altitude_m,
        };
        if point.valid() {
            result.geo = Some(point);
        }
    }
}

fn scalar_string<'a>(values: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    match values.get(key)? {
        Value::String(value) => Some(value),
        Value::Array(values) => values.first()?.as_str(),
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use crate::format::Packet;

    use super::parse_packets;

    #[test]
    fn extracts_selected_xmp_without_arbitrary_blob_fields() {
        let packet = Packet {
            offset: 0,
            data: br#"<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="rdf"><rdf:Description xmlns:xmp="x" xmlns:exif="e" xmp:CreateDate="2024-01-02T03:04:05+10:00" exif:GPSLatitude="33,51.0S" exif:GPSLongitude="151,12.0E" secret:token="do-not-copy" xmlns:secret="s"/></rdf:RDF></x:xmpmeta>"#.to_vec(),
        };
        let result = parse_packets(&[packet], 1024, None);
        assert_eq!(
            result.timestamp.unwrap().utc.as_deref(),
            Some("2024-01-01T17:04:05Z")
        );
        assert_eq!(result.geo.unwrap().latitude, -33.85);
        assert!(!result.values.contains_key("token"));
    }
}
