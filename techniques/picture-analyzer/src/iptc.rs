use serde_json::{Map, Value};

use crate::{
    format::Packet,
    metadata::{MetadataResult, clean_text},
    model::Warning,
    time::normalize_timestamp,
};

pub fn parse_packets(
    packets: &[Packet],
    max_text_bytes: usize,
    fallback_offset_minutes: Option<i32>,
) -> MetadataResult {
    let mut result = MetadataResult::default();
    let mut creation_date: Option<String> = None;
    let mut creation_time: Option<String> = None;
    for packet in packets.iter().take(8) {
        let resources = photoshop_iptc_resources(&packet.data);
        for resource in resources {
            parse_datasets(
                resource,
                max_text_bytes,
                &mut result,
                &mut creation_date,
                &mut creation_time,
            );
        }
    }
    if let Some(date) = creation_date {
        if date.len() == 8 && date.bytes().all(|byte| byte.is_ascii_digit()) {
            let time = creation_time.as_deref().unwrap_or("000000");
            if time.len() >= 6 && time[..6].bytes().all(|byte| byte.is_ascii_digit()) {
                let raw = format!(
                    "{}-{}-{}T{}:{}:{}{}",
                    &date[..4],
                    &date[4..6],
                    &date[6..8],
                    &time[..2],
                    &time[2..4],
                    &time[4..6],
                    time.get(6..).unwrap_or_default()
                );
                result.timestamp = normalize_timestamp(
                    &raw,
                    None,
                    None,
                    fallback_offset_minutes,
                    "IPTC:2:55+2:60",
                );
            }
        }
    }
    result.fields.sort();
    result.fields.dedup();
    result
}

fn photoshop_iptc_resources(packet: &[u8]) -> Vec<&[u8]> {
    let mut resources = Vec::new();
    let mut cursor = if packet.starts_with(b"Photoshop 3.0\0") {
        b"Photoshop 3.0\0".len()
    } else {
        0
    };
    while cursor + 12 <= packet.len() {
        if &packet[cursor..cursor + 4] != b"8BIM" {
            cursor += 1;
            continue;
        }
        let resource_id = u16::from_be_bytes([packet[cursor + 4], packet[cursor + 5]]);
        cursor += 6;
        let name_length = packet[cursor] as usize;
        cursor += 1;
        let Some(after_name) = cursor.checked_add(name_length) else {
            break;
        };
        if after_name > packet.len() {
            break;
        }
        cursor = after_name;
        if (1 + name_length) % 2 != 0 {
            cursor += 1;
        }
        if cursor + 4 > packet.len() {
            break;
        }
        let size = u32::from_be_bytes([
            packet[cursor],
            packet[cursor + 1],
            packet[cursor + 2],
            packet[cursor + 3],
        ]) as usize;
        cursor += 4;
        let Some(end) = cursor.checked_add(size) else {
            break;
        };
        if end > packet.len() {
            break;
        }
        if resource_id == 0x0404 {
            resources.push(&packet[cursor..end]);
        }
        cursor = end + (size & 1);
    }
    if resources.is_empty() && packet.first() == Some(&0x1c) {
        resources.push(packet);
    }
    resources
}

fn parse_datasets(
    bytes: &[u8],
    max_text_bytes: usize,
    result: &mut MetadataResult,
    creation_date: &mut Option<String>,
    creation_time: &mut Option<String>,
) {
    let mut cursor = 0usize;
    let mut datasets = 0usize;
    while cursor + 5 <= bytes.len() && datasets < 10_000 {
        if bytes[cursor] != 0x1c {
            cursor += 1;
            continue;
        }
        let record = bytes[cursor + 1];
        let dataset = bytes[cursor + 2];
        cursor += 3;
        let Some((length, length_bytes)) = dataset_length(&bytes[cursor..]) else {
            result.warnings.push(Warning {
                code: "IPTC_TRUNCATED".into(),
                message: "IPTC dataset length was truncated or unsupported".into(),
            });
            break;
        };
        cursor += length_bytes;
        let Some(end) = cursor.checked_add(length) else {
            break;
        };
        if end > bytes.len() {
            result.warnings.push(Warning {
                code: "IPTC_TRUNCATED".into(),
                message: "IPTC dataset value extended beyond its APP13 resource".into(),
            });
            break;
        }
        datasets += 1;
        let value = clean_text(
            &String::from_utf8_lossy(&bytes[cursor..end]),
            max_text_bytes,
        );
        cursor = end;
        if record != 2 {
            continue;
        }
        let Some(value) = value else { continue };
        let (key, repeatable) = match dataset {
            5 => ("object_name", false),
            25 => ("keywords", true),
            55 => {
                *creation_date = Some(value.clone());
                ("date_created", false)
            }
            60 => {
                *creation_time = Some(value.clone());
                ("time_created", false)
            }
            80 => ("creator", true),
            90 => ("city", false),
            92 => ("location", false),
            95 => ("state", false),
            101 => ("country", false),
            105 => ("headline", false),
            110 => ("credit", false),
            115 => ("source", false),
            116 => ("copyright", false),
            120 => ("description", false),
            122 => ("caption_writer", true),
            _ => continue,
        };
        insert_value(&mut result.values, key, value, repeatable);
        result.fields.push(format!("IPTC:2:{dataset}"));
    }
}

fn dataset_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?);
    if first & 0x8000 == 0 {
        return Some((first as usize, 2));
    }
    let count = (first & 0x7fff) as usize;
    if count == 0 || count > 4 || bytes.len() < 2 + count {
        return None;
    }
    let mut length = 0usize;
    for byte in &bytes[2..2 + count] {
        length = length.checked_mul(256)?.checked_add(*byte as usize)?;
    }
    Some((length, 2 + count))
}

fn insert_value(values: &mut Map<String, Value>, key: &str, value: String, repeatable: bool) {
    if !repeatable {
        values.entry(key).or_insert(Value::String(value));
        return;
    }
    match values
        .entry(key)
        .or_insert_with(|| Value::Array(Vec::new()))
    {
        Value::Array(items) if items.len() < 64 => {
            if !items.iter().any(|item| item.as_str() == Some(&value)) {
                items.push(Value::String(value));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use crate::format::Packet;

    use super::parse_packets;

    #[test]
    fn parses_basic_iptc_datasets() {
        let mut data = Vec::new();
        for (dataset, value) in [
            (55u8, b"20240506".as_slice()),
            (60, b"070809+1000"),
            (90, b"Sydney"),
        ] {
            data.extend_from_slice(&[0x1c, 2, dataset]);
            data.extend_from_slice(&(value.len() as u16).to_be_bytes());
            data.extend_from_slice(value);
        }
        let result = parse_packets(&[Packet { offset: 0, data }], 1024, None);
        assert_eq!(result.values["city"], "Sydney");
        assert_eq!(
            result.timestamp.unwrap().utc.as_deref(),
            Some("2024-05-05T21:08:09Z")
        );
    }
}
