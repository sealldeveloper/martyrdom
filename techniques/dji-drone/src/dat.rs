use std::sync::{Arc, atomic::AtomicBool};

use chrono::{NaiveDate, NaiveDateTime, NaiveTime};
use serde_json::{Map, Value, json};

use crate::{
    model::{Artifact, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, PluginError, Provenance, Warning},
    util::{check_cancel, source_path},
};

const GPS_RECORD_TYPE: u16 = 0x0830;
const V1_RECORD_OFFSET: usize = 128;
const V3_RECORD_OFFSET: usize = 256;
const V3_SIGNATURE_OFFSET: usize = 242;
const V3_SIGNATURE: &[u8] = b"DJI_LOG_V3";

#[derive(Debug)]
pub struct ParsedDat {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub records_scanned: u64,
    pub points: u64,
}

#[derive(Debug, Clone)]
struct TrackPoint {
    offset: usize,
    length: usize,
    ticket: u32,
    record_index: u64,
    raw_date: u32,
    raw_time: u32,
    timestamp: Option<String>,
    latitude: f64,
    longitude: f64,
    altitude_msl_m: f64,
    velocity_x_mps: f64,
    velocity_y_mps: f64,
    velocity_z_mps: f64,
}

pub fn parse(
    input: &crate::model::InputMessage,
    bytes: &[u8],
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
) -> Result<ParsedDat, PluginError> {
    check_cancel(cancelled)?;
    let (version, start) = detect_version(bytes)?;
    let mut points = Vec::new();
    let mut position = start;
    let mut valid_records = 0_u64;
    let mut invalid_candidates = 0_u64;
    let mut invalid_gps = 0_u64;

    while position < bytes.len() {
        if valid_records % config.progress_interval_records == 0 {
            check_cancel(cancelled)?;
        }
        let Some(relative) = bytes[position..].iter().position(|byte| *byte == 0x55) else {
            break;
        };
        position += relative;
        if position + 2 > bytes.len() {
            break;
        }
        let record_length = bytes[position + 1] as usize;
        if record_length < 12 || position.saturating_add(record_length) > bytes.len() {
            invalid_candidates += 1;
            position += 1;
            continue;
        }
        let record = &bytes[position..position + record_length];
        let expected_crc =
            u16::from_le_bytes([record[record_length - 2], record[record_length - 1]]);
        if dji_crc(&record[..record_length - 2]) != expected_crc {
            invalid_candidates += 1;
            position += 1;
            continue;
        }

        valid_records += 1;
        let record_type = u16::from_le_bytes([record[4], record[5]]);
        let ticket = u32::from_le_bytes([record[6], record[7], record[8], record[9]]);
        if record_type == GPS_RECORD_TYPE {
            if points.len() as u64 >= config.max_points {
                return Err(PluginError::PointLimit(config.max_points));
            }
            match decode_gps(record, position, ticket, valid_records) {
                Some(point) => points.push(point),
                None => invalid_gps += 1,
            }
        }
        position += record_length;
    }

    if valid_records == 0 {
        return Err(PluginError::UnsupportedVersion(format!(
            "DJI DAT {version} header was present but no CRC-valid records were found"
        )));
    }
    if points.is_empty() {
        return Err(PluginError::UnsupportedVersion(format!(
            "DJI DAT {version} contained no supported 0x0830 GPS records; the aircraft/firmware may use an encrypted or unknown record definition"
        )));
    }

    let source = source_path(input);
    let mut warnings = Vec::new();
    if invalid_candidates > 0 {
        warnings.push(Warning {
            code: "DAT_RECORD_RESYNC".into(),
            message: format!(
                "ignored {invalid_candidates} non-record or CRC-invalid 0x55 candidates while resynchronizing"
            ),
        });
    }
    if invalid_gps > 0 {
        warnings.push(Warning {
            code: "INVALID_GPS_RECORD".into(),
            message: format!(
                "ignored {invalid_gps} CRC-valid 0x0830 records with an invalid payload or coordinates"
            ),
        });
    }

    let format_label = format!("dji_dat_{version}");
    let mut artifacts = Vec::with_capacity(points.len() + 1);
    artifacts.push(flight_artifact(&source, version, &format_label, &points));
    for point in &points {
        check_cancel(cancelled)?;
        artifacts.push(point_artifact(&source, &format_label, point));
    }

    Ok(ParsedDat {
        artifacts,
        warnings,
        records_scanned: valid_records,
        points: points.len() as u64,
    })
}

fn detect_version(bytes: &[u8]) -> Result<(&'static str, usize), PluginError> {
    if bytes.get(V3_SIGNATURE_OFFSET..V3_SIGNATURE_OFFSET + V3_SIGNATURE.len())
        == Some(V3_SIGNATURE)
    {
        if bytes.len() <= V3_RECORD_OFFSET {
            return Err(PluginError::MalformedEvidence(
                "DJI DAT V3 header is truncated before its record stream".into(),
            ));
        }
        return Ok(("V3", V3_RECORD_OFFSET));
    }
    if bytes.len() <= V1_RECORD_OFFSET {
        return Err(PluginError::UnsupportedVersion(
            "file is too short for a DJI DAT V1 or V3 record stream".into(),
        ));
    }
    // DAT V1 does not carry the V3 marker. Recognition is completed by the
    // CRC-valid record and supported GPS-record requirements in `parse`.
    Ok(("V1", V1_RECORD_OFFSET))
}

fn decode_gps(record: &[u8], offset: usize, ticket: u32, record_index: u64) -> Option<TrackPoint> {
    let encrypted = record.get(10..record.len().checked_sub(2)?)?;
    if encrypted.len() < 32 {
        return None;
    }
    let key = ticket as u8;
    let mut payload = [0_u8; 32];
    for (target, source) in payload.iter_mut().zip(encrypted.iter().take(32)) {
        *target = *source ^ key;
    }
    let raw_date = u32::from_le_bytes(payload[0..4].try_into().ok()?);
    let raw_time = u32::from_le_bytes(payload[4..8].try_into().ok()?);
    let longitude = i32::from_le_bytes(payload[8..12].try_into().ok()?) as f64 / 10_000_000.0;
    let latitude = i32::from_le_bytes(payload[12..16].try_into().ok()?) as f64 / 10_000_000.0;
    let altitude_msl_m = i32::from_le_bytes(payload[16..20].try_into().ok()?) as f64 / 1_000.0;
    let velocity_x_mps = f32::from_le_bytes(payload[20..24].try_into().ok()?) as f64 / 100.0;
    let velocity_y_mps = f32::from_le_bytes(payload[24..28].try_into().ok()?) as f64 / 100.0;
    let velocity_z_mps = f32::from_le_bytes(payload[28..32].try_into().ok()?) as f64 / 100.0;
    if !(-90.0..=90.0).contains(&latitude)
        || !(-180.0..=180.0).contains(&longitude)
        || !altitude_msl_m.is_finite()
        || !velocity_x_mps.is_finite()
        || !velocity_y_mps.is_finite()
        || !velocity_z_mps.is_finite()
    {
        return None;
    }
    Some(TrackPoint {
        offset,
        length: record.len(),
        ticket,
        record_index,
        raw_date,
        raw_time,
        timestamp: normalize_dat_timestamp(raw_date, raw_time),
        latitude,
        longitude,
        altitude_msl_m,
        velocity_x_mps,
        velocity_y_mps,
        velocity_z_mps,
    })
}

fn normalize_dat_timestamp(date: u32, time: u32) -> Option<String> {
    let year = (date / 10_000) as i32;
    let month = date / 100 % 100;
    let day = date % 100;
    let hour = time / 10_000;
    let minute = time / 100 % 100;
    let second = time % 100;
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let time = NaiveTime::from_hms_opt(hour, minute, second)?;
    Some(format!(
        "{}Z",
        NaiveDateTime::new(date, time).format("%Y-%m-%dT%H:%M:%S")
    ))
}

fn flight_artifact(
    source: &str,
    version: &str,
    format_label: &str,
    points: &[TrackPoint],
) -> Artifact {
    let mut timestamped_count = 0_usize;
    let mut first_timestamp: Option<&str> = None;
    let mut last_timestamp: Option<&str> = None;
    let mut min_latitude = f64::INFINITY;
    let mut max_latitude = f64::NEG_INFINITY;
    let mut min_longitude = f64::INFINITY;
    let mut max_longitude = f64::NEG_INFINITY;
    let mut min_altitude = f64::INFINITY;
    let mut max_altitude = f64::NEG_INFINITY;
    let mut max_horizontal_speed = 0.0_f64;
    let mut distance_m = 0.0_f64;
    let mut previous: Option<&TrackPoint> = None;
    for point in points {
        if let Some(ts) = point.timestamp.as_deref() {
            timestamped_count += 1;
            if first_timestamp.is_none() {
                first_timestamp = Some(ts);
            }
            last_timestamp = Some(ts);
        }
        min_latitude = min_latitude.min(point.latitude);
        max_latitude = max_latitude.max(point.latitude);
        min_longitude = min_longitude.min(point.longitude);
        max_longitude = max_longitude.max(point.longitude);
        min_altitude = min_altitude.min(point.altitude_msl_m);
        max_altitude = max_altitude.max(point.altitude_msl_m);
        max_horizontal_speed = max_horizontal_speed.max(horizontal_speed(point));
        if let Some(prev) = previous {
            distance_m += haversine_m(prev, point);
        }
        previous = Some(point);
    }

    let mut attributes = Map::new();
    attributes.insert("vendor".into(), Value::String("DJI".into()));
    attributes.insert("format".into(), Value::String("dji_dat".into()));
    attributes.insert("dat_version".into(), Value::String(version.into()));
    attributes.insert("gps_record_type".into(), Value::String("0x0830".into()));
    attributes.insert("track_point_count".into(), json!(points.len()));
    attributes.insert("timestamped_point_count".into(), json!(timestamped_count));
    if let Some(value) = first_timestamp {
        attributes.insert("started_at".into(), Value::String(value.into()));
    }
    if let Some(value) = last_timestamp {
        attributes.insert("ended_at".into(), Value::String(value.into()));
    }
    attributes.insert("min_latitude".into(), json!(min_latitude));
    attributes.insert("max_latitude".into(), json!(max_latitude));
    attributes.insert("min_longitude".into(), json!(min_longitude));
    attributes.insert("max_longitude".into(), json!(max_longitude));
    attributes.insert("min_altitude_msl_m".into(), json!(min_altitude));
    attributes.insert("max_altitude_msl_m".into(), json!(max_altitude));
    attributes.insert("track_distance_m".into(), json!(distance_m));
    attributes.insert(
        "max_horizontal_speed_mps".into(),
        json!(max_horizontal_speed),
    );
    attributes.insert("coordinate_reference".into(), Value::String("WGS84".into()));
    attributes.insert(
        "altitude_reference".into(),
        Value::String("mean_sea_level_reported_by_dji".into()),
    );

    Artifact {
        artifact_type: "drone.flight".into(),
        category: "data".into(),
        timestamp: first_timestamp.map(str::to_owned),
        attributes,
        provenance: Provenance {
            source: source.into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: format_label.into(),
            byte_offset: Some(if version == "V3" { 256 } else { 128 }),
            byte_length: None,
            record_type: Some(GPS_RECORD_TYPE),
            ticket_number: None,
            fields: vec![
                "GPS0830/date".into(),
                "GPS0830/time".into(),
                "GPS0830/longitude".into(),
                "GPS0830/latitude".into(),
                "GPS0830/height".into(),
                "GPS0830/velocity_x".into(),
                "GPS0830/velocity_y".into(),
                "GPS0830/velocity_z".into(),
            ],
        },
        sensitivity: "restricted".into(),
    }
}

fn point_artifact(source: &str, format_label: &str, point: &TrackPoint) -> Artifact {
    let horizontal_speed = horizontal_speed(point);
    let mut attributes = Map::new();
    attributes.insert(
        "context_type".into(),
        Value::String("drone_flight_track".into()),
    );
    attributes.insert("vendor".into(), Value::String("DJI".into()));
    attributes.insert("record_index".into(), json!(point.record_index));
    attributes.insert("latitude".into(), json!(point.latitude));
    attributes.insert("longitude".into(), json!(point.longitude));
    attributes.insert("altitude_msl_m".into(), json!(point.altitude_msl_m));
    attributes.insert("velocity_x_mps".into(), json!(point.velocity_x_mps));
    attributes.insert("velocity_y_mps".into(), json!(point.velocity_y_mps));
    attributes.insert("velocity_z_mps".into(), json!(point.velocity_z_mps));
    attributes.insert("horizontal_speed_mps".into(), json!(horizontal_speed));
    attributes.insert(
        "timestamp_raw".into(),
        Value::String(format!("{:08} {:06}", point.raw_date, point.raw_time)),
    );
    attributes.insert("timestamp_assumption".into(), Value::String("UTC".into()));
    attributes.insert("coordinate_reference".into(), Value::String("WGS84".into()));
    attributes.insert(
        "altitude_reference".into(),
        Value::String("mean_sea_level_reported_by_dji".into()),
    );

    Artifact {
        artifact_type: "geo.location".into(),
        category: "data".into(),
        timestamp: point.timestamp.clone(),
        attributes,
        provenance: Provenance {
            source: source.into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            format: format_label.into(),
            byte_offset: Some(point.offset as u64),
            byte_length: Some(point.length as u64),
            record_type: Some(GPS_RECORD_TYPE),
            ticket_number: Some(point.ticket),
            fields: vec![
                "GPS0830/date".into(),
                "GPS0830/time".into(),
                "GPS0830/longitude".into(),
                "GPS0830/latitude".into(),
                "GPS0830/height".into(),
                "GPS0830/velocity_x".into(),
                "GPS0830/velocity_y".into(),
                "GPS0830/velocity_z".into(),
            ],
        },
        sensitivity: "restricted".into(),
    }
}

fn horizontal_speed(point: &TrackPoint) -> f64 {
    point.velocity_x_mps.hypot(point.velocity_y_mps)
}

fn haversine_m(left: &TrackPoint, right: &TrackPoint) -> f64 {
    const EARTH_RADIUS_M: f64 = 6_371_008.8;
    let left_lat = left.latitude.to_radians();
    let right_lat = right.latitude.to_radians();
    let delta_lat = (right.latitude - left.latitude).to_radians();
    let delta_lon = (right.longitude - left.longitude).to_radians();
    let a = (delta_lat / 2.0).sin().powi(2)
        + left_lat.cos() * right_lat.cos() * (delta_lon / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_M * a.sqrt().asin()
}

const DJI_CRC_TABLE: [u16; 256] = {
    let mut table = [0_u16; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u16;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ 0x8408
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
};

pub fn dji_crc(bytes: &[u8]) -> u16 {
    let mut crc = 0x3692_u16;
    for &byte in bytes {
        let index = (byte ^ crc as u8) as usize;
        crc = (crc >> 8) ^ DJI_CRC_TABLE[index];
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::{dji_crc, normalize_dat_timestamp};

    #[test]
    fn crc_matches_dji_table_algorithm_vector() {
        // First 10 bytes of a synthetic record; the expected value was also
        // calculated with DatCon/Plaso's published lookup table.
        assert_eq!(dji_crc(&[0x55, 0x2c, 0, 0, 0x30, 0x08, 1, 0, 0, 0]), 0xad97);
    }

    #[test]
    fn dat_timestamp_rejects_impossible_dates() {
        assert_eq!(
            normalize_dat_timestamp(20240102, 30405).as_deref(),
            Some("2024-01-02T03:04:05Z")
        );
        assert!(normalize_dat_timestamp(20241399, 999999).is_none());
    }
}
