use serde_json::{Map, Value};

use crate::{
    geo::{insert_f64, insert_str, semicircles_to_degrees, validate_coords},
    model::{Emitter, PluginError},
    time::from_fit_timestamp,
};

const FIT_MAGIC: &[u8; 4] = b".FIT";
const CRC_TABLE: [u16; 16] = [
    0x0000, 0xCC01, 0xD801, 0x1400, 0xF001, 0x3C00, 0x2800, 0xE401, 0xA001, 0x6C00, 0x7800,
    0xB401, 0x5000, 0x9C01, 0x8801, 0x4400,
];

/// Compute Garmin FIT CRC-16 over a byte slice.
pub fn fit_crc16(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in bytes {
        let tmp = CRC_TABLE[(crc & 0xF) as usize];
        crc = (crc >> 4) & 0x0FFF;
        crc = crc ^ tmp ^ CRC_TABLE[(byte & 0xF) as usize];

        let tmp = CRC_TABLE[(crc & 0xF) as usize];
        crc = (crc >> 4) & 0x0FFF;
        crc = crc ^ tmp ^ CRC_TABLE[((byte >> 4) & 0xF) as usize];
    }
    crc
}

/// Returns true if `buf` begins with a valid 12+ byte FIT file header containing `.FIT` magic.
pub fn looks_like_fit(buf: &[u8]) -> bool {
    buf.len() >= 12 && buf[0] >= 12 && &buf[8..12] == FIT_MAGIC
}

#[derive(Debug, Clone, Copy)]
enum Endian {
    Little,
    Big,
}

#[derive(Debug, Clone, Copy)]
struct FieldDef {
    num: u8,
    size: u8,
    #[allow(dead_code)]
    base_type: u8,
}

#[derive(Debug, Clone)]
struct MessageDef {
    endian: Endian,
    global_msg_num: u16,
    fields: Vec<FieldDef>,
    dev_data_bytes: usize,
}

fn read_u16(slice: &[u8], endian: Endian) -> Option<u16> {
    let bytes: [u8; 2] = slice.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(bytes),
        Endian::Big => u16::from_be_bytes(bytes),
    })
}

fn read_u32(slice: &[u8], endian: Endian) -> Option<u32> {
    let bytes: [u8; 4] = slice.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(bytes),
        Endian::Big => u32::from_be_bytes(bytes),
    })
}

fn read_i32(slice: &[u8], endian: Endian) -> Option<i32> {
    let bytes: [u8; 4] = slice.try_into().ok()?;
    Some(match endian {
        Endian::Little => i32::from_le_bytes(bytes),
        Endian::Big => i32::from_be_bytes(bytes),
    })
}

fn fit_sport_name(sport: u8) -> &'static str {
    match sport {
        0 => "generic",
        1 => "running",
        2 => "cycling",
        3 => "transition",
        4 => "fitness_equipment",
        5 => "swimming",
        6 => "basketball",
        7 => "soccer",
        8 => "tennis",
        9 => "american_football",
        10 => "training",
        11 => "walking",
        12 => "cross_country_skiing",
        13 => "alpine_skiing",
        14 => "snowboarding",
        15 => "rowing",
        16 => "mountaineering",
        17 => "hiking",
        18 => "multisport",
        19 => "paddling",
        21 => "e_biking",
        37 => "stand_up_paddleboarding",
        41 => "kayaking",
        _ => "other",
    }
}

fn fit_manufacturer_name(id: u16) -> Option<&'static str> {
    match id {
        1 => Some("garmin"),
        15 => Some("dynastream"),
        23 => Some("suunto"),
        32 => Some("wahoo_fitness"),
        70 => Some("sigmasport"),
        89 => Some("tacx"),
        123 => Some("polar_electro"),
        255 => Some("development"),
        260 => Some("zwift"),
        265 => Some("strava"),
        281 => Some("coros"),
        _ => None,
    }
}

/// Parse a Garmin FIT binary file (including chained FIT segments) and emit
/// `geo.location` (msg 20 `record`) and `health.activity_record` (msg 18 `session`).
pub fn parse_fit_bytes(data: &[u8], emitter: &mut Emitter<'_>) -> Result<(), PluginError> {
    if !looks_like_fit(data) {
        return Err(PluginError::MalformedInput(
            "missing Garmin FIT header or .FIT signature".to_owned(),
        ));
    }

    let mut segment_start: usize = 0;
    let mut point_index: u64 = 0;

    while segment_start + 12 <= data.len() && &data[segment_start + 8..segment_start + 12] == FIT_MAGIC
    {
        emitter.check_cancelled()?;
        let header_size = usize::from(data[segment_start]);
        if header_size < 12 || segment_start + header_size > data.len() {
            return Err(PluginError::MalformedInput(
                "invalid FIT header size".to_owned(),
            ));
        }

        let data_size = u32::from_le_bytes([
            data[segment_start + 4],
            data[segment_start + 5],
            data[segment_start + 6],
            data[segment_start + 7],
        ]) as usize;

        if header_size >= 14 {
            let stored_hdr_crc =
                u16::from_le_bytes([data[segment_start + 12], data[segment_start + 13]]);
            if stored_hdr_crc != 0 {
                let computed = fit_crc16(&data[segment_start..segment_start + 12]);
                if computed != stored_hdr_crc {
                    emitter.warn();
                }
            }
        }

        let records_start = segment_start + header_size;
        let records_end = records_start
            .checked_add(data_size)
            .ok_or_else(|| PluginError::MalformedInput("FIT data size overflow".to_owned()))?;
        let bounded_end = records_end.min(data.len());
        if records_end > data.len() {
            emitter.warn();
        } else if records_end + 2 <= data.len() {
            let stored_file_crc = u16::from_le_bytes([data[records_end], data[records_end + 1]]);
            let crc_with_hdr = fit_crc16(&data[segment_start..records_end]);
            let crc_data_only = fit_crc16(&data[records_start..records_end]);
            if stored_file_crc != crc_with_hdr && stored_file_crc != crc_data_only {
                emitter.warn();
            }
        }

        let mut defs: [Option<MessageDef>; 16] = std::array::from_fn(|_| None);
        let mut last_timestamp: Option<u32> = None;
        let mut device_label: Option<String> = None;
        let mut pos = records_start;

        while pos < bounded_end {
            emitter.check_cancelled()?;
            let record_offset = pos;
            let header = data[pos];
            pos += 1;

            let is_compressed_ts = (header & 0x80) != 0;
            let is_definition = !is_compressed_ts && (header & 0x40) != 0;

            if is_definition {
                let has_dev_fields = (header & 0x20) != 0;
                let local_msg_type = (header & 0x0F) as usize;
                if pos + 5 > bounded_end {
                    emitter.warn();
                    break;
                }
                let _reserved = data[pos];
                let arch = data[pos + 1];
                let endian = match arch {
                    0 => Endian::Little,
                    1 => Endian::Big,
                    _ => {
                        emitter.warn();
                        break;
                    }
                };
                let global_msg_num = read_u16(&data[pos + 2..pos + 4], endian)
                    .ok_or_else(|| PluginError::MalformedInput("truncated FIT def".to_owned()))?;
                let num_fields = usize::from(data[pos + 4]);
                pos += 5;

                let fields_bytes = num_fields * 3;
                if pos + fields_bytes > bounded_end {
                    emitter.warn();
                    break;
                }
                let mut fields = Vec::with_capacity(num_fields);
                for i in 0..num_fields {
                    let base = pos + i * 3;
                    fields.push(FieldDef {
                        num: data[base],
                        size: data[base + 1],
                        base_type: data[base + 2],
                    });
                }
                pos += fields_bytes;

                let mut dev_data_bytes: usize = 0;
                if has_dev_fields {
                    if pos >= bounded_end {
                        emitter.warn();
                        break;
                    }
                    let num_dev = usize::from(data[pos]);
                    pos += 1;
                    let dev_def_bytes = num_dev * 3;
                    if pos + dev_def_bytes > bounded_end {
                        emitter.warn();
                        break;
                    }
                    for i in 0..num_dev {
                        let base = pos + i * 3;
                        dev_data_bytes = dev_data_bytes.saturating_add(usize::from(data[base + 1]));
                    }
                    pos += dev_def_bytes;
                }

                defs[local_msg_type] = Some(MessageDef {
                    endian,
                    global_msg_num,
                    fields,
                    dev_data_bytes,
                });
                continue;
            }

            // Data message (normal or compressed timestamp).
            let (local_msg_type, compressed_ts) = if is_compressed_ts {
                let lmt = ((header >> 5) & 0x03) as usize;
                let offset = u32::from(header & 0x1F);
                let reconstructed = last_timestamp.map(|prev| {
                    if offset >= (prev & 0x1F) {
                        (prev & !0x1F).wrapping_add(offset)
                    } else {
                        (prev & !0x1F).wrapping_add(0x20).wrapping_add(offset)
                    }
                });
                if let Some(ts) = reconstructed {
                    last_timestamp = Some(ts);
                }
                (lmt, reconstructed)
            } else {
                ((header & 0x0F) as usize, None)
            };

            let Some(def) = defs[local_msg_type].as_ref() else {
                emitter.warn();
                break;
            };

            let fields_total: usize = def.fields.iter().map(|f| usize::from(f.size)).sum();
            let msg_bytes = fields_total.saturating_add(def.dev_data_bytes);
            if pos + msg_bytes > bounded_end {
                emitter.warn();
                break;
            }

            match def.global_msg_num {
                // file_id message: capture manufacturer / product metadata
                0 => {
                    let mut cursor = pos;
                    let mut manufacturer: Option<u16> = None;
                    let mut product: Option<u16> = None;
                    for field in &def.fields {
                        let fsize = usize::from(field.size);
                        let slice = &data[cursor..cursor + fsize];
                        cursor += fsize;
                        match (field.num, fsize) {
                            (1, 2) => {
                                if let Some(v) = read_u16(slice, def.endian).filter(|&v| v != u16::MAX)
                                {
                                    manufacturer = Some(v);
                                }
                            }
                            (2, 2) => {
                                if let Some(v) = read_u16(slice, def.endian).filter(|&v| v != u16::MAX)
                                {
                                    product = Some(v);
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(mfg) = manufacturer {
                        let mfg_name = fit_manufacturer_name(mfg)
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("manufacturer_{mfg}"));
                        device_label = Some(match product {
                            Some(p) => format!("{mfg_name}:{p}"),
                            None => mfg_name,
                        });
                    }
                }
                // record message (GPS trackpoint)
                20 => {
                    let mut cursor = pos;
                    let mut ts: Option<u32> = compressed_ts;
                    let mut lat_sc: Option<i32> = None;
                    let mut lon_sc: Option<i32> = None;
                    let mut altitude_raw: Option<u16> = None;
                    let mut enhanced_altitude_raw: Option<u32> = None;
                    let mut heart_rate: Option<u8> = None;
                    let mut cadence: Option<u8> = None;
                    let mut distance_raw: Option<u32> = None;
                    let mut speed_raw: Option<u16> = None;
                    let mut enhanced_speed_raw: Option<u32> = None;

                    for field in &def.fields {
                        let fsize = usize::from(field.size);
                        let slice = &data[cursor..cursor + fsize];
                        cursor += fsize;
                        match (field.num, fsize) {
                            (253, 4) => {
                                if let Some(v) =
                                    read_u32(slice, def.endian).filter(|&v| v != u32::MAX)
                                {
                                    ts = Some(v);
                                    last_timestamp = Some(v);
                                }
                            }
                            (0, 4) => {
                                lat_sc = read_i32(slice, def.endian).filter(|&v| v != i32::MAX);
                            }
                            (1, 4) => {
                                lon_sc = read_i32(slice, def.endian).filter(|&v| v != i32::MAX);
                            }
                            (2, 2) => {
                                altitude_raw =
                                    read_u16(slice, def.endian).filter(|&v| v != u16::MAX);
                            }
                            (78, 4) => {
                                enhanced_altitude_raw =
                                    read_u32(slice, def.endian).filter(|&v| v != u32::MAX);
                            }
                            (3, 1) => {
                                let v = slice[0];
                                if v != u8::MAX {
                                    heart_rate = Some(v);
                                }
                            }
                            (4, 1) => {
                                let v = slice[0];
                                if v != u8::MAX {
                                    cadence = Some(v);
                                }
                            }
                            (5, 4) => {
                                distance_raw =
                                    read_u32(slice, def.endian).filter(|&v| v != u32::MAX);
                            }
                            (6, 2) => {
                                speed_raw =
                                    read_u16(slice, def.endian).filter(|&v| v != u16::MAX);
                            }
                            (73, 4) => {
                                enhanced_speed_raw =
                                    read_u32(slice, def.endian).filter(|&v| v != u32::MAX);
                            }
                            _ => {}
                        }
                    }

                    if let (Some(la), Some(lo)) = (lat_sc, lon_sc) {
                        let maybe_coords = semicircles_to_degrees(la)
                            .zip(semicircles_to_degrees(lo))
                            .and_then(|(lat, lon)| validate_coords(lat, lon));
                        if let Some((lat, lon)) = maybe_coords {
                            let parsed_time = ts.and_then(from_fit_timestamp);
                            let mut attrs = Map::new();
                            insert_str(&mut attrs, "source_app", "garmin_fit");
                            if let Some(alt_u32) = enhanced_altitude_raw {
                                insert_f64(&mut attrs, "altitude_m", (f64::from(alt_u32) / 5.0) - 500.0);
                            } else if let Some(alt_u16) = altitude_raw {
                                insert_f64(&mut attrs, "altitude_m", (f64::from(alt_u16) / 5.0) - 500.0);
                            }
                            if let Some(spd_u32) = enhanced_speed_raw {
                                insert_f64(&mut attrs, "speed_mps", f64::from(spd_u32) / 1000.0);
                            } else if let Some(spd_u16) = speed_raw {
                                insert_f64(&mut attrs, "speed_mps", f64::from(spd_u16) / 1000.0);
                            }
                            if let Some(hr) = heart_rate {
                                attrs.insert("heart_rate_bpm".to_owned(), Value::from(hr));
                            }
                            if let Some(cad) = cadence {
                                attrs.insert("cadence_rpm".to_owned(), Value::from(cad));
                            }
                            if let Some(dist) = distance_raw {
                                insert_f64(&mut attrs, "distance_m", f64::from(dist) / 100.0);
                            }
                            if let Some(ref dev) = device_label {
                                insert_str(&mut attrs, "device_tag", dev);
                            }
                            attrs.insert("point_index".to_owned(), Value::from(point_index));
                            point_index = point_index.saturating_add(1);

                            if !emitter.emit_geo(
                                "garmin_fit_parse",
                                Some(format!("fit:msg=20,offset={record_offset}")),
                                "garmin_fit_point",
                                lat,
                                lon,
                                parsed_time.as_ref(),
                                attrs,
                            )? {
                                return Ok(());
                            }
                        } else {
                            emitter.warn();
                        }
                    }
                }
                // session message (workout summary)
                18 => {
                    let mut cursor = pos;
                    let mut end_ts: Option<u32> = compressed_ts;
                    let mut start_ts: Option<u32> = None;
                    let mut sport: Option<u8> = None;
                    let mut elapsed_ms: Option<u32> = None;
                    let mut timer_ms: Option<u32> = None;
                    let mut distance_cm: Option<u32> = None;
                    let mut calories: Option<u16> = None;
                    let mut avg_hr: Option<u8> = None;
                    let mut max_hr: Option<u8> = None;

                    for field in &def.fields {
                        let fsize = usize::from(field.size);
                        let slice = &data[cursor..cursor + fsize];
                        cursor += fsize;
                        match (field.num, fsize) {
                            (253, 4) => {
                                if let Some(v) =
                                    read_u32(slice, def.endian).filter(|&v| v != u32::MAX)
                                {
                                    end_ts = Some(v);
                                    last_timestamp = Some(v);
                                }
                            }
                            (2, 4) => {
                                start_ts = read_u32(slice, def.endian).filter(|&v| v != u32::MAX);
                            }
                            (5, 1) => {
                                let v = slice[0];
                                if v != u8::MAX {
                                    sport = Some(v);
                                }
                            }
                            (7, 4) => {
                                elapsed_ms =
                                    read_u32(slice, def.endian).filter(|&v| v != u32::MAX);
                            }
                            (8, 4) => {
                                timer_ms = read_u32(slice, def.endian).filter(|&v| v != u32::MAX);
                            }
                            (9, 4) => {
                                distance_cm =
                                    read_u32(slice, def.endian).filter(|&v| v != u32::MAX);
                            }
                            (11, 2) => {
                                calories = read_u16(slice, def.endian).filter(|&v| v != u16::MAX);
                            }
                            (16, 1) => {
                                let v = slice[0];
                                if v != u8::MAX {
                                    avg_hr = Some(v);
                                }
                            }
                            (17, 1) => {
                                let v = slice[0];
                                if v != u8::MAX {
                                    max_hr = Some(v);
                                }
                            }
                            _ => {}
                        }
                    }

                    let start_time = start_ts.and_then(from_fit_timestamp);
                    let end_time = end_ts.and_then(from_fit_timestamp);
                    let primary_time = start_time.as_ref().or(end_time.as_ref());

                    let mut attrs = Map::new();
                    insert_str(&mut attrs, "source_app", "garmin_fit");
                    insert_str(&mut attrs, "record_type", "fit_session");
                    if let Some(sp) = sport {
                        insert_str(&mut attrs, "activity_type", fit_sport_name(sp));
                    }
                    if let Some(s) = start_time.as_ref().and_then(|t| t.utc.as_deref()) {
                        insert_str(&mut attrs, "start_time", s);
                    }
                    if let Some(e) = end_time.as_ref().and_then(|t| t.utc.as_deref()) {
                        insert_str(&mut attrs, "end_time", e);
                    }
                    if let Some(dur) = elapsed_ms.or(timer_ms) {
                        insert_f64(&mut attrs, "duration_seconds", f64::from(dur) / 1000.0);
                    }
                    if let Some(dist) = distance_cm {
                        insert_f64(&mut attrs, "distance_m", f64::from(dist) / 100.0);
                    }
                    if let Some(kcal) = calories {
                        insert_f64(&mut attrs, "energy_kcal", f64::from(kcal));
                    }
                    if let Some(hr) = avg_hr {
                        insert_f64(&mut attrs, "heart_rate_avg", f64::from(hr));
                    }
                    if let Some(hr) = max_hr {
                        insert_f64(&mut attrs, "heart_rate_max", f64::from(hr));
                    }
                    if let Some(ref dev) = device_label {
                        insert_str(&mut attrs, "device", dev);
                    }

                    let _ = emitter.emit_health(
                        "garmin_fit_parse",
                        Some(format!("fit:msg=18,offset={record_offset}")),
                        primary_time,
                        attrs,
                    )?;
                    if emitter.records_capped() {
                        return Ok(());
                    }
                }
                // Any other message: still update `last_timestamp` if field 253 is present.
                _ => {
                    let mut cursor = pos;
                    for field in &def.fields {
                        let fsize = usize::from(field.size);
                        if field.num == 253 && fsize == 4 {
                            if let Some(v) = read_u32(&data[cursor..cursor + 4], def.endian)
                                .filter(|&v| v != u32::MAX)
                            {
                                last_timestamp = Some(v);
                            }
                        }
                        cursor += fsize;
                    }
                }
            }

            pos += msg_bytes;
        }

        // Advance past data section + optional 2-byte CRC to check for chained FIT segments.
        let next_start = records_end.saturating_add(2);
        if next_start <= segment_start || next_start >= data.len() {
            break;
        }
        segment_start = next_start;
    }

    Ok(())
}
