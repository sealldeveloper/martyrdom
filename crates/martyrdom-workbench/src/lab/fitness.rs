//! Read-only activity exports. XML references are never resolved.
use super::Result;
use quick_xml::events::Event;
use std::borrow::Cow;

fn intern_xml_tag(name: &str) -> Cow<'static, str> {
    match name {
        // Captured text fields
        "ele" => Cow::Borrowed("ele"),
        "time" => Cow::Borrowed("time"),
        "hr" => Cow::Borrowed("hr"),
        "cad" => Cow::Borrowed("cad"),
        "name" => Cow::Borrowed("name"),
        "Time" => Cow::Borrowed("Time"),
        "Id" => Cow::Borrowed("Id"),
        "LatitudeDegrees" => Cow::Borrowed("LatitudeDegrees"),
        "LongitudeDegrees" => Cow::Borrowed("LongitudeDegrees"),
        "AltitudeMeters" => Cow::Borrowed("AltitudeMeters"),
        "DistanceMeters" => Cow::Borrowed("DistanceMeters"),
        "TotalTimeSeconds" => Cow::Borrowed("TotalTimeSeconds"),
        "Calories" => Cow::Borrowed("Calories"),
        "Cadence" => Cow::Borrowed("Cadence"),
        "Speed" => Cow::Borrowed("Speed"),
        "Value" => Cow::Borrowed("Value"),
        // Record elements
        "trkpt" => Cow::Borrowed("trkpt"),
        "wpt" => Cow::Borrowed("wpt"),
        "rtept" => Cow::Borrowed("rtept"),
        "Activity" => Cow::Borrowed("Activity"),
        "Lap" => Cow::Borrowed("Lap"),
        "Trackpoint" => Cow::Borrowed("Trackpoint"),
        "Record" => Cow::Borrowed("Record"),
        "Workout" => Cow::Borrowed("Workout"),
        "ActivitySummary" => Cow::Borrowed("ActivitySummary"),
        "ExportDate" => Cow::Borrowed("ExportDate"),
        // Common structural/parent elements in GPX, TCX, and Apple Health
        "gpx" => Cow::Borrowed("gpx"),
        "trk" => Cow::Borrowed("trk"),
        "trkseg" => Cow::Borrowed("trkseg"),
        "rte" => Cow::Borrowed("rte"),
        "metadata" => Cow::Borrowed("metadata"),
        "extensions" => Cow::Borrowed("extensions"),
        "TrackPointExtension" => Cow::Borrowed("TrackPointExtension"),
        "TrainingCenterDatabase" => Cow::Borrowed("TrainingCenterDatabase"),
        "Activities" => Cow::Borrowed("Activities"),
        "Track" => Cow::Borrowed("Track"),
        "Position" => Cow::Borrowed("Position"),
        "HeartRateBpm" => Cow::Borrowed("HeartRateBpm"),
        "AverageHeartRateBpm" => Cow::Borrowed("AverageHeartRateBpm"),
        "MaximumHeartRateBpm" => Cow::Borrowed("MaximumHeartRateBpm"),
        "Intensity" => Cow::Borrowed("Intensity"),
        "TriggerMethod" => Cow::Borrowed("TriggerMethod"),
        "Creator" => Cow::Borrowed("Creator"),
        "Author" => Cow::Borrowed("Author"),
        "Build" => Cow::Borrowed("Build"),
        "Version" => Cow::Borrowed("Version"),
        "HealthData" => Cow::Borrowed("HealthData"),
        "Me" => Cow::Borrowed("Me"),
        "MetadataEntry" => Cow::Borrowed("MetadataEntry"),
        "WorkoutEvent" => Cow::Borrowed("WorkoutEvent"),
        "WorkoutStatistics" => Cow::Borrowed("WorkoutStatistics"),
        "WorkoutRoute" => Cow::Borrowed("WorkoutRoute"),
        "FileReference" => Cow::Borrowed("FileReference"),
        "Correlation" => Cow::Borrowed("Correlation"),
        other => Cow::Owned(other.to_owned()),
    }
}

pub(super) fn read(data: &[u8]) -> Result<Vec<String>> {
    if data.get(8..12) == Some(b".FIT") {
        return fit(data);
    }
    let mut reader = quick_xml::Reader::from_reader(data);
    reader.config_mut().expand_empty_elements = true;
    let mut stack = Vec::<Cow<'static, str>>::new();
    let mut out = vec![];
    let mut format = String::new();
    let mut size = 0;
    loop {
        let before = out.len();
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(tag) => {
                if stack.len() >= 64 || tag.len() > 65536 {
                    return Err("XML structure limit".into());
                }
                let local = tag.local_name();
                let name = std::str::from_utf8(local.as_ref()).map_err(|_| "Invalid XML name")?;
                if stack.is_empty() {
                    if !format.is_empty() {
                        return Err("Multiple XML roots".into());
                    }
                    format = match name {
                        "gpx" => "GPX",
                        "TrainingCenterDatabase" => "TCX",
                        "HealthData" => "Apple Health",
                        _ => return Err("Expected GPX, TCX, Apple Health XML or FIT".into()),
                    }
                    .into();
                }
                if matches!(
                    name,
                    "trkpt"
                        | "wpt"
                        | "rtept"
                        | "Activity"
                        | "Lap"
                        | "Trackpoint"
                        | "Record"
                        | "Workout"
                        | "ActivitySummary"
                        | "ExportDate"
                ) {
                    let mut row = name.to_owned();
                    for attr in tag.attributes().take(64) {
                        let attr = attr.map_err(|e| e.to_string())?;
                        let key = String::from_utf8_lossy(attr.key.as_ref());
                        if matches!(
                            key.as_ref(),
                            "lat"
                                | "lon"
                                | "Sport"
                                | "StartTime"
                                | "type"
                                | "workoutActivityType"
                                | "value"
                                | "unit"
                                | "sourceName"
                                | "startDate"
                                | "endDate"
                                | "creationDate"
                                | "duration"
                                | "durationUnit"
                                | "totalDistance"
                                | "totalDistanceUnit"
                                | "dateComponents"
                                | "activeEnergyBurned"
                                | "appleExerciseTime"
                        ) {
                            let value = String::from_utf8_lossy(&attr.value);
                            row.push_str(" · ");
                            row.push_str(key.as_ref());
                            row.push('=');
                            row.extend(value.chars().take(256));
                        }
                    }
                    out.push(row);
                }
                stack.push(intern_xml_tag(name));
            }
            Event::Text(text) => {
                if let Some(field) = stack.last() {
                    if matches!(
                        field.as_ref(),
                        "ele"
                            | "time"
                            | "hr"
                            | "cad"
                            | "name"
                            | "Time"
                            | "Id"
                            | "LatitudeDegrees"
                            | "LongitudeDegrees"
                            | "AltitudeMeters"
                            | "DistanceMeters"
                            | "TotalTimeSeconds"
                            | "Calories"
                            | "Cadence"
                            | "Speed"
                            | "Value"
                    ) {
                        let value = text.decode().map_err(|e| e.to_string())?;
                        let label: &str = if field.as_ref() == "Value" && stack.len() > 1 {
                            stack[stack.len() - 2].as_ref()
                        } else {
                            field.as_ref()
                        };
                        let trimmed = value.trim();
                        let mut line =
                            String::with_capacity(2 + label.len() + 5 + trimmed.len().min(512));
                        line.push_str("  ");
                        line.push_str(label);
                        line.push_str(" · ");
                        line.extend(trimmed.chars().take(512));
                        out.push(line);
                    }
                }
            }
            Event::End(_) => {
                stack.pop().ok_or("Unbalanced XML")?;
            }
            Event::Eof => break,
            _ => (),
        }
        if out.len() > before {
            size += out[before].len();
        }
        if out.len() >= 1500 || size >= 512 * 1024 {
            out.push("Partial export · display limit reached".into());
            stack.clear();
            break;
        }
    }
    if !stack.is_empty() {
        return Err("Truncated export".into());
    }
    if out.is_empty() {
        return Err("No recognized activity records".into());
    }
    out.insert(0, format);
    Ok(out)
}

struct Definition {
    big: bool,
    message: u16,
    fields: Vec<(u8, usize)>,
    extra: usize,
}
fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (head, tail) = input.split_at_checked(n).ok_or("Truncated FIT record")?;
    *input = tail;
    Ok(head)
}
const CRC16_TABLE: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u16;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc(data: &[u8]) -> u16 {
    let mut sum = 0u16;
    for &byte in data {
        let idx = ((sum ^ u16::from(byte)) & 0xff) as usize;
        sum = (sum >> 8) ^ CRC16_TABLE[idx];
    }
    sum
}
fn fit(data: &[u8]) -> Result<Vec<String>> {
    let header = data[0] as usize;
    let len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
    if !matches!(header, 12 | 14) || data.len().checked_sub(header + 2) != Some(len) {
        return Err("Invalid FIT header or data length".into());
    }
    let mut input = &data[header..header + len];
    let mut defs: [Option<Definition>; 16] = std::array::from_fn(|_| None);
    let mut last = None::<u32>;
    let mut rows = vec![];
    let mut messages = 0;
    while !input.is_empty() {
        messages += 1;
        if messages > 200000 {
            return Err("FIT message limit".into());
        }
        let h = take(&mut input, 1)?[0];
        let compressed = h & 128 != 0;
        let slot = if compressed { (h >> 5) & 3 } else { h & 15 } as usize;
        if !compressed && h & 64 != 0 {
            let def = take(&mut input, 5)?;
            if def[1] > 1 {
                return Err("Unknown FIT byte order".into());
            }
            let big = def[1] == 1;
            let message = if big {
                u16::from_be_bytes([def[2], def[3]])
            } else {
                u16::from_le_bytes([def[2], def[3]])
            };
            let fields = take(&mut input, 3 * def[4] as usize)?
                .chunks_exact(3)
                .map(|f| (f[0], f[1] as usize))
                .collect();
            let mut extra = 0;
            if h & 32 != 0 {
                let n = take(&mut input, 1)?[0] as usize;
                extra = take(&mut input, 3 * n)?
                    .chunks_exact(3)
                    .map(|f| f[1] as usize)
                    .sum();
            }
            defs[slot] = Some(Definition {
                big,
                message,
                fields,
                extra,
            });
            continue;
        }
        let def = defs[slot].as_ref().ok_or("Undefined FIT message")?;
        let mut values = vec![];
        let mut stamp = None;
        if compressed {
            let prev = last.ok_or("Missing FIT timestamp base")?;
            stamp = prev.checked_add(((h as u32).wrapping_sub(prev)) & 31);
        }
        for &(key, width) in &def.fields {
            if compressed && key == 253 {
                continue;
            }
            let b = take(&mut input, width)?;
            if !matches!(width, 1 | 2 | 4) {
                continue;
            }
            let v = if def.big {
                b.iter().fold(0u32, |x, &y| (x << 8) | y as u32)
            } else {
                b.iter().rev().fold(0u32, |x, &y| (x << 8) | y as u32)
            };
            if key == 253 && width == 4 && v != u32::MAX {
                stamp = Some(v);
                continue;
            }
            if def.message != 20 {
                continue;
            }
            if matches!(key, 0 | 1) && width == 4 && v != i32::MAX as u32 {
                let deg = v as i32 as f64 * 180. / 2147483648.;
                values.push(format!("{}={deg:.6}", if key == 0 { "lat" } else { "lon" }));
                continue;
            }
            if b.iter().all(|&x| x == 255) {
                continue;
            }
            match (key, width) {
                (2, 2) => values.push(format!("{} m altitude", v as f64 / 5. - 500.)),
                (3, 1) => values.push(format!("{v} bpm")),
                (4, 1) => values.push(format!("{v} rpm")),
                (5, 4) => values.push(format!("{} m distance", v as f64 / 100.)),
                (6, 2) => values.push(format!("{} m/s", v as f64 / 1000.)),
                (7, 2) => values.push(format!("{v} W")),
                _ => (),
            }
        }
        take(&mut input, def.extra)?;
        if let Some(t) = stamp {
            last = Some(t);
            values.insert(0, format!("Unix {}", t as u64 + 631065600));
        }
        if def.message == 20 && !values.is_empty() {
            rows.push(values.join(" · "));
        }
        if rows.len() >= 1000 {
            rows.push("First 1000 FIT samples only".into());
            break;
        }
    }
    if rows.is_empty() {
        return Err("No supported FIT record samples".into());
    }
    let integrity = if data.len() > 8 << 20 {
        "CRC not checked (>8 MiB)"
    } else if crc(data) == 0 {
        "CRC matches"
    } else {
        "CRC mismatch · verify original"
    };
    rows.insert(0, format!("FIT · {integrity}"));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activity_exports() {
        for (xml, expected) in [
            (
                "<gpx><trkpt lat='10' lon='20'><ele>35</ele></trkpt></gpx>",
                "lat=10",
            ),
            (
                "<TrainingCenterDatabase><Trackpoint><HeartRateBpm><Value>98</Value></HeartRateBpm></Trackpoint></TrainingCenterDatabase>",
                "HeartRateBpm · 98",
            ),
            (
                "<!DOCTYPE HealthData><HealthData><Record type='Steps' value='100'/></HealthData>",
                "value=100",
            ),
        ] {
            assert!(read(xml.as_bytes()).unwrap().join("\n").contains(expected));
        }
    }
    #[test]
    fn fit_sample_and_compressed_time() {
        let payload = [
            64, 0, 0, 20, 0, 2, 253, 4, 134, 3, 1, 2, 0, 1, 0, 0, 0, 98, 130, 101,
        ];
        let mut data = vec![12, 16, 0, 0, payload.len() as u8, 0, 0, 0];
        data.extend(b".FIT");
        data.extend(payload);
        data.extend(crc(&data).to_le_bytes());
        let rows = read(&data).unwrap();
        assert!(rows[0].contains("CRC matches"));
        assert_eq!(rows[2], "Unix 631065602 · 101 bpm");
        data.pop();
        assert!(read(&data).is_err());
    }
}
