use std::{
    fs,
    io::{Cursor, Read},
    sync::atomic::AtomicBool,
};

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance,
    sqlite::{column, expr, integer, open, q, real, string, table},
    time::add_timestamp,
};

pub fn parse_location_database(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (connection, schema, version) = open(input)?;
    let mut stats = ParseStats::default();
    if let Some(table_schema) = table(&schema, &["destination_history"]) {
        if column(table_schema, &["dest_lat"]).is_some()
            && column(table_schema, &["dest_lng"]).is_some()
        {
            let sql = format!(
                "SELECT rowid, {}, {}, {}, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
                expr(table_schema, &["time", "timestamp"], "time"),
                expr(table_schema, &["dest_lat"], "dest_lat"),
                expr(table_schema, &["dest_lng"], "dest_lng"),
                expr(table_schema, &["dest_title"], "title"),
                expr(table_schema, &["dest_address"], "address"),
                expr(table_schema, &["source_lat"], "source_lat"),
                expr(table_schema, &["source_lng"], "source_lng"),
                expr(table_schema, &["dest_token"], "token"),
                q(&table_schema.name)
            );
            let mut statement = connection.prepare(&sql)?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                check_cancelled(cancelled)?;
                let rowid = integer(row, 0)?;
                let raw_time = integer(row, 1)?;
                let dest_lat = coordinate(real(row, 2)?, true);
                let dest_lon = coordinate(real(row, 3)?, false);
                let title = string(row, 4)?;
                let address = string(row, 5)?;
                let source_lat = coordinate(real(row, 6)?, true);
                let source_lon = coordinate(real(row, 7)?, false);
                let token = string(row, 8)?;
                if let (Some(lat), Some(lon)) = (dest_lat, dest_lon) {
                    let mut attributes = Map::new();
                    attributes.insert("latitude".into(), number(lat));
                    attributes.insert("longitude".into(), number(lon));
                    attributes.insert("coordinate_system".into(), Value::String("WGS84".into()));
                    attributes.insert(
                        "location_kind".into(),
                        Value::String("google_maps_destination".into()),
                    );
                    if let Some(value) = title {
                        attributes.insert("title".into(), Value::String(truncate(&value, 65536)));
                    }
                    if let Some(value) = address {
                        attributes.insert("address".into(), Value::String(truncate(&value, 65536)));
                    }
                    if let Some(value) = token {
                        attributes.insert(
                            "destination_token".into(),
                            Value::String(truncate(&value, 8192)),
                        );
                    }
                    let timestamp = add_timestamp(&mut attributes, "event_time", raw_time);
                    emit_location(
                        attributes,
                        timestamp,
                        input,
                        config,
                        &mut stats,
                        sink,
                        &table_schema.name,
                        rowid.map(Value::from),
                        version,
                    )?;
                }
                if let (Some(lat), Some(lon)) = (source_lat, source_lon) {
                    let mut attributes = Map::new();
                    attributes.insert("latitude".into(), number(lat));
                    attributes.insert("longitude".into(), number(lon));
                    attributes.insert("coordinate_system".into(), Value::String("WGS84".into()));
                    attributes.insert(
                        "location_kind".into(),
                        Value::String("google_maps_route_source".into()),
                    );
                    let timestamp = add_timestamp(&mut attributes, "event_time", raw_time);
                    emit_location(
                        attributes,
                        timestamp,
                        input,
                        config,
                        &mut stats,
                        sink,
                        &table_schema.name,
                        rowid.map(Value::from),
                        version,
                    )?;
                }
            }
        }
    }
    if let Some(table_schema) = table(&schema, &["cachedposition", "cached_position"]) {
        if column(table_schema, &["latitude"]).is_some()
            && column(table_schema, &["longitude"]).is_some()
        {
            let sql = format!(
                "SELECT rowid, {}, {}, {}, {} FROM {} ORDER BY rowid",
                expr(table_schema, &["timestamp", "time"], "timestamp"),
                expr(table_schema, &["latitude"], "latitude"),
                expr(table_schema, &["longitude"], "longitude"),
                expr(table_schema, &["accuracy"], "accuracy"),
                q(&table_schema.name)
            );
            let mut statement = connection.prepare(&sql)?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                check_cancelled(cancelled)?;
                let rowid = integer(row, 0)?;
                let raw_time = integer(row, 1)?;
                let lat = real(row, 2)?;
                let lon = real(row, 3)?;
                let accuracy = real(row, 4)?;
                if let (Some(lat), Some(lon)) = (valid_lat(lat), valid_lon(lon)) {
                    let mut attributes = Map::new();
                    attributes.insert("latitude".into(), number(lat));
                    attributes.insert("longitude".into(), number(lon));
                    attributes.insert("coordinate_system".into(), Value::String("WGS84".into()));
                    attributes.insert(
                        "location_kind".into(),
                        Value::String("browser_cached_geoposition".into()),
                    );
                    if let Some(value) = accuracy {
                        attributes.insert("accuracy_m".into(), number(value));
                    }
                    let timestamp = add_timestamp(&mut attributes, "event_time", raw_time);
                    emit_location(
                        attributes,
                        timestamp,
                        input,
                        config,
                        &mut stats,
                        sink,
                        &table_schema.name,
                        rowid.map(Value::from),
                        version,
                    )?;
                }
            }
        }
    }
    if stats.artifacts == 0 {
        emit_warning(
            "PARTIAL_SCHEMA",
            "no supported location table was present",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

pub fn parse_location_cache(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let metadata = fs::metadata(&input.staged_path)?;
    let limit = config.max_input_bytes.min(32 * 1024 * 1024);
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    };
    let bytes = fs::read(&input.staged_path)?;
    let mut cursor = Cursor::new(bytes.as_slice());
    let version = read_u16(&mut cursor)?;
    let count = read_u16(&mut cursor)? as usize;
    if count > 100_000 {
        return Err(PluginError::MalformedCache(format!(
            "record count {count} exceeds limit"
        )));
    };
    let is_wifi = input
        .staged_path
        .file_name()
        .and_then(|v| v.to_str())
        .is_some_and(|v| v.eq_ignore_ascii_case("cache.wifi"));
    let mut stats = ParseStats::default();
    for index in 0..count {
        check_cancelled(cancelled)?;
        let length = read_u16(&mut cursor)? as usize;
        if length > 4096 {
            return Err(PluginError::MalformedCache(format!(
                "key length {length} exceeds limit"
            )));
        };
        let mut key = vec![0u8; length];
        cursor
            .read_exact(&mut key)
            .map_err(|error| PluginError::MalformedCache(error.to_string()))?;
        let key = String::from_utf8_lossy(&key).replace("\u{0}", "");
        let accuracy = read_i32(&mut cursor)?;
        let confidence = read_i32(&mut cursor)?;
        let latitude = read_f64(&mut cursor)?;
        let longitude = read_f64(&mut cursor)?;
        let origin_time = read_i64(&mut cursor)?;
        if accuracy <= 0 {
            continue;
        }
        let (Some(latitude), Some(longitude)) =
            (valid_lat(Some(latitude)), valid_lon(Some(longitude)))
        else {
            continue;
        };
        let mut attributes = Map::new();
        attributes.insert("latitude".into(), number(latitude));
        attributes.insert("longitude".into(), number(longitude));
        attributes.insert("coordinate_system".into(), Value::String("WGS84".into()));
        attributes.insert("accuracy_m".into(), accuracy.into());
        attributes.insert("confidence_raw".into(), confidence.into());
        attributes.insert(
            "location_kind".into(),
            Value::String(if is_wifi {
                "network_location_wifi".into()
            } else {
                "network_location_cell".into()
            }),
        );
        attributes.insert(
            if is_wifi {
                "bssid".into()
            } else {
                "cell_key".into()
            },
            Value::String(truncate(&key, 4096)),
        );
        attributes.insert("cache_format_version".into(), Value::from(version));
        let timestamp = add_timestamp(&mut attributes, "origin_time", Some(origin_time));
        emit_location(
            attributes,
            timestamp,
            input,
            config,
            &mut stats,
            sink,
            "location_cache",
            Some(((index + 1) as u64).into()),
            Some(version as i64),
        )?;
    }
    if cursor.position() != (bytes.len() as u64) {
        emit_warning(
            "TRAILING_BYTES",
            format!(
                "{} trailing bytes followed declared cache records",
                bytes.len() as u64 - cursor.position()
            ),
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn emit_location(
    attributes: Map<String, Value>,
    timestamp: Option<String>,
    input: &InputMessage,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
    table: &str,
    rowid: Option<Value>,
    version: Option<i64>,
) -> Result<(), PluginError> {
    emit_artifact(
        Artifact {
            artifact_type: "geo.location".into(),
            category: "location".into(),
            timestamp,
            attributes,
            provenance: provenance(input, Some(table), rowid, version, None),
            sensitivity: "sensitive".into(),
        },
        "geo.location",
        input,
        config,
        stats,
        sink,
    )
}
fn coordinate(value: Option<f64>, latitude: bool) -> Option<f64> {
    let mut value = value?;
    if value.abs() > if latitude { 90.0 } else { 180.0 } {
        value /= 1_000_000.0
    };
    if latitude {
        valid_lat(Some(value))
    } else {
        valid_lon(Some(value))
    }
}
fn valid_lat(value: Option<f64>) -> Option<f64> {
    value.filter(|v| v.is_finite() && (-90.0..=90.0).contains(v))
}
fn valid_lon(value: Option<f64>) -> Option<f64> {
    value.filter(|v| v.is_finite() && (-180.0..=180.0).contains(v))
}
fn number(value: f64) -> Value {
    serde_json::Number::from_f64(value)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}
fn read_u16(cursor: &mut Cursor<&[u8]>) -> Result<u16, PluginError> {
    let mut bytes = [0; 2];
    cursor
        .read_exact(&mut bytes)
        .map_err(|e| PluginError::MalformedCache(e.to_string()))?;
    Ok(u16::from_be_bytes(bytes))
}
fn read_i32(cursor: &mut Cursor<&[u8]>) -> Result<i32, PluginError> {
    let mut bytes = [0; 4];
    cursor
        .read_exact(&mut bytes)
        .map_err(|e| PluginError::MalformedCache(e.to_string()))?;
    Ok(i32::from_be_bytes(bytes))
}
fn read_i64(cursor: &mut Cursor<&[u8]>) -> Result<i64, PluginError> {
    let mut bytes = [0; 8];
    cursor
        .read_exact(&mut bytes)
        .map_err(|e| PluginError::MalformedCache(e.to_string()))?;
    Ok(i64::from_be_bytes(bytes))
}
fn read_f64(cursor: &mut Cursor<&[u8]>) -> Result<f64, PluginError> {
    let mut bytes = [0; 8];
    cursor
        .read_exact(&mut bytes)
        .map_err(|e| PluginError::MalformedCache(e.to_string()))?;
    Ok(f64::from_bits(u64::from_be_bytes(bytes)))
}
fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        value.to_owned()
    } else {
        let mut end = max;
        while !value.is_char_boundary(end) {
            end -= 1
        }
        format!("{}…", &value[..end])
    }
}
