use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::atomic::AtomicBool,
};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError},
    parser::{ArtifactSink, artifact, check_cancelled, emit_artifact, emit_warning, see_record},
};

const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const SAFE_PROPERTIES: &[(&str, &str)] = &[
    ("System.ItemPathDisplay", "path"),
    ("System.ItemUrl", "url"),
    ("System.ParsingName", "parsing_name"),
    ("System.FileName", "file_name"),
    ("System.FileExtension", "file_extension"),
    ("System.ItemType", "item_type"),
    ("System.ItemTypeText", "item_type_text"),
    ("System.Kind", "kind"),
    ("System.Size", "size_bytes"),
    ("System.MIMEType", "mime_type"),
    ("System.ContentType", "content_type"),
    ("System.Search.GatherTime", "gather_time"),
    ("System.DateModified", "date_modified"),
    ("System.DateCreated", "date_created"),
    ("System.DateAccessed", "date_accessed"),
    ("System.ItemDate", "item_date"),
];

#[derive(Debug, Clone)]
struct Property {
    name: String,
    output: String,
    variant_type: i64,
    storage_type: i64,
}

pub fn parse_store(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (_temp, connection, bytes_read) = open_readonly_store(input, config, cancelled)?;
    connection.execute_batch(
        "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=OFF;",
    )?;
    validate_schema(&connection)?;
    let properties = load_properties(&connection)?;
    if properties.is_empty() {
        return Err(PluginError::UnsupportedInput(
            "Windows Search metadata contains none of the supported safe properties".into(),
        ));
    }
    let ids = properties
        .keys()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT WorkId,ColumnId,Value FROM SystemIndex_1_PropertyStore WHERE ColumnId IN ({ids}) ORDER BY WorkId,ColumnId"
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut stats = ParseStats {
        bytes_read,
        ..ParseStats::default()
    };
    let mut current_id = None;
    let mut attrs = Map::new();
    let mut timestamp = None;
    let mut warned = BTreeMap::<String, bool>::new();
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        see_record(config, &mut stats)?;
        let work_id: i64 = row.get(0)?;
        if current_id != Some(work_id) {
            if let Some(previous) = current_id {
                emit_item(
                    input,
                    previous,
                    std::mem::take(&mut attrs),
                    timestamp.take(),
                    config,
                    &mut stats,
                    sink,
                )?;
            }
            current_id = Some(work_id);
            attrs = base_attributes(work_id);
        }
        let column_id: i64 = row.get(1)?;
        let bytes = row.get_ref(2)?.as_blob().map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Blob, Box::new(error))
        })?;
        let Some(property) = properties.get(&column_id) else {
            continue;
        };
        match decode_property(property, bytes, config.max_text_bytes) {
            Some(value) => {
                if property.variant_type == 64 {
                    if let Some(utc) = value.get("utc").and_then(Value::as_str) {
                        if property.name == "System.Search.GatherTime" || timestamp.is_none() {
                            timestamp = Some(utc.to_owned());
                        }
                    }
                }
                attrs.insert(property.output.clone(), value);
            }
            None => {
                if warned.insert(property.name.clone(), true).is_none() {
                    emit_warning(
                        "PROPERTY_DECODE_SKIPPED",
                        format!(
                            "{} values with variant {} and storage {} could not be safely decoded",
                            property.name, property.variant_type, property.storage_type
                        ),
                        &mut stats,
                        sink,
                    )?;
                }
            }
        }
        if stats.records_seen % config.progress_interval == 0 {
            sink.progress(
                stats.records_seen,
                None,
                "decoding Windows Search property rows",
            )?;
        }
    }
    if let Some(last) = current_id {
        emit_item(input, last, attrs, timestamp, config, &mut stats, sink)?;
    }
    Ok(stats)
}

fn emit_item(
    input: &InputMessage,
    work_id: i64,
    mut attrs: Map<String, Value>,
    timestamp: Option<String>,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    attrs.insert(
        "omitted_private_properties".into(),
        json!([
            "indexed body text",
            "message bodies",
            "document contents",
            "unknown or non-allowlisted PropertyStore values"
        ]),
    );
    attrs.insert("decoding_policy".into(),Value::String("metadata names and variant types from SystemIndex_1_PropertyStore_Metadata; conservative safe-property allowlist".into()));
    emit_artifact(
        artifact(
            input,
            "os.search_index_item",
            "os",
            timestamp,
            attrs,
            "sqlite/windows-search-property-store",
            format!("SystemIndex_1_PropertyStore.WorkId={work_id}"),
        ),
        config,
        stats,
        sink,
    )
}
fn base_attributes(work_id: i64) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("platform".into(), Value::String("windows".into()));
    m.insert(
        "evidence_kind".into(),
        Value::String("search_index_item".into()),
    );
    m.insert("work_id".into(), Value::from(work_id));
    m
}

fn load_properties(connection: &Connection) -> Result<HashMap<i64, Property>, PluginError> {
    let mut statement=connection.prepare("SELECT Id,Name,VariantType,StorageType FROM SystemIndex_1_PropertyStore_Metadata ORDER BY Id")?;
    let mut rows = statement.query([])?;
    let wanted: HashMap<&str, &str> = SAFE_PROPERTIES.iter().copied().collect();
    let mut out = HashMap::new();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let name: String = row.get(1)?;
        if let Some(output) = wanted.get(name.as_str()) {
            out.insert(
                id,
                Property {
                    name,
                    output: (*output).into(),
                    variant_type: row.get(2)?,
                    storage_type: row.get(3)?,
                },
            );
        }
    }
    Ok(out)
}

fn decode_property(property: &Property, bytes: &[u8], max_text: usize) -> Option<Value> {
    match property.variant_type {
        31 => decode_utf8(bytes, max_text).map(Value::String),
        65 => decode_utf16_values(bytes, max_text),
        64 => decode_filetime(bytes),
        21 => little_u64(bytes).map(Value::from),
        19 => little_u32(bytes).map(Value::from),
        11 => little_i64(bytes).map(Value::from),
        3 => little_i32(bytes).map(Value::from),
        _ => None,
    }
}
fn decode_utf8(bytes: &[u8], max: usize) -> Option<String> {
    if bytes.is_empty() || bytes.len() > max {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?.trim_matches('\0');
    if s.is_empty() || s.contains('\0') {
        None
    } else {
        Some(s.into())
    }
}
fn decode_utf16_values(bytes: &[u8], max: usize) -> Option<Value> {
    if bytes.is_empty() || bytes.len() > max || bytes.len() % 2 != 0 {
        return None;
    }
    let units = bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect::<Vec<_>>();
    let mut values = Vec::new();
    for part in units.split(|v| *v == 0) {
        if part.is_empty() {
            continue;
        }
        let text = String::from_utf16(part).ok()?;
        if !text.is_empty() {
            values.push(Value::String(text));
        }
    }
    match values.len() {
        0 => None,
        1 => values.pop(),
        _ => Some(Value::Array(values)),
    }
}
fn decode_filetime(bytes: &[u8]) -> Option<Value> {
    let raw = little_u64(bytes)?;
    let utc = filetime_utc(raw)?;
    Some(json!({"raw_filetime":raw.to_string(),"utc":utc}))
}
fn filetime_utc(raw: u64) -> Option<String> {
    if raw < FILETIME_UNIX_EPOCH {
        return None;
    }
    let ticks = raw - FILETIME_UNIX_EPOCH;
    let seconds = i64::try_from(ticks / 10_000_000).ok()?;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    DateTime::<Utc>::from_timestamp(seconds, nanos)
        .map(|v| v.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}
fn little_u64(b: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(b.try_into().ok()?))
}
fn little_i64(b: &[u8]) -> Option<i64> {
    Some(i64::from_le_bytes(b.try_into().ok()?))
}
fn little_u32(b: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(b.try_into().ok()?))
}
fn little_i32(b: &[u8]) -> Option<i32> {
    Some(i32::from_le_bytes(b.try_into().ok()?))
}

fn validate_schema(connection: &Connection) -> Result<(), PluginError> {
    let mut statement=connection.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('SystemIndex_1_PropertyStore','SystemIndex_1_PropertyStore_Metadata')")?;
    let count = statement.query_map([], |r| r.get::<_, String>(0))?.count();
    if count != 2 {
        return Err(PluginError::UnsupportedInput(
            "SQLite database is not a supported modern Windows Search index".into(),
        ));
    }
    Ok(())
}
fn validate_header(path: &Path) -> Result<(), PluginError> {
    let mut f = File::open(path)?;
    let mut h = [0u8; 16];
    f.read_exact(&mut h).map_err(|_| {
        PluginError::UnsupportedInput("file is too small for a SQLite header".into())
    })?;
    if &h != SQLITE_HEADER {
        return Err(PluginError::UnsupportedInput(
            "file does not have a SQLite 3 header".into(),
        ));
    }
    Ok(())
}
fn open_readonly_store(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(Option<tempfile::TempDir>, Connection, u64), PluginError> {
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular non-symlink file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    validate_header(&input.staged_path)?;
    let companions = collect_companions(input, cancelled)?;
    if companions.is_empty() {
        if let Some(uri) = sqlite_immutable_uri(&input.staged_path) {
            let connection = Connection::open_with_flags(
                &uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_URI,
            )?;
            return Ok((None, connection, metadata.len()));
        }
    }
    let temp = tempfile::Builder::new()
        .prefix("martyrdom-windows-search-")
        .tempdir()?;
    let (db, bytes_read) = prepare_copy(input, &companions, temp.path(), config, cancelled)?;
    let connection = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    Ok((Some(temp), connection, bytes_read))
}

fn sqlite_immutable_uri(path: &Path) -> Option<String> {
    let canonical = path.canonicalize().ok()?;
    let text = canonical.to_str()?;
    let mut uri = String::with_capacity(text.len() + 32);
    uri.push_str("file:");
    for ch in text.chars() {
        match ch {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3F"),
            '#' => uri.push_str("%23"),
            '\\' if cfg!(windows) => uri.push('/'),
            _ => uri.push(ch),
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Some(uri)
}

fn collect_companions<'a>(
    input: &'a InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(&'a Path, &'static str)>, PluginError> {
    let mut wal = false;
    let mut shm = false;
    let mut out = Vec::new();
    for companion in &input.companions {
        check_cancelled(cancelled)?;
        let name = companion
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let suffix = if name.ends_with("-wal") {
            if wal {
                return Err(PluginError::Malformed(
                    "duplicate SQLite WAL companion".into(),
                ));
            }
            wal = true;
            "-wal"
        } else if name.ends_with("-shm") {
            if shm {
                return Err(PluginError::Malformed(
                    "duplicate SQLite SHM companion".into(),
                ));
            }
            shm = true;
            "-shm"
        } else {
            continue;
        };
        out.push((companion.as_path(), suffix));
    }
    Ok(out)
}

fn prepare_copy(
    input: &InputMessage,
    companions: &[(&Path, &'static str)],
    target: &Path,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(std::path::PathBuf, u64), PluginError> {
    let db = target.join("Windows.db");
    let mut total = copy_regular(
        &input.staged_path,
        &db,
        0,
        config.max_input_bytes,
        cancelled,
    )?;
    for &(companion, suffix) in companions {
        check_cancelled(cancelled)?;
        total = copy_regular(
            companion,
            &target.join(format!("Windows.db{suffix}")),
            total,
            config.max_input_bytes,
            cancelled,
        )?;
    }
    Ok((db, total))
}
fn copy_regular(
    source: &Path,
    target: &Path,
    current: u64,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<u64, PluginError> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular non-symlink file",
            source.display()
        )));
    }
    let next = current
        .checked_add(metadata.len())
        .ok_or(PluginError::InputTooLarge {
            actual: u64::MAX,
            limit,
        })?;
    if next > limit {
        return Err(PluginError::InputTooLarge {
            actual: next,
            limit,
        });
    }
    let mut src = File::open(source)?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)?;
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let n = src.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        dst.write_all(&buffer[..n])?;
    }
    dst.sync_all()?;
    if dst.metadata()?.len() != metadata.len() {
        return Err(PluginError::Malformed(
            "staged SQLite copy size changed during copy".into(),
        ));
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filetime_is_normalized() {
        let raw = 132_537_600_000_000_000u64;
        let v = decode_filetime(&raw.to_le_bytes()).unwrap();
        assert_eq!(v["raw_filetime"], raw.to_string());
        assert!(v["utc"].as_str().unwrap().starts_with("2020-12-30"));
    }
    #[test]
    fn utf16_vector_is_bounded() {
        let b = "file\0document"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(
            decode_utf16_values(&b, 100).unwrap(),
            json!(["file", "document"])
        );
        assert!(decode_utf16_values(&b, 2).is_none());
    }
}
