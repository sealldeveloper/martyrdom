//! Bounded Dropbox sync_history table reader. Deserialize the complete
//! coordinator-staged main SQLite database into memory: SQLite never opens
//! neighboring -wal/-shm sidecars, nor follows the source path in a row.
use std::{io::Cursor, sync::atomic::AtomicBool};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, Row, limits::Limit};
use serde_json::{Value, json};
use crate::{Artifact, ArtifactSink, ParseStats, PluginError, Provenance, valid_sync_path,
    model::{PLUGIN_ID, PLUGIN_VERSION}, reader::check_cancelled};

const MAX_ROWS: usize = (isize::MAX - 1) as usize;
const MAX_PATH: usize = 2_048;

struct SyncEvent {
    rowid: i64,
    timestamp_utc: String,
    event_type: String,
    file_event_type: Option<String>,
    direction: Option<String>,
    file_id: Option<String>,
    local_path: Option<String>,
}

fn text(value: Option<String>, max: usize) -> Result<Option<String>, ()> {
    if value.as_ref().is_some_and(|text| text.is_empty() || text.len() > max || text.chars().any(char::is_control)) {
        return Err(());
    }
    Ok(value)
}

fn event_from_row(row: &Row<'_>) -> Result<SyncEvent, ()> {
    let rowid: i64 = row.get(0).map_err(|_| ())?;
    let timestamp: i64 = row.get(1).map_err(|_| ())?;
    let timestamp_utc = DateTime::<Utc>::from_timestamp(timestamp, 0).ok_or(())?
        .to_rfc3339_opts(SecondsFormat::Secs, true);
    let event_type = text(Some(row.get(2).map_err(|_| ())?), 64)?.ok_or(())?;
    let file_event_type = text(row.get(3).map_err(|_| ())?, 64)?;
    let direction = text(row.get(4).map_err(|_| ())?, 64)?;
    let file_id = text(row.get(5).map_err(|_| ())?, 128)?;
    let local_path = text(row.get(6).map_err(|_| ())?, MAX_PATH)?;
    if local_path.as_deref().is_some_and(|path| !valid_sync_path(path)) { return Err(()); }
    Ok(SyncEvent { rowid, timestamp_utc, event_type, file_event_type,
        direction, file_id, local_path })
}

fn read_events(bytes: &[u8], cancelled: &AtomicBool) -> Result<(Vec<SyncEvent>, bool), ()> {
    if bytes.len() < 100 || !bytes.starts_with(b"SQLite format 3\0") { return Err(()); }
    // SQLite's deserialize_read_exact owns its own memory buffer, with
    // SQLITE_DESERIALIZE_READONLY. No evidence path, journal or connection to
    // another file is passed to SQLite, even if the header indicates WAL mode.
    let mut db = Connection::open_in_memory().map_err(|_| ())?;
    db.deserialize_read_exact("main", Cursor::new(bytes), bytes.len(), true).map_err(|_| ())?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;").map_err(|_| ())?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 8192).map_err(|_| ())?;
    let integrity: String = db.query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|_| ())?;
    if integrity != "ok" { return Err(()); }
    let ordinary: String = db.query_row(
        "SELECT sql FROM sqlite_master WHERE name='sync_history' AND type='table'", [], |row| row.get(0)
    ).map_err(|_| ())?;
    if !ordinary.to_ascii_lowercase().starts_with("create table ") { return Err(()); }
    let mut columns = std::collections::HashSet::new();
    let mut stmt = db.prepare("PRAGMA table_info(sync_history)").map_err(|_| ())?;
    let column_iter = stmt.query_map([], |row| row.get::<_, String>(1)).map_err(|_| ())?;
    for column in column_iter {
        columns.insert(column.map_err(|_| ())?);
    }
    if !["timestamp", "event_type", "file_event_type", "direction", "file_id", "local_path"]
        .iter().all(|field| columns.contains(*field)) { return Err(()); }
    drop(stmt);
    let mut stmt = db.prepare("SELECT rowid, timestamp, event_type, file_event_type, direction, file_id, local_path FROM sync_history ORDER BY rowid LIMIT 1001").map_err(|_| ())?;
    let mut query = stmt.query([]).map_err(|_| ())?;
    let mut events = Vec::new();
    let mut truncated = false;
    while let Some(row) = query.next().map_err(|_| ())? {
        // Probe the 1001st row to signal bounded snapshot output explicitly.
        if events.len() >= MAX_ROWS { truncated = true; break; }
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) { return Err(()); }
        events.push(event_from_row(row)?);
    }
    Ok((events, truncated))
}

pub(crate) fn parse_history(
    source: &str, bytes: &[u8], mut stats: ParseStats,
    cancelled: &AtomicBool, sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    // Snapshot completeness is *always* unknown because SQLite may have had
    // WAL data before materialization and Dropbox may keep other databases.
    let (events, truncated) = match read_events(bytes, cancelled) {
        Ok(result) => result,
        Err(_) => {
            check_cancelled(cancelled)?;
            sink.warning("UNSUPPORTED_DROPBOX_HISTORY", "Main Dropbox sync_history database is malformed or lacks the supported schema; no events were emitted.")?;
            stats.warnings += 1;
            return Ok(stats);
        }
    };
    // More than 1000 rows receive an explicit warning; even a smaller
    // snapshot never claims the original database's WAL or remote completeness.
    if truncated {
        sink.warning("HISTORY_ROW_LIMIT", "Dropbox sync history may have more than 1000 rows; output is a bounded main-database snapshot only.")?;
        stats.warnings += 1;
    }
    for event in events {
        check_cancelled(cancelled)?;
        let mut attributes = serde_json::Map::new();
        attributes.insert("event_type".into(), json!(event.event_type));
        if let Some(value) = event.file_event_type { attributes.insert("file_event_type".into(), json!(value)); }
        if let Some(value) = event.direction { attributes.insert("direction".into(), json!(value)); }
        if let Some(value) = event.file_id { attributes.insert("file_id".into(), json!(value)); }
        if let Some(value) = event.local_path { attributes.insert("local_path".into(), json!(value)); }
        attributes.insert("snapshot_only".into(), json!(true));
        attributes.insert("wal_assessed".into(), json!(false));
        attributes.insert("sync_history_complete".into(), json!(false));
        sink.artifact(Artifact {
            artifact_type: "cloud.dropbox_sync_event",
            category: "cloud",
            attributes: Value::Object(attributes),
            timestamp: Some(event.timestamp_utc),
            provenance: Provenance { source: source.to_owned(),
                record_path: format!("sync_history/rowid:{}", event.rowid),
                parser: PLUGIN_ID, parser_version: PLUGIN_VERSION },
            sensitivity: "sensitive",
        })?;
        stats.artifacts += 1;
    }
    Ok(stats)
}
