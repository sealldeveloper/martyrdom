//! Offline web storage metadata. Do not parse URLs or deserialize stored values.
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit,
    model::{input_basename, provenance, source_name},
    warning,
};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};
use std::sync::atomic::AtomicBool;

type Result<T> = std::result::Result<T, PluginError>;

fn domain(text: &str) -> bool {
    text.len() <= 253
        && text.contains('.')
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn application(source: &str, folder: &str) -> Option<String> {
    let mut parts = source.split('/');
    parts.find(|p| p.eq_ignore_ascii_case(folder))?;
    let app = parts.next()?;
    (parts.next().is_some() && domain(app)).then(|| app.into())
}

// WebKit WallTime is Unix seconds. Zero and negative values can be sentinels.
fn timestamp(value: ValueRef<'_>, field: &str) -> Option<(String, Value)> {
    let seconds = match value {
        ValueRef::Integer(n) => n as f64,
        ValueRef::Real(n) => n,
        _ => return None,
    };
    if !(seconds > 0.0 && seconds < 253402300800.0) {
        return None;
    }
    let utc =
        DateTime::<Utc>::from_timestamp(seconds.trunc() as i64, (seconds.fract() * 1e9) as u32)?
            .to_rfc3339();
    let metadata = json!({"raw":seconds.to_string(),"sourceField":field,"epoch":"unix","unit":"seconds","timezone":"UTC","normalizedUtc":utc});
    Some((utc, metadata))
}

struct Schema {
    table: &'static str,
    host: &'static str,
    times: [(&'static str, &'static str); 2],
    folder: &'static str,
    format: &'static str,
    artifact: &'static str,
}
const WEB: Schema = Schema {
    table: "ObservedDomains",
    host: "registrableDomain",
    times: [
        ("lastSeen", "last_seen"),
        ("mostRecentUserInteractionTime", "last_interaction"),
    ],
    folder: "WebKit",
    format: "sqlite/webkit-observations",
    artifact: "os.webkit_origin",
};
const HTTP: Schema = Schema {
    table: "alt_services",
    host: "host",
    times: [("creation_time", "created"), ("expires_time", "expires")],
    folder: "HTTPStorages",
    format: "sqlite/httpstorages",
    artifact: "os.http_storage",
};

// Only static identifiers enter SQL. Exclude views, virtual tables, and generated columns.
fn projection(conn: &Connection, schema: &Schema) -> Result<String> {
    let table = schema.table;
    let ordinary:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_list WHERE schema='main' AND type='table' AND name=?1 COLLATE NOCASE)",[table],|r|r.get(0))?;
    let present = |field: &str| -> rusqlite::Result<bool> {
        conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_xinfo(?1) WHERE hidden=0 AND name=?2 COLLATE NOCASE)",[table,field],|r|r.get(0))
    };
    let host = schema.host;
    if !ordinary || !present(host)? {
        return Err(PluginError::Malformed(format!(
            "missing ordinary {table}.{host}"
        )));
    }
    // Check byte length before materializing untrusted strings or blobs.
    let mut sql = format!(
        "SELECT CASE WHEN typeof({host})='text' THEN CASE WHEN octet_length({host})>?1 THEN 0 ELSE {host} END END"
    );
    let mut numeric = |field: &str| -> Result<()> {
        if present(field)? {
            sql.push_str(&format!(
                ", CASE WHEN typeof({field}) IN ('integer','real') THEN {field} END"
            ));
        } else {
            sql.push_str(", NULL");
        }
        Ok(())
    };
    for (field, _) in schema.times {
        numeric(field)?;
    }
    if schema.table == WEB.table {
        numeric("dataRecordsRemoved")?;
    }
    Ok(format!("{sql} FROM main.{table} NOT INDEXED"))
}

type Metadata = (Map<String, Value>, Option<String>);
fn observation(
    row: &rusqlite::Row<'_>,
    schema: &Schema,
    config: ParseConfig,
) -> Result<Option<Metadata>> {
    if matches!(row.get_ref(0)?, ValueRef::Integer(_)) {
        return Err(PluginError::TextLimit(config.max_text_bytes));
    }
    let ValueRef::Text(bytes) = row.get_ref(0)? else {
        return Ok(None);
    };
    if bytes.len() > config.max_text_bytes {
        return Err(PluginError::TextLimit(config.max_text_bytes));
    }
    let Ok(name) = std::str::from_utf8(bytes) else {
        return Ok(None);
    };
    if !domain(name) {
        return Ok(None);
    }
    let mut attrs = Map::new();
    attrs.insert("domain".into(), name.to_ascii_lowercase().into());
    let mut times = Map::new();
    let mut primary = None;
    for (idx, (field, key)) in schema.times.into_iter().enumerate() {
        let value = row.get_ref(idx + 1)?;
        if schema.table == HTTP.table {
            let raw = match value {
                ValueRef::Integer(n) => n.to_string(),
                ValueRef::Real(n) if n.is_finite() => n.to_string(),
                _ => continue,
            };
            if raw.len() > config.max_text_bytes {
                return Err(PluginError::TextLimit(config.max_text_bytes));
            }
            times.insert(
                key.into(),
                json!({"raw":raw,"sourceField":field,"epoch":"unknown","unit":"unknown"}),
            );
        } else if let Some((utc, metadata)) = timestamp(value, field) {
            primary.get_or_insert(utc);
            times.insert(key.into(), metadata);
        }
    }
    if !times.is_empty() {
        attrs.insert("timestamps".into(), times.into());
    }
    if schema.table == WEB.table
        && let ValueRef::Integer(n @ 0..) = row.get_ref(3)?
    {
        attrs.insert("data_records_removed".into(), n.into());
    }
    Ok(Some((attrs, primary)))
}

pub(crate) fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    check_cancelled(cancelled)?;
    let schema = match input_basename(input).to_ascii_lowercase().as_str() {
        "observations.db" => &WEB,
        "httpstorages.sqlite" => &HTTP,
        _ => {
            return Err(PluginError::UnsupportedInput(
                "unknown web storage database".into(),
            ));
        }
    };
    let app = application(&source_name(input), schema.folder);
    let dir = tempfile::tempdir()?;
    let (path, bytes_read) = crate::sqlite::copy_database(input, dir.path(), config, cancelled)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
    let mut stmt = conn.prepare(&projection(&conn, schema)?)?;
    let mut rows = stmt.query([config.max_text_bytes as i64])?;
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if stats.records_seen >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        stats.records_seen += 1;
        if stats.records_seen.is_multiple_of(config.progress_interval) {
            sink.progress(stats.records_seen, None, "parsing web storage metadata")?;
        }
        let Some((mut attributes, timestamp)) = observation(row, schema, config)? else {
            continue;
        };
        if let Some(app) = &app {
            attributes.insert("app".into(), app.clone().into());
        }
        emit(
            Artifact {
                artifact_type: schema.artifact.into(),
                category: "operating-system".into(),
                sensitivity: "internal".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    schema.format,
                    format!("table={};row={}", schema.table, stats.records_seen),
                ),
            },
            config,
            &mut stats,
            sink,
        )?;
    }
    if stats.artifacts == 0 {
        warning(
            "NO_SUPPORTED_ROWS",
            "Web storage contained no valid domains",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}
