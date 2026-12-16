use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{browser_context, extend_attributes, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    timestamp::{Encoding, add_i64_timestamp, add_timestamp},
};

const READ_ONLY: OpenFlags = OpenFlags::SQLITE_OPEN_READ_ONLY
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX)
    .union(OpenFlags::SQLITE_OPEN_URI);

type Schema = HashMap<String, HashSet<String>>;

pub(crate) fn parse_history(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let connection = Connection::open_with_flags(&input.staged_path, READ_ONLY)
        .map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let schema = discover_schema(&connection)
        .map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    let schema_version = chromium_schema_version(&connection);
    let context = browser_context(input);
    let mut stats = ParseStats::default();

    if has_columns(&schema, "visits", &["id", "url", "visit_time"])
        && has_columns(&schema, "urls", &["id", "url"])
    {
        parse_visits(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    } else if has_columns(&schema, "urls", &["id", "url"]) {
        emit_warning(
            "PARTIAL_SCHEMA",
            "visits table/columns were unavailable; emitting URL-summary history records",
            &mut stats,
            sink,
        )?;
        parse_url_summaries(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    } else {
        emit_warning(
            "PARTIAL_SCHEMA",
            "History database had no usable visits+urls or urls schema",
            &mut stats,
            sink,
        )?;
    }

    if has_columns(&schema, "keyword_search_terms", &["url_id", "term"])
        && has_columns(&schema, "urls", &["id", "url"])
    {
        parse_search_terms(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    } else if schema.contains_key("keyword_search_terms") {
        emit_warning(
            "PARTIAL_SCHEMA",
            "keyword_search_terms lacked url_id or term",
            &mut stats,
            sink,
        )?;
    }

    if has_columns(&schema, "downloads", &["id"]) {
        parse_downloads(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }

    if !input.companions.is_empty() {
        let undeclared = input
            .companions
            .iter()
            .filter(|path| !path.exists())
            .count();
        if undeclared > 0 {
            emit_warning(
                "MISSING_COMPANION",
                format!("{undeclared} declared SQLite WAL/SHM companion files were unavailable"),
                &mut stats,
                sink,
            )?;
        }
    }

    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_visits(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    warn_missing_optional(
        schema,
        "visits",
        &[
            "from_visit",
            "transition",
            "visit_duration",
            "opener_visit",
            "segment_id",
        ],
        stats,
        sink,
    )?;
    warn_missing_optional(
        schema,
        "urls",
        &[
            "title",
            "visit_count",
            "typed_count",
            "hidden",
            "last_visit_time",
        ],
        stats,
        sink,
    )?;
    let sql = format!(
        "SELECT v.id,u.id,u.url,{},{},v.visit_time,{},{},{},{},{},{},{},{} \
         FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.id",
        expr(schema, "urls", "title", "u"),
        expr(schema, "urls", "visit_count", "u"),
        expr(schema, "urls", "typed_count", "u"),
        expr(schema, "urls", "hidden", "u"),
        expr(schema, "urls", "last_visit_time", "u"),
        expr(schema, "visits", "from_visit", "v"),
        expr(schema, "visits", "transition", "v"),
        expr(schema, "visits", "segment_id", "v"),
        expr(schema, "visits", "visit_duration", "v"),
        expr(schema, "visits", "opener_visit", "v"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let visit_id: i64 = row.get(0)?;
        let url_id: i64 = row.get(1)?;
        let url: String = row.get(2)?;
        let title: Option<String> = row.get(3)?;
        let visit_count: Option<i64> = row.get(4)?;
        let raw_time: i64 = row.get(5)?;
        let typed_count: Option<i64> = row.get(6)?;
        let hidden: Option<i64> = row.get(7)?;
        let raw_last_visit: Option<i64> = row.get(8)?;
        let from_visit: Option<i64> = row.get(9)?;
        let transition: Option<i64> = row.get(10)?;
        let segment_id: Option<i64> = row.get(11)?;
        let visit_duration: Option<i64> = row.get(12)?;
        let opener_visit: Option<i64> = row.get(13)?;

        let mut attributes = context.clone();
        attributes.insert("url".into(), Value::String(url));
        insert_string(&mut attributes, "title", title);
        attributes.insert("visit_id".into(), visit_id.into());
        attributes.insert("url_id".into(), url_id.into());
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "visit",
            Some(raw_time),
            "visits.visit_time",
            Encoding::WebkitMicroseconds,
            Some("raw_visit_time"),
        );
        insert_i64(&mut attributes, "visit_count", visit_count);
        insert_i64(&mut attributes, "typed_count", typed_count);
        insert_i64(&mut attributes, "hidden", hidden);
        if let Some(value) = add_i64_timestamp(
            &mut attributes,
            "last_visit",
            raw_last_visit,
            "urls.last_visit_time",
            Encoding::WebkitMicroseconds,
            Some("raw_last_visit_time"),
        ) {
            attributes.insert("last_visit_time".into(), Value::String(value));
        }
        insert_i64(&mut attributes, "from_visit", from_visit);
        insert_i64(&mut attributes, "transition", transition);
        insert_i64(&mut attributes, "segment_id", segment_id);
        insert_i64(
            &mut attributes,
            "visit_duration_microseconds",
            visit_duration,
        );
        insert_i64(&mut attributes, "opener_visit", opener_visit);

        emit_artifact(
            Artifact {
                artifact_type: "web.history".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some("visits"),
                    Some(visit_id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: "private".into(),
            },
            "visits",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium visits", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_url_summaries(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let sql = format!(
        "SELECT id,url,{},{},{},{},{} FROM urls ORDER BY id",
        expr(schema, "urls", "title", ""),
        expr(schema, "urls", "visit_count", ""),
        expr(schema, "urls", "typed_count", ""),
        expr(schema, "urls", "last_visit_time", ""),
        expr(schema, "urls", "hidden", ""),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let raw_time: Option<i64> = row.get(5)?;
        let mut attributes = context.clone();
        attributes.insert("url_id".into(), id.into());
        attributes.insert("url".into(), Value::String(row.get(1)?));
        insert_string(&mut attributes, "title", row.get(2)?);
        insert_i64(&mut attributes, "visit_count", row.get(3)?);
        insert_i64(&mut attributes, "typed_count", row.get(4)?);
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "last_visit",
            raw_time,
            "urls.last_visit_time",
            Encoding::WebkitMicroseconds,
            Some("raw_last_visit_time"),
        );
        insert_i64(&mut attributes, "hidden", row.get(6)?);
        attributes.insert("record_kind".into(), Value::String("url_summary".into()));
        emit_artifact(
            Artifact {
                artifact_type: "web.history".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: provenance(input, Some("urls"), Some(id.into()), schema_version, None),
                sensitivity: "private".into(),
            },
            "urls",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium URL summaries", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_search_terms(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    warn_missing_optional(
        schema,
        "keyword_search_terms",
        &["normalized_term", "keyword_id"],
        stats,
        sink,
    )?;
    let row_id = if column(schema, "keyword_search_terms", "id") {
        "k.id"
    } else {
        "k.rowid"
    };
    let time_expr = if has_columns(schema, "visits", &["url", "visit_time"]) {
        "(SELECT MAX(v.visit_time) FROM visits v WHERE v.url=k.url_id)"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT {row_id},k.url_id,k.term,{},u.url,{time_expr} \
         FROM keyword_search_terms k JOIN urls u ON u.id=k.url_id ORDER BY {row_id}",
        expr(schema, "keyword_search_terms", "normalized_term", "k")
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let raw_time: Option<i64> = row.get(5)?;
        let mut attributes = context.clone();
        attributes.insert("url_id".into(), row.get::<_, i64>(1)?.into());
        attributes.insert("term".into(), Value::String(row.get(2)?));
        insert_string(&mut attributes, "normalized_term", row.get(3)?);
        attributes.insert("url".into(), Value::String(row.get(4)?));
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "visit",
            raw_time,
            "visits.visit_time (MAX for keyword_search_terms.url_id)",
            Encoding::WebkitMicroseconds,
            Some("raw_visit_time"),
        );
        emit_artifact(
            Artifact {
                artifact_type: "web.search".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some("keyword_search_terms"),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: "private".into(),
            },
            "keyword_search_terms",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium search terms", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_downloads(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let fields = [
        "guid",
        "current_path",
        "target_path",
        "start_time",
        "end_time",
        "received_bytes",
        "total_bytes",
        "state",
        "danger_type",
        "interrupt_reason",
        "opened",
        "last_access_time",
        "referrer",
        "site_url",
        "tab_url",
        "tab_referrer_url",
        "mime_type",
        "original_mime_type",
        "by_ext_id",
        "by_ext_name",
        "etag",
        "last_modified",
    ];
    warn_missing_optional(schema, "downloads", &fields, stats, sink)?;
    let expressions = fields
        .iter()
        .map(|field| expr(schema, "downloads", field, "d"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT d.id,{expressions} FROM downloads d ORDER BY d.id");
    let chains_available = has_columns(
        schema,
        "downloads_url_chains",
        &["id", "chain_index", "url"],
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let raw_start: Option<i64> = row.get(4)?;
        let raw_end: Option<i64> = row.get(5)?;
        let raw_access: Option<i64> = row.get(12)?;
        let mut attributes = context.clone();
        attributes.insert("download_id".into(), id.into());
        insert_string(&mut attributes, "guid", row.get(1)?);
        insert_string(&mut attributes, "current_path", row.get(2)?);
        insert_string(&mut attributes, "target_path", row.get(3)?);
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "start",
            raw_start,
            "downloads.start_time",
            Encoding::WebkitMicroseconds,
            Some("raw_start_time"),
        );
        let normalized_end = add_i64_timestamp(
            &mut attributes,
            "end",
            raw_end,
            "downloads.end_time",
            Encoding::WebkitMicroseconds,
            Some("raw_end_time"),
        );
        insert_i64(&mut attributes, "received_bytes", row.get(6)?);
        insert_i64(&mut attributes, "total_bytes", row.get(7)?);
        insert_i64(&mut attributes, "state", row.get(8)?);
        insert_i64(&mut attributes, "danger_type", row.get(9)?);
        insert_i64(&mut attributes, "interrupt_reason", row.get(10)?);
        insert_i64(&mut attributes, "opened", row.get(11)?);
        let normalized_access = add_i64_timestamp(
            &mut attributes,
            "last_access",
            raw_access,
            "downloads.last_access_time",
            Encoding::WebkitMicroseconds,
            Some("raw_last_access_time"),
        );
        insert_string(&mut attributes, "referrer", row.get(13)?);
        insert_string(&mut attributes, "site_url", row.get(14)?);
        insert_string(&mut attributes, "tab_url", row.get(15)?);
        insert_string(&mut attributes, "tab_referrer_url", row.get(16)?);
        insert_string(&mut attributes, "mime_type", row.get(17)?);
        insert_string(&mut attributes, "original_mime_type", row.get(18)?);
        insert_string(&mut attributes, "by_extension_id", row.get(19)?);
        insert_string(&mut attributes, "by_extension_name", row.get(20)?);
        insert_string(&mut attributes, "etag", row.get(21)?);
        let last_modified: Option<String> = row.get(22)?;
        insert_string(&mut attributes, "last_modified", last_modified.clone());
        if let Some(raw) = last_modified {
            add_timestamp(
                &mut attributes,
                "last_modified_header",
                raw,
                "downloads.last_modified",
                Encoding::Unknown,
                None,
            );
        }
        if let Some(value) = normalized_end {
            attributes.insert("end_time".into(), Value::String(value));
        }
        if let Some(value) = normalized_access {
            attributes.insert("last_access_time".into(), Value::String(value));
        }
        if chains_available {
            let chain = download_chain(connection, id, cancelled)?;
            attributes.insert(
                "url_chain".into(),
                Value::Array(
                    chain
                        .iter()
                        .filter_map(|entry| entry.get("url").cloned())
                        .collect(),
                ),
            );
            attributes.insert("url_chain_entries".into(), Value::Array(chain));
        }
        emit_artifact(
            Artifact {
                artifact_type: "web.download".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some("downloads"),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: "private".into(),
            },
            "downloads",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium downloads", sink)?;
    }
    Ok(())
}

fn download_chain(
    connection: &Connection,
    id: i64,
    cancelled: &AtomicBool,
) -> Result<Vec<Value>, PluginError> {
    let mut statement = connection.prepare(
        "SELECT rowid,chain_index,url FROM downloads_url_chains WHERE id=? ORDER BY chain_index,rowid",
    )?;
    let mut rows = statement.query(params![id])?;
    let mut chain = Vec::new();
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        chain.push(serde_json::json!({
            "rowid": row.get::<_, i64>(0)?,
            "chain_index": row.get::<_, i64>(1)?,
            "url": row.get::<_, String>(2)?,
        }));
    }
    Ok(chain)
}

fn discover_schema(connection: &Connection) -> rusqlite::Result<Schema> {
    let mut schema = Schema::new();
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for table in tables {
        if !table
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            continue;
        }
        let sql = format!("PRAGMA table_info(\"{table}\")");
        let mut columns_statement = connection.prepare(&sql)?;
        let columns = columns_statement
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        schema.insert(table, columns);
    }
    Ok(schema)
}

fn chromium_schema_version(connection: &Connection) -> Option<i64> {
    connection
        .query_row("SELECT value FROM meta WHERE key='version'", [], |row| {
            let value: rusqlite::types::Value = row.get(0)?;
            Ok(match value {
                rusqlite::types::Value::Integer(value) => Some(value),
                rusqlite::types::Value::Text(value) => value.parse().ok(),
                _ => None,
            })
        })
        .optional()
        .ok()
        .flatten()
        .flatten()
        .or_else(|| {
            connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .ok()
        })
}

fn column(schema: &Schema, table: &str, column: &str) -> bool {
    schema
        .get(table)
        .is_some_and(|columns| columns.contains(column))
}

fn has_columns(schema: &Schema, table: &str, columns: &[&str]) -> bool {
    columns.iter().all(|name| column(schema, table, name))
}

fn expr(schema: &Schema, table: &str, name: &str, alias: &str) -> String {
    if column(schema, table, name) {
        if alias.is_empty() {
            format!("\"{name}\"")
        } else {
            format!("{alias}.\"{name}\"")
        }
    } else {
        "NULL".into()
    }
}

fn warn_missing_optional(
    schema: &Schema,
    table: &str,
    fields: &[&str],
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let missing = fields
        .iter()
        .filter(|field| !column(schema, table, field))
        .copied()
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        emit_warning(
            "PARTIAL_SCHEMA",
            format!("{table} omitted optional columns: {}", missing.join(", ")),
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn insert_string(attributes: &mut Map<String, Value>, name: &str, value: Option<String>) {
    if let Some(value) = value {
        attributes.insert(name.to_owned(), Value::String(value));
    }
}

fn insert_i64(attributes: &mut Map<String, Value>, name: &str, value: Option<i64>) {
    if let Some(value) = value {
        attributes.insert(name.to_owned(), value.into());
    }
}

#[allow(dead_code)]
fn _merge_context(attributes: &mut Map<String, Value>, context: &Map<String, Value>) {
    extend_attributes(attributes, context);
}
