use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Map, Value, json};

use crate::{
    context::{browser_context, extend_attributes, metadata_string, source_name},
    decode::{
        bounded_string, firefox_scope_host, infer_file_origin, insert_firefox_lsng_value,
        insert_value, origin_host,
    },
    leveldb::snappy_decompress,
    model::{
        Artifact, InputMessage, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, Provenance,
    },
    parser::{ArtifactSink, emit_artifact, emit_warning, maybe_progress},
};

const READ_ONLY: OpenFlags = OpenFlags::SQLITE_OPEN_READ_ONLY
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX)
    .union(OpenFlags::SQLITE_OPEN_URI);
const MAX_KEY_CHARS: usize = 4096;
const MAX_ORIGIN_CHARS: usize = 4096;

pub(crate) fn parse_sqlite(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = input.staged_path.metadata()?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular SQLite file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let connection = Connection::open_with_flags(&input.staged_path, READ_ONLY)
        .map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    connection.busy_timeout(Duration::from_secs(3))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let schema = discover_schema(&connection)?;
    let schema_version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .unwrap_or_default();
    let context = browser_context(input);
    let mut stats = ParseStats {
        inputs: 1,
        ..ParseStats::default()
    };
    warn_missing_companions(input, &mut stats, sink)?;

    if let Some(table) = find_table(&schema, "webappsstore2") {
        parse_firefox_legacy(
            &connection,
            &schema,
            table,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            &mut stats,
            sink,
        )?;
    } else if let (Some(data_table), Some(database_table)) =
        (find_table(&schema, "data"), find_table(&schema, "database"))
    {
        if !is_firefox_modern_storage_path(input) {
            return Err(PluginError::UnsupportedInput(
                "data.sqlite is accepted only from a Firefox storage/.../ls path or with explicit browser_family=firefox metadata".into(),
            ));
        }
        parse_firefox_modern(
            &connection,
            &schema,
            data_table,
            database_table,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            &mut stats,
            sink,
        )?;
    } else if let Some(table) = ["ItemTable", "Records", "items"]
        .into_iter()
        .find_map(|candidate| find_table(&schema, candidate))
    {
        parse_webkit_sqlite(
            &connection,
            &schema,
            table,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            &mut stats,
            sink,
        )?;
    } else {
        return Err(PluginError::UnsupportedInput(format!(
            "{} contained no supported Web Storage schema",
            source_name(input)
        )));
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_firefox_legacy(
    connection: &Connection,
    schema: &Schema,
    table: &str,
    schema_version: i64,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let columns = schema.get(table).expect("table came from schema");
    for required in ["scope", "key", "value"] {
        if find_column(columns, required).is_none() {
            emit_warning(
                "PARTIAL_SCHEMA",
                format!("{table} lacked required column {required}; storage was skipped"),
                stats,
                sink,
            )?;
            return Ok(());
        }
    }
    let scope = quote(find_column(columns, "scope").unwrap());
    let key = quote(find_column(columns, "key").unwrap());
    let value = quote(find_column(columns, "value").unwrap());
    let secure = optional_column_expr(columns, "secure");
    let owner = find_column(columns, "owner")
        .map(|column| {
            format!(
                "substr(CAST({} AS TEXT),1,{MAX_ORIGIN_CHARS})",
                quote(column)
            )
        })
        .unwrap_or_else(|| "NULL".into());
    let total = table_count(connection, table)?;
    let sql = format!(
        "SELECT rowid,substr(CAST({scope} AS TEXT),1,{MAX_ORIGIN_CHARS}),\
         substr(CAST({key} AS TEXT),1,{MAX_KEY_CHARS}),length(CAST({key} AS TEXT)),\
         length(CAST({value} AS BLOB)),substr(CAST({value} AS BLOB),1,?),{secure},{owner} \
         FROM {} ORDER BY rowid",
        quote(table)
    );
    let max_compressed_read = config
        .max_value_bytes
        .max(1024 * 1024)
        .min(16 * 1024 * 1024);
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query(params![max_compressed_read as i64])?;
    let selected = existing_columns(columns, &["scope", "key", "value", "secure", "owner"]);
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid: i64 = row.get(0)?;
        let scope: String = row.get(1)?;
        let key: String = row.get(2)?;
        let key_chars: Option<i64> = row.get(3)?;
        let value_bytes = nonnegative_usize(row.get::<_, Option<i64>>(4)?);
        let value: Option<Vec<u8>> = row.get(5)?;
        let secure: Option<i64> = row.get(6)?;
        let owner: Option<String> = row.get(7)?;
        let mut attributes = Map::new();
        attributes.insert("record_kind".into(), Value::String("local_storage".into()));
        attributes.insert("storage_type".into(), Value::String("local_storage".into()));
        attributes.insert("scope".into(), Value::String(scope.clone()));
        let host = firefox_scope_host(&scope);
        attributes.insert("host".into(), Value::String(host.clone()));
        attributes.insert(
            "origin".into(),
            Value::String(format!("firefox-scope:{scope}")),
        );
        insert_key(&mut attributes, key, key_chars);
        if let Some(value) = value {
            let key_value = attributes["key"].as_str().unwrap_or_default().to_owned();
            insert_value(
                &mut attributes,
                &key_value,
                &value,
                value_bytes,
                value.len() < value_bytes,
                config,
                false,
            );
        }
        if let Some(secure) = secure {
            attributes.insert("secure".into(), Value::Bool(secure != 0));
        }
        if let Some(owner) = owner {
            let (owner, truncated) = bounded_string(&owner, MAX_ORIGIN_CHARS);
            attributes.insert("owner".into(), Value::String(owner));
            if truncated {
                attributes.insert("owner_truncated".into(), Value::Bool(true));
            }
        }
        extend_attributes(&mut attributes, context);
        emit_artifact(
            Artifact {
                artifact_type: "web.storage".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: sqlite_provenance(
                    input,
                    table,
                    rowid,
                    schema_version,
                    selected.clone(),
                ),
                sensitivity: "sensitive".into(),
            },
            table,
            config,
            stats,
            sink,
        )?;
        stats.records_scanned += 1;
        maybe_progress(stats, config, "Parsing Firefox local storage", sink)?;
    }
    sink.progress(stats.artifacts, Some(total), "Parsed Firefox local storage")?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_firefox_modern(
    connection: &Connection,
    schema: &Schema,
    data_table: &str,
    database_table: &str,
    schema_version: i64,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let data_columns = schema.get(data_table).expect("table came from schema");
    let database_columns = schema.get(database_table).expect("table came from schema");
    for required in ["key", "value"] {
        if find_column(data_columns, required).is_none() {
            emit_warning(
                "PARTIAL_SCHEMA",
                format!("{data_table} lacked required column {required}; storage was skipped"),
                stats,
                sink,
            )?;
            return Ok(());
        }
    }
    let origin = if let Some(column) = find_column(database_columns, "origin") {
        let sql = format!(
            "SELECT substr(CAST({} AS TEXT),1,{MAX_ORIGIN_CHARS}) FROM {} LIMIT 1",
            quote(column),
            quote(database_table)
        );
        connection
            .query_row(&sql, [], |row| row.get::<_, String>(0))
            .optional()?
    } else {
        None
    };
    let key = quote(find_column(data_columns, "key").unwrap());
    let value = quote(find_column(data_columns, "value").unwrap());
    let utf16_length = optional_column_expr(data_columns, "utf16_length");
    let conversion_type = optional_column_expr(data_columns, "conversion_type");
    let compression_type = optional_column_expr(data_columns, "compression_type");
    let last_access_time = optional_column_expr(data_columns, "last_access_time");
    let total = table_count(connection, data_table)?;
    let sql = format!(
        "SELECT rowid,substr(CAST({key} AS TEXT),1,{MAX_KEY_CHARS}),length(CAST({key} AS TEXT)),\
         length(CAST({value} AS BLOB)),substr(CAST({value} AS BLOB),1,?),\
         {utf16_length},{conversion_type},{compression_type},{last_access_time} \
         FROM {} ORDER BY rowid",
        quote(data_table)
    );
    let max_compressed_read = config
        .max_value_bytes
        .max(1024 * 1024)
        .min(16 * 1024 * 1024);
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query(params![max_compressed_read as i64])?;
    let mut selected = existing_columns(
        data_columns,
        &[
            "key",
            "value",
            "utf16_length",
            "conversion_type",
            "compression_type",
            "last_access_time",
        ],
    );
    selected.extend(
        existing_columns(database_columns, &["origin"])
            .into_iter()
            .map(|column| format!("{database_table}.{column}")),
    );
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid: i64 = row.get(0)?;
        let key: String = row.get(1)?;
        let key_chars: Option<i64> = row.get(2)?;
        let value_bytes = nonnegative_usize(row.get::<_, Option<i64>>(3)?);
        let value: Option<Vec<u8>> = row.get(4)?;
        let utf16_length: Option<i64> = row.get(5)?;
        let conversion_type: Option<i64> = row.get(6)?;
        let compression_type: Option<i64> = row.get(7)?;
        let raw_last_access: Option<i64> = row.get(8)?;
        let mut attributes = Map::new();
        attributes.insert("record_kind".into(), Value::String("local_storage".into()));
        attributes.insert("storage_type".into(), Value::String("local_storage".into()));
        if let Some(origin) = origin.as_deref() {
            attributes.insert("origin".into(), Value::String(origin.to_owned()));
            if let Some(host) = origin_host(origin) {
                attributes.insert("host".into(), Value::String(host));
            }
        }
        insert_key(&mut attributes, key, key_chars);
        let key_value = attributes["key"].as_str().unwrap_or_default().to_owned();
        match compression_type.unwrap_or_default() {
            0 => {
                if let Some(value) = value {
                    let take = value.len().min(config.max_value_bytes);
                    insert_firefox_lsng_value(
                        &mut attributes,
                        &key_value,
                        &value[..take],
                        value_bytes,
                        take < value_bytes,
                        conversion_type,
                        config,
                    );
                }
            }
            1 => {
                attributes.insert("value_compressed".into(), Value::Bool(true));
                attributes.insert("compression".into(), Value::String("snappy".into()));
                attributes.insert("compressed_bytes".into(), Value::from(value_bytes as u64));
                if let Some(raw) = value {
                    if raw.len() == value_bytes {
                        match snappy_decompress(&raw, max_compressed_read) {
                            Ok(decompressed) => {
                                let total_decompressed = decompressed.len();
                                let take = total_decompressed.min(config.max_value_bytes);
                                insert_firefox_lsng_value(
                                    &mut attributes,
                                    &key_value,
                                    &decompressed[..take],
                                    total_decompressed,
                                    take < total_decompressed,
                                    conversion_type,
                                    config,
                                );
                            }
                            Err(error) => {
                                attributes
                                    .insert("value_bytes".into(), Value::from(value_bytes as u64));
                                attributes.insert("value_opaque".into(), Value::Bool(true));
                                emit_warning(
                                    "MALFORMED_SNAPPY_VALUE",
                                    format!(
                                        "Firefox LSNG row {rowid} had invalid Snappy payload: {error}"
                                    ),
                                    stats,
                                    sink,
                                )?;
                            }
                        }
                    } else {
                        attributes.insert("value_bytes".into(), Value::from(value_bytes as u64));
                        attributes.insert("value_opaque".into(), Value::Bool(true));
                        attributes.insert("value_truncated".into(), Value::Bool(true));
                    }
                }
            }
            _ => {
                attributes.insert("value_compressed".into(), Value::Bool(true));
                attributes.insert("value_bytes".into(), Value::from(value_bytes as u64));
                attributes.insert("value_opaque".into(), Value::Bool(true));
            }
        }
        insert_i64(&mut attributes, "utf16_length", utf16_length);
        insert_i64(&mut attributes, "conversion_type", conversion_type);
        insert_i64(&mut attributes, "compression_type", compression_type);
        insert_i64(&mut attributes, "raw_last_access_time", raw_last_access);
        let timestamp = raw_last_access.and_then(micros_to_utc);
        if let Some(timestamp) = timestamp.as_ref() {
            attributes.insert("last_accessed_at".into(), Value::String(timestamp.clone()));
        }
        extend_attributes(&mut attributes, context);
        emit_artifact(
            Artifact {
                artifact_type: "web.storage".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: sqlite_provenance(
                    input,
                    &format!("{database_table}+{data_table}"),
                    rowid,
                    schema_version,
                    selected.clone(),
                ),
                sensitivity: "sensitive".into(),
            },
            data_table,
            config,
            stats,
            sink,
        )?;
        stats.records_scanned += 1;
        maybe_progress(stats, config, "Parsing modern Firefox local storage", sink)?;
    }
    sink.progress(
        stats.artifacts,
        Some(total),
        "Parsed modern Firefox local storage",
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_webkit_sqlite(
    connection: &Connection,
    schema: &Schema,
    table: &str,
    schema_version: i64,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let columns = schema.get(table).expect("table came from schema");
    for required in ["key", "value"] {
        if find_column(columns, required).is_none() {
            emit_warning(
                "PARTIAL_SCHEMA",
                format!("{table} lacked required column {required}; storage was skipped"),
                stats,
                sink,
            )?;
            return Ok(());
        }
    }
    let key = quote(find_column(columns, "key").unwrap());
    let value = quote(find_column(columns, "value").unwrap());
    let origin_column = ["origin", "security_origin", "url"]
        .into_iter()
        .find_map(|candidate| find_column(columns, candidate));
    let origin_expr = origin_column
        .map(|column| {
            format!(
                "substr(CAST({} AS TEXT),1,{MAX_ORIGIN_CHARS})",
                quote(column)
            )
        })
        .unwrap_or_else(|| "NULL".into());
    let total = table_count(connection, table)?;
    let sql = format!(
        "SELECT rowid,substr(CAST({key} AS TEXT),1,{MAX_KEY_CHARS}),length(CAST({key} AS TEXT)),\
         length(CAST({value} AS BLOB)),substr(CAST({value} AS BLOB),1,?),{origin_expr} \
         FROM {} ORDER BY rowid",
        quote(table)
    );
    let fallback_origin = metadata_string(&input.metadata, &["origin", "security_origin"])
        .or_else(|| infer_file_origin(&source_name(input)));
    let max_compressed_read = config
        .max_value_bytes
        .max(1024 * 1024)
        .min(16 * 1024 * 1024);
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query(params![max_compressed_read as i64])?;
    let selected = existing_columns(
        columns,
        &["key", "value", "origin", "security_origin", "url"],
    );
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid: i64 = row.get(0)?;
        let key: String = row.get(1)?;
        let key_chars: Option<i64> = row.get(2)?;
        let value_bytes = nonnegative_usize(row.get::<_, Option<i64>>(3)?);
        let value: Option<Vec<u8>> = row.get(4)?;
        let row_origin: Option<String> = row.get(5)?;
        let origin = row_origin.as_deref().or(fallback_origin.as_deref());
        let family = context
            .get("browser_family")
            .and_then(Value::as_str)
            .unwrap_or("chromium");
        let mut attributes = Map::new();
        attributes.insert("record_kind".into(), Value::String("local_storage".into()));
        attributes.insert("storage_type".into(), Value::String("local_storage".into()));
        attributes.insert(
            "storage_engine".into(),
            Value::String("webkit_sqlite".into()),
        );
        if let Some(origin) = origin {
            attributes.insert("origin".into(), Value::String(origin.to_owned()));
            if let Some(host) = origin_host(origin) {
                attributes.insert("host".into(), Value::String(host));
            }
        }
        insert_key(&mut attributes, key, key_chars);
        if let Some(value) = value {
            let key_value = attributes["key"].as_str().unwrap_or_default().to_owned();
            insert_value(
                &mut attributes,
                &key_value,
                &value,
                value_bytes,
                value.len() < value_bytes,
                config,
                family == "chromium",
            );
        }
        extend_attributes(&mut attributes, context);
        emit_artifact(
            Artifact {
                artifact_type: "web.storage".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: sqlite_provenance(
                    input,
                    table,
                    rowid,
                    schema_version,
                    selected.clone(),
                ),
                sensitivity: "sensitive".into(),
            },
            table,
            config,
            stats,
            sink,
        )?;
        stats.records_scanned += 1;
        maybe_progress(stats, config, "Parsing WebKit local storage", sink)?;
    }
    sink.progress(stats.artifacts, Some(total), "Parsed WebKit local storage")?;
    Ok(())
}

type Schema = HashMap<String, Vec<String>>;

fn discover_schema(connection: &Connection) -> Result<Schema, PluginError> {
    let mut schema = Schema::new();
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for table in tables.into_iter().take(128) {
        if !safe_identifier(&table) {
            continue;
        }
        let sql = format!("PRAGMA table_info({})", quote(&table));
        let mut columns_statement = connection.prepare(&sql)?;
        let columns = columns_statement
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        schema.insert(table, columns.into_iter().take(256).collect());
    }
    Ok(schema)
}

fn find_table<'a>(schema: &'a Schema, expected: &str) -> Option<&'a str> {
    schema
        .keys()
        .find(|table| table.eq_ignore_ascii_case(expected))
        .map(String::as_str)
}

fn find_column<'a>(columns: &'a [String], expected: &str) -> Option<&'a str> {
    columns
        .iter()
        .find(|column| column.eq_ignore_ascii_case(expected))
        .map(String::as_str)
}

fn optional_column_expr(columns: &[String], expected: &str) -> String {
    find_column(columns, expected)
        .map(quote)
        .unwrap_or_else(|| "NULL".into())
}

fn existing_columns(columns: &[String], expected: &[&str]) -> Vec<String> {
    expected
        .iter()
        .filter_map(|name| find_column(columns, name).map(ToOwned::to_owned))
        .collect()
}

fn table_count(connection: &Connection, table: &str) -> Result<u64, PluginError> {
    let sql = format!("SELECT COUNT(*) FROM {}", quote(table));
    let count = connection.query_row(&sql, [], |row| row.get::<_, i64>(0))?;
    Ok(count.max(0) as u64)
}

fn quote(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn safe_identifier(identifier: &str) -> bool {
    !identifier.is_empty()
        && identifier
            .chars()
            .all(|character| character.is_alphanumeric() || character == '_')
}

fn insert_key(attributes: &mut Map<String, Value>, key: String, key_chars: Option<i64>) {
    let (key, truncated) = bounded_string(&key, MAX_KEY_CHARS);
    attributes.insert("name".into(), Value::String(key.clone()));
    attributes.insert("key".into(), Value::String(key));
    if truncated || key_chars.is_some_and(|length| length as usize > MAX_KEY_CHARS) {
        attributes.insert("key_truncated".into(), Value::Bool(true));
    }
}

fn insert_i64(attributes: &mut Map<String, Value>, key: &str, value: Option<i64>) {
    if let Some(value) = value {
        attributes.insert(key.into(), json!(value));
    }
}

fn nonnegative_usize(value: Option<i64>) -> usize {
    value.unwrap_or_default().max(0) as usize
}

fn is_firefox_modern_storage_path(input: &InputMessage) -> bool {
    let explicit = metadata_string(&input.metadata, &["browser_family", "browserFamily"])
        .is_some_and(|family| family.eq_ignore_ascii_case("firefox"));
    let path = source_name(input).replace('\\', "/").to_ascii_lowercase();
    explicit || (path.contains("/storage/") && path.contains("/ls/"))
}

fn sqlite_provenance(
    input: &InputMessage,
    table: &str,
    rowid: i64,
    schema_version: i64,
    columns: Vec<String>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        table: Some(table.to_owned()),
        rowid: Some(json!(rowid)),
        schema_version: Some(schema_version),
        columns,
        container: Some("sqlite".into()),
        byte_offset: None,
        entry_index: None,
        sequence: None,
        leveldb_key_hex: None,
        parser: "org.martyrdom.browser.storage".into(),
        parser_version: PLUGIN_VERSION.into(),
    }
}

fn warn_missing_companions(
    input: &InputMessage,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let missing = input
        .companions
        .iter()
        .filter(|path| !path.exists())
        .count();
    if missing > 0 {
        emit_warning(
            "MISSING_COMPANION",
            format!("{missing} declared SQLite WAL/SHM companion files were unavailable"),
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn micros_to_utc(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }
    let seconds = raw.div_euclid(1_000_000);
    let micros = raw.rem_euclid(1_000_000) as u32;
    DateTime::<Utc>::from_timestamp(seconds, micros * 1_000)
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
