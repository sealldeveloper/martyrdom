use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{Map, Value};

use crate::{ArtifactSink, InputMessage, ParseStats, PluginError, parser::emit_warning};

const READ_ONLY: OpenFlags = OpenFlags::SQLITE_OPEN_READ_ONLY
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX)
    .union(OpenFlags::SQLITE_OPEN_URI);

pub(crate) type Schema = HashMap<String, HashSet<String>>;

pub(crate) fn open(input: &InputMessage) -> Result<(Connection, Schema, Option<i64>), PluginError> {
    let connection = Connection::open_with_flags(&input.staged_path, READ_ONLY)
        .map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let schema = discover_schema(&connection)
        .map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    let version = chromium_schema_version(&connection);
    Ok((connection, schema, version))
}

pub(crate) fn column(schema: &Schema, table: &str, name: &str) -> bool {
    schema
        .get(table)
        .is_some_and(|columns| columns.contains(name))
}

pub(crate) fn has_columns(schema: &Schema, table: &str, columns: &[&str]) -> bool {
    columns.iter().all(|name| column(schema, table, name))
}

pub(crate) fn expr(schema: &Schema, table: &str, name: &str, alias: &str) -> String {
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

pub(crate) fn blob_presence_expr(
    schema: &Schema,
    table: &str,
    column_name: &str,
    alias: &str,
) -> (String, String) {
    if column(schema, table, column_name) {
        (
            format!(
                "CASE WHEN {alias}.\"{column_name}\" IS NOT NULL AND length({alias}.\"{column_name}\")>0 THEN 1 ELSE 0 END"
            ),
            format!("length({alias}.\"{column_name}\")"),
        )
    } else {
        ("NULL".into(), "NULL".into())
    }
}

pub(crate) fn warn_missing_optional(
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

pub(crate) fn warn_missing_companions(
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

pub(crate) fn insert_string(
    attributes: &mut Map<String, Value>,
    name: &str,
    value: Option<String>,
) {
    if let Some(value) = value {
        attributes.insert(name.to_owned(), Value::String(value));
    }
}

pub(crate) fn insert_i64(attributes: &mut Map<String, Value>, name: &str, value: Option<i64>) {
    if let Some(value) = value {
        attributes.insert(name.to_owned(), value.into());
    }
}

pub(crate) fn insert_bool_i64(attributes: &mut Map<String, Value>, name: &str, value: Option<i64>) {
    if let Some(value) = value {
        attributes.insert(name.to_owned(), Value::Bool(value != 0));
    }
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
        .filter(|version| *version > 0)
        .or_else(|| {
            connection
                .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .ok()
                .filter(|version| *version > 0)
        })
}
