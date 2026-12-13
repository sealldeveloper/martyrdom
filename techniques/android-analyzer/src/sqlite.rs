use std::{collections::BTreeMap, time::Duration};

use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::Value;

use crate::{InputMessage, PluginError};

const READ_ONLY: OpenFlags = OpenFlags::SQLITE_OPEN_READ_ONLY
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX)
    .union(OpenFlags::SQLITE_OPEN_URI);

#[derive(Debug, Clone)]
pub struct TableSchema {
    pub name: String,
    pub columns: BTreeMap<String, String>,
}

pub type Schema = BTreeMap<String, TableSchema>;

pub fn open(input: &InputMessage) -> Result<(Connection, Schema, Option<i64>), PluginError> {
    let connection = Connection::open_with_flags(&input.staged_path, READ_ONLY)
        .map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let schema =
        discover(&connection).map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    let version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .ok();
    Ok((connection, schema, version))
}

pub fn table<'a>(schema: &'a Schema, candidates: &[&str]) -> Option<&'a TableSchema> {
    candidates
        .iter()
        .find_map(|name| schema.get(&name.to_ascii_lowercase()))
}

pub fn column<'a>(table: &'a TableSchema, candidates: &[&str]) -> Option<&'a str> {
    candidates.iter().find_map(|name| {
        table
            .columns
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    })
}

pub fn q(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

pub fn expr(table: &TableSchema, candidates: &[&str], alias: &str) -> String {
    column(table, candidates)
        .map(q)
        .unwrap_or_else(|| format!("NULL AS {}", q(alias)))
}

pub fn value(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<Value>> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(value) => Some(value.into()),
        ValueRef::Real(value) => serde_json::Number::from_f64(value).map(Value::Number),
        ValueRef::Text(value) => Some(Value::String(String::from_utf8_lossy(value).into_owned())),
        ValueRef::Blob(value) => Some(serde_json::json!({
            "blob_omitted": true,
            "length": value.len()
        })),
    })
}

pub fn string(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<String>> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(value) => Some(value.to_string()),
        ValueRef::Real(value) => Some(value.to_string()),
        ValueRef::Text(value) => Some(String::from_utf8_lossy(value).into_owned()),
        ValueRef::Blob(_) => None,
    })
}

pub fn integer(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<i64>> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(value) => Some(value),
        ValueRef::Real(value) => Some(value as i64),
        ValueRef::Text(value) => String::from_utf8_lossy(value).trim().parse().ok(),
        ValueRef::Blob(_) => None,
    })
}

pub fn real(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<f64>> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(value) => Some(value as f64),
        ValueRef::Real(value) => Some(value),
        ValueRef::Text(value) => String::from_utf8_lossy(value).trim().parse().ok(),
        ValueRef::Blob(_) => None,
    })
}

fn discover(connection: &Connection) -> rusqlite::Result<Schema> {
    let mut result = Schema::new();
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let names = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for name in names {
        if !safe_identifier(&name) {
            continue;
        }
        let mut columns = BTreeMap::new();
        let mut info = connection.prepare(&format!("PRAGMA table_info({})", q(&name)))?;
        for column_name in info
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?
        {
            if safe_identifier(&column_name) {
                columns.insert(column_name.to_ascii_lowercase(), column_name);
            }
        }
        result.insert(name.to_ascii_lowercase(), TableSchema { name, columns });
    }
    Ok(result)
}

fn safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '_' || character == '-'
        })
}
