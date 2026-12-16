use crate::{InputMessage, PluginError};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path, time::Duration};
use tempfile::TempDir;

const READ_ONLY: OpenFlags = OpenFlags::SQLITE_OPEN_READ_ONLY
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX)
    .union(OpenFlags::SQLITE_OPEN_URI);
#[derive(Debug, Clone)]
pub struct TableSchema {
    pub name: String,
    pub columns: BTreeMap<String, String>,
    pub types: BTreeMap<String, String>,
}
pub type Schema = BTreeMap<String, TableSchema>;
pub struct CopiedDatabase {
    pub connection: Connection,
    pub schema: Schema,
    pub version: Option<i64>,
    _temp: TempDir,
}

pub fn open(input: &InputMessage) -> Result<CopiedDatabase, PluginError> {
    let temp = TempDir::new()?;
    let db_name = "evidence.sqlite";
    let target = temp.path().join(db_name);
    fs::copy(&input.staged_path, &target)?;
    for companion in &input.companions {
        let Some(name) = companion.file_name().and_then(|v| v.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let suffix = if lower.ends_with("-wal") || lower.ends_with(".wal") {
            Some("-wal")
        } else if lower.ends_with("-shm") || lower.ends_with(".shm") {
            Some("-shm")
        } else {
            None
        };
        if let Some(suffix) = suffix {
            fs::copy(companion, temp.path().join(format!("{db_name}{suffix}")))?;
        }
    }
    make_read_only(&target)?;
    let uri = format!("file:{}?mode=ro", target.to_string_lossy());
    let connection = Connection::open_with_flags(uri, READ_ONLY)
        .map_err(|e| PluginError::CorruptDatabase(e.to_string()))?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let schema = discover(&connection).map_err(|e| PluginError::CorruptDatabase(e.to_string()))?;
    let version = connection
        .pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
        .ok();
    Ok(CopiedDatabase {
        connection,
        schema,
        version,
        _temp: temp,
    })
}
#[cfg(unix)]
fn make_read_only(path: &Path) -> Result<(), PluginError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o400))?;
    Ok(())
}
#[cfg(not(unix))]
fn make_read_only(path: &Path) -> Result<(), PluginError> {
    let mut p = fs::metadata(path)?.permissions();
    p.set_readonly(true);
    fs::set_permissions(path, p)?;
    Ok(())
}
pub fn table<'a>(schema: &'a Schema, candidates: &[&str]) -> Option<&'a TableSchema> {
    candidates
        .iter()
        .find_map(|n| schema.get(&n.to_ascii_lowercase()))
}
pub fn column<'a>(table: &'a TableSchema, candidates: &[&str]) -> Option<&'a str> {
    candidates.iter().find_map(|n| {
        table
            .columns
            .get(&n.to_ascii_lowercase())
            .map(String::as_str)
    })
}
pub fn q(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}
pub fn value(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<Value>> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(v) => Some(v.into()),
        ValueRef::Real(v) => serde_json::Number::from_f64(v).map(Value::Number),
        ValueRef::Text(v) => Some(Value::String(bounded_text(v))),
        ValueRef::Blob(_) => None,
    })
}
pub fn string(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<String>> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(v) => Some(v.to_string()),
        ValueRef::Real(v) => Some(v.to_string()),
        ValueRef::Text(v) => Some(bounded_text(v)),
        ValueRef::Blob(_) => None,
    })
}
fn bounded_text(value: &[u8]) -> String {
    let text = String::from_utf8_lossy(value);
    if text.len() <= 65_536 {
        return text.into_owned();
    }
    let mut end = 65_536;
    while !text.is_char_boundary(end) {
        end -= 1
    }
    text[..end].to_owned()
}
pub fn integer(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<i64>> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(v) => Some(v),
        ValueRef::Real(v) => Some(v as i64),
        ValueRef::Text(v) => String::from_utf8_lossy(v).trim().parse().ok(),
        ValueRef::Blob(_) => None,
    })
}
fn discover(connection: &Connection) -> rusqlite::Result<Schema> {
    let mut result = Schema::new();
    let mut st=connection.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 4096")?;
    let names = st
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for name in names {
        if !safe(&name) {
            continue;
        }
        let mut columns = BTreeMap::new();
        let mut types = BTreeMap::new();
        let mut info = connection.prepare(&format!("PRAGMA table_info({})", q(&name)))?;
        let rows = info
            .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?
            .take(512)
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (cn, ty) in rows {
            if safe(&cn) {
                types.insert(cn.to_ascii_lowercase(), ty);
                columns.insert(cn.to_ascii_lowercase(), cn);
            }
        }
        result.insert(
            name.to_ascii_lowercase(),
            TableSchema {
                name,
                columns,
                types,
            },
        );
    }
    Ok(result)
}
fn safe(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}
