use crate::{InputMessage, PluginError};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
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
    _temp: Option<TempDir>,
}

pub fn open(input: &InputMessage) -> Result<CopiedDatabase, PluginError> {
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular non-symlink file",
            input.staged_path.display()
        )));
    }
    validate_sqlite_header(&input.staged_path)?;

    let mut companions = Vec::new();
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
            let cmd = fs::symlink_metadata(companion)?;
            if cmd.file_type().is_symlink() || !cmd.is_file() {
                return Err(PluginError::UnsupportedInput(
                    "SQLite companion is not a regular non-symlink file".into(),
                ));
            }
            companions.push((companion.as_path(), suffix));
        }
    }

    let (temp, connection) =
        if companions.is_empty() && !has_adjacent_journal_files(&input.staged_path) {
            if let Some(uri) = sqlite_uri(&input.staged_path, true) {
                let connection = Connection::open_with_flags(&uri, READ_ONLY)
                    .map_err(|e| PluginError::CorruptDatabase(e.to_string()))?;
                (None, connection)
            } else {
                open_via_temp_copy(&input.staged_path, &companions)?
            }
        } else {
            open_via_temp_copy(&input.staged_path, &companions)?
        };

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

fn validate_sqlite_header(path: &Path) -> Result<(), PluginError> {
    let mut file = fs::File::open(path)?;
    let mut header = [0_u8; 16];
    file.read_exact(&mut header)
        .map_err(|_| PluginError::CorruptDatabase("input is shorter than a SQLite header".into()))?;
    if &header != b"SQLite format 3\0" {
        return Err(PluginError::CorruptDatabase(
            "input does not have a SQLite 3 header".into(),
        ));
    }
    Ok(())
}

fn has_adjacent_journal_files(path: &Path) -> bool {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut candidate: OsString = path.as_os_str().to_owned();
        candidate.push(suffix);
        if fs::symlink_metadata(PathBuf::from(candidate)).is_ok() {
            return true;
        }
    }
    false
}

fn open_via_temp_copy(
    staged_path: &Path,
    companions: &[(&Path, &str)],
) -> Result<(Option<TempDir>, Connection), PluginError> {
    let temp = TempDir::new()?;
    let db_name = "evidence.sqlite";
    let target = temp.path().join(db_name);
    fs::copy(staged_path, &target)?;
    for (companion, suffix) in companions {
        fs::copy(companion, temp.path().join(format!("{db_name}{suffix}")))?;
    }
    make_read_only(&target)?;
    let uri = sqlite_uri(&target, false).ok_or_else(|| {
        PluginError::CorruptDatabase("failed to construct SQLite URI for staged copy".into())
    })?;
    let connection = Connection::open_with_flags(&uri, READ_ONLY)
        .map_err(|e| PluginError::CorruptDatabase(e.to_string()))?;
    Ok((Some(temp), connection))
}

fn sqlite_uri(path: &Path, immutable: bool) -> Option<String> {
    let canonical = path.canonicalize().ok()?;
    let text = canonical.to_str()?;
    #[cfg(windows)]
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    let mut uri = String::with_capacity(text.len() + 32);
    uri.push_str("file:");
    #[cfg(windows)]
    if text.as_bytes().get(1) == Some(&b':') {
        uri.push('/');
    }
    for ch in text.chars() {
        match ch {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3F"),
            '#' => uri.push_str("%23"),
            '\\' if cfg!(windows) => uri.push('/'),
            _ => uri.push(ch),
        }
    }
    if immutable {
        uri.push_str("?mode=ro&immutable=1");
    } else {
        uri.push_str("?mode=ro");
    }
    Some(uri)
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
