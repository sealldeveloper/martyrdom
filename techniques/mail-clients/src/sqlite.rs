use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Value, json};

use crate::{InputMessage, ParseConfig, ParseStats, PluginError};

pub struct ReadOnlySqlite {
    _temporary: tempfile::TempDir,
    pub connection: Connection,
}

impl ReadOnlySqlite {
    pub fn open(
        input: &InputMessage,
        config: ParseConfig,
        cancelled: Arc<AtomicBool>,
        stats: &mut ParseStats,
        database_name: &str,
    ) -> Result<Self, PluginError> {
        validate_header(&input.staged_path)?;
        let temporary = tempfile::Builder::new()
            .prefix("postmortem-mail-sqlite-")
            .tempdir()?;
        let target = temporary.path().join(database_name);
        let mut total = copy_bounded(
            &input.staged_path,
            &target,
            config.max_input_bytes,
            cancelled.clone(),
        )?;
        stats.bytes_read = stats.bytes_read.saturating_add(total);
        let mut candidates = input.companions.clone();
        for suffix in ["-wal", "-shm"] {
            let mut name: OsString = input.staged_path.as_os_str().to_owned();
            name.push(suffix);
            candidates.push(PathBuf::from(name));
        }
        let mut seen = HashSet::new();
        for candidate in candidates {
            let Ok(canonical) = candidate.canonicalize() else {
                continue;
            };
            if !seen.insert(canonical.clone()) || canonical == input.staged_path {
                continue;
            }
            let lower = candidate
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let target_name = if lower.ends_with("-wal") {
                format!("{database_name}-wal")
            } else if lower.ends_with("-shm") {
                format!("{database_name}-shm")
            } else {
                continue;
            };
            let remaining = config.max_input_bytes.saturating_sub(total);
            let copied = copy_bounded(
                &candidate,
                &temporary.path().join(target_name),
                remaining,
                cancelled.clone(),
            )?;
            total = total.saturating_add(copied);
            stats.bytes_read = stats.bytes_read.saturating_add(copied);
        }
        let mut connection = Connection::open_with_flags(
            &target,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
        let progress_cancelled = cancelled.clone();
        connection
            .progress_handler(
                10_000,
                Some(move || progress_cancelled.load(Ordering::Relaxed)),
            )
            .map_err(|error| PluginError::Sqlite(error.to_string()))?;
        connection
            .execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
            .map_err(|error| sqlite_error(error, &cancelled))?;
        Ok(Self {
            _temporary: temporary,
            connection,
        })
    }
}

pub fn table_names(connection: &Connection) -> Result<Vec<String>, PluginError> {
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name LIMIT 2048")
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| PluginError::Sqlite(error.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| PluginError::Sqlite(error.to_string()))
}

pub fn find_table(connection: &Connection, wanted: &str) -> Result<Option<String>, PluginError> {
    Ok(table_names(connection)?
        .into_iter()
        .find(|name| name.eq_ignore_ascii_case(wanted)))
}

pub fn read_table(
    connection: &Connection,
    table: &str,
    maximum: u64,
    max_text_chars: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<BTreeMap<String, Value>>, PluginError> {
    let sql = format!(
        "SELECT _rowid_ AS __pm_rowid, * FROM {} LIMIT {}",
        quote_identifier(table),
        maximum.saturating_add(1)
    );
    let mut statement = match connection.prepare(&sql) {
        Ok(value) => value,
        Err(error) if error.to_string().contains("no such column: _rowid_") => connection
            .prepare(&format!(
                "SELECT NULL AS __pm_rowid, * FROM {} LIMIT {}",
                quote_identifier(table),
                maximum.saturating_add(1)
            ))
            .map_err(|error| PluginError::Sqlite(error.to_string()))?,
        Err(error) => return Err(sqlite_error(error, cancelled)),
    };
    let names = statement
        .column_names()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut rows = statement
        .query([])
        .map_err(|error| sqlite_error(error, cancelled))?;
    let mut output = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error(error, cancelled))?
    {
        check_cancelled(cancelled)?;
        if output.len() as u64 >= maximum {
            return Err(PluginError::RecordLimit(maximum));
        }
        let mut values = BTreeMap::new();
        for (index, name) in names.iter().enumerate() {
            let value = row
                .get_ref(index)
                .map_err(|error| PluginError::Sqlite(error.to_string()))?;
            values.insert(name.clone(), sqlite_value(value, max_text_chars));
        }
        output.push(values);
    }
    Ok(output)
}

pub fn find<'a>(row: &'a BTreeMap<String, Value>, names: &[&str]) -> Option<&'a Value> {
    row.iter()
        .find(|(name, _)| names.iter().any(|wanted| name.eq_ignore_ascii_case(wanted)))
        .map(|(_, value)| value)
}
pub fn scalar(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}
pub fn row_id(row: &BTreeMap<String, Value>) -> String {
    scalar(find(row, &["__pm_rowid", "ROWID", "id"])).unwrap_or_else(|| "unknown".into())
}

fn validate_header(path: &Path) -> Result<(), PluginError> {
    let mut header = [0_u8; 16];
    let mut file = std::fs::File::open(path)?;
    file.read_exact(&mut header)
        .map_err(|_| PluginError::Malformed("SQLite evidence is shorter than its header".into()))?;
    if &header != b"SQLite format 3\0" {
        return Err(PluginError::Malformed(
            "evidence does not have a SQLite 3 header".into(),
        ));
    }
    Ok(())
}
fn copy_bounded(
    source: &Path,
    target: &Path,
    limit: u64,
    cancelled: Arc<AtomicBool>,
) -> Result<u64, PluginError> {
    let metadata = std::fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(format!(
            "{} is not an allocated regular file",
            source.display()
        )));
    }
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    }
    let mut reader = std::fs::File::open(source)?;
    let mut writer = std::fs::File::create(target)?;
    let mut buffer = [0_u8; 1024 * 1024];
    let mut copied = 0;
    loop {
        check_cancelled(&cancelled)?;
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        copied += count as u64;
        if copied > limit {
            return Err(PluginError::InputTooLarge {
                actual: copied,
                limit,
            });
        }
        writer.write_all(&buffer[..count])?;
    }
    writer.flush()?;
    Ok(copied)
}
fn sqlite_value(value: ValueRef<'_>, max_text_chars: usize) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(value) => json!(value.to_string()),
        ValueRef::Real(value) => json!(value.to_string()),
        ValueRef::Text(value) => {
            let text = String::from_utf8_lossy(value);
            if text.chars().count() > max_text_chars {
                json!({"omitted":true,"byteLength":value.len().to_string()})
            } else {
                json!(text)
            }
        }
        ValueRef::Blob(value) => {
            json!({"omitted":true,"byteLength":value.len().to_string(),"sha256":crate::model::sha256_hex(value)})
        }
    }
}
pub fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}
fn sqlite_error(error: rusqlite::Error, cancelled: &AtomicBool) -> PluginError {
    if cancelled.load(Ordering::Relaxed) {
        PluginError::Cancelled
    } else {
        PluginError::Sqlite(error.to_string())
    }
}
pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
