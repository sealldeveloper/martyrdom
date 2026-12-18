use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError, source_name},
    parser::{
        ArtifactSink, artifact, check_cancelled, emit_artifact, emit_warning, put_string, safe_text,
    },
};

pub fn parse_macports(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (_temporary, connection, bytes_read) = open_readonly_macports(input, config, cancelled)?;
    connection.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
    let tables = table_names(&connection)?;
    if !tables.contains("ports") {
        return Err(PluginError::UnsupportedInput(
            "MacPorts registry has no ports table".into(),
        ));
    }
    let port_columns = columns(&connection, "ports")?;
    let wanted = [
        "id",
        "name",
        "version",
        "revision",
        "variants",
        "date",
        "requested",
        "state",
        "installtype",
        "location",
        "archs",
        "os_platform",
        "os_major",
    ];
    let selected: Vec<_> = wanted
        .into_iter()
        .filter(|name| port_columns.contains(*name))
        .collect();
    if !selected.contains(&"name") {
        return Err(PluginError::Malformed(
            "MacPorts ports table has no name column".into(),
        ));
    }
    let sql = format!(
        "SELECT {} FROM ports ORDER BY {}",
        selected
            .iter()
            .map(|v| quote_identifier(v))
            .collect::<Vec<_>>()
            .join(","),
        if port_columns.contains("id") {
            "id"
        } else {
            "name"
        }
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let file_schema = if tables.contains("files") {
        Some(columns(&connection, "files")?)
    } else {
        None
    };
    let mut stats = ParseStats {
        bytes_read,
        ..ParseStats::default()
    };
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let mut values = std::collections::HashMap::new();
        for (index, name) in selected.iter().enumerate() {
            if let Some(value) = sqlite_string(row.get_ref(index)?, config.max_text_bytes) {
                values.insert(*name, value);
            }
        }
        let name = values.get("name").cloned().unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let port_id = values.get("id").cloned();
        let file_paths = match (&file_schema, &port_id) {
            (Some(schema), Some(id)) => {
                macports_paths(&connection, schema, id, config.max_text_bytes)?
            }
            _ => Vec::new(),
        };
        let install_path = file_paths
            .first()
            .cloned()
            .or_else(|| values.get("location").cloned());
        let Some(install_path) = install_path else {
            emit_warning(
                "MACPORTS_INSTALL_PATH_UNAVAILABLE",
                format!(
                    "MacPorts record {name:?} had no files/location path and was not emitted as an installed application"
                ),
                &mut stats,
                sink,
            )?;
            continue;
        };
        let mut attrs = base_attrs("macports_registry");
        put_string(&mut attrs, "registry_path", source_name(input));
        put_string(&mut attrs, "name", name);
        put_string(&mut attrs, "install_path", install_path);
        for (source, target) in [
            ("id", "registry_id"),
            ("version", "version"),
            ("revision", "revision"),
            ("variants", "variants"),
            ("requested", "requested"),
            ("state", "state"),
            ("installtype", "install_type"),
            ("location", "registry_location"),
            ("archs", "architectures"),
            ("os_platform", "os_platform"),
            ("os_major", "os_major"),
        ] {
            if let Some(value) = values.get(source) {
                put_string(&mut attrs, target, value);
            }
        }
        if !file_paths.is_empty() {
            attrs.insert("installed_paths".into(), json!(file_paths));
        }
        attrs.insert("path_basis".into(), Value::String("MacPorts files.path/actual_path, falling back to ports.location only when no file row exists".into()));
        let timestamp = values
            .get("date")
            .and_then(|value| value.parse::<i64>().ok())
            .and_then(|value| DateTime::<Utc>::from_timestamp(value, 0))
            .map(|value| value.to_rfc3339());
        if let Some(raw) = values.get("date") {
            put_string(&mut attrs, "install_time_raw_unix_seconds", raw);
        }
        attrs.insert("field_provenance".into(), json!({"name":"ports.name","version":"ports.version","install_path":"files.path|files.actual_path|ports.location","install_time_raw_unix_seconds":"ports.date"}));
        let locator = port_id
            .as_deref()
            .map(|id| format!("ports.id={id}"))
            .unwrap_or_else(|| "ports.name".into());
        emit_artifact(
            artifact(
                input,
                "os.installed_application",
                timestamp,
                attrs,
                "sqlite/macports-registry",
                locator,
                "internal",
                None,
            ),
            config,
            &mut stats,
            sink,
        )?;
        if stats.records_seen % config.progress_interval == 0 {
            sink.progress(stats.records_seen, None, "parsing MacPorts registry")?;
        }
    }
    Ok(stats)
}

fn validate_sqlite_header(path: &Path) -> Result<(), PluginError> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut header = [0_u8; 16];
    file.read_exact(&mut header).map_err(|_| {
        PluginError::Malformed("MacPorts registry is shorter than the SQLite header".into())
    })?;
    if &header != b"SQLite format 3\0" {
        return Err(PluginError::Malformed(
            "MacPorts registry does not have a SQLite 3 header".into(),
        ));
    }
    Ok(())
}
pub(crate) fn sqlite_immutable_uri(path: &Path) -> Option<String> {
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

fn open_readonly_macports(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(Option<tempfile::TempDir>, Connection, u64), PluginError> {
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(format!(
            "SQLite component {} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    validate_sqlite_header(&input.staged_path)?;
    let companions = discover_wal_shm_companions(input, cancelled)?;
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
    let temporary = tempfile::Builder::new()
        .prefix("martyrdom-macports-")
        .tempdir()?;
    let (database_path, bytes_read) =
        prepare_sqlite_copy(input, &companions, temporary.path(), config, cancelled)?;
    let connection = Connection::open_with_flags(
        &database_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    Ok((Some(temporary), connection, bytes_read))
}

fn discover_wal_shm_companions(
    input: &InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(PathBuf, &'static str)>, PluginError> {
    let mut candidates = input.companions.clone();
    for suffix in ["-wal", "-shm"] {
        let mut name: OsString = input.staged_path.as_os_str().to_owned();
        name.push(suffix);
        candidates.push(PathBuf::from(name));
    }
    let staged_canonical = input.staged_path.canonicalize().ok();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for candidate in candidates {
        check_cancelled(cancelled)?;
        let Ok(canonical) = candidate.canonicalize() else {
            continue;
        };
        if !seen.insert(canonical.clone())
            || canonical == input.staged_path
            || staged_canonical.as_ref() == Some(&canonical)
        {
            continue;
        }
        let name = candidate
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let target_name = if name.ends_with("-wal") {
            "registry.db-wal"
        } else if name.ends_with("-shm") {
            "registry.db-shm"
        } else {
            continue;
        };
        out.push((candidate, target_name));
    }
    Ok(out)
}

fn prepare_sqlite_copy(
    input: &InputMessage,
    companions: &[(PathBuf, &'static str)],
    directory: &Path,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, u64), PluginError> {
    check_cancelled(cancelled)?;
    let target = directory.join("registry.db");
    let mut total = copy_bounded(
        &input.staged_path,
        &target,
        config.max_input_bytes,
        cancelled,
    )?;
    for (candidate, target_name) in companions {
        check_cancelled(cancelled)?;
        let copied = copy_bounded(
            candidate,
            &directory.join(target_name),
            config.max_input_bytes.saturating_sub(total),
            cancelled,
        )?;
        total = total.saturating_add(copied);
    }
    Ok((target, total))
}
fn copy_bounded(
    source: &Path,
    target: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<u64, PluginError> {
    use std::io::{Read, Write};
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(format!(
            "SQLite component {} is not a regular non-symlink file",
            source.display()
        )));
    }
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    }
    let mut reader = fs::File::open(source)?;
    let mut writer = fs::File::create(target)?;
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut copied = 0_u64;
    loop {
        check_cancelled(cancelled)?;
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        copied = copied.saturating_add(count as u64);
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

fn macports_paths(
    connection: &Connection,
    columns: &HashSet<String>,
    id: &str,
    max_text: usize,
) -> Result<Vec<String>, PluginError> {
    let id_column = if columns.contains("id") {
        "id"
    } else if columns.contains("port_id") {
        "port_id"
    } else {
        return Ok(Vec::new());
    };
    let mut path_columns = Vec::new();
    if columns.contains("actual_path") {
        path_columns.push("actual_path");
    }
    if columns.contains("path") {
        path_columns.push("path");
    }
    if path_columns.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {} FROM files WHERE {} = ?1 LIMIT 64",
        path_columns
            .iter()
            .map(|v| quote_identifier(v))
            .collect::<Vec<_>>()
            .join(","),
        quote_identifier(id_column)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([id])?;
    let mut values = Vec::new();
    while let Some(row) = rows.next()? {
        for index in 0..path_columns.len() {
            if let Some(path) = sqlite_string(row.get_ref(index)?, max_text) {
                if path.starts_with('/') && !values.contains(&path) {
                    values.push(path);
                }
            }
        }
    }
    Ok(values)
}
fn table_names(connection: &Connection) -> Result<HashSet<String>, rusqlite::Error> {
    let mut statement = connection.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
    statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect()
}
fn columns(connection: &Connection, table: &str) -> Result<HashSet<String>, rusqlite::Error> {
    let sql = format!("PRAGMA table_info({})", quote_identifier(table));
    let mut statement = connection.prepare(&sql)?;
    statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect()
}
fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}
fn sqlite_string(value: ValueRef<'_>, max: usize) -> Option<String> {
    match value {
        ValueRef::Null => None,
        ValueRef::Integer(v) => Some(v.to_string()),
        ValueRef::Real(v) if v.is_finite() => Some(v.to_string()),
        ValueRef::Text(v) => std::str::from_utf8(v).ok().and_then(|v| safe_text(v, max)),
        ValueRef::Blob(_) | ValueRef::Real(_) => None,
    }
}
fn base_attrs(kind: &str) -> Map<String, Value> {
    let mut attrs = Map::new();
    attrs.insert("platform".into(), Value::String("macos".into()));
    attrs.insert("evidence_kind".into(), Value::String(kind.into()));
    attrs
}
