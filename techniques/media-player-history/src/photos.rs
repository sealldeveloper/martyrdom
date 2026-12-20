//! Windows Photos `MediaDb.v1.sqlite` safe read-only parser with dynamic schema introspection.

use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use rusqlite::{Connection, OpenFlags, Row, types::ValueRef};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::{
    InputMessage, PluginError, check_cancelled,
    util::{normalize_photos_timestamp, path_basename},
};

pub const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Clone, PartialEq)]
pub struct PhotosLibraryItem {
    pub file_name: Option<String>,
    pub folder_path: Option<String>,
    pub full_path: Option<String>,
    pub date_taken: Option<String>,
    pub date_created: Option<String>,
    pub date_modified: Option<String>,
    pub timestamp: Option<String>,
    pub file_size: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub duration_ticks: Option<i64>,
    pub media_type: Option<i64>,
    pub mime_type: Option<String>,
    pub camera_manufacturer: Option<String>,
    pub camera_model: Option<String>,
}

#[derive(Debug)]
pub struct PhotosParseResult {
    pub items: Vec<PhotosLibraryItem>,
    pub bytes_read: u64,
    pub sha256: String,
    pub wal_staged: bool,
    pub opened_immutable: bool,
    pub warnings: u64,
    pub truncated: bool,
}

struct OpenedDb {
    _temp_dir: Option<TempDir>,
    conn: Connection,
    bytes_read: u64,
    sha256: String,
    wal_staged: bool,
    opened_immutable: bool,
}

fn validate_and_hash_sqlite(
    path: &Path,
    max_input_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(u64, String), PluginError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.len() < SQLITE_HEADER.len() as u64
        || meta.len() > max_input_bytes
    {
        return Err(PluginError::InputLimit);
    }

    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    file.read_exact(&mut header)?;
    if &header != SQLITE_HEADER {
        return Err(PluginError::Malformed(
            "file does not start with SQLite 3 magic header",
        ));
    }

    let mut hasher = Sha256::new();
    hasher.update(header);
    let mut total: u64 = 16;
    let mut buf = [0u8; 64 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > max_input_bytes {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn parent_dir_canonical(path: &Path) -> Option<PathBuf> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    parent.canonicalize().ok()
}

fn discover_same_dir_companions(
    input: &InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(PathBuf, &'static str)>, PluginError> {
    let staged_parent = parent_dir_canonical(&input.staged_path);
    let mut candidates = Vec::new();
    for suffix in ["-wal", "-shm"] {
        let mut p: OsString = input.staged_path.as_os_str().to_owned();
        p.push(suffix);
        candidates.push(PathBuf::from(p));
    }
    for comp in &input.companions {
        candidates.push(comp.clone());
    }

    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for cand in candidates {
        check_cancelled(cancelled)?;
        let meta = match fs::symlink_metadata(&cand) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(PluginError::Io(err)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::InputLimit);
        }
        let cand_parent = parent_dir_canonical(&cand);
        if staged_parent.is_some() && cand_parent != staged_parent {
            return Err(PluginError::InputLimit);
        }
        let lower = path_basename(&cand.to_string_lossy()).to_ascii_lowercase();
        let target = if lower.ends_with("-wal") {
            "staged.sqlite-wal"
        } else if lower.ends_with("-shm") {
            "staged.sqlite-shm"
        } else {
            continue;
        };
        if seen.insert(target) {
            result.push((cand, target));
        }
    }
    Ok(result)
}

fn copy_bounded(
    src: &Path,
    dst: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<u64, PluginError> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut reader = fs::File::open(src)?;
    let mut writer = fs::File::create(dst)?;
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        check_cancelled(cancelled)?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        copied = copied.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if copied > limit {
            return Err(PluginError::InputLimit);
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok(copied)
}

fn sqlite_immutable_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let normalized = raw.replace('\\', "/");
    let mut encoded = String::with_capacity(normalized.len() + 32);
    encoded.push_str("file:");
    // Windows drive paths ("C:/...") must be prefixed with "///" for SQLite URI.
    if normalized.len() >= 2
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':'
    {
        encoded.push_str("///");
    }
    for b in normalized.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'/'
            | b':' => encoded.push(b as char),
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut encoded, "%{b:02X}");
            }
        }
    }
    encoded.push_str("?immutable=1");
    encoded
}

fn probe_connection(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
    )?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })?;
    Ok(())
}

fn open_photos_db(
    input: &InputMessage,
    max_input_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<OpenedDb, PluginError> {
    let (main_bytes, sha256) =
        validate_and_hash_sqlite(&input.staged_path, max_input_bytes, cancelled)?;
    let companions = discover_same_dir_companions(input, cancelled)?;
    let has_wal = companions.iter().any(|(_, t)| t.ends_with("-wal"));

    if has_wal {
        // Stage main DB + same-dir WAL/SHM into private TempDir so WAL replay never touches evidence.
        let temp_dir = tempfile::Builder::new()
            .prefix("martyrdom-photos-")
            .tempdir()?;
        let staged_db = temp_dir.path().join("staged.sqlite");
        let mut total_bytes =
            copy_bounded(&input.staged_path, &staged_db, max_input_bytes, cancelled)?;
        for (src, target) in companions {
            let rem = max_input_bytes
                .checked_sub(total_bytes)
                .ok_or(PluginError::InputLimit)?;
            let copied = copy_bounded(&src, &temp_dir.path().join(target), rem, cancelled)?;
            total_bytes = total_bytes
                .checked_add(copied)
                .ok_or(PluginError::InputLimit)?;
        }
        if let Ok(conn) = Connection::open_with_flags(
            &staged_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            if probe_connection(&conn).is_ok() {
                return Ok(OpenedDb {
                    _temp_dir: Some(temp_dir),
                    conn,
                    bytes_read: total_bytes,
                    sha256,
                    wal_staged: true,
                    opened_immutable: false,
                });
            }
        }
        // Build WAL index on our private TempDir copy only, then lock down to query_only.
        let conn = Connection::open_with_flags(
            &staged_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| PluginError::Malformed("unable to open staged Windows Photos SQLite DB"))?;
        conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;")
            .map_err(|_| PluginError::Malformed("unable to configure staged SQLite DB"))?;
        let _ = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        });
        probe_connection(&conn)
            .map_err(|_| PluginError::Malformed("failed to verify staged Windows Photos DB"))?;
        return Ok(OpenedDb {
            _temp_dir: Some(temp_dir),
            conn,
            bytes_read: total_bytes,
            sha256,
            wal_staged: true,
            opened_immutable: false,
        });
    }

    // Standard read-only open first: SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX.
    if let Ok(conn) = Connection::open_with_flags(
        &input.staged_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        if probe_connection(&conn).is_ok() {
            return Ok(OpenedDb {
                _temp_dir: None,
                conn,
                bytes_read: main_bytes,
                sha256,
                wal_staged: false,
                opened_immutable: false,
            });
        }
    }

    // Fallback to immutable=1 URI when database is marked WAL mode without -wal/-shm files.
    let uri = sqlite_immutable_uri(&input.staged_path);
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PluginError::Malformed("unable to open Windows Photos SQLite DB read-only"))?;
    probe_connection(&conn)
        .map_err(|_| PluginError::Malformed("unable to query Windows Photos SQLite schema"))?;
    Ok(OpenedDb {
        _temp_dir: None,
        conn,
        bytes_read: main_bytes,
        sha256,
        wal_staged: false,
        opened_immutable: true,
    })
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn list_tables(conn: &Connection) -> Result<HashMap<String, String>, PluginError> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")
        .map_err(|_| PluginError::Malformed("failed to list SQLite tables"))?;
    let mut rows = stmt
        .query([])
        .map_err(|_| PluginError::Malformed("failed to query sqlite_master"))?;
    let mut out = HashMap::new();
    while let Some(row) = rows
        .next()
        .map_err(|_| PluginError::Malformed("failed reading sqlite_master row"))?
    {
        if let Ok(name) = row.get::<_, String>(0) {
            out.insert(name.to_ascii_lowercase(), name);
        }
    }
    Ok(out)
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashMap<String, String>, PluginError> {
    let sql = format!("PRAGMA table_info({})", quote_ident(table));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|_| PluginError::Malformed("failed inspecting table schema"))?;
    let mut rows = stmt
        .query([])
        .map_err(|_| PluginError::Malformed("failed reading PRAGMA table_info"))?;
    let mut cols = HashMap::new();
    while let Some(row) = rows
        .next()
        .map_err(|_| PluginError::Malformed("failed iterating PRAGMA table_info"))?
    {
        if let Ok(name) = row.get::<_, String>(1) {
            cols.insert(name.to_ascii_lowercase(), name);
        }
    }
    Ok(cols)
}

fn col_opt_string(row: &Row<'_>, idx: Option<usize>) -> Option<String> {
    let i = idx?;
    match row.get_ref(i).ok()? {
        ValueRef::Text(bytes) => {
            let s = String::from_utf8_lossy(bytes).trim().to_owned();
            (!s.is_empty()).then_some(s)
        }
        ValueRef::Integer(n) => Some(n.to_string()),
        _ => None,
    }
}

fn col_opt_i64(row: &Row<'_>, idx: Option<usize>) -> Option<i64> {
    let i = idx?;
    match row.get_ref(i).ok()? {
        ValueRef::Integer(n) => Some(n),
        ValueRef::Real(f) => Some(f as i64),
        ValueRef::Text(b) => std::str::from_utf8(b).ok()?.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn col_opt_f64(row: &Row<'_>, idx: Option<usize>) -> Option<f64> {
    let i = idx?;
    match row.get_ref(i).ok()? {
        ValueRef::Real(f) => f.is_finite().then_some(f),
        ValueRef::Integer(n) => Some(n as f64),
        ValueRef::Text(b) => std::str::from_utf8(b)
            .ok()?
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite()),
        _ => None,
    }
}

fn col_opt_timestamp(row: &Row<'_>, idx: Option<usize>) -> Option<String> {
    let i = idx?;
    match row.get_ref(i).ok()? {
        ValueRef::Integer(n) => normalize_photos_timestamp(Some(n), None),
        ValueRef::Text(b) => {
            let s = std::str::from_utf8(b).ok()?;
            normalize_photos_timestamp(None, Some(s))
        }
        _ => None,
    }
}

fn join_folder_and_file(folder: Option<&str>, file: Option<&str>) -> Option<String> {
    match (folder, file) {
        (Some(f), Some(n)) => {
            if f.ends_with('\\') || f.ends_with('/') {
                Some(format!("{f}{n}"))
            } else if f.contains('\\') {
                Some(format!("{f}\\{n}"))
            } else {
                Some(format!("{f}/{n}"))
            }
        }
        (None, Some(n)) => Some(n.to_owned()),
        (Some(f), None) => Some(f.to_owned()),
        (None, None) => None,
    }
}

/// Parse Windows Photos `MediaDb.v1.sqlite` dynamically adapting to Windows 10/11 schema versions.
pub fn parse_windows_photos_db(
    input: &InputMessage,
    max_input_bytes: u64,
    max_records: usize,
    cancelled: &AtomicBool,
) -> Result<PhotosParseResult, PluginError> {
    let opened = open_photos_db(input, max_input_bytes, cancelled)?;
    let tables = list_tables(&opened.conn)?;
    let Some(item_table) = tables.get("item").cloned() else {
        return Err(PluginError::Malformed(
            "SQLite database does not contain a Windows Photos Item table",
        ));
    };

    let item_cols = table_columns(&opened.conn, &item_table)?;
    let folder_table = tables.get("folder").cloned();
    let folder_cols = match folder_table.as_deref() {
        Some(ft) => table_columns(&opened.conn, ft)?,
        None => HashMap::new(),
    };

    let can_join_folder = folder_table.is_some()
        && item_cols.contains_key("item_parentfolderid")
        && folder_cols.contains_key("folder_id");

    // Build SELECT list dynamically from only the columns that exist in this DB schema.
    let mut select_exprs: Vec<String> = Vec::new();
    let mut col_idx: HashMap<&'static str, usize> = HashMap::new();

    let mut add_item_col = |logical: &'static str, candidates: &[&str]| {
        for cand in candidates {
            if let Some(actual) = item_cols.get(*cand) {
                let idx = select_exprs.len();
                select_exprs.push(format!("i.{}", quote_ident(actual)));
                col_idx.insert(logical, idx);
                return;
            }
        }
    };

    add_item_col("file_name", &["item_filename", "filename"]);
    add_item_col("date_taken", &["item_datetaken", "datetaken"]);
    add_item_col("date_created", &["item_datecreated", "datecreated"]);
    add_item_col("date_modified", &["item_datemodified", "datemodified"]);
    add_item_col("file_size", &["item_filesize", "filesize"]);
    add_item_col("width", &["item_width", "width"]);
    add_item_col("height", &["item_height", "height"]);
    add_item_col("latitude", &["item_latitude", "latitude"]);
    add_item_col("longitude", &["item_longitude", "longitude"]);
    add_item_col("duration", &["item_duration", "duration"]);
    add_item_col("media_type", &["item_mediatype", "mediatype"]);
    add_item_col("mime_type", &["item_mimetype", "mimetype"]);
    add_item_col(
        "camera_manufacturer",
        &["item_cameramanufacturer", "cameramanufacturer"],
    );
    add_item_col("camera_model", &["item_cameramodel", "cameramodel"]);

    if can_join_folder {
        if let Some(actual) = folder_cols
            .get("folder_path")
            .or_else(|| folder_cols.get("path"))
        {
            let idx = select_exprs.len();
            select_exprs.push(format!("f.{}", quote_ident(actual)));
            col_idx.insert("folder_path", idx);
        }
    }

    if select_exprs.is_empty() {
        return Err(PluginError::Malformed(
            "Windows Photos Item table contains no recognized metadata columns",
        ));
    }

    let join_clause = if can_join_folder {
        let ft = folder_table.as_deref().unwrap();
        let fk = item_cols.get("item_parentfolderid").unwrap();
        let pk = folder_cols.get("folder_id").unwrap();
        format!(
            " LEFT JOIN {} f ON i.{} = f.{}",
            quote_ident(ft),
            quote_ident(fk),
            quote_ident(pk)
        )
    } else {
        String::new()
    };

    let sql = format!(
        "SELECT {} FROM {} i{} LIMIT {}",
        select_exprs.join(", "),
        quote_ident(&item_table),
        join_clause,
        max_records.saturating_add(1)
    );

    let mut stmt = opened
        .conn
        .prepare(&sql)
        .map_err(|_| PluginError::Malformed("failed to prepare Windows Photos query"))?;
    let mut rows = stmt
        .query([])
        .map_err(|_| PluginError::Malformed("failed to execute Windows Photos query"))?;

    let mut items = Vec::new();
    let mut truncated = false;
    let mut warnings = 0u64;

    loop {
        check_cancelled(cancelled)?;
        let row = match rows.next() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => {
                warnings += 1;
                break;
            }
        };

        if items.len() >= max_records {
            truncated = true;
            break;
        }

        let file_name = col_opt_string(row, col_idx.get("file_name").copied());
        let folder_path = col_opt_string(row, col_idx.get("folder_path").copied());
        let full_path = join_folder_and_file(folder_path.as_deref(), file_name.as_deref());
        let date_taken = col_opt_timestamp(row, col_idx.get("date_taken").copied());
        let date_created = col_opt_timestamp(row, col_idx.get("date_created").copied());
        let date_modified = col_opt_timestamp(row, col_idx.get("date_modified").copied());
        let timestamp = date_taken
            .clone()
            .or_else(|| date_created.clone())
            .or_else(|| date_modified.clone());

        let file_size = col_opt_i64(row, col_idx.get("file_size").copied());
        let width = col_opt_i64(row, col_idx.get("width").copied());
        let height = col_opt_i64(row, col_idx.get("height").copied());
        let latitude = col_opt_f64(row, col_idx.get("latitude").copied());
        let longitude = col_opt_f64(row, col_idx.get("longitude").copied());
        let duration_ticks = col_opt_i64(row, col_idx.get("duration").copied());
        let media_type = col_opt_i64(row, col_idx.get("media_type").copied());
        let mime_type = col_opt_string(row, col_idx.get("mime_type").copied());
        let camera_manufacturer = col_opt_string(row, col_idx.get("camera_manufacturer").copied());
        let camera_model = col_opt_string(row, col_idx.get("camera_model").copied());

        if file_name.is_none() && folder_path.is_none() {
            continue;
        }

        items.push(PhotosLibraryItem {
            file_name,
            folder_path,
            full_path,
            date_taken,
            date_created,
            date_modified,
            timestamp,
            file_size,
            width,
            height,
            latitude,
            longitude,
            duration_ticks,
            media_type,
            mime_type,
            camera_manufacturer,
            camera_model,
        });
    }

    Ok(PhotosParseResult {
        items,
        bytes_read: opened.bytes_read,
        sha256: opened.sha256,
        wal_staged: opened.wal_staged,
        opened_immutable: opened.opened_immutable,
        warnings,
        truncated,
    })
}
