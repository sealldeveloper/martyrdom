//! Safe SQLite staging, dynamic schema introspection, and bounded text helpers.

use crate::{InputMessage, MAX_BODY_BYTES, PluginError, check_cancelled, timestamp};
use rusqlite::{Connection, OpenFlags, Row, types::ValueRef};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use tempfile::TempDir;

pub const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

pub struct StagedSqlite {
    pub _temp_dir: TempDir,
    pub connection: Connection,
    pub bytes_read: u64,
    pub sha256: String,
    pub wal_staged: bool,
}

/// Check if a regular non-symlink file begins with the SQLite 3 magic header.
pub fn is_sqlite_file(path: &Path) -> Result<bool, PluginError> {
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    let n = file.read(&mut header)?;
    Ok(n == 16 && &header == SQLITE_HEADER)
}

/// Stage a SQLite database (plus optional same-directory `-wal`/`-shm` companions,
/// strictly rejecting symlinks and out-of-directory companions) into a private `TempDir`
/// and open it read-only with `PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;`.
pub fn stage_and_open_sqlite(
    input: &InputMessage,
    max_input_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<StagedSqlite, PluginError> {
    check_cancelled(cancelled)?;
    let main_meta = fs::symlink_metadata(&input.staged_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PluginError::InputLimit
        } else {
            PluginError::Io(err)
        }
    })?;
    if main_meta.file_type().is_symlink()
        || !main_meta.is_file()
        || main_meta.len() < SQLITE_HEADER.len() as u64
        || main_meta.len() > max_input_bytes
    {
        return Err(PluginError::InputLimit);
    }

    if !is_sqlite_file(&input.staged_path)? {
        return Err(PluginError::Malformed);
    }

    let temp_dir = tempfile::Builder::new()
        .prefix("martyrdom-notes-apps-")
        .tempdir()?;
    let target_db = temp_dir.path().join("staged.sqlite");

    let (main_bytes, sha256) =
        copy_bounded_and_hash(&input.staged_path, &target_db, max_input_bytes, cancelled)?;
    let mut total_bytes = main_bytes;

    let companions = discover_same_dir_sqlite_companions(input, cancelled)?;
    let mut wal_staged = false;
    for (source_path, target_name) in companions {
        check_cancelled(cancelled)?;
        let remaining = max_input_bytes
            .checked_sub(total_bytes)
            .ok_or(PluginError::InputLimit)?;
        let (copied, _) = copy_bounded_and_hash(
            &source_path,
            &temp_dir.path().join(target_name),
            remaining,
            cancelled,
        )?;
        total_bytes = total_bytes
            .checked_add(copied)
            .ok_or(PluginError::InputLimit)?;
        if target_name.ends_with("-wal") {
            wal_staged = true;
        }
    }

    let connection = open_readonly_connection(&target_db, wal_staged)?;
    Ok(StagedSqlite {
        _temp_dir: temp_dir,
        connection,
        bytes_read: total_bytes,
        sha256,
        wal_staged,
    })
}

fn open_readonly_connection(path: &Path, wal_staged: bool) -> Result<Connection, PluginError> {
    let ro_attempt = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    );
    if let Ok(conn) = ro_attempt {
        let setup = conn
            .execute_batch(
                "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
            )
            .and_then(|_| {
                conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|_| ())
            });
        if setup.is_ok() {
            return Ok(conn);
        }
        if !wal_staged {
            return Err(PluginError::Malformed);
        }
    } else if !wal_staged {
        return Err(PluginError::Malformed);
    }

    // When a `-wal` companion is staged without a pre-existing `-shm` index, SQLite requires
    // write permission on our private TempDir copy solely to build the WAL index before switching
    // to strict read-only query mode. Original evidence is never touched.
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PluginError::Malformed)?;
    conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;")
        .map_err(|_| PluginError::Malformed)?;
    let _ = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    });
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
    )
    .map_err(|_| PluginError::Malformed)?;
    Ok(conn)
}

pub fn parent_dir_canonical(path: &Path) -> Option<PathBuf> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    parent.canonicalize().ok()
}

fn discover_same_dir_sqlite_companions(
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

    let mut seen_targets = HashSet::new();
    let mut result = Vec::new();
    for candidate in candidates {
        check_cancelled(cancelled)?;
        let meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(PluginError::Io(err)),
        };

        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::InputLimit);
        }

        let cand_parent = parent_dir_canonical(&candidate);
        if staged_parent.is_some() && cand_parent != staged_parent {
            return Err(PluginError::InputLimit);
        }

        let name = candidate
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let target_name = if name.ends_with("-wal") {
            "staged.sqlite-wal"
        } else if name.ends_with("-shm") {
            "staged.sqlite-shm"
        } else {
            continue;
        };

        if seen_targets.insert(target_name) {
            result.push((candidate, target_name));
        }
    }
    Ok(result)
}

pub fn copy_bounded_and_hash(
    source: &Path,
    target: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(u64, String), PluginError> {
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }

    let mut reader = fs::File::open(source)?;
    let mut writer = fs::File::create(target)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut copied: u64 = 0;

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
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    Ok((copied, hex::encode(hasher.finalize())))
}

/// Return a map of lowercase table name -> actual table name from `sqlite_master`.
pub fn list_tables(conn: &Connection) -> Result<HashMap<String, String>, PluginError> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let mut rows = stmt.query([])?;
    let mut tables = HashMap::new();
    while let Some(row) = rows.next()? {
        if let Ok(name) = row.get::<_, String>(0) {
            tables.insert(name.to_ascii_lowercase(), name);
        }
    }
    Ok(tables)
}

/// Return a map of lowercase column name -> actual column name via `pragma_table_info`.
/// Only accepts safe ASCII identifier table names to prevent SQL injection.
pub fn table_columns(conn: &Connection, table: &str) -> Result<HashMap<String, String>, PluginError> {
    if !is_safe_ident(table) {
        return Err(PluginError::Malformed);
    }
    let sql = format!("SELECT name FROM pragma_table_info('{table}')");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut cols = HashMap::new();
    while let Some(row) = rows.next()? {
        if let Ok(name) = row.get::<_, String>(0) {
            cols.insert(name.to_ascii_lowercase(), name);
        }
    }
    Ok(cols)
}

pub fn is_safe_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident.len() <= 128
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Select columns from a static allowlist that exist in `available`, returning
/// `(canonical_lowercase_name, quoted_sql_column)` pairs.
pub fn select_existing<'a>(
    available: &HashMap<String, String>,
    wanted: &[&'a str],
) -> Vec<(&'a str, String)> {
    let mut out = Vec::new();
    for &key in wanted {
        if let Some(actual) = available.get(key)
            && is_safe_ident(actual)
        {
            out.push((key, format!("\"{actual}\"")));
        }
    }
    out
}

pub fn col_index(selected: &[(&str, String)], key: &str) -> Option<usize> {
    selected.iter().position(|(k, _)| *k == key)
}

pub fn get_i64(row: &Row<'_>, selected: &[(&str, String)], key: &str) -> Option<i64> {
    let idx = col_index(selected, key)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Integer(v) => Some(v),
        ValueRef::Real(v) if v.is_finite() => Some(v as i64),
        ValueRef::Text(b) => std::str::from_utf8(b).ok()?.trim().parse::<i64>().ok(),
        _ => None,
    }
}

pub fn get_f64(row: &Row<'_>, selected: &[(&str, String)], key: &str) -> Option<f64> {
    let idx = col_index(selected, key)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Real(v) if v.is_finite() => Some(v),
        ValueRef::Integer(v) => Some(v as f64),
        ValueRef::Text(b) => std::str::from_utf8(b)
            .ok()?
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite()),
        _ => None,
    }
}

pub fn get_bool(row: &Row<'_>, selected: &[(&str, String)], key: &str) -> Option<bool> {
    let idx = col_index(selected, key)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Integer(v) => Some(v != 0),
        ValueRef::Real(v) if v.is_finite() => Some(v != 0.0),
        ValueRef::Text(b) => {
            let s = std::str::from_utf8(b).ok()?.trim();
            if s.eq_ignore_ascii_case("true") || s == "1" {
                Some(true)
            } else if s.eq_ignore_ascii_case("false") || s == "0" {
                Some(false)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Get trimmed non-empty text (or UTF-8 decoded blob fallback).
pub fn get_text(row: &Row<'_>, selected: &[(&str, String)], key: &str) -> Option<String> {
    let idx = col_index(selected, key)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        ValueRef::Blob(bytes) => std::str::from_utf8(bytes)
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        _ => None,
    }
}

/// Get raw text (preserving internal formatting/newlines, trimming only if completely empty).
pub fn get_raw_text(row: &Row<'_>, selected: &[(&str, String)], key: &str) -> Option<String> {
    let idx = col_index(selected, key)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Text(bytes) => {
            let s = String::from_utf8_lossy(bytes);
            if s.is_empty() {
                None
            } else {
                Some(s.into_owned())
            }
        }
        ValueRef::Blob(bytes) if !bytes.is_empty() => {
            let s = String::from_utf8_lossy(bytes);
            Some(s.into_owned())
        }
        _ => None,
    }
}

/// Get an ID column whether stored as TEXT or INTEGER.
pub fn get_id(row: &Row<'_>, selected: &[(&str, String)], key: &str) -> Option<String> {
    let idx = col_index(selected, key)?;
    match row.get_ref(idx).ok()? {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes)
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        ValueRef::Integer(v) => Some(v.to_string()),
        _ => None,
    }
}

/// Get a normalized RFC 3339 UTC timestamp from a SQLite column.
pub fn get_timestamp(row: &Row<'_>, selected: &[(&str, String)], key: &str) -> Option<String> {
    let idx = col_index(selected, key)?;
    row.get_ref(idx)
        .ok()
        .and_then(timestamp::normalize_sqlite_value)
}

/// Bound `body_text` to `<= MAX_BODY_BYTES` (64 KiB) on a valid UTF-8 character boundary.
/// Returns `(bounded_string, was_truncated)`.
pub fn truncate_body_text(text: &str) -> (String, bool) {
    truncate_utf8_bytes(text, MAX_BODY_BYTES)
}

pub fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

/// Valid non-zero geolocation coordinate pair check.
pub fn valid_nonzero_geo(lat: Option<f64>, lon: Option<f64>) -> Option<(f64, f64)> {
    let (lat, lon) = (lat?, lon?);
    if !lat.is_finite() || !lon.is_finite() {
        return None;
    }
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    if lat == 0.0 && lon == 0.0 {
        return None;
    }
    Some((lat, lon))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_utf8_cleanly_at_boundary() {
        let emoji = "😀".repeat(20_000); // 80_000 bytes (> 65_536)
        let (out, truncated) = truncate_body_text(&emoji);
        assert!(truncated);
        assert!(out.len() <= MAX_BODY_BYTES);
        assert_eq!(out.len() % 4, 0);

        let short = "hello world";
        let (out2, trunc2) = truncate_body_text(short);
        assert!(!trunc2);
        assert_eq!(out2, short);
    }
}
