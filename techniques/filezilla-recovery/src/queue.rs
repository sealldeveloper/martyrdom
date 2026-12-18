//! Hardened SQLite reader for FileZilla Client `queue.sqlite3` transfer queues.
//!
//! Copies the staged database (and optional `-wal` companion) into a private
//! temporary directory with bounded streaming I/O, validates schema metadata,
//! and emits bounded `remote.file_transfer` records without modifying originals.

use crate::{
    InputMessage, PluginError,
    xml::{map_protocol_code, map_protocol_str, sanitize_bounded},
};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tempfile::TempDir;

pub const MAX_QUEUE_ROWS: usize = 50_000;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const COPY_CHUNK_BYTES: usize = 64 * 1024;
const MAX_FIELD_LEN: usize = 1024;
const MAX_PATH_LEN: usize = 4096;

#[derive(Debug, Clone)]
pub struct QueueTransfer {
    pub sqlite_rowid: i64,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub user: Option<String>,
    pub direction: &'static str,
    pub local_file: Option<String>,
    pub remote_file: Option<String>,
    pub remote_path: Option<String>,
    pub size: Option<u64>,
    pub priority: Option<String>,
    pub transfer_mode: Option<String>,
}

pub struct ParsedQueue {
    pub sha256: String,
    pub bytes_read: u64,
    pub transfers: Vec<QueueTransfer>,
    pub truncated: bool,
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn copy_regular_bounded(
    src: &Path,
    dst: &Path,
    limit: u64,
    cancelled: &AtomicBool,
    mut hasher: Option<&mut Sha256>,
) -> Result<(u64, [u8; 20]), PluginError> {
    let meta = fs::symlink_metadata(src)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }

    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    let mut buf = [0u8; COPY_CHUNK_BYTES];
    let mut total: u64 = 0;
    let mut header = [0u8; 20];
    let mut header_filled: usize = 0;

    loop {
        check_cancelled(cancelled)?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        if header_filled < header.len() {
            let take = (header.len() - header_filled).min(n);
            header[header_filled..header_filled + take].copy_from_slice(&buf[..take]);
            header_filled += take;
        }
        if let Some(h) = hasher.as_deref_mut() {
            h.update(&buf[..n]);
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    if header_filled < SQLITE_MAGIC.len() {
        return Err(PluginError::MalformedSqlite);
    }
    Ok((total, header))
}

fn find_wal_companion(input: &InputMessage) -> Result<Option<PathBuf>, PluginError> {
    for companion in &input.companions {
        let Some(name) = companion.file_name().and_then(|v| v.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.ends_with("-wal") || lower.ends_with(".wal") {
            let meta = fs::symlink_metadata(companion)?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(PluginError::InputLimit);
            }
            return Ok(Some(companion.clone()));
        }
    }

    // Also allow an adjacent regular non-symlink `-wal` sidecar next to the staged file.
    let mut adjacent: OsString = input.staged_path.as_os_str().to_owned();
    adjacent.push("-wal");
    let adjacent_path = PathBuf::from(adjacent);
    if let Ok(meta) = fs::symlink_metadata(&adjacent_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::InputLimit);
        }
        return Ok(Some(adjacent_path));
    }

    Ok(None)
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

fn open_temp_sqlite(
    input: &InputMessage,
    max_sqlite_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(TempDir, Connection, String, u64), PluginError> {
    let temp = tempfile::Builder::new()
        .prefix("martyrdom-filezilla-queue-")
        .tempdir()?;
    let db_target = temp.path().join("queue.sqlite3");

    let mut hasher = Sha256::new();
    let (bytes_read, header) = copy_regular_bounded(
        &input.staged_path,
        &db_target,
        max_sqlite_bytes,
        cancelled,
        Some(&mut hasher),
    )?;
    if &header[..16] != SQLITE_MAGIC {
        return Err(PluginError::MalformedSqlite);
    }
    let sha256 = format!("{:x}", hasher.finalize());

    let wal_companion = find_wal_companion(input)?;
    let has_wal = if let Some(wal_path) = wal_companion {
        let wal_target = temp.path().join("queue.sqlite3-wal");
        copy_regular_bounded(&wal_path, &wal_target, max_sqlite_bytes, cancelled, None)?;
        true
    } else {
        false
    };

    let wal_mode = has_wal || header[18] == 2 || header[19] == 2;
    let connection = if wal_mode {
        // Open the private temp copy read-write so SQLite can build its WAL index
        // (`-shm`) in the private temp dir and replay `-wal` frames, then lock down
        // SQL queries with `PRAGMA query_only = ON`. The original staged files are untouched.
        Connection::open_with_flags(
            &db_target,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| PluginError::MalformedSqlite)?
    } else if let Some(uri) = sqlite_uri(&db_target, true) {
        Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|_| PluginError::MalformedSqlite)?
    } else {
        Connection::open_with_flags(
            &db_target,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| PluginError::MalformedSqlite)?
    };

    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(|_| PluginError::MalformedSqlite)?;
    connection
        .execute_batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;")
        .map_err(|_| PluginError::MalformedSqlite)?;

    Ok((temp, connection, sha256, bytes_read))
}

fn table_columns(conn: &Connection, table: &str) -> Result<Option<HashSet<String>>, PluginError> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )
        .map_err(|_| PluginError::MalformedSqlite)?;
    if !exists {
        return Ok(None);
    }

    let sql = format!("SELECT name FROM pragma_table_info('{table}')");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::MalformedSqlite)?;
    let mut cols = HashSet::new();
    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        let col: String = row.get(0).map_err(|_| PluginError::MalformedSqlite)?;
        cols.insert(col.to_ascii_lowercase());
        if cols.len() > 256 {
            return Err(PluginError::MalformedSqlite);
        }
    }
    Ok(Some(cols))
}

pub fn parse_queue_sqlite(
    input: &InputMessage,
    max_sqlite_bytes: u64,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedQueue, PluginError> {
    check_cancelled(cancelled)?;
    let (_temp, conn, sha256, bytes_read) = open_temp_sqlite(input, max_sqlite_bytes, cancelled)?;

    let files_cols = table_columns(&conn, "files")?;
    let servers_cols = table_columns(&conn, "servers")?;
    let local_paths_cols = table_columns(&conn, "local_paths")?;
    let remote_paths_cols = table_columns(&conn, "remote_paths")?;

    let Some(files_cols) = files_cols else {
        if servers_cols.is_some() {
            return Ok(ParsedQueue {
                sha256,
                bytes_read,
                transfers: Vec::new(),
                truncated: false,
            });
        }
        return Err(PluginError::MalformedSqlite);
    };

    if !files_cols.contains("source_file") || !files_cols.contains("download") {
        return Err(PluginError::MalformedSqlite);
    }

    let has_servers = servers_cols
        .as_ref()
        .is_some_and(|c| c.contains("id") && files_cols.contains("server"));
    let has_local_paths = local_paths_cols
        .as_ref()
        .is_some_and(|c| c.contains("id") && c.contains("path") && files_cols.contains("local_path"));
    let has_remote_paths = remote_paths_cols
        .as_ref()
        .is_some_and(|c| c.contains("id") && c.contains("path") && files_cols.contains("remote_path"));

    let server_col = |name: &str| -> String {
        if has_servers && servers_cols.as_ref().is_some_and(|c| c.contains(name)) {
            format!("s.{name}")
        } else {
            "NULL".to_owned()
        }
    };
    let file_col = |name: &str| -> String {
        if files_cols.contains(name) {
            format!("f.{name}")
        } else {
            "NULL".to_owned()
        }
    };

    let local_path_expr = if has_local_paths {
        "COALESCE(lp.path, CASE WHEN typeof(f.local_path) = 'text' THEN f.local_path ELSE NULL END)"
    } else if files_cols.contains("local_path") {
        "CASE WHEN typeof(f.local_path) = 'text' THEN f.local_path ELSE NULL END"
    } else {
        "NULL"
    };

    let remote_path_expr = if has_remote_paths {
        "COALESCE(rp.path, CASE WHEN typeof(f.remote_path) = 'text' THEN f.remote_path ELSE NULL END)"
    } else if files_cols.contains("remote_path") {
        "CASE WHEN typeof(f.remote_path) = 'text' THEN f.remote_path ELSE NULL END"
    } else {
        "NULL"
    };

    let mut sql = format!(
        "SELECT f.rowid, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM files f",
        server_col("host"),
        server_col("port"),
        server_col("protocol"),
        server_col("user"),
        server_col("transfer_mode"),
        file_col("source_file"),
        file_col("target_file"),
        file_col("download"),
        file_col("size"),
        file_col("priority"),
        file_col("ascii_file"),
        local_path_expr,
        remote_path_expr,
    );
    if has_servers {
        sql.push_str(" LEFT JOIN servers s ON f.server = s.id");
    }
    if has_local_paths {
        sql.push_str(" LEFT JOIN local_paths lp ON f.local_path = lp.id");
    }
    if has_remote_paths {
        sql.push_str(" LEFT JOIN remote_paths rp ON f.remote_path = rp.id");
    }
    sql.push_str(" ORDER BY f.rowid LIMIT ?1");

    let limit = max_rows.min(MAX_QUEUE_ROWS);
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt
        .query([(limit as i64).saturating_add(1)])
        .map_err(|_| PluginError::MalformedSqlite)?;

    let mut transfers = Vec::new();
    let mut truncated = false;

    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        check_cancelled(cancelled)?;
        if transfers.len() >= limit {
            truncated = true;
            break;
        }

        let sqlite_rowid: i64 = row.get(0).map_err(|_| PluginError::MalformedSqlite)?;
        let host = read_opt_string(row.get_ref(1), MAX_FIELD_LEN);
        let port = read_opt_port(row.get_ref(2));
        let protocol = read_opt_protocol(row.get_ref(3));
        let user = read_opt_string(row.get_ref(4), MAX_FIELD_LEN);
        let server_transfer_mode = read_opt_string(row.get_ref(5), 64);
        let source_file = read_opt_string(row.get_ref(6), MAX_PATH_LEN);
        let target_file = read_opt_string(row.get_ref(7), MAX_PATH_LEN);
        let download_flag = read_opt_i64(row.get_ref(8)).unwrap_or(0);
        let size = read_opt_i64(row.get_ref(9)).and_then(|v| u64::try_from(v).ok());
        let priority = read_opt_priority(row.get_ref(10));
        let ascii_file = read_opt_i64(row.get_ref(11));
        let local_dir = read_opt_string(row.get_ref(12), MAX_PATH_LEN);
        let remote_dir_raw = read_opt_string(row.get_ref(13), MAX_PATH_LEN);

        let is_download = download_flag != 0;
        let direction = if is_download { "download" } else { "upload" };

        let (local_name, remote_file) = if is_download {
            let local_name = target_file.clone().or_else(|| source_file.clone());
            (local_name, source_file)
        } else {
            let remote_name = target_file.or_else(|| source_file.clone());
            (source_file, remote_name)
        };

        let local_file = match (local_dir.as_deref(), local_name.as_deref()) {
            (Some(dir), Some(name)) => Some(join_local_path(dir, name)),
            (None, Some(name)) => Some(name.to_owned()),
            (Some(dir), None) => Some(dir.to_owned()),
            (None, None) => None,
        };

        let remote_path = remote_dir_raw
            .as_deref()
            .map(decode_filezilla_remote_path)
            .map(|p| sanitize_bounded(&p, MAX_PATH_LEN));

        let transfer_mode = match ascii_file {
            Some(1) => Some("ascii".to_owned()),
            Some(0) => Some("binary".to_owned()),
            _ => server_transfer_mode,
        };

        transfers.push(QueueTransfer {
            sqlite_rowid,
            host,
            port,
            protocol,
            user,
            direction,
            local_file,
            remote_file,
            remote_path,
            size,
            priority,
            transfer_mode,
        });
    }

    Ok(ParsedQueue {
        sha256,
        bytes_read,
        transfers,
        truncated,
    })
}

fn read_opt_string(val: Result<ValueRef<'_>, rusqlite::Error>, max_len: usize) -> Option<String> {
    match val.ok()? {
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).ok()?.trim();
            if s.is_empty() {
                None
            } else {
                Some(sanitize_bounded(s, max_len))
            }
        }
        ValueRef::Integer(n) => Some(n.to_string()),
        _ => None,
    }
}

fn read_opt_i64(val: Result<ValueRef<'_>, rusqlite::Error>) -> Option<i64> {
    match val.ok()? {
        ValueRef::Integer(n) => Some(n),
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok()?.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn read_opt_port(val: Result<ValueRef<'_>, rusqlite::Error>) -> Option<u16> {
    read_opt_i64(val).and_then(|n| u16::try_from(n).ok())
}

fn read_opt_protocol(val: Result<ValueRef<'_>, rusqlite::Error>) -> Option<String> {
    match val.ok()? {
        ValueRef::Integer(code) => Some(map_protocol_code(code)),
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok().and_then(map_protocol_str),
        _ => None,
    }
}

fn read_opt_priority(val: Result<ValueRef<'_>, rusqlite::Error>) -> Option<String> {
    match val.ok()? {
        ValueRef::Integer(code) => Some(
            match code {
                0 => "lowest".to_owned(),
                1 => "low".to_owned(),
                2 => "normal".to_owned(),
                3 => "high".to_owned(),
                4 => "highest".to_owned(),
                other => other.to_string(),
            },
        ),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).ok()?.trim();
            if s.is_empty() {
                None
            } else if let Ok(code) = s.parse::<i64>() {
                Some(match code {
                    0 => "lowest".to_owned(),
                    1 => "low".to_owned(),
                    2 => "normal".to_owned(),
                    3 => "high".to_owned(),
                    4 => "highest".to_owned(),
                    other => other.to_string(),
                })
            } else {
                Some(sanitize_bounded(s, 64))
            }
        }
        _ => None,
    }
}

fn join_local_path(dir: &str, name: &str) -> String {
    let joined = if dir.ends_with('/') || dir.ends_with('\\') {
        format!("{dir}{name}")
    } else if dir.contains('\\') {
        format!("{dir}\\{name}")
    } else {
        format!("{dir}/{name}")
    };
    sanitize_bounded(&joined, MAX_PATH_LEN)
}

/// Decodes FileZilla's `CServerPath::GetSafePath()` serialization (e.g. `"1 0 3 var 3 www"` -> `"/var/www"`).
/// Leaves non-serialized plain paths (e.g. `"/var/www"`) unchanged.
pub fn decode_filezilla_remote_path(raw: &str) -> String {
    if let Some(decoded) = try_decode_safe_path(raw) {
        decoded
    } else {
        raw.to_owned()
    }
}

fn try_decode_safe_path(raw: &str) -> Option<String> {
    let mut rest = raw;
    let space = rest.find(' ')?;
    let path_type: u32 = rest[..space].parse().ok()?;
    if path_type > 20 {
        return None;
    }
    rest = &rest[space + 1..];

    let (prefix_len, after_prefix_len) = match rest.find(' ') {
        Some(idx) => (rest[..idx].parse::<usize>().ok()?, &rest[idx + 1..]),
        None => (rest.parse::<usize>().ok()?, ""),
    };

    let (prefix, mut rem) = if prefix_len == 0 {
        ("", after_prefix_len)
    } else {
        let split_byte = nth_char_byte_offset(after_prefix_len, prefix_len)?;
        let p = &after_prefix_len[..split_byte];
        let tail = &after_prefix_len[split_byte..];
        if tail.is_empty() {
            (p, "")
        } else {
            (p, tail.strip_prefix(' ')?)
        }
    };

    let mut segments = Vec::new();
    while !rem.is_empty() {
        let sp = rem.find(' ')?;
        let seg_len: usize = rem[..sp].parse().ok()?;
        let after_len = &rem[sp + 1..];
        let split_byte = nth_char_byte_offset(after_len, seg_len)?;
        segments.push(&after_len[..split_byte]);
        let tail = &after_len[split_byte..];
        if tail.is_empty() {
            rem = "";
        } else {
            rem = tail.strip_prefix(' ')?;
        }
    }

    let sep = if path_type == 4 || path_type == 7 {
        "\\"
    } else {
        "/"
    };

    if segments.is_empty() {
        if prefix.is_empty() {
            Some(sep.to_owned())
        } else {
            Some(format!("{prefix}{sep}"))
        }
    } else if prefix.is_empty() {
        Some(format!("{sep}{}", segments.join(sep)))
    } else {
        Some(format!("{prefix}{sep}{}", segments.join(sep)))
    }
}

fn nth_char_byte_offset(s: &str, count: usize) -> Option<usize> {
    if count == 0 {
        return Some(0);
    }
    let mut seen = 0usize;
    for (idx, ch) in s.char_indices() {
        seen += 1;
        if seen == count {
            return Some(idx + ch.len_utf8());
        }
    }
    None
}
