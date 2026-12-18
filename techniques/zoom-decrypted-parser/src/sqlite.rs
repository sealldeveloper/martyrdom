//! Hardened read-only SQLite access for decrypted plaintext Zoom databases.
//!
//! Validates the exact plaintext `SQLite format 3\0` header before copying the
//! database (and optional `-wal` companion, rejecting symlinks) into a private
//! temporary directory, then locks down the SQLite handle with
//! `PRAGMA query_only = ON` and `PRAGMA trusted_schema = OFF`.

use crate::{InputMessage, PluginError, check_cancelled};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};
use tempfile::TempDir;

pub const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const COPY_CHUNK_BYTES: usize = 64 * 1024;
const MAX_TABLES: usize = 2048;
const MAX_COLUMNS: usize = 512;

pub struct TempSqlite {
    _temp: TempDir,
    pub conn: Connection,
    pub sha256: String,
    pub bytes_read: u64,
    pub wal_replayed: bool,
}

pub enum OpenedDatabase {
    Plaintext(TempSqlite),
    EncryptedInput { bytes_read: u64 },
}

pub fn open_zoom_sqlite(
    input: &InputMessage,
    max_sqlite_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<OpenedDatabase, PluginError> {
    check_cancelled(cancelled)?;

    let meta = fs::symlink_metadata(&input.staged_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > max_sqlite_bytes {
        return Err(PluginError::InputLimit);
    }

    // Inspect the first 16 bytes before copying so encrypted SQLCipher inputs
    // can be skipped cleanly with a non-fatal ENCRYPTED_INPUT warning.
    let mut probe = [0u8; 16];
    let probe_len = {
        let mut f = File::open(&input.staged_path)?;
        read_up_to(&mut f, &mut probe)?
    };
    if probe_len < SQLITE_MAGIC.len() {
        return Err(PluginError::MalformedSqlite);
    }
    if &probe != SQLITE_MAGIC {
        return Ok(OpenedDatabase::EncryptedInput {
            bytes_read: probe_len as u64,
        });
    }

    let temp = tempfile::Builder::new()
        .prefix("martyrdom-zoom-decrypted-")
        .tempdir()?;
    let db_target = temp.path().join("zoom.db");

    let mut hasher = Sha256::new();
    let (bytes_read, header) = copy_regular_bounded(
        &input.staged_path,
        &db_target,
        max_sqlite_bytes,
        cancelled,
        Some(&mut hasher),
    )?;
    if &header[..16] != SQLITE_MAGIC {
        return Ok(OpenedDatabase::EncryptedInput { bytes_read });
    }
    let sha256 = hex::encode(hasher.finalize());

    let wal_companion = find_wal_companion(input)?;
    let has_wal = if let Some(wal_path) = wal_companion {
        let wal_target = temp.path().join("zoom.db-wal");
        copy_regular_bounded(&wal_path, &wal_target, max_sqlite_bytes, cancelled, None)?;
        true
    } else {
        false
    };

    let wal_mode = has_wal || header[18] == 2 || header[19] == 2;
    let conn = if wal_mode {
        // Open the isolated private temp copy read-write so SQLite can build a
        // fresh temp `-shm` index and replay `-wal` frames, then immediately
        // lock down all queries with `PRAGMA query_only = ON`. Source evidence
        // files are never opened for writing or modified.
        Connection::open_with_flags(
            &db_target,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| PluginError::MalformedSqlite)?
    } else if let Some(uri) = sqlite_readonly_uri(&db_target, true) {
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

    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|_| PluginError::MalformedSqlite)?;
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY;",
    )
    .map_err(|_| PluginError::MalformedSqlite)?;

    Ok(OpenedDatabase::Plaintext(TempSqlite {
        _temp: temp,
        conn,
        sha256,
        bytes_read,
        wal_replayed: has_wal,
    }))
}

pub fn list_user_tables(conn: &Connection) -> Result<Vec<String>, PluginError> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::MalformedSqlite)?;
    let mut tables = Vec::new();
    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        let name: String = row.get(0).map_err(|_| PluginError::MalformedSqlite)?;
        tables.push(name);
        if tables.len() >= MAX_TABLES {
            break;
        }
    }
    Ok(tables)
}

pub fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, PluginError> {
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_table_info(?1)")
        .map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt
        .query([table])
        .map_err(|_| PluginError::MalformedSqlite)?;
    let mut cols = Vec::new();
    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        let name: String = row.get(0).map_err(|_| PluginError::MalformedSqlite)?;
        cols.push(name);
        if cols.len() >= MAX_COLUMNS {
            break;
        }
    }
    Ok(cols)
}

pub fn table_has_rowid(conn: &Connection, table: &str) -> bool {
    let sql = format!("SELECT rowid FROM {} LIMIT 0", quote_ident(table));
    conn.prepare(&sql).is_ok()
}

pub fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn read_up_to(reader: &mut File, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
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

fn sqlite_readonly_uri(path: &Path, immutable: bool) -> Option<String> {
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
