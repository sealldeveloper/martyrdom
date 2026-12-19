//! Hardened SQLite reader for pgAdmin 4 `pgadmin4.db`.
//!
//! Copies `pgadmin4.db` (and optional `-wal` companion) into a private
//! temporary directory with bounded streaming I/O, locks down queries with
//! `PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;`, and extracts saved
//! PostgreSQL server connections from `server` and `user` tables.

use crate::{
    DbClient, DecryptionState, InputMessage, PluginError, SavedConnection, StorageFormat, check,
    crypto::{decrypt_pgadmin_password, verify_pgadmin_master_password},
};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const COPY_CHUNK_BYTES: usize = 64 * 1024;
const MAX_FIELD_LEN: usize = 4096;

pub struct ParsedPgAdmin {
    pub sha256: String,
    pub bytes_read: u64,
    pub connections: Vec<SavedConnection>,
}

struct PgAdminUser {
    username: Option<String>,
    email: Option<String>,
    masterpass_check: Option<String>,
}

pub fn parse_pgadmin_db(
    input: &InputMessage,
    master_password: Option<&str>,
    max_sqlite_bytes: u64,
    max_connections: usize,
    cancelled: &AtomicBool,
) -> Result<ParsedPgAdmin, PluginError> {
    check(cancelled)?;
    let (_temp, conn, sha256, bytes_read) = open_temp_sqlite(input, max_sqlite_bytes, cancelled)?;

    let users = read_users(&conn, cancelled)?;
    let connections = read_servers(&conn, &users, master_password, max_connections, cancelled)?;

    Ok(ParsedPgAdmin {
        sha256,
        bytes_read,
        connections,
    })
}

fn copy_regular_bounded(
    src: &Path,
    dst: &Path,
    limit: u64,
    cancelled: &AtomicBool,
    mut hasher: Option<&mut Sha256>,
) -> Result<(u64, [u8; 20]), PluginError> {
    let meta = fs::symlink_metadata(src)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > limit {
        return Err(PluginError::InputLimit);
    }

    let mut reader = File::open(src)?;
    let mut writer = File::create(dst)?;
    let mut buf = [0u8; COPY_CHUNK_BYTES];
    let mut total: u64 = 0;
    let mut header = [0u8; 20];
    let mut header_filled: usize = 0;

    loop {
        check(cancelled)?;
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
                return Err(PluginError::UnsupportedInput);
            }
            return Ok(Some(companion.clone()));
        }
    }

    let mut adjacent: OsString = input.staged_path.as_os_str().to_owned();
    adjacent.push("-wal");
    let adjacent_path = PathBuf::from(adjacent);
    if let Ok(meta) = fs::symlink_metadata(&adjacent_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::UnsupportedInput);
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
        .prefix("martyrdom-pgadmin-")
        .tempdir()?;
    let db_target = temp.path().join("pgadmin4.db");

    let mut hasher = Sha256::new();
    let (bytes_read, header) = copy_regular_bounded(
        &input.staged_path,
        &db_target,
        max_sqlite_bytes,
        cancelled,
        Some(&mut hasher),
    )?;
    if bytes_read < SQLITE_MAGIC.len() as u64 || &header[..16] != SQLITE_MAGIC {
        return Err(PluginError::Malformed);
    }
    let sha256 = format!("{:x}", hasher.finalize());

    let wal_companion = find_wal_companion(input)?;
    let has_wal = if let Some(wal_path) = wal_companion {
        let wal_target = temp.path().join("pgadmin4.db-wal");
        copy_regular_bounded(&wal_path, &wal_target, max_sqlite_bytes, cancelled, None)?;
        true
    } else {
        false
    };

    let wal_mode = has_wal || header[18] == 2 || header[19] == 2;
    let connection = if wal_mode {
        // Open private temp copy read-write so SQLite can replay WAL frames in
        // the private temp dir, then lock queries with PRAGMA query_only = ON.
        Connection::open_with_flags(
            &db_target,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| PluginError::Malformed)?
    } else if let Some(uri) = sqlite_uri(&db_target, true) {
        Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )
        .map_err(|_| PluginError::Malformed)?
    } else {
        Connection::open_with_flags(
            &db_target,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| PluginError::Malformed)?
    };

    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(|_| PluginError::Malformed)?;
    connection
        .execute_batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;")
        .map_err(|_| PluginError::Malformed)?;

    Ok((temp, connection, sha256, bytes_read))
}

fn table_columns(conn: &Connection, table: &str) -> Result<Option<HashSet<String>>, PluginError> {
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )
        .map_err(|_| PluginError::Malformed)?;
    if !exists {
        return Ok(None);
    }

    let sql = format!("SELECT name FROM pragma_table_info('{table}')");
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::Malformed)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;
    let mut cols = HashSet::new();
    while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
        if let Ok(name) = row.get::<_, String>(0) {
            cols.insert(name.to_ascii_lowercase());
        }
    }
    Ok(Some(cols))
}

fn read_users(
    conn: &Connection,
    cancelled: &AtomicBool,
) -> Result<HashMap<i64, PgAdminUser>, PluginError> {
    check(cancelled)?;
    let Some(cols) = table_columns(conn, "user")? else {
        return Ok(HashMap::new());
    };
    if !cols.contains("id") {
        return Ok(HashMap::new());
    }

    let col_or_null = |name: &str| -> String {
        if cols.contains(name) {
            format!("\"{name}\"")
        } else {
            "NULL".to_owned()
        }
    };

    let sql = format!(
        "SELECT \"id\", {}, {}, {} FROM \"user\"",
        col_or_null("username"),
        col_or_null("email"),
        col_or_null("masterpass_check"),
    );

    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::Malformed)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;
    let mut users = HashMap::new();
    while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
        check(cancelled)?;
        let Ok(id) = row.get::<_, i64>(0) else {
            continue;
        };
        users.insert(
            id,
            PgAdminUser {
                username: row_opt_string(row, 1),
                email: row_opt_string(row, 2),
                masterpass_check: row_opt_string(row, 3),
            },
        );
    }
    Ok(users)
}

fn read_servers(
    conn: &Connection,
    users: &HashMap<i64, PgAdminUser>,
    master_password: Option<&str>,
    max_connections: usize,
    cancelled: &AtomicBool,
) -> Result<Vec<SavedConnection>, PluginError> {
    check(cancelled)?;
    let Some(cols) = table_columns(conn, "server")? else {
        return Ok(Vec::new());
    };

    let col_or_null = |name: &str| -> String {
        if cols.contains(name) {
            format!("\"{name}\"")
        } else {
            "NULL".to_owned()
        }
    };

    let sql = format!(
        "SELECT {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM \"server\"",
        col_or_null("id"),
        col_or_null("user_id"),
        col_or_null("name"),
        col_or_null("host"),
        col_or_null("hostaddr"),
        col_or_null("port"),
        col_or_null("maintenance_db"),
        col_or_null("username"),
        col_or_null("ssl_mode"),
        col_or_null("password"),
        col_or_null("comment"),
        col_or_null("tunnel_host"),
        col_or_null("tunnel_port"),
        col_or_null("tunnel_username"),
        col_or_null("tunnel_password"),
        col_or_null("save_password"),
    );

    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::Malformed)?;
    let mut rows = stmt.query([]).map_err(|_| PluginError::Malformed)?;
    let mut connections = Vec::new();

    while let Some(row) = rows.next().map_err(|_| PluginError::Malformed)? {
        check(cancelled)?;
        if connections.len() >= max_connections {
            return Err(PluginError::ConnectionLimit(max_connections));
        }

        let server_id = row_opt_i64(row, 0).map(|id| id.to_string());
        let user_id = row_opt_i64(row, 1);
        let name = row_opt_string(row, 2);
        let host = row_opt_string(row, 3).or_else(|| row_opt_string(row, 4));
        let port = row_opt_i64(row, 5).and_then(|v| u16::try_from(v).ok());
        let maintenance_db = row_opt_string(row, 6);
        let username = row_opt_string(row, 7);
        let ssl_mode = row_opt_string(row, 8);
        let raw_password = row_opt_secret(row, 9);
        let comment = row_opt_string(row, 10);
        let ssh_host = row_opt_string(row, 11);
        let ssh_port = row_opt_i64(row, 12).and_then(|v| u16::try_from(v).ok());
        let ssh_user = row_opt_string(row, 13);
        let raw_tunnel_password = row_opt_secret(row, 14);
        let save_password = row_opt_i64(row, 15).map(|v| v != 0);

        let pg_user = user_id.and_then(|uid| users.get(&uid));
        let pgadmin_username = pg_user.and_then(|u| u.username.clone());
        let pgadmin_user_email = pg_user.and_then(|u| u.email.clone());
        let masterpass_check = pg_user.and_then(|u| u.masterpass_check.as_deref());

        let has_saved_password = raw_password.is_some() || save_password.unwrap_or(false);

        let master_password_verified = match (master_password, masterpass_check) {
            (Some(mp), Some(check_tok)) => Some(verify_pgadmin_master_password(check_tok, mp)),
            _ => None,
        };

        let (password, decryption_state, decryption_method) = match raw_password.as_deref() {
            None => {
                if has_saved_password {
                    (None, DecryptionState::SecretRequired, None)
                } else {
                    (None, DecryptionState::NoPassword, None)
                }
            }
            Some(ct) => match master_password {
                None => (
                    None,
                    DecryptionState::SecretRequired,
                    Some("pgadmin_aes256_cfb"),
                ),
                Some(mp) => {
                    if master_password_verified == Some(false) {
                        (
                            None,
                            DecryptionState::DecryptionFailed,
                            Some("pgadmin_aes256_cfb"),
                        )
                    } else {
                        match decrypt_pgadmin_password(ct, mp) {
                            Ok(plain) => (
                                Some(plain),
                                DecryptionState::Recovered,
                                Some("pgadmin_aes256_cfb"),
                            ),
                            Err(_) => (
                                None,
                                DecryptionState::DecryptionFailed,
                                Some("pgadmin_aes256_cfb"),
                            ),
                        }
                    }
                }
            },
        };

        let ssh_password = match (raw_tunnel_password.as_deref(), master_password) {
            (Some(ct), Some(mp)) if master_password_verified != Some(false) => {
                decrypt_pgadmin_password(ct, mp).ok()
            }
            _ => None,
        };

        connections.push(SavedConnection {
            client: DbClient::PgAdmin,
            storage_format: StorageFormat::PgAdminSqlite,
            connection_id: server_id,
            name,
            provider: Some("postgresql".to_owned()),
            driver: None,
            host,
            port,
            database: maintenance_db.clone(),
            maintenance_db,
            url: None,
            user: username,
            ssl_mode,
            comment,
            has_saved_password,
            password,
            ssh_host,
            ssh_port,
            ssh_user,
            ssh_password,
            decryption_state,
            decryption_method,
            registry_key_path: None,
            timestamp: None,
            companion_correlated: false,
            pgadmin_user_email,
            pgadmin_username,
            master_password_verified,
        });
    }

    Ok(connections)
}

fn row_opt_string(row: &rusqlite::Row<'_>, idx: usize) -> Option<String> {
    match row.get_ref(idx).ok()? {
        ValueRef::Null => None,
        ValueRef::Text(b) => {
            let s = std::str::from_utf8(b).ok()?.trim();
            if s.is_empty() {
                None
            } else if s.len() <= MAX_FIELD_LEN {
                Some(s.to_owned())
            } else {
                Some(s.chars().take(MAX_FIELD_LEN).collect())
            }
        }
        ValueRef::Integer(n) => Some(n.to_string()),
        _ => None,
    }
}

fn row_opt_secret(row: &rusqlite::Row<'_>, idx: usize) -> Option<Zeroizing<String>> {
    match row.get_ref(idx).ok()? {
        ValueRef::Text(b) => {
            let s = std::str::from_utf8(b).ok()?.trim();
            if s.is_empty() || s.len() > 32 * 1024 {
                None
            } else {
                Some(Zeroizing::new(s.to_owned()))
            }
        }
        _ => None,
    }
}

fn row_opt_i64(row: &rusqlite::Row<'_>, idx: usize) -> Option<i64> {
    match row.get_ref(idx).ok()? {
        ValueRef::Integer(n) => Some(n),
        ValueRef::Text(b) => std::str::from_utf8(b).ok()?.trim().parse::<i64>().ok(),
        _ => None,
    }
}
