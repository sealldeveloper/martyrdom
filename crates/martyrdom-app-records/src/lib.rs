//! Bounded application-table reader. Only static, allowlisted columns are selected.
pub use martyrdom_recovery::{Input, Result, run};
use rusqlite::{Connection, OpenFlags, limits::Limit, types::ValueRef};
pub use serde_json::{Value, json};
use std::{fs, path::Path};
pub fn timestamp(v: &Value, epoch: &str) -> Option<String> {
    if let Some(t) = v
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
    {
        return Some(t.to_rfc3339());
    }
    let n = v.as_f64().or_else(|| v.as_str()?.parse().ok())?;
    if n <= 0.0 || !n.is_finite() {
        return None;
    }
    let ms = match epoch {
        "apple" => (n + 978307200.) * 1000.,
        "filetime" => n / 10000. - 11644473600000.,
        "ms" => n,
        _ => n * 1000.,
    };
    chrono::DateTime::from_timestamp_millis(ms.round() as i64)
        .filter(|t| t.timestamp() < 253402300800)
        .map(|t| t.to_rfc3339())
}
pub struct Db {
    conn: Connection,
    _dir: Option<tempfile::TempDir>,
}
fn validate_regular_file(src: &Path) -> Result {
    let m = src.symlink_metadata()?;
    if m.file_type().is_symlink() || !m.is_file() || m.len() > 536_870_912 {
        return Err("Invalid database or companion size".into());
    }
    Ok(())
}
fn copy(src: &Path, dst: &Path) -> Result {
    validate_regular_file(src)?;
    std::io::copy(&mut fs::File::open(src)?, &mut fs::File::create(dst)?)?;
    Ok(())
}
fn sqlite_readonly_uri(path: &Path) -> Result<String> {
    let absolute = std::path::absolute(path)?;
    #[cfg(unix)]
    let raw_bytes: &[u8] = {
        use std::os::unix::ffi::OsStrExt;
        absolute.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let normalized = {
        let s = absolute
            .to_str()
            .ok_or("Database path is not valid UTF-8")?;
        let trimmed = s.strip_prefix(r"\\?\").unwrap_or(s);
        let replaced = trimmed.replace('\\', "/");
        if replaced.starts_with('/') {
            replaced
        } else {
            format!("/{replaced}")
        }
    };
    #[cfg(not(unix))]
    let raw_bytes = normalized.as_bytes();

    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut uri = String::with_capacity(7 + raw_bytes.len() + 20);
    uri.push_str("file://");
    for &b in raw_bytes {
        let keep = matches!(
            b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/'
        ) || (cfg!(windows) && b == b':');
        if keep {
            uri.push(b as char);
        } else {
            uri.push('%');
            uri.push(HEX[(b >> 4) as usize] as char);
            uri.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}
impl Db {
    pub fn open(i: &Input) -> Result<Self> {
        validate_regular_file(&i.path)?;
        let mut wal = i.path.as_os_str().to_owned();
        wal.push("-wal");
        let mut shm = i.path.as_os_str().to_owned();
        shm.push("-shm");
        let has_wal = i.companions.iter().any(|c| c.as_os_str() == wal);
        let has_shm = i.companions.iter().any(|c| c.as_os_str() == shm);
        let (conn, dir) = if has_wal || has_shm {
            let dir = tempfile::tempdir()?;
            let p = dir.path().join("copy.db");
            copy(&i.path, &p)?;
            if has_wal {
                copy(Path::new(&wal), &dir.path().join("copy.db-wal"))?;
            }
            if has_shm {
                copy(Path::new(&shm), &dir.path().join("copy.db-shm"))?;
            }
            let conn = Connection::open_with_flags(
                p,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            (conn, Some(dir))
        } else {
            let uri = sqlite_readonly_uri(&i.path)?;
            let conn = Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            (conn, None)
        };
        conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, 4 << 20)?;
        conn.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;",
        )?;
        Ok(Self { conn, _dir: dir })
    }
    /// Field specification: output=column|alternative, separated by spaces.
    pub fn scan(
        &self,
        table: &'static str,
        spec: &'static str,
        mut emit: impl FnMut(Value, Value) -> Result,
    ) -> Result<bool> {
        let mut query=self.conn.prepare("SELECT name FROM pragma_table_info(?1) WHERE EXISTS (SELECT 1 FROM pragma_table_list WHERE schema='main' AND name=?1 COLLATE NOCASE AND type='table')")?;
        let names = query
            .query_map([table], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut fields = vec![];
        let mut columns = vec![];
        for item in spec.split_whitespace() {
            let (key, alts) = item.split_once('=').unwrap_or((item, item));
            if let Some(col) = alts
                .split('|')
                .find(|s| names.iter().any(|n| n.eq_ignore_ascii_case(s)))
            {
                fields.push(key);
                columns.push(format!("\"{col}\""))
            }
        }
        if fields.is_empty() {
            return Ok(false);
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {} FROM \"{table}\" LIMIT 50001",
            columns.join(",")
        ))?;
        let mut rows = stmt.query([])?;
        let mut index = 0;
        let mut utf16_buf = Vec::new();
        while let Some(row) = rows.next()? {
            index += 1;
            if index > 50000 {
                return Err("Table row limit reached".into());
            }
            let mut map = serde_json::Map::with_capacity(fields.len());
            for (idx, key) in fields.iter().enumerate() {
                let v = match row.get_ref(idx)? {
                    ValueRef::Null => continue,
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Real(n) => json!(n),
                    ValueRef::Text(b) | ValueRef::Blob(b) => {
                        if b.len() > 65536 {
                            map.insert("truncated".to_owned(), Value::Bool(true));
                        }
                        let b = &b[..b.len().min(65536)];
                        if b.starts_with(&[255, 254]) || b.starts_with(&[60, 0]) {
                            utf16_buf.clear();
                            utf16_buf.extend(
                                b.chunks_exact(2)
                                    .map(|x| u16::from_le_bytes([x[0], x[1]])),
                            );
                            Value::String(String::from_utf16_lossy(&utf16_buf))
                        } else {
                            Value::String(String::from_utf8_lossy(b).into_owned())
                        }
                    }
                };
                map.insert((*key).to_owned(), v);
            }
            if !map.is_empty() {
                emit(Value::Object(map), json!({"table":table,"record_index":index}))?
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_readonly_uri_handles_special_chars_and_utf16() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("my db #1?x%20café.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE items (id INTEGER, title TEXT, body BLOB);
                 INSERT INTO items VALUES (1, 'hello', X'FFFE68006900');
                 INSERT INTO items VALUES (NULL, NULL, NULL);
                 INSERT INTO items VALUES (2, 'xml', X'3C0061003E00');",
            )
            .unwrap();
        }
        validate_regular_file(&db_path).unwrap();
        let uri = sqlite_readonly_uri(&db_path).unwrap();
        let conn = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let db = Db { conn, _dir: None };
        let mut emitted = Vec::new();
        let found = db
            .scan("items", "id title body", |data, prov| {
                emitted.push((data, prov));
                Ok(())
            })
            .unwrap();
        assert!(found);
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].0["id"], json!(1));
        assert_eq!(emitted[0].0["title"], json!("hello"));
        assert_eq!(emitted[0].0["body"], json!("\u{feff}hi"));
        assert_eq!(emitted[0].1["record_index"], json!(1));
        assert_eq!(emitted[1].0["id"], json!(2));
        assert_eq!(emitted[1].0["body"], json!("<a>"));
        assert_eq!(emitted[1].1["record_index"], json!(3));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_database() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.db");
        Connection::open(&real).unwrap();
        let link = dir.path().join("link.db");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(validate_regular_file(&link).is_err());
    }
}
