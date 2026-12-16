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
    _dir: tempfile::TempDir,
}
fn copy(src: &Path, dst: &Path) -> Result {
    let m = src.symlink_metadata()?;
    if !m.is_file() || m.len() > 536870912 {
        return Err("Invalid database or companion size".into());
    }
    std::io::copy(&mut fs::File::open(src)?, &mut fs::File::create(dst)?)?;
    Ok(())
}
impl Db {
    pub fn open(i: &Input) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("copy.db");
        copy(&i.path, &p)?;
        let mut wal = i.path.as_os_str().to_owned();
        wal.push("-wal");
        if i.companions.iter().any(|c| c.as_os_str() == wal) {
            copy(Path::new(&wal), &dir.path().join("copy.db-wal"))?
        }
        let conn = Connection::open_with_flags(p, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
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
        while let Some(row) = rows.next()? {
            index += 1;
            if index > 50000 {
                return Err("Table row limit reached".into());
            }
            let mut data = json!({});
            for (idx, key) in fields.iter().enumerate() {
                let v = match row.get_ref(idx)? {
                    ValueRef::Null => continue,
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Real(n) => json!(n),
                    ValueRef::Text(b) | ValueRef::Blob(b) => {
                        if b.len() > 65536 {
                            data["truncated"] = json!(true)
                        }
                        let b = &b[..b.len().min(65536)];
                        if b.starts_with(&[255, 254]) || b.starts_with(&[60, 0]) {
                            json!(String::from_utf16_lossy(
                                &b.chunks_exact(2)
                                    .map(|x| u16::from_le_bytes([x[0], x[1]]))
                                    .collect::<Vec<_>>()
                            ))
                        } else {
                            json!(String::from_utf8_lossy(b))
                        }
                    }
                };
                data[*key] = v;
            }
            if data != json!({}) {
                emit(data, json!({"table":table,"record_index":index}))?
            }
        }
        Ok(true)
    }
}
