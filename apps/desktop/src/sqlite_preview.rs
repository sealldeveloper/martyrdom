//! Main-file-only SQLite preview. Never open an evidence path or replay sidecars.
use std::io::Write;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, limits::Limit, types::ValueRef};
use serde_json::{Map, Value, json};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_TABLES: usize = 16;
const MAX_COLUMNS: usize = 16;
const MAX_ROWS: usize = 5;
const MAX_TEXT: usize = 256;
const BUDGET: Duration = Duration::from_millis(500);

pub(crate) fn parse(bytes: &[u8]) -> Result<Value, String> {
    if !(512..=MAX_BYTES).contains(&bytes.len()) || !bytes.starts_with(b"SQLite format 3\0") {
        return Err("Expected a SQLite database of at most 16 MiB".into());
    }
    let deadline = Instant::now() + BUDGET;
    let mut builder = tempfile::Builder::new();
    builder.prefix("sqlite-preview-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder
        .tempdir()
        .map_err(|_| "Cannot create private preview directory")?;
    let mut file =
        tempfile::NamedTempFile::new_in(dir.path()).map_err(|_| "Cannot create preview copy")?;
    file.write_all(bytes)
        .map_err(|_| "Cannot write preview copy")?;
    let path = file.into_temp_path();
    // Do not propagate SQLite diagnostics: they can contain arbitrary schema text.
    inspect(&path, deadline)
        .map_err(|_| "SQLite preview unavailable: invalid, unsupported or over budget".into())
}

fn check_time(deadline: Instant) -> rusqlite::Result<()> {
    if Instant::now() >= deadline {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(())
}

fn inspect(path: &std::path::Path, deadline: Instant) -> rusqlite::Result<Value> {
    check_time(deadline)?;
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(Duration::ZERO)?;
    db.progress_handler(500, Some(move || Instant::now() >= deadline))?;
    for (limit, cap) in [
        (Limit::SQLITE_LIMIT_LENGTH, 256 * 1024),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 64 * 1024),
        (Limit::SQLITE_LIMIT_COLUMN, 256),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
        (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 16),
        (Limit::SQLITE_LIMIT_VDBE_OP, 50_000),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
    ] {
        db.set_limit(limit, cap)?;
    }
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;")?;
    if db.query_row("PRAGMA trusted_schema", [], |r| r.get::<_, i32>(0))? != 0
        || db.query_row("PRAGMA query_only", [], |r| r.get::<_, i32>(0))? != 1
    {
        return Err(rusqlite::Error::InvalidQuery);
    }

    // Require table_list (SQLite 3.37+); sqlite_schema alone cannot identify shadows.
    let mut stmt = db.prepare("PRAGMA main.table_list")?;
    if stmt.column_count() < 3 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let mut list = stmt.query([])?;
    let mut names = Vec::new();
    let mut virtual_prefixes = Vec::new();
    let mut scanned = 0;
    while let Some(row) = list.next()? {
        check_time(deadline)?;
        scanned += 1;
        if scanned > 512 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let name: String = row.get(1)?;
        match row.get::<_, String>(2)?.as_str() {
            // Also protect conventional shadows of modules unavailable in this build.
            "virtual" if name.len() < 96 => {
                virtual_prefixes.push(format!("{}_", name.to_ascii_lowercase()))
            }
            "table" if visible(&name) => names.push(name),
            _ => {}
        }
    }
    names.sort_unstable();
    let mut tables = Vec::new();
    for name in names {
        check_time(deadline)?;
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("sqlite_") || virtual_prefixes.iter().any(|p| lower.starts_with(p)) {
            continue;
        }
        let columns = columns(&db, &name)?;
        if columns.is_empty() {
            continue;
        }
        let samples = sample(&db, &name, &columns, deadline)?;
        tables.push(json!({"name": name, "columns": columns, "sample_rows": samples}));
        if tables.len() == MAX_TABLES {
            break;
        }
    }
    check_time(deadline)?;
    Ok(json!({"tables": tables}))
}

// Conservative name filter, not a guarantee about arbitrary free-form content.
fn sensitive(text: &str) -> bool {
    let normalized: String = text
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "pass",
        "pwd",
        "secret",
        "token",
        "cookie",
        "session",
        "auth",
        "login",
        "credential",
        "key",
        "encrypt",
        "cipher",
        "hash",
        "salt",
        "bearer",
        "account",
        "username",
        "email",
        "autofill",
        "card",
        "cvv",
        "wallet",
        "private",
        "pin",
        "otp",
        "seed",
        "recovery",
        "ssn",
    ]
    .iter()
    .any(|part| normalized.contains(part))
}

fn visible(name: &str) -> bool {
    !name.is_empty() && name.len() <= 96 && !name.chars().any(char::is_control) && !sensitive(name)
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn columns(db: &Connection, name: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = db.prepare(&format!("PRAGMA main.table_xinfo({})", quote(name)))?;
    let mut rows = stmt.query([])?;
    let mut names = Vec::new();
    while let Some(row) = rows.next()? {
        let column: String = row.get(1)?;
        // hidden != 0 also covers generated columns, which may reference excluded data.
        if row.get::<_, i32>(6)? == 0
            && visible(&column)
            && !row
                .get::<_, String>(2)?
                .to_ascii_lowercase()
                .contains("blob")
        {
            names.push(column);
            if names.len() == MAX_COLUMNS {
                break;
            }
        }
    }
    Ok(names)
}

fn sample(
    db: &Connection,
    name: &str,
    columns: &[String],
    deadline: Instant,
) -> rusqlite::Result<Vec<Value>> {
    let projection = columns
        .iter()
        .map(|c| quote(c))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT {projection} FROM main.{} NOT INDEXED LIMIT {MAX_ROWS}",
        quote(name)
    );
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut samples = Vec::new();
    while let Some(row) = rows.next()? {
        check_time(deadline)?;
        let mut cells = Map::new();
        for (i, column) in columns.iter().enumerate() {
            let value = match row.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => Value::from(n),
                ValueRef::Real(n) => Value::from(n),
                ValueRef::Blob(_) => continue,
                ValueRef::Text(bytes) => {
                    if bytes.len() > MAX_TEXT {
                        continue;
                    }
                    let Ok(text) = std::str::from_utf8(bytes) else {
                        continue;
                    };
                    if text.chars().any(char::is_control) || sensitive(text) || text.contains('@') {
                        continue;
                    }
                    Value::from(text)
                }
            };
            cells.insert(column.clone(), value);
        }
        if !cells.is_empty() {
            samples.push(Value::Object(cells));
        }
    }
    Ok(samples)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(sql: &str) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.db");
        Connection::open(&path).unwrap().execute_batch(sql).unwrap();
        std::fs::read(path).unwrap()
    }

    #[test]
    fn samples_only_visible_stored_cells() {
        let bytes = fixture(
            r#"
            CREATE TABLE "a""b"("x""y" INTEGER, title TEXT, api_key TEXT, raw BLOB, mixed, derived AS (api_key));
            INSERT INTO "a""b" VALUES(7,'hello','omitted','omitted',X'0123');
            CREATE VIEW exposed AS SELECT api_key AS title FROM "a""b";
            CREATE TABLE moz_cookies(value TEXT);
            INSERT INTO moz_cookies VALUES('omitted');
        "#,
        );
        assert_eq!(
            parse(&bytes).unwrap(),
            json!({"tables": [{
                "name":"a\"b", "columns":["x\"y", "title", "mixed"],
                "sample_rows":[{"x\"y":7, "title":"hello"}]
            }]})
        );
    }

    #[test]
    fn limits_rows_and_omits_oversize_text() {
        let bytes = fixture(
            "CREATE TABLE items(n INTEGER, label TEXT);
            WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<100)
            INSERT INTO items SELECT n, hex(zeroblob(200)) FROM seq;",
        );
        let tree = parse(&bytes).unwrap();
        let rows = tree["tables"][0]["sample_rows"].as_array().unwrap();
        assert_eq!(rows.len(), MAX_ROWS);
        assert!(rows.iter().all(|r| r.get("label").is_none()));
    }

    #[test]
    fn skips_virtual_and_shadow_tables_when_fts5_available() {
        let db = Connection::open_in_memory().unwrap();
        if db
            .execute_batch("CREATE VIRTUAL TABLE probe USING fts5(body)")
            .is_err()
        {
            return;
        }
        let bytes = fixture(
            "CREATE VIRTUAL TABLE docs USING fts5(body); INSERT INTO docs VALUES('omitted');",
        );
        assert_eq!(parse(&bytes).unwrap(), json!({"tables": []}));
    }

    #[test]
    fn rejects_invalid_input_and_expired_budget() {
        assert!(parse(b"not a database").is_err());
        let mut bytes = vec![0; 512];
        bytes[..16].copy_from_slice(b"SQLite format 3\0");
        assert!(parse(&bytes).is_err());
        assert!(check_time(Instant::now()).is_err());
    }
}
