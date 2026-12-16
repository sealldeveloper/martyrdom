use crate::{Context, Error, emit};
use rusqlite::{Connection, OpenFlags, limits::Limit};
use serde_json::{Value, json};
use std::io::Write;

pub fn parse(c: &mut Context, app: &str, bytes: &[u8]) -> Result<(), Error> {
    c.record()?;
    let mut fields = if !bytes.starts_with(b"SQLite format 3\0") {
        json!({"state":"opaque"})
    } else if bytes.len() < 512 {
        json!({"state":"invalid_header"})
    } else {
        match summarize(c, bytes) {
            Ok(summary) => summary,
            Err(Error::Sqlite(rusqlite::Error::SqliteFailure(e, _)))
                if matches!(
                    e.code,
                    rusqlite::ErrorCode::DatabaseCorrupt
                        | rusqlite::ErrorCode::NotADatabase
                        | rusqlite::ErrorCode::Unknown
                        | rusqlite::ErrorCode::TooBig
                ) =>
            {
                json!({"state":"unreadable"})
            }
            Err(e) => return Err(e),
        }
    };
    fields["size_bytes"] = json!(bytes.len());
    emit(c, app, "app.sqlite_store", "$store", fields, None)
}

// Open a private snapshot, never the source URI or its journals. Only query
// database properties and aggregate catalog counts, never application rows.
fn summarize(c: &Context, bytes: &[u8]) -> Result<Value, Error> {
    let mut snapshot = tempfile::NamedTempFile::new()?;
    snapshot.write_all(bytes)?;
    snapshot.flush()?;
    let mut uri =
        url::Url::from_file_path(snapshot.path()).map_err(|_| Error::Unsafe("snapshot URI"))?;
    uri.set_query(Some("mode=ro&immutable=1"));
    let mut db = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 1024 * 1024)?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 65536)?;
    db.set_limit(Limit::SQLITE_LIMIT_COLUMN, 256)?;
    db.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 64)?;
    let guard = c.guard.clone();
    db.progress_handler(1000, Some(move || guard.check().is_err()))?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048;")?;
    let property = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0));
    let size = property("PRAGMA page_size")?;
    let pages = property("PRAGMA page_count")?;
    if !(512..=65536).contains(&size) || pages.checked_mul(size) != Some(bytes.len() as i64) {
        return Ok(json!({"state":"invalid_header"}));
    }
    let (tables,indexes,views,triggers):(i64,i64,i64,i64)=db.query_row("SELECT count(*) FILTER(WHERE type='table'),count(*) FILTER(WHERE type='index'),count(*) FILTER(WHERE type='view'),count(*) FILTER(WHERE type='trigger') FROM main.sqlite_schema",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    Ok(
        json!({"state":"readable","page_size":size,"page_count":pages,"user_version":property("PRAGMA user_version")?,"table_count":tables,"index_count":indexes,"view_count":views,"trigger_count":triggers}),
    )
}
