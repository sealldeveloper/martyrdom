//! Plain SQLite snapshots only. Stock SQLCipher stores are never decrypted.
use std::{collections::HashSet, io::Write};
use rusqlite::{Connection, OpenFlags, Row, types::ValueRef};
use serde_json::Value;
use crate::{input, model::*};
const FORMAT: &str = "signal-readable-sqlite";

pub fn parse(c: &mut Context<'_>, bytes: &[u8]) -> Result<(), Error> {
    if !bytes.starts_with(b"SQLite format 3\0") {
        return c.store("unsupported","signal-opaque-store","opaque_not_decrypted: not a readable SQLite header; encryption is not inferred from filename or opaque bytes.");
    }
    // A private byte-for-byte snapshot prevents SQLite from reopening source names
    // or reading undeclared -wal/-shm companions. Immutable read-only mode ignores
    // journals; therefore the result deliberately excludes uncheckpointed WAL data.
    let mut snapshot = tempfile::NamedTempFile::new()?;
    snapshot.write_all(bytes)?; snapshot.flush()?;
    let mut uri = url::Url::from_file_path(snapshot.path()).map_err(|_| Error::Unsafe("temporary snapshot URI"))?;
    uri.set_query(Some("mode=ro&immutable=1"));
    let mut db = Connection::open_with_flags(uri.as_str(),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    let _ = db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH,1024*1024);
    let _ = db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_SQL_LENGTH,64*1024);
    let _ = db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_COLUMN,256);
    let _ = db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_EXPR_DEPTH,64);
    let g = c.guard.clone();
    db.progress_handler(1000,Some(move || g.check().is_err()))?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048;")?;
    c.guard.check()?;
    let check: String = db.query_row("PRAGMA quick_check(1)",[],|r| r.get(0))?;
    if check != "ok" { return Err(Error::Malformed("SQLite integrity check failed")); }
    let page_count_raw: i64 = db.query_row("PRAGMA page_count",[],|r|r.get(0))?;
    let page_size_raw: i64 = db.query_row("PRAGMA page_size",[],|r|r.get(0))?;
    check_page_budget(page_count_raw,page_size_raw,c.config.max_input_bytes)?;
    let messages = columns(&db,"messages")?;
    let conversations = columns(&db,"conversations")?;
    if !["id","conversationId","sent_at","received_at","type","body","json"].iter().all(|s| messages.contains(*s)) || !["id","json"].iter().all(|s| conversations.contains(*s)) {
        return c.store("unsupported",FORMAT,"SQLite is readable but does not match the supported Signal messages/conversations schema.");
    }
    c.warn("NO_WAL","Only the supplied main database snapshot is read; WAL, SHM, keys, config, and attachments are never opened. Uncheckpointed messages may be absent.")?;
    let name = if conversations.contains("name") { "name" } else { "NULL" };
    let kind = if conversations.contains("type") { "type" } else { "NULL" };
    let sql = format!("SELECT id,json,{name},{kind} FROM conversations LIMIT {}",c.config.max_records+1);
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        c.record()?;
        let id = field(row,0)?.ok_or(Error::Malformed("Signal conversation id missing"))?;
        let raw = field(row,1)?;
        let json = row_json(raw.as_deref(),&c.guard)?;
        let loc = format!("sqlite:conversations:id:{id}");
        let mut f = obj(); put(&mut f,"conversation_id",&id);
        let display = field(row,2)?.or_else(|| scalar(json.get("name")).or_else(|| scalar(json.get("profileName"))));
        if let Some(s) = &display { put(&mut f,"name",s); }
        let conversation_type = field(row,3)?.or_else(|| scalar(json.get("type")));
        if let Some(s) = &conversation_type { put(&mut f,"conversation_type",s); }
        if let Some(m) = json.get("members") { f.insert("member_ids".into(),strings(m)?); }
        c.emit("conversation",FORMAT,&loc,f)?;
        if conversation_type.as_deref() == Some("private") {
            let mut f = obj(); put(&mut f,"contact_id",&id);
            if let Some(s) = &display { put(&mut f,"name",s); }
            copy(&mut f,"phone",json.get("e164"));
            c.emit("contact",FORMAT,&loc,f)?;
        }
    }
    let sql = format!("SELECT id,conversationId,sent_at,received_at,type,body,json FROM messages LIMIT {}",c.config.max_records+1);
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        c.record()?;
        let id = field(row,0)?.ok_or(Error::Malformed("Signal message id missing"))?;
        let conv = field(row,1)?.ok_or(Error::Malformed("Signal conversationId missing"))?;
        let mut f = obj(); put(&mut f,"message_id",&id); put(&mut f,"conversation_id",&conv);
        if let Some(ts) = field(row,2)? { put(&mut f,"timestamp_raw",&ts); put(&mut f,"timestamp_format","unix_milliseconds"); }
        if let Some(ts) = field(row,3)? { put(&mut f,"received_timestamp_raw",&ts); }
        if let Some(t) = field(row,4)? { put(&mut f,"message_type",&t); }
        if !matches!(row.get_ref(5)?,ValueRef::Null|ValueRef::Text(_)) { return Err(Error::Malformed("Signal body must be plaintext TEXT or NULL")); }
        if let Some(body) = field(row,5)? { put(&mut f,"body",&body); }
        put(&mut f,"content_format","plain_text");
        let raw = field(row,6)?;
        let json = row_json(raw.as_deref(),&c.guard)?;
        copy(&mut f,"sender_id",json.get("sourceServiceId").or_else(|| json.get("source")));
        copy(&mut f,"edited_timestamp_raw",json.get("editMessageTimestamp"));
        copy(&mut f,"reply_to_message_id",json.get("quote").and_then(|q| q.get("id")));
        let loc = format!("sqlite:messages:id:{id}");
        c.emit("message",FORMAT,&loc,f)?;
        if let Some(attachments) = json.get("attachments") {
            for (i,a) in array(attachments)?.iter().enumerate() {
                c.attachment(FORMAT,&format!("{loc}:json.attachments[{i}]"),Some(&id),Some(&conv),a.get("path").and_then(Value::as_str),a.get("fileName").and_then(Value::as_str),a.get("contentType").and_then(Value::as_str))?;
            }
        }
    }
    c.guard.check()?;
    c.store("parsed",FORMAT,"Already-readable main SQLite only; no decryption, keys, companions or attachment content.")
}
fn check_page_budget(count: i64, size: i64, limit: u64) -> Result<(),Error> {
    let count = u64::try_from(count).ok().filter(|n| *n > 0).ok_or(Error::Malformed("SQLite page count is not positive"))?;
    let size = u64::try_from(size).ok().filter(|n| (512..=65536).contains(n) && n.is_power_of_two()).ok_or(Error::Malformed("SQLite page size is invalid"))?;
    let bytes = count.checked_mul(size).ok_or(Error::Limit("SQLite page multiplication overflow"))?;
    if bytes > limit { return Err(Error::Limit("SQLite pages")); }
    Ok(())
}
fn columns(db: &Connection, table: &str) -> Result<HashSet<String>, Error> {
    // Only these two exact ordinary tables are admitted. Views/virtual tables
    // cannot substitute executable or arbitrary queries for message rows.
    let mut stmt = db.prepare("SELECT type,sql FROM sqlite_schema WHERE name=?1")?;
    let mut rows = stmt.query([table])?;
    let Some(row) = rows.next()? else { return Ok(HashSet::new()); };
    let kind: String = row.get(0)?;
    let sql: String = row.get(1)?;
    if kind != "table" || !sql.trim_start().to_ascii_uppercase().starts_with("CREATE TABLE") { return Ok(HashSet::new()); }
    let query = match table { "messages" => "PRAGMA table_info(messages)", "conversations" => "PRAGMA table_info(conversations)", _ => return Err(Error::Malformed("unexpected table")) };
    let mut stmt = db.prepare(query)?;
    let mut rows = stmt.query([])?;
    let mut output = HashSet::new();
    while let Some(row) = rows.next()? {
        if output.len() >= 256 { return Err(Error::Limit("SQLite columns")); }
        output.insert(row.get::<_,String>(1)?);
    }
    Ok(output)
}
fn field(row: &Row<'_>, index: usize) -> Result<Option<String>, Error> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(n) => Some(n.to_string()),
        ValueRef::Text(s) => {
            if s.len() > MAX_TEXT { return Err(Error::Limit("SQLite field bytes")); }
            Some(std::str::from_utf8(s).map_err(|_| Error::Malformed("SQLite text is not UTF-8"))?.to_owned())
        },
        // REAL cannot preserve IDs losslessly and BLOBs are not chat plaintext.
        _ => return Err(Error::Malformed("unsupported SQLite field type")),
    })
}
fn row_json(raw: Option<&str>, guard: &Guard) -> Result<Value, Error> {
    match raw { None | Some("") => Ok(Value::Object(obj())), Some(s) => { let v = input::json(s.as_bytes(),guard)?; if !v.is_object() { return Err(Error::Malformed("Signal json column must be object")); } Ok(v) } }
}

#[cfg(test)]
mod tests {
    use super::check_page_budget;
    #[test]
    fn sqlite_signed_page_values_do_not_bypass_the_budget() {
        assert!(check_page_budget(1,4096,4096).is_ok());
        for (count,size,limit) in [(-1,4096,4096),(0,4096,4096),(1,-1,4096),(1,0,4096),(1,513,4096),(1,4096,4095),(i64::MAX,65536,u64::MAX)] {
            assert!(check_page_budget(count,size,limit).is_err());
        }
    }
}
