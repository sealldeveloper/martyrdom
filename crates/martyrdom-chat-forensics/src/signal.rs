//! Plain, path-backed SQLite snapshots only. Stock SQLCipher stores are never decrypted.
use crate::{input, model::*};
use rusqlite::{Connection, OpenFlags, Row, types::ValueRef};
use serde_json::Value;
use std::{
    collections::HashSet,
    io::Read,
    path::{Path, PathBuf},
};
const FORMAT: &str = "signal-readable-sqlite";

pub fn parse_path(c: &mut Context<'_>, path: &Path) -> Result<(), Error> {
    c.guard.check()?;
    // Pin the exact regular file before inspecting it. SQLite receives an fd path
    // on Unix, so it cannot resolve a replaced source pathname. On Windows the
    // pinned handle denies write/delete sharing while SQLite opens the same path.
    let mut pinned = input::open_regular_nofollow(path)?;
    let before = pinned.metadata()?;
    #[cfg(windows)]
    let before_identity = file_identity(&pinned)?;
    let len = before.len();
    if len > c.config.max_input_bytes {
        return Err(Error::Limit("input bytes"));
    }
    c.stats.bytes_read = len;
    let mut header = [0u8; 16];
    let read = pinned.read(&mut header)?;
    if read != header.len() || &header != b"SQLite format 3\0" {
        return c.store("unsupported","signal-opaque-store","opaque_not_decrypted: not a readable SQLite header; encryption is not inferred from filename or opaque bytes.");
    }
    let sqlite_path = pinned_sqlite_path(path, &pinned)?;
    let mut uri =
        url::Url::from_file_path(&sqlite_path).map_err(|_| Error::Unsafe("SQLite input URI"))?;
    uri.set_query(Some("mode=ro&immutable=1"));
    let mut db = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let _ = db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1024 * 1024);
    let _ = db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_SQL_LENGTH, 64 * 1024);
    let _ = db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_COLUMN, 256);
    let _ = db.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_EXPR_DEPTH, 64);
    let g = c.guard.clone();
    db.progress_handler(1000, Some(move || g.check().is_err()))?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048;")?;
    c.guard.check()?;
    let check: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if check != "ok" {
        return Err(Error::Malformed("SQLite integrity check failed"));
    }
    let page_count_raw: i64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let page_size_raw: i64 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    check_page_budget(page_count_raw, page_size_raw, c.config.max_input_bytes)?;

    let messages = table_columns(&db, "messages")?;
    let conversations = table_columns(&db, "conversations")?;
    let Some(message) = MessageSchema::from_columns(&messages) else {
        return c.store("unsupported",FORMAT,"SQLite is readable but does not match an allowlisted Signal messages/conversations schema.");
    };
    if !conversations.contains("id") || !conversations.contains("json") {
        return c.store("unsupported",FORMAT,"SQLite is readable but does not match an allowlisted Signal messages/conversations schema.");
    }
    c.warn("NO_WAL","Only the supplied immutable main database is read; WAL, SHM, keys, config, and attachments are never opened. Uncheckpointed messages may be absent.")?;
    parse_conversations(c, &db, &conversations)?;
    parse_messages(c, &db, &message)?;
    c.guard.check()?;
    drop(db);
    let after = pinned.metadata()?;
    #[cfg(windows)]
    if file_identity(&pinned)? != before_identity {
        return Err(Error::Unsafe("staged SQLite identity changed during parse"));
    }
    if after.len() != len || changed(&before, &after) {
        return Err(Error::Unsafe("staged SQLite geometry changed during parse"));
    }
    c.store("parsed",FORMAT,"Already-readable immutable main SQLite only; no decryption, keys, companions or attachment content.")
}

fn parse_conversations(
    c: &mut Context<'_>,
    db: &Connection,
    columns: &HashSet<String>,
) -> Result<(), Error> {
    let name = if columns.contains("name") {
        "name"
    } else {
        "NULL"
    };
    let kind = if columns.contains("type") {
        "type"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT id,json,{name},{kind} FROM conversations LIMIT {}",
        c.config.max_records + 1
    );
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        c.record()?;
        let id = field(row, 0)?.ok_or(Error::Malformed("Signal conversation id missing"))?;
        let json = row_json(field(row, 1)?.as_deref(), &c.guard)?;
        let loc = format!("sqlite:conversations:id:{id}");
        let mut f = obj();
        put(&mut f, "conversation_id", &id);
        let display = field(row, 2)?
            .or_else(|| scalar(json.get("name")).or_else(|| scalar(json.get("profileName"))));
        if let Some(s) = &display {
            put(&mut f, "name", s);
        }
        let conversation_type = field(row, 3)?.or_else(|| scalar(json.get("type")));
        if let Some(s) = &conversation_type {
            put(&mut f, "conversation_type", s);
        }
        if let Some(m) = json.get("members") {
            f.insert("member_ids".into(), strings(m)?);
        }
        c.emit("conversation", FORMAT, &loc, f)?;
        if conversation_type.as_deref() == Some("private") {
            let mut f = obj();
            put(&mut f, "contact_id", &id);
            if let Some(s) = &display {
                put(&mut f, "name", s);
            }
            copy(&mut f, "phone", json.get("e164"));
            c.emit("contact", FORMAT, &loc, f)?;
        }
    }
    Ok(())
}

fn parse_messages(c: &mut Context<'_>, db: &Connection, s: &MessageSchema) -> Result<(), Error> {
    let sql = format!(
        "SELECT id,{},{},{},{},{},{} FROM messages LIMIT {}",
        s.conversation,
        s.sent,
        s.received,
        s.kind,
        s.body,
        s.json,
        c.config.max_records + 1
    );
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        c.record()?;
        let id = field(row, 0)?.ok_or(Error::Malformed("Signal message id missing"))?;
        let conv = field(row, 1)?.ok_or(Error::Malformed("Signal conversation id missing"))?;
        let mut f = obj();
        put(&mut f, "message_id", &id);
        put(&mut f, "conversation_id", &conv);
        if let Some(ts) = field(row, 2)? {
            put(&mut f, "timestamp_raw", &ts);
            put(&mut f, "timestamp_format", "unix_milliseconds");
        }
        if let Some(ts) = field(row, 3)? {
            put(&mut f, "received_timestamp_raw", &ts);
        }
        if let Some(t) = field(row, 4)? {
            put(&mut f, "message_type", &t);
        }
        if !matches!(row.get_ref(5)?, ValueRef::Null | ValueRef::Text(_)) {
            return Err(Error::Malformed(
                "Signal body must be plaintext TEXT or NULL",
            ));
        }
        if let Some(body) = field(row, 5)? {
            put(&mut f, "body", &body);
        }
        put(&mut f, "content_format", "plain_text");
        let json = row_json(field(row, 6)?.as_deref(), &c.guard)?;
        copy(
            &mut f,
            "sender_id",
            json.get("sourceServiceId").or_else(|| json.get("source")),
        );
        copy(
            &mut f,
            "edited_timestamp_raw",
            json.get("editMessageTimestamp"),
        );
        copy(
            &mut f,
            "reply_to_message_id",
            json.get("quote").and_then(|q| q.get("id")),
        );
        let loc = format!("sqlite:messages:id:{id}");
        c.emit("message", FORMAT, &loc, f)?;
        if let Some(attachments) = json.get("attachments") {
            for (i, a) in array(attachments)?.iter().enumerate() {
                c.attachment(
                    FORMAT,
                    &format!("{loc}:json.attachments[{i}]"),
                    Some(&id),
                    Some(&conv),
                    a.get("path").and_then(Value::as_str),
                    a.get("fileName").and_then(Value::as_str),
                    a.get("contentType").and_then(Value::as_str),
                )?;
            }
        }
    }
    Ok(())
}

struct MessageSchema {
    conversation: &'static str,
    sent: &'static str,
    received: &'static str,
    kind: &'static str,
    body: &'static str,
    json: &'static str,
}
impl MessageSchema {
    fn from_columns(c: &HashSet<String>) -> Option<Self> {
        Some(Self {
            conversation: pick(c, &["conversationId", "conversation_id"])?,
            sent: pick(c, &["sent_at", "sentAt", "timestamp"])?,
            received: pick(c, &["received_at", "receivedAt", "received_at_ms"])?,
            kind: pick(c, &["type", "messageType"])?,
            body: pick(c, &["body"])?,
            json: pick(c, &["json"])?,
        })
    }
}
fn pick(c: &HashSet<String>, names: &[&'static str]) -> Option<&'static str> {
    names.iter().copied().find(|n| c.contains(*n))
}

fn check_page_budget(count: i64, size: i64, limit: u64) -> Result<(), Error> {
    let count = u64::try_from(count)
        .ok()
        .filter(|n| *n > 0)
        .ok_or(Error::Malformed("SQLite page count is not positive"))?;
    let size = u64::try_from(size)
        .ok()
        .filter(|n| (512..=65536).contains(n) && n.is_power_of_two())
        .ok_or(Error::Malformed("SQLite page size is invalid"))?;
    let bytes = count
        .checked_mul(size)
        .ok_or(Error::Limit("SQLite page multiplication overflow"))?;
    if bytes > limit {
        return Err(Error::Limit("SQLite pages"));
    }
    Ok(())
}
fn table_columns(db: &Connection, table: &str) -> Result<HashSet<String>, Error> {
    let mut stmt = db
        .prepare("SELECT type,sql,rootpage FROM main.sqlite_schema WHERE name=?1 COLLATE BINARY")?;
    let mut rows = stmt.query([table])?;
    let Some(row) = rows.next()? else {
        return Ok(HashSet::new());
    };
    let kind: String = row.get(0)?;
    let sql: String = row.get(1)?;
    let root: i64 = row.get(2)?;
    if rows.next()?.is_some()
        || kind != "table"
        || root <= 0
        || !sql
            .trim_start()
            .to_ascii_uppercase()
            .starts_with("CREATE TABLE")
    {
        return Ok(HashSet::new());
    }
    let query = match table {
        "messages" => "PRAGMA main.table_info(messages)",
        "conversations" => "PRAGMA main.table_info(conversations)",
        _ => return Err(Error::Malformed("unexpected table")),
    };
    let mut stmt = db.prepare(query)?;
    let mut rows = stmt.query([])?;
    let mut output = HashSet::new();
    while let Some(row) = rows.next()? {
        if output.len() >= 256 {
            return Err(Error::Limit("SQLite columns"));
        }
        output.insert(row.get::<_, String>(1)?);
    }
    Ok(output)
}
fn field(row: &Row<'_>, index: usize) -> Result<Option<String>, Error> {
    Ok(match row.get_ref(index)? {
        ValueRef::Null => None,
        ValueRef::Integer(n) => Some(n.to_string()),
        ValueRef::Text(s) => {
            if s.len() > MAX_TEXT {
                return Err(Error::Limit("SQLite field bytes"));
            }
            Some(
                std::str::from_utf8(s)
                    .map_err(|_| Error::Malformed("SQLite text is not UTF-8"))?
                    .to_owned(),
            )
        }
        _ => return Err(Error::Malformed("unsupported SQLite field type")),
    })
}
fn row_json(raw: Option<&str>, guard: &Guard) -> Result<Value, Error> {
    match raw {
        None | Some("") => Ok(Value::Object(obj())),
        Some(s) => {
            let v = input::json(s.as_bytes(), guard)?;
            if !v.is_object() {
                return Err(Error::Malformed("Signal json column must be object"));
            }
            Ok(v)
        }
    }
}

#[cfg(unix)]
fn pinned_sqlite_path(_: &Path, file: &std::fs::File) -> Result<PathBuf, Error> {
    use std::os::fd::AsRawFd;
    let base = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    Ok(PathBuf::from(format!("{base}/{}", file.as_raw_fd())))
}
#[cfg(windows)]
fn pinned_sqlite_path(path: &Path, _: &std::fs::File) -> Result<PathBuf, Error> {
    Ok(std::path::absolute(path)?)
}
#[cfg(not(any(unix, windows)))]
fn pinned_sqlite_path(_: &Path, _: &std::fs::File) -> Result<PathBuf, Error> {
    Err(Error::Unsafe("no pinned SQLite path on this platform"))
}
#[cfg(unix)]
fn changed(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() != b.dev()
        || a.ino() != b.ino()
        || a.mtime() != b.mtime()
        || a.mtime_nsec() != b.mtime_nsec()
}
#[cfg(windows)]
fn file_identity(file: &std::fs::File) -> Result<(u32, u64), Error> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut information = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: the borrowed File keeps its handle valid, and the output points to
    // sufficient writable storage. Only a successful call initializes it.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), information.as_mut_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: GetFileInformationByHandle returned success above.
    let information = unsafe { information.assume_init() };
    Ok((
        information.dwVolumeSerialNumber,
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow),
    ))
}
#[cfg(windows)]
fn changed(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    a.last_write_time() != b.last_write_time()
}
#[cfg(not(any(unix, windows)))]
fn changed(_: &std::fs::Metadata, _: &std::fs::Metadata) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::check_page_budget;
    #[cfg(windows)]
    #[test]
    fn windows_file_identity_tracks_the_open_file() {
        let first = tempfile::tempfile().unwrap();
        let second = tempfile::tempfile().unwrap();
        let cloned = first.try_clone().unwrap();
        assert_eq!(
            super::file_identity(&first).unwrap(),
            super::file_identity(&cloned).unwrap()
        );
        assert_ne!(
            super::file_identity(&first).unwrap(),
            super::file_identity(&second).unwrap()
        );
    }
    #[test]
    fn sqlite_signed_page_values_do_not_bypass_the_budget() {
        assert!(check_page_budget(1, 4096, 4096).is_ok());
        for (count, size, limit) in [
            (-1, 4096, 4096),
            (0, 4096, 4096),
            (1, -1, 4096),
            (1, 0, 4096),
            (1, 513, 4096),
            (1, 4096, 4095),
            (i64::MAX, 65536, u64::MAX),
        ] {
            assert!(check_page_budget(count, size, limit).is_err());
        }
    }
}
