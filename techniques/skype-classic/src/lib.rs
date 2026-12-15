//! Offline, default-off legacy Skype *desktop* main.db worker. This is neither
//! a Skype 8/Store parser nor a SQLite WAL reconstruction utility.
pub mod protocol;
mod reader;

use std::{collections::HashSet, path::PathBuf, sync::atomic::{AtomicBool, Ordering}, time::{Duration, Instant}};
use rusqlite::{Connection, MAIN_DB, limits::Limit, types::ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const ID: &str = "org.martyrdom.chat.skype-classic";
const MAX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ROWS: i64 = 1000;
const MAX_BODY: usize = 2048;
const MAX_ID: usize = 256;

#[derive(Debug)]
pub enum Error { Protocol, Metadata, Unsafe, Limit, Changed, Malformed, Cancelled, Output, Io(std::io::Error) }
impl Error {
    pub fn code(&self) -> &'static str { match self {
        Self::Protocol => "PROTOCOL_ERROR", Self::Metadata => "INVALID_METADATA", Self::Unsafe => "UNSAFE_INPUT",
        Self::Limit => "LIMIT_EXCEEDED", Self::Changed => "INPUT_CHANGED", Self::Malformed => "MALFORMED_EVIDENCE",
        Self::Cancelled => "CANCELLED", Self::Output => "OUTPUT_LIMIT", Self::Io(_) => "IO_ERROR",
    } }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.code()) }
}
impl From<std::io::Error> for Error { fn from(e: std::io::Error) -> Self { Self::Io(e) } }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub input_id: String,
    pub staged_path: PathBuf,
    #[serde(default)] pub object_id: Option<Value>,
    #[serde(default)] pub companions: Vec<PathBuf>,
    #[serde(default)] pub metadata: Map<String, Value>,
}
#[derive(Debug, Clone, Copy)]
pub struct Config { pub max_input_bytes: u64 }
impl Default for Config { fn default() -> Self { Self { max_input_bytes: MAX_BYTES } } }
impl Config {
    pub fn from_json(value: &Value) -> Result<Self, Error> {
        let fields = value.as_object().ok_or(Error::Metadata)?;
        if fields.keys().any(|k| k != "maxInputBytes") { return Err(Error::Metadata); }
        let max_input_bytes = match fields.get("maxInputBytes") {
            None => MAX_BYTES, Some(v) => v.as_u64().filter(|n| (1..=MAX_BYTES).contains(n)).ok_or(Error::Metadata)?,
        };
        Ok(Self { max_input_bytes })
    }
}
#[derive(Default, Serialize)]
pub struct Stats { pub artifacts: u64, pub messages: u64, pub records_seen: u64, pub bytes_read: u64, pub warnings: u64 }
#[derive(Serialize)]
pub struct Artifact {
    #[serde(rename="type")] pub kind: &'static str,
    pub category: &'static str,
    pub sensitivity: &'static str,
    pub attributes: Value,
    pub provenance: Value,
    #[serde(skip_serializing_if="Option::is_none")] pub timestamp: Option<String>,
}
pub enum Observation { Warning(&'static str, &'static str), Artifact(Artifact) }
fn warn(observations: &mut Vec<Observation>, stats: &mut Stats, code: &'static str, message: &'static str) {
    observations.push(Observation::Warning(code, message)); stats.warnings += 1;
}

/// Require the coordinator's original source_path, not the staged filename or
/// legacy sourcePath alias. Match exactly one user and one Skype profile.
pub fn admissible_source(source: &str) -> bool {
    if source.is_empty() || source.len() > 4096 || source.chars().any(char::is_control) { return false; }
    if source.starts_with("\\\\") || source.starts_with("//") { return false; }
    let drive = source.as_bytes().get(1) == Some(&b':');
    if drive && (!source.as_bytes()[0].is_ascii_alphabetic() || !matches!(source.as_bytes().get(2), Some(b'/' | b'\\'))) {
        return false;
    }
    // The coordinator supplies image-relative `Users/...` for directory evidence;
    // an image-root `/Users/...` or drive-root path is also admissible.
    // Never infer origin from a staged filename or an arbitrary suffix path.
    if !drive && source.starts_with('\\') { return false; }
    // No mixed separators, alternate streams, encoded or dot segments.
    if drive && source.contains('/') && source.contains('\\') { return false; }
    if !drive && source.contains('\\') { return false; }
    let path = if drive { &source[3..] } else { source.strip_prefix('/').unwrap_or(source) };
    if path.contains(':') || path.contains('%') { return false; }
    let separator = if drive && source.as_bytes()[2] == b'\\' { '\\' } else { '/' };
    let p: Vec<_> = path.split(separator).collect();
    p.len() == 7 && p.iter().all(|v| !v.is_empty() && *v != "." && *v != ".."
        && v.len() <= 255 && !v.contains(['<','>','"','|','?','*']) && !v.ends_with(['.', ' ']))
        && p[0].eq_ignore_ascii_case("Users") && p[2].eq_ignore_ascii_case("AppData")
        && p[3].eq_ignore_ascii_case("Roaming") && p[4].eq_ignore_ascii_case("Skype")
        && p[6].eq_ignore_ascii_case("main.db")
}
fn declared_size(meta: &Map<String, Value>) -> Result<Option<u64>, Error> {
    meta.get("size").map(|v| v.as_u64().or_else(|| {
        let s = v.as_str()?;
        (s.len() <= 20 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten()
    }).ok_or(Error::Metadata)).transpose()
}

pub fn parse(input: &Input, config: Config, cancelled: &AtomicBool) -> Result<(Stats, Vec<Observation>), Error> {
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    if !input.companions.is_empty() || input.metadata.keys().any(|k| {
        let k = k.to_ascii_lowercase();
        k.contains("companion") || k.contains("sidecar") || k.contains("partial") || k.contains("materialization")
    }) { return Err(Error::Unsafe); }
    let source = input.metadata.get("source_path").and_then(Value::as_str).ok_or(Error::Metadata)?;
    if !admissible_source(source) { return Err(Error::Unsafe); }
    if input.metadata.get("sourcePath").is_some_and(|v| v.as_str() != Some(source)) { return Err(Error::Metadata); }
    if input.metadata.get("basename").is_some_and(|v| v.as_str().is_none_or(|s| !s.eq_ignore_ascii_case("main.db"))) {
        return Err(Error::Metadata);
    }
    let size = declared_size(&input.metadata)?;
    if size.is_some_and(|n| n > config.max_input_bytes.min(MAX_BYTES)) { return Err(Error::Limit); }
    let bytes = reader::read(&input.staged_path, config.max_input_bytes.min(MAX_BYTES), size)?;
    let mut stats = Stats { bytes_read: bytes.len() as u64, ..Stats::default() };
    if bytes.len() < 512 || !bytes.starts_with(b"SQLite format 3\0") || bytes[18] != 1 || bytes[19] != 1 {
        // WAL-mode standalone copies cannot claim journal completeness.
        return Err(Error::Malformed);
    }
    let pagesize = u16::from_be_bytes([bytes[16], bytes[17]]);
    let pagesize = if pagesize == 1 { 65536 } else { pagesize as usize };
    if !(512..=65536).contains(&pagesize) || !pagesize.is_power_of_two() || bytes.len() % pagesize != 0 {
        return Err(Error::Malformed);
    }
    let mut db = Connection::open_in_memory().map_err(|_| Error::Malformed)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 8192).map_err(|_| Error::Malformed)?;
    db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 65536).map_err(|_| Error::Malformed)?;
    db.set_limit(Limit::SQLITE_LIMIT_COLUMN, 256).map_err(|_| Error::Malformed)?;
    db.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 64).map_err(|_| Error::Malformed)?;
    // sqlite3_deserialize READONLY takes an owned copy into SQLite memory;
    // neither the source path nor a temporary on-disk snapshot is opened.
    db.deserialize_read_exact(MAIN_DB, bytes.as_slice(), bytes.len(), true).map_err(|_| Error::Malformed)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let cancelled_ptr = cancelled as *const AtomicBool as usize;
    db.progress_handler(500, Some(move || {
        // The callback's lifetime is limited to db; parse's borrowed flag outlives db.
        let flag = unsafe { &*(cancelled_ptr as *const AtomicBool) };
        flag.load(Ordering::Relaxed) || Instant::now() >= deadline
    })).map_err(|_| Error::Malformed)?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048;")
        .map_err(|_| Error::Malformed)?;
    let check: String = db.query_row("PRAGMA quick_check(1)", [], |row| row.get(0)).map_err(|_| Error::Malformed)?;
    if check != "ok" { return Err(Error::Malformed); }
    // Schema gate: SQLite objects must be actual ordinary tables, never views
    // or virtual-table modules. Query exactly five allowlisted message fields.
    for name in ["Messages", "Chats", "Conversations"] {
        let schema: String = db.query_row("SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?1", [name], |r| r.get(0))
            .map_err(|_| Error::Malformed)?;
        if !schema.trim_start().to_ascii_lowercase().starts_with("create table") { return Err(Error::Malformed); }
    }
    let mut columns = HashSet::new();
    let mut column_stmt = db.prepare("PRAGMA main.table_info('Messages')").map_err(|_| Error::Malformed)?;
    let mut column_rows = column_stmt.query([]).map_err(|_| Error::Malformed)?;
    while let Some(row) = column_rows.next().map_err(|_| Error::Malformed)? {
        columns.insert(row.get::<_,String>(1).map_err(|_| Error::Malformed)?.to_ascii_lowercase());
    }
    if !["id", "timestamp", "author", "from_dispname", "chatname", "body_xml"].iter().all(|x| columns.contains(*x)) {
        return Err(Error::Malformed);
    }
    drop(column_rows); drop(column_stmt);
    let mut observations = Vec::new();
    let mut bad_body = false;
    let mut bad_time = false;
    let mut bad_id = false;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let mut stmt = db.prepare("SELECT id, timestamp, author, chatname, body_xml FROM main.Messages ORDER BY id LIMIT ?1")
        .map_err(|_| Error::Malformed)?;
    let mut rows = stmt.query([MAX_ROWS + 1]).map_err(|_| Error::Malformed)?;
    while let Some(row) = rows.next().map_err(|_| Error::Malformed)? {
        if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
        stats.records_seen += 1;
        if stats.records_seen > MAX_ROWS as u64 {
            warn(&mut observations, &mut stats, "ROW_LIMIT", "Only the first 1000 ordered messages were inspected; this is not a complete conversation history.");
            break;
        }
        let id: i64 = match row.get(0) { Ok(n) if n > 0 => n, _ => { bad_id = true; continue; } };
        let timestamp: i64 = match row.get(1) { Ok(n) if (946684800..=4102444800).contains(&n) => n, _ => { bad_time = true; continue; } };
        let author = row.get_ref(2).map_err(|_| Error::Malformed)?.as_str().ok().and_then(|s| safe_identity(s, MAX_ID));
        let chatname = row.get_ref(3).map_err(|_| Error::Malformed)?.as_str().ok().and_then(|s| safe_identity(s, MAX_ID));
        let body = match row.get_ref(4).map_err(|_| Error::Malformed)? {
            ValueRef::Text(data) => std::str::from_utf8(data).ok().and_then(safe_body),
            _ => None,
        };
        if body.is_none() { bad_body = true; }
        let mut fields = json!({"service":"skype_classic", "schema_version":"1", "message_id":id.to_string(),
            "timestamp_raw":timestamp.to_string(), "timestamp_format":"unix_seconds", "source_file":source,
            "record_locator":format!("Messages/id={id}"), "snapshot_scope":"main_db_only_no_wal_or_sidecars"});
        if let Some(author) = author { fields["author"] = json!(author); }
        if let Some(chatname) = chatname { fields["conversation_id"] = json!(chatname); }
        if let Some(body) = body { fields["body"] = json!(body); fields["content_format"] = json!("plain_text"); }
        let normalized = chrono::DateTime::<chrono::Utc>::from_timestamp(timestamp, 0)
            .ok_or(Error::Malformed)?.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        observations.push(Observation::Artifact(Artifact { kind: "chat.message", category: "communications", sensitivity: "private",
            provenance: json!({"source":source,"parser":ID,"parserVersion":env!("CARGO_PKG_VERSION"),
                "format":"legacy_skype_main_db","locator":format!("Messages/id={id}"),"snapshotSha256":hash,
                "scope":"standalone_main_db_no_wal_completeness_claim"}),
            attributes: fields, timestamp: Some(normalized) }));
        stats.artifacts += 1; stats.messages += 1;
    }
    if stats.records_seen == 0 { warn(&mut observations, &mut stats, "NO_MESSAGES_IN_SNAPSHOT", "No message rows were observed in this standalone snapshot; absence elsewhere is not inferred."); }
    if bad_id { warn(&mut observations, &mut stats, "INVALID_MESSAGE_ID", "Some rows lacked a positive integer message identifier and were skipped."); }
    if bad_time { warn(&mut observations, &mut stats, "INVALID_TIMESTAMP", "Some timestamps were invalid or outside the supported 2000–2100 POSIX-second range; rows were skipped."); }
    if bad_body { warn(&mut observations, &mut stats, "BODY_OMITTED", "Some message bodies were nontext, markup, too long or unsafe; only safe plain text is emitted."); }
    warn(&mut observations, &mut stats, "SNAPSHOT_ONLY", "Only an offline standalone main.db snapshot was read; WAL/sidecars and deleted or incomplete messages were not assessed.");
    Ok((stats, observations))
}

fn safe_identity(s: &str, limit: usize) -> Option<&str> {
    if s.is_empty() || s.len() > limit || s.chars().any(char::is_control) || s.contains(['<','>','\\']) || secret_like(s) { None } else { Some(s) }
}
fn safe_body(s: &str) -> Option<&str> {
    if s.is_empty() || s.len() > MAX_BODY || s.contains(['<','>','&']) || s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
        || secret_like(s) { None } else { Some(s) }
}
fn secret_like(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    ["password", "passwd", "secret", "token", "cookie", "bearer", "authorization", "apikey", "api_key", "access_key", "private key", "private_key", "session", "oauth", "jwt", "http://", "https://", "skype:", "-----begin", "ghp_", "gho_", "xoxb-", "sk_live_"].iter().any(|word| lower.contains(word))
        || lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|part| part.starts_with("akia") && part.len() >= 20)
        || s.split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
            .any(|part| part.len() >= 40 && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)))
}
