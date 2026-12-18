//! Drive for desktop's SQLite *index*, not evidence of local file contents or transfers.
//! Observed `items.local_title` and `items.file_size` in a related older macOS layout:
//! Joun et al., DFRWS EU 2023. `stable_id` is additionally required by the schema gate,
//! https://dfrws.org/wp-content/uploads/2023/03/Discovering_spoliation_of_evidence_through_identifying_traces_on_deleted_files_in_macOS.pdf
//! Google's default cache parents: https://knowledge.workspace.google.com/admin/drive/advanced-drive-for-desktop-configuration
use std::{
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, types::ValueRef};
use serde_json::{Map, Value};
use crate::{model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning, PLUGIN_ID, PLUGIN_VERSION}, parser::ArtifactSink};

const MAX_DATABASE_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_ITEMS: u64 = (i64::MAX - 1) as u64;

fn unsupported(message: &str) -> PluginError { PluginError::UnsupportedInput(message.into()) }
fn malformed(message: &str) -> PluginError { PluginError::MalformedInput(message.into()) }
fn cancelled(flag: &AtomicBool) -> Result<(), PluginError> {
    if flag.load(Ordering::Relaxed) { Err(PluginError::Cancelled) } else { Ok(()) }
}

fn source(input: &InputMessage) -> Result<(String, String), PluginError> {
    let raw = input.metadata.get("source_path").or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str).ok_or_else(|| unsupported("DriveFS source path required"))?;
    if raw.len() > 4096 || raw.chars().any(char::is_control) { return Err(unsupported("invalid DriveFS source path")); }
    let normalized = raw.replace('\\', "/");
    let parts: Vec<_> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| matches!(*p, "." | "..")) || parts.len() < 7
        || !parts.last().is_some_and(|p| p.eq_ignore_ascii_case("metadata_sqlite_db")) {
        return Err(unsupported("not a DriveFS metadata database"));
    }
    let lower: Vec<_> = parts.iter().map(|p| p.to_ascii_lowercase()).collect();
    let account = parts[parts.len()-2];
    if account.is_empty() || account.len() > 32 || !account.bytes().all(|b| b.is_ascii_digit()) {
        return Err(unsupported("unrecognized DriveFS account folder"));
    }
    let root = &lower[..lower.len()-2];
    // Match the *immediate* standard cache parent, not an arbitrary directory named DriveFS.
    let windows = lower.len() == 9 && root.ends_with(&["appdata".into(), "local".into(), "google".into(), "drivefs".into()])
        && lower[0].len() == 2 && lower[0].as_bytes()[0].is_ascii_alphabetic()
        && lower[0].ends_with(':') && lower[1] == "users" && !parts[2].is_empty();
    let mac = lower.len() == 8 && root.ends_with(&["library".into(), "application support".into(), "google".into(), "drivefs".into()])
        && lower[0] == "users" && !parts[1].is_empty() && normalized.starts_with('/');
    if !windows && !mac { return Err(unsupported("not a recognized Drive for desktop cache path")); }
    let account = account.to_owned();
    Ok((normalized, account))
}

fn sqlite_error(_: rusqlite::Error) -> PluginError { malformed("invalid or unsupported DriveFS SQLite database") }
fn table_has_columns(connection: &Connection) -> Result<bool, PluginError> {
    let kind: Option<String> = connection.query_row("SELECT type FROM sqlite_master WHERE name = 'items' LIMIT 1", [], |row| row.get(0))
        .optional().map_err(sqlite_error)?;
    if kind.as_deref() != Some("table") { return Ok(false); }
    let mut stmt = connection.prepare("SELECT name FROM pragma_table_info('items')").map_err(sqlite_error)?;
    let mut columns = stmt.query([]).map_err(sqlite_error)?;
    let mut names = Vec::new();
    while let Some(row) = columns.next().map_err(sqlite_error)? {
        let name: String = row.get(0).map_err(sqlite_error)?;
        names.push(name);
        if names.len() > 256 { return Err(unsupported("DriveFS items schema exceeds supported column limit")); }
    }
    Ok(["stable_id", "local_title", "file_size"].iter().all(|name| names.iter().any(|c| c == name)))
}

/// Parse a *staged copy* only; never infer an account email, file availability, upload, or deletion.
/// The caller must select this exact source path independently of the staged filename.
pub(crate) fn parse(input: &InputMessage, config: ParseConfig, flag: &AtomicBool, sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    cancelled(flag)?;
    let (source, account) = source(input)?;
    if !input.companions.is_empty() { return Err(unsupported("DriveFS SQLite companion mapping is not supported")); }
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if !meta.file_type().is_file() { return Err(unsupported("staged DriveFS input must be a regular file")); }
    let limit = config.max_input_bytes.min(MAX_DATABASE_BYTES);
    if meta.len() > limit { return Err(PluginError::InputTooLarge { actual: meta.len(), limit }); }
    let mut header = [0_u8; 20];
    fs::File::open(&input.staged_path)?.read_exact(&mut header).map_err(|_| malformed("truncated SQLite header"))?;
    if &header[..16] != b"SQLite format 3\0" { return Err(malformed("DriveFS metadata is not SQLite")); }
    // Coordinator currently stages a single file without verified WAL mapping.
    // Fail closed rather than silently omit newer transactions or read adjacent
    // sidecars that may belong to another acquisition.
    if header[18] == 2 || header[19] == 2 {
        return Err(unsupported("DriveFS WAL-mode database requires verified companion staging"));
    }
    if header[18] != 1 || header[19] != 1 { return Err(malformed("unsupported SQLite journal header")); }
    if config.max_artifacts == 0 { return Err(PluginError::ArtifactLimit(0)); }
    sink.progress(0, Some(1), "Reading Google Drive metadata index")?;
    let immutable = !has_adjacent_journal_files(&input.staged_path);
    let connection = if let Some(uri) = sqlite_uri(&input.staged_path, immutable) {
        Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )
    } else {
        Connection::open_with_flags(
            &input.staged_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    }
    .map_err(sqlite_error)?;
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(sqlite_error)?;
    if !table_has_columns(&connection)? { return Err(unsupported("unknown DriveFS items schema")); }
    // Only schema-checked columns; no parent-path reconstruction and no dependence on
    // version-specific `is_folder`, timestamp, or cache-residency columns.
    let mut stmt = connection.prepare("SELECT rowid, stable_id, local_title, file_size FROM items ORDER BY rowid LIMIT 513")
        .map_err(|_| unsupported("DriveFS items table has no stable SQLite rowid"))?;
    let mut rows = stmt.query([]).map_err(sqlite_error)?;
    let mut stats = ParseStats::default();
    while let Some(row) = rows.next().map_err(sqlite_error)? {
        cancelled(flag)?;
        if stats.artifacts >= config.max_artifacts.min(MAX_ITEMS) {
            sink.warning(Warning { code: "INDEX_TRUNCATED".into(), message: "DriveFS indexed items exceeded the bounded artifact limit; additional rows were not examined".into() })?;
            stats.warnings += 1;
            break;
        }
        let sqlite_rowid: i64 = row.get(0).map_err(sqlite_error)?;
        let stable_id = match row.get_ref(1).map_err(sqlite_error)? {
            ValueRef::Integer(n) => n.to_string(),
            ValueRef::Text(bytes) => match std::str::from_utf8(bytes) { Ok(s) if !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control) => s.into(), _ => continue },
            _ => continue,
        };
        let title = match row.get_ref(2).map_err(sqlite_error)? {
            ValueRef::Text(bytes) => match std::str::from_utf8(bytes) { Ok(s) if !s.is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control) => s, _ => continue },
            _ => continue,
        };
        let mut attributes = Map::new();
        attributes.insert("client".into(), Value::String("Google Drive for desktop".into()));
        attributes.insert("sqlite_table".into(), Value::String("items".into()));
        attributes.insert("sqlite_rowid".into(), Value::Number(sqlite_rowid.into()));
        attributes.insert("account_folder_id".into(), Value::String(account.clone()));
        attributes.insert("stable_id".into(), Value::String(stable_id));
        attributes.insert("local_title".into(), Value::String(title.into()));
        if let ValueRef::Integer(size) = row.get_ref(3).map_err(sqlite_error)? {
            if size >= 0 { attributes.insert("indexed_file_size".into(), Value::Number(size.into())); }
        }
        attributes.insert("evidence_scope".into(), Value::String("drivefs_index_metadata_only".into()));
        attributes.insert("local_content_verified".into(), Value::Bool(false));
        attributes.insert("sync_activity_claim".into(), Value::Bool(false));
        sink.artifact(Artifact { artifact_type: "cloud.indexed_item".into(), category: "configuration".into(),
            timestamp: None, attributes, sensitivity: "private".into(),
            provenance: Provenance { source: source.clone(), format: "drivefs-metadata-sqlite".into(),
                // No JSON pointer applies to a SQLite row; exact row location is in attributes.
                json_pointer: String::new(), parser: PLUGIN_ID.into(), parser_version: PLUGIN_VERSION.into() } })?;
        stats.artifacts += 1;
    }
    stats.formats.insert("drivefs-metadata-sqlite".into(), stats.artifacts);
    sink.progress(1, Some(1), "Parsed Google Drive metadata index")?;
    Ok(stats)
}

fn has_adjacent_journal_files(path: &Path) -> bool {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut candidate: OsString = path.as_os_str().to_owned();
        candidate.push(suffix);
        if fs::symlink_metadata(PathBuf::from(candidate)).is_ok() {
            return true;
        }
    }
    false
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::CollectingSink;
    use std::{path::PathBuf, sync::atomic::AtomicBool};
    fn fixture() -> (tempfile::TempDir, InputMessage) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("metadata_sqlite_db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE items (stable_id TEXT, local_title TEXT, file_size INTEGER, secret TEXT); INSERT INTO items VALUES ('id-one', 'file.txt', 12, 'do-not-emit');").unwrap();
        drop(db);
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::String("C:/Users/example/AppData/Local/Google/DriveFS/12345/metadata_sqlite_db".into()));
        (tmp, InputMessage { input_id: "one".into(), object_id: None, staged_path: path, companions: vec![], metadata })
    }
    #[test]
    fn indexed_item_is_not_transfer_or_local_content() {
        let (_tmp, input) = fixture();
        let mut sink = CollectingSink::default();
        let stats = parse(&input, ParseConfig { max_artifacts: 10, max_input_bytes: MAX_DATABASE_BYTES }, &AtomicBool::new(false), &mut sink).unwrap();
        assert_eq!(stats.artifacts, 1);
        assert_eq!(sink.artifacts[0].attributes["account_folder_id"], "12345");
        assert_eq!(sink.artifacts[0].attributes["local_title"], "file.txt");
        assert_eq!(sink.artifacts[0].attributes["local_content_verified"], false);
        assert_eq!(sink.artifacts[0].attributes["sqlite_rowid"], 1);
        assert_eq!(sink.artifacts[0].attributes["sqlite_table"], "items");
        assert!(sink.artifacts[0].provenance.json_pointer.is_empty());
        assert_eq!(sink.artifacts[0].timestamp, None);
        assert!(!serde_json::to_string(&sink.artifacts).unwrap().contains("do-not-emit"));
    }
    #[test]
    fn path_guard_and_unknown_schema() {
        let (_tmp, mut input) = fixture();
        for wrong in ["C:/Users/example/Downloads/DriveFS/12345/metadata_sqlite_db", "/Users/example/Library/Application Support/Google/DriveFS/../12345/metadata_sqlite_db", "C:/Users/example/AppData/Local/Google/DriveFS/letters/metadata_sqlite_db", "C:/Users/example/extra/AppData/Local/Google/DriveFS/12345/metadata_sqlite_db", "1:/Users/example/AppData/Local/Google/DriveFS/12345/metadata_sqlite_db", "/Users/example/extra/Library/Application Support/Google/DriveFS/12345/metadata_sqlite_db"] {
            input.metadata.insert("source_path".into(), Value::String(wrong.into()));
            assert!(matches!(parse(&input, ParseConfig { max_artifacts: 10, max_input_bytes: MAX_DATABASE_BYTES }, &AtomicBool::new(false), &mut CollectingSink::default()), Err(PluginError::UnsupportedInput(_))), "{wrong}");
        }
        input.metadata.insert("source_path".into(), Value::String("/Users/example/Library/Application Support/Google/DriveFS/12345/metadata_sqlite_db".into()));
        assert!(source(&input).is_ok());
        let path = PathBuf::from(&input.staged_path);
        Connection::open(&path).unwrap().execute_batch("DROP TABLE items; CREATE TABLE items (secret TEXT);").unwrap();
        assert!(matches!(parse(&input, ParseConfig { max_artifacts: 10, max_input_bytes: MAX_DATABASE_BYTES }, &AtomicBool::new(false), &mut CollectingSink::default()), Err(PluginError::UnsupportedInput(_))));
    }
    #[test]
    fn wal_mode_fails_closed_without_verified_sidecar_mapping() {
        let (_tmp, input) = fixture();
        let db = Connection::open(&input.staged_path).unwrap();
        db.pragma_update(None, "journal_mode", "WAL").unwrap();
        // The source is already WAL-mode, even if no WAL transaction is pending.
        let result = parse(&input, ParseConfig { max_artifacts: 10, max_input_bytes: MAX_DATABASE_BYTES }, &AtomicBool::new(false), &mut CollectingSink::default());
        assert!(matches!(result, Err(PluginError::UnsupportedInput(_))));
    }
}
