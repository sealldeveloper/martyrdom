use crate::model::provenance;
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit, warning,
};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, MAIN_DB, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsString,
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const HEADER: &[u8; 16] = b"SQLite format 3\0";
const TABLES: &[(&str, &str, &str)] = &[
    ("genp", "os.keychain_item", "generic-password"),
    ("inet", "os.keychain_item", "internet-password"),
    ("cert", "os.certificate", "certificate"),
    ("keys", "os.cryptographic_key", "cryptographic-key"),
];
const COMMON: &[&str] = &["cdat", "mdat", "agrp", "pdmn", "sync", "tomb", "UUID"];
const CERT: &[&str] = &["ctyp", "cenc"];
const KEYS: &[&str] = &[
    "kcls", "bsiz", "esiz", "sdat", "edat", "perm", "priv", "sens", "asen", "extr", "encr", "decr",
    "drve", "sign", "vrfy", "wrap", "unwp",
];

pub fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    validate_header(&input.staged_path)?;
    let companions = collect_companions(input, &cancelled)?;
    let (_dir, mut conn, blob_conn, total) = if companions.is_empty()
        && let Some(uri) = sqlite_immutable_uri(&input.staged_path)
    {
        let meta = std::fs::symlink_metadata(&input.staged_path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::Malformed(format!(
                "SQLite component {} is not a regular file",
                input.staged_path.display()
            )));
        }
        if meta.len() > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: meta.len(),
                limit: config.max_input_bytes,
            });
        }
        let conn = open_immutable(&uri, &cancelled)?;
        let blob_conn = open_immutable(&uri, &cancelled)?;
        (None, conn, blob_conn, meta.len())
    } else {
        let dir = tempfile::Builder::new()
            .prefix("martyrdom-macos-keychain-")
            .tempdir()?;
        let (db, total) = copy_database(input, &companions, dir.path(), config, &cancelled)?;
        let conn = open(&db, &cancelled)?;
        let blob_conn = open(&db, &cancelled)?;
        (Some(dir), conn, blob_conn, total)
    };
    let mut stats = ParseStats {
        bytes_read: total,
        ..Default::default()
    };
    let all_tables = list_tables(&conn)?;
    let mut supported = 0;
    for &(wanted, artifact_type, item_class) in TABLES {
        check_cancelled(&cancelled)?;
        let Some(table) = all_tables
            .iter()
            .find(|name| name.eq_ignore_ascii_case(wanted))
        else {
            continue;
        };
        supported += 1;
        parse_table(
            &mut conn,
            &blob_conn,
            input,
            table,
            artifact_type,
            item_class,
            config,
            &cancelled,
            &mut stats,
            sink,
        )?;
    }
    if supported == 0 {
        return Err(PluginError::Malformed(
            "no supported modern keychain tables (genp, inet, cert, keys) were found".into(),
        ));
    }
    if stats.artifacts == 0 {
        warning(
            "NO_KEYCHAIN_ITEMS",
            "supported keychain tables contained no rows",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}
fn open(path: &Path, cancelled: &Arc<AtomicBool>) -> Result<Connection, PluginError> {
    let mut c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure_connection(&mut c, cancelled)?;
    Ok(c)
}
fn open_immutable(uri: &str, cancelled: &Arc<AtomicBool>) -> Result<Connection, PluginError> {
    let mut c = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure_connection(&mut c, cancelled)?;
    Ok(c)
}
fn configure_connection(c: &mut Connection, cancelled: &Arc<AtomicBool>) -> Result<(), PluginError> {
    let flag = cancelled.clone();
    c.progress_handler(10_000, Some(move || flag.load(Ordering::Relaxed)))?;
    c.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(|e| sqlite_error(e, cancelled))?;
    Ok(())
}
fn sqlite_immutable_uri(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let mut encoded = String::with_capacity(raw.len() + 32);
    encoded.push_str("file:");
    for byte in raw.bytes() {
        match byte {
            b'?' => encoded.push_str("%3F"),
            b'#' => encoded.push_str("%23"),
            b'%' => encoded.push_str("%25"),
            b'\\' if cfg!(windows) => encoded.push('/'),
            _ => encoded.push(byte as char),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    Some(encoded)
}
#[allow(clippy::too_many_arguments)]
fn parse_table(
    conn: &mut Connection,
    blob_conn: &Connection,
    input: &InputMessage,
    table: &str,
    artifact_type: &str,
    item_class: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let cols = columns(conn, table)?;
    let mut wanted = COMMON.to_vec();
    if table.eq_ignore_ascii_case("cert") {
        wanted.extend_from_slice(CERT);
    }
    if table.eq_ignore_ascii_case("keys") {
        wanted.extend_from_slice(KEYS);
    }
    let selected: Vec<&str> = wanted
        .into_iter()
        .filter(|c| cols.iter().any(|x| x.eq_ignore_ascii_case(c)))
        .collect();
    let has_data = cols.iter().any(|x| x.eq_ignore_ascii_case("data"));
    let mut expr = selected.iter().map(|c| quote(c)).collect::<Vec<_>>();
    if has_data {
        expr.push("length(\"data\") AS \"__data_length\"".into());
    }
    let sql = format!(
        "SELECT rowid,{} FROM {} ORDER BY rowid LIMIT {}",
        expr.join(","),
        quote(table),
        config.max_records.saturating_add(1)
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| sqlite_error(e, cancelled))?;
    let mut rows = stmt.query([]).map_err(|e| sqlite_error(e, cancelled))?;
    while let Some(row) = rows.next().map_err(|e| sqlite_error(e, cancelled))? {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let rowid: i64 = row.get(0)?;
        let mut vals = BTreeMap::<&str, Value>::new();
        for (idx, name) in selected.iter().enumerate() {
            if let Some(v) = safe_value(name, row.get_ref(idx + 1)?) {
                vals.insert(*name, v);
            }
        }
        let data_len = if has_data {
            row.get_ref(selected.len() + 1)
                .ok()
                .and_then(integer_ref)
                .and_then(|x| u64::try_from(x).ok())
        } else {
            None
        };
        let mut attrs = Map::new();
        attrs.insert("itemClass".into(), json!(item_class));
        attrs.insert("recordId".into(), json!(rowid.to_string()));
        text_attr(&mut attrs, &vals, "UUID", "uuid");
        text_attr(&mut attrs, &vals, "agrp", "accessGroup");
        text_attr(&mut attrs, &vals, "pdmn", "protectionClass");
        int_attr(&mut attrs, &vals, "sync", "synchronizable");
        int_attr(&mut attrs, &vals, "tomb", "tombstone");
        let created = time_attr(&mut attrs, &vals, "cdat", "created");
        let modified = time_attr(&mut attrs, &vals, "mdat", "modified");
        if table.eq_ignore_ascii_case("cert") {
            int_attr(&mut attrs, &vals, "ctyp", "certificateType");
            int_attr(&mut attrs, &vals, "cenc", "certificateEncoding");
        }
        if table.eq_ignore_ascii_case("keys") {
            for (s, d) in [
                ("kcls", "keyClass"),
                ("bsiz", "keySizeBits"),
                ("esiz", "effectiveSizeBits"),
                ("perm", "permissions"),
                ("priv", "isPrivate"),
                ("sens", "isSensitive"),
                ("asen", "alwaysSensitive"),
                ("extr", "isExtractable"),
                ("encr", "canEncrypt"),
                ("decr", "canDecrypt"),
                ("drve", "canDerive"),
                ("sign", "canSign"),
                ("vrfy", "canVerify"),
                ("wrap", "canWrap"),
                ("unwp", "canUnwrap"),
            ] {
                int_attr(&mut attrs, &vals, s, d);
            }
            time_attr(&mut attrs, &vals, "sdat", "startDate");
            time_attr(&mut attrs, &vals, "edat", "endDate");
        }
        if let Some(len) = data_len {
            if len > config.max_ciphertext_bytes {
                return Err(PluginError::BlobTooLarge {
                    actual: len,
                    limit: config.max_ciphertext_bytes,
                });
            }
            let hash = hash_blob(blob_conn, table, rowid, len, cancelled)?;
            attrs.insert(
                "encryptedPayload".into(),
                json!({"byteLength":len.to_string(),"sha256":hash,"content":"not-emitted"}),
            );
        }
        emit(
            Artifact {
                artifact_type: artifact_type.into(),
                category: "operating-system".into(),
                timestamp: modified.or(created),
                attributes: attrs,
                provenance: provenance(input, table, rowid),
                sensitivity: "restricted".into(),
            },
            config,
            stats,
            sink,
        )?;
        if stats.records_seen.is_multiple_of(config.progress_interval) {
            sink.progress(
                stats.records_seen,
                None,
                "inventorying macOS keychain metadata",
            )?;
        }
    }
    Ok(())
}
fn hash_blob(
    conn: &Connection,
    table: &str,
    rowid: i64,
    len: u64,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let mut blob = conn.blob_open(MAIN_DB, table, "data", rowid, true)?;
    if blob.size() as u64 != len {
        return Err(PluginError::Malformed(format!(
            "data length changed while reading {table} row {rowid}"
        )));
    }
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let n = blob.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}
fn safe_value(name: &str, v: ValueRef<'_>) -> Option<Value> {
    match v {
        ValueRef::Null => None,
        ValueRef::Integer(n) => Some(json!(n.to_string())),
        ValueRef::Real(n) if n.is_finite() => Some(json!(n)),
        ValueRef::Text(b) if b.len() <= 4096 => {
            Some(json!(String::from_utf8_lossy(b).into_owned()))
        }
        ValueRef::Blob(b) if name.eq_ignore_ascii_case("UUID") && b.len() == 16 => {
            Some(json!(hex(b)))
        }
        _ => None,
    }
}
fn integer_ref(v: ValueRef<'_>) -> Option<i64> {
    match v {
        ValueRef::Integer(n) => Some(n),
        _ => None,
    }
}
fn text_attr(out: &mut Map<String, Value>, v: &BTreeMap<&str, Value>, src: &str, dst: &str) {
    if let Some(x) = v.get(src).and_then(Value::as_str) {
        out.insert(dst.into(), json!(x));
    }
}
fn int_attr(out: &mut Map<String, Value>, v: &BTreeMap<&str, Value>, src: &str, dst: &str) {
    if let Some(x) = v.get(src) {
        out.insert(dst.into(), x.clone());
    }
}
fn time_attr(
    out: &mut Map<String, Value>,
    v: &BTreeMap<&str, Value>,
    src: &str,
    dst: &str,
) -> Option<String> {
    let raw = v.get(src).and_then(|x| {
        x.as_f64()
            .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
    })?;
    if !raw.is_finite() {
        return None;
    }
    let whole = raw.floor();
    if whole < i64::MIN as f64 || whole > i64::MAX as f64 {
        return None;
    }
    let secs = whole as i64;
    let nanos = ((raw - whole) * 1e9).round().clamp(0.0, 999_999_999.0) as u32;
    let normalized = DateTime::<Utc>::from_timestamp(978_307_200_i64.checked_add(secs)?, nanos)
        .map(|x| x.to_rfc3339());
    out.insert(
        dst.into(),
        json!({"rawAppleEpochSeconds":raw.to_string(),"normalizedUtc":normalized}),
    );
    normalized
}
fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char)
    }
    s
}
fn sqlite_error(e: rusqlite::Error, c: &AtomicBool) -> PluginError {
    if c.load(Ordering::Relaxed) {
        PluginError::Cancelled
    } else {
        PluginError::Sqlite(e)
    }
}
fn validate_header(p: &Path) -> Result<(), PluginError> {
    let mut b = [0; 16];
    File::open(p)?
        .read_exact(&mut b)
        .map_err(|_| PluginError::Malformed("SQLite input is shorter than its header".into()))?;
    if &b != HEADER {
        return Err(PluginError::Malformed(
            "input does not have a SQLite 3 header".into(),
        ));
    }
    Ok(())
}
fn collect_companions(
    input: &InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(PathBuf, &'static str)>, PluginError> {
    let mut candidates = input.companions.clone();
    for suffix in ["-wal", "-shm"] {
        let mut p: OsString = input.staged_path.as_os_str().to_owned();
        p.push(suffix);
        candidates.push(PathBuf::from(p));
    }
    let primary = input.staged_path.canonicalize()?;
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for p in candidates {
        check_cancelled(cancelled)?;
        let Ok(canon) = p.canonicalize() else {
            continue;
        };
        if canon == primary || !seen.insert(canon) {
            continue;
        }
        let n = p
            .file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let out = if n.ends_with("-wal") {
            "keychain-2.db-wal"
        } else if n.ends_with("-shm") {
            "keychain-2.db-shm"
        } else {
            continue;
        };
        found.push((p, out));
    }
    Ok(found)
}
fn copy_database(
    input: &InputMessage,
    companions: &[(PathBuf, &'static str)],
    dir: &Path,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, u64), PluginError> {
    let target = dir.join("keychain-2.db");
    let mut total = copy_bounded(
        &input.staged_path,
        &target,
        config.max_input_bytes,
        cancelled,
    )?;
    for (p, out) in companions {
        check_cancelled(cancelled)?;
        let copied = copy_bounded(
            p,
            &dir.join(out),
            config.max_input_bytes.saturating_sub(total),
            cancelled,
        )?;
        total = total.saturating_add(copied);
    }
    Ok((target, total))
}
fn copy_bounded(
    src: &Path,
    dst: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<u64, PluginError> {
    let m = std::fs::symlink_metadata(src)?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(PluginError::Malformed(format!(
            "SQLite component {} is not a regular file",
            src.display()
        )));
    }
    if m.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: m.len(),
            limit,
        });
    }
    let mut r = File::open(src)?;
    let mut w = File::create_new(dst)?;
    let mut buf = vec![0_u8; 1024 * 1024];
    let mut n = 0;
    loop {
        check_cancelled(cancelled)?;
        let c = r.read(&mut buf)?;
        if c == 0 {
            break;
        }
        n += c as u64;
        if n > limit {
            return Err(PluginError::InputTooLarge { actual: n, limit });
        }
        w.write_all(&buf[..c])?;
    }
    w.flush()?;
    Ok(n)
}
fn list_tables(c: &Connection) -> Result<Vec<String>, PluginError> {
    let mut s =
        c.prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name LIMIT 2048")?;
    let mut r = s.query([])?;
    let mut tables = Vec::new();
    while let Some(row) = r.next()? {
        tables.push(row.get(0)?);
    }
    Ok(tables)
}
fn columns(c: &Connection, t: &str) -> Result<Vec<String>, PluginError> {
    let mut s = c.prepare(&format!("PRAGMA table_info({})", quote(t)))?;
    let mut r = s.query([])?;
    let mut out = vec![];
    while let Some(row) = r.next()? {
        out.push(row.get(1)?)
    }
    Ok(out)
}
fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}
