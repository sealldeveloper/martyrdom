use crate::model::provenance;
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit, warning,
};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};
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

#[derive(Clone, Copy)]
pub enum Kind {
    Quarantine,
    Tcc,
    Knowledge,
}
const HEADER: &[u8; 16] = b"SQLite format 3\0";
const Q_COLS: &[&str] = &[
    "LSQuarantineEventIdentifier",
    "LSQuarantineTimeStamp",
    "LSQuarantineAgentBundleIdentifier",
    "LSQuarantineAgentName",
    "LSQuarantineDataURLString",
    "LSQuarantineOriginURLString",
    "LSQuarantineOriginTitle",
    "LSQuarantineOriginAlias",
    "LSQuarantineSenderName",
    "LSQuarantineSenderAddress",
    "LSQuarantineTypeNumber",
];
const T_COLS: &[&str] = &[
    "service",
    "client",
    "client_type",
    "auth_value",
    "auth_reason",
    "auth_version",
    "allowed",
    "prompt_count",
    "policy_id",
    "indirect_object_identifier_type",
    "indirect_object_identifier",
    "flags",
    "last_modified",
    "pid",
    "pid_version",
    "boot_uuid",
    "last_reminded",
    "csreq",
];
const K_COLS: &[&str] = &[
    "Z_PK",
    "ZSTREAMNAME",
    "ZVALUESTRING",
    "ZVALUEDOUBLE",
    "ZVALUEINTEGER",
    "ZSECONDSFROMGMT",
    "ZSTARTDATE",
    "ZENDDATE",
    "ZCREATIONDATE",
    "ZBUNDLEID",
    "ZITEMTYPE",
    "ZEVENT",
    "ZUUID",
    "ZSOURCEDEVICEID",
    "ZSTRUCTUREDMETADATA",
    "ZMETADATA",
    "ZUNIQUEIDENTIFIER",
    "ZTITLE",
];

pub fn parse(
    input: &InputMessage,
    kind: Kind,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (_dir, mut conn, total) = open_readonly(input, config, &cancelled, true)?;
    let progress_cancelled = cancelled.clone();
    conn.progress_handler(
        10_000,
        Some(move || progress_cancelled.load(Ordering::Relaxed)),
    )?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(|e| sqlite_error(e, &cancelled))?;
    let (table, wanted, format, artifact) = match kind {
        Kind::Quarantine => (
            find_table(&conn, "LSQuarantineEvent")?,
            Q_COLS,
            "sqlite/launchservices-quarantine",
            "os.quarantine_event",
        ),
        Kind::Tcc => (
            find_table(&conn, "access")?,
            T_COLS,
            "sqlite/tcc",
            "os.privacy_consent",
        ),
        Kind::Knowledge => (
            find_table(&conn, "ZOBJECT")?,
            K_COLS,
            "sqlite/coreduet-knowledge",
            "os.timeline_activity",
        ),
    };
    let table = table.ok_or_else(|| {
        PluginError::Malformed(format!("required SQLite table not found for {format}"))
    })?;
    let actual = columns(&conn, &table)?;
    let selected: Vec<&str> = wanted
        .iter()
        .copied()
        .filter(|c| actual.iter().any(|a| a.eq_ignore_ascii_case(c)))
        .collect();
    if selected.is_empty() {
        return Err(PluginError::Malformed(format!(
            "{table} contained none of the recognized columns"
        )));
    }
    let sql = format!(
        "SELECT rowid,{} FROM {} ORDER BY rowid LIMIT {}",
        selected
            .iter()
            .map(|c| quote(c))
            .collect::<Vec<_>>()
            .join(","),
        quote(&table),
        config.max_records.saturating_add(1)
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| sqlite_error(e, &cancelled))?;
    let mut rows = stmt.query([]).map_err(|e| sqlite_error(e, &cancelled))?;
    let mut stats = ParseStats {
        bytes_read: total,
        ..Default::default()
    };
    while let Some(row) = rows.next().map_err(|e| sqlite_error(e, &cancelled))? {
        check_cancelled(&cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let rowid: i64 = row.get(0)?;
        let mut values = BTreeMap::new();
        for (idx, name) in selected.iter().enumerate() {
            if let Some(v) = value(row.get_ref(idx + 1)?, config.max_text_bytes) {
                values.insert((*name).to_string(), v);
            }
        }
        let (timestamp, attrs) = match kind {
            Kind::Quarantine => quarantine_attrs(&values),
            Kind::Tcc => tcc_attrs(&values),
            Kind::Knowledge => {
                let (time, mut attrs) = knowledge_attrs(&values);
                crate::usage::knowledge(&values, &mut attrs);
                (time, attrs)
            }
        };
        if attrs.is_empty() {
            continue;
        }
        emit(
            Artifact {
                artifact_type: artifact.into(),
                category: "operating-system".into(),
                timestamp,
                attributes: attrs,
                provenance: provenance(input, format, format!("table={table};rowid={rowid}")),
                sensitivity: if matches!(kind, Kind::Tcc) {
                    "restricted".into()
                } else {
                    "internal".into()
                },
            },
            config,
            &mut stats,
            sink,
        )?;
        if stats.records_seen.is_multiple_of(config.progress_interval) {
            sink.progress(stats.records_seen, None, "parsing macOS activity database")?;
        }
    }
    if stats.artifacts == 0 {
        warning(
            "NO_SUPPORTED_ROWS",
            format!("{table} contained no supported non-empty rows"),
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}
fn sqlite_error(error: rusqlite::Error, cancelled: &AtomicBool) -> PluginError {
    if cancelled.load(Ordering::Relaxed) {
        PluginError::Cancelled
    } else {
        PluginError::Sqlite(error)
    }
}
fn validate_header(path: &Path) -> Result<(), PluginError> {
    let mut b = [0; 16];
    File::open(path)?
        .read_exact(&mut b)
        .map_err(|_| PluginError::Malformed("SQLite input is shorter than its header".into()))?;
    if &b != HEADER {
        return Err(PluginError::Malformed(
            "input does not have a SQLite 3 header".into(),
        ));
    }
    Ok(())
}
pub(crate) fn open_readonly(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    check_header: bool,
) -> Result<(Option<tempfile::TempDir>, Connection, u64), PluginError> {
    let m = std::fs::symlink_metadata(&input.staged_path)?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(PluginError::Malformed(format!(
            "SQLite component {} is not a regular file",
            input.staged_path.display()
        )));
    }
    if m.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: m.len(),
            limit: config.max_input_bytes,
        });
    }
    if check_header {
        validate_header(&input.staged_path)?;
    }
    let companions = discover_wal_shm_companions(input, cancelled)?;
    if companions.is_empty() {
        if let Some(uri) = sqlite_immutable_uri(&input.staged_path) {
            let conn = Connection::open_with_flags(
                &uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_URI,
            )?;
            return Ok((None, conn, m.len()));
        }
    }
    let dir = tempfile::Builder::new()
        .prefix("martyrdom-macos-activity-")
        .tempdir()?;
    let (db, total) = copy_database_with_companions(input, &companions, dir.path(), config, cancelled)?;
    let conn = Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    Ok((Some(dir), conn, total))
}

fn sqlite_immutable_uri(path: &Path) -> Option<String> {
    let canonical = path.canonicalize().ok()?;
    let text = canonical.to_str()?;
    let mut uri = String::with_capacity(text.len() + 32);
    uri.push_str("file:");
    for ch in text.chars() {
        match ch {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3F"),
            '#' => uri.push_str("%23"),
            '\\' if cfg!(windows) => uri.push('/'),
            _ => uri.push(ch),
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Some(uri)
}

fn discover_wal_shm_companions(
    input: &InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(PathBuf, &'static str)>, PluginError> {
    let mut candidates = input.companions.clone();
    for suffix in ["-wal", "-shm"] {
        let mut p: OsString = input.staged_path.as_os_str().to_owned();
        p.push(suffix);
        candidates.push(PathBuf::from(p));
    }
    let staged_canon = input.staged_path.canonicalize().unwrap_or_default();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in candidates {
        check_cancelled(cancelled)?;
        let Ok(canon) = p.canonicalize() else {
            continue;
        };
        if !seen.insert(canon.clone()) || canon == staged_canon {
            continue;
        }
        let n = p
            .file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let target = if n.ends_with("-wal") {
            "evidence.db-wal"
        } else if n.ends_with("-shm") {
            "evidence.db-shm"
        } else {
            continue;
        };
        out.push((p, target));
    }
    Ok(out)
}

fn copy_database_with_companions(
    input: &InputMessage,
    companions: &[(PathBuf, &'static str)],
    dir: &Path,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, u64), PluginError> {
    let target = dir.join("evidence.db");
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
    let mut w = File::create(dst)?;
    let mut buf = vec![0u8; 1024 * 1024];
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
fn find_table(c: &Connection, wanted: &str) -> Result<Option<String>, PluginError> {
    let mut s =
        c.prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name LIMIT 2048")?;
    let mut r = s.query([])?;
    while let Some(row) = r.next()? {
        let n: String = row.get(0)?;
        if n.eq_ignore_ascii_case(wanted) {
            return Ok(Some(n));
        }
    }
    Ok(None)
}
fn columns(c: &Connection, t: &str) -> Result<Vec<String>, PluginError> {
    let mut s = c.prepare(&format!("PRAGMA table_info({})", quote(t)))?;
    let mut r = s.query([])?;
    let mut out = Vec::new();
    while let Some(row) = r.next()? {
        out.push(row.get(1)?);
    }
    Ok(out)
}
fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}
fn value(v: ValueRef<'_>, max: usize) -> Option<Value> {
    match v {
        ValueRef::Null => None,
        ValueRef::Integer(n) => Some(json!(n.to_string())),
        ValueRef::Real(n) if n.is_finite() => Some(json!(n)),
        ValueRef::Text(b) => {
            if b.len() > max {
                return Some(json!({"truncated":true,"byteLength":b.len().to_string()}));
            }
            Some(json!(String::from_utf8_lossy(b).into_owned()))
        }
        ValueRef::Blob(b) => Some(json!({"encoding":"omitted","byteLength":b.len().to_string()})),
        _ => None,
    }
}
fn string(v: &BTreeMap<String, Value>, k: &str) -> Option<String> {
    v.get(k).and_then(|x| match x {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
}
fn scalar(v: &BTreeMap<String, Value>, k: &str) -> Option<Value> {
    v.get(k).cloned()
}
fn insert(map: &mut Map<String, Value>, v: &BTreeMap<String, Value>, src: &str, dst: &str) {
    if let Some(x) = scalar(v, src) {
        map.insert(dst.into(), x);
    }
}
fn cf_time(raw: &str, field: &str) -> (Option<String>, Value) {
    let n = raw.parse::<f64>().ok().filter(|x| x.is_finite());
    let normalized = n.and_then(|x| {
        let whole = x.floor();
        if whole < i64::MIN as f64 || whole > i64::MAX as f64 {
            return None;
        }
        let secs = whole as i64;
        let nanos = ((x - whole) * 1e9).round().clamp(0.0, 999_999_999.0) as u32;
        DateTime::<Utc>::from_timestamp(978307200_i64.checked_add(secs)?, nanos)
            .map(|d| d.to_rfc3339())
    });
    (
        normalized.clone(),
        json!({"raw":raw,"sourceField":field,"epoch":"apple_cf_absolute_time","unit":"seconds","timezone":"UTC","normalizedUtc":normalized}),
    )
}
fn unix_time(raw: &str, field: &str) -> (Option<String>, Value) {
    let normalized = raw
        .parse::<i64>()
        .ok()
        .and_then(|x| DateTime::<Utc>::from_timestamp(x, 0))
        .map(|d| d.to_rfc3339());
    (
        normalized.clone(),
        json!({"raw":raw,"sourceField":field,"epoch":"unix","unit":"seconds","timezone":"UTC","normalizedUtc":normalized}),
    )
}
fn quarantine_attrs(v: &BTreeMap<String, Value>) -> (Option<String>, Map<String, Value>) {
    let mut a = Map::new();
    for (s, d) in [
        ("LSQuarantineEventIdentifier", "event_id"),
        ("LSQuarantineAgentBundleIdentifier", "agent_bundle_id"),
        ("LSQuarantineAgentName", "agent_name"),
        ("LSQuarantineDataURLString", "data_url"),
        ("LSQuarantineOriginURLString", "origin_url"),
        ("LSQuarantineOriginTitle", "origin_title"),
        ("LSQuarantineOriginAlias", "origin_alias_blob"),
        ("LSQuarantineSenderName", "sender_name"),
        ("LSQuarantineSenderAddress", "sender_address"),
        ("LSQuarantineTypeNumber", "type_number"),
    ] {
        insert(&mut a, v, s, d)
    }
    let mut ts = None;
    if let Some(raw) = string(v, "LSQuarantineTimeStamp") {
        let (n, e) = cf_time(&raw, "LSQuarantineTimeStamp");
        ts = n;
        a.insert("timestamps".into(), json!({"quarantined":e}));
    }
    a.insert(
        "event_semantics".into(),
        json!("LaunchServices quarantine database record; presence does not prove execution"),
    );
    (ts, a)
}
fn tcc_attrs(v: &BTreeMap<String, Value>) -> (Option<String>, Map<String, Value>) {
    let mut a = Map::new();
    for (s, d) in [
        ("service", "service"),
        ("client", "client"),
        ("client_type", "client_type"),
        ("auth_value", "auth_value"),
        ("auth_reason", "auth_reason"),
        ("auth_version", "auth_version"),
        ("allowed", "legacy_allowed"),
        ("prompt_count", "prompt_count"),
        ("policy_id", "policy_id"),
        (
            "indirect_object_identifier_type",
            "indirect_object_identifier_type",
        ),
        ("indirect_object_identifier", "indirect_object_identifier"),
        ("flags", "flags"),
        ("pid", "pid"),
        ("pid_version", "pid_version"),
        ("boot_uuid", "boot_uuid"),
        ("last_reminded", "last_reminded_raw"),
        ("csreq", "code_requirement_blob"),
    ] {
        insert(&mut a, v, s, d)
    }
    if let Some(raw) = string(v, "auth_value") {
        let meaning = match raw.as_str() {
            "0" => "denied",
            "1" => "unknown_or_prompt",
            "2" => "allowed",
            "3" => "limited",
            _ => "unmapped",
        };
        a.insert("authorization_interpretation".into(), json!(meaning));
    } else if let Some(raw) = string(v, "allowed") {
        a.insert(
            "authorization_interpretation".into(),
            json!(if raw == "1" {
                "allowed"
            } else if raw == "0" {
                "denied"
            } else {
                "unmapped"
            }),
        );
    }
    let mut ts = None;
    if let Some(raw) = string(v, "last_modified") {
        let (n, e) = unix_time(&raw, "last_modified");
        ts = n;
        a.insert("timestamps".into(), json!({"modified":e}));
    }
    a.insert(
        "consent_semantics".into(),
        json!("TCC database policy state; not proof that the protected resource was accessed"),
    );
    (ts, a)
}
fn knowledge_attrs(v: &BTreeMap<String, Value>) -> (Option<String>, Map<String, Value>) {
    let mut a = Map::new();
    for (s, d) in [
        ("Z_PK", "record_id"),
        ("ZSTREAMNAME", "stream_name"),
        ("ZVALUESTRING", "value_string"),
        ("ZSECONDSFROMGMT", "seconds_from_gmt"),
        ("ZBUNDLEID", "bundle_id"),
        ("ZITEMTYPE", "item_type"),
        ("ZEVENT", "event"),
        ("ZUUID", "uuid"),
        ("ZSOURCEDEVICEID", "source_device_id"),
        ("ZSTRUCTUREDMETADATA", "structured_metadata_blob"),
        ("ZMETADATA", "metadata_blob"),
        ("ZUNIQUEIDENTIFIER", "unique_identifier"),
        ("ZTITLE", "title"),
    ] {
        insert(&mut a, v, s, d)
    }
    let mut timestamps = Map::new();
    let mut top = None;
    for (k, role) in [
        ("ZSTARTDATE", "start"),
        ("ZENDDATE", "end"),
        ("ZCREATIONDATE", "created"),
    ] {
        if let Some(raw) = string(v, k) {
            let (n, e) = cf_time(&raw, k);
            if top.is_none() {
                top = n
            }
            timestamps.insert(role.into(), e);
        }
    }
    if !timestamps.is_empty() {
        a.insert("timestamps".into(), Value::Object(timestamps));
    }
    a.insert("activity_semantics".into(),json!("CoreDuet KnowledgeC record; stream and schema vary by macOS release and do not alone prove user intent"));
    (top, a)
}
