use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, Warning,
    model::provenance, time::timeline_timestamp,
};

const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";
const SAFE_COLUMNS: &[&str] = &[
    "Id",
    "AppId",
    "PackageIdHash",
    "AppActivityId",
    "ActivityType",
    "ActivityStatus",
    "ParentActivityId",
    "Tag",
    "Group",
    "MatchId",
    "LastModifiedTime",
    "ExpirationTime",
    "Priority",
    "IsLocalOnly",
    "PlatformDeviceId",
    "CreatedInCloud",
    "StartTime",
    "EndTime",
    "LastModifiedOnClient",
    "GroupAppActivityId",
    "EnterpriseId",
    "OriginalLastModifiedOnClient",
    "OperationType",
    "OperationOrder",
];

pub fn parse(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    check_cancelled(&cancelled)?;
    let (_temporary, mut connection) =
        open_readonly_database(input, config, cancelled.clone(), stats)?;
    let progress_cancelled = cancelled.clone();
    connection
        .progress_handler(
            10_000,
            Some(move || progress_cancelled.load(Ordering::Relaxed)),
        )
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(|error| sqlite_error(error, &cancelled))?;

    let tables = activity_tables(&connection)?;
    if tables.is_empty() {
        return Err(PluginError::Malformed(
            "SQLite database has neither Activity nor ActivityOperation tables".into(),
        ));
    }

    for table in tables {
        parse_table(
            &connection,
            input,
            &table,
            config,
            cancelled.clone(),
            sink,
            stats,
        )?;
    }
    Ok(())
}

fn validate_header(path: &Path) -> Result<(), PluginError> {
    let mut header = [0_u8; 16];
    let mut file = std::fs::File::open(path)?;
    file.read_exact(&mut header).map_err(|_| {
        PluginError::Malformed("ActivitiesCache.db is shorter than the SQLite header".into())
    })?;
    if &header != SQLITE_HEADER {
        return Err(PluginError::Malformed(
            "ActivitiesCache.db does not have a SQLite 3 header".into(),
        ));
    }
    Ok(())
}

fn open_readonly_database(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    stats: &mut ParseStats,
) -> Result<(Option<tempfile::TempDir>, Connection), PluginError> {
    let metadata = std::fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(format!(
            "SQLite evidence component {} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    validate_header(&input.staged_path)?;
    let companions = discover_wal_shm_companions(input);
    if companions.is_empty() {
        if let Some(uri) = sqlite_immutable_uri(&input.staged_path) {
            let connection = Connection::open_with_flags(
                &uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_URI,
            )
            .map_err(|error| PluginError::Sqlite(error.to_string()))?;
            return Ok((None, connection));
        }
    }
    let temporary = tempfile::Builder::new()
        .prefix("martyrdom-activities-")
        .tempdir()?;
    let copied_path = prepare_read_only_copy(
        input,
        &companions,
        temporary.path(),
        config,
        cancelled,
        stats,
    )?;
    let connection = Connection::open_with_flags(
        &copied_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    Ok((Some(temporary), connection))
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

fn discover_wal_shm_companions(input: &InputMessage) -> Vec<(PathBuf, &'static str)> {
    let mut candidates = input.companions.clone();
    let mut wal_name: OsString = input.staged_path.as_os_str().to_owned();
    wal_name.push("-wal");
    candidates.push(PathBuf::from(wal_name));
    let mut shm_name: OsString = input.staged_path.as_os_str().to_owned();
    shm_name.push("-shm");
    candidates.push(PathBuf::from(shm_name));
    let staged_canonical = input.staged_path.canonicalize().ok();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for candidate in candidates {
        let Ok(canonical) = candidate.canonicalize() else {
            continue;
        };
        if !seen.insert(canonical.clone())
            || canonical == input.staged_path
            || staged_canonical.as_ref() == Some(&canonical)
        {
            continue;
        }
        let lower_name = candidate
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let target_name = if lower_name.ends_with("activitiescache.db-wal")
            || candidate.as_os_str().to_string_lossy().ends_with("-wal")
        {
            "ActivitiesCache.db-wal"
        } else if lower_name.ends_with("activitiescache.db-shm")
            || candidate.as_os_str().to_string_lossy().ends_with("-shm")
        {
            "ActivitiesCache.db-shm"
        } else {
            continue;
        };
        out.push((candidate, target_name));
    }
    out
}

fn prepare_read_only_copy(
    input: &InputMessage,
    companions: &[(PathBuf, &'static str)],
    directory: &Path,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    stats: &mut ParseStats,
) -> Result<PathBuf, PluginError> {
    let target = directory.join("ActivitiesCache.db");
    let main_bytes = copy_bounded(
        &input.staged_path,
        &target,
        config.max_input_bytes,
        cancelled.clone(),
    )?;
    let mut total = main_bytes;
    for (candidate, target_name) in companions {
        let remaining = config.max_input_bytes.saturating_sub(total);
        let copied = copy_bounded(
            candidate,
            &directory.join(target_name),
            remaining,
            cancelled.clone(),
        )?;
        total = total.saturating_add(copied);
        stats.bytes_read = stats.bytes_read.saturating_add(copied);
    }
    Ok(target)
}

fn copy_bounded(
    source: &Path,
    target: &Path,
    limit: u64,
    cancelled: Arc<AtomicBool>,
) -> Result<u64, PluginError> {
    let metadata = std::fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(format!(
            "SQLite evidence component {} is not a regular file",
            source.display()
        )));
    }
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    }
    let mut reader = std::fs::File::open(source)?;
    let mut writer = std::fs::File::create(target)?;
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut copied = 0_u64;
    loop {
        check_cancelled(&cancelled)?;
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        copied = copied.saturating_add(count as u64);
        if copied > limit {
            return Err(PluginError::InputTooLarge {
                actual: copied,
                limit,
            });
        }
        writer.write_all(&buffer[..count])?;
    }
    writer.flush()?;
    Ok(copied)
}

fn activity_tables(connection: &Connection) -> Result<Vec<String>, PluginError> {
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name LIMIT 1024")
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    let names = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    let mut selected = Vec::new();
    for name in names {
        let name = name.map_err(|error| PluginError::Sqlite(error.to_string()))?;
        if name.eq_ignore_ascii_case("Activity") || name.eq_ignore_ascii_case("ActivityOperation") {
            selected.push(name);
        }
    }
    Ok(selected)
}

fn parse_table(
    connection: &Connection,
    input: &InputMessage,
    table: &str,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let available = table_columns(connection, table).map_err(|error| {
        if cancelled.load(Ordering::Relaxed) {
            PluginError::Cancelled
        } else {
            error
        }
    })?;
    let mut selected = Vec::new();
    for wanted in SAFE_COLUMNS {
        if let Some(actual) = available
            .iter()
            .find(|actual| actual.eq_ignore_ascii_case(wanted))
        {
            selected.push(actual.clone());
        }
    }
    if selected.is_empty() {
        sink.warning(Warning {
            code: "ACTIVITIES_SCHEMA_UNRECOGNIZED".into(),
            message: format!("{table} has no recognized Windows Timeline columns"),
        })?;
        stats.warnings += 1;
        return Ok(());
    }

    let has_payload = available
        .iter()
        .any(|name| name.eq_ignore_ascii_case("Payload"));
    let has_clipboard = available
        .iter()
        .any(|name| name.eq_ignore_ascii_case("ClipboardPayload"));
    let mut expressions = vec!["_rowid_ AS \"__pm_rowid\"".to_owned()];
    expressions.extend(selected.iter().map(|name| quote_identifier(name)));
    if has_payload {
        expressions.push("length(\"Payload\") AS \"__pm_payload_bytes\"".into());
    }
    if has_clipboard {
        expressions.push("length(\"ClipboardPayload\") AS \"__pm_clipboard_payload_bytes\"".into());
    }
    let limit = config.max_records.saturating_add(1);
    let sql = format!(
        "SELECT {} FROM {} LIMIT {}",
        expressions.join(","),
        quote_identifier(table),
        limit
    );
    let mut statement = match connection.prepare(&sql) {
        Ok(statement) => statement,
        Err(error) if error.to_string().contains("no such column: _rowid_") => {
            expressions[0] = "NULL AS \"__pm_rowid\"".into();
            let sql = format!(
                "SELECT {} FROM {} LIMIT {}",
                expressions.join(","),
                quote_identifier(table),
                limit
            );
            connection
                .prepare(&sql)
                .map_err(|error| PluginError::Sqlite(error.to_string()))?
        }
        Err(error) => return Err(sqlite_error(error, &cancelled)),
    };
    let names: Vec<String> = statement.column_names().map(str::to_owned).collect();
    let mut rows = statement
        .query([])
        .map_err(|error| sqlite_error(error, &cancelled))?;
    while let Some(row) = rows
        .next()
        .map_err(|error| sqlite_error(error, &cancelled))?
    {
        check_cancelled(&cancelled)?;
        if stats.records_seen >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        stats.records_seen += 1;
        let mut values = BTreeMap::new();
        for (index, name) in names.iter().enumerate() {
            let value = row
                .get_ref(index)
                .map_err(|error| PluginError::Sqlite(error.to_string()))?;
            values.insert(name.clone(), sqlite_value(value, config.max_text_bytes));
        }
        let artifact = activity_artifact(input, table, &values);
        emit(artifact, config, sink, stats)?;
        if stats.records_seen % config.progress_interval == 0 {
            sink.progress(stats.records_seen, None, "reading Windows Timeline rows")?;
        }
    }
    Ok(())
}

fn activity_artifact(
    input: &InputMessage,
    table: &str,
    values: &BTreeMap<String, Value>,
) -> Artifact {
    let row_id = scalar_string(find(values, "__pm_rowid"))
        .or_else(|| scalar_string(find(values, "OperationOrder")))
        .or_else(|| identifier(find(values, "Id")))
        .unwrap_or_else(|| "unknown".into());
    let artifact_id = identifier(find(values, "Id"));
    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), json!("os.timeline_activity"));
    attributes.insert("source_table".into(), json!(table));
    attributes.insert("source_row_id".into(), json!(row_id));
    attributes.insert("evidence_scope".into(), json!("timeline-activity"));
    if let Some(value) = artifact_id {
        attributes.insert("artifact_id".into(), json!(value));
    }

    let (applications, platforms) = application_ids(find(values, "AppId"));
    if let Some(first) = applications.first() {
        attributes.insert("application_id".into(), json!(first));
    }
    if !applications.is_empty() {
        attributes.insert("application_ids".into(), json!(applications));
    }
    if !platforms.is_empty() {
        attributes.insert("application_platforms".into(), json!(platforms));
    }
    if let Some(sid) = user_sid(input) {
        attributes.insert("user_sid".into(), json!(sid));
    }

    copy_scalar(&mut attributes, values, "AppActivityId", "activity_id");
    copy_identifier(
        &mut attributes,
        values,
        "ParentActivityId",
        "parent_activity_id",
    );
    copy_identifier(
        &mut attributes,
        values,
        "GroupAppActivityId",
        "group_activity_id",
    );
    copy_scalar(&mut attributes, values, "ActivityType", "activity_type");
    copy_scalar(&mut attributes, values, "ActivityStatus", "activity_status");
    copy_scalar(&mut attributes, values, "OperationType", "operation_type");
    copy_scalar(&mut attributes, values, "OperationOrder", "operation_order");
    copy_scalar(&mut attributes, values, "PackageIdHash", "package_id_hash");
    copy_scalar(&mut attributes, values, "Tag", "tag");
    copy_scalar(&mut attributes, values, "Group", "group");
    copy_scalar(&mut attributes, values, "MatchId", "match_id");
    copy_scalar(&mut attributes, values, "Priority", "priority");
    copy_scalar(&mut attributes, values, "IsLocalOnly", "is_local_only");
    copy_scalar(
        &mut attributes,
        values,
        "PlatformDeviceId",
        "platform_device_id",
    );
    copy_scalar(&mut attributes, values, "EnterpriseId", "enterprise_id");
    copy_scalar(
        &mut attributes,
        values,
        "__pm_payload_bytes",
        "payload_bytes",
    );
    copy_scalar(
        &mut attributes,
        values,
        "__pm_clipboard_payload_bytes",
        "clipboard_payload_bytes",
    );

    let timestamp_fields = [
        ("LastModifiedTime", "modified"),
        ("StartTime", "started"),
        ("EndTime", "ended"),
        ("ExpirationTime", "expires"),
        ("LastModifiedOnClient", "clientModified"),
        ("OriginalLastModifiedOnClient", "originalClientModified"),
        ("CreatedInCloud", "cloudCreated"),
    ];
    let mut timestamps = Map::new();
    let mut top_timestamp = None;
    for (field, role) in timestamp_fields {
        let Some(value) = find(values, field) else {
            continue;
        };
        let Some(evidence) = timeline_timestamp(value, field) else {
            continue;
        };
        if top_timestamp.is_none() && matches!(role, "modified" | "started") {
            top_timestamp = evidence.normalized_utc.clone();
        }
        timestamps.insert(
            role.into(),
            serde_json::to_value(&evidence).unwrap_or(Value::Null),
        );
    }
    attributes.insert("timestamps".into(), Value::Object(timestamps));
    attributes.insert("execution_inference".into(), json!(false));

    let locator = if row_id == "unknown" {
        format!("sqlite:table={table};row=unknown")
    } else {
        format!("sqlite:table={table};rowid={row_id}")
    };
    Artifact {
        artifact_type: "os.timeline_activity".into(),
        category: "data".into(),
        timestamp: top_timestamp,
        attributes,
        provenance: provenance(input, "SQLite/ActivitiesCache", locator, None),
        sensitivity: "private".into(),
    }
}

fn table_columns(connection: &Connection, table: &str) -> Result<Vec<String>, PluginError> {
    let sql = format!("PRAGMA table_info({})", quote_identifier(table));
    let mut statement = connection
        .prepare(&sql)
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|error| PluginError::Sqlite(error.to_string()))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| PluginError::Sqlite(error.to_string()))
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn sqlite_value(value: ValueRef<'_>, max_text_bytes: usize) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(value) => json!(value),
        ValueRef::Real(value) => json!(value.to_string()),
        ValueRef::Text(value) => {
            if value.len() > max_text_bytes {
                json!({"omitted":true,"byteLength":value.len().to_string()})
            } else {
                Value::String(String::from_utf8_lossy(value).into_owned())
            }
        }
        ValueRef::Blob(value) => {
            if value.len() <= 64 {
                json!({"encoding":"hex","data":hex_encode(value),"byteLength":value.len().to_string()})
            } else {
                json!({"omitted":true,"byteLength":value.len().to_string()})
            }
        }
    }
}

fn find<'a>(values: &'a BTreeMap<String, Value>, field: &str) -> Option<&'a Value> {
    values
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(field))
        .map(|(_, value)| value)
}

fn scalar_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

fn identifier(value: Option<&Value>) -> Option<String> {
    let value = value?;
    if let Some(value) = scalar_string(Some(value)) {
        return Some(value);
    }
    let object = value.as_object()?;
    let data = object.get("data")?.as_str()?;
    if object.get("encoding").and_then(Value::as_str) == Some("hex") && data.len() == 32 {
        let bytes = hex_decode(data)?;
        return Some(guid_string(&bytes));
    }
    Some(data.to_owned())
}

fn application_ids(value: Option<&Value>) -> (Vec<String>, Vec<String>) {
    let Some(raw) = scalar_string(value) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
        return (vec![raw], Vec::new());
    };
    let entries: Vec<&Value> = match &parsed {
        Value::Array(values) => values.iter().collect(),
        Value::Object(_) => vec![&parsed],
        _ => return (vec![raw], Vec::new()),
    };
    let mut applications = Vec::new();
    let mut platforms = Vec::new();
    for entry in entries {
        let Some(object) = entry.as_object() else {
            continue;
        };
        if let Some(value) = object
            .get("application")
            .or_else(|| object.get("Application"))
            .and_then(Value::as_str)
            && !applications.iter().any(|existing| existing == value)
        {
            applications.push(value.to_owned());
        }
        if let Some(value) = object
            .get("platform")
            .or_else(|| object.get("Platform"))
            .and_then(Value::as_str)
            && !platforms.iter().any(|existing| existing == value)
        {
            platforms.push(value.to_owned());
        }
    }
    if applications.is_empty() {
        applications.push(raw);
    }
    (applications, platforms)
}

fn copy_scalar(
    attributes: &mut Map<String, Value>,
    values: &BTreeMap<String, Value>,
    source: &str,
    target: &str,
) {
    if let Some(value) = scalar_string(find(values, source)) {
        attributes.insert(target.into(), json!(value));
    }
}

fn copy_identifier(
    attributes: &mut Map<String, Value>,
    values: &BTreeMap<String, Value>,
    source: &str,
    target: &str,
) {
    if let Some(value) = identifier(find(values, source)) {
        attributes.insert(target.into(), json!(value));
    }
}

fn user_sid(input: &InputMessage) -> Option<String> {
    for key in ["user_sid", "userSid"] {
        if let Some(value) = input.metadata.get(key).and_then(Value::as_str)
            && looks_like_sid(value)
        {
            return Some(value.into());
        }
    }
    let source = crate::model::source_name(input).replace('\\', "/");
    source
        .split('/')
        .find(|component| looks_like_sid(component))
        .map(ToOwned::to_owned)
}

fn looks_like_sid(value: &str) -> bool {
    value.starts_with("S-1-")
        && value.split('-').skip(2).all(|part| {
            !part.is_empty() && part.chars().all(|character| character.is_ascii_digit())
        })
}

fn guid_string(bytes: &[u8]) -> String {
    if bytes.len() != 16 {
        return hex_encode(bytes);
    }
    let data1 = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let data2 = u16::from_le_bytes(bytes[4..6].try_into().unwrap());
    let data3 = u16::from_le_bytes(bytes[6..8].try_into().unwrap());
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{}-{}",
        hex_encode(&bytes[8..10]),
        hex_encode(&bytes[10..16])
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(encoded, "{byte:02x}");
    }
    encoded
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).ok())
        .collect()
}

fn emit(
    artifact: Artifact,
    config: &ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    let artifact_type = artifact.artifact_type.clone();
    sink.artifact(artifact)?;
    stats.record(&artifact_type);
    Ok(())
}

fn sqlite_error(error: rusqlite::Error, cancelled: &AtomicBool) -> PluginError {
    if cancelled.load(Ordering::Relaxed) {
        PluginError::Cancelled
    } else {
        PluginError::Sqlite(error.to_string())
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
