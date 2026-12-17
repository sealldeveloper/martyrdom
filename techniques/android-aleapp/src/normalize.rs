use std::{
    collections::{BTreeSet, HashMap},
    ffi::OsString,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use chrono::{DateTime, Datelike, NaiveDateTime, TimeZone, Utc};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};
use walkdir::WalkDir;

use crate::{
    AdapterConfig, Artifact, BackendInfo, BackendRun, DerivedFile, InputMessage, PluginError,
    Provenance, RunStats, Warning,
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

pub fn normalize_report(
    input: &InputMessage,
    backend: &BackendInfo,
    run: &BackendRun,
    config: &AdapterConfig,
    cancelled: &AtomicBool,
    sink: &mut impl ArtifactSink,
) -> Result<RunStats, PluginError> {
    check_cancel(cancelled)?;
    let report_index = find_report_index(&run.output_root)?;
    let report_root = report_index
        .parent()
        .ok_or(PluginError::MissingReport)?
        .to_path_buf();
    let index_relative = relative_string(&run.output_root, &report_index)?;
    let report_relative = relative_string(&run.output_root, &report_root)?;
    let index_size = fs::metadata(&report_index)?.len();
    let mut stats = RunStats {
        report_bytes: run.inventory.bytes,
        report_files: run.inventory.files,
        backend_exit_code: run.status.code().unwrap_or(-1),
        ..RunStats::default()
    };

    let mut report_attributes = base_attributes(input);
    report_attributes.insert("report_index".into(), Value::String(index_relative.clone()));
    report_attributes.insert("report_root".into(), Value::String(report_relative.clone()));
    report_attributes.insert("backend".into(), Value::String("ALEAPP".into()));
    report_attributes.insert(
        "backend_version".into(),
        Value::String(backend.version.clone()),
    );
    report_attributes.insert(
        "backend_sha256".into(),
        Value::String(backend.sha256.clone()),
    );
    report_attributes.insert("report_bytes".into(), json!(run.inventory.bytes));
    report_attributes.insert("report_files".into(), json!(run.inventory.files));
    report_attributes.insert("contains_unredacted_evidence".into(), Value::Bool(true));
    report_attributes.insert(
        "normalized_secret_columns_redacted".into(),
        Value::Bool(true),
    );
    report_attributes.insert("decryption_requested".into(), Value::Bool(false));
    report_attributes.insert("network_sandbox_required".into(), Value::Bool(true));
    sink.artifact(Artifact {
        artifact_type: "report.aleapp".into(),
        category: "data".into(),
        timestamp: None,
        attributes: report_attributes,
        provenance: provenance(input, backend, &index_relative, None, None, None, None),
        sensitivity: "restricted".into(),
    })?;
    stats.record("report.aleapp");
    sink.derived_file(DerivedFile {
        path: report_index.clone(),
        relative_path: index_relative,
        name: "index.html".into(),
        relationship: "aleapp_html_report".into(),
        size: index_size,
    })?;
    stats.derived_files += 1;

    let tsv_files = collect_report_files(&report_root, "_TSV Exports", "tsv")?;
    for (index, path) in tsv_files.iter().enumerate() {
        check_cancel(cancelled)?;
        sink.progress(
            index as u64,
            Some(tsv_files.len() as u64),
            "Normalizing ALEAPP TSV exports",
        )?;
        parse_tsv(
            input,
            backend,
            &run.output_root,
            path,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }

    if config.emit_timeline {
        for path in collect_named_files(&report_root, "_Timeline", "tl.db")? {
            check_cancel(cancelled)?;
            parse_timeline(
                input,
                backend,
                &run.output_root,
                &path,
                config,
                cancelled,
                sink,
                &mut stats,
            )?;
        }
    }
    Ok(stats)
}

fn find_report_index(output_root: &Path) -> Result<PathBuf, PluginError> {
    let mut candidates = Vec::new();
    for entry in WalkDir::new(output_root).follow_links(false) {
        let entry = entry.map_err(walk_io)?;
        if entry.file_type().is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("index.html"))
        {
            let parent = entry.path().parent().unwrap_or(output_root);
            if parent.join("_TSV Exports").is_dir() {
                candidates.push(entry.path().to_path_buf());
            }
        }
    }
    candidates.sort_by_key(|path| path.components().count());
    candidates
        .into_iter()
        .next()
        .ok_or(PluginError::MissingReport)
}

fn collect_report_files(
    report_root: &Path,
    directory: &str,
    extension: &str,
) -> Result<Vec<PathBuf>, PluginError> {
    let root = report_root.join(directory);
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in WalkDir::new(&root).follow_links(false) {
        let entry = entry.map_err(walk_io)?;
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value.eq_ignore_ascii_case(extension))
        {
            paths.push(entry.path().to_path_buf());
        }
    }
    paths.sort();
    Ok(paths)
}

fn collect_named_files(
    report_root: &Path,
    directory: &str,
    basename: &str,
) -> Result<Vec<PathBuf>, PluginError> {
    let root = report_root.join(directory);
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in WalkDir::new(&root).follow_links(false) {
        let entry = entry.map_err(walk_io)?;
        if entry.file_type().is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(basename))
        {
            paths.push(entry.path().to_path_buf());
        }
    }
    paths.sort();
    Ok(paths)
}

#[allow(clippy::too_many_arguments)]
fn parse_tsv(
    input: &InputMessage,
    backend: &BackendInfo,
    output_root: &Path,
    path: &Path,
    config: &AdapterConfig,
    cancelled: &AtomicBool,
    sink: &mut impl ArtifactSink,
    stats: &mut RunStats,
) -> Result<(), PluginError> {
    let size = fs::metadata(path)?.len();
    if size > config.max_tsv_bytes {
        sink.warning(Warning {
            code: "TSV_LIMIT".into(),
            message: format!(
                "skipped {} because it is {} bytes, over maxTsvBytes {}",
                relative_string(output_root, path)?,
                size,
                config.max_tsv_bytes
            ),
        })?;
        stats.warnings += 1;
        return Ok(());
    }
    let report_relative = relative_string(output_root, path)?;
    let artifact_name = path
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("ALEAPP artifact")
        .trim()
        .to_owned();
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(b'\t')
        .flexible(true)
        .buffer_capacity(64 * 1024)
        .from_path(path)?;
    let raw_headers = reader.headers()?.clone();
    let headers = unique_headers(raw_headers.iter());
    let secret_headers = headers
        .iter()
        .map(|header| is_secret_header(header))
        .collect::<Vec<_>>();
    let artifact_type = classify_artifact(&artifact_name, &headers);
    if artifact_type == "mobile.android.artifact" && !config.normalize_generic_tsv {
        return Ok(());
    }
    let mut warned_truncation = false;
    let mut warned_width = false;
    for (record_index, record) in reader.records().enumerate() {
        check_cancel(cancelled)?;
        if stats.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        let record = match record {
            Ok(record) => record,
            Err(error) => {
                sink.warning(Warning {
                    code: "MALFORMED_TSV_ROW".into(),
                    message: format!(
                        "{} row {} was skipped: {error}",
                        report_relative,
                        record_index + 2
                    ),
                })?;
                stats.warnings += 1;
                continue;
            }
        };
        if record.len() != headers.len() && !warned_width {
            sink.warning(Warning {
                code: "TSV_COLUMN_MISMATCH".into(),
                message: format!(
                    "{} contains rows whose column count differs from its header",
                    report_relative
                ),
            })?;
            stats.warnings += 1;
            warned_width = true;
        }
        let mut fields = Map::new();
        let mut redacted = BTreeSet::new();
        for (index, header) in headers.iter().enumerate() {
            let raw = record.get(index).unwrap_or_default();
            if raw.is_empty() {
                continue;
            }
            if secret_headers[index] {
                fields.insert(header.clone(), Value::String("[REDACTED]".into()));
                redacted.insert(header.clone());
                continue;
            }
            let (value, truncated) = bounded_text(raw, config.max_field_bytes);
            warned_truncation |= truncated;
            fields.insert(header.clone(), typed_value(header, value));
        }
        if fields.is_empty() {
            continue;
        }
        let timestamp_field = timestamp_field(&fields);
        let timestamp = timestamp_field
            .as_ref()
            .and_then(|(_, value)| value.as_str())
            .and_then(normalize_timestamp);
        let source_file = source_file(&fields);
        let mut attributes = base_attributes(input);
        attributes.insert(
            "aleapp_artifact".into(),
            Value::String(artifact_name.clone()),
        );
        attributes.insert("source_tsv".into(), Value::String(report_relative.clone()));
        attributes.insert("row_number".into(), json!(record_index + 2));
        promote_fields(&fields, &mut attributes);
        attributes.insert("fields".into(), Value::Object(fields));
        if let Some((name, raw)) = timestamp_field {
            attributes.insert("timestamp_column".into(), Value::String(name));
            attributes.insert("raw_timestamp".into(), raw);
        }
        if !redacted.is_empty() {
            attributes.insert(
                "redacted_columns".into(),
                Value::Array(redacted.into_iter().map(Value::String).collect()),
            );
        }
        sink.artifact(Artifact {
            artifact_type: artifact_type.into(),
            category: "data".into(),
            timestamp,
            attributes,
            provenance: provenance(
                input,
                backend,
                &report_relative,
                source_file,
                None,
                None,
                Some((record_index + 2) as u64),
            ),
            sensitivity: sensitivity(artifact_type).into(),
        })?;
        stats.tsv_rows += 1;
        stats.record(artifact_type);
    }
    if warned_truncation {
        sink.warning(Warning {
            code: "FIELD_TRUNCATED".into(),
            message: format!(
                "one or more fields in {} exceeded maxFieldBytes and were truncated",
                report_relative
            ),
        })?;
        stats.warnings += 1;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_timeline(
    input: &InputMessage,
    backend: &BackendInfo,
    output_root: &Path,
    path: &Path,
    config: &AdapterConfig,
    cancelled: &AtomicBool,
    sink: &mut impl ArtifactSink,
    stats: &mut RunStats,
) -> Result<(), PluginError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::SymlinkInput(path.display().to_string()));
    }
    let size = metadata.len();
    if size > config.max_timeline_bytes {
        sink.warning(Warning {
            code: "TIMELINE_LIMIT".into(),
            message: format!(
                "skipped {} because it is {} bytes, over maxTimelineBytes {}",
                relative_string(output_root, path)?,
                size,
                config.max_timeline_bytes
            ),
        })?;
        stats.warnings += 1;
        return Ok(());
    }
    validate_sqlite_header(path)?;
    let report_relative = relative_string(output_root, path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let immutable = !has_adjacent_journal_files(path);
    let connection = if let Some(uri) = sqlite_uri(path, immutable) {
        Connection::open_with_flags(&uri, flags)?
    } else {
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?
    };
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let exists: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='data')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        sink.warning(Warning {
            code: "TIMELINE_SCHEMA".into(),
            message: format!("{} has no ALEAPP data table", report_relative),
        })?;
        stats.warnings += 1;
        return Ok(());
    }
    let mut statement = connection.prepare(
        "SELECT rowid, key, activity, length(CAST(datalist AS BLOB)), datalist FROM data ORDER BY rowid",
    )?;
    let mut rows = statement.query([])?;
    let mut warned_field_truncation = false;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if stats.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        let rowid: i64 = row.get(0)?;
        let raw_key = row.get::<_, Option<String>>(1)?.unwrap_or_default();
        let activity = row.get::<_, Option<String>>(2)?.unwrap_or_default();
        let datalist_bytes = row
            .get::<_, Option<i64>>(3)?
            .and_then(|value| u64::try_from(value).ok())
            .unwrap_or(u64::MAX);
        if datalist_bytes > config.max_timeline_row_bytes {
            sink.warning(Warning {
                code: "TIMELINE_ROW_LIMIT".into(),
                message: format!(
                    "{} row {} was skipped because its JSON payload is {} bytes, over maxTimelineRowBytes {}",
                    report_relative, rowid, datalist_bytes, config.max_timeline_row_bytes
                ),
            })?;
            stats.warnings += 1;
            continue;
        }
        let parsed: Value = match row.get_ref(4)? {
            ValueRef::Null => {
                sink.warning(Warning {
                    code: "MALFORMED_TIMELINE_ROW".into(),
                    message: format!(
                        "{} row {} has a null JSON payload and was skipped",
                        report_relative, rowid
                    ),
                })?;
                stats.warnings += 1;
                continue;
            }
            ValueRef::Text(bytes) => match serde_json::from_slice(bytes) {
                Ok(value) => value,
                Err(error) => {
                    sink.warning(Warning {
                        code: "MALFORMED_TIMELINE_ROW".into(),
                        message: format!("{} row {} was skipped: {error}", report_relative, rowid),
                    })?;
                    stats.warnings += 1;
                    continue;
                }
            },
            _ => {
                let datalist = row.get::<_, String>(4)?;
                match serde_json::from_str(&datalist) {
                    Ok(value) => value,
                    Err(error) => {
                        sink.warning(Warning {
                            code: "MALFORMED_TIMELINE_ROW".into(),
                            message: format!(
                                "{} row {} was skipped: {error}",
                                report_relative, rowid
                            ),
                        })?;
                        stats.warnings += 1;
                        continue;
                    }
                }
            }
        };
        let mut fields = match parsed {
            Value::Object(fields) => fields,
            _ => Map::new(),
        };
        let (redacted, truncated) = sanitize_timeline_fields(&mut fields, config.max_field_bytes);
        warned_field_truncation |= truncated;
        let source_file = source_file(&fields);
        let mut attributes = base_attributes(input);
        attributes.insert("activity".into(), Value::String(activity));
        attributes.insert("raw_timestamp".into(), Value::String(raw_key.clone()));
        promote_fields(&normalized_fields(&fields), &mut attributes);
        attributes.insert("fields".into(), Value::Object(fields));
        if !redacted.is_empty() {
            attributes.insert(
                "redacted_columns".into(),
                Value::Array(redacted.into_iter().map(Value::String).collect()),
            );
        }
        sink.artifact(Artifact {
            artifact_type: "timeline.event".into(),
            category: "data".into(),
            timestamp: normalize_timestamp(&raw_key),
            attributes,
            provenance: provenance(
                input,
                backend,
                &report_relative,
                source_file,
                Some("data"),
                Some(rowid),
                None,
            ),
            sensitivity: "private".into(),
        })?;
        stats.timeline_rows += 1;
        stats.record("timeline.event");
    }
    if warned_field_truncation {
        sink.warning(Warning {
            code: "TIMELINE_FIELD_TRUNCATED".into(),
            message: format!(
                "one or more string fields in {} exceeded maxFieldBytes and were truncated",
                report_relative
            ),
        })?;
        stats.warnings += 1;
    }
    Ok(())
}

fn validate_sqlite_header(path: &Path) -> Result<(), PluginError> {
    let mut file = fs::File::open(path)?;
    let mut header = [0_u8; 16];
    if file.read_exact(&mut header).is_err() || &header != b"SQLite format 3\0" {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOTADB),
            Some("input does not have a SQLite 3 header".into()),
        )
        .into());
    }
    Ok(())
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

fn unique_headers<'a>(headers: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut counts = HashMap::<String, usize>::new();
    headers
        .map(|header| {
            let base = normalize_header(header.trim_start_matches('\u{feff}'));
            let count = counts.entry(base.clone()).or_default();
            *count += 1;
            if *count == 1 {
                base
            } else {
                format!("{base}_{}", *count)
            }
        })
        .collect()
}

fn normalize_header(header: &str) -> String {
    let mut result = String::new();
    let mut underscore = false;
    for character in header.trim().chars() {
        if character.is_ascii_alphanumeric() {
            result.push(character.to_ascii_lowercase());
            underscore = false;
        } else if !underscore && !result.is_empty() {
            result.push('_');
            underscore = true;
        }
    }
    while result.ends_with('_') {
        result.pop();
    }
    if result.is_empty() {
        "column".into()
    } else {
        result
    }
}

fn normalized_fields(fields: &Map<String, Value>) -> Map<String, Value> {
    fields
        .iter()
        .map(|(key, value)| (normalize_header(key), value.clone()))
        .collect()
}

fn classify_artifact(name: &str, headers: &[String]) -> &'static str {
    let name = name.to_ascii_lowercase();
    let joined = headers.join(" ");
    let message_name = contains_any(
        &name,
        &[
            "sms messages",
            "mms messages",
            "message logs",
            "messages logs",
            " - messages",
            " messenger - chats",
            "whatsapp - messages",
            "viber - messages",
            "textnow - messages",
            "skype - messages",
            "line - messages",
        ],
    ) || name == "messages";
    let message_headers = contains_any(
        &joined,
        &["message_text", "message_body", "message_content"],
    ) || ((joined.contains("sender")
        || joined.contains("phone_number_from"))
        && (joined.contains("recipient") || joined.contains("phone_number_to"))
        && (joined.contains("message") || joined.contains("text")));
    if message_name || message_headers {
        "mobile.message"
    } else if contains_any(
        &name,
        &["call log", "call history", "calls", "calllogs", "call logs"],
    ) || contains_any(&joined, &["call_duration", "call_type", "duration_seconds"])
    {
        "mobile.call"
    } else if contains_any(
        &name,
        &["contact", "addressbook", "address book", "phonebook"],
    ) || (joined.contains("contact_name") && joined.contains("phone_number"))
    {
        "mobile.contact"
    } else if contains_any(
        &name,
        &[
            "location",
            "locations",
            "route",
            "trackpoint",
            "geofence",
            "geolocation",
        ],
    ) || (joined.contains("latitude") && joined.contains("longitude"))
    {
        "mobile.location"
    } else if contains_any(
        &name,
        &[
            "installed app",
            "installed application",
            "applications",
            "app list",
            "package list",
            "packages",
        ],
    ) || contains_any(&joined, &["package_name", "package_id", "version_name"])
    {
        "mobile.application"
    } else if contains_any(
        &name,
        &["wifi", "wi-fi", "network", "dhcp", "bluetooth", "hotspot"],
    ) || contains_any(&joined, &["ssid", "bssid", "mac_address"])
    {
        "mobile.network"
    } else if contains_any(
        &name,
        &[
            "account",
            "accounts",
            "google account",
            "account manager",
            "user accounts",
        ],
    ) || contains_any(
        &joined,
        &["account_identifier", "account_name", "account_type"],
    ) {
        "mobile.account"
    } else if contains_any(
        &name,
        &[
            "device info",
            "device details",
            "system version",
            "build info",
            "build properties",
            "android properties",
        ],
    ) || contains_any(
        &joined,
        &["android_id", "build_fingerprint", "device_model"],
    ) {
        "mobile.device"
    } else {
        "mobile.android.artifact"
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn is_secret_header(header: &str) -> bool {
    let header = normalize_header(header);
    contains_any(
        &header,
        &[
            "password",
            "passwd",
            "passcode",
            "secret",
            "token",
            "oauth",
            "bearer",
            "cookie",
            "api_key",
            "client_secret",
            "recovery_key",
            "private_key",
            "encryption_key",
            "keychain_value",
            "credential",
        ],
    )
}

fn sanitize_timeline_fields(
    fields: &mut Map<String, Value>,
    maximum: usize,
) -> (Vec<String>, bool) {
    let mut redacted = Vec::new();
    let mut truncated = false;
    for key in fields.keys().cloned().collect::<Vec<_>>() {
        if let Some(value) = fields.get_mut(&key) {
            sanitize_timeline_value(
                value,
                Some(&key),
                &key,
                maximum,
                &mut redacted,
                &mut truncated,
            );
        }
    }
    (redacted, truncated)
}

fn sanitize_timeline_value(
    value: &mut Value,
    field_name: Option<&str>,
    path: &str,
    maximum: usize,
    redacted: &mut Vec<String>,
    truncated: &mut bool,
) {
    if field_name.is_some_and(is_secret_header) {
        *value = Value::String("[REDACTED]".into());
        redacted.push(path.to_owned());
        return;
    }
    match value {
        Value::String(text) => {
            let (bounded, was_truncated) = bounded_text(text, maximum);
            if was_truncated {
                *text = bounded;
                *truncated = true;
            }
        }
        Value::Array(values) => {
            for (index, child) in values.iter_mut().enumerate() {
                sanitize_timeline_value(
                    child,
                    None,
                    &format!("{path}[{index}]"),
                    maximum,
                    redacted,
                    truncated,
                );
            }
        }
        Value::Object(values) => {
            for key in values.keys().cloned().collect::<Vec<_>>() {
                if let Some(child) = values.get_mut(&key) {
                    sanitize_timeline_value(
                        child,
                        Some(&key),
                        &format!("{path}.{key}"),
                        maximum,
                        redacted,
                        truncated,
                    );
                }
            }
        }
        _ => {}
    }
}

fn bounded_text(value: &str, maximum: usize) -> (String, bool) {
    if value.len() <= maximum {
        return (value.to_owned(), false);
    }
    let mut end = maximum.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}…[truncated]", &value[..end]), true)
}

fn typed_value(header: &str, value: String) -> Value {
    if (header == "latitude"
        || header.ends_with("_latitude")
        || header == "longitude"
        || header.ends_with("_longitude")
        || header == "altitude"
        || header.ends_with("_altitude"))
        && let Ok(number) = value.parse::<f64>()
        && number.is_finite()
    {
        return json!(number);
    }
    if contains_any(header, &["from_me", "is_read", "read_status", "deleted"])
        && let Some(boolean) = parse_boolean(&value)
    {
        return Value::Bool(boolean);
    }
    Value::String(value)
}

fn parse_boolean(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "read" => Some(true),
        "0" | "false" | "no" | "unread" => Some(false),
        _ => None,
    }
}

fn timestamp_field(fields: &Map<String, Value>) -> Option<(String, Value)> {
    fields.iter().find_map(|(key, value)| {
        let key_lower = key.to_ascii_lowercase();
        let candidate = (key_lower.contains("timestamp")
            || key_lower == "date"
            || key_lower.ends_with("_date")
            || key_lower == "time"
            || key_lower.ends_with("_time"))
            && !contains_any(&key_lower, &["duration", "timezone", "offset"]);
        (candidate && value.as_str().is_some()).then(|| (key.clone(), value.clone()))
    })
}

fn normalize_timestamp(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("n/a") || raw.eq_ignore_ascii_case("none") {
        return None;
    }
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(raw) {
        return Some(timestamp.with_timezone(&Utc).to_rfc3339());
    }
    for format in ["%Y-%m-%d %H:%M:%S%.f %z", "%Y-%m-%dT%H:%M:%S%.f %z"] {
        if let Ok(timestamp) = DateTime::parse_from_str(raw, format) {
            return Some(timestamp.with_timezone(&Utc).to_rfc3339());
        }
    }
    if let Some(without_utc) = raw.strip_suffix(" UTC") {
        for format in [
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
        ] {
            if let Ok(timestamp) = NaiveDateTime::parse_from_str(without_utc, format) {
                return Some(Utc.from_utc_datetime(&timestamp).to_rfc3339());
            }
        }
    }
    if matches!(raw.len(), 10 | 13 | 16)
        && raw.chars().all(|character| character.is_ascii_digit())
        && let Ok(mut epoch) = raw.parse::<i64>()
    {
        if raw.len() == 16 {
            epoch /= 1_000_000;
        } else if raw.len() == 13 {
            epoch /= 1_000;
        }
        if let Some(timestamp) = Utc.timestamp_opt(epoch, 0).single()
            && (2000..=2100).contains(&timestamp.year())
        {
            return Some(timestamp.to_rfc3339());
        }
    }
    None
}

fn promote_fields(fields: &Map<String, Value>, attributes: &mut Map<String, Value>) {
    for (target, candidates) in [
        (
            "message",
            &["message", "message_text", "message_body", "text", "body"][..],
        ),
        ("sender", &["sender", "from", "phone_number_from", "author"]),
        (
            "recipients",
            &["recipients", "recipient", "to", "phone_number_to"],
        ),
        ("direction", &["direction"]),
        ("subject", &["subject", "message_subject"]),
        ("name", &["contact_name", "display_name", "name"]),
        ("phone_number", &["phone_number", "phone", "number"]),
        ("email", &["email", "email_address"]),
        (
            "duration",
            &["call_duration", "duration", "duration_seconds"],
        ),
        (
            "latitude",
            &["latitude", "start_latitude", "location_latitude"],
        ),
        (
            "longitude",
            &["longitude", "start_longitude", "location_longitude"],
        ),
        (
            "package_name",
            &["package_name", "package_id", "package", "application_id"],
        ),
        (
            "application_name",
            &["application_name", "app_name", "application", "label"],
        ),
        (
            "application_version",
            &["version_name", "version", "app_version"],
        ),
        ("ssid", &["ssid", "network_name"]),
        ("bssid", &["bssid", "mac_address"]),
        (
            "account",
            &[
                "account",
                "account_name",
                "account_id",
                "account_identifier",
                "username",
            ],
        ),
        ("account_type", &["account_type", "service", "provider"]),
        ("android_id", &["android_id"]),
        ("device_model", &["device_model", "model", "product_model"]),
    ] {
        if let Some(value) = candidates.iter().find_map(|key| fields.get(*key)) {
            attributes.insert(target.into(), value.clone());
        }
    }
}

fn source_file(fields: &Map<String, Value>) -> Option<String> {
    [
        "source_file",
        "source_path",
        "file_path",
        "source",
        "path",
        "Source File",
    ]
    .iter()
    .find_map(|key| fields.get(*key).and_then(Value::as_str))
    .filter(|value| !value.is_empty())
    .map(ToOwned::to_owned)
}

fn base_attributes(input: &InputMessage) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("platform".into(), Value::String("android".into()));
    attributes.insert("source_path".into(), Value::String(source_name(input)));
    attributes.insert(
        "staged_companion_count".into(),
        json!(input.companions.len()),
    );
    if let Some(object_id) = &input.object_id {
        attributes.insert("source_object_id".into(), object_id.clone());
    }
    for key in ["device_id", "deviceId", "device_name", "deviceName"] {
        if let Some(value) = input.metadata.get(key) {
            attributes.insert(normalize_header(key), value.clone());
        }
    }
    attributes
}

fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

#[allow(clippy::too_many_arguments)]
fn provenance(
    input: &InputMessage,
    backend: &BackendInfo,
    report_relative_path: &str,
    source_file: Option<String>,
    table: Option<&str>,
    rowid: Option<i64>,
    row_number: Option<u64>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        parser: "org.martyrdom.android.aleapp".into(),
        parser_version: env!("CARGO_PKG_VERSION").into(),
        backend: "ALEAPP".into(),
        backend_version: backend.version.clone(),
        backend_sha256: backend.sha256.clone(),
        report_relative_path: report_relative_path.into(),
        source_file,
        table: table.map(ToOwned::to_owned),
        rowid,
        row_number,
    }
}

fn sensitivity(artifact_type: &str) -> &'static str {
    match artifact_type {
        "mobile.message" | "mobile.call" | "mobile.contact" | "mobile.location"
        | "mobile.account" | "report.aleapp" => "restricted",
        _ => "private",
    }
}

fn relative_string(root: &Path, path: &Path) -> Result<String, PluginError> {
    path.strip_prefix(root)
        .map(|relative| relative.to_string_lossy().replace('\\', "/"))
        .map_err(|_| {
            PluginError::Io(std::io::Error::other(format!(
                "{} escaped controlled output root {}",
                path.display(),
                root.display()
            )))
        })
}

fn walk_io(error: walkdir::Error) -> PluginError {
    PluginError::Io(std::io::Error::other(error.to_string()))
}

fn check_cancel(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_autopsy_relationship_families() {
        assert_eq!(
            classify_artifact("SMS Messages", &["timestamp".into(), "message".into()]),
            "mobile.message"
        );
        assert_eq!(
            classify_artifact("Call History", &["date".into(), "duration".into()]),
            "mobile.call"
        );
        assert_eq!(
            classify_artifact(
                "Google Map Locations",
                &["latitude".into(), "longitude".into()]
            ),
            "mobile.location"
        );
        assert_eq!(
            classify_artifact(
                "Installed Applications",
                &["package_name".into(), "version_name".into()]
            ),
            "mobile.application"
        );
        assert_eq!(
            classify_artifact(
                "Android Accounts",
                &["account_name".into(), "account_type".into()]
            ),
            "mobile.account"
        );
    }

    #[test]
    fn normalizes_aleapp_timestamps_without_inventing_timezone_offsets() {
        assert_eq!(
            normalize_timestamp("2026-02-03 04:05:06 UTC").as_deref(),
            Some("2026-02-03T04:05:06+00:00")
        );
        assert_eq!(
            normalize_timestamp("2026-02-03T04:05:06Z").as_deref(),
            Some("2026-02-03T04:05:06+00:00")
        );
        assert!(normalize_timestamp("not a time").is_none());
        assert!(
            normalize_timestamp("2026-02-03 04:05:06").is_none(),
            "a timezone-free value must remain raw rather than being labelled UTC"
        );
        assert!(
            normalize_timestamp("700000000").is_none(),
            "a short ambiguous integer must not be treated as a Unix epoch"
        );
    }

    #[test]
    fn secret_bearing_columns_are_identified_but_private_content_is_not_mislabelled() {
        assert!(is_secret_header("Access Token"));
        assert!(is_secret_header("FCM Registration Token"));
        assert!(is_secret_header("keychain_value"));
        assert!(!is_secret_header("Message Text"));

        let mut fields = Map::from_iter([(
            "nested".into(),
            json!({"refresh_token":"do-not-emit","body":"safe evidence"}),
        )]);
        let (redacted, truncated) = sanitize_timeline_fields(&mut fields, 1024);
        assert_eq!(fields["nested"]["refresh_token"], "[REDACTED]");
        assert_eq!(redacted, vec!["nested.refresh_token"]);
        assert!(!truncated);
    }
}
