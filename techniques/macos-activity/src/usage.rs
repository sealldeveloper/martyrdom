//! Staged metadata only. Never decode notification archives, stack frames, or log messages.
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit,
    model::{input_basename, provenance, source_name},
    sqlite::copy_database,
    warning,
};
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    sync::atomic::AtomicBool,
};

type Result<T> = std::result::Result<T, PluginError>;
type Fields = Map<String, Value>;

pub(super) fn matches(input: &InputMessage) -> bool {
    let name = input_basename(input).to_ascii_lowercase();
    match name.as_str() {
        "db" => {
            let path = source_name(input).to_ascii_lowercase();
            path.contains("/com.apple.notificationcenter/")
                || path.contains("/com.apple.usernotifications/")
        }
        "rmadminstore-local.sqlite" | "rmadminstore-cloud.sqlite" => true,
        _ => name.ends_with(".ips") || name.ends_with(".crash") || name.ends_with(".tracev3"),
    }
}

// Extend the existing ZOBJECT projection rather than emitting a second timeline.
pub(super) fn knowledge(values: &BTreeMap<String, Value>, attrs: &mut Fields) {
    if !matches!(
        values.get("ZSTREAMNAME").and_then(Value::as_str),
        Some(
            "/display/isBacklit"
                | "/device/isLocked"
                | "/device/isPluggedIn"
                | "/display/brightness"
                | "/device/batteryPercentage"
        )
    ) {
        return;
    }
    for (field, key) in [
        ("ZVALUEDOUBLE", "value_double"),
        ("ZVALUEINTEGER", "value_integer"),
    ] {
        if let Some(v) = values.get(field) {
            if v.is_number() {
                attrs.insert(key.into(), v.clone());
            } else if let Some(n) = v.as_str().and_then(|s| s.parse::<i64>().ok()) {
                attrs.insert(key.into(), json!(n));
            }
        }
    }
}

struct Parser<'a> {
    input: &'a InputMessage,
    config: ParseConfig,
    cancelled: &'a AtomicBool,
    sink: &'a mut dyn ArtifactSink,
    stats: ParseStats,
}

pub(super) fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    check_cancelled(cancelled)?;
    if !matches(input) {
        return Err(PluginError::UnsupportedInput("unknown usage source".into()));
    }
    let mut p = Parser {
        input,
        config,
        cancelled,
        sink,
        stats: ParseStats::default(),
    };
    let name = input_basename(input).to_ascii_lowercase();
    if name.ends_with(".tracev3") {
        p.trace()?;
    } else if name.ends_with(".crash") || name.ends_with(".ips") {
        p.report(name.ends_with(".ips"))?;
    } else {
        p.database(name == "db")?;
    }
    if p.stats.artifacts == 0 {
        warning(
            "NO_SUPPORTED_ROWS",
            "No recognized usage metadata",
            &mut p.stats,
            p.sink,
        )?;
    }
    Ok(p.stats)
}

fn malformed(reason: &str) -> PluginError {
    PluginError::Malformed(reason.into())
}

fn artifact(input: &InputMessage, kind: &str, format: &str, locator: String) -> Artifact {
    Artifact {
        artifact_type: kind.into(),
        category: "operating-system".into(),
        timestamp: None,
        attributes: Fields::new(),
        provenance: provenance(input, format, locator),
        sensitivity: "restricted".into(),
    }
}

fn bundle(s: &str) -> bool {
    s.len() <= 255
        && s.contains('.')
        && s.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn report_time(s: &str) -> Option<String> {
    let dt = DateTime::parse_from_rfc3339(s)
        .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f %z"))
        .ok()?;
    Some(
        dt.with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::AutoSi, true),
    )
}

fn cf_time(seconds: f64) -> Option<String> {
    if !(-978307200.0..253402300800.0).contains(&seconds) {
        return None;
    }
    let micros = (seconds * 1_000_000.).round() as i64 + 978307200000000;
    let dt = DateTime::<Utc>::from_timestamp_micros(micros)?;
    Some(dt.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

impl Parser<'_> {
    fn record(&mut self) -> Result<()> {
        check_cancelled(self.cancelled)?;
        if self.stats.records_seen >= self.config.max_records {
            return Err(PluginError::RecordLimit(self.config.max_records));
        }
        self.stats.records_seen += 1;
        if self
            .stats
            .records_seen
            .is_multiple_of(self.config.progress_interval.max(1))
        {
            self.sink
                .progress(self.stats.records_seen, None, "reading macOS metadata")?;
        }
        Ok(())
    }

    fn report(&mut self, ips: bool) -> Result<()> {
        self.record()?;
        let file = File::open(&self.input.staged_path)?;
        let limit = self.config.max_text_bytes.min(1 << 20);
        let mut reader = BufReader::new(file.take(limit as u64 + 1));
        let mut a = artifact(
            self.input,
            "os.mac_log",
            if ips { "apple/ips" } else { "apple/crash" },
            "header".into(),
        );
        let mut line = Vec::new();
        for _ in 0..128 {
            line.clear();
            let n = reader.read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            self.stats.bytes_read += n as u64;
            if self.stats.bytes_read > limit as u64 {
                return Err(PluginError::TextLimit(limit));
            }
            let s = std::str::from_utf8(&line)
                .map_err(|_| malformed("invalid report header"))?
                .trim();
            if ips {
                let header: Value =
                    serde_json::from_str(s).map_err(|_| malformed("invalid IPS header"))?;
                let code = header["bug_type"]
                    .as_str()
                    .and_then(|s| s.parse::<u16>().ok())
                    .map(u64::from)
                    .or_else(|| header["bug_type"].as_u64())
                    .filter(|n| *n <= 999)
                    .ok_or_else(|| malformed("missing IPS bug type"))?;
                a.attributes.insert("bug_type".into(), json!(code));
                a.timestamp = header["timestamp"].as_str().and_then(report_time);
                if let Some(id) = header["bundleID"].as_str().filter(|s| bundle(s)) {
                    a.attributes.insert("bundle_id".into(), json!(id));
                }
                break;
            }
            if let Some((key, value)) = s.split_once(':') {
                let value = value.trim();
                match key {
                    "Identifier" if bundle(value) => {
                        a.attributes.insert("bundle_id".into(), json!(value));
                    }
                    "Date/Time" => a.timestamp = report_time(value),
                    "Exception Type" => {
                        let code = value.split_whitespace().next().unwrap_or_default();
                        if code.starts_with("EXC_")
                            && code.len() <= 48
                            && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                        {
                            a.attributes.insert("exception_type".into(), json!(code));
                        }
                        break;
                    }
                    "Application Specific Information" | "Binary Images" => break,
                    _ => (),
                }
            }
        }
        if a.attributes.is_empty() || (!ips && !a.attributes.contains_key("exception_type")) {
            return Err(malformed("unrecognized diagnostic header"));
        }
        a.provenance.byte_offset = Some(0);
        a.provenance.byte_length = Some(self.stats.bytes_read);
        emit(a, self.config, &mut self.stats, self.sink)
    }

    // Only the outer aligned tracev3 chunks. No time inference from mach ticks.
    fn trace(&mut self) -> Result<()> {
        let mut f = File::open(&self.input.staged_path)?;
        let size = f.metadata()?.len();
        let mut offset = 0;
        if size < 16 {
            return Err(malformed("missing trace header"));
        }
        while offset < size {
            self.record()?;
            let mut header = [0; 16];
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut header)
                .map_err(|_| malformed("truncated trace preamble"))?;
            self.stats.bytes_read += 16;
            let tag = u32::from_le_bytes(header[..4].try_into().unwrap());
            let subtag = u32::from_le_bytes(header[4..8].try_into().unwrap());
            let len = u64::from_le_bytes(header[8..].try_into().unwrap());
            if (offset == 0 && tag != 0x1000)
                || (tag == 0x1000 && len < 16)
                || len == 0
                || len > size - offset - 16
            {
                return Err(malformed("invalid trace chunk"));
            }
            let mut a = artifact(
                self.input,
                "os.mac_log",
                "apple/tracev3",
                format!("chunk_offset={offset}"),
            );
            a.attributes.insert("chunk_tag".into(), json!(tag));
            a.attributes.insert("chunk_subtag".into(), json!(subtag));
            a.attributes.insert("payload_bytes".into(), json!(len));
            a.provenance.byte_offset = Some(offset);
            a.provenance.byte_length = Some(len + 16);
            emit(a, self.config, &mut self.stats, self.sink)?;
            offset = (offset + 16 + len).next_multiple_of(8);
        }
        Ok(())
    }

    fn database(&mut self, notifications: bool) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (path, bytes) = copy_database(self.input, dir.path(), self.config, self.cancelled)?;
        self.stats.bytes_read = bytes;
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
        let tables: &[(&str, &[&str])] = if notifications {
            &[
                (
                    "record",
                    &["delivered_date", "app_id", "presented", "style"],
                ),
                (
                    "presented_notifications",
                    &["date_presented", "app_id", "actually_presented"],
                ),
            ]
        } else {
            &[
                (
                    "ZUSAGEBLOCK",
                    &[
                        "ZSTARTDATE",
                        "ZENDDATE",
                        "ZDURATION",
                        "ZNUMBEROFPICKUPS",
                        "ZNUMBEROFNOTIFICATIONS",
                    ],
                ),
                (
                    "ZUSAGETIMEDITEM",
                    &[
                        "ZSTARTDATE",
                        "ZENDDATE",
                        "ZDURATION",
                        "ZTOTALTIMEINSECONDS",
                        "ZUSAGEBLOCK",
                        "ZBUNDLEIDENTIFIER",
                    ],
                ),
                (
                    "ZUSAGECATEGORY",
                    &[
                        "ZTOTALTIMEINSECONDS",
                        "ZUSAGEBLOCK",
                        "ZNUMBEROFPICKUPS",
                        "ZNUMBEROFNOTIFICATIONS",
                    ],
                ),
            ]
        };
        for &(table, wanted) in tables {
            check_cancelled(self.cancelled)?;
            let ordinary: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_list WHERE schema='main' AND name=?1 COLLATE NOCASE AND type='table' AND wr=0)", [table], |r| r.get(0))?;
            if !ordinary {
                continue;
            }
            let mut cols = Vec::new();
            for &field in wanted {
                let present: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_xinfo(?1) WHERE name=?2 COLLATE NOCASE AND hidden=0)", [table, field], |r| r.get(0))?;
                if present {
                    cols.push(field);
                }
            }
            if !cols.contains(&wanted[0])
                && (notifications
                    || !cols
                        .iter()
                        .any(|c| matches!(*c, "ZDURATION" | "ZTOTALTIMEINSECONDS")))
            {
                continue;
            }
            // Identifiers are constants above, never copied from evidence.
            let sql = format!(
                "SELECT rowid, {} FROM main.{table} ORDER BY rowid LIMIT {}",
                cols.join(","),
                self.config.max_records.saturating_add(1)
            );
            let mut stmt = db.prepare(&sql)?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                self.record()?;
                let rowid: i64 = row.get(0)?;
                let format = if notifications {
                    "sqlite/notification-center"
                } else {
                    "sqlite/screen-time"
                };
                let mut a = artifact(
                    self.input,
                    "os.mac_usage",
                    format,
                    format!("table={table};rowid={rowid}"),
                );
                for (i, &field) in cols.iter().enumerate() {
                    let v = row.get_ref(i + 1)?;
                    if field == "ZBUNDLEIDENTIFIER" {
                        if let ValueRef::Text(b) = v
                            && b.len() <= self.config.max_text_bytes.min(255)
                            && let Ok(id) = std::str::from_utf8(b)
                            && bundle(id)
                        {
                            a.attributes.insert("bundle_id".into(), json!(id));
                        }
                        continue;
                    }
                    let number = match v {
                        ValueRef::Integer(n) => json!(n),
                        ValueRef::Real(n) if n.is_finite() => json!(n),
                        _ => continue,
                    };
                    if matches!(
                        field,
                        "delivered_date" | "date_presented" | "ZSTARTDATE" | "ZENDDATE"
                    ) {
                        if let Some(time) = number.as_f64().and_then(cf_time) {
                            if field != "ZENDDATE" {
                                a.timestamp = Some(time.clone());
                            }
                            a.attributes.insert(format!("{field}_utc"), json!(time));
                        }
                        a.attributes.insert(
                            "time_basis".into(),
                            json!("seconds since 2001-01-01T00:00:00Z"),
                        );
                    }
                    a.attributes.insert(field.into(), number);
                }
                if !a.attributes.is_empty() {
                    emit(a, self.config, &mut self.stats, self.sink)?;
                }
            }
        }
        Ok(())
    }
}
