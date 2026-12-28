use crate::{
    ArtifactSink,
    config::{PluginCategory, PluginSpec, VolatilityConfig},
    model::{Artifact, InputMessage, ParseStats, PluginError, Warning},
};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    fs::File,
    io::{self, BufRead, BufReader, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

const EXPORT_READER_BYTES: usize = 64 * 1024;
const RETAINED_LINE_CAPACITY: usize = 64 * 1024;

struct Sha256Writer(Sha256);

impl Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(serde::Deserialize)]
struct Table {
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
}

#[allow(clippy::too_many_arguments)]
pub fn stream_export(
    path: &Path,
    input: &InputMessage,
    config: &VolatilityConfig,
    plugin: &PluginSpec,
    version: &str,
    backend: &str,
    deadline: Instant,
    cancelled: &AtomicBool,
    total: &mut u64,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut reader = BufReader::with_capacity(EXPORT_READER_BYTES, File::open(path)?);
    let mut stats = ParseStats::default();
    let source_path = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string());
    let mut emit = |index: usize, row: Option<Map<String, Value>>| -> Result<(), PluginError> {
        check_runtime(cancelled, deadline)?;
        if *total >= config.max_rows {
            return Err(PluginError::RowLimit(config.max_rows));
        }
        *total += 1;
        let mut attrs = row
            .map(|row| project(&row, plugin))
            .unwrap_or_default();
        if attrs.is_empty() {
            stats.skipped += 1;
            stats.warnings += 1;
            return sink.warning(Warning {
                code: "INVALID_VOLATILITY_ROW".into(),
                message: format!("{} invalid inventory row {index}", plugin.name),
            });
        }
        let timestamp = attrs
            .get("create_time")
            .or_else(|| attrs.get("created"))
            .and_then(timestamp);
        let mut hasher = Sha256Writer(Sha256::new());
        serde_json::to_writer(&mut hasher, &attrs)?;
        let digest = hasher.0.finalize();
        attrs.insert(
            "engine_version".into(),
            json!(if config.profile.is_some() { 2 } else { 3 }),
        );
        attrs.insert("volatility_version".into(), json!(version));
        attrs.insert("backend".into(), json!(backend));
        if backend == "fake" {
            attrs.insert("test_only".into(), json!(true));
        }
        let mut provenance = Map::new();
        provenance.insert("source_path".into(), json!(source_path));
        if let Some(id) = &input.object_id
            && (id.is_number() || id.is_string())
        {
            provenance.insert("source_object_id".into(), id.clone());
        }
        provenance.insert("volatility_plugin".into(), json!(plugin.name));
        provenance.insert("inventory_sha256".into(), json!(format!("{digest:x}")));
        if let Some(profile) = &config.profile {
            provenance.insert("profile".into(), json!(profile));
            provenance.insert("renderer".into(), json!("json"));
            provenance.insert("output_row".into(), json!(index));
        } else {
            provenance.insert("renderer".into(), json!("jsonl"));
            provenance.insert("output_line".into(), json!(index));
        }
        sink.artifact(Artifact {
            artifact_type: plugin.category.artifact_type().into(),
            category: "data".into(),
            timestamp,
            attributes: attrs,
            provenance,
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;
        Ok(())
    };
    if config.profile.is_some() {
        let table: Table = serde_json::from_reader(reader)
            .map_err(|_| PluginError::ExternalProcess("invalid v2 JSON table".into()))?;
        if table.columns.is_empty()
            || table.columns.len() > 128
            || table.columns.iter().any(|c| c.len() > 128)
        {
            return Err(PluginError::ExternalProcess("invalid v2 column set".into()));
        }
        for (i, values) in table.rows.into_iter().enumerate() {
            if serde_json::to_vec(&values)?.len() > config.max_row_bytes {
                return Err(PluginError::RowTooLarge(config.max_row_bytes));
            }
            emit(
                i + 1,
                (values.len() == table.columns.len())
                    .then(|| table.columns.iter().cloned().zip(values).collect()),
            )?;
        }
    } else {
        let mut index = 0;
        let mut line = Vec::with_capacity(4096);
        while read_bounded_line_into(&mut reader, config.max_row_bytes, &mut line)? {
            index += 1;
            if !line.iter().all(u8::is_ascii_whitespace) {
                emit(index, serde_json::from_slice(&line).ok())?;
            }
            if line.capacity() > RETAINED_LINE_CAPACITY {
                line.clear();
                line.shrink_to(RETAINED_LINE_CAPACITY);
            }
        }
    }
    Ok(stats)
}

fn project(row: &Map<String, Value>, plugin: &PluginSpec) -> Map<String, Value> {
    let kind = plugin.category;
    let include_cmdline = matches!(
        plugin.name,
        "windows.cmdline.CmdLine" | "cmdline" | "linux.psaux.PsAux" | "mac.psaux.Psaux"
    );
    let columns: &[(&str, &[&str])] = match kind {
        PluginCategory::Process if include_cmdline => &[
            ("pid", &["PID"]),
            ("ppid", &["PPID"]),
            ("process_name", &["ImageFileName", "Name", "COMM", "Process"]),
            ("command_line", &["Args", "Arguments", "CommandLine", "Cmd"]),
            ("threads", &["Threads", "Thds"]),
            ("handles", &["Handles", "Hnds"]),
            ("session_id", &["SessionId", "Sess"]),
            ("wow64", &["Wow64"]),
            ("in_pslist", &["pslist"]),
            ("in_psscan", &["psscan"]),
            ("in_thrdscan", &["thrdproc"]),
            (
                "create_time",
                &[
                    "CreateTime",
                    "Start",
                    "Time created",
                    "CREATION TIME",
                    "Start Time",
                ],
            ),
            ("exit_time", &["ExitTime", "Exit", "Time exited"]),
        ],
        PluginCategory::Process => &[
            ("pid", &["PID"]),
            ("ppid", &["PPID"]),
            ("process_name", &["ImageFileName", "Name", "COMM", "Process"]),
            ("threads", &["Threads", "Thds"]),
            ("handles", &["Handles", "Hnds"]),
            ("session_id", &["SessionId", "Sess"]),
            ("wow64", &["Wow64"]),
            ("in_pslist", &["pslist"]),
            ("in_psscan", &["psscan"]),
            ("in_thrdscan", &["thrdproc"]),
            (
                "create_time",
                &[
                    "CreateTime",
                    "Start",
                    "Time created",
                    "CREATION TIME",
                    "Start Time",
                ],
            ),
            ("exit_time", &["ExitTime", "Exit", "Time exited"]),
        ],
        PluginCategory::Module => &[
            ("module_name", &["Name", "BaseDllName", "Module Name", "File Path"]),
            ("base", &["Base", "DllBase", "Start"]),
            ("offset", &["Offset", "PgOff"]),
            ("size", &["Size", "SizeOfImage", "End"]),
            ("code_size", &["Code Size"]),
            ("pid", &["PID"]),
            ("process_name", &["Process"]),
            ("path", &["Path", "FullDllName", "File", "File Path"]),
        ],
        PluginCategory::Service => &[
            ("service_name", &["Name"]),
            ("display_name", &["Display"]),
            ("pid", &["PID"]),
            ("start_type", &["Start"]),
            ("state", &["State"]),
            ("service_type", &["Type"]),
        ],
        PluginCategory::Hive => &[
            ("hive_path", &["FileFullPath", "Key", "Name"]),
            ("offset", &["Offset", "Hive Offset"]),
        ],
        PluginCategory::Network => &[
            ("protocol", &["Proto", "Protocol", "Type", "Interface"]),
            ("local_address", &["LocalAddr", "Local Address", "SrcAddr", "Local IP", "IP Address"]),
            ("local_port", &["LocalPort", "Local Port", "SrcPort"]),
            (
                "remote_address",
                &["ForeignAddr", "Foreign Address", "RemoteAddr", "DstAddr", "Remote IP", "Mac Address"],
            ),
            (
                "remote_port",
                &["ForeignPort", "Foreign Port", "RemotePort", "DstPort"],
            ),
            ("state", &["State", "Promiscuous"]),
            ("pid", &["PID", "Pid"]),
            ("process_name", &["Owner", "Process", "COMM"]),
            ("created", &["Created", "CreateTime"]),
        ],
        PluginCategory::Indicator => &[
            ("kind", &["Tag", "Type", "Variable", "KEY", "Protection", "CommandTime", "FD", "FileType", "FSType"]),
            ("value", &["Value", "VALUE", "FilePath", "MountPoint", "Mount Point", "File Path", "Name", "Path", "Command", "Protection", "Start VPN", "Process"]),
            ("pid", &["PID", "Pid"]),
            ("process_name", &["Process", "Name", "COMM"]),
            ("offset", &["Start VPN", "Offset", "Block", "HandleValue", "InodeAddr"]),
            ("encoding", &["End VPN", "Notes", "GrantedAccess", "FileMode"]),
        ],
    };
    let mut result = Map::new();
    let offset = ("offset", ["Offset", "Offset(V)", "Offset(P)"].as_slice());
    for (target, aliases) in columns.iter().chain([&offset]) {
        if let Some(v) = aliases.iter().find_map(|name| {
            row.get(*name).or_else(|| {
                row.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v)
            })
        }) && (v.is_number() || v.is_boolean() || v.as_str().is_some_and(|s| s.len() <= 4096))
        {
            result.insert((*target).into(), v.clone());
        }
    }
    if kind == PluginCategory::Indicator {
        // Combine Variable/KEY + Value into "KEY=VALUE" for envvars plugins so the indicator is self-describing.
        if matches!(
            plugin.name,
            "windows.envvars.Envars"
                | "linux.envvars.Envvars"
                | "mac.envars.Envars"
                | "envars"
        ) && let (Some(k), Some(v)) = (
            result.get("kind").and_then(Value::as_str).map(str::to_owned),
            result.get("value").and_then(Value::as_str).map(str::to_owned),
        ) {
            result.insert("kind".into(), json!("envvar"));
            result.insert("value".into(), json!(format!("{k}={v}")));
        } else if matches!(plugin.name, "windows.filescan.FileScan" | "filescan") {
            result.insert("kind".into(), json!("filescan"));
        } else if matches!(plugin.name, "linux.lsof.Lsof" | "mac.lsof.Lsof") {
            result.insert("kind".into(), json!("lsof"));
        } else if matches!(plugin.name, "linux.pagecache.Files" | "mac.list_files.List_Files") {
            result.insert("kind".into(), json!("cached-file"));
        } else if matches!(plugin.name, "linux.mountinfo.MountInfo" | "mac.mount.Mount") {
            result.insert("kind".into(), json!("mount"));
        }
    }
    // v2 combines each endpoint in one field. Split from the right for IPv6.
    if kind == PluginCategory::Network {
        for (address, port) in [
            ("local_address", "local_port"),
            ("remote_address", "remote_port"),
        ] {
            if !result.contains_key(port)
                && let Some((host, p)) = result
                    .get(address)
                    .and_then(Value::as_str)
                    .and_then(|v| v.rsplit_once(':'))
                && let Ok(number) = p.parse::<u16>()
            {
                let host = host.trim_matches(['[', ']']).to_string();
                result.insert(address.into(), json!(host));
                result.insert(port.into(), json!(number));
            }
        }
    }
    result
}
fn timestamp(value: &Value) -> Option<String> {
    let t = if let Some(s) = value.as_str() {
        let trimmed = s.trim();
        let normalized: Cow<'_, str> = if trimmed.contains(" UTC+") {
            Cow::Owned(trimmed.replace(" UTC+", "+"))
        } else {
            Cow::Borrowed(trimmed)
        };
        let s = normalized.as_ref();
        DateTime::parse_from_rfc3339(s)
            .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f%z"))
            .map(|d| d.with_timezone(&Utc))
            .or_else(|_| {
                NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").map(|d| d.and_utc())
            })
            .ok()?
    } else {
        DateTime::from_timestamp(value.as_i64()?, 0)?
    };
    Some(t.to_rfc3339_opts(SecondsFormat::Micros, true))
}
pub(crate) fn read_bounded_line_into<R: BufRead>(
    reader: &mut R,
    max: usize,
    line: &mut Vec<u8>,
) -> Result<bool, PluginError> {
    line.clear();
    let n = std::io::Read::take(reader, max as u64 + 1).read_until(b'\n', line)?;
    if n > max {
        return Err(PluginError::RowTooLarge(max));
    }
    Ok(n > 0)
}
pub(crate) fn check_runtime(cancelled: &AtomicBool, deadline: Instant) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(PluginError::Timeout)
    } else {
        Ok(())
    }
}
