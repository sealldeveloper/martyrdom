use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsStr,
    fs::File,
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use base64::Engine;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, Warning,
    model::provenance, time::srum_timestamp,
};

mod sum;

const ADAPTER_PROTOCOL: &str = "martyrdom.libesedb-adapter/v1";
const ADAPTER_CAPABILITY: &str = "export-jsonl-v1";
const ADAPTER_STDIO_LIMIT: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdapterCapabilities {
    protocol: String,
    backend: String,
    backend_version: String,
    #[serde(default)]
    capabilities: Vec<String>,
    safe_read_only: bool,
}

#[derive(Debug, Deserialize)]
struct AdapterRow {
    table: String,
    #[serde(default, alias = "rowId")]
    row: Option<Value>,
    #[serde(default, alias = "values")]
    columns: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
struct ResolvedId {
    display: String,
    sid: Option<String>,
}

struct ProcessOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
}

pub fn parse(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    check_cancelled(&cancelled)?;
    let adapter = find_adapter(config)?;
    let capabilities = probe_adapter(&adapter, config, cancelled.clone())?;
    let temporary = tempfile::Builder::new()
        .prefix("martyrdom-srum-")
        .tempdir()?;
    let output_path = temporary.path().join("srum.jsonl");
    export_ese(
        &adapter,
        input,
        &output_path,
        temporary.path(),
        config,
        cancelled.clone(),
    )?;
    let metadata = std::fs::symlink_metadata(&output_path).map_err(|error| {
        PluginError::EseAdapter(format!(
            "adapter did not create {}: {error}",
            output_path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::EseAdapter(
            "adapter output must be a regular, non-symlink file".into(),
        ));
    }
    if metadata.len() > config.max_adapter_output_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_adapter_output_bytes,
        });
    }

    let is_sum = !crate::model::input_basename(input).eq_ignore_ascii_case("SRUDB.dat");
    let id_map = if is_sum {
        None
    } else {
        Some(read_id_map(&output_path, config, cancelled.clone())?)
    };
    let emitted_before = stats.artifacts;
    parse_usage_rows(
        input,
        &output_path,
        &capabilities,
        id_map.as_ref(),
        config,
        cancelled,
        sink,
        stats,
    )?;
    if stats.artifacts == emitted_before && is_sum {
        sink.warning(Warning {
            code: "SUM_NO_SUPPORTED_USAGE_ROWS".into(),
            message: "no supported SUM CLIENTS usage counts or timestamps".into(),
        })?;
        stats.warnings += 1;
    } else if stats.artifacts == emitted_before {
        sink.warning(Warning {
            code: "SRUM_NO_SUPPORTED_USAGE_ROWS".into(),
            message: "the ESE adapter exported no supported SRUM application, network, or resource usage rows".into(),
        })?;
        stats.warnings += 1;
    }
    Ok(())
}

fn find_adapter(config: &ParseConfig) -> Result<PathBuf, PluginError> {
    if let Some(path) = &config.srum_adapter_path {
        return resolve_command(path).ok_or_else(|| {
            PluginError::EseBackendUnavailable(format!(
                "configured adapter {} was not found",
                path.display()
            ))
        });
    }
    if let Some(path) = std::env::var_os("MARTYRDOM_LIBESEDB_ADAPTER") {
        let path = PathBuf::from(path);
        return resolve_command(&path).ok_or_else(|| {
            PluginError::EseBackendUnavailable(format!(
                "MARTYRDOM_LIBESEDB_ADAPTER={} was not found",
                path.display()
            ))
        });
    }
    resolve_command(Path::new("martyrdom-libesedb-adapter")).ok_or_else(|| {
        PluginError::EseBackendUnavailable(
            "martyrdom-libesedb-adapter is not on PATH; ActivitiesCache.db remains supported without it"
                .into(),
        )
    })
}

fn resolve_command(path: &Path) -> Option<PathBuf> {
    if path.components().count() > 1 || path.is_absolute() {
        return path.is_file().then(|| path.to_owned());
    }
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .map(|directory| directory.join(path))
        .find(|candidate| candidate.is_file())
}

fn probe_adapter(
    adapter: &Path,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
) -> Result<AdapterCapabilities, PluginError> {
    let output = run_adapter(
        adapter,
        [
            OsStr::new("probe"),
            OsStr::new("--protocol"),
            OsStr::new(ADAPTER_PROTOCOL),
        ],
        None,
        config.adapter_timeout_seconds,
        cancelled,
    )?;
    if !output.status.success() {
        return Err(PluginError::EseBackendUnavailable(process_failure(
            "capability probe",
            &output,
        )));
    }
    if output.stdout_truncated {
        return Err(PluginError::EseBackendUnavailable(
            "adapter capability response exceeded 64 KiB".into(),
        ));
    }
    let capabilities: AdapterCapabilities =
        serde_json::from_slice(&output.stdout).map_err(|error| {
            PluginError::EseBackendUnavailable(format!("invalid capability response: {error}"))
        })?;
    if capabilities.protocol != ADAPTER_PROTOCOL
        || !capabilities.backend.eq_ignore_ascii_case("libesedb")
        || capabilities.backend_version.trim().is_empty()
        || !capabilities.safe_read_only
        || !capabilities
            .capabilities
            .iter()
            .any(|value| value == ADAPTER_CAPABILITY)
    {
        return Err(PluginError::EseBackendUnavailable(
            "adapter did not attest the required protocol, libesedb backend, read-only mode, and export-jsonl-v1 capability".into(),
        ));
    }
    Ok(capabilities)
}

fn export_ese(
    adapter: &Path,
    input: &InputMessage,
    output_path: &Path,
    working_directory: &Path,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
) -> Result<(), PluginError> {
    let max_records = config.max_records.to_string();
    let arguments = [
        OsStr::new("export"),
        OsStr::new("--protocol"),
        OsStr::new(ADAPTER_PROTOCOL),
        OsStr::new("--input"),
        input.staged_path.as_os_str(),
        OsStr::new("--output"),
        output_path.as_os_str(),
        OsStr::new("--max-records"),
        OsStr::new(&max_records),
    ];
    let output = run_adapter(
        adapter,
        arguments,
        Some(working_directory),
        config.adapter_timeout_seconds,
        cancelled,
    )?;
    if !output.status.success() {
        return Err(PluginError::EseAdapter(process_failure("export", &output)));
    }
    if output.stdout_truncated || output.stderr_truncated {
        return Err(PluginError::EseAdapter(
            "adapter diagnostic output exceeded 64 KiB".into(),
        ));
    }
    Ok(())
}

fn run_adapter<I, S>(
    adapter: &Path,
    arguments: I,
    working_directory: Option<&Path>,
    timeout_seconds: u64,
    cancelled: Arc<AtomicBool>,
) -> Result<ProcessOutput, PluginError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(adapter);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env("MARTYRDOM_NETWORK", "disabled");
    if let Some(directory) = working_directory {
        command.current_dir(directory);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|error| {
        PluginError::EseBackendUnavailable(format!(
            "could not start {}: {error}",
            adapter.display()
        ))
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PluginError::EseAdapter("adapter stdout pipe was unavailable".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| PluginError::EseAdapter("adapter stderr pipe was unavailable".into()))?;
    let stdout_reader = thread::spawn(move || read_limited(stdout, ADAPTER_STDIO_LIMIT));
    let stderr_reader = thread::spawn(move || read_limited(stderr, ADAPTER_STDIO_LIMIT));
    let start = Instant::now();
    let status = loop {
        if cancelled.load(Ordering::Relaxed) {
            kill_adapter_process(&mut child);
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(PluginError::Cancelled);
        }
        if start.elapsed() >= Duration::from_secs(timeout_seconds) {
            kill_adapter_process(&mut child);
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(PluginError::AdapterTimeout(timeout_seconds));
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let (stdout, stdout_truncated) = stdout_reader
        .join()
        .map_err(|_| PluginError::EseAdapter("adapter stdout reader panicked".into()))??;
    let (stderr, stderr_truncated) = stderr_reader
        .join()
        .map_err(|_| PluginError::EseAdapter("adapter stderr reader panicked".into()))??;
    Ok(ProcessOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

fn kill_adapter_process(child: &mut std::process::Child) {
    #[cfg(unix)]
    // SAFETY: the child was placed in a fresh process group before spawn; a
    // negative PID targets that group and does not dereference memory.
    unsafe {
        let process_group = -(child.id() as i32);
        libc::kill(process_group, libc::SIGKILL);
    }
    let _ = child.kill();
}

fn read_limited<R: Read>(mut reader: R, limit: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut output = Vec::with_capacity(limit.min(4096));
    let mut buffer = [0_u8; 8192];
    let mut truncated = false;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = limit.saturating_sub(output.len());
        output.extend_from_slice(&buffer[..count.min(remaining)]);
        if count > remaining {
            truncated = true;
        }
    }
    Ok((output, truncated))
}

fn process_failure(action: &str, output: &ProcessOutput) -> String {
    format!(
        "adapter {action} exited with {} (diagnostic bytes withheld: {})",
        output.status,
        output.stderr.len()
    )
}

fn read_id_map(
    output_path: &Path,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
) -> Result<HashMap<String, ResolvedId>, PluginError> {
    let file = File::open(output_path)?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut rows_seen = 0_u64;
    let mut id_map = HashMap::new();
    let mut mapped_text_bytes = 0_usize;
    loop {
        check_cancelled(&cancelled)?;
        let count = read_bounded_line(&mut reader, &mut line, config.max_record_bytes)?;
        if count == 0 {
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        rows_seen += 1;
        if rows_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let row: AdapterRow = serde_json::from_slice(trim_line(&line)).map_err(|error| {
            PluginError::EseAdapter(format!("invalid adapter JSONL row {rows_seen}: {error}"))
        })?;
        if !is_id_map_row(&row) {
            continue;
        }
        if id_map.len() as u64 >= config.max_id_map_entries {
            return Err(PluginError::EseAdapter(format!(
                "SRUM ID map exceeds configured entry limit {}",
                config.max_id_map_entries
            )));
        }
        let Some(index) = scalar_string(column(&row.columns, "IdIndex")) else {
            continue;
        };
        let Some(blob) = column(&row.columns, "IdBlob") else {
            continue;
        };
        let Some(resolved) = resolve_id_blob(blob, config.max_text_bytes) else {
            continue;
        };
        mapped_text_bytes = mapped_text_bytes.saturating_add(resolved.display.len());
        let text_budget = (config.max_id_map_entries as usize)
            .saturating_mul(1024)
            .min(128 * 1024 * 1024);
        if mapped_text_bytes > text_budget {
            return Err(PluginError::EseAdapter(format!(
                "SRUM ID map text exceeds the bounded allocation budget of {text_budget} bytes"
            )));
        }
        id_map.insert(index, resolved);
    }
    Ok(id_map)
}

#[allow(clippy::too_many_arguments)]
fn parse_usage_rows(
    input: &InputMessage,
    output_path: &Path,
    capabilities: &AdapterCapabilities,
    id_map: Option<&HashMap<String, ResolvedId>>,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let file = File::open(output_path)?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut warned_tables = HashSet::new();
    let mut classification_cache: HashMap<(String, usize), (Vec<String>, Classification)> =
        HashMap::new();
    let mut classify_scratch = String::with_capacity(64);
    loop {
        check_cancelled(&cancelled)?;
        let count = read_bounded_line(&mut reader, &mut line, config.max_record_bytes)?;
        if count == 0 {
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if stats.records_seen >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        stats.records_seen += 1;
        let row: AdapterRow = serde_json::from_slice(trim_line(&line)).map_err(|error| {
            PluginError::EseAdapter(format!(
                "invalid adapter JSONL row {}: {error}",
                stats.records_seen
            ))
        })?;
        let Some(id_map) = id_map else {
            if let Some(artifact) = sum::artifact(input, &row, capabilities, stats.records_seen) {
                emit(artifact, config, sink, stats)?;
            }
            if stats.records_seen % config.progress_interval == 0 {
                sink.progress(stats.records_seen, None, "reading SUM usage rows")?;
            }
            continue;
        };
        if is_id_map_row(&row) {
            continue;
        }
        let classification = classify_cached(
            &row.table,
            &row.columns,
            &mut classification_cache,
            &mut classify_scratch,
        );
        let app_index = scalar_string(column(&row.columns, "AppId"));
        let user_index = scalar_string(column(&row.columns, "UserId"));
        let application = app_index
            .as_ref()
            .and_then(|index| id_map.get(index))
            .map(|resolved| resolved.display.clone())
            .or_else(|| app_index.clone().filter(|value| !is_integer(value)));
        let user_sid = user_index
            .as_ref()
            .and_then(|index| id_map.get(index))
            .and_then(|resolved| resolved.sid.clone())
            .or_else(|| user_index.clone().filter(|value| value.starts_with("S-1-")));

        if application.is_none() && !classification.network && !classification.resource {
            if warned_tables.insert(row.table.clone()) {
                sink.warning(Warning {
                    code: "SRUM_TABLE_UNCLASSIFIED".into(),
                    message: format!(
                        "{} has no recognized usage metrics or application identifier",
                        row.table
                    ),
                })?;
                stats.warnings += 1;
            }
            continue;
        }

        let context = ArtifactContext {
            input,
            row: &row,
            capabilities,
            application: application.as_deref(),
            app_index: app_index.as_deref(),
            user_sid: user_sid.as_deref(),
            user_index: user_index.as_deref(),
        };
        if application.is_some() {
            emit(
                build_artifact("os.application_usage", &context, false, false),
                config,
                sink,
                stats,
            )?;
        }
        if classification.resource {
            emit(
                build_artifact("os.resource_usage", &context, true, false),
                config,
                sink,
                stats,
            )?;
        }
        if classification.network {
            emit(
                build_artifact("os.network_usage", &context, false, true),
                config,
                sink,
                stats,
            )?;
        }
        if stats.records_seen % config.progress_interval == 0 {
            sink.progress(stats.records_seen, None, "reading SRUM usage rows")?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Classification {
    resource: bool,
    network: bool,
}

fn classify_cached(
    table: &str,
    columns: &BTreeMap<String, Value>,
    cache: &mut HashMap<(String, usize), (Vec<String>, Classification)>,
    scratch: &mut String,
) -> Classification {
    let key_count = columns.len();
    if let Some((cached_keys, cached_class)) = cache.get(&(table.to_owned(), key_count)) {
        if cached_keys.len() == key_count
            && cached_keys
                .iter()
                .zip(columns.keys())
                .all(|(a, b)| a == b)
        {
            return *cached_class;
        }
    }
    let class = classify_with_scratch(columns, scratch);
    let keys: Vec<String> = columns.keys().cloned().collect();
    cache.insert((table.to_owned(), key_count), (keys, class));
    class
}

fn classify_with_scratch(columns: &BTreeMap<String, Value>, scratch: &mut String) -> Classification {
    let mut network = false;
    let mut resource = false;
    for name in columns.keys() {
        scratch.clear();
        for byte in name.bytes() {
            if byte.is_ascii_alphanumeric() {
                scratch.push(byte.to_ascii_lowercase() as char);
            }
        }
        if !network
            && matches!(
                scratch.as_str(),
                "bytessent"
                    | "bytesrecvd"
                    | "bytesreceived"
                    | "interfaceluid"
                    | "l2profileid"
                    | "connectedtime"
                    | "connectstarttime"
            )
        {
            network = true;
        }
        if !resource
            && (scratch.contains("foreground")
                || scratch.contains("background")
                || scratch.contains("energy")
                || scratch.contains("cycletime")
                || scratch.contains("contextswitch")
                || scratch == "facetime")
        {
            resource = true;
        }
        if network && resource {
            break;
        }
    }
    Classification { resource, network }
}

struct ArtifactContext<'a> {
    input: &'a InputMessage,
    row: &'a AdapterRow,
    capabilities: &'a AdapterCapabilities,
    application: Option<&'a str>,
    app_index: Option<&'a str>,
    user_sid: Option<&'a str>,
    user_index: Option<&'a str>,
}

fn build_artifact(
    artifact_type: &str,
    context: &ArtifactContext<'_>,
    include_resource_metrics: bool,
    include_network_metrics: bool,
) -> Artifact {
    let row_id = context
        .row
        .row
        .as_ref()
        .and_then(|value| scalar_string(Some(value)))
        .or_else(|| scalar_string(column(&context.row.columns, "AutoIncId")))
        .unwrap_or_else(|| "unknown".into());
    let mut attributes = Map::new();
    attributes.insert("semantic_type".into(), json!(artifact_type));
    attributes.insert("source_table".into(), json!(context.row.table));
    attributes.insert("source_row_id".into(), json!(row_id));
    attributes.insert("evidence_scope".into(), json!("usage-accounting"));
    attributes.insert("execution_inference".into(), json!(false));
    attributes.insert("ese_backend".into(), json!(context.capabilities.backend));
    attributes.insert(
        "ese_backend_version".into(),
        json!(context.capabilities.backend_version),
    );
    if let Some(value) = context.application {
        attributes.insert("application_id".into(), json!(value));
    }
    if let Some(value) = context.app_index {
        attributes.insert("application_id_index".into(), json!(value));
    }
    if let Some(value) = context.user_sid {
        attributes.insert("user_sid".into(), json!(value));
    }
    if let Some(value) = context.user_index {
        attributes.insert("user_id_index".into(), json!(value));
    }
    copy_column(
        &mut attributes,
        &context.row.columns,
        "AutoIncId",
        "artifact_id",
    );

    if include_resource_metrics {
        for (source, target) in [
            ("ForegroundCycleTime", "foreground_cycle_time"),
            ("BackgroundCycleTime", "background_cycle_time"),
            ("FaceTime", "face_time"),
            ("ForegroundContextSwitches", "foreground_context_switches"),
            ("BackgroundContextSwitches", "background_context_switches"),
            ("ForegroundBytesRead", "foreground_bytes_read"),
            ("ForegroundBytesWritten", "foreground_bytes_written"),
            ("ForegroundNumReadOperations", "foreground_read_operations"),
            (
                "ForegroundNumWriteOperations",
                "foreground_write_operations",
            ),
            ("ForegroundNumberOfFlushes", "foreground_flushes"),
            ("BackgroundBytesRead", "background_bytes_read"),
            ("BackgroundBytesWritten", "background_bytes_written"),
            ("BackgroundNumReadOperations", "background_read_operations"),
            (
                "BackgroundNumWriteOperations",
                "background_write_operations",
            ),
            ("BackgroundNumberOfFlushes", "background_flushes"),
            ("Energy", "energy"),
            ("EnergyUsage", "energy_usage"),
            ("EnergyLoss", "energy_loss"),
            ("TotalEnergy", "total_energy"),
            ("CPUEnergy", "cpu_energy"),
            ("CpuEnergy", "cpu_energy"),
            ("SocEnergy", "soc_energy"),
            ("SOCEnergy", "soc_energy"),
            ("DisplayEnergy", "display_energy"),
            ("DiskEnergy", "disk_energy"),
            ("NetworkEnergy", "network_energy"),
            ("MBBEnergy", "mbb_energy"),
            ("OtherEnergy", "other_energy"),
            ("EmiEnergy", "emi_energy"),
            ("TaggedEnergy", "tagged_energy"),
            ("AttributedEnergy", "attributed_energy"),
            ("ForegroundEnergy", "foreground_energy"),
            ("BackgroundEnergy", "background_energy"),
            ("CpuCycleCount", "cpu_cycle_count"),
        ] {
            copy_column(&mut attributes, &context.row.columns, source, target);
        }
    }
    if include_network_metrics {
        for (source, target) in [
            ("BytesSent", "bytes_sent"),
            ("BytesRecvd", "bytes_received"),
            ("BytesReceived", "bytes_received"),
            ("ConnectedTime", "connected_time"),
            ("InterfaceLuid", "interface_luid"),
            ("L2ProfileId", "l2_profile_id"),
            ("L2ProfileFlags", "l2_profile_flags"),
        ] {
            copy_column(&mut attributes, &context.row.columns, source, target);
        }
    }

    let mut timestamps = Map::new();
    let mut top_timestamp = None;
    for (source, role) in [
        ("TimeStamp", "recorded"),
        ("ConnectStartTime", "connectedStart"),
        ("StartTime", "started"),
        ("EndTime", "ended"),
    ] {
        let Some(value) = column(&context.row.columns, source) else {
            continue;
        };
        let Some(evidence) = srum_timestamp(unwrap_value(value), source) else {
            continue;
        };
        if top_timestamp.is_none() {
            top_timestamp = evidence.normalized_utc.clone();
        }
        timestamps.insert(
            role.into(),
            serde_json::to_value(evidence).unwrap_or(Value::Null),
        );
    }
    attributes.insert("timestamps".into(), Value::Object(timestamps));
    let locator = format!("ese:table={};row={row_id}", context.row.table);
    Artifact {
        artifact_type: artifact_type.into(),
        category: "data".into(),
        timestamp: top_timestamp,
        attributes,
        provenance: provenance(
            context.input,
            "ESE/SRUM via libesedb adapter",
            locator,
            Some(&context.capabilities.backend_version),
        ),
        sensitivity: "private".into(),
    }
}

fn is_id_map_row(row: &AdapterRow) -> bool {
    normalize_name(&row.table).contains("idmap")
        || (column(&row.columns, "IdIndex").is_some() && column(&row.columns, "IdBlob").is_some())
}

fn column<'a>(columns: &'a BTreeMap<String, Value>, wanted: &str) -> Option<&'a Value> {
    columns
        .iter()
        .find(|(name, _)| eq_normalized(name, wanted))
        .map(|(_, value)| value)
}

fn eq_normalized(left: &str, right: &str) -> bool {
    let l = left
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| byte.to_ascii_lowercase());
    let r = right
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| byte.to_ascii_lowercase());
    l.eq(r)
}

fn normalize_name(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn unwrap_value(value: &Value) -> &Value {
    value
        .as_object()
        .and_then(|object| object.get("value"))
        .unwrap_or(value)
}

fn scalar_string(value: Option<&Value>) -> Option<String> {
    match unwrap_value(value?) {
        Value::Null => None,
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

fn copy_column(
    attributes: &mut Map<String, Value>,
    columns: &BTreeMap<String, Value>,
    source: &str,
    target: &str,
) {
    if let Some(value) = scalar_string(column(columns, source)) {
        attributes.insert(target.into(), json!(value));
    }
}

fn resolve_id_blob(value: &Value, max_text_bytes: usize) -> Option<ResolvedId> {
    let value = unwrap_value(value);
    if let Some(text) = value.as_str() {
        if text.len() > max_text_bytes {
            return None;
        }
        return Some(ResolvedId {
            sid: text.starts_with("S-1-").then(|| text.to_owned()),
            display: text.into(),
        });
    }
    let object = value.as_object()?;
    let encoding = object.get("encoding")?.as_str()?;
    let data = object.get("data")?.as_str()?;
    let bytes = match encoding {
        "hex" => hex_decode(data)?,
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(data)
            .ok()?,
        _ => return None,
    };
    if bytes.len() > max_text_bytes {
        return None;
    }
    if let Some(sid) = decode_sid(&bytes) {
        return Some(ResolvedId {
            display: sid.clone(),
            sid: Some(sid),
        });
    }
    let display = decode_utf16(&bytes)
        .or_else(|| String::from_utf8(bytes.clone()).ok())
        .unwrap_or_else(|| format!("{}:{}", encoding, data));
    Some(ResolvedId { display, sid: None })
}

fn decode_utf16(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|word| *word != 0)
        .collect();
    let text = String::from_utf16(&words).ok()?;
    let printable = text
        .chars()
        .filter(|character| !character.is_control())
        .count();
    (printable * 2 >= text.chars().count().max(1)).then_some(text)
}

fn decode_sid(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 || bytes[0] != 1 {
        return None;
    }
    let count = usize::from(bytes[1]);
    if bytes.len() != 8 + count * 4 {
        return None;
    }
    let authority = bytes[2..8]
        .iter()
        .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
    let mut sid = format!("S-{}-{authority}", bytes[0]);
    for chunk in bytes[8..].chunks_exact(4) {
        let subauthority = u32::from_le_bytes(chunk.try_into().ok()?);
        sid.push_str(&format!("-{subauthority}"));
    }
    Some(sid)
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

fn is_integer(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|character| character.is_ascii_digit())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    output: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, PluginError> {
    output.clear();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(output.len());
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(buffer.len(), |position| position + 1);
        if output.len().saturating_add(take) > limit {
            return Err(PluginError::EseAdapter(format!(
                "adapter JSONL record exceeds configured byte limit {limit}"
            )));
        }
        output.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(output.len());
        }
    }
}

fn trim_line(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && matches!(line[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &line[..end]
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

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
