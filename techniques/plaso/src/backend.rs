use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::{
    config::{BackendKind, PlasoConfig},
    model::{Capability, InputMessage, PluginError},
};

const MAX_DIAGNOSTIC_BYTES: usize = 64 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct ExternalTools {
    pub log2timeline: PathBuf,
    pub psort: PathBuf,
    pub version: String,
    log2timeline_help: String,
    psort_help: String,
}

#[derive(Debug, Clone)]
pub enum Backend {
    External(ExternalTools),
    Fake,
    Unavailable(String),
}

impl Backend {
    pub fn capability(&self) -> Capability {
        match self {
            Self::External(tools) => Capability {
                backend: "external".into(),
                available: true,
                log2timeline_path: Some(tools.log2timeline.display().to_string()),
                psort_path: Some(tools.psort.display().to_string()),
                plaso_version: Some(tools.version.clone()),
                reason: None,
            },
            Self::Fake => Capability {
                backend: "fake".into(),
                available: true,
                log2timeline_path: None,
                psort_path: None,
                plaso_version: Some("deterministic-test-backend".into()),
                reason: Some("test-only backend explicitly enabled by configuration".into()),
            },
            Self::Unavailable(reason) => Capability {
                backend: "external".into(),
                available: false,
                log2timeline_path: None,
                psort_path: None,
                plaso_version: None,
                reason: Some(reason.clone()),
            },
        }
    }
}

pub fn probe_backend(config: &PlasoConfig) -> Result<Backend, PluginError> {
    if config.backend == BackendKind::Fake {
        return Ok(Backend::Fake);
    }

    match probe_external(config) {
        Ok(tools) => Ok(Backend::External(tools)),
        Err(error) if config.backend == BackendKind::Auto => {
            Ok(Backend::Unavailable(error.to_string()))
        }
        Err(error) => Err(error),
    }
}

fn probe_external(config: &PlasoConfig) -> Result<ExternalTools, PluginError> {
    let log2timeline = resolve_tool(
        config.log2timeline_path.as_deref(),
        &["log2timeline.py", "log2timeline", "Log2timeline.exe"],
    )
    .ok_or_else(|| {
        PluginError::DependencyUnavailable(
            "log2timeline was not configured, packaged beside the worker, or found on PATH".into(),
        )
    })?;
    let psort = resolve_tool(
        config.psort_path.as_deref(),
        &["psort.py", "psort", "psort.exe"],
    )
    .ok_or_else(|| {
        PluginError::DependencyUnavailable(
            "psort was not configured, packaged beside the worker, or found on PATH".into(),
        )
    })?;

    let version = probe_text(&log2timeline, &[OsString::from("--version")])?;
    let log2timeline_help = probe_text(&log2timeline, &[OsString::from("--help")])?;
    let psort_help = probe_text(&psort, &[OsString::from("--help")])?;
    if !log2timeline_help.contains("--parsers") {
        return Err(PluginError::DependencyUnavailable(format!(
            "{} does not advertise the required --parsers option",
            log2timeline.display()
        )));
    }
    if !psort_help.contains("json_line") && !psort_help.contains("--output-format") {
        // Some releases list output modules only through a separate command. The
        // conventional -o interface is sufficient evidence to attempt json_line.
        if !psort_help.contains("-o") {
            return Err(PluginError::DependencyUnavailable(format!(
                "{} does not advertise a selectable output format",
                psort.display()
            )));
        }
    }

    Ok(ExternalTools {
        log2timeline,
        psort,
        version: first_nonempty_line(&version)
            .unwrap_or("unknown")
            .to_owned(),
        log2timeline_help,
        psort_help,
    })
}

fn resolve_tool(explicit: Option<&Path>, names: &[&str]) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return regular_file(path).then(|| path.to_path_buf());
    }

    if let Ok(worker) = env::current_exe()
        && let Some(directory) = worker.parent()
    {
        for relative in ["plaso", "resources/plaso", "."] {
            for name in names {
                let candidate = directory.join(relative).join(name);
                if regular_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }

    let search_path = env::var_os("PATH")?;
    for directory in env::split_paths(&search_path) {
        for name in names {
            let candidate = directory.join(name);
            if regular_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_file())
        .unwrap_or(false)
}

fn probe_text(executable: &Path, arguments: &[OsString]) -> Result<String, PluginError> {
    let temporary = tempfile::tempdir()?;
    let result = run_command(
        executable,
        arguments,
        temporary.path(),
        Instant::now() + PROBE_TIMEOUT,
        u64::MAX,
        &AtomicBool::new(false),
    )?;
    if !result.status.success() {
        return Err(PluginError::DependencyUnavailable(format!(
            "{} probe failed with {}: {}",
            executable.display(),
            result.status,
            result.diagnostic()
        )));
    }
    let mut combined = result.stdout;
    combined.extend_from_slice(&result.stderr);
    Ok(String::from_utf8_lossy(&combined).into_owned())
}

fn first_nonempty_line(value: &str) -> Option<&str> {
    value.lines().map(str::trim).find(|line| !line.is_empty())
}

pub fn generate_export(
    backend: &Backend,
    config: &PlasoConfig,
    input: &InputMessage,
    work_directory: &Path,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, String), PluginError> {
    match backend {
        Backend::External(tools) => {
            generate_external(tools, config, input, work_directory, deadline, cancelled)
        }
        Backend::Fake => generate_fake(input, work_directory, cancelled),
        Backend::Unavailable(reason) => Err(PluginError::DependencyUnavailable(reason.clone())),
    }
}

fn generate_fake(
    input: &InputMessage,
    work_directory: &Path,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, String), PluginError> {
    check_cancelled(cancelled)?;
    let export = work_directory.join("events.jsonl");
    fs::copy(&input.staged_path, &export)?;
    check_cancelled(cancelled)?;
    Ok((export, "deterministic-test-backend".into()))
}

fn generate_external(
    tools: &ExternalTools,
    config: &PlasoConfig,
    input: &InputMessage,
    work_directory: &Path,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, String), PluginError> {
    let storage = work_directory.join("timeline.plaso");
    let export = work_directory.join("events.jsonl");
    let filter_path = if let Some(filter) = &config.file_filter_yaml {
        let path = work_directory.join("collection-filter.yaml");
        let mut file = File::create(&path)?;
        file.write_all(filter.as_bytes())?;
        file.sync_all()?;
        Some(path)
    } else {
        None
    };

    let collection_arguments = build_collection_arguments(
        tools,
        config,
        &input.staged_path,
        &storage,
        filter_path.as_deref(),
    )?;
    let collection = run_command(
        &tools.log2timeline,
        &collection_arguments,
        work_directory,
        deadline,
        config.max_disk_bytes,
        cancelled,
    )?;
    if !collection.status.success() {
        return Err(PluginError::ExternalProcess(format!(
            "log2timeline exited with {}: {}",
            collection.status,
            collection.diagnostic()
        )));
    }
    ensure_regular_bounded(&storage, config.max_disk_bytes, "Plaso storage")?;

    let export_arguments = build_export_arguments(tools, config, &storage, &export)?;
    let exported = run_command(
        &tools.psort,
        &export_arguments,
        work_directory,
        deadline,
        config.max_disk_bytes,
        cancelled,
    )?;
    if !exported.status.success() {
        return Err(PluginError::ExternalProcess(format!(
            "psort exited with {}: {}",
            exported.status,
            exported.diagnostic()
        )));
    }
    ensure_regular_bounded(&export, config.max_export_bytes, "JSONL export")?;
    Ok((export, tools.version.clone()))
}

pub fn build_collection_arguments(
    tools: &ExternalTools,
    config: &PlasoConfig,
    input: &Path,
    storage: &Path,
    filter_path: Option<&Path>,
) -> Result<Vec<OsString>, PluginError> {
    let help = &tools.log2timeline_help;
    let mut args = Vec::new();

    push_required_option(help, &mut args, &["--vss-stores", "--vss_stores"], "all")?;
    push_required_option(help, &mut args, &["--partitions"], "all")?;
    if help.contains("--hashers") {
        args.extend([OsString::from("--hashers"), OsString::from("none")]);
    }
    push_required_option(help, &mut args, &["--parsers"], &config.parser_expression)?;
    push_required_option(help, &mut args, &["--workers"], &config.workers.to_string())?;
    push_required_option(help, &mut args, &["--timezone", "-z"], &config.timezone)?;

    if let Some(path) = filter_path {
        let flag = find_option(help, &["--file-filter", "--filter-file"]).ok_or_else(|| {
            PluginError::DependencyUnavailable(
                "configured fileFilterYaml but log2timeline has no file-filter option".into(),
            )
        })?;
        args.push(OsString::from(flag));
        args.push(path.as_os_str().to_owned());
    }

    if help.contains("--storage-file") {
        args.push(OsString::from("--storage-file"));
        args.push(storage.as_os_str().to_owned());
        args.push(input.as_os_str().to_owned());
    } else {
        args.push(storage.as_os_str().to_owned());
        args.push(input.as_os_str().to_owned());
    }
    Ok(args)
}

fn build_export_arguments(
    tools: &ExternalTools,
    config: &PlasoConfig,
    storage: &Path,
    export: &Path,
) -> Result<Vec<OsString>, PluginError> {
    let mut args = vec![
        OsString::from("-o"),
        OsString::from("json_line"),
        OsString::from("-w"),
        export.as_os_str().to_owned(),
    ];
    if let Some(flag) = find_option(
        &tools.psort_help,
        &["--output-time-zone", "--output_time_zone"],
    ) {
        args.push(OsString::from(flag));
        args.push(OsString::from(&config.output_timezone));
    }
    args.push(storage.as_os_str().to_owned());
    Ok(args)
}

fn push_required_option(
    help: &str,
    arguments: &mut Vec<OsString>,
    candidates: &[&str],
    value: &str,
) -> Result<(), PluginError> {
    let flag = find_option(help, candidates).ok_or_else(|| {
        PluginError::DependencyUnavailable(format!(
            "log2timeline does not advertise required option {}",
            candidates.join(" or ")
        ))
    })?;
    arguments.push(OsString::from(flag));
    arguments.push(OsString::from(value));
    Ok(())
}

fn find_option<'a>(help: &str, candidates: &'a [&str]) -> Option<&'a str> {
    candidates
        .iter()
        .copied()
        .find(|candidate| help.contains(candidate))
}

fn ensure_regular_bounded(path: &Path, maximum: u64, label: &str) -> Result<(), PluginError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        PluginError::ExternalProcess(format!("{label} was not created: {error}"))
    })?;
    if !metadata.file_type().is_file() {
        return Err(PluginError::ExternalProcess(format!(
            "{label} is not a regular file"
        )));
    }
    if metadata.len() > maximum {
        return Err(PluginError::ExportLimit(maximum));
    }
    Ok(())
}

struct CommandResult {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl CommandResult {
    fn diagnostic(&self) -> String {
        let bytes = if self.stderr.is_empty() {
            &self.stdout
        } else {
            &self.stderr
        };
        let text = String::from_utf8_lossy(bytes);
        text.chars().take(4096).collect::<String>()
    }
}

fn run_command(
    executable: &Path,
    arguments: &[OsString],
    work_directory: &Path,
    deadline: Instant,
    maximum_disk_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<CommandResult, PluginError> {
    check_cancelled(cancelled)?;
    let mut command = Command::new(executable);
    command
        .args(arguments)
        .current_dir(work_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("PYTHONUNBUFFERED", "1")
        .env("TZ", "UTC")
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .env_remove("PYTHONSTARTUP")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy");
    #[cfg(unix)]
    command.process_group(0);

    let mut child = command.spawn().map_err(|error| {
        PluginError::DependencyUnavailable(format!(
            "failed to launch {}: {error}",
            executable.display()
        ))
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("child stdout pipe unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("child stderr pipe unavailable"))?;
    let stdout_reader = thread::spawn(move || drain_bounded(stdout, MAX_DIAGNOSTIC_BYTES));
    let stderr_reader = thread::spawn(move || drain_bounded(stderr, MAX_DIAGNOSTIC_BYTES));

    let status = loop {
        if cancelled.load(Ordering::Relaxed) {
            terminate(&mut child);
            let _ = child.wait();
            join_reader(stdout_reader)?;
            join_reader(stderr_reader)?;
            return Err(PluginError::Cancelled);
        }
        if Instant::now() >= deadline {
            terminate(&mut child);
            let _ = child.wait();
            join_reader(stdout_reader)?;
            join_reader(stderr_reader)?;
            return Err(PluginError::Timeout);
        }
        if directory_size(work_directory, maximum_disk_bytes)? > maximum_disk_bytes {
            terminate(&mut child);
            let _ = child.wait();
            join_reader(stdout_reader)?;
            join_reader(stderr_reader)?;
            return Err(PluginError::DiskLimit(maximum_disk_bytes));
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(50));
    };

    Ok(CommandResult {
        status,
        stdout: join_reader(stdout_reader)?,
        stderr: join_reader(stderr_reader)?,
    })
}

fn join_reader(handle: thread::JoinHandle<io::Result<Vec<u8>>>) -> Result<Vec<u8>, PluginError> {
    handle
        .join()
        .map_err(|_| io::Error::other("diagnostic reader thread panicked"))?
        .map_err(PluginError::Io)
}

fn drain_bounded<R: Read>(mut reader: R, limit: usize) -> io::Result<Vec<u8>> {
    let mut retained = Vec::with_capacity(limit.min(8192));
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = limit.saturating_sub(retained.len());
        if remaining > 0 {
            retained.extend_from_slice(&buffer[..count.min(remaining)]);
        }
    }
    Ok(retained)
}

fn terminate(child: &mut Child) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
}

fn directory_size(path: &Path, stop_after: u64) -> io::Result<u64> {
    fn visit(path: &Path, total: &mut u64, stop_after: u64) -> io::Result<()> {
        if *total > stop_after {
            return Ok(());
        }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_file() {
                *total = total.saturating_add(metadata.len());
            } else if metadata.file_type().is_dir() {
                visit(&entry.path(), total, stop_after)?;
            }
            if *total > stop_after {
                break;
            }
        }
        Ok(())
    }

    let mut total = 0;
    visit(path, &mut total, stop_after)?;
    Ok(total)
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;

    use super::*;
    use crate::config::PlasoConfig;

    fn tools(help: &str) -> ExternalTools {
        ExternalTools {
            log2timeline: PathBuf::from("log2timeline.py"),
            psort: PathBuf::from("psort.py"),
            version: "test".into(),
            log2timeline_help: help.into(),
            psort_help: "-o -w --output-time-zone".into(),
        }
    }

    #[test]
    fn builds_modern_bounded_collection_command_without_a_shell() {
        let config = PlasoConfig::from_json(&json!({
            "timezone":"Australia/Sydney",
            "fileFilterYaml":"type: include\npaths: ['/Windows/.+']",
            "workers":2
        }))
        .unwrap();
        let args = build_collection_arguments(
            &tools("--vss-stores --partitions --hashers --parsers --workers --timezone --file-filter --storage-file"),
            &config,
            Path::new("/stage/image.E01"),
            Path::new("/work/timeline.plaso"),
            Some(Path::new("/work/filter.yaml")),
        )
        .unwrap();
        let rendered = args
            .iter()
            .map(|value| value.to_string_lossy())
            .collect::<Vec<_>>();
        assert!(
            rendered
                .windows(2)
                .any(|pair| pair == ["--timezone", "Australia/Sydney"])
        );
        assert!(
            rendered
                .windows(2)
                .any(|pair| pair == ["--file-filter", "/work/filter.yaml"])
        );
        assert!(rendered.iter().any(|value| value.contains("!chrome_cache")));
        assert_eq!(rendered.last().unwrap(), &"/stage/image.E01");
    }

    #[test]
    fn supports_historical_autopsy_style_option_names_and_positional_storage() {
        let config = PlasoConfig::from_json(&json!({})).unwrap();
        let args = build_collection_arguments(
            &tools("--vss_stores --partitions --hashers --parsers --workers -z --filter-file"),
            &config,
            Path::new("image.raw"),
            Path::new("timeline.plaso"),
            None,
        )
        .unwrap();
        let rendered = args
            .iter()
            .map(|value| value.to_string_lossy())
            .collect::<Vec<_>>();
        assert!(
            rendered
                .windows(2)
                .any(|pair| pair == ["--vss_stores", "all"])
        );
        assert_eq!(
            &rendered[rendered.len() - 2..],
            &["timeline.plaso", "image.raw"]
        );
    }
}
