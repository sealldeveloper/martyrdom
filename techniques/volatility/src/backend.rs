use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use serde_json::Value;

use crate::{
    config::{BackendKind, PluginSpec, VolatilityConfig},
    model::{Capability, InputMessage, PluginError},
};

const MAX_DIAGNOSTIC_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct CommandInvocation {
    pub program: PathBuf,
    pub prefix: Vec<OsString>,
    pub display: String,
}

#[derive(Debug, Clone)]
pub struct ExternalTool {
    pub invocation: CommandInvocation,
    pub version: String,
    pub help: String,
}

#[derive(Debug, Clone)]
pub enum Backend {
    External(ExternalTool),
    Fake,
    Unavailable(String),
}

impl Backend {
    pub fn capability(&self, config: &VolatilityConfig) -> Capability {
        let selected_plugins = config
            .plugins
            .iter()
            .map(|plugin| plugin.name.clone())
            .collect();
        match self {
            Self::External(tool) => Capability {
                backend: "external".into(),
                available: true,
                invocation: Some(tool.invocation.display.clone()),
                volatility_version: Some(tool.version.clone()),
                offline_enforced: true,
                selected_plugins,
                reason: None,
            },
            Self::Fake => Capability {
                backend: "fake".into(),
                available: true,
                invocation: None,
                volatility_version: Some("deterministic-test-backend".into()),
                offline_enforced: true,
                selected_plugins,
                reason: Some("test-only backend explicitly enabled by configuration".into()),
            },
            Self::Unavailable(reason) => Capability {
                backend: "external".into(),
                available: false,
                invocation: None,
                volatility_version: None,
                offline_enforced: true,
                selected_plugins,
                reason: Some(reason.clone()),
            },
        }
    }
}

pub fn probe_backend(config: &VolatilityConfig) -> Result<Backend, PluginError> {
    if config.backend == BackendKind::Fake {
        return Ok(Backend::Fake);
    }
    match probe_external(config) {
        Ok(tool) => Ok(Backend::External(tool)),
        Err(error) if config.backend == BackendKind::Auto => {
            Ok(Backend::Unavailable(error.to_string()))
        }
        Err(error) => Err(error),
    }
}

fn probe_external(config: &VolatilityConfig) -> Result<ExternalTool, PluginError> {
    for symbols in &config.symbol_directories {
        let canonical = fs::canonicalize(symbols).map_err(|error| {
            PluginError::DependencyUnavailable(format!(
                "symbol directory {} is unavailable: {error}",
                symbols.display()
            ))
        })?;
        if !fs::symlink_metadata(&canonical)?.file_type().is_dir() {
            return Err(PluginError::DependencyUnavailable(format!(
                "symbol path {} is not a directory",
                canonical.display()
            )));
        }
    }
    let invocation = resolve_invocation(config).ok_or_else(|| {
        PluginError::DependencyUnavailable(
            "Volatility 3 was not configured, packaged beside the worker, or found on PATH".into(),
        )
    })?;
    let temporary = tempfile::tempdir()?;
    let help_result = run_command(
        &invocation,
        &[OsString::from("-h")],
        temporary.path(),
        None,
        Instant::now() + config.probe_timeout,
        u64::MAX,
        u64::MAX,
        &AtomicBool::new(false),
    )?;
    if !help_result.status.success() {
        return Err(PluginError::DependencyUnavailable(format!(
            "{} help probe failed with {}: {}",
            invocation.display,
            help_result.status,
            help_result.diagnostic()
        )));
    }
    let mut help_bytes = help_result.stdout;
    help_bytes.extend_from_slice(&help_result.stderr);
    let help = String::from_utf8_lossy(&help_bytes).into_owned();
    for required in ["--offline", "--cache-path", "--renderer", "--file"] {
        if !help.contains(required) {
            return Err(PluginError::DependencyUnavailable(format!(
                "{} does not advertise required option {required}",
                invocation.display
            )));
        }
    }
    if !help.to_ascii_lowercase().contains("jsonl") {
        return Err(PluginError::DependencyUnavailable(format!(
            "{} does not advertise the JSONL renderer",
            invocation.display
        )));
    }
    if !config.symbol_directories.is_empty()
        && !help.contains("--symbol-dirs")
        && !help.contains("-s")
    {
        return Err(PluginError::DependencyUnavailable(format!(
            "{} does not advertise symbol directory configuration",
            invocation.display
        )));
    }
    for plugin in &config.plugins {
        if !help.contains(&plugin.name) {
            return Err(PluginError::DependencyUnavailable(format!(
                "{} does not advertise requested plugin {}",
                invocation.display, plugin.name
            )));
        }
    }
    let version = help
        .lines()
        .map(str::trim)
        .find(|line| {
            line.to_ascii_lowercase().contains("volatility")
                && line.chars().any(|c| c.is_ascii_digit())
        })
        .unwrap_or("Volatility 3 version not reported")
        .chars()
        .take(512)
        .collect();
    Ok(ExternalTool {
        invocation,
        version,
        help,
    })
}

fn resolve_invocation(config: &VolatilityConfig) -> Option<CommandInvocation> {
    if let Some(module) = &config.volatility_module {
        let python = config.python_path.as_deref()?;
        if !regular_file(python) {
            return None;
        }
        let bootstrap = format!(
            "import importlib,sys; sys.stderr.reconfigure(encoding='utf-8'); sys.stdout.reconfigure(encoding='utf-8'); importlib.import_module('{module}').main()"
        );
        return Some(CommandInvocation {
            program: python.to_path_buf(),
            prefix: vec![OsString::from("-c"), OsString::from(bootstrap)],
            display: format!("{} -c <{} library entry point>", python.display(), module),
        });
    }
    if let Some(path) = &config.volatility_path {
        if !regular_file(path) {
            return None;
        }
        if let Some(python) = &config.python_path {
            if !regular_file(python) {
                return None;
            }
            return Some(CommandInvocation {
                program: python.clone(),
                prefix: vec![path.as_os_str().to_owned()],
                display: format!("{} {}", python.display(), path.display()),
            });
        }
        return Some(CommandInvocation {
            program: path.clone(),
            prefix: Vec::new(),
            display: path.display().to_string(),
        });
    }

    let names = ["vol", "vol.py", "volatility3", "volatility", "vol.exe"];
    if let Ok(worker) = env::current_exe()
        && let Some(directory) = worker.parent()
    {
        for relative in ["volatility", "resources/volatility", "."] {
            for name in names {
                let candidate = directory.join(relative).join(name);
                if regular_file(&candidate) {
                    return Some(CommandInvocation {
                        display: candidate.display().to_string(),
                        program: candidate,
                        prefix: Vec::new(),
                    });
                }
            }
        }
    }
    let search_path = env::var_os("PATH")?;
    for directory in env::split_paths(&search_path) {
        for name in names {
            let candidate = directory.join(name);
            if regular_file(&candidate) {
                return Some(CommandInvocation {
                    display: candidate.display().to_string(),
                    program: candidate,
                    prefix: Vec::new(),
                });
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

pub fn run_plugin(
    backend: &Backend,
    config: &VolatilityConfig,
    input: &InputMessage,
    plugin: &PluginSpec,
    plugin_index: usize,
    work_directory: &Path,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, String), PluginError> {
    match backend {
        Backend::External(tool) => run_external_plugin(
            tool,
            config,
            input,
            plugin,
            plugin_index,
            work_directory,
            deadline,
            cancelled,
        ),
        Backend::Fake => run_fake_plugin(
            input,
            plugin,
            plugin_index,
            work_directory,
            config,
            cancelled,
        ),
        Backend::Unavailable(reason) => Err(PluginError::DependencyUnavailable(reason.clone())),
    }
}

fn run_external_plugin(
    tool: &ExternalTool,
    config: &VolatilityConfig,
    input: &InputMessage,
    plugin: &PluginSpec,
    plugin_index: usize,
    work_directory: &Path,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, String), PluginError> {
    let output = work_directory.join(format!("plugin-{plugin_index:03}.jsonl"));
    let cache = work_directory.join("cache");
    let generated = work_directory.join("generated");
    fs::create_dir_all(&cache)?;
    fs::create_dir_all(&generated)?;

    let mut arguments = vec![
        OsString::from("-q"),
        OsString::from("-r"),
        OsString::from("jsonl"),
        OsString::from("-f"),
        input.staged_path.as_os_str().to_owned(),
        OsString::from("--cache-path"),
        cache.as_os_str().to_owned(),
        OsString::from("--offline"),
        OsString::from("-o"),
        generated.as_os_str().to_owned(),
    ];
    if tool.help.contains("--parallelism") {
        arguments.extend([OsString::from("--parallelism"), OsString::from("off")]);
    }
    if !config.symbol_directories.is_empty() {
        let joined = config
            .symbol_directories
            .iter()
            .map(|path| path.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join(";");
        arguments.extend([OsString::from("-s"), OsString::from(joined)]);
    }
    arguments.push(OsString::from(&plugin.name));
    arguments.extend(plugin.arguments.iter().map(OsString::from));

    let result = run_command(
        &tool.invocation,
        &arguments,
        work_directory,
        Some(&output),
        deadline,
        config.max_disk_bytes,
        config.max_plugin_output_bytes,
        cancelled,
    )?;
    if !result.status.success() {
        return Err(PluginError::ExternalProcess(format!(
            "{} exited with {}: {}",
            plugin.name,
            result.status,
            result.diagnostic()
        )));
    }
    ensure_regular_bounded(&output, config.max_plugin_output_bytes)?;
    Ok((output, tool.version.clone()))
}

fn run_fake_plugin(
    input: &InputMessage,
    plugin: &PluginSpec,
    plugin_index: usize,
    work_directory: &Path,
    config: &VolatilityConfig,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, String), PluginError> {
    check_cancelled(cancelled)?;
    let output = work_directory.join(format!("fake-plugin-{plugin_index:03}.jsonl"));
    let source = File::open(&input.staged_path)?;
    let mut writer = File::create(&output)?;
    let mut written = 0_u64;
    for line in BufReader::new(source).lines() {
        check_cancelled(cancelled)?;
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let envelope: Value = serde_json::from_str(&line)?;
        if envelope.get("plugin").and_then(Value::as_str) != Some(plugin.name.as_str()) {
            continue;
        }
        let row = envelope.get("row").ok_or_else(|| {
            PluginError::InvalidConfig("fake fixture envelope is missing row".into())
        })?;
        let mut encoded = serde_json::to_vec(row)?;
        encoded.push(b'\n');
        written = written
            .checked_add(encoded.len() as u64)
            .ok_or(PluginError::ExportLimit(config.max_plugin_output_bytes))?;
        if written > config.max_plugin_output_bytes {
            return Err(PluginError::ExportLimit(config.max_plugin_output_bytes));
        }
        writer.write_all(&encoded)?;
    }
    writer.sync_all()?;
    if directory_size(work_directory, config.max_disk_bytes)? > config.max_disk_bytes {
        return Err(PluginError::DiskLimit(config.max_disk_bytes));
    }
    Ok((output, "deterministic-test-backend".into()))
}

fn ensure_regular_bounded(path: &Path, maximum: u64) -> Result<(), PluginError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        PluginError::ExternalProcess(format!("Volatility JSONL output was not created: {error}"))
    })?;
    if !metadata.file_type().is_file() {
        return Err(PluginError::ExternalProcess(
            "Volatility JSONL output is not a regular file".into(),
        ));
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
        String::from_utf8_lossy(bytes).chars().take(4096).collect()
    }
}

fn run_command(
    invocation: &CommandInvocation,
    arguments: &[OsString],
    work_directory: &Path,
    stdout_path: Option<&Path>,
    deadline: Instant,
    maximum_disk_bytes: u64,
    maximum_output_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<CommandResult, PluginError> {
    check_cancelled(cancelled)?;
    let isolated_home = work_directory.join("home");
    let isolated_config = work_directory.join("config");
    fs::create_dir_all(&isolated_home)?;
    fs::create_dir_all(&isolated_config)?;
    let stdout = if let Some(path) = stdout_path {
        Stdio::from(File::create(path)?)
    } else {
        Stdio::piped()
    };
    let mut command = Command::new(&invocation.program);
    command
        .args(&invocation.prefix)
        .args(arguments)
        .current_dir(work_directory)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .env("PYTHONUNBUFFERED", "1")
        .env("TZ", "UTC")
        .env("HOME", &isolated_home)
        .env("USERPROFILE", &isolated_home)
        .env("XDG_CONFIG_HOME", &isolated_config)
        .env("APPDATA", &isolated_config)
        .env("LOCALAPPDATA", &isolated_config)
        .env_remove("PYTHONPATH")
        .env_remove("PYTHONHOME")
        .env_remove("PYTHONSTARTUP")
        .env_remove("VOLATILITY_HOME")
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
            invocation.display
        ))
    })?;
    let stdout_reader = child
        .stdout
        .take()
        .map(|stdout| thread::spawn(move || drain_bounded(stdout, MAX_DIAGNOSTIC_BYTES)));
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("child stderr pipe unavailable"))?;
    let stderr_reader = thread::spawn(move || drain_bounded(stderr, MAX_DIAGNOSTIC_BYTES));

    let status = loop {
        if cancelled.load(Ordering::Relaxed) {
            terminate(&mut child);
            let _ = child.wait();
            join_optional(stdout_reader)?;
            join_reader(stderr_reader)?;
            return Err(PluginError::Cancelled);
        }
        if Instant::now() >= deadline {
            terminate(&mut child);
            let _ = child.wait();
            join_optional(stdout_reader)?;
            join_reader(stderr_reader)?;
            return Err(PluginError::Timeout);
        }
        if directory_size(work_directory, maximum_disk_bytes)? > maximum_disk_bytes {
            terminate(&mut child);
            let _ = child.wait();
            join_optional(stdout_reader)?;
            join_reader(stderr_reader)?;
            return Err(PluginError::DiskLimit(maximum_disk_bytes));
        }
        if let Some(path) = stdout_path
            && path.metadata().map(|metadata| metadata.len()).unwrap_or(0) > maximum_output_bytes
        {
            terminate(&mut child);
            let _ = child.wait();
            join_optional(stdout_reader)?;
            join_reader(stderr_reader)?;
            return Err(PluginError::ExportLimit(maximum_output_bytes));
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(50));
    };

    Ok(CommandResult {
        status,
        stdout: join_optional(stdout_reader)?,
        stderr: join_reader(stderr_reader)?,
    })
}

fn join_optional(
    handle: Option<thread::JoinHandle<io::Result<Vec<u8>>>>,
) -> Result<Vec<u8>, PluginError> {
    handle.map(join_reader).unwrap_or_else(|| Ok(Vec::new()))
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
    use serde_json::json;

    use super::*;
    use crate::config::VolatilityConfig;

    #[test]
    fn module_invocation_is_explicit_and_shell_free() {
        let python = std::env::current_exe().unwrap();
        let config = VolatilityConfig::from_json(&json!({
            "plugins":["windows.pslist.PsList"],
            "pythonPath":python,
            "volatilityModule":"volatility3.cli"
        }))
        .unwrap();
        let invocation = resolve_invocation(&config).unwrap();
        assert_eq!(invocation.prefix[0], "-c");
        assert!(
            invocation.prefix[1]
                .to_string_lossy()
                .contains("import_module('volatility3.cli').main()")
        );
    }
}
