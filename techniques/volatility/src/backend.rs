use crate::{
    config::{BackendKind, PluginSpec, VolatilityConfig},
    model::{Capability, InputMessage, PluginError},
};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{
    env,
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
pub struct ExternalTool {
    path: PathBuf,
    version: String,
}
#[derive(Debug, Clone)]
pub enum Backend {
    External(ExternalTool),
    Fake,
    Unavailable(String),
    Combined(Box<Backend>, Box<Backend>),
}
impl Backend {
    pub fn capability(&self, config: &VolatilityConfig) -> Capability {
        let (invocation, volatility_version, reason) = match self {
            Self::External(tool) => (
                Some(tool.path.display().to_string()),
                Some(tool.version.clone()),
                None,
            ),
            Self::Fake => (
                None,
                Some("deterministic-test-backend".into()),
                Some("test only".into()),
            ),
            Self::Unavailable(reason) => (None, None, Some(reason.clone())),
            Self::Combined(v3, v2) => {
                let mut result = v3.capability(config);
                let other = v2.capability(config.legacy.as_deref().unwrap_or(config));
                result.available |= other.available;
                result.selected_plugins.extend(other.selected_plugins);
                result.reason = result.reason.or(other.reason);
                result.invocation = result.invocation.or(other.invocation);
                result.volatility_version = result.volatility_version.or(other.volatility_version);
                return result;
            }
        };
        Capability {
            backend: if matches!(self, Self::Fake) {
                "fake"
            } else {
                "external"
            }
            .into(),
            available: !matches!(self, Self::Unavailable(_)),
            invocation,
            volatility_version,
            offline_enforced: true,
            selected_plugins: config.plugins.iter().map(|p| p.name.into()).collect(),
            reason,
        }
    }
}

pub fn probe_backend(config: &VolatilityConfig) -> Result<Backend, PluginError> {
    if let Some(legacy) = &config.legacy {
        let probe = |cfg: &VolatilityConfig| {
            Box::new(match probe_external(cfg) {
                Ok(tool) => Backend::External(tool),
                Err(e) => Backend::Unavailable(e.to_string()),
            })
        };
        let (v3, v2) = (probe(config), probe(legacy));
        if matches!(
            (&*v3, &*v2),
            (Backend::Unavailable(_), Backend::Unavailable(_))
        ) {
            return Err(PluginError::DependencyUnavailable(
                "neither Volatility 3 nor Volatility 2 is available".into(),
            ));
        }
        return Ok(Backend::Combined(v3, v2));
    }
    if config.backend == BackendKind::Fake {
        return Ok(Backend::Fake);
    }
    match probe_external(config) {
        Ok(tool) => Ok(Backend::External(tool)),
        Err(PluginError::DependencyUnavailable(reason)) if config.backend == BackendKind::Auto => {
            Ok(Backend::Unavailable(reason))
        }
        Err(error) if config.backend == BackendKind::Auto => {
            Ok(Backend::Unavailable(error.to_string()))
        }
        Err(error) => Err(error),
    }
}
fn resolve_path(config: &VolatilityConfig) -> Option<PathBuf> {
    if let Some(path) = &config.volatility_path {
        return path.is_file().then(|| path.clone());
    }
    let (bundle, names): (_, &[&str]) = if config.profile.is_some() {
        ("volatility2", &["vol2", "volatility2"])
    } else {
        (
            "volatility",
            &["vol", "volatility3", "vol.py", "vol.exe", "volatility"],
        )
    };
    let mut dirs = Vec::new();
    if let Ok(worker) = env::current_exe()
        && let Some(dir) = worker.parent()
    {
        dirs.extend([
            dir.join(bundle),
            dir.join("resources").join(bundle),
            dir.to_owned(),
        ]);
    }
    if let Some(path) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path).filter(|d| d.is_absolute()));
    }
    for dir in dirs {
        for name in names {
            let path = dir.join(name);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}
fn probe_external(config: &VolatilityConfig) -> Result<ExternalTool, PluginError> {
    use PluginError::DependencyUnavailable;
    if config.symbol_directories.iter().any(|p| !p.is_dir()) {
        return Err(DependencyUnavailable(
            "missing local symbol directory".into(),
        ));
    }
    let path = resolve_path(config)
        .ok_or_else(|| DependencyUnavailable("local Volatility executable not found".into()))?;
    let work = tempfile::tempdir_in(&config.temp_directory)?;
    let stdout = work.path().join("help");
    let stderr = work.path().join("banner");
    let mut cmd = command(&path, config, work.path())?;
    cmd.arg("-h")
        .stdout(File::create(&stdout)?)
        .stderr(File::create(&stderr)?);
    let ok = run(
        cmd,
        work.path(),
        &stdout,
        Instant::now() + config.probe_timeout,
        config,
        &AtomicBool::new(false),
    )?;
    if !ok {
        let mut message = String::new();
        let _ = File::open(&stderr)?.take(8192).read_to_string(&mut message);
        return Err(DependencyUnavailable(
            if message.contains("No module named") {
                "Volatility's Python interpreter could not import a required package. Check the local installation.".into()
            } else {
                "Volatility help probe failed. Check the selected engine and its Python environment.".into()
            },
        ));
    }
    let mut buf = Vec::new();
    for p in [stdout, stderr] {
        File::open(p)?.take(256 * 1024).read_to_end(&mut buf)?;
        buf.push(b'\n');
    }
    let help = String::from_utf8_lossy(&buf);
    let (banner, required): (&str, &[&str]) = if config.profile.is_some() {
        (
            "Volatility Foundation Volatility Framework ",
            &["--profile", "--output", "--filename"],
        )
    } else {
        (
            "Volatility 3 Framework ",
            &["--offline", "--cache-path", "--renderer", "--file", "jsonl"],
        )
    };
    let version = help
        .lines()
        .find_map(|line| line.trim().strip_prefix(banner))
        .and_then(|v| v.split_whitespace().next())
        .filter(|v| v.len() <= 32 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
        .ok_or_else(|| DependencyUnavailable("unrecognized Volatility version".into()))?;
    if config.profile.is_some() && !version.starts_with("2.")
        || required.iter().any(|option| !help.contains(option))
        || config
            .plugins
            .iter()
            .any(|p| !help.split_whitespace().any(|word| word == p.name))
        || !config.symbol_directories.is_empty() && !help.contains("--symbol-dirs")
    {
        return Err(DependencyUnavailable(
            "Volatility lacks required offline inventory capabilities".into(),
        ));
    }
    Ok(ExternalTool {
        path,
        version: format!("{banner}{version}"),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn run_plugin(
    backend: &Backend,
    config: &VolatilityConfig,
    input: &InputMessage,
    plugin: &PluginSpec,
    index: usize,
    work: &Path,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, String), PluginError> {
    let output = work.join(format!("inventory-{index}.json"));
    let mut writer = File::create(&output)?;
    let version = match backend {
        Backend::Combined(..) => {
            return Err(PluginError::InvalidConfig(
                "expected one engine per plugin".into(),
            ));
        }
        Backend::Unavailable(reason) => {
            return Err(PluginError::DependencyUnavailable(reason.clone()));
        }
        Backend::Fake => {
            let mut reader = BufReader::with_capacity(64 * 1024, File::open(&input.staged_path)?);
            let mut line = Vec::with_capacity(4096);
            while crate::normalize::read_bounded_line_into(
                &mut reader,
                config.max_row_bytes,
                &mut line,
            )? {
                crate::normalize::check_runtime(cancelled, deadline)?;
                let envelope: serde_json::Value = serde_json::from_slice(&line)?;
                if envelope["plugin"] == plugin.name {
                    serde_json::to_writer(&mut writer, &envelope["row"])?;
                    writer.write_all(b"\n")?;
                    limits(work, &output, config)?;
                }
            }
            "deterministic-test-backend".into()
        }
        Backend::External(tool) => {
            let mut cmd = command(&tool.path, config, work)?;
            let external_input = external_tool_path(&input.staged_path);
            cmd.stdout(writer)
                .stderr(Stdio::null())
                .arg("-f")
                .arg(&external_input);
            if let Some(profile) = &config.profile {
                cmd.arg(format!("--profile={profile}")).arg("--output=json");
            } else {
                let cache = work.join("cache");
                let generated = work.join("generated");
                fs::create_dir_all(&cache)?;
                fs::create_dir_all(&generated)?;
                cmd.args(["--offline", "-q", "-r", "jsonl", "--cache-path"])
                    .arg(cache)
                    .arg("-o")
                    .arg(generated);
                if !config.symbol_directories.is_empty() {
                    let paths: Vec<_> = config
                        .symbol_directories
                        .iter()
                        .map(|p| p.as_os_str())
                        .collect();
                    cmd.arg("-s").arg(paths.join(std::ffi::OsStr::new(";")));
                }
            }
            cmd.arg(plugin.name);
            if !run(cmd, work, &output, deadline, config, cancelled)? {
                // Volatility 3 prints requirement failures on stdout. Never relay
                // the tool's own messages, which can contain evidence fields.
                if config.profile.is_none() {
                    let mut prefix = Vec::new();
                    File::open(&output)?
                        .take(64 * 1024)
                        .read_to_end(&mut prefix)?;
                    if String::from_utf8_lossy(&prefix).lines().any(|line| {
                        line.starts_with("A symbol table requirement was not fulfilled")
                            || (line.starts_with("Unsatisfied requirement ")
                                && line.contains(".symbol_table_name:"))
                    }) {
                        return Err(PluginError::SymbolsUnavailable(format!(
                            "{}: symbol table unavailable. Check image format and OS, then provide matching kernel symbols under symbolDirectories and retry offline.",
                            plugin.name
                        )));
                    }
                }
                return Err(PluginError::ExternalProcess(format!(
                    "{} failed; check image and local symbols or profile",
                    plugin.name
                )));
            }
            tool.version.clone()
        }
    };
    Ok((output, version))
}

#[cfg(unix)]
fn user_base(tool: &Path) -> Option<PathBuf> {
    // The host strips HOME. A pip --user launcher is installed under <base>/bin.
    let prefix = tool
        .parent()
        .filter(|p| p.ends_with("bin"))
        .and_then(Path::parent);
    if let Some(base) = prefix.filter(|p| p.is_absolute() && p.ends_with(".local")) {
        return Some(base.to_path_buf());
    }
    std::env::home_dir()
        .filter(|p| p.is_absolute())
        .map(|home| home.join(".local"))
}

#[cfg(all(test, unix))]
#[test]
fn pip_launcher_does_not_require_inherited_home() {
    assert_eq!(
        user_base(Path::new("/users/example/.local/bin/vol")).as_deref(),
        Some(Path::new("/users/example/.local"))
    );
}

fn command(tool: &Path, config: &VolatilityConfig, work: &Path) -> Result<Command, PluginError> {
    let mut cmd = if let Some(python) = &config.python_path {
        let mut cmd = Command::new(python);
        cmd.arg(tool);
        cmd
    } else {
        Command::new(tool)
    };
    let home = work.join("home");
    fs::create_dir_all(&home)?;
    cmd.current_dir(work).stdin(Stdio::null()).env_clear();
    for key in ["PATH", "SystemRoot", "WINDIR", "LANG", "LC_ALL"] {
        if let Some(v) = env::var_os(key) {
            cmd.env(key, v);
        }
    }
    // Keep pip --user installations discoverable without loading user CLI defaults.
    #[cfg(unix)]
    if let Some(base) = user_base(tool) {
        cmd.env("PYTHONUSERBASE", base);
    }
    for key in [
        "HOME",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "APPDATA",
        "LOCALAPPDATA",
        "TMPDIR",
        "TEMP",
        "TMP",
    ] {
        cmd.env(key, &home);
    }
    cmd.env("PYTHONDONTWRITEBYTECODE", "1").env("TZ", "UTC");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(target_os = "linux")]
    // SAFETY: the hook only uses stack data and prctl before exec.
    unsafe {
        cmd.pre_exec(deny_sockets);
    }
    #[cfg(not(target_os = "linux"))]
    if config.profile.is_some() {
        return Err(PluginError::DependencyUnavailable(
            "Volatility 2 requires Linux offline isolation".into(),
        ));
    }
    Ok(cmd)
}

// v2 has no --offline switch. Enforce local-only operation for both generations,
// including help probes. Fail the spawn if the filter cannot be installed.
#[cfg(target_os = "linux")]
fn deny_sockets() -> io::Result<()> {
    use libc::*;
    let mut rules = [
        sock_filter {
            code: (BPF_LD | BPF_W | BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0,
        },
        sock_filter {
            code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: SYS_socket as u32,
        },
        sock_filter {
            code: (BPF_RET | BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | EPERM as u32,
        },
        sock_filter {
            code: (BPF_RET | BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ];
    let program = sock_fprog {
        len: rules.len() as u16,
        filter: rules.as_mut_ptr(),
    };
    // SAFETY: the filter points to valid rules for the duration of prctl.
    unsafe {
        if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
fn run(
    mut cmd: Command,
    work: &Path,
    output: &Path,
    deadline: Instant,
    config: &VolatilityConfig,
    cancelled: &AtomicBool,
) -> Result<bool, PluginError> {
    crate::normalize::check_runtime(cancelled, deadline)?;
    let mut child = cmd.spawn().map_err(|e| {
        PluginError::DependencyUnavailable(format!("cannot launch local Volatility: {e}"))
    })?;
    loop {
        if let Err(e) = crate::normalize::check_runtime(cancelled, deadline)
            .and_then(|_| limits(work, output, config))
        {
            terminate(&mut child);
            return Err(e);
        }
        if let Some(status) = child.try_wait()? {
            limits(work, output, config)?;
            return Ok(status.success());
        }
        thread::sleep(Duration::from_millis(50));
    }
}
fn terminate(child: &mut Child) {
    #[cfg(unix)]
    // SAFETY: the child was launched in its own process group.
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}
fn limits(work: &Path, output: &Path, config: &VolatilityConfig) -> Result<(), PluginError> {
    if output.metadata()?.len() > config.max_plugin_output_bytes {
        return Err(PluginError::ExportLimit(config.max_plugin_output_bytes));
    }
    let mut dirs = vec![work.to_path_buf()];
    let mut total = 0u64;
    while let Some(dir) = dirs.pop() {
        // The frozen engine removes its temporary runtime tree during shutdown.
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if dir != work && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let (path, meta) = match entry.and_then(|item| Ok((item.path(), item.metadata()?))) {
                Ok(item) => item,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if meta.is_dir() {
                dirs.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
                if total > config.max_disk_bytes {
                    return Err(PluginError::DiskLimit(config.max_disk_bytes));
                }
            }
        }
    }
    Ok(())
}

/// Strips a Windows `\\?\X:\` verbatim disk prefix for standard-length paths
/// before passing them to external Python/Volatility CLIs whose `Path.as_uri()`
/// mishandles `\\?\` as a UNC authority (`file://%3F/...`).
fn external_tool_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(text) = path.to_str()
            && let Some(stripped) = text.strip_prefix(r"\\?\")
            && stripped.len() < 260
            && stripped.as_bytes().get(0).is_some_and(u8::is_ascii_alphabetic)
            && stripped.as_bytes().get(1) == Some(&b':')
            && stripped.as_bytes().get(2) == Some(&b'\\')
        {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}
