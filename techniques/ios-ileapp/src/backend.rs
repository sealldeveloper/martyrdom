use std::{
    env, fs,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use tempfile::Builder;
use walkdir::WalkDir;

use crate::{AdapterConfig, InputMessage, InputType, PluginError};

const MAX_BACKEND_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_VERSION_OUTPUT_BYTES: u64 = 64 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct BackendInfo {
    pub executable: PathBuf,
    pub version: String,
    pub sha256: String,
    pub source: &'static str,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Inventory {
    pub bytes: u64,
    pub files: u64,
}

#[derive(Debug)]
pub struct BackendRun {
    pub output_root: PathBuf,
    pub inventory: Inventory,
    pub status: ExitStatus,
}

pub fn probe_backend(config: &AdapterConfig) -> Result<Option<BackendInfo>, PluginError> {
    let Some((candidate, source)) = locate_backend(config)? else {
        return Ok(None);
    };
    let executable = candidate
        .canonicalize()
        .map_err(|error| PluginError::BackendProbe(format!("{}: {error}", candidate.display())))?;
    let metadata = fs::metadata(&executable)?;
    if !metadata.is_file() {
        return Err(PluginError::BackendProbe(format!(
            "{} is not a regular file",
            executable.display()
        )));
    }
    if metadata.len() > MAX_BACKEND_BYTES {
        return Err(PluginError::BackendProbe(format!(
            "{} exceeds the {} byte executable limit",
            executable.display(),
            MAX_BACKEND_BYTES
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(PluginError::BackendProbe(format!(
                "{} is not executable",
                executable.display()
            )));
        }
    }
    let sha256 = hash_file(&executable)?;
    let version = probe_version(&executable, config.backend_memory_mb)?;
    if !version.to_ascii_lowercase().contains("ileapp") {
        return Err(PluginError::BackendProbe(format!(
            "{} did not identify itself as iLEAPP",
            executable.display()
        )));
    }
    Ok(Some(BackendInfo {
        executable,
        version,
        sha256,
        source,
    }))
}

fn locate_backend(config: &AdapterConfig) -> Result<Option<(PathBuf, &'static str)>, PluginError> {
    if let Some(path) = &config.backend_executable {
        return Ok(Some((path.clone(), "config")));
    }
    if let Some(path) = env::var_os("MARTYRDOM_ILEAPP") {
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err(PluginError::Config(
                "MARTYRDOM_ILEAPP must be an absolute path".into(),
            ));
        }
        return Ok(Some((path, "environment")));
    }
    let current = env::current_exe()?;
    let Some(parent) = current.parent() else {
        return Ok(None);
    };
    let candidates = [
        parent.join("ileapp"),
        parent.join("ileapp.exe"),
        parent.join("iLEAPP").join("ileapp"),
        parent.join("iLEAPP").join("ileapp.exe"),
    ];
    Ok(candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .map(|candidate| (candidate, "package")))
}

fn hash_file(path: &Path) -> Result<String, PluginError> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn probe_version(path: &Path, memory_mb: u64) -> Result<String, PluginError> {
    let temp = tempfile::tempdir()?;
    let stdout_path = temp.path().join("stdout.txt");
    let stderr_path = temp.path().join("stderr.txt");
    let stdout = File::create(&stdout_path)?;
    let stderr = File::create(&stderr_path)?;
    let mut command = Command::new(path);
    command
        .arg("--version")
        .current_dir(temp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    apply_minimal_environment(&mut command, temp.path());
    configure_child(&mut command, memory_mb, 30)?;
    let mut child = command
        .spawn()
        .map_err(|error| PluginError::BackendProbe(error.to_string()))?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > PROBE_TIMEOUT {
            terminate_child(&mut child);
            return Err(PluginError::BackendProbe(
                "--version exceeded the 15 second probe timeout".into(),
            ));
        }
        thread::sleep(Duration::from_millis(25));
    };
    if !status.success() {
        return Err(PluginError::BackendProbe(format!(
            "--version exited with {}",
            status.code().unwrap_or(-1)
        )));
    }
    let stdout = read_bounded(&stdout_path, MAX_VERSION_OUTPUT_BYTES)?;
    let stderr = read_bounded(&stderr_path, MAX_VERSION_OUTPUT_BYTES)?;
    let version = if stdout.trim().is_empty() {
        stderr.trim()
    } else {
        stdout.trim()
    };
    if version.is_empty() {
        return Err(PluginError::BackendProbe(
            "--version produced no version string".into(),
        ));
    }
    Ok(version.lines().next().unwrap_or(version).trim().to_owned())
}

fn read_bounded(path: &Path, maximum: u64) -> Result<String, PluginError> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > maximum {
        return Err(PluginError::BackendProbe(format!(
            "version output exceeded {maximum} bytes"
        )));
    }
    Ok(fs::read_to_string(path)?)
}

pub fn inspect_input(
    input: &InputMessage,
    config: &AdapterConfig,
) -> Result<(InputType, Inventory), PluginError> {
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() {
        return Err(PluginError::SymlinkInput(
            input.staged_path.display().to_string(),
        ));
    }
    let input_type =
        determine_input_type(&input.staged_path, metadata.is_dir(), config.input_type)?;
    let inventory = if metadata.is_file() {
        Inventory {
            bytes: metadata.len(),
            files: 1,
        }
    } else if metadata.is_dir() {
        inspect_tree(
            &input.staged_path,
            config.max_input_bytes,
            config.max_input_files,
            true,
        )?
    } else {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is neither a regular file nor directory",
            input.staged_path.display()
        )));
    };
    if inventory.bytes > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: inventory.bytes,
            limit: config.max_input_bytes,
        });
    }
    if inventory.files > config.max_input_files {
        return Err(PluginError::InputFileLimit(inventory.files));
    }
    Ok((input_type, inventory))
}

fn determine_input_type(
    path: &Path,
    is_directory: bool,
    configured: InputType,
) -> Result<InputType, PluginError> {
    let selected = if configured != InputType::Auto {
        configured
    } else if is_directory {
        InputType::Fs
    } else {
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name.ends_with(".zip") {
            InputType::Zip
        } else if name.ends_with(".tar") {
            InputType::Tar
        } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") || name.ends_with(".gz") {
            InputType::Gz
        } else {
            return Err(PluginError::UnsupportedInput(format!(
                "{} is not an extracted filesystem, ZIP, TAR, or GZIP acquisition",
                path.display()
            )));
        }
    };
    if (selected == InputType::Fs) != is_directory {
        return Err(PluginError::UnsupportedInput(format!(
            "configured input type {} does not match {}",
            selected.as_ileapp().unwrap_or("auto"),
            path.display()
        )));
    }
    Ok(selected)
}

pub fn run_backend(
    input: &InputMessage,
    input_type: InputType,
    config: &AdapterConfig,
    backend: &BackendInfo,
    run_id: &str,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str) -> Result<(), PluginError>,
) -> Result<BackendRun, PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let base = match &config.output_directory {
        Some(path) => path.clone(),
        None => env::temp_dir().join("martyrdom-ios-ileapp"),
    };
    let staged_root = if input.staged_path.is_dir() {
        Some(input.staged_path.canonicalize()?)
    } else {
        None
    };
    if let Some(staged_root) = &staged_root {
        let resolved_base = resolve_through_existing_ancestor(&base)?;
        if resolved_base.starts_with(staged_root) {
            return Err(output_overlap(&resolved_base, staged_root));
        }
    }
    fs::create_dir_all(&base)?;
    let base = base.canonicalize()?;
    if let Some(staged_root) = &staged_root
        && base.starts_with(staged_root)
    {
        return Err(output_overlap(&base, staged_root));
    }
    let prefix = format!(
        "{}-{}-",
        safe_component(run_id),
        safe_component(&input.input_id)
    );
    let output_root = Builder::new().prefix(&prefix).tempdir_in(&base)?.keep();
    let stdout_path = output_root.join("ileapp-stdout.log");
    let stderr_path = output_root.join("ileapp-stderr.log");
    let stdout = File::create(&stdout_path)?;
    let stderr = File::create(&stderr_path)?;

    let mut command = Command::new(&backend.executable);
    command
        .arg("-t")
        .arg(input_type.as_ileapp().expect("resolved input type"))
        .arg("-i")
        .arg(&input.staged_path)
        .arg("-o")
        .arg(&output_root)
        .current_dir(&output_root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    apply_minimal_environment(&mut command, &output_root);
    command.env("PYTHONUNBUFFERED", "1");
    if let Err(error) = configure_child(
        &mut command,
        config.backend_memory_mb,
        config.timeout_seconds.saturating_add(30),
    ) {
        cleanup(&output_root);
        return Err(error);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            cleanup(&output_root);
            return Err(error.into());
        }
    };
    let started = Instant::now();
    if let Err(error) = progress(0, None, "Running iLEAPP in an isolated output directory") {
        terminate_child(&mut child);
        cleanup(&output_root);
        return Err(error);
    }

    let status = loop {
        if cancelled.load(Ordering::Relaxed) {
            terminate_child(&mut child);
            cleanup(&output_root);
            return Err(PluginError::Cancelled);
        }
        if started.elapsed() > Duration::from_secs(config.timeout_seconds) {
            terminate_child(&mut child);
            cleanup(&output_root);
            return Err(PluginError::Timeout(config.timeout_seconds));
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        match inspect_tree(
            &output_root,
            config.max_output_bytes,
            config.max_output_files,
            false,
        ) {
            Ok(inventory) => {
                if let Err(error) = progress(
                    inventory.bytes,
                    Some(config.max_output_bytes),
                    "Monitoring bounded iLEAPP output",
                ) {
                    terminate_child(&mut child);
                    cleanup(&output_root);
                    return Err(error);
                }
            }
            Err(error @ PluginError::OutputLimit { .. })
            | Err(error @ PluginError::OutputFileLimit(_)) => {
                terminate_child(&mut child);
                cleanup(&output_root);
                return Err(error);
            }
            Err(error) => {
                terminate_child(&mut child);
                cleanup(&output_root);
                return Err(error);
            }
        }
        thread::sleep(Duration::from_millis(config.poll_millis));
    };

    let exit_code = status.code().unwrap_or(-1);
    if !status.success() {
        cleanup(&output_root);
        return Err(PluginError::BackendExit(exit_code));
    }
    let inventory = match inspect_tree(
        &output_root,
        config.max_output_bytes,
        config.max_output_files,
        false,
    ) {
        Ok(inventory) => inventory,
        Err(error) => {
            cleanup(&output_root);
            return Err(error);
        }
    };
    if let Err(error) = progress(
        inventory.bytes,
        Some(config.max_output_bytes),
        "iLEAPP completed; normalizing report output",
    ) {
        cleanup(&output_root);
        return Err(error);
    }
    Ok(BackendRun {
        output_root,
        inventory,
        status,
    })
}

fn inspect_tree(
    root: &Path,
    max_bytes: u64,
    max_files: u64,
    input: bool,
) -> Result<Inventory, PluginError> {
    let mut inventory = Inventory::default();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|error| {
            PluginError::Io(std::io::Error::other(format!(
                "walk {}: {error}",
                root.display()
            )))
        })?;
        let file_type = entry.file_type();
        if file_type.is_symlink() {
            if input {
                return Err(PluginError::SymlinkInput(
                    entry.path().display().to_string(),
                ));
            }
            return Err(PluginError::Io(std::io::Error::other(format!(
                "iLEAPP output contains unsafe symbolic link {}",
                entry.path().display()
            ))));
        }
        if file_type.is_file() {
            inventory.files = inventory.files.saturating_add(1);
            inventory.bytes = inventory
                .bytes
                .saturating_add(entry.metadata().map_err(walk_io)?.len());
            if inventory.files > max_files {
                return if input {
                    Err(PluginError::InputFileLimit(inventory.files))
                } else {
                    Err(PluginError::OutputFileLimit(inventory.files))
                };
            }
            if inventory.bytes > max_bytes {
                return if input {
                    Err(PluginError::InputTooLarge {
                        actual: inventory.bytes,
                        limit: max_bytes,
                    })
                } else {
                    Err(PluginError::OutputLimit {
                        actual: inventory.bytes,
                        limit: max_bytes,
                    })
                };
            }
        }
    }
    Ok(inventory)
}

fn walk_io(error: walkdir::Error) -> PluginError {
    PluginError::Io(std::io::Error::other(error.to_string()))
}

fn safe_component(value: &str) -> String {
    let result: String = value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        .take(64)
        .collect();
    if result.is_empty() {
        "run".into()
    } else {
        result
    }
}

fn resolve_through_existing_ancestor(path: &Path) -> Result<PathBuf, PluginError> {
    let mut ancestor = path;
    let mut suffix = Vec::new();
    while !ancestor.exists() {
        let name = ancestor.file_name().ok_or_else(|| {
            PluginError::Config(format!(
                "could not resolve outputDirectory ancestor for {}",
                path.display()
            ))
        })?;
        suffix.push(name.to_os_string());
        ancestor = ancestor.parent().ok_or_else(|| {
            PluginError::Config(format!(
                "could not resolve outputDirectory ancestor for {}",
                path.display()
            ))
        })?;
    }
    let mut resolved = ancestor.canonicalize()?;
    for component in suffix.into_iter().rev() {
        resolved.push(component);
    }
    Ok(resolved)
}

fn output_overlap(base: &Path, staged_root: &Path) -> PluginError {
    PluginError::Config(format!(
        "outputDirectory {} must not be inside staged evidence directory {}",
        base.display(),
        staged_root.display()
    ))
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn apply_minimal_environment(command: &mut Command, home: &Path) {
    command.env_clear();
    #[cfg(unix)]
    command.env("PATH", "/usr/bin:/bin");
    #[cfg(windows)]
    {
        for key in ["SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "TEMP", "TMP"] {
            if let Some(value) = env::var_os(key) {
                command.env(key, value);
            }
        }
        if let Some(system_root) = env::var_os("SystemRoot") {
            command.env("PATH", PathBuf::from(system_root).join("System32"));
        }
        command.env("USERPROFILE", home);
    }
    command
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env("TZ", "UTC")
        .env("HOME", home);
}

fn configure_child(
    command: &mut Command,
    memory_mb: u64,
    cpu_seconds: u64,
) -> Result<(), PluginError> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let address_space = memory_mb.saturating_mul(1024 * 1024);
        // SAFETY: this closure invokes only async-signal-safe libc functions before exec.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let memory_limit = libc::rlimit {
                    rlim_cur: address_space as libc::rlim_t,
                    rlim_max: address_space as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &memory_limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let cpu_limit = libc::rlimit {
                    rlim_cur: cpu_seconds as libc::rlim_t,
                    rlim_max: cpu_seconds.saturating_add(1) as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_CPU, &cpu_limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    Ok(())
}

fn terminate_child(child: &mut Child) {
    #[cfg(unix)]
    // SAFETY: the child is started in its own session; a negative PID targets that process group.
    unsafe {
        let _ = libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}
