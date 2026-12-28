use super::{NativeCore, Result};
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub fn is_snapshot(source: &super::DataSourceRecord) -> bool {
    source.kind == "directory"
        && (source.name.starts_with("MemProcFS · ")
            || source.name == "MemProcFS metadata snapshot"
            || Path::new(&source.path)
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("MemProcFS-")))
}

pub fn attach(core: &NativeCore, case: &str, source: &str, workspace: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let dump = core
        .verified_memory_path(case, source)
        .map_err(|e| e.to_string())?;
    let workspace = workspace.canonicalize().map_err(|e| e.to_string())?;
    // Directory evidence must never overlap the workspace. Use a private sibling,
    // keyed by the original source rather than its potentially ambiguous basename.
    let parent = workspace
        .parent()
        .ok_or("No parent directory for derived evidence")?;
    let key = format!("{:x}", Sha256::digest(format!("{case}\0{source}")));
    let linux = core
        .memory_platform(case, source)
        .map_err(|e| e.to_string())?
        == Some("linux");
    let engine = if linux { "Linux memory" } else { "MemProcFS" };
    let prefix = format!("{engine}-{}-", &key[..20]);
    let sources = core.list_sources(case).map_err(|e| e.to_string())?;
    for item in &sources {
        let path = Path::new(&item.canonical_path);
        if item.kind != "directory" {
            continue;
        }
        if path.parent() == Some(parent)
            && path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(&prefix))
            && !linux
            && path.join("martyrdom-memprocfs.json").is_file()
        {
            return Ok("MemProcFS filesystem already attached.".into());
        }
        if parent.starts_with(path) {
            return Err("Cannot write inside an evidence directory.".into());
        }
    }
    let (dir, partial) = if linux {
        let (dir, fingerprint, partial) =
            super::linux_snapshot::build(core, case, source, parent, &prefix)?;
        for item in sources.iter().filter(|s| s.kind == "directory") {
            let path = Path::new(&item.canonical_path);
            if path.parent() == Some(parent)
                && path.is_dir()
                && path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with(&fingerprint))
            {
                return Ok("Linux memory filesystem already attached.".into());
            }
        }
        (dir, partial)
    } else {
        (build(core, case, source, parent, &prefix)?, false)
    };
    let label = dump.file_name().unwrap_or_default().to_string_lossy();
    if !linux && !dir.path().join("martyrdom-memprocfs.json").is_file() {
        return Err("MemProcFS helper is outdated. Update the desktop memory bundle.".into());
    }
    let input = super::CreateDataSource {
        name: Some(format!("{engine} · {label}")),
        path: dir
            .path()
            .to_str()
            .ok_or("Invalid snapshot path")?
            .to_owned(),
        kind: "directory".into(),
        technique_ids: None,
        bitlocker_unlock: None,
    };
    core.create_source(case, input).map_err(|e| e.to_string())?;
    let _ = dir.keep();
    let coverage = if partial {
        " Some inventory entries were unavailable or filtered."
    } else {
        ""
    };
    Ok(format!(
        "{engine} filesystem added to Data sources.{coverage}"
    ))
}

pub fn run(core: &NativeCore, case: &str, source: &str, parent: &Path) -> Result<PathBuf> {
    if core
        .memory_platform(case, source)
        .map_err(|e| e.to_string())?
        == Some("linux")
    {
        return super::linux_snapshot::build(core, case, source, parent, "Linux memory-")
            .map(|(dir, _, _)| dir.keep());
    }
    build(core, case, source, parent, "MemProcFS-").map(tempfile::TempDir::keep)
}

fn build(
    core: &NativeCore,
    case: &str,
    source: &str,
    parent: &Path,
    prefix: &str,
) -> Result<tempfile::TempDir> {
    let verify = || {
        core.verified_memory_path(case, source)
            .map_err(|e| e.to_string())
    };
    let verified_dump = verify()?;
    let dump = strip_windows_verbatim_disk(verified_dump.clone());
    let helper = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("memory")
        .join("snapshot.py");
    if !helper.is_file() {
        return Err("MemProcFS is not installed beside this desktop build. Use a supported x64 Windows or Linux package.".into());
    }
    let parent = parent.canonicalize().map_err(|e| e.to_string())?;
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder
        .prefix(prefix)
        .tempdir_in(parent)
        .map_err(|e| e.to_string())?;
    let python = if cfg!(windows) {
        "python.exe"
    } else {
        "python3"
    };
    let mut cmd = Command::new(python);
    cmd.args(["-I", "-B"])
        .arg(helper)
        .arg(&dump)
        .arg(dir.path())
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove("MARTYRDOM_SESSION_TOKEN")
        .env_remove("MARTYRDOM_SESSION_PORT");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| "MemProcFS requires Python 3 on PATH.".to_string())?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err("MemProcFS could not build a metadata snapshot. Check Python compatibility and the dump format.".into()),
            Ok(None) if started.elapsed() < Duration::from_secs(300) => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("MemProcFS timed out or stopped responding.".into());
            }
        }
    }
    if verify()? != verified_dump
        || !dir
            .path()
            .read_dir()
            .is_ok_and(|mut iter| matches!(iter.next(), Some(Ok(_))))
    {
        return Err("Memory source changed or snapshot is empty.".into());
    }
    Ok(dir)
}

fn strip_windows_verbatim_disk(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(text) = path.to_str()
            && let Some(stripped) = text.strip_prefix(r"\\?\")
            && stripped.len() < 260
            && stripped
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
            && stripped.as_bytes().get(1) == Some(&b':')
            && stripped.as_bytes().get(2) == Some(&b'\\')
        {
            return PathBuf::from(stripped);
        }
    }
    path
}
