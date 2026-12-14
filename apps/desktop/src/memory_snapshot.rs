use super::{NativeCore, Result};
use std::{path::{Path, PathBuf}, process::{Command, Stdio}, time::{Duration, Instant}};

pub fn run(core: &NativeCore, case: &str, source: &str, parent: &Path) -> Result<PathBuf> {
    let verify = || core.verified_memory_path(case, source).map_err(|e| e.to_string());
    let dump = verify()?;
    let helper = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("memory").join("snapshot.py");
    if !helper.is_file() {
        return Err("MemProcFS is not installed beside this desktop build. Use a supported x64 Windows or Linux package.".into());
    }
    let parent = parent.canonicalize().map_err(|e| e.to_string())?;
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder.prefix("MemProcFS-").tempdir_in(parent).map_err(|e| e.to_string())?;
    let python = if cfg!(windows) { "python.exe" } else { "python3" };
    let mut child = Command::new(python).args(["-I", "-B"]).arg(helper).arg(&dump).arg(dir.path())
        .current_dir(dir.path()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .env_remove("MARTYRDOM_MCP_TOKEN").spawn().map_err(|_| "MemProcFS requires Python 3 on PATH.".to_string())?;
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
    if verify()? != dump || !dir.path().read_dir().is_ok_and(|mut iter| matches!(iter.next(), Some(Ok(_)))) {
        return Err("Memory source changed or snapshot is empty.".into());
    }
    std::fs::write(dir.path().join("martyrdom-source.json"), serde_json::json!({"source_id":source,"format":"MemProcFS metadata snapshot","derived":true}).to_string()).map_err(|e| e.to_string())?;
    Ok(dir.keep())
}
