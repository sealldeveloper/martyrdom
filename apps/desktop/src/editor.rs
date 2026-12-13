//! Worker-only external viewing. The editor receives only a disposable copy.
use super::{ContentSlice, FileRecord, NativeCore, Result};
use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
};
use tempfile::TempDir;

const MAX_BYTES: u64 = 128 * 1024 * 1024;

pub fn open(core: &NativeCore, file: &FileRecord, cap: u64, program: &str) -> Result<()> {
    let mut command = editor_command(program)?;
    if file.kind != "file" {
        return Err("Only regular files can be opened in an editor".into());
    }
    let size = file.size.ok_or("Editor requires a known file size")?;
    let (dir, path) = copy_ranges(&file.name, size, cap, |offset, length| {
        core.read_file_range(&file.case_id, &file.id, offset, length)
            .map_err(|e| format!("Cannot read editor copy: {e}"))
    })?;
    command.arg(path);
    launch(command, dir)
}

fn editor_command(program: &str) -> Result<Command> {
    if !matches!(program, "codium" | "code") {
        return Err("Expected codium or code".into());
    }
    let mut command = Command::new(program);
    command
        .args(["--wait", "--disable-extensions", "--new-window"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

fn extension(name: &str) -> &str {
    // Never let the CLI interpret the copy as a workspace, profile or package.
    match Path::new(name).extension().and_then(|s| s.to_str()) {
        Some(ext)
            if ext.len() <= 16
                && !ext.is_empty()
                && ext.bytes().all(|b| b.is_ascii_alphanumeric())
                && !matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "vsix" | "workspace" | "codeworkspace" | "codeprofile"
                ) =>
        {
            ext
        }
        _ => "txt", // Includes .code-workspace and .code-profile (hyphens).
    }
}

fn copy_ranges(
    name: &str,
    size: u64,
    cap: u64,
    mut read: impl FnMut(u64, u64) -> Result<ContentSlice>,
) -> Result<(TempDir, PathBuf)> {
    if cap == 0 || size > MAX_BYTES {
        return Err("Editor requires enabled content reads and a file up to 128 MiB".into());
    }
    let mut builder = tempfile::Builder::new();
    builder.prefix("postmortem-editor-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder
        .tempdir()
        .map_err(|e| format!("Cannot create private directory: {e}"))?;
    let path = dir.path().join(format!("copy.{}", extension(name)));
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = options
        .open(&path)
        .map_err(|e| format!("Cannot create editor copy: {e}"))?;
    // NativeCore pins each range independently, not a snapshot across calls.
    // Check even an indexed empty file against the reader before launching.
    let mut offset = 0;
    let mut mime = None;
    loop {
        let length = (size - offset).max(1).min(cap).min(4 * 1024 * 1024);
        let part = read(offset, length)?;
        if part.offset != offset
            || part.total != size
            || part.bytes.len() as u64 != length.min(size - offset)
            || mime.as_ref().is_some_and(|m| m != &part.mime_type)
        {
            return Err("Incomplete or changed evidence range; editor not opened".into());
        }
        mime = Some(part.mime_type);
        out.write_all(&part.bytes)
            .map_err(|e| format!("Cannot write editor copy: {e}"))?;
        offset += part.bytes.len() as u64;
        if offset == size {
            break;
        }
    }
    let mut permissions = out.metadata().map_err(|e| e.to_string())?.permissions();
    permissions.set_readonly(true);
    out.set_permissions(permissions)
        .map_err(|e| format!("Cannot protect editor copy: {e}"))?;
    drop(out);
    Ok((dir, path))
}

fn launch(mut command: Command, dir: TempDir) -> Result<()> {
    // Start the reaper first: a thread creation failure cannot orphan a child.
    // The worker waits only for spawn, never for the editor window to close.
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("editor-reaper".into())
        .spawn(move || {
            match command.spawn() {
                Ok(mut child) => {
                    let _ = tx.send(Ok(()));
                    match child.wait() {
                        Ok(status) if !status.success() => eprintln!("Editor exited with {status}"),
                        Err(e) => eprintln!("Cannot wait for editor: {e}"),
                        _ => {}
                    }
                }
                Err(e) => {
                    drop(dir);
                    let _ = tx.send(Err(format!(
                        "Cannot start {:?}: {e}",
                        command.get_program()
                    )));
                    return;
                }
            }
            if let Err(e) = dir.close() {
                eprintln!("Cannot remove temporary editor copy: {e}");
            }
        })
        .map_err(|e| format!("Cannot start editor reaper: {e}"))?;
    rx.recv()
        .map_err(|_| "Editor reaper stopped before launch")?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(offset: u64, bytes: &[u8]) -> ContentSlice {
        ContentSlice {
            offset,
            total: 3,
            bytes: bytes.to_vec(),
            mime_type: "text/plain".into(),
            partial: true,
        }
    }

    #[test]
    fn restricts_program_and_arguments() {
        for bad in ["code --reuse-window", "/tmp/code", "", "sh"] {
            assert!(editor_command(bad).is_err());
        }
        for program in ["code", "codium"] {
            let cmd = editor_command(program).unwrap();
            assert_eq!(cmd.get_program(), program);
            assert_eq!(
                cmd.get_args().collect::<Vec<_>>(),
                ["--wait", "--disable-extensions", "--new-window"]
            );
        }
    }

    #[test]
    fn neutralizes_special_suffixes() {
        for name in [
            "x.CoDe-WoRkSpAcE",
            "x.code-profile",
            "x.VSIX",
            "x.workspace",
            "x.rs --wait",
            "x.",
            "x",
            "x.12345678901234567",
        ] {
            assert_eq!(extension(name), "txt");
        }
    }

    #[test]
    fn streams_private_copy_and_cleans_up_on_spawn_error() {
        let mut calls = vec![];
        let (dir, path) = copy_ranges("../../--secret.Rs", 3, 2, |offset, length| {
            calls.push((offset, length));
            Ok(part(offset, if offset == 0 { b"ab" } else { b"c" }))
        })
        .unwrap();
        assert_eq!(calls, [(0, 2), (2, 1)]);
        assert_eq!(path, dir.path().join("copy.Rs"));
        assert_eq!(std::fs::read(&path).unwrap(), b"abc");
        assert!(path.metadata().unwrap().permissions().readonly());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                dir.path().metadata().unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o400);
        }
        assert!(launch(Command::new(dir.path().join("missing")), dir).is_err());
        assert!(!path.parent().unwrap().exists());
    }

    #[test]
    fn rejects_disabled_oversize_and_inconsistent_reads() {
        for (size, cap) in [(3, 0), (MAX_BYTES + 1, 1)] {
            assert!(copy_ranges("a", size, cap, |_, _| unreachable!()).is_err());
        }
        for slice in [
            part(1, b"ab"),
            part(0, b"a"),
            part(0, b"abc"),
            ContentSlice {
                total: 4,
                ..part(0, b"ab")
            },
        ] {
            assert!(copy_ranges("a", 3, 2, |_, _| Ok(slice.clone())).is_err());
        }
    }
}
