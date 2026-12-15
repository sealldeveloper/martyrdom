//! Open only the explicitly staged file. Never inspect adjacent WAL, SHM, journals or roots.
use std::{fs::File, io::Read, path::{Component, Path}};
use crate::Error;

pub fn read(path: &Path, limit: u64, expected: Option<u64>) -> Result<Vec<u8>, Error> {
    if path.as_os_str().len() > 16 * 1024 || path.file_name().is_none()
        || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(Error::Unsafe);
    }
    let mut file = open_regular_nofollow(path)?;
    let before = file.metadata()?;
    if before.len() > limit { return Err(Error::Limit); }
    if expected.is_some_and(|n| n != before.len()) { return Err(Error::Changed); }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        if bytes.len() as u64 + n as u64 > limit { return Err(Error::Limit); }
        bytes.extend_from_slice(&buf[..n]);
    }
    let after = file.metadata()?;
    if after.len() != before.len() || bytes.len() as u64 != before.len() { return Err(Error::Changed); }
    #[cfg(unix)] {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino(), before.mtime(), before.mtime_nsec(), before.ctime(), before.ctime_nsec())
            != (after.dev(), after.ino(), after.mtime(), after.mtime_nsec(), after.ctime(), after.ctime_nsec()) {
            return Err(Error::Changed);
        }
    }
    Ok(bytes)
}

#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> Result<File, Error> {
    use std::{ffi::CString, os::{fd::{AsRawFd, FromRawFd}, unix::ffi::OsStrExt}};
    let root = if path.is_absolute() { c"/" } else { c"." };
    // Pin every ancestor, preventing an intermediate symlink or swap.
    let fd = unsafe { libc::open(root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW) };
    if fd < 0 { return Err(std::io::Error::last_os_error().into()); }
    let mut directory = unsafe { File::from_raw_fd(fd) };
    let parts: Vec<_> = path.components().filter_map(|c| if let Component::Normal(p) = c { Some(p) } else { None }).collect();
    for (i, part) in parts.iter().enumerate() {
        let name = CString::new(part.as_bytes()).map_err(|_| Error::Unsafe)?;
        let last = i + 1 == parts.len();
        let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK
            | if last { 0 } else { libc::O_DIRECTORY };
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 { return Err(Error::Unsafe); }
        let file = unsafe { File::from_raw_fd(fd) };
        if last {
            if !file.metadata()?.is_file() { return Err(Error::Unsafe); }
            return Ok(file);
        }
        directory = file;
    }
    Err(Error::Unsafe)
}

// Reject network/device/alias paths before touching filesystem metadata. The
// pinned ancestor handles below narrow races, but cannot replace coordinator-
// owned staging or guarantee atomic path containment on Windows.
#[cfg(any(windows, test))]
fn windows_local_drive_root(text: &str) -> Option<[u16; 4]> {
    let b = text.as_bytes();
    if b.len() < 5 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' { return None; }
    let parts: Vec<_> = text[3..].split('\\').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "." || *p == ".." || p.contains(['/', ':'])
        || p.ends_with([' ', '.']) || p.chars().any(char::is_control) || windows_device_name(p)) { return None; }
    Some([b[0].to_ascii_uppercase() as u16, b':' as u16, b'\\' as u16, 0])
}
#[cfg(any(windows, test))]
fn windows_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") { return true; }
    stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|s| matches!(s, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
}
#[cfg(any(windows, test))]
fn local_volume_device(target: &str) -> bool {
    let target = target.to_ascii_uppercase();
    target.strip_prefix("\\DEVICE\\HARDDISKVOLUME")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        || target.strip_prefix("\\DEVICE\\VOLUME{")
            .is_some_and(|s| s.ends_with('}') && s.len() > 2
                && s[..s.len()-1].bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
}
#[cfg(any(windows, test))]
fn local_drive_type(kind: u32) -> bool { matches!(kind, 2 | 3) }
#[cfg(windows)]
fn require_local_windows_stage(path: &Path) -> Result<(), Error> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, QueryDosDeviceW, FILE_ATTRIBUTE_REPARSE_POINT};
    let text = path.to_str().ok_or(Error::Unsafe)?;
    let root = windows_local_drive_root(text).ok_or(Error::Unsafe)?;
    let drive = [root[0], root[1], 0];
    let mut resolved = [0_u16; 1024];
    let count = unsafe { QueryDosDeviceW(drive.as_ptr(), resolved.as_mut_ptr(), resolved.len() as u32) };
    if count == 0 { return Err(Error::Unsafe); }
    let end = resolved.iter().position(|unit| *unit == 0).ok_or(Error::Unsafe)?;
    let device = String::from_utf16(&resolved[..end]).map_err(|_| Error::Unsafe)?;
    if !local_volume_device(&device) || !local_drive_type(unsafe { GetDriveTypeW(root.as_ptr()) }) {
        return Err(Error::Unsafe);
    }
    let mut ancestor = std::path::PathBuf::from(&text[..3]);
    let parts: Vec<_> = text[3..].split('\\').collect();
    for part in &parts[..parts.len()-1] {
        ancestor.push(part);
        let meta = std::fs::symlink_metadata(&ancestor).map_err(|_| Error::Unsafe)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(Error::Unsafe); }
    }
    Ok(())
}
#[cfg(windows)]
fn open_regular_nofollow(path: &Path) -> Result<File, Error> {
    use std::{fs::OpenOptions, os::windows::fs::{MetadataExt, OpenOptionsExt}};
    require_local_windows_stage(path)?;
    let absolute = path;
    let mut pinned = Vec::new();
    for ancestor in absolute.ancestors().skip(1).collect::<Vec<_>>().into_iter().rev() {
        let handle = OpenOptions::new().access_mode(0x80).share_mode(1).custom_flags(0x0220_0000).open(ancestor)?;
        let metadata = handle.metadata()?;
        if !metadata.is_dir() || metadata.file_attributes() & 0x400 != 0 { return Err(Error::Unsafe); }
        pinned.push(handle);
    }
    let file = OpenOptions::new().read(true).share_mode(1).custom_flags(0x0020_0000).open(absolute)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & 0x400 != 0 { return Err(Error::Unsafe); }
    Ok(file)
}

#[cfg(not(any(unix,windows)))]
fn open_regular_nofollow(_: &Path) -> Result<File, Error> { Err(Error::Unsafe) }

#[cfg(test)]
mod windows_stage_tests {
    use super::*;
    #[test]
    fn lexical_and_volume_gates_reject_network_paths_and_aliases() {
        assert_eq!(windows_local_drive_root(r"C:\stage\main.db"), Some([67, 58, 92, 0]));
        for path in [r"\\server\share\main.db", r"\\?\C:\stage\main.db",
            r"\\.\C:\stage\main.db", r"C:stage\main.db", r"C:/stage/main.db",
            r"C:\stage/child\main.db", r"C:\stage\..\main.db", r"C:\stage\\main.db",
            r"C:\stage\NUL.txt", r"C:\stage\COM1", r"C:\stage\main.db:ads"] {
            assert!(windows_local_drive_root(path).is_none(), "{path}");
        }
        for device in [r"\Device\Mup", r"\Device\LanmanRedirector\host",
            r"\??\UNC\host\share", r"\??\C:\mapped", r"\Device\HarddiskVolume2\alias"] {
            assert!(!local_volume_device(device), "{device}");
        }
        assert!(local_volume_device(r"\Device\HarddiskVolume2"));
        assert!(local_volume_device(r"\Device\Volume{A1-2B}"));
        assert!(local_drive_type(2) && local_drive_type(3));
        assert!(!local_drive_type(4));
    }
    #[cfg(windows)]
    #[test]
    fn reject_remote_and_device_paths_before_opening() {
        for path in [r"\\host\share\main.db", r"\\?\C:\stage\main.db",
            r"\\.\C:\stage\main.db", r"C:\stage\..\main.db"] {
            assert!(require_local_windows_stage(Path::new(path)).is_err(), "{path}");
        }
    }
}
