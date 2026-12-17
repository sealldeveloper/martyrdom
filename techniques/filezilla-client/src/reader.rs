use std::{fs::{self, File, Metadata, OpenOptions}, io::Read, path::{Component, Path}, sync::atomic::{AtomicBool, Ordering}};
use crate::Error;
#[cfg(windows)]
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, GetDriveTypeW, GetFileInformationByHandle, QueryDosDeviceW};

pub(crate) fn read_bounded(path: &Path, expected_size: Option<u64>, max: u64, cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
    if !path.is_absolute() || path.as_os_str().len() > 16 * 1024 || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) { return Err(Error::Unsupported); }
    read_platform(path, expected_size, max, cancelled)
}
#[cfg(unix)]
fn read_platform(path: &Path, expected_size: Option<u64>, max: u64, cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
    let original = fs::symlink_metadata(path)?;
    if !original.file_type().is_file() { return Err(Error::Unsupported); }
    if original.len() > max { return Err(Error::InputLimit); }
    if expected_size.is_some_and(|s| s != original.len()) { return Err(Error::Metadata); }
    let mut file = open_no_follow(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() || !same_file(&original, &opened) { return Err(Error::Changed); }
    let mut data = Vec::with_capacity(opened.len() as usize);
    let mut buf = [0_u8; 4096];
    while data.len() < opened.len() as usize {
        if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
        let take = (opened.len() as usize - data.len()).min(buf.len());
        let n = file.read(&mut buf[..take])?;
        if n == 0 { return Err(Error::Changed); }
        data.extend_from_slice(&buf[..n]);
    }
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    let after = fs::symlink_metadata(path)?;
    if !after.file_type().is_file() || !same_file(&opened, &after) || !same_file(&opened, &file.metadata()?) { return Err(Error::Changed); }
    Ok(data)
}
#[cfg(unix)]
fn open_no_follow(path: &Path) -> Result<File, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?)
}
#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino() && a.len() == b.len()
        && a.mtime() == b.mtime() && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec()
}
#[cfg(windows)]
fn open_no_follow(path: &Path) -> Result<File, Error> {
    Ok(OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?)
}
#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    volume: u32, index_hi: u32, index_lo: u32,
    size_hi: u32, size_lo: u32, write_hi: u32, write_lo: u32,
}
#[cfg(windows)]
fn file_identity(file: &File) -> Result<FileIdentity, Error> {
    use std::mem::MaybeUninit;
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: the handle remains open and only the successful call initializes info.
    let success = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if success == 0 { return Err(Error::Io(std::io::Error::last_os_error())); }
    let info = unsafe { info.assume_init() };
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)
        || info.dwVolumeSerialNumber == 0 { return Err(Error::Unsupported); }
    Ok(FileIdentity {
        volume: info.dwVolumeSerialNumber,
        index_hi: info.nFileIndexHigh, index_lo: info.nFileIndexLow,
        size_hi: info.nFileSizeHigh, size_lo: info.nFileSizeLow,
        write_hi: info.ftLastWriteTime.dwHighDateTime, write_lo: info.ftLastWriteTime.dwLowDateTime,
    })
}
// Deny network, device and SUBST/redirector aliases *before* any file access.
// Ancestor reparse checks below rely on coordinator-owned staging under races.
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
    let text = path.to_str().ok_or(Error::Unsupported)?;
    let root = windows_local_drive_root(text).ok_or(Error::Unsupported)?;
    let drive = [root[0], root[1], 0];
    let mut resolved = [0_u16; 1024];
    let count = unsafe { QueryDosDeviceW(drive.as_ptr(), resolved.as_mut_ptr(), resolved.len() as u32) };
    if count == 0 { return Err(Error::Unsupported); }
    let end = resolved.iter().position(|unit| *unit == 0).ok_or(Error::Unsupported)?;
    let device = String::from_utf16(&resolved[..end]).map_err(|_| Error::Unsupported)?;
    if !local_volume_device(&device) || !local_drive_type(unsafe { GetDriveTypeW(root.as_ptr()) }) {
        return Err(Error::Unsupported);
    }
    let mut ancestor = std::path::PathBuf::from(&text[..3]);
    let parts: Vec<_> = text[3..].split('\\').collect();
    for part in &parts[..parts.len()-1] {
        ancestor.push(part);
        let meta = fs::symlink_metadata(&ancestor).map_err(|_| Error::Unsupported)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(Error::Unsupported); }
    }
    Ok(())
}
#[cfg(windows)]
fn read_platform(path: &Path, expected_size: Option<u64>, max: u64, cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    require_local_windows_stage(path)?;
    let mut file = open_no_follow(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() { return Err(Error::Unsupported); }
    let before = file_identity(&file)?;
    if metadata.len() != (u64::from(before.size_hi) << 32 | u64::from(before.size_lo)) { return Err(Error::Changed); }
    if expected_size.is_some_and(|n| n != metadata.len()) { return Err(Error::Metadata); }
    if metadata.len() > max { return Err(Error::InputLimit); }
    let mut data = Vec::with_capacity(metadata.len() as usize);
    let mut buf = [0_u8; 4096];
    while data.len() < metadata.len() as usize {
        if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
        let take = (metadata.len() as usize - data.len()).min(buf.len());
        let n = file.read(&mut buf[..take])?;
        if n == 0 { return Err(Error::Changed); }
        data.extend_from_slice(&buf[..n]);
    }
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    if file_identity(&file)? != before { return Err(Error::Changed); }
    require_local_windows_stage(path)?;
    let reopened = open_no_follow(path)?;
    if !reopened.metadata()?.file_type().is_file() || file_identity(&reopened)? != before { return Err(Error::Changed); }
    Ok(data)
}
#[cfg(not(any(unix, windows)))]
fn read_platform(_: &Path, _: Option<u64>, _: u64, _: &AtomicBool) -> Result<Vec<u8>, Error> { Err(Error::Unsupported) }

#[cfg(test)]
mod windows_stage_tests {
    use super::*;
    #[test]
    fn lexical_and_volume_gates_reject_network_paths_and_aliases() {
        assert_eq!(windows_local_drive_root(r"C:\stage\sites.xml"), Some([67, 58, 92, 0]));
        for path in [r"\\server\share\sites.xml", r"\\?\C:\stage\sites.xml",
            r"\\.\C:\stage\sites.xml", r"C:stage\sites.xml", r"C:/stage/sites.xml",
            r"C:\stage/child\sites.xml", r"C:\stage\..\sites.xml", r"C:\stage\\sites.xml",
            r"C:\stage\NUL.txt", r"C:\stage\COM1", r"C:\stage\sites.xml:ads"] {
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
        for path in [r"\\host\share\sites.xml", r"\\?\C:\stage\sites.xml",
            r"\\.\C:\stage\sites.xml", r"C:\stage\..\sites.xml"] {
            assert!(require_local_windows_stage(Path::new(path)).is_err(), "{path}");
        }
    }
}
