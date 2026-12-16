//! Read one bounded staged regular file, never a companion or named pipe.
use std::{fs::{self, File, Metadata, OpenOptions}, io::Read, path::{Component, Path, PathBuf}, sync::atomic::{AtomicBool, Ordering}};
use crate::Error;
#[cfg(windows)]
use std::os::windows::{fs::{MetadataExt, OpenOptionsExt}, io::AsRawHandle};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, GetDriveTypeW, GetFileInformationByHandle, QueryDosDeviceW};

fn cancelled(flag: &AtomicBool) -> Result<(), Error> {
    if flag.load(Ordering::Relaxed) { Err(Error::Cancelled) } else { Ok(()) }
}
pub(crate) fn read_bounded(path: &Path, size: u64, limit: u64, flag: &AtomicBool) -> Result<Vec<u8>, Error> {
    cancelled(flag)?;
    if !path.is_absolute() || path.as_os_str().len() > 16 * 1024
        || path.components().any(|c| matches!(c, Component::CurDir | Component::ParentDir)) { return Err(Error::Unsupported); }
    #[cfg(unix)]
    reject_ancestors(path)?;
    #[cfg(windows)]
    require_local_windows_stage(path)?;
    let before = fs::symlink_metadata(path)?;
    if !regular(&before) { return Err(Error::Unsupported); }
    if before.len() != size { return Err(Error::Metadata); }
    if before.len() > limit { return Err(Error::InputLimit); }
    let mut file = open_no_follow(path)?;
    let opened = file.metadata()?;
    if !regular(&opened) || !same_file(&before, &opened) { return Err(Error::Changed); }
    #[cfg(windows)]
    let identity = file_identity(&file)?;
    let mut data = Vec::with_capacity(opened.len() as usize);
    let mut buffer = [0_u8; 4096];
    while data.len() < opened.len() as usize {
        cancelled(flag)?;
        let take = (opened.len() as usize - data.len()).min(buffer.len());
        let n = file.read(&mut buffer[..take])?;
        if n == 0 { return Err(Error::Changed); }
        data.extend_from_slice(&buffer[..n]);
    }
    cancelled(flag)?;
    let path_after = fs::symlink_metadata(path)?;
    if !regular(&path_after) || !same_file(&opened, &path_after) || !same_file(&opened, &file.metadata()?) { return Err(Error::Changed); }
    #[cfg(unix)]
    reject_ancestors(path)?;
    #[cfg(windows)] {
        require_local_windows_stage(path)?;
        let reopened = open_no_follow(path)?;
        if !same_file(&opened, &reopened.metadata()?) || identity != file_identity(&reopened)? { return Err(Error::Changed); }
    }
    Ok(data)
}
fn regular(meta: &Metadata) -> bool {
    if !meta.is_file() { return false; }
    #[cfg(windows)]
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return false; }
    true
}
#[cfg(unix)]
fn reject_ancestors(path: &Path) -> Result<(), Error> {
    let mut parent = PathBuf::new();
    for component in path.parent().ok_or(Error::Unsupported)?.components() {
        parent.push(component.as_os_str());
        let meta = fs::symlink_metadata(&parent).map_err(|_| Error::Unsupported)?;
        if !meta.is_dir() || meta.file_type().is_symlink() { return Err(Error::Unsupported); }
    }
    Ok(())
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
    let file = OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    if !regular(&file.metadata()?) { return Err(Error::Unsupported); }
    Ok(file)
}
#[cfg(windows)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.len() == b.len() && a.creation_time() == b.creation_time() && a.last_write_time() == b.last_write_time()
        && a.file_attributes() == b.file_attributes()
}
#[cfg(windows)]
fn file_identity(file: &File) -> Result<(u32, u64), Error> {
    use std::mem::MaybeUninit;
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    let result = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if result == 0 { return Err(Error::Io(std::io::Error::last_os_error())); }
    let info = unsafe { info.assume_init() };
    let index = u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow);
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.dwVolumeSerialNumber == 0 || index == 0 {
        return Err(Error::Unsupported);
    }
    Ok((info.dwVolumeSerialNumber, index))
}
#[cfg(windows)]
fn require_local_windows_stage(path: &Path) -> Result<(), Error> {
    let text = path.to_str().ok_or(Error::Unsupported)?;
    let b = text.as_bytes();
    if b.len() < 5 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\'
        || text[3..].split('\\').any(|p| p.is_empty() || p == "." || p == ".." || p.contains(['/', ':'])
            || p.ends_with([' ', '.'])) { return Err(Error::Unsupported); }
    let root = [b[0].to_ascii_uppercase() as u16, b':' as u16, b'\\' as u16, 0];
    let drive = [root[0], root[1], 0];
    let mut target = [0_u16; 1024];
    let size = unsafe { QueryDosDeviceW(drive.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
    if size == 0 { return Err(Error::Unsupported); }
    let end = target.iter().position(|unit| *unit == 0).ok_or(Error::Unsupported)?;
    let target = String::from_utf16(&target[..end]).map_err(|_| Error::Unsupported)?.to_ascii_uppercase();
    if !target.strip_prefix("\\DEVICE\\HARDDISKVOLUME").is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        || !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3) { return Err(Error::Unsupported); }
    let mut ancestor = PathBuf::from(&text[..3]);
    let parts: Vec<_> = text[3..].split('\\').collect();
    for part in &parts[..parts.len()-1] {
        ancestor.push(part);
        let meta = fs::symlink_metadata(&ancestor).map_err(|_| Error::Unsupported)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(Error::Unsupported); }
    }
    Ok(())
}
#[cfg(not(any(unix, windows)))]
fn open_no_follow(_: &Path) -> Result<File, Error> { Err(Error::Unsupported) }
#[cfg(not(any(unix, windows)))]
fn same_file(_: &Metadata, _: &Metadata) -> bool { false }
