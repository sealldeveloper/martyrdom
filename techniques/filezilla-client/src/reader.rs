use std::{fs::{self, File, Metadata, OpenOptions}, io::Read, path::{Component, Path}, sync::atomic::{AtomicBool, Ordering}};
use crate::Error;
#[cfg(windows)]
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, GetDriveTypeW, GetFileInformationByHandle};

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
#[cfg(windows)]
fn read_platform(path: &Path, expected_size: Option<u64>, max: u64, cancelled: &AtomicBool) -> Result<Vec<u8>, Error> {
    use std::path::Prefix;
    if cancelled.load(Ordering::Relaxed) { return Err(Error::Cancelled); }
    // Never contact a UNC or mapped network path in a network:false worker.
    let letter = match path.components().next() {
        Some(Component::Prefix(prefix)) if path.is_absolute() => match prefix.kind() {
            Prefix::Disk(letter) => letter, _ => return Err(Error::Unsupported),
        },
        _ => return Err(Error::Unsupported),
    };
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3) { return Err(Error::Unsupported); }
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
    let reopened = open_no_follow(path)?;
    if !reopened.metadata()?.file_type().is_file() || file_identity(&reopened)? != before { return Err(Error::Changed); }
    Ok(data)
}
#[cfg(not(any(unix, windows)))]
fn read_platform(_: &Path, _: Option<u64>, _: u64, _: &AtomicBool) -> Result<Vec<u8>, Error> { Err(Error::Unsupported) }
