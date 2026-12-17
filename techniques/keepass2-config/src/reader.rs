use std::{
    fs::{File, Metadata},
    io::{ErrorKind, Read},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(unix)]
use std::fs::OpenOptions;

use crate::{MAX_PHYSICAL_BYTES, PluginError};

#[cfg(windows)]
use std::{fs::OpenOptions, os::windows::{fs::OpenOptionsExt, io::AsRawHandle}};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    GetFileInformationByHandle,
};

pub(crate) struct Prefix {
    pub bytes: Vec<u8>,
    pub staged_size: u64,
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) { Err(PluginError::Cancelled) } else { Ok(()) }
}

/// The final component is opened no-follow and checked against lstat before and
/// after reading. Ancestors must be coordinator-controlled; this is NOT an
/// openat2/RESOLVE_NO_SYMLINKS ancestor-containment guarantee.
#[cfg(unix)]
pub(crate) fn read_prefix(
    path: &Path,
    max_bytes: usize,
    max_input_bytes: u64,
    expected_staged_size: Option<u64>,
    cancelled: &AtomicBool,
) -> Result<Prefix, PluginError> {
    check_cancelled(cancelled)?;
    let before = std::fs::symlink_metadata(path)?;
    if !before.file_type().is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if expected_staged_size.is_some_and(|size| size != before.len()) {
        return Err(PluginError::Protocol);
    }
    if before.len() > MAX_PHYSICAL_BYTES || before.len() > max_input_bytes {
        return Err(PluginError::InputLimit);
    }
    let mut file = open_no_follow(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() || !same_file(&before, &opened) {
        return Err(PluginError::InputChanged);
    }
    let limit = usize::try_from(opened.len()).unwrap_or(usize::MAX).min(max_bytes);
    let mut bytes = Vec::with_capacity(limit);
    let mut buffer = [0_u8; 4096];
    while bytes.len() < limit {
        check_cancelled(cancelled)?;
        let count = (limit - bytes.len()).min(buffer.len());
        match file.read(&mut buffer[..count]) {
            Ok(0) => return Err(PluginError::InputChanged),
            Ok(read) => bytes.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(PluginError::Io(error)),
        }
    }
    check_cancelled(cancelled)?;
    let after_handle = file.metadata()?;
    let after_path = std::fs::symlink_metadata(path)?;
    if !after_handle.file_type().is_file()
        || !after_path.file_type().is_file()
        || !same_file(&opened, &after_handle)
        || !same_file(&opened, &after_path)
    {
        return Err(PluginError::InputChanged);
    }
    Ok(Prefix { bytes, staged_size: opened.len() })
}

#[cfg(unix)]
fn open_no_follow(path: &Path) -> Result<File, PluginError> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK prevents a final-component FIFO replacement from blocking
    // before the descriptor's regular-file type can be checked.
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?)
}

#[cfg(unix)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

// `OpenOptionsExt::custom_flags` is passed to CreateFileW; this opens the
// final reparse point itself, rather than following a race-swapped symlink.
// The coordinator still must control all ancestor path components.
#[cfg(windows)]
fn open_no_follow(path: &Path) -> Result<File, PluginError> {
    Ok(OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?)
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    volume: u32,
    index_hi: u32,
    index_lo: u32,
    size_hi: u32,
    size_lo: u32,
    write_hi: u32,
    write_lo: u32,
}

#[cfg(windows)]
fn identity(file: &File) -> Result<FileIdentity, PluginError> {
    use std::mem::MaybeUninit;
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: handle is owned and remains open; the API writes a complete
    // BY_HANDLE_FILE_INFORMATION only when it returns nonzero.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
    if ok == 0 { return Err(PluginError::Io(std::io::Error::last_os_error())); }
    let info = unsafe { info.assume_init() };
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.nFileIndexHigh == 0 && info.nFileIndexLow == 0
        || info.dwVolumeSerialNumber == 0 {
        return Err(PluginError::UnsupportedInput);
    }
    Ok(FileIdentity {
        volume: info.dwVolumeSerialNumber,
        index_hi: info.nFileIndexHigh,
        index_lo: info.nFileIndexLow,
        size_hi: info.nFileSizeHigh,
        size_lo: info.nFileSizeLow,
        write_hi: info.ftLastWriteTime.dwHighDateTime,
        write_lo: info.ftLastWriteTime.dwLowDateTime,
    })
}

#[cfg(windows)]
pub(crate) fn read_prefix(
    path: &Path,
    max_bytes: usize,
    max_input_bytes: u64,
    expected_staged_size: Option<u64>,
    cancelled: &AtomicBool,
) -> Result<Prefix, PluginError> {
    check_cancelled(cancelled)?;
    // Do not rely on an lstat-then-open check: the final path can change.
    let mut file = open_no_follow(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() { return Err(PluginError::UnsupportedInput); }
    let original = identity(&file)?;
    let size = meta.len();
    if size != ((original.size_hi as u64) << 32 | original.size_lo as u64) {
        return Err(PluginError::InputChanged);
    }
    if expected_staged_size.is_some_and(|length| length != size) { return Err(PluginError::Protocol); }
    if size > MAX_PHYSICAL_BYTES || size > max_input_bytes { return Err(PluginError::InputLimit); }
    let limit = usize::try_from(size).unwrap_or(usize::MAX).min(max_bytes);
    let mut bytes = Vec::with_capacity(limit);
    let mut buffer = [0_u8; 4096];
    while bytes.len() < limit {
        check_cancelled(cancelled)?;
        let count = (limit - bytes.len()).min(buffer.len());
        match file.read(&mut buffer[..count]) {
            Ok(0) => return Err(PluginError::InputChanged),
            Ok(read) => bytes.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(PluginError::Io(error)),
        }
    }
    check_cancelled(cancelled)?;
    if identity(&file)? != original { return Err(PluginError::InputChanged); }
    // A path replaced after the first open cannot be misattributed to the
    // original evidence locator. File index and volume must still match.
    let current = open_no_follow(path)?;
    if !current.metadata()?.file_type().is_file() || identity(&current)? != original {
        return Err(PluginError::InputChanged);
    }
    Ok(Prefix { bytes, staged_size: size })
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn read_prefix(
    _path: &Path,
    _max_bytes: usize,
    _max_input_bytes: u64,
    _expected_staged_size: Option<u64>,
    _cancelled: &AtomicBool,
) -> Result<Prefix, PluginError> { Err(PluginError::UnsupportedInput) }

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::{fs, sync::atomic::AtomicBool};

    #[test]
    fn local_regular_input_is_accepted_and_final_reparse_point_is_not() {
        let root = tempfile::tempdir().unwrap();
        let regular = root.path().join("regular.xml");
        fs::write(&regular, b"<Configuration/>").unwrap();
        let cancel = AtomicBool::new(false);
        assert_eq!(read_prefix(&regular, MAX_PHYSICAL_BYTES as usize, MAX_PHYSICAL_BYTES, None, &cancel).unwrap().bytes, b"<Configuration/>");
        let link = root.path().join("link.xml");
        if std::os::windows::fs::symlink_file(&regular, &link).is_ok() {
            assert!(read_prefix(&link, MAX_PHYSICAL_BYTES as usize, MAX_PHYSICAL_BYTES, None, &cancel).is_err());
        }
    }
}
