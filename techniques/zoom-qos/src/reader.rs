use std::{
    fs::{File, Metadata},
    io::{ErrorKind, Read},
    path::{Component, Path},
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(unix)]
use std::fs::OpenOptions;

use crate::model::{MAX_PHYSICAL_BYTES, PluginError};

pub(crate) struct StagedFile {
    pub bytes: Vec<u8>,
    pub staged_size: u64,
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) { Err(PluginError::Cancelled) } else { Ok(()) }
}

/// The final component is opened no-follow and checked before and after
/// reading. Windows additionally reopens the path and compares handle-level
/// volume/file indices. Unix checks each ancestor for symlinks before opening;
/// this is NOT a race-free openat2/RESOLVE_NO_SYMLINKS guarantee.
pub(crate) fn read_staged(
    path: &Path,
    max_input_bytes: u64,
    expected_staged_size: Option<u64>,
    cancelled: &AtomicBool,
) -> Result<StagedFile, PluginError> {
    check_cancelled(cancelled)?;
    if !path.is_absolute() || path.as_os_str().len() > 16 * 1024
        || path.components().any(|part| matches!(part, Component::ParentDir | Component::CurDir)) {
        return Err(PluginError::UnsupportedInput);
    }
    #[cfg(unix)]
    reject_unix_symlink_ancestors(path)?;
    let before = std::fs::symlink_metadata(path)?;
    if !regular_without_reparse(&before) {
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
    if !regular_without_reparse(&opened) || !same_file(&before, &opened) {
        return Err(PluginError::InputChanged);
    }
    let limit = usize::try_from(opened.len()).map_err(|_| PluginError::InputLimit)?;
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
    if !regular_without_reparse(&after_handle)
        || !regular_without_reparse(&after_path)
        || !same_file(&opened, &after_handle)
        || !same_file(&opened, &after_path)
    {
        return Err(PluginError::InputChanged);
    }
    #[cfg(unix)]
    reject_unix_symlink_ancestors(path)?;
    #[cfg(windows)] {
        super::require_local_windows_stage(path)?;
        verify_windows_path_handle(path, &file)?;
    }
    Ok(StagedFile { bytes, staged_size: opened.len() })
}

#[cfg(unix)]
fn reject_unix_symlink_ancestors(path: &Path) -> Result<(), PluginError> {
    let mut parent = std::path::PathBuf::new();
    for component in path.parent().ok_or(PluginError::UnsupportedInput)?.components() {
        parent.push(component.as_os_str());
        let metadata = std::fs::symlink_metadata(&parent).map_err(|_| PluginError::UnsupportedInput)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(PluginError::UnsupportedInput);
        }
    }
    Ok(())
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

fn regular_without_reparse(metadata: &Metadata) -> bool {
    if !metadata.file_type().is_file() { return false; }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    true
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> Result<File, PluginError> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    // This opens a reparse point itself, not the destination. Reject *all*
    // reparse attributes (including cloud placeholders), not just symlinks.
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    if !regular_without_reparse(&file.metadata()?) { return Err(PluginError::UnsupportedInput); }
    Ok(file)
}

#[cfg(windows)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    left.len() == right.len()
        && left.creation_time() == right.creation_time()
        && left.last_write_time() == right.last_write_time()
        && left.file_attributes() == right.file_attributes()
}

#[cfg(windows)]
fn windows_file_identity(file: &File) -> Result<(u32, u64), PluginError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file is an open File whose raw HANDLE remains valid across the
    // synchronous call and info is a correctly sized initialized out buffer.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut info) };
    if ok == 0 { return Err(PluginError::Io(std::io::Error::last_os_error())); }
    let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    if file_index == 0 || info.dwVolumeSerialNumber == 0 { return Err(PluginError::UnsupportedInput); }
    Ok((info.dwVolumeSerialNumber, file_index))
}

#[cfg(windows)]
fn verify_windows_path_handle(path: &Path, original: &File) -> Result<(), PluginError> {
    let reopened = open_no_follow(path).map_err(|_| PluginError::InputChanged)?;
    if !same_file(&original.metadata()?, &reopened.metadata()?)
        || windows_file_identity(original)? != windows_file_identity(&reopened)? {
        return Err(PluginError::InputChanged);
    }
    Ok(())
}

// No portable File::open fallback: unsupported platforms fail closed.
#[cfg(not(any(unix, windows)))]
fn open_no_follow(_path: &Path) -> Result<File, PluginError> { Err(PluginError::UnsupportedInput) }
#[cfg(not(any(unix, windows)))]
fn same_file(_left: &Metadata, _right: &Metadata) -> bool { false }
