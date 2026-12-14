use std::{
    fs::{File, Metadata},
    io::{ErrorKind, Read},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(unix)]
use std::fs::OpenOptions;

use crate::model::{MAX_PHYSICAL_BYTES, PluginError};

pub(crate) struct Prefix {
    pub bytes: Vec<u8>,
    pub staged_size: u64,
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

/// The final component is opened no-follow and checked against lstat before and
/// after reading. Ancestors must be coordinator-controlled; this is NOT an
/// openat2/RESOLVE_NO_SYMLINKS ancestor-containment guarantee.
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
    let limit = usize::try_from(opened.len())
        .unwrap_or(usize::MAX)
        .min(max_bytes);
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
    Ok(Prefix {
        bytes,
        staged_size: opened.len(),
    })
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

// Fail closed rather than pretend that portable File::open is no-follow or
// compare only file size as identity. A Windows handle-identity adapter is a
// future integration task; the pure classifier remains platform independent.
#[cfg(not(unix))]
fn open_no_follow(_path: &Path) -> Result<File, PluginError> {
    Err(PluginError::UnsupportedInput)
}

#[cfg(not(unix))]
fn same_file(_left: &Metadata, _right: &Metadata) -> bool {
    false
}
