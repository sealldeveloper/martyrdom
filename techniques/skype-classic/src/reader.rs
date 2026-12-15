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

#[cfg(windows)]
fn open_regular_nofollow(path: &Path) -> Result<File, Error> {
    use std::{fs::OpenOptions, os::windows::fs::{MetadataExt, OpenOptionsExt}, path::Prefix};
    if path.components().any(|c| matches!(c, Component::Prefix(p) if !matches!(p.kind(), Prefix::Disk(_)|Prefix::VerbatimDisk(_)))) {
        return Err(Error::Unsafe);
    }
    let absolute = std::path::absolute(path)?;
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
