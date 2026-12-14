//! Only the explicitly supplied staged file is opened. No sibling, WAL, attachment,
//! root-directory scan, or metadata-provided path is ever opened.
use crate::model::{Error, Guard, MAX_TEXT, validate_tree};
use serde_json::Value;
use std::{
    fs::File,
    io::Read,
    path::{Component, Path},
};

pub fn read_bounded(path: &Path, limit: u64, guard: &Guard) -> Result<Vec<u8>, Error> {
    guard.check()?;
    let mut file = open_regular_nofollow(path)?;
    let before = file.metadata()?;
    if before.len() > limit {
        return Err(Error::Limit("input bytes"));
    }
    let mut bytes = Vec::with_capacity((before.len() as usize).min(1024 * 1024));
    let mut chunk = [0u8; 64 * 1024];
    loop {
        guard.check()?;
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if bytes.len() as u64 + n as u64 > limit {
            return Err(Error::Limit("input bytes"));
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    if file.metadata()?.len() != before.len() || bytes.len() as u64 != before.len() {
        return Err(Error::Unsafe("staged file length changed during read"));
    }
    Ok(bytes)
}

pub fn json(bytes: &[u8], guard: &Guard) -> Result<Value, Error> {
    // Bound nesting BEFORE serde allocates a recursive tree. String bytes are
    // counted even for unknown fields; no silently truncated or lossy text.
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escape = false;
    let mut length = 0usize;
    let mut nodes = 0usize;
    for (i, b) in bytes.iter().copied().enumerate() {
        if i % 4096 == 0 {
            guard.check()?;
        }
        if quoted {
            length += 1;
            if length > MAX_TEXT * 6 + 2 {
                return Err(Error::Limit("encoded JSON string bytes"));
            }
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                quoted = false;
            }
        } else {
            match b {
                b'"' => {
                    quoted = true;
                    length = 0;
                    nodes += 1;
                }
                b'[' | b'{' => {
                    depth += 1;
                    nodes += 1;
                    if depth > 64 {
                        return Err(Error::Limit("JSON depth"));
                    }
                }
                b']' | b'}' => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or(Error::Malformed("unbalanced JSON"))?;
                }
                _ => (),
            }
            if nodes > 2_000_000 {
                return Err(Error::Limit("JSON nodes"));
            }
        }
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("invalid JSON"))?;
    validate_tree(&value, 0)?;
    guard.check()?;
    Ok(value)
}

fn validate_path(path: &Path) -> Result<(), Error> {
    if path.file_name().is_none()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(Error::Unsafe("root or traversal path"));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn open_regular_nofollow(path: &Path) -> Result<File, Error> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        },
    };
    validate_path(path)?;
    let root = if path.is_absolute() { c"/" } else { c"." };
    // Each ancestor is opened relative to a pinned directory handle with NOFOLLOW.
    // This avoids the check-then-open race of symlink_metadata + File::open.
    let fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut directory = unsafe { File::from_raw_fd(fd) };
    let parts: Vec<_> = path
        .components()
        .filter_map(|c| {
            if let Component::Normal(p) = c {
                Some(p)
            } else {
                None
            }
        })
        .collect();
    for (i, part) in parts.iter().enumerate() {
        let name =
            CString::new(part.as_bytes()).map_err(|_| Error::Unsafe("NUL in staged path"))?;
        let last = i + 1 == parts.len();
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if last { 0 } else { libc::O_DIRECTORY };
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Err(Error::Io(error));
            }
            return Err(Error::Unsafe("cannot open non-symlink staged path"));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if last {
            if !file.metadata()?.is_file() {
                return Err(Error::Unsafe("not a regular file"));
            }
            return Ok(file);
        }
        directory = file;
    }
    Err(Error::Unsafe("no regular staged file"))
}

#[cfg(windows)]
pub(crate) fn open_regular_nofollow(path: &Path) -> Result<File, Error> {
    use std::{
        fs::OpenOptions,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
        path::Prefix,
    };
    validate_path(path)?;
    if path.components().any(|c| matches!(c,Component::Prefix(p) if !matches!(p.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_)))) {
        return Err(Error::Unsafe("remote or device namespace is not a local staged file"));
    }
    // Pin ancestors from root to leaf without sharing write/delete access.
    // While these handles are retained an ancestor cannot be swapped/renamed
    // between checking it and opening its child. OPEN_REPARSE_POINT checks the
    // entry itself; BACKUP_SEMANTICS permits directory handles.
    let absolute = std::path::absolute(path)?;
    let mut pinned = Vec::new();
    let ancestors: Vec<_> = absolute.ancestors().skip(1).collect();
    for ancestor in ancestors.into_iter().rev() {
        let handle = OpenOptions::new()
            .access_mode(0x80)
            .share_mode(1)
            .custom_flags(0x0220_0000)
            .open(ancestor)?;
        let meta = handle.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
            return Err(Error::Unsafe("reparse point or non-directory ancestor"));
        }
        pinned.push(handle);
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(&absolute)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
        return Err(Error::Unsafe("not a regular non-reparse file"));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_regular_nofollow(_: &Path) -> Result<File, Error> {
    Err(Error::Unsafe("no nofollow reader for this platform"))
}
