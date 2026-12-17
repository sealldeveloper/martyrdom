use std::{
    fs::{File, Metadata},
    io::{ErrorKind, Read},
    path::Path,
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
/// reading. Windows rejects UNC/device paths and network-mapped drives before
/// touching staged metadata, rejects reparse ancestors, and compares reopened
/// handle-level volume/file indices. Ancestors must still be coordinator-owned:
/// these separate checks are not an atomic no-follow traversal under races.
pub(crate) fn read_staged(
    path: &Path,
    max_input_bytes: u64,
    expected_staged_size: Option<u64>,
    cancelled: &AtomicBool,
) -> Result<StagedFile, PluginError> {
    check_cancelled(cancelled)?;
    if !path.is_absolute() || path.as_os_str().len() > 16 * 1024
        || path.components().any(|component| matches!(component, std::path::Component::CurDir | std::path::Component::ParentDir)) {
        return Err(PluginError::UnsupportedInput);
    }
    #[cfg(windows)]
    check_windows_local_staged_path(path)?;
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
    #[cfg(windows)]
    verify_windows_path_handle(path, &file)?;
    Ok(StagedFile { bytes, staged_size: opened.len() })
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

/// Lexically accept only absolute drive-letter paths (`C:\\staging\\file`).
/// This rejects UNC (`\\\\host`), verbatim/device (`\\\\?\\`, `\\\\.\\`),
/// DOS device/ADS colons, drive-relative paths, dot traversal and mixed slashes
/// before any filesystem metadata call. Do not normalize an unsafe path first.
#[cfg(any(windows, test))]
fn windows_local_drive_root(text: &str) -> Option<[u16; 4]> {
    let bytes = text.as_bytes();
    if bytes.len() < 5 || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':' || bytes[2] != b'\\' { return None; }
    let components = text[3..].split('\\').collect::<Vec<_>>();
    if components.iter().any(|part| part.is_empty() || *part == "." || *part == ".."
        || part.contains('/') || part.contains(':') || part.ends_with(' ') || part.ends_with('.')
        || part.chars().any(char::is_control) || windows_reserved_device_name(part)) { return None; }
    Some([bytes[0].to_ascii_uppercase() as u16, b':' as u16, b'\\' as u16, 0])
}

/// Reject DOS device aliases too; `C:\\staging\\NUL.txt` can refer to a
/// device despite its lexically safe drive-letter root.
#[cfg(any(windows, test))]
fn windows_reserved_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    if let Some(suffix) = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")) {
        return matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
            | "¹" | "²" | "³");
    }
    false
}

/// QueryDosDeviceW must resolve the letter directly to a local volume, not
/// an SMB redirector, UNC alias, or SUBST indirection (which could mask SMB).
#[cfg(any(windows, test))]
fn local_windows_volume_device(target: &str) -> bool {
    let normalized = target.to_ascii_uppercase();
    normalized.strip_prefix("\\DEVICE\\HARDDISKVOLUME")
        .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()))
        || normalized.strip_prefix("\\DEVICE\\VOLUME{")
            .is_some_and(|suffix| suffix.strip_suffix('}').is_some_and(|guid|
                guid.len() == 36 && guid.bytes().enumerate().all(|(index, byte)|
                    if matches!(index, 8 | 13 | 18 | 23) { byte == b'-' } else { byte.is_ascii_hexdigit() })))
}

/// Windows GetDriveTypeW: 2 = removable, 3 = fixed, 4 = remote.
/// Reject unknown, missing, remote, optical and RAM drives (fail closed).
#[cfg(any(windows, test))]
fn permitted_windows_drive_type(kind: u32) -> bool { matches!(kind, 2 | 3) }

#[cfg(windows)]
pub(crate) fn check_windows_local_staged_path(path: &Path) -> Result<(), PluginError> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, QueryDosDeviceW, FILE_ATTRIBUTE_REPARSE_POINT};
    let text = path.to_str().ok_or(PluginError::UnsupportedInput)?;
    let root = windows_local_drive_root(text).ok_or(PluginError::UnsupportedInput)?;
    // Resolve DOS drive aliases *before* querying the filesystem, to reject
    // redirectors and SUBST aliases that can otherwise point at remote data.
    let drive = [root[0], root[1], 0];
    let mut resolved = [0_u16; 1024];
    let count = unsafe { QueryDosDeviceW(drive.as_ptr(), resolved.as_mut_ptr(), resolved.len() as u32) };
    if count == 0 { return Err(PluginError::UnsupportedInput); }
    let first_end = resolved.iter().position(|unit| *unit == 0).ok_or(PluginError::UnsupportedInput)?;
    let device = String::from_utf16(&resolved[..first_end]).map_err(|_| PluginError::UnsupportedInput)?;
    if !local_windows_volume_device(&device) { return Err(PluginError::UnsupportedInput); }
    // GetDriveTypeW must also precede *all* filesystem metadata/open calls:
    // symlink_metadata on a mapped SMB drive would already contact the network.
    if !permitted_windows_drive_type(unsafe { GetDriveTypeW(root.as_ptr()) }) {
        return Err(PluginError::UnsupportedInput);
    }
    // A fixed drive can still contain a junction/symlink into a network share.
    // Inspect each parent before descending into the next, without following
    // that parent's reparse point. Trusted coordinator staging prevents races.
    let mut ancestor = std::path::PathBuf::from(&text[..3]);
    let components = text[3..].split('\\').collect::<Vec<_>>();
    for part in &components[..components.len() - 1] {
        ancestor.push(part);
        let meta = std::fs::symlink_metadata(&ancestor)
            .map_err(|_| PluginError::UnsupportedInput)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PluginError::UnsupportedInput);
        }
    }
    Ok(())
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
    if file_index == 0 { return Err(PluginError::UnsupportedInput); }
    Ok((info.dwVolumeSerialNumber, file_index))
}

#[cfg(windows)]
fn verify_windows_path_handle(path: &Path, original: &File) -> Result<(), PluginError> {
    check_windows_local_staged_path(path).map_err(|_| PluginError::InputChanged)?;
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

#[cfg(test)]
mod staging_path_tests {
    use super::*;

    #[test]
    fn windows_lexical_gate_rejects_unc_device_ads_and_traversal() {
        assert_eq!(windows_local_drive_root(r"C:\staged\log.txt"), Some([b'C' as u16, b':' as u16, 92_u16, 0]));
        for path in [r"\\server\share\log.txt", r"\\?\C:\staged\log.txt",
            r"\\.\C:\staged\log.txt", r"\??\C:\staged\log.txt",
            r"\Device\Mup\server\share\log.txt", r"C:staged\log.txt",
            r"staged\log.txt", r"C:/staged/log.txt", r"C:\staged/child\log.txt",
            r"C:\staged\..\log.txt", r"C:\staged\.\log.txt",
            r"C:\staged\\log.txt", r"C:\staged\log.txt:ads",
            r"C:\staged\NUL.txt", r"C:\staged\COM1", r"C:\staged\LPT¹.txt"] {
            assert!(windows_local_drive_root(path).is_none(), "{path}");
        }
    }

    #[test]
    fn mapped_and_unknown_drive_types_fail_closed() {
        for target in [r"\Device\Mup", r"\Device\LanmanRedirector\server",
            r"\??\UNC\server\share", r"\??\C:\somewhere", r"\Device\CdRom0",
            r"\Device\HarddiskVolume2\alias", r"\Device\HarddiskVolumeFake"] {
            assert!(!local_windows_volume_device(target), "drive alias {target}");
        }
        assert!(local_windows_volume_device(r"\Device\HarddiskVolume4"));
        assert!(local_windows_volume_device(r"\Device\Volume{01234567-89ab-cdef-0123-456789abcdef}"));
        assert!(!local_windows_volume_device(r"\Device\Volume{a-b}"));
        for kind in [0, 1, 4, 5, 6, u32::MAX] {
            assert!(!permitted_windows_drive_type(kind), "drive type {kind}");
        }
        assert!(permitted_windows_drive_type(2)); // removable local disk
        assert!(permitted_windows_drive_type(3)); // fixed local disk
    }

    #[cfg(windows)]
    #[test]
    fn malformed_windows_paths_are_rejected_without_network_or_file_open() {
        for path in [r"\\server\share\missing.log", r"\\?\C:\missing.log",
            r"\\.\C:\missing.log", r"C:\missing\..\log.txt"] {
            assert_eq!(check_windows_local_staged_path(Path::new(path)).unwrap_err().code(),
                "UNSUPPORTED_INPUT");
        }
    }
}
