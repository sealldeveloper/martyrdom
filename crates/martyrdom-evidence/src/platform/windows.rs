//! Windows evidence opens never resolve a descendant by a joined pathname.
//! The sole Win32 pathname open is the drive root; each later component is an
//! `NtCreateFile` open relative to an already validated directory handle.

use std::{
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io,
    mem::{size_of, zeroed},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr,
    sync::Mutex,
};

use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
        FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
        FILE_TRAVERSE, FILE_TYPE_DISK, FileAttributeTagInfo, FileIdInfo, FileStandardInfo,
        GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType, OPEN_EXISTING,
        SYNCHRONIZE,
    },
};

use crate::{
    CapabilitySupport, DirectoryEntryTypeHint, DirectoryEnumerationOptions, EvidenceDirectoryEntry,
    EvidenceError, NoAtimePolicy, NoAtimeState, PlatformCapabilities, SourceGeometry,
    SourceIdentity, SourceKind, SourceMetadata, UnavailableCapability,
};

// These flags describe the code path selected when it succeeds; they are not
// an attestation of runtime behavior. Windows compile and adversarial runtime
// tests are still required before treating the GUI as Windows-parity verified.
pub(crate) const CAPABILITIES: PlatformCapabilities = PlatformCapabilities {
    platform: "windows",
    read_only_root_handle: CapabilitySupport::Enforced,
    handle_relative_traversal: CapabilitySupport::Enforced,
    handle_relative_enumeration: CapabilitySupport::Enforced,
    no_follow_components: CapabilitySupport::Enforced,
    positioned_reads: CapabilitySupport::Enforced,
    root_substitution_detection: CapabilitySupport::Enforced,
    special_file_rejection: CapabilitySupport::Enforced,
    no_atime: CapabilitySupport::Unavailable,
    reparse_point_rejection: CapabilitySupport::Enforced,
};

// NtCreateFile's FILE_OPEN_REPARSE_POINT is used *without* FILE_DIRECTORY_FILE:
// Microsoft's documented list of compatible FILE_DIRECTORY_FILE options does
// not include FILE_OPEN_REPARSE_POINT. Validate directory type on the returned
// handle instead. Never accept a reparse-point handle (including mount points).
const FILE_OPEN: u32 = 1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_OPEN_REPARSE_POINT: u32 = 0x20_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const STATUS_NO_MORE_FILES: i32 = 0x8000_0006_u32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;
// FILE_DIRECTORY_INFORMATION has a 64-byte fixed header and UTF-16 filename.
const DIRECTORY_RECORD_HEADER: usize = 64;
const DIRECTORY_BUFFER_SIZE: usize = 128 * 1024;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status: isize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        attributes: *const ObjectAttributes,
        io_status: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        disposition: u32,
        options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> i32;
    fn NtQueryDirectoryFile(
        file_handle: HANDLE,
        event: HANDLE,
        apc: *const c_void,
        apc_context: *const c_void,
        io_status: *mut IoStatusBlock,
        information: *mut c_void,
        length: u32,
        information_class: i32,
        return_single_entry: u8,
        file_name: *const UnicodeString,
        restart_scan: u8,
    ) -> i32;
    fn NtReadFile(
        file_handle: HANDLE,
        event: HANDLE,
        apc: *const c_void,
        apc_context: *const c_void,
        io_status: *mut IoStatusBlock,
        buffer: *mut c_void,
        length: u32,
        offset: *const i64,
        key: *const u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

// Synchronous native handles serialize I/O. The mutex also prevents concurrent
// enumerations from sharing the same directory scan cursor, and serializes
// explicit-offset reads without relying on the shared current file position.
#[derive(Debug)]
pub(crate) struct DirectoryHandle(Mutex<File>);
#[derive(Debug)]
pub(crate) struct FileHandle(Mutex<File>);

pub(crate) struct OpenedRoot {
    pub path: PathBuf,
    pub handle: DirectoryHandle,
    pub metadata: SourceMetadata,
}
pub(crate) struct OpenedDirectory {
    pub handle: DirectoryHandle,
    pub metadata: SourceMetadata,
}
pub(crate) struct OpenedFile {
    pub handle: FileHandle,
    pub metadata: SourceMetadata,
}

pub(crate) fn open_root(path: &Path, policy: NoAtimePolicy) -> Result<OpenedRoot, EvidenceError> {
    require_no_atime_absent(policy)?;
    let (absolute, drive, names) = absolute_root_path(path)?;
    // Only the drive root is opened by pathname. UNC, device, verbatim and
    // drive-relative paths are refused rather than passed through Win32 name
    // normalization or an untrusted object-manager prefix.
    let drive_root = format!("{}:\\", drive as char);
    let wide: Vec<u16> = OsStr::new(&drive_root)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(EvidenceError::io(
            "open drive root",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: successful CreateFileW returns a uniquely owned handle.
    let drive_file = unsafe { File::from_raw_handle(handle as _) };
    metadata_from_handle(
        &drive_file,
        SourceKind::Directory,
        NoAtimeState::Disabled,
        Path::new(&drive_root),
    )?;
    let mut directory = DirectoryHandle(Mutex::new(drive_file));
    let mut metadata = None;
    for name in names {
        let opened = open_child(
            &directory,
            &name,
            SourceKind::Directory,
            NoAtimeState::Disabled,
        )?;
        metadata = Some(opened.1);
        directory = DirectoryHandle(Mutex::new(opened.0));
    }
    let state = no_atime_state(policy);
    let metadata = match metadata {
        Some(mut metadata) => {
            metadata.no_atime = state;
            metadata
        }
        None => metadata_from_handle(
            &directory.0.lock().unwrap_or_else(|e| e.into_inner()),
            SourceKind::Directory,
            state,
            &absolute,
        )?,
    };
    Ok(OpenedRoot {
        path: absolute,
        handle: directory,
        metadata,
    })
}

pub(crate) fn identity_at_path(path: &Path) -> Result<SourceIdentity, EvidenceError> {
    Ok(open_root(path, NoAtimePolicy::Disabled)?.metadata.identity)
}

pub(crate) fn open_directory(
    base: &DirectoryHandle,
    components: &[&OsStr],
    policy: NoAtimePolicy,
) -> Result<OpenedDirectory, EvidenceError> {
    require_no_atime_absent(policy)?;
    let (directory, mut metadata) = traverse(base, components)?;
    metadata.no_atime = no_atime_state(policy);
    Ok(OpenedDirectory {
        handle: directory,
        metadata,
    })
}

pub(crate) fn open_file(
    base: &DirectoryHandle,
    components: &[&OsStr],
    policy: NoAtimePolicy,
) -> Result<OpenedFile, EvidenceError> {
    require_no_atime_absent(policy)?;
    let (parents, final_name) = components.split_at(components.len() - 1);
    let parent = if parents.is_empty() {
        None
    } else {
        Some(traverse(base, parents)?.0)
    };
    let (file, metadata) = open_child(
        parent.as_ref().unwrap_or(base),
        final_name[0],
        SourceKind::RegularFile,
        no_atime_state(policy),
    )?;
    Ok(OpenedFile {
        handle: FileHandle(Mutex::new(file)),
        metadata,
    })
}

fn traverse(
    base: &DirectoryHandle,
    names: &[&OsStr],
) -> Result<(DirectoryHandle, SourceMetadata), EvidenceError> {
    let mut owned: Option<DirectoryHandle> = None;
    let mut metadata = None;
    for name in names {
        let (file, result) = open_child(
            owned.as_ref().unwrap_or(base),
            name,
            SourceKind::Directory,
            NoAtimeState::Disabled,
        )?;
        owned = Some(DirectoryHandle(Mutex::new(file)));
        metadata = Some(result);
    }
    Ok((
        owned.expect("nonempty validated path"),
        metadata.expect("nonempty validated path"),
    ))
}

fn open_child(
    base: &DirectoryHandle,
    name: &OsStr,
    expected: SourceKind,
    state: NoAtimeState,
) -> Result<(File, SourceMetadata), EvidenceError> {
    let mut wide: Vec<u16> = name.encode_wide().collect();
    if !valid_name(&wide) || wide.len() > (u16::MAX as usize / 2) {
        return Err(EvidenceError::InvalidRelativePath);
    }
    let length = u16::try_from(wide.len() * 2).map_err(|_| EvidenceError::InvalidRelativePath)?;
    let mut unicode = UnicodeString {
        length,
        maximum_length: length,
        buffer: wide.as_mut_ptr(),
    };
    let guard = base.0.lock().unwrap_or_else(|e| e.into_inner());
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: guard.as_raw_handle() as HANDLE,
        object_name: &mut unicode,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let access = FILE_READ_ATTRIBUTES
        | SYNCHRONIZE
        | match expected {
            SourceKind::Directory => FILE_LIST_DIRECTORY | FILE_TRAVERSE,
            SourceKind::RegularFile => FILE_READ_DATA,
        };
    let mut handle: HANDLE = ptr::null_mut();
    let mut io_status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: buffers and attributes remain alive through the synchronous open;
    // successful ownership transfers to File exactly once.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut io_status,
            ptr::null(),
            0,
            SHARE_ALL,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    drop(guard);
    if status != 0 {
        return Err(EvidenceError::io(
            "open handle-relative child without following reparse points",
            nt_error(status),
        ));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(EvidenceError::io(
            "open handle-relative child",
            io::Error::other("native open returned an invalid handle"),
        ));
    }
    let file = unsafe { File::from_raw_handle(handle as _) };
    let metadata = metadata_from_handle(&file, expected, state, Path::new(name))?;
    Ok((file, metadata))
}

pub(crate) fn current_file_metadata(
    file: &FileHandle,
    state: NoAtimeState,
) -> Result<SourceMetadata, EvidenceError> {
    let guard = file.0.lock().unwrap_or_else(|error| error.into_inner());
    metadata_from_handle(
        &guard,
        SourceKind::RegularFile,
        state,
        Path::new("<opened handle>"),
    )
}

fn metadata_from_handle(
    file: &File,
    expected: SourceKind,
    state: NoAtimeState,
    path: &Path,
) -> Result<SourceMetadata, EvidenceError> {
    let handle = file.as_raw_handle() as HANDLE;
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(EvidenceError::NotRegularFile {
            path: path.to_owned(),
        });
    }
    let mut fallback_info: Option<BY_HANDLE_FILE_INFORMATION> = None;
    let file_attributes = match query_info_raw::<FILE_ATTRIBUTE_TAG_INFO>(handle, FileAttributeTagInfo)
    {
        Ok(tag) => tag.FileAttributes,
        Err(error) if is_unsupported_info_class(&error) => {
            // exFAT and FAT32 volumes do not implement FileAttributeTagInfo
            // (returning ERROR_INVALID_PARAMETER / ERROR_INVALID_FUNCTION /
            // ERROR_NOT_SUPPORTED). Fall back to GetFileInformationByHandle
            // while preserving all reparse-point, device, and directory checks.
            let info = by_handle_info(handle)?;
            fallback_info = Some(info);
            info.dwFileAttributes
        }
        Err(error) => {
            return Err(EvidenceError::io("inspect opened evidence handle", error));
        }
    };
    if file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(EvidenceError::LinkRejected {
            path: path.to_owned(),
        });
    }
    // GetFileType(DISK) alone includes some volume/device handles. The DEVICE
    // attribute is never an acceptable regular file or traversable directory.
    if file_attributes & FILE_ATTRIBUTE_DEVICE != 0 {
        return Err(EvidenceError::NotRegularFile {
            path: path.to_owned(),
        });
    }
    let standard: FILE_STANDARD_INFO = query_info(handle, FileStandardInfo)?;
    let is_directory = file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    if is_directory != standard.Directory || standard.DeletePending {
        return Err(EvidenceError::io(
            "validate opened evidence handle",
            io::Error::other("inconsistent or delete-pending file metadata"),
        ));
    }
    if expected == SourceKind::Directory && !is_directory {
        return Err(EvidenceError::NotDirectory {
            path: path.to_owned(),
        });
    }
    if expected == SourceKind::RegularFile && is_directory {
        return Err(EvidenceError::NotRegularFile {
            path: path.to_owned(),
        });
    }
    if standard.EndOfFile < 0 || standard.AllocationSize < 0 {
        return Err(EvidenceError::io(
            "validate evidence geometry",
            io::Error::other("negative file length"),
        ));
    }
    let identity = match query_info_raw::<FILE_ID_INFO>(handle, FileIdInfo) {
        Ok(id) => SourceIdentity {
            scheme: "windows-volume-file-id-128".to_owned(),
            volume: format!("{:016x}", id.VolumeSerialNumber),
            object: id
                .FileId
                .Identifier
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        },
        Err(error) if is_unsupported_info_class(&error) => {
            // exFAT and FAT32 volumes do not expose 128-bit NTFS/ReFS file IDs
            // via FileIdInfo; use the 64-bit volume serial + file index from
            // GetFileInformationByHandle instead.
            let info = match fallback_info {
                Some(info) => info,
                None => by_handle_info(handle)?,
            };
            SourceIdentity {
                scheme: "windows-volume-file-id-64".to_owned(),
                volume: format!("{:08x}", info.dwVolumeSerialNumber),
                object: format!("{:08x}{:08x}", info.nFileIndexHigh, info.nFileIndexLow),
            }
        }
        Err(error) => {
            return Err(EvidenceError::io("inspect opened evidence handle", error));
        }
    };
    Ok(SourceMetadata {
        identity,
        geometry: SourceGeometry {
            logical_size: standard.EndOfFile as u64,
            allocated_size: Some(standard.AllocationSize as u64),
            io_block_size: None,
        },
        kind: expected,
        no_atime: state,
    })
}

fn is_unsupported_info_class(error: &io::Error) -> bool {
    // ERROR_INVALID_FUNCTION (1), ERROR_NOT_SUPPORTED (50), ERROR_INVALID_PARAMETER (87)
    matches!(error.raw_os_error(), Some(1 | 50 | 87))
}

fn by_handle_info(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, EvidenceError> {
    // SAFETY: BY_HANDLE_FILE_INFORMATION is a POD Win32 struct.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(EvidenceError::io(
            "inspect opened evidence handle",
            io::Error::last_os_error(),
        ));
    }
    Ok(info)
}

fn query_info_raw<T>(handle: HANDLE, class: i32) -> io::Result<T> {
    // SAFETY: each caller supplies the matching POD FILE_*_INFO class and type.
    let mut info: T = unsafe { zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            class,
            &mut info as *mut T as *mut c_void,
            size_of::<T>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info)
}

fn query_info<T>(handle: HANDLE, class: i32) -> Result<T, EvidenceError> {
    query_info_raw(handle, class)
        .map_err(|error| EvidenceError::io("inspect opened evidence handle", error))
}

pub(crate) fn read_at(file: &FileHandle, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    let offset = i64::try_from(offset).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "offset outside Windows file range",
        )
    })?;
    let length = u32::try_from(buffer.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "read too large"))?;
    let guard = file.0.lock().unwrap_or_else(|e| e.into_inner());
    let mut io_status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // The file was opened for synchronous I/O. Explicit ByteOffset is used on
    // EVERY read; the shared file position is never consulted.
    let status = unsafe {
        NtReadFile(
            guard.as_raw_handle() as HANDLE,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            &mut io_status,
            buffer.as_mut_ptr().cast(),
            length,
            &offset,
            ptr::null(),
        )
    };
    if status == STATUS_END_OF_FILE {
        return Ok(0);
    }
    if status != 0 {
        return Err(nt_error(status));
    }
    if io_status.information > buffer.len() {
        return Err(io::Error::other("native read exceeded supplied buffer"));
    }
    Ok(io_status.information)
}

pub(crate) fn enumerate_directory(
    directory: &DirectoryHandle,
    options: DirectoryEnumerationOptions,
) -> Result<Vec<EvidenceDirectoryEntry>, EvidenceError> {
    let guard = directory.0.lock().unwrap_or_else(|e| e.into_inner());
    let mut entries = Vec::new();
    let mut total_name_bytes = 0_usize;
    let mut buffer = vec![0u8; DIRECTORY_BUFFER_SIZE];
    let mut first = true;
    let mut records_seen = 0_usize;
    loop {
        let mut io_status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let status = unsafe {
            NtQueryDirectoryFile(
                guard.as_raw_handle() as HANDLE,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                &mut io_status,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                1, // FileDirectoryInformation
                1, // one complete record, never a truncated batch
                ptr::null(),
                u8::from(first),
            )
        };
        first = false;
        if status == STATUS_NO_MORE_FILES {
            break;
        }
        // Some filesystems return a truncated first name with this warning.
        // Never parse a partial record or return entries already accumulated.
        if status == STATUS_BUFFER_OVERFLOW {
            return Err(EvidenceError::InvalidDirectoryEntryName);
        }
        if status != 0 {
            return Err(EvidenceError::io(
                "enumerate pinned directory",
                nt_error(status),
            ));
        }
        // Only '.' and '..' may be skipped. Bound even a defective filesystem
        // that repeats those records indefinitely instead of reaching EOF.
        records_seen += 1;
        if records_seen > options.max_entries + 2 {
            return Err(EvidenceError::DirectoryEntryLimitExceeded {
                maximum: options.max_entries,
            });
        }
        let used = io_status.information;
        if used < DIRECTORY_RECORD_HEADER || used > buffer.len() {
            return Err(EvidenceError::InvalidDirectoryEntryName);
        }
        let next = u32::from_ne_bytes(buffer[0..4].try_into().unwrap());
        let attributes = u32::from_ne_bytes(buffer[56..60].try_into().unwrap());
        let name_length = u32::from_ne_bytes(buffer[60..64].try_into().unwrap()) as usize;
        if next != 0
            || name_length == 0
            || name_length % 2 != 0
            || name_length > used - DIRECTORY_RECORD_HEADER
        {
            return Err(EvidenceError::InvalidDirectoryEntryName);
        }
        let name_bytes = &buffer[DIRECTORY_RECORD_HEADER..DIRECTORY_RECORD_HEADER + name_length];
        let wide: Vec<u16> = name_bytes
            .chunks_exact(2)
            .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
            .collect();
        if wide == [b'.' as u16] || wide == [b'.' as u16, b'.' as u16] {
            continue;
        }
        if !valid_name(&wide) {
            return Err(EvidenceError::InvalidDirectoryEntryName);
        }
        if name_length > options.max_name_bytes {
            return Err(EvidenceError::DirectoryEntryNameTooLong {
                length: name_length,
                maximum: options.max_name_bytes,
            });
        }
        if entries.len() == options.max_entries {
            return Err(EvidenceError::DirectoryEntryLimitExceeded {
                maximum: options.max_entries,
            });
        }
        total_name_bytes = total_name_bytes.checked_add(name_length).ok_or(
            EvidenceError::DirectoryNameBytesExceeded {
                maximum: options.max_total_name_bytes,
            },
        )?;
        if total_name_bytes > options.max_total_name_bytes {
            return Err(EvidenceError::DirectoryNameBytesExceeded {
                maximum: options.max_total_name_bytes,
            });
        }
        let type_hint = if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            DirectoryEntryTypeHint::Symlink
        } else if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            DirectoryEntryTypeHint::Directory
        } else {
            DirectoryEntryTypeHint::RegularFile
        };
        entries.push(EvidenceDirectoryEntry {
            name: OsString::from_wide(&wide),
            type_hint,
        });
    }
    Ok(entries)
}

fn valid_name(wide: &[u16]) -> bool {
    !wide.is_empty()
        && wide != [b'.' as u16]
        && wide != [b'.' as u16, b'.' as u16]
        && !wide
            .iter()
            .any(|unit| matches!(*unit, 0 | 0x2f | 0x5c | 0x3a))
}

fn absolute_root_path(path: &Path) -> Result<(PathBuf, u8, Vec<OsString>), EvidenceError> {
    if path.as_os_str().is_empty() {
        return Err(EvidenceError::InvalidRelativePath);
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|e| EvidenceError::io("resolve current directory", e))?
            .join(path)
    };
    let mut parts = absolute.components();
    let drive = match parts.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter)
                if letter.is_ascii_alphabetic() =>
            {
                letter.to_ascii_uppercase()
            }
            _ => return Err(EvidenceError::InvalidRelativePath),
        },
        _ => return Err(EvidenceError::InvalidRelativePath),
    };
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err(EvidenceError::InvalidRelativePath);
    }
    let mut normalized = PathBuf::from(format!("{}:\\", drive as char));
    let mut names = Vec::new();
    for part in parts {
        let Component::Normal(name) = part else {
            return Err(EvidenceError::InvalidRelativePath);
        };
        let wide: Vec<_> = name.encode_wide().collect();
        if !valid_name(&wide)
            || wide
                .last()
                .is_some_and(|end| *end == b'.' as u16 || *end == b' ' as u16)
        {
            return Err(EvidenceError::InvalidRelativePath);
        }
        normalized.push(name);
        names.push(name.to_os_string());
    }
    Ok((normalized, drive, names))
}

fn require_no_atime_absent(policy: NoAtimePolicy) -> Result<(), EvidenceError> {
    if policy == NoAtimePolicy::Required {
        Err(EvidenceError::CapabilityUnavailable(
            UnavailableCapability::NoAtime,
        ))
    } else {
        Ok(())
    }
}

fn no_atime_state(policy: NoAtimePolicy) -> NoAtimeState {
    match policy {
        NoAtimePolicy::Disabled => NoAtimeState::Disabled,
        NoAtimePolicy::BestEffort => NoAtimeState::FellBack,
        NoAtimePolicy::Required => unreachable!("required policy refused before opening"),
    }
}

fn nt_error(status: i32) -> io::Error {
    let code = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(code as i32)
}
