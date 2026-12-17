use std::{
    ffi::{OsStr, OsString},
    fs::{File, Metadata},
    io,
    os::fd::AsFd,
    os::unix::{
        ffi::OsStringExt,
        fs::{FileExt, MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

use rustix::fs::{self, AtFlags, Mode, OFlags};

use crate::{
    CapabilitySupport, DirectoryEntryTypeHint, DirectoryEnumerationOptions, EvidenceDirectoryEntry,
    EvidenceError, NoAtimePolicy, NoAtimeState, PlatformCapabilities, SourceGeometry,
    SourceIdentity, SourceKind, SourceMetadata,
};

#[cfg(target_os = "linux")]
const PLATFORM: &str = "linux";
#[cfg(target_os = "macos")]
const PLATFORM: &str = "macos";
#[cfg(target_os = "freebsd")]
const PLATFORM: &str = "freebsd";
#[cfg(target_os = "openbsd")]
const PLATFORM: &str = "openbsd";
#[cfg(target_os = "netbsd")]
const PLATFORM: &str = "netbsd";
#[cfg(target_os = "dragonfly")]
const PLATFORM: &str = "dragonfly";
#[cfg(target_os = "android")]
const PLATFORM: &str = "android";
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "android"
)))]
const PLATFORM: &str = "unix";

#[cfg(any(target_os = "linux", target_os = "android"))]
const NO_ATIME_SUPPORT: CapabilitySupport = CapabilitySupport::Enforced;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const NO_ATIME_SUPPORT: CapabilitySupport = CapabilitySupport::Unavailable;

pub(crate) const CAPABILITIES: PlatformCapabilities = PlatformCapabilities {
    platform: PLATFORM,
    read_only_root_handle: CapabilitySupport::Enforced,
    handle_relative_traversal: CapabilitySupport::Enforced,
    handle_relative_enumeration: CapabilitySupport::Enforced,
    no_follow_components: CapabilitySupport::Enforced,
    positioned_reads: CapabilitySupport::Enforced,
    root_substitution_detection: CapabilitySupport::Enforced,
    special_file_rejection: CapabilitySupport::Enforced,
    no_atime: NO_ATIME_SUPPORT,
    reparse_point_rejection: CapabilitySupport::Unavailable,
};

#[derive(Debug)]
pub(crate) struct DirectoryHandle(File);

#[derive(Debug)]
pub(crate) struct FileHandle(File);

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

pub(crate) fn open_root(path: &Path, no_atime: NoAtimePolicy) -> Result<OpenedRoot, EvidenceError> {
    let absolute = absolute_root_path(path)?;
    let names = absolute_components(&absolute)?;

    let slash = fs::open(
        Path::new("/"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| os_error("open filesystem root", error))?;
    let mut directory = DirectoryHandle(File::from(slash));

    if names.is_empty() {
        let (file, state) =
            open_component(&directory, OsStr::new("."), OpenKind::Directory, no_atime)?;
        let metadata = metadata_from_file(&file, SourceKind::Directory, state)?;
        return Ok(OpenedRoot {
            path: absolute,
            handle: DirectoryHandle(file),
            metadata,
        });
    }

    let last = names.len() - 1;
    let mut state = NoAtimeState::Disabled;
    for (index, name) in names.into_iter().enumerate() {
        let policy = if index == last {
            no_atime
        } else {
            NoAtimePolicy::Disabled
        };
        let (next, opened_state) = open_component(&directory, name, OpenKind::Directory, policy)?;
        directory = DirectoryHandle(next);
        state = opened_state;
    }
    let metadata = metadata_from_file(&directory.0, SourceKind::Directory, state)?;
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
    no_atime: NoAtimePolicy,
) -> Result<OpenedDirectory, EvidenceError> {
    let (directory, state) = traverse_directory(base, components, no_atime)?;
    let metadata = metadata_from_file(&directory.0, SourceKind::Directory, state)?;
    Ok(OpenedDirectory {
        handle: directory,
        metadata,
    })
}

pub(crate) fn open_file(
    base: &DirectoryHandle,
    components: &[&OsStr],
    no_atime: NoAtimePolicy,
) -> Result<OpenedFile, EvidenceError> {
    let (parents, final_name) = components.split_at(components.len() - 1);
    let parent = if parents.is_empty() {
        None
    } else {
        Some(traverse_directory(base, parents, NoAtimePolicy::Disabled)?.0)
    };
    let parent_ref = parent.as_ref().unwrap_or(base);
    let (file, state) = open_component(parent_ref, final_name[0], OpenKind::RegularFile, no_atime)?;
    let raw_metadata = file
        .metadata()
        .map_err(|error| EvidenceError::io("inspect opened evidence file", error))?;
    if !raw_metadata.file_type().is_file() {
        return Err(EvidenceError::NotRegularFile {
            path: PathBuf::from(final_name[0]),
        });
    }
    let metadata = metadata_from_metadata(&raw_metadata, SourceKind::RegularFile, state);
    Ok(OpenedFile {
        handle: FileHandle(file),
        metadata,
    })
}

pub(crate) fn read_at(file: &FileHandle, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    file.0.read_at(buffer, offset)
}

pub(crate) fn enumerate_directory(
    directory: &DirectoryHandle,
    options: DirectoryEnumerationOptions,
) -> Result<Vec<EvidenceDirectoryEntry>, EvidenceError> {
    // `Dir::read_from` opens `.` relative to the pinned handle and gives the
    // stream an independent open file description. Enumeration therefore
    // neither re-resolves the displayed pathname nor mutates the cursor on the
    // capability retained by the caller.
    let mut stream = fs::Dir::read_from(&directory.0)
        .map_err(|error| os_error("duplicate pinned directory for enumeration", error))?;
    let mut entries = Vec::new();
    let mut total_name_bytes = 0_usize;

    for result in &mut stream {
        let entry = result.map_err(|error| os_error("enumerate pinned directory", error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if bytes.is_empty() || bytes.contains(&b'/') {
            return Err(EvidenceError::InvalidDirectoryEntryName);
        }
        if bytes.len() > options.max_name_bytes {
            return Err(EvidenceError::DirectoryEntryNameTooLong {
                length: bytes.len(),
                maximum: options.max_name_bytes,
            });
        }
        if entries.len() == options.max_entries {
            return Err(EvidenceError::DirectoryEntryLimitExceeded {
                maximum: options.max_entries,
            });
        }
        total_name_bytes = total_name_bytes.checked_add(bytes.len()).ok_or(
            EvidenceError::DirectoryNameBytesExceeded {
                maximum: options.max_total_name_bytes,
            },
        )?;
        if total_name_bytes > options.max_total_name_bytes {
            return Err(EvidenceError::DirectoryNameBytesExceeded {
                maximum: options.max_total_name_bytes,
            });
        }

        let name = OsString::from_vec(bytes.to_vec());
        let type_hint = match entry.file_type() {
            fs::FileType::Directory => DirectoryEntryTypeHint::Directory,
            fs::FileType::RegularFile => DirectoryEntryTypeHint::RegularFile,
            fs::FileType::Symlink => DirectoryEntryTypeHint::Symlink,
            fs::FileType::Unknown => entry_type_hint(&directory.0, &name),
            _ => DirectoryEntryTypeHint::Other,
        };
        entries.push(EvidenceDirectoryEntry { name, type_hint });
    }

    Ok(entries)
}

fn entry_type_hint(directory: &File, name: &OsStr) -> DirectoryEntryTypeHint {
    let Ok(stat) = fs::statat(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) else {
        return DirectoryEntryTypeHint::Unknown;
    };
    let kind = fs::FileType::from_raw_mode(stat.st_mode);
    if kind.is_dir() {
        DirectoryEntryTypeHint::Directory
    } else if kind.is_file() {
        DirectoryEntryTypeHint::RegularFile
    } else if kind.is_symlink() {
        DirectoryEntryTypeHint::Symlink
    } else {
        DirectoryEntryTypeHint::Other
    }
}

fn traverse_directory(
    base: &DirectoryHandle,
    components: &[&OsStr],
    final_policy: NoAtimePolicy,
) -> Result<(DirectoryHandle, NoAtimeState), EvidenceError> {
    debug_assert!(!components.is_empty());
    let mut owned: Option<DirectoryHandle> = None;
    let last = components.len() - 1;
    let mut final_state = NoAtimeState::Disabled;
    for (index, name) in components.iter().enumerate() {
        let current = owned.as_ref().unwrap_or(base);
        let policy = if index == last {
            final_policy
        } else {
            NoAtimePolicy::Disabled
        };
        let (file, state) = open_component(current, name, OpenKind::Directory, policy)?;
        owned = Some(DirectoryHandle(file));
        final_state = state;
    }
    Ok((owned.expect("non-empty traversal"), final_state))
}

#[derive(Debug, Clone, Copy)]
enum OpenKind {
    Directory,
    RegularFile,
}

fn open_component(
    directory: &DirectoryHandle,
    name: &OsStr,
    kind: OpenKind,
    no_atime: NoAtimePolicy,
) -> Result<(File, NoAtimeState), EvidenceError> {
    if no_atime == NoAtimePolicy::Required && NO_ATIME_SUPPORT != CapabilitySupport::Enforced {
        return Err(EvidenceError::CapabilityUnavailable(
            crate::UnavailableCapability::NoAtime,
        ));
    }
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    match kind {
        OpenKind::Directory => flags |= OFlags::DIRECTORY,
        // O_NONBLOCK prevents a hostile FIFO or device from blocking before it
        // can be rejected by handle metadata.
        OpenKind::RegularFile => flags |= OFlags::NONBLOCK,
    }

    let opened = open_with_no_atime(&directory.0, name, flags, no_atime);
    match opened {
        Ok(value) => Ok(value),
        Err(error) => {
            if component_is_symlink(&directory.0, name) {
                Err(EvidenceError::LinkRejected {
                    path: PathBuf::from(name),
                })
            } else if matches!(kind, OpenKind::Directory)
                && error.kind() == io::ErrorKind::NotADirectory
            {
                Err(EvidenceError::NotDirectory {
                    path: PathBuf::from(name),
                })
            } else {
                Err(EvidenceError::io(
                    "open child without following links",
                    error,
                ))
            }
        }
    }
}

fn open_with_no_atime(
    directory: &File,
    name: &OsStr,
    flags: OFlags,
    policy: NoAtimePolicy,
) -> io::Result<(File, NoAtimeState)> {
    match policy {
        NoAtimePolicy::Disabled => {
            open_at(directory, name, flags).map(|file| (file, NoAtimeState::Disabled))
        }
        NoAtimePolicy::BestEffort => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                match open_at(directory, name, flags | OFlags::NOATIME) {
                    Ok(file) => Ok((file, NoAtimeState::Applied)),
                    Err(_) => {
                        open_at(directory, name, flags).map(|file| (file, NoAtimeState::FellBack))
                    }
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                open_at(directory, name, flags).map(|file| (file, NoAtimeState::FellBack))
            }
        }
        NoAtimePolicy::Required => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                open_at(directory, name, flags | OFlags::NOATIME)
                    .map(|file| (file, NoAtimeState::Applied))
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                unreachable!("required no-atime was rejected before opening")
            }
        }
    }
}

fn open_at(directory: &File, name: &OsStr, flags: OFlags) -> io::Result<File> {
    fs::openat(directory.as_fd(), name, flags, Mode::empty())
        .map(File::from)
        .map_err(errno_to_io)
}

fn component_is_symlink(directory: &File, name: &OsStr) -> bool {
    fs::statat(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW)
        .map(|stat| fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::Symlink)
        .unwrap_or(false)
}

pub(crate) fn current_file_metadata(
    file: &FileHandle,
    no_atime: NoAtimeState,
) -> Result<SourceMetadata, EvidenceError> {
    metadata_from_file(&file.0, SourceKind::RegularFile, no_atime)
}

fn metadata_from_file(
    file: &File,
    expected: SourceKind,
    no_atime: NoAtimeState,
) -> Result<SourceMetadata, EvidenceError> {
    let metadata = file
        .metadata()
        .map_err(|error| EvidenceError::io("inspect opened evidence handle", error))?;
    let valid = match expected {
        SourceKind::Directory => metadata.file_type().is_dir(),
        SourceKind::RegularFile => metadata.file_type().is_file(),
    };
    if !valid {
        return Err(match expected {
            SourceKind::Directory => EvidenceError::NotDirectory {
                path: PathBuf::from("<opened handle>"),
            },
            SourceKind::RegularFile => EvidenceError::NotRegularFile {
                path: PathBuf::from("<opened handle>"),
            },
        });
    }
    Ok(metadata_from_metadata(&metadata, expected, no_atime))
}

fn metadata_from_metadata(
    metadata: &Metadata,
    kind: SourceKind,
    no_atime: NoAtimeState,
) -> SourceMetadata {
    SourceMetadata {
        identity: SourceIdentity {
            scheme: "unix-device-inode".to_owned(),
            volume: metadata.dev().to_string(),
            object: metadata.ino().to_string(),
        },
        geometry: SourceGeometry {
            logical_size: metadata.len(),
            allocated_size: metadata.blocks().checked_mul(512),
            io_block_size: Some(metadata.blksize()),
        },
        kind,
        no_atime,
    }
}

fn absolute_root_path(path: &Path) -> Result<PathBuf, EvidenceError> {
    if path.as_os_str().is_empty() {
        return Err(EvidenceError::InvalidRelativePath);
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|error| EvidenceError::io("resolve current directory", error))?
            .join(path)
    };
    // The path is deliberately not canonicalized: canonicalization follows
    // links. Only a clean root plus normal components is accepted.
    absolute_components(&absolute)?;
    Ok(absolute)
}

fn absolute_components(path: &Path) -> Result<Vec<&OsStr>, EvidenceError> {
    let mut saw_root = false;
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir if !saw_root && names.is_empty() => saw_root = true,
            Component::Normal(name) if saw_root && !name.is_empty() => names.push(name),
            _ => return Err(EvidenceError::InvalidRelativePath),
        }
    }
    if !saw_root {
        return Err(EvidenceError::InvalidRelativePath);
    }
    Ok(names)
}

fn os_error(context: &'static str, error: rustix::io::Errno) -> EvidenceError {
    EvidenceError::io(context, errno_to_io(error))
}

fn errno_to_io(error: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}
