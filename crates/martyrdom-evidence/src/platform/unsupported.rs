use std::{ffi::OsStr, io, path::Path};

use crate::{
    CapabilitySupport, EvidenceError, NoAtimePolicy, PlatformCapabilities, SourceIdentity,
    UnavailableCapability,
};

pub(crate) const CAPABILITIES: PlatformCapabilities = PlatformCapabilities {
    platform: "unsupported",
    read_only_root_handle: CapabilitySupport::Unavailable,
    handle_relative_traversal: CapabilitySupport::Unavailable,
    handle_relative_enumeration: CapabilitySupport::Unavailable,
    no_follow_components: CapabilitySupport::Unavailable,
    positioned_reads: CapabilitySupport::Unavailable,
    root_substitution_detection: CapabilitySupport::Unavailable,
    special_file_rejection: CapabilitySupport::Unavailable,
    no_atime: CapabilitySupport::Unavailable,
    reparse_point_rejection: CapabilitySupport::Unavailable,
};

#[derive(Debug)]
pub(crate) struct DirectoryHandle;
#[derive(Debug)]
pub(crate) struct FileHandle;

pub(crate) struct OpenedRoot {
    pub path: std::path::PathBuf,
    pub handle: DirectoryHandle,
    pub metadata: crate::SourceMetadata,
}
pub(crate) struct OpenedDirectory {
    pub handle: DirectoryHandle,
    pub metadata: crate::SourceMetadata,
}
pub(crate) struct OpenedFile {
    pub handle: FileHandle,
    pub metadata: crate::SourceMetadata,
}

fn unsupported<T>() -> Result<T, EvidenceError> {
    Err(EvidenceError::CapabilityUnavailable(
        UnavailableCapability::HandleRelativeTraversal,
    ))
}

pub(crate) fn open_root(
    _path: &Path,
    _no_atime: NoAtimePolicy,
) -> Result<OpenedRoot, EvidenceError> {
    unsupported()
}

pub(crate) fn identity_at_path(_path: &Path) -> Result<SourceIdentity, EvidenceError> {
    unsupported()
}

pub(crate) fn open_directory(
    _base: &DirectoryHandle,
    _components: &[&OsStr],
    _no_atime: NoAtimePolicy,
) -> Result<OpenedDirectory, EvidenceError> {
    unsupported()
}

pub(crate) fn open_file(
    _base: &DirectoryHandle,
    _components: &[&OsStr],
    _no_atime: NoAtimePolicy,
) -> Result<OpenedFile, EvidenceError> {
    unsupported()
}

pub(crate) fn enumerate_directory(
    _directory: &DirectoryHandle,
    _options: crate::DirectoryEnumerationOptions,
) -> Result<Vec<crate::EvidenceDirectoryEntry>, EvidenceError> {
    Err(EvidenceError::CapabilityUnavailable(
        UnavailableCapability::HandleRelativeEnumeration,
    ))
}

pub(crate) fn current_file_metadata(
    _file: &FileHandle,
    _state: crate::NoAtimeState,
) -> Result<crate::SourceMetadata, EvidenceError> {
    unsupported()
}

pub(crate) fn read_at(
    _file: &FileHandle,
    _buffer: &mut [u8],
    _offset: u64,
) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "evidence backend is unavailable on this platform",
    ))
}
