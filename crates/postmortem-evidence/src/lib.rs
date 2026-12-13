//! Read-only, capability-based access to hostile evidence trees.
//!
//! An [`EvidenceRoot`] pins an already-open directory and all child traversal is
//! relative to that handle. Paths are treated only as untrusted sequences of
//! single component names: absolute paths, `.` and `..` are rejected, and every
//! component is opened without following symbolic links. The original root
//! pathname is re-opened before each traversal so replacement of that pathname
//! is reported instead of silently switching sources.
//!
//! The Windows backend uses native handle-relative opens and rejects reparse
//! points; it has not yet been compiled or exercised on a Windows host. Its
//! claims are implementation-level, not Windows-runtime verification. Call
//! [`platform_capabilities`] before offering logical-source access in a UI.

mod platform;

use std::{
    ffi::{OsStr, OsString},
    io,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum allocation/read performed by one [`EvidenceFile::read_at`].
pub const DEFAULT_MAX_READ_LENGTH: usize = 1024 * 1024;
/// Absolute configuration ceiling for a single read (16 MiB).
pub const MAX_READ_LENGTH: usize = 16 * 1024 * 1024;
/// Default maximum number of names returned by one directory enumeration.
pub const DEFAULT_MAX_DIRECTORY_ENTRIES: usize = 100_000;
/// Hard ceiling for names returned by one directory enumeration.
pub const MAX_DIRECTORY_ENTRIES: usize = 1_000_000;
/// Default maximum byte length of one untrusted directory-entry name.
pub const DEFAULT_MAX_DIRECTORY_ENTRY_NAME_BYTES: usize = 4 * 1024;
/// Hard ceiling for one untrusted directory-entry name.
pub const MAX_DIRECTORY_ENTRY_NAME_BYTES: usize = 1024 * 1024;
/// Default aggregate byte budget for names returned by one enumeration.
pub const DEFAULT_MAX_DIRECTORY_NAME_BYTES: usize = 16 * 1024 * 1024;
/// Hard aggregate byte budget for names returned by one enumeration.
pub const MAX_DIRECTORY_NAME_BYTES: usize = 64 * 1024 * 1024;

/// Whether a platform security property is actually enforced by this backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySupport {
    /// The backend implements and enforces the property.
    Enforced,
    /// The platform has a partial primitive, but this backend does not claim a
    /// complete security boundary from it.
    Partial,
    /// The backend refuses the operation rather than use a pathname fallback.
    Unavailable,
}

/// Platform behavior that callers should expose in diagnostics and policy UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PlatformCapabilities {
    pub platform: &'static str,
    pub read_only_root_handle: CapabilitySupport,
    pub handle_relative_traversal: CapabilitySupport,
    pub handle_relative_enumeration: CapabilitySupport,
    pub no_follow_components: CapabilitySupport,
    pub positioned_reads: CapabilitySupport,
    pub root_substitution_detection: CapabilitySupport,
    pub special_file_rejection: CapabilitySupport,
    pub no_atime: CapabilitySupport,
    pub reparse_point_rejection: CapabilitySupport,
}

/// Returns an explicit, compile-time report for the selected backend.
#[must_use]
pub const fn platform_capabilities() -> PlatformCapabilities {
    platform::CAPABILITIES
}

/// Linux `O_NOATIME` policy for root and regular-file handles.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoAtimePolicy {
    /// Do not request no-atime behavior.
    #[default]
    Disabled,
    /// Request no-atime behavior and fall back to a read-only handle when the
    /// filesystem or caller permissions do not allow it.
    BestEffort,
    /// Refuse the open unless no-atime behavior is guaranteed.
    Required,
}

/// Actual no-atime behavior of one open handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoAtimeState {
    Disabled,
    Applied,
    /// `BestEffort` was requested but the platform/filesystem/permissions did
    /// not permit it.
    FellBack,
}

/// Configuration shared by a root and every descendant capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootOptions {
    pub max_read_len: usize,
    pub no_atime: NoAtimePolicy,
}

impl Default for RootOptions {
    fn default() -> Self {
        Self {
            max_read_len: DEFAULT_MAX_READ_LENGTH,
            no_atime: NoAtimePolicy::Disabled,
        }
    }
}

impl RootOptions {
    #[must_use]
    pub const fn with_max_read_len(mut self, max_read_len: usize) -> Self {
        self.max_read_len = max_read_len;
        self
    }

    #[must_use]
    pub const fn with_no_atime(mut self, no_atime: NoAtimePolicy) -> Self {
        self.no_atime = no_atime;
        self
    }
}

/// Stable identity captured from an open operating-system handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceIdentity {
    /// Identity namespace, such as `unix-device-inode`.
    pub scheme: String,
    /// Filesystem/volume identifier rendered without lossy narrowing.
    pub volume: String,
    /// File identifier within that filesystem/volume.
    pub object: String,
}

/// Geometry captured from the same open handle as [`SourceIdentity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceGeometry {
    /// Logical byte length. Directories conventionally report their stat size.
    pub logical_size: u64,
    /// Allocated bytes when the platform exposes that value.
    pub allocated_size: Option<u64>,
    /// Preferred filesystem I/O block size when available.
    pub io_block_size: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Directory,
    RegularFile,
}

/// A best-effort, explicitly untrusted type hint observed during enumeration.
///
/// Callers must not authorize access from this value. Open the returned name
/// with [`EvidenceDirectory::open_dir`] or [`EvidenceDirectory::open_file`]
/// and use handle-derived metadata instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryEntryTypeHint {
    Directory,
    RegularFile,
    Symlink,
    Other,
    Unknown,
}

/// One untrusted child name returned from a pinned directory handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceDirectoryEntry {
    name: OsString,
    type_hint: DirectoryEntryTypeHint,
}

impl EvidenceDirectoryEntry {
    #[must_use]
    pub fn name(&self) -> &OsStr {
        &self.name
    }

    #[must_use]
    pub const fn type_hint(&self) -> DirectoryEntryTypeHint {
        self.type_hint
    }
}

/// Allocation and traversal bounds for one directory enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryEnumerationOptions {
    pub max_entries: usize,
    pub max_name_bytes: usize,
    pub max_total_name_bytes: usize,
}

impl Default for DirectoryEnumerationOptions {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_DIRECTORY_ENTRIES,
            max_name_bytes: DEFAULT_MAX_DIRECTORY_ENTRY_NAME_BYTES,
            max_total_name_bytes: DEFAULT_MAX_DIRECTORY_NAME_BYTES,
        }
    }
}

impl DirectoryEnumerationOptions {
    #[must_use]
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    #[must_use]
    pub const fn with_max_name_bytes(mut self, max_name_bytes: usize) -> Self {
        self.max_name_bytes = max_name_bytes;
        self
    }

    #[must_use]
    pub const fn with_max_total_name_bytes(mut self, max_total_name_bytes: usize) -> Self {
        self.max_total_name_bytes = max_total_name_bytes;
        self
    }
}

/// Metadata derived only after opening and validating a handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMetadata {
    pub identity: SourceIdentity,
    pub geometry: SourceGeometry,
    pub kind: SourceKind,
    pub no_atime: NoAtimeState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableCapability {
    ReadOnlyRootHandle,
    HandleRelativeTraversal,
    HandleRelativeEnumeration,
    NoAtime,
}

/// Fail-closed evidence boundary errors.
#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("evidence path must contain only non-empty normal child components")]
    InvalidRelativePath,
    #[error("configured read limit {requested} is outside 1..={maximum}")]
    InvalidReadLimit { requested: usize, maximum: usize },
    #[error("configured directory enumeration {field} {requested} is outside 1..={maximum}")]
    InvalidEnumerationLimit {
        field: &'static str,
        requested: usize,
        maximum: usize,
    },
    #[error("directory contains more than the configured {maximum} entries")]
    DirectoryEntryLimitExceeded { maximum: usize },
    #[error("directory entry name length {length} exceeds configured limit {maximum}")]
    DirectoryEntryNameTooLong { length: usize, maximum: usize },
    #[error("directory entry names exceed configured aggregate byte limit {maximum}")]
    DirectoryNameBytesExceeded { maximum: usize },
    #[error("operating system returned an invalid directory entry name")]
    InvalidDirectoryEntryName,
    #[error("requested range offset={offset} length={length} exceeds source length {source_length}")]
    RangeOutOfBounds {
        offset: u64,
        length: usize,
        source_length: u64,
    },
    #[error("requested read length {requested} exceeds configured limit {maximum}")]
    ReadTooLarge { requested: usize, maximum: usize },
    #[error("the approved evidence root pathname no longer identifies the pinned root handle")]
    RootSubstituted {
        expected: SourceIdentity,
        observed: Option<SourceIdentity>,
    },
    #[error("encountered a symbolic link or reparse point while opening {path}")]
    LinkRejected { path: PathBuf },
    #[error("expected a directory at {path}")]
    NotDirectory { path: PathBuf },
    #[error("expected a regular file at {path}")]
    NotRegularFile { path: PathBuf },
    #[error("platform capability is unavailable: {0:?}")]
    CapabilityUnavailable(UnavailableCapability),
    #[error("source changed or became unreadable during a positioned read")]
    SourceChanged,
    #[error("operating-system evidence access failed for {context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },
}

impl EvidenceError {
    fn io(context: &'static str, source: io::Error) -> Self {
        Self::Io { context, source }
    }
}

#[derive(Debug)]
struct RootAnchor {
    path: PathBuf,
    identity: SourceIdentity,
    options: RootOptions,
}

/// An approved and pinned evidence root.
///
/// This value owns an OS directory handle. It never re-derives child access by
/// joining its root pathname with a caller-supplied relative path.
#[derive(Debug)]
pub struct EvidenceRoot {
    anchor: Arc<RootAnchor>,
    directory: platform::DirectoryHandle,
    metadata: SourceMetadata,
}

impl EvidenceRoot {
    /// Opens a root read-only and rejects a symlink/reparse point in any root
    /// pathname component. Unsupported backends fail closed.
    pub fn open(path: impl AsRef<Path>, options: RootOptions) -> Result<Self, EvidenceError> {
        validate_options(options)?;
        let opened = platform::open_root(path.as_ref(), options.no_atime)?;
        if opened.metadata.kind != SourceKind::Directory {
            return Err(EvidenceError::NotDirectory {
                path: opened.path,
            });
        }
        let anchor = Arc::new(RootAnchor {
            path: opened.path,
            identity: opened.metadata.identity.clone(),
            options,
        });
        Ok(Self {
            anchor,
            directory: opened.handle,
            metadata: opened.metadata,
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.anchor.path
    }

    #[must_use]
    pub fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    #[must_use]
    pub const fn capabilities(&self) -> PlatformCapabilities {
        platform_capabilities()
    }

    /// Re-opens the approved pathname without following links and compares its
    /// handle identity to the pinned root.
    pub fn verify_root(&self) -> Result<(), EvidenceError> {
        verify_anchor(&self.anchor)
    }

    /// Opens a descendant directory capability component by component.
    pub fn open_dir(&self, relative: impl AsRef<Path>) -> Result<EvidenceDirectory, EvidenceError> {
        verify_anchor(&self.anchor)?;
        open_directory_from(&self.anchor, &self.directory, relative.as_ref())
    }

    /// Opens a descendant regular file component by component.
    pub fn open_file(&self, relative: impl AsRef<Path>) -> Result<EvidenceFile, EvidenceError> {
        verify_anchor(&self.anchor)?;
        open_file_from(&self.anchor, &self.directory, relative.as_ref())
    }

    /// Enumerates immediate child names from the pinned root handle.
    pub fn entries(
        &self,
        options: DirectoryEnumerationOptions,
    ) -> Result<Vec<EvidenceDirectoryEntry>, EvidenceError> {
        verify_anchor(&self.anchor)?;
        enumerate_directory(&self.directory, options)
    }
}

/// A pinned descendant directory. Keeping this value across a directory rename
/// or replacement keeps traversal attached to the original directory object.
#[derive(Debug)]
pub struct EvidenceDirectory {
    anchor: Arc<RootAnchor>,
    directory: platform::DirectoryHandle,
    metadata: SourceMetadata,
}

impl EvidenceDirectory {
    #[must_use]
    pub fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    pub fn open_dir(&self, relative: impl AsRef<Path>) -> Result<Self, EvidenceError> {
        verify_anchor(&self.anchor)?;
        open_directory_from(&self.anchor, &self.directory, relative.as_ref())
    }

    pub fn open_file(&self, relative: impl AsRef<Path>) -> Result<EvidenceFile, EvidenceError> {
        verify_anchor(&self.anchor)?;
        open_file_from(&self.anchor, &self.directory, relative.as_ref())
    }

    /// Enumerates immediate child names from this pinned directory handle.
    /// The names and type hints remain untrusted until opened as capabilities.
    pub fn entries(
        &self,
        options: DirectoryEnumerationOptions,
    ) -> Result<Vec<EvidenceDirectoryEntry>, EvidenceError> {
        verify_anchor(&self.anchor)?;
        enumerate_directory(&self.directory, options)
    }
}

/// A read-only regular-file capability with immutable open-time geometry.
#[derive(Debug)]
pub struct EvidenceFile {
    file: platform::FileHandle,
    metadata: SourceMetadata,
    max_read_len: usize,
}

impl EvidenceFile {
    #[must_use]
    pub fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    #[must_use]
    pub fn len(&self) -> u64 {
        self.metadata.geometry.logical_size
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Rechecks regular-file identity and logical length through the existing
    /// open handle, without resolving its original pathname again.
    ///
    /// This is a point-in-time geometry check, not a content snapshot: same-size
    /// writes and resize-then-restore mutations between checks are undetected.
    /// Allocation changes alone do not invalidate the logical geometry.
    pub fn verify_geometry(&self) -> Result<(), EvidenceError> {
        let current = platform::current_file_metadata(&self.file, self.metadata.no_atime)?;
        if current.kind != SourceKind::RegularFile
            || current.identity != self.metadata.identity
            || current.geometry.logical_size != self.len()
        {
            return Err(EvidenceError::SourceChanged);
        }
        Ok(())
    }

    /// Reads exactly `length` bytes at `offset` without changing shared cursor
    /// state. The request must fit both the configured allocation ceiling and
    /// the immutable open-time source length.
    pub fn read_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, EvidenceError> {
        if length > self.max_read_len {
            return Err(EvidenceError::ReadTooLarge {
                requested: length,
                maximum: self.max_read_len,
            });
        }
        let length_u64 = u64::try_from(length).map_err(|_| EvidenceError::RangeOutOfBounds {
            offset,
            length,
            source_length: self.len(),
        })?;
        let end = offset
            .checked_add(length_u64)
            .ok_or(EvidenceError::RangeOutOfBounds {
                offset,
                length,
                source_length: self.len(),
            })?;
        if end > self.len() {
            return Err(EvidenceError::RangeOutOfBounds {
                offset,
                length,
                source_length: self.len(),
            });
        }
        let mut bytes = vec![0_u8; length];
        let mut filled = 0_usize;
        while filled < bytes.len() {
            let position = offset
                .checked_add(filled as u64)
                .ok_or(EvidenceError::SourceChanged)?;
            let count = platform::read_at(&self.file, &mut bytes[filled..], position)
                .map_err(|error| EvidenceError::io("positioned read", error))?;
            if count == 0 {
                return Err(EvidenceError::SourceChanged);
            }
            filled += count;
        }
        Ok(bytes)
    }
}

fn validate_options(options: RootOptions) -> Result<(), EvidenceError> {
    if options.max_read_len == 0 || options.max_read_len > MAX_READ_LENGTH {
        return Err(EvidenceError::InvalidReadLimit {
            requested: options.max_read_len,
            maximum: MAX_READ_LENGTH,
        });
    }
    Ok(())
}

fn enumerate_directory(
    directory: &platform::DirectoryHandle,
    options: DirectoryEnumerationOptions,
) -> Result<Vec<EvidenceDirectoryEntry>, EvidenceError> {
    validate_enumeration_limit("max_entries", options.max_entries, MAX_DIRECTORY_ENTRIES)?;
    validate_enumeration_limit(
        "max_name_bytes",
        options.max_name_bytes,
        MAX_DIRECTORY_ENTRY_NAME_BYTES,
    )?;
    validate_enumeration_limit(
        "max_total_name_bytes",
        options.max_total_name_bytes,
        MAX_DIRECTORY_NAME_BYTES,
    )?;
    platform::enumerate_directory(directory, options)
}

fn validate_enumeration_limit(
    field: &'static str,
    requested: usize,
    maximum: usize,
) -> Result<(), EvidenceError> {
    if requested == 0 || requested > maximum {
        return Err(EvidenceError::InvalidEnumerationLimit {
            field,
            requested,
            maximum,
        });
    }
    Ok(())
}

fn verify_anchor(anchor: &RootAnchor) -> Result<(), EvidenceError> {
    match platform::identity_at_path(&anchor.path) {
        Ok(observed) if observed == anchor.identity => Ok(()),
        Ok(observed) => Err(EvidenceError::RootSubstituted {
            expected: anchor.identity.clone(),
            observed: Some(observed),
        }),
        Err(_) => Err(EvidenceError::RootSubstituted {
            expected: anchor.identity.clone(),
            observed: None,
        }),
    }
}

fn open_directory_from(
    anchor: &Arc<RootAnchor>,
    directory: &platform::DirectoryHandle,
    relative: &Path,
) -> Result<EvidenceDirectory, EvidenceError> {
    let components = validated_components(relative)?;
    let opened = platform::open_directory(directory, &components, anchor.options.no_atime)?;
    Ok(EvidenceDirectory {
        anchor: Arc::clone(anchor),
        directory: opened.handle,
        metadata: opened.metadata,
    })
}

fn open_file_from(
    anchor: &RootAnchor,
    directory: &platform::DirectoryHandle,
    relative: &Path,
) -> Result<EvidenceFile, EvidenceError> {
    let components = validated_components(relative)?;
    let opened = platform::open_file(directory, &components, anchor.options.no_atime)?;
    Ok(EvidenceFile {
        file: opened.handle,
        metadata: opened.metadata,
        max_read_len: anchor.options.max_read_len,
    })
}

fn validated_components(path: &Path) -> Result<Vec<&OsStr>, EvidenceError> {
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(name) if !name.is_empty() => names.push(name),
            _ => return Err(EvidenceError::InvalidRelativePath),
        }
    }
    if names.is_empty() {
        return Err(EvidenceError::InvalidRelativePath);
    }
    Ok(names)
}
