//! Shared, bounded evidence-content reader for HTTP and native desktop clients.
//!
//! Keep all filesystem/image access behind this seam. Its results carry bytes
//! and metadata, never HTTP objects or handles to mutable evidence paths.

use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    path::{Path as FsPath, PathBuf},
    sync::Arc,
};

use martyrdom_evidence::{
    EvidenceError, EvidenceRoot, MAX_READ_LENGTH, NoAtimePolicy, RootOptions, platform_capabilities,
};

use crate::{
    analytics::DynAnalyticsStore,
    control::DynControlStore,
    error::{AppError, AppResult},
    image_content::TskImageContentReader,
    models::{DataSourceRecord, FileRecord},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentSlice {
    pub bytes: Vec<u8>,
    pub total: u64,
    pub offset: u64,
    pub mime_type: String,
    pub partial: bool,
}

/// Empty regular files and range-out-of-bounds have their historical distinct
/// HTTP responses. A native caller maps `Unsatisfiable` to a typed error.
#[derive(Debug)]
pub(crate) enum ContentOutcome {
    Empty { mime_type: String },
    Unsatisfiable { total: u64 },
    Data(ContentSlice),
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ContentRequest<'a> {
    pub range: Option<&'a str>,
    pub offset: Option<u64>,
    pub length: Option<u64>,
}

/// Synchronous, potentially blocking operation. The HTTP handler runs this on
/// `spawn_blocking`; desktop runs it on its coordinator worker thread.
pub(crate) fn read_content(
    analytics: DynAnalyticsStore,
    control: DynControlStore,
    image_content: Arc<TskImageContentReader>,
    data_dir: &FsPath,
    case_id: &str,
    file_id: &str,
    request: ContentRequest<'_>,
    max: u64,
    evidence_no_atime: NoAtimePolicy,
) -> AppResult<ContentOutcome> {
    let file = analytics
        .get_file(case_id, file_id)?
        .ok_or_else(|| AppError::NotFound("file".into()))?;
    if file.kind != "file" {
        return Err(AppError::BadRequest(
            "content is available only for regular files".into(),
        ));
    }
    let source = control
        .get_source(case_id, &file.data_source_id)?
        .ok_or_else(|| AppError::NotFound("data source".into()))?;
    if source.status == "detached" {
        return Err(AppError::Conflict(
            "portable source has no original evidence bytes".into(),
        ));
    }
    if file.allocation == "derived" {
        return read_derived_content(data_dir, &source, &file, request, max);
    }
    let deleted = matches!(file.allocation.as_str(), "deleted" | "unallocated");
    if deleted && source.kind != "disk-image" {
        return Err(AppError::BadRequest(
            "deleted preview requires an offline disk image".into(),
        ));
    }
    match source.kind.as_str() {
        "directory" => read_directory_content(&source, &file, request, max, evidence_no_atime),
        "disk-image" => {
            if file.allocation != "allocated" && !deleted {
                return Err(AppError::BadRequest(
                    "unsupported image file allocation".into(),
                ));
            }
            let total = file.size.ok_or_else(|| {
                AppError::BadRequest("image-backed file has no indexed size".into())
            })?;
            if total == 0 {
                return Ok(ContentOutcome::Empty {
                    mime_type: file.mime_type.clone(),
                });
            }
            let (offset, requested_length, partial) = parse_range(request, total)?;
            if offset >= total {
                return Ok(ContentOutcome::Unsatisfiable { total });
            }
            // Live BitLocker objects are served through a worker whose protocol
            // advertises and enforces a 4 MiB maximum read. Keep the public
            // content path within that boundary even when an installation raises
            // MARTYRDOM_MAX_CONTENT_BYTES for ordinary image formats.
            let length = bounded_image_read_length(
                &source.id,
                file_id,
                requested_length,
                max,
                total - offset,
            );
            let length_usize = usize::try_from(length).map_err(|_| {
                AppError::RangeNotSatisfiable("requested content range is too large".into())
            })?;
            let bytes = if deleted {
                image_content.read_deleted_preview(
                    case_id,
                    &source,
                    file_id,
                    total,
                    offset,
                    length_usize,
                )?
            } else {
                image_content.read_range(case_id, &source, file_id, total, offset, length_usize)?
            };
            content_slice(&file, total, offset, length, partial, bytes)
        }
        _ => Err(AppError::BadRequest(format!(
            "unsupported data-source kind '{}'",
            source.kind
        ))),
    }
}

fn read_directory_content(
    source: &DataSourceRecord,
    file: &FileRecord,
    request: ContentRequest<'_>,
    max: u64,
    no_atime: NoAtimePolicy,
) -> AppResult<ContentOutcome> {
    let evidence_limit = max.min(MAX_READ_LENGTH as u64);
    let max_read_len = usize::try_from(evidence_limit).map_err(|_| {
        AppError::Internal("configured evidence read limit is unsupported on this platform".into())
    })?;
    let root = EvidenceRoot::open(
        &source.canonical_path,
        RootOptions::default()
            .with_max_read_len(max_read_len)
            .with_no_atime(no_atime),
    )
    .map_err(|error| map_evidence_root_error(error, no_atime))?;
    let handle = root
        .open_file(FsPath::new(&file.path))
        .map_err(|error| map_evidence_error(error, no_atime))?;
    let total = handle.len();
    if total == 0 {
        return Ok(ContentOutcome::Empty {
            mime_type: file.mime_type.clone(),
        });
    }
    let (offset, requested_length, partial) = parse_range(request, total)?;
    if offset >= total {
        return Ok(ContentOutcome::Unsatisfiable { total });
    }
    let length = requested_length.min(evidence_limit).min(total - offset);
    let length_usize = usize::try_from(length).map_err(|_| {
        AppError::RangeNotSatisfiable("requested content range is too large".into())
    })?;
    let bytes = handle
        .read_at(offset, length_usize)
        .map_err(|error| map_evidence_error(error, no_atime))?;
    content_slice(file, total, offset, length, partial, bytes)
}

fn map_evidence_root_error(error: EvidenceError, no_atime: NoAtimePolicy) -> AppError {
    match error {
        EvidenceError::LinkRejected { .. } | EvidenceError::NotDirectory { .. } => {
            AppError::Conflict(
                "the approved evidence root was replaced or is no longer a directory".into(),
            )
        }
        EvidenceError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            AppError::Conflict(
                "the approved evidence root was replaced or is no longer available".into(),
            )
        }
        other => map_evidence_error(other, no_atime),
    }
}

fn map_evidence_error(error: EvidenceError, no_atime: NoAtimePolicy) -> AppError {
    match error {
        EvidenceError::InvalidRelativePath
        | EvidenceError::LinkRejected { .. }
        | EvidenceError::NotDirectory { .. }
        | EvidenceError::NotRegularFile { .. } => AppError::BadRequest(
            "indexed evidence path is invalid, linked, or no longer a regular file".into(),
        ),
        EvidenceError::RangeOutOfBounds { .. } => {
            AppError::RangeNotSatisfiable("requested range exceeds the opened evidence file".into())
        }
        EvidenceError::ReadTooLarge { .. } | EvidenceError::InvalidReadLimit { .. } => {
            AppError::PayloadTooLarge("requested evidence preview exceeds the secure read limit".into())
        }
        EvidenceError::RootSubstituted { .. } | EvidenceError::SourceChanged => AppError::Conflict(
            "the evidence source changed while the preview was being opened or read".into(),
        ),
        EvidenceError::CapabilityUnavailable(capability) => AppError::Unavailable(format!(
            "secure logical evidence access is unavailable on {} ({capability:?})",
            platform_capabilities().platform,
        )),
        EvidenceError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            AppError::BadRequest("indexed evidence object no longer exists".into())
        }
        EvidenceError::Io { source, .. }
            if no_atime == NoAtimePolicy::Required
                && source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            AppError::Unavailable(
                "safe content preview requires ownership, CAP_FOWNER, or a read-only/noatime evidence mount"
                    .into(),
            )
        }
        EvidenceError::Io { .. } => {
            AppError::Internal("secure evidence access failed without exposing host paths".into())
        }
        EvidenceError::InvalidEnumerationLimit { .. }
        | EvidenceError::DirectoryEntryLimitExceeded { .. }
        | EvidenceError::DirectoryEntryNameTooLong { .. }
        | EvidenceError::DirectoryNameBytesExceeded { .. }
        | EvidenceError::InvalidDirectoryEntryName => AppError::Internal(
            "unexpected directory-enumeration error during evidence preview".into(),
        ),
    }
}

fn read_derived_content(
    data_dir: &FsPath,
    source: &DataSourceRecord,
    file: &FileRecord,
    request: ContentRequest<'_>,
    max: u64,
) -> AppResult<ContentOutcome> {
    let stored = file
        .content_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| AppError::Conflict("derived file has no coordinator backing path".into()))?;
    let root = data_dir
        .join("cases")
        .join(&source.case_id)
        .join("sources")
        .join(&source.id)
        .join("derived");
    let root_metadata = std::fs::symlink_metadata(&root)?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return Err(AppError::Conflict(
            "derived content root is not a real directory".into(),
        ));
    }
    let relative = stored
        .strip_prefix(&root)
        .map_err(|_| AppError::Conflict("derived backing path escaped case storage".into()))?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return Err(AppError::Conflict(
            "derived backing path contains unsafe components".into(),
        ));
    }
    let canonical_root = root.canonicalize()?;
    let mut current = canonical_root.clone();
    for component in relative.components() {
        let std::path::Component::Normal(value) = component else {
            unreachable!("validated above")
        };
        current.push(value);
        if std::fs::symlink_metadata(&current)?
            .file_type()
            .is_symlink()
        {
            return Err(AppError::Conflict(
                "derived backing path contains a symbolic link".into(),
            ));
        }
    }
    let resolved = stored.canonicalize()?;
    if !resolved.starts_with(&canonical_root) {
        return Err(AppError::Conflict(
            "derived backing path escaped after canonicalization".into(),
        ));
    }
    let mut handle = open_evidence_file(&resolved)?;
    let metadata = handle.metadata()?;
    if !metadata.is_file() || file.size != Some(metadata.len()) {
        return Err(AppError::Conflict(
            "derived backing file changed after import".into(),
        ));
    }
    let total = metadata.len();
    if total == 0 {
        return Ok(ContentOutcome::Empty {
            mime_type: file.mime_type.clone(),
        });
    }
    let (offset, requested_length, partial) = parse_range(request, total)?;
    if offset >= total {
        return Ok(ContentOutcome::Unsatisfiable { total });
    }
    let length = requested_length.min(max).min(total - offset);
    let length_usize = usize::try_from(length).map_err(|_| {
        AppError::RangeNotSatisfiable("requested content range is too large".into())
    })?;
    handle.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0_u8; length_usize];
    handle.read_exact(&mut bytes)?;
    content_slice(file, total, offset, length, partial, bytes)
}

fn bounded_image_read_length(
    source_id: &str,
    file_id: &str,
    requested_length: u64,
    configured_max: u64,
    available: u64,
) -> u64 {
    let worker_limit = if crate::bitlocker::is_encoded_file_id(source_id, file_id) {
        crate::bitlocker::max_read_bytes()
    } else {
        u64::MAX
    };
    requested_length
        .min(configured_max)
        .min(worker_limit)
        .min(available)
}

fn content_slice(
    file: &FileRecord,
    total: u64,
    offset: u64,
    length: u64,
    partial: bool,
    bytes: Vec<u8>,
) -> AppResult<ContentOutcome> {
    if bytes.len() as u64 != length {
        return Err(AppError::Internal(
            "content reader returned an incomplete bounded range".into(),
        ));
    }
    Ok(ContentOutcome::Data(ContentSlice {
        bytes,
        total,
        offset,
        mime_type: file.mime_type.clone(),
        partial,
    }))
}

#[cfg(target_os = "linux")]
fn open_evidence_file(path: &FsPath) -> AppResult<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW);
    options.open(path).map_err(|error| {
        if error.raw_os_error() == Some(libc::EPERM) {
            AppError::Unavailable(
                "safe content preview requires ownership, CAP_FOWNER, or a read-only/noatime evidence mount"
                    .into(),
            )
        } else {
            AppError::Io(error)
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn open_evidence_file(path: &FsPath) -> AppResult<File> {
    Ok(OpenOptions::new().read(true).open(path)?)
}

fn parse_range(request: ContentRequest<'_>, total: u64) -> AppResult<(u64, u64, bool)> {
    if let Some(value) = request.range {
        let value = value.strip_prefix("bytes=").ok_or_else(|| {
            AppError::RangeNotSatisfiable("only byte ranges are supported".into())
        })?;
        if value.contains(',') {
            return Err(AppError::RangeNotSatisfiable(
                "multiple ranges are not supported".into(),
            ));
        }
        let (start, end) = value
            .split_once('-')
            .ok_or_else(|| AppError::RangeNotSatisfiable("invalid Range header".into()))?;
        if start.is_empty() {
            return Err(AppError::RangeNotSatisfiable(
                "suffix ranges are not supported".into(),
            ));
        }
        let start: u64 = start
            .parse()
            .map_err(|_| AppError::RangeNotSatisfiable("invalid range start".into()))?;
        let end = if end.is_empty() {
            total.saturating_sub(1)
        } else {
            end.parse()
                .map_err(|_| AppError::RangeNotSatisfiable("invalid range end".into()))?
        };
        if end < start {
            return Err(AppError::RangeNotSatisfiable(
                "range end precedes start".into(),
            ));
        }
        let requested_length = end
            .checked_sub(start)
            .and_then(|difference| difference.checked_add(1))
            .ok_or_else(|| AppError::RangeNotSatisfiable("range length overflow".into()))?;
        return Ok((start, requested_length, true));
    }
    let requested_length = request.length.unwrap_or(total);
    if requested_length == 0 {
        return Err(AppError::RangeNotSatisfiable(
            "range length must be greater than zero".into(),
        ));
    }
    Ok((
        request.offset.unwrap_or(0),
        requested_length,
        request.offset.is_some() || request.length.is_some(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitlocker_image_reads_are_capped_to_worker_protocol_bound() {
        let source_id = "source";
        let bitlocker_id = crate::bitlocker::encoded_file_id(source_id, "file:1:2");
        assert_eq!(
            bounded_image_read_length(
                source_id,
                &bitlocker_id,
                16 * 1024 * 1024,
                64 * 1024 * 1024,
                32 * 1024 * 1024,
            ),
            crate::bitlocker::max_read_bytes()
        );
        assert_eq!(
            bounded_image_read_length(
                source_id,
                "ordinary-image-file",
                16 * 1024 * 1024,
                64 * 1024 * 1024,
                32 * 1024 * 1024,
            ),
            16 * 1024 * 1024
        );
    }
}
