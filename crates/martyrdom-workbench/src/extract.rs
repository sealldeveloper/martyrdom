//! Worker-only export. Evidence paths are never interpreted as host paths.
use crate::error::{WorkbenchError, WorkbenchErrorKind};
use martyrdom_api::{
    AppError, ContentSlice, NativeCore,
    models::{FileHierarchyQuery, FileRecord, Page},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::Write,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

type Result<T> = std::result::Result<T, String>;
type TypedResult<T> = std::result::Result<T, WorkbenchError>;

fn canceled_error() -> WorkbenchError {
    WorkbenchError::new(WorkbenchErrorKind::Canceled, "Extraction canceled")
}

fn map_app_error(prefix: &str, err: AppError) -> WorkbenchError {
    let mut typed = WorkbenchError::from(err);
    typed.message = format!("{prefix}: {}", typed.message);
    typed
}

fn map_io_error(prefix: &str, err: std::io::Error) -> WorkbenchError {
    let mut typed = WorkbenchError::from(err);
    typed.message = format!("{prefix}: {}", typed.message);
    typed
}

#[derive(Default, Debug)]
pub struct Progress {
    bytes: AtomicU64,
    files: AtomicU64,
    folders: AtomicU64,
}

impl Progress {
    pub fn counts(&self) -> (u64, u64, u64) {
        (
            self.bytes.load(Ordering::Relaxed),
            self.files.load(Ordering::Relaxed),
            self.folders.load(Ordering::Relaxed),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractReport {
    pub bytes: u64,
    pub files: u64,
    pub folders: u64,
}

pub fn run(
    core: &NativeCore,
    entry: &FileRecord,
    destination: &Path,
    max_content_bytes: u64,
    progress: &Progress,
) -> Result<String> {
    run_with_hooks(
        core,
        entry,
        destination,
        max_content_bytes,
        progress,
        None,
        None,
    )?;
    Ok(format!(
        "Extracted to {}",
        destination.join(&entry.name).display()
    ))
}

pub fn run_with_hooks(
    core: &NativeCore,
    entry: &FileRecord,
    destination: &Path,
    max_content_bytes: u64,
    progress: &Progress,
    canceled: Option<&dyn Fn() -> bool>,
    on_progress: Option<&dyn Fn(u64, u64, u64)>,
) -> Result<ExtractReport> {
    run_with_hooks_typed(
        core,
        entry,
        destination,
        max_content_bytes,
        progress,
        canceled,
        on_progress,
    )
    .map_err(|e| e.to_string())
}

pub fn run_with_hooks_typed(
    core: &NativeCore,
    entry: &FileRecord,
    destination: &Path,
    max_content_bytes: u64,
    progress: &Progress,
    canceled: Option<&dyn Fn() -> bool>,
    on_progress: Option<&dyn Fn(u64, u64, u64)>,
) -> TypedResult<ExtractReport> {
    if canceled.is_some_and(|check| check()) {
        return Err(canceled_error());
    }
    let sources = core
        .list_sources(&entry.case_id)
        .map_err(|e| map_app_error("Cannot verify source", e))?;
    if !sources.iter().any(|s| {
        s.case_id == entry.case_id && s.id == entry.data_source_id && s.kind == "disk-image"
    }) {
        return Err(WorkbenchError::unavailable(
            "Extraction requires a disk image source",
        ));
    }
    export(
        entry,
        destination,
        max_content_bytes,
        progress,
        canceled,
        on_progress,
        |child| core.is_image_slack(child).map_err(WorkbenchError::from),
        |parent, cursor| {
            core.file_children(
                &entry.case_id,
                &entry.data_source_id,
                parent,
                FileHierarchyQuery {
                    cursor,
                    limit: Some(256),
                    ..Default::default()
                },
            )
            .map_err(|e| map_app_error("Cannot list directory", e))
        },
        |id, offset, length| {
            core.read_file_range(&entry.case_id, id, offset, length)
                .map_err(|e| map_app_error("Cannot read evidence", e))
        },
    )
}

pub fn lookup_and_extract(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    destination: &Path,
    max_content_bytes: u64,
    canceled: Option<&dyn Fn() -> bool>,
    on_progress: Option<&dyn Fn(u64, u64, u64)>,
) -> Result<ExtractReport> {
    lookup_and_extract_typed(
        core,
        case_id,
        file_id,
        destination,
        max_content_bytes,
        canceled,
        on_progress,
    )
    .map_err(|e| e.to_string())
}

pub fn lookup_and_extract_typed(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    destination: &Path,
    max_content_bytes: u64,
    canceled: Option<&dyn Fn() -> bool>,
    on_progress: Option<&dyn Fn(u64, u64, u64)>,
) -> TypedResult<ExtractReport> {
    let entry = lookup_file(core, case_id, file_id, canceled)?;
    let progress = Progress::default();
    run_with_hooks_typed(
        core,
        &entry,
        destination,
        max_content_bytes,
        &progress,
        canceled,
        on_progress,
    )
}

fn lookup_file(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    canceled: Option<&dyn Fn() -> bool>,
) -> TypedResult<FileRecord> {
    if canceled.is_some_and(|check| check()) {
        return Err(canceled_error());
    }
    if file_id.is_empty() {
        return Err(WorkbenchError::invalid_arg("File ID is required"));
    }
    core.get_file(case_id, file_id).map_err(|e| match e {
        AppError::NotFound(ref what) if what == "file" => {
            WorkbenchError::not_found(format!("File not found: {file_id}"))
        }
        other => map_app_error("Cannot look up file", other),
    })
}

fn safe_name(name: &str) -> bool {
    // Reject Windows devices and stream names even on Unix; never silently
    // rewrite a name and risk merging distinct entries.
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n));
    !device
        && !name.is_empty()
        && !name.ends_with(['.', ' '])
        && !name
            .chars()
            .any(|c| c.is_control() || r#"/\:<>"|?*"#.contains(c))
}

fn check_dir_entry(path: &Path) -> TypedResult<()> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| map_io_error(&format!("Cannot inspect {}", path.display()), e))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(WorkbenchError::invalid_arg(
                "Cannot extract through a reparse point",
            ));
        }
    }
    if !meta.is_dir() {
        return Err(WorkbenchError::invalid_arg(format!(
            "Not a plain directory: {}",
            path.display()
        )));
    }
    Ok(())
}

// The chosen directory must be trusted against concurrent replacement. Check
// each component once for the destination root, and verify each directory
// before extracting its children.
fn check_parent(path: &Path) -> TypedResult<()> {
    if path.as_os_str().is_empty() {
        return Err(WorkbenchError::invalid_arg(
            "Choose an existing destination directory",
        ));
    }
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part);
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        if part == Component::ParentDir {
            return Err(WorkbenchError::invalid_arg("Invalid destination path"));
        }
        check_dir_entry(&current)?;
    }
    Ok(())
}

#[derive(Default)]
struct Output {
    // Roll back only successful exclusive creates, never remove_dir_all.
    created: Vec<(PathBuf, bool)>,
    pending: Vec<(String, PathBuf)>,
    seen: HashSet<String>,
}

impl Output {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        parent: &Path,
        entry: &FileRecord,
        cap: u64,
        progress: &Progress,
        sync_file: bool,
        canceled: Option<&dyn Fn() -> bool>,
        on_progress: Option<&dyn Fn(u64, u64, u64)>,
        read: &mut impl FnMut(&str, u64, u64) -> TypedResult<ContentSlice>,
    ) -> TypedResult<()> {
        if canceled.is_some_and(|check| check()) {
            return Err(canceled_error());
        }
        let export_name = sanitize_export_name(&entry.name).ok_or_else(|| {
            WorkbenchError::invalid_arg(format!("Unsafe extraction name: {:?}", entry.name))
        })?;
        if entry.id.is_empty() || !self.seen.insert(entry.id.clone()) {
            return Err(WorkbenchError::conflict(
                "Invalid or repeated hierarchy entry",
            ));
        }
        let path = parent.join(&export_name);
        let create_error = |e: std::io::Error| {
            map_io_error(
                &format!("Cannot create {} (no overwrite)", path.display()),
                e,
            )
        };
        match entry.kind.as_str() {
            "directory" => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(&path).map_err(create_error)?;
                self.created.push((path.clone(), true));
                self.pending.push((entry.id.clone(), path));
                progress.folders.fetch_add(1, Ordering::Relaxed);
                if let Some(report) = on_progress {
                    let (bytes, files, folders) = progress.counts();
                    report(bytes, files, folders);
                }
            }
            "file" => {
                let size = entry
                    .size
                    .ok_or_else(|| WorkbenchError::bad_request("Cannot extract a file of unknown size"))?;
                if cap == 0 {
                    return Err(WorkbenchError::unavailable("Content reads are disabled"));
                }
                let mut options = File::options();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut out = options.open(&path).map_err(create_error)?;
                self.created.push((path.clone(), false));
                let mut offset = 0;
                let mut mime = None;
                // Probe indexed empty files too. Each range is independently leased.
                loop {
                    if canceled.is_some_and(|check| check()) {
                        return Err(canceled_error());
                    }
                    let length = (size - offset).max(1).min(cap).min(4 * 1024 * 1024);
                    let part = read(&entry.id, offset, length)?;
                    if part.offset != offset
                        || part.total != size
                        || part.bytes.len() as u64 != length.min(size - offset)
                        || mime.as_ref().is_some_and(|m| m != &part.mime_type)
                    {
                        return Err(WorkbenchError::conflict(format!(
                            "Incomplete or changed evidence: {}",
                            entry.name
                        )));
                    }
                    mime = Some(part.mime_type);
                    out.write_all(&part.bytes)
                        .map_err(|e| map_io_error(&format!("Cannot write {}", path.display()), e))?;
                    offset += part.bytes.len() as u64;
                    progress
                        .bytes
                        .fetch_add(part.bytes.len() as u64, Ordering::Relaxed);
                    if let Some(report) = on_progress {
                        let (bytes, files, folders) = progress.counts();
                        report(bytes, files, folders);
                    }
                    if offset == size {
                        break;
                    }
                }
                if sync_file {
                    out.sync_all()
                        .map_err(|e| map_io_error(&format!("Cannot finish {}", path.display()), e))?;
                } else {
                    out.flush()
                        .map_err(|e| map_io_error(&format!("Cannot finish {}", path.display()), e))?;
                }
                progress.files.fetch_add(1, Ordering::Relaxed);
                if let Some(report) = on_progress {
                    let (bytes, files, folders) = progress.counts();
                    report(bytes, files, folders);
                }
            }
            _ => {
                return Err(WorkbenchError::bad_request(format!(
                    "Cannot extract links or special entries: {}",
                    entry.name
                )));
            }
        }
        Ok(())
    }

    fn rollback(&mut self) -> TypedResult<()> {
        let mut first = None;
        while let Some((path, directory)) = self.created.pop() {
            let result = check_parent(path.parent().unwrap()).and_then(|_| {
                let removed = if directory {
                    fs::remove_dir(&path)
                } else {
                    fs::remove_file(&path)
                };
                removed.map_err(|e| map_io_error(&format!("Cannot remove {}", path.display()), e))
            });
            if let Err(e) = result {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }
}

#[allow(clippy::too_many_arguments)]
fn export(
    entry: &FileRecord,
    destination: &Path,
    cap: u64,
    progress: &Progress,
    canceled: Option<&dyn Fn() -> bool>,
    on_progress: Option<&dyn Fn(u64, u64, u64)>,
    is_slack: impl Fn(&FileRecord) -> TypedResult<bool>,
    mut children: impl FnMut(&str, Option<String>) -> TypedResult<Page<FileRecord>>,
    mut read: impl FnMut(&str, u64, u64) -> TypedResult<ContentSlice>,
) -> TypedResult<ExtractReport> {
    let mut output = Output::default();
    let result = (|| -> TypedResult<()> {
        if canceled.is_some_and(|check| check()) {
            return Err(canceled_error());
        }
        check_parent(destination)?;
        let single_file = entry.kind == "file";
        output.add(
            destination,
            entry,
            cap,
            progress,
            single_file,
            canceled,
            on_progress,
            &mut read,
        )?;
        while let Some((id, path)) = output.pending.pop() {
            let mut cursor = None;
            let mut total = None;
            let mut count = 0;
            let mut cursors = HashSet::new();
            loop {
                if canceled.is_some_and(|check| check()) {
                    return Err(canceled_error());
                }
                let page = children(&id, cursor)?;
                check_dir_entry(&path)?;
                count += page.items.len() as u64;
                if *total.get_or_insert(page.total) != page.total
                    || count > page.total
                    || (count < page.total) != page.next_cursor.is_some()
                    || (page.items.is_empty() && page.total != 0)
                {
                    return Err(WorkbenchError::conflict(
                        "Incomplete or changed directory listing",
                    ));
                }
                for child in page.items {
                    if canceled.is_some_and(|check| check()) {
                        return Err(canceled_error());
                    }
                    if child.case_id != entry.case_id
                        || child.data_source_id != entry.data_source_id
                        || child.parent_id.as_deref() != Some(id.as_str())
                    {
                        return Err(WorkbenchError::conflict(
                            "Unexpected entry in directory listing",
                        ));
                    }
                    if !is_slack(&child)? {
                        output.add(
                            &path,
                            &child,
                            cap,
                            progress,
                            false,
                            canceled,
                            on_progress,
                            &mut read,
                        )?;
                    }
                }
                let Some(next) = page.next_cursor else {
                    break;
                };
                if next.is_empty() || !cursors.insert(next.clone()) {
                    return Err(WorkbenchError::conflict("Invalid directory cursor"));
                }
                cursor = Some(next);
            }
        }
        Ok(())
    })();
    if let Err(mut e) = result {
        return match output.rollback() {
            Ok(()) => Err(e),
            Err(cleanup) => {
                e.message = format!("{}; cleanup incomplete: {cleanup}", e.message);
                Err(e)
            }
        };
    }
    let (bytes, files, folders) = progress.counts();
    Ok(ExtractReport {
        bytes,
        files,
        folders,
    })
}

fn sanitize_export_name(raw: &str) -> Option<String> {
    if safe_name(raw) {
        return Some(raw.to_owned());
    }
    // Never allow empty names, dot-traversal, path separators, or NUL bytes.
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.contains(['/', '\\', '\0'])
    {
        return None;
    }
    // Escape NTFS Alternate Data Stream colons (e.g. `flag.zip:lookbehind` -> `flag.zip_ADS_lookbehind`)
    // and replace Windows-forbidden characters with `_`.
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        if ch == ':' {
            out.push_str("_ADS_");
        } else if ch.is_control() || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*') {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    while out.ends_with(['.', ' ']) {
        out.pop();
    }
    if out.is_empty() || out == "." || out == ".." {
        return None;
    }
    let stem = out.split('.').next().unwrap_or(&out);
    if is_reserved_dos_name(stem) {
        out.insert(0, '_');
    }
    safe_name(&out).then_some(out)
}

fn is_reserved_dos_name(stem: &str) -> bool {
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn record(name: &str, kind: &str) -> FileRecord {
        serde_json::from_value(serde_json::json!({
            "id":name, "name":name, "kind":kind, "size":3, "caseId":"case", "dataSourceId":"image",
            "parentId":"root", "path":"../../ignored", "extension":"", "mimeType":"", "acquisitionMimeType":"",
            "allocation":"allocated", "tags":[], "artifactCount":0
        })).unwrap()
    }

    fn page(items: Vec<FileRecord>, total: u64, next: Option<&str>) -> Page<FileRecord> {
        Page {
            items,
            total,
            page: 1,
            page_size: 256,
            previous_cursor: None,
            next_cursor: next.map(str::to_owned),
            as_of_watermark: 0,
        }
    }

    fn part(offset: u64, bytes: &[u8]) -> ContentSlice {
        ContentSlice {
            offset,
            total: 3,
            bytes: bytes.to_vec(),
            mime_type: "text/plain".into(),
            partial: true,
        }
    }

    #[test]
    fn pages_and_ranges_preserve_empty_directories() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().canonicalize().unwrap();
        let progress = Progress::default();
        let report = export(
            &record("root", "directory"),
            &dest,
            2,
            &progress,
            None,
            None,
            |_| Ok(false),
            |id, cursor| {
                Ok(match (id, cursor.as_deref()) {
                    ("root", None) => page(vec![record("empty", "directory")], 2, Some("more")),
                    ("root", Some("more")) => page(vec![record("data", "file")], 2, None),
                    ("empty", None) => page(vec![], 0, None),
                    _ => panic!(),
                })
            },
            |id, offset, length| {
                assert_eq!(id, "data");
                assert_eq!(progress.counts(), (offset, 0, 2));
                Ok(match (offset, length) {
                    (0, 2) => part(0, b"ab"),
                    (2, 1) => part(2, b"c"),
                    _ => panic!(),
                })
            },
        )
        .unwrap();
        assert_eq!(
            report,
            ExtractReport {
                bytes: 3,
                files: 1,
                folders: 2
            }
        );
        assert_eq!(progress.counts(), (3, 1, 2));
        assert!(dest.join("root/empty").is_dir());
        assert_eq!(fs::read(dest.join("root/data")).unwrap(), b"abc");
    }

    #[test]
    fn short_read_rolls_back_only_new_entries() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().canonicalize().unwrap();
        fs::write(dest.join("existing"), b"keep").unwrap();
        let conflict = export(
            &record("existing", "file"),
            &dest,
            2,
            &Progress::default(),
            None,
            None,
            |_| Ok(false),
            |_, _| panic!(),
            |_, _, _| panic!(),
        )
        .unwrap_err();
        assert_eq!(conflict.kind, WorkbenchErrorKind::Conflict);
        let short_read = export(
            &record("root", "directory"),
            &dest,
            2,
            &Progress::default(),
            None,
            None,
            |_| Ok(false),
            |_, _| {
                Ok(page(
                    vec![record("empty", "directory"), record("data", "file")],
                    2,
                    None,
                ))
            },
            |_, offset, _| Ok(part(offset, if offset == 0 { b"ab" } else { b"" })),
        )
        .unwrap_err();
        assert_eq!(short_read.kind, WorkbenchErrorKind::Conflict);
        assert!(!dest.join("root").exists());
        assert_eq!(fs::read(dest.join("existing")).unwrap(), b"keep");
    }

    #[test]
    fn cancellation_rolls_back_partial_extraction() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().canonicalize().unwrap();
        let cancel_flag = AtomicBool::new(false);
        let cancel_fn = || cancel_flag.load(Ordering::Relaxed);
        let err = export(
            &record("root", "directory"),
            &dest,
            2,
            &Progress::default(),
            Some(&cancel_fn),
            None,
            |_| Ok(false),
            |_, _| Ok(page(vec![record("data", "file")], 1, None)),
            |_, offset, _| {
                if offset == 0 {
                    cancel_flag.store(true, Ordering::Relaxed);
                    Ok(part(0, b"ab"))
                } else {
                    panic!("should not read after cancellation");
                }
            },
        )
        .unwrap_err();
        assert_eq!(err.kind, WorkbenchErrorKind::Canceled);
        assert!(err.message.contains("canceled"));
        assert!(!dest.join("root").exists());
    }

    #[test]
    fn verifies_empty_file_before_success() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().canonicalize().unwrap();
        let mut empty = record("empty", "file");
        empty.size = Some(0);
        let mut probed = false;
        export(
            &empty,
            &dest,
            64,
            &Progress::default(),
            None,
            None,
            |_| Ok(false),
            |_, _| panic!(),
            |_, offset, length| {
                assert_eq!((offset, length), (0, 1));
                probed = true;
                Ok(ContentSlice {
                    total: 0,
                    ..part(0, b"")
                })
            },
        )
        .unwrap();
        assert!(probed);
        assert_eq!(fs::metadata(dest.join("empty")).unwrap().len(), 0);
    }

    #[test]
    fn rejects_unsafe_names_and_links() {
        for bad in [
            "", ".", "..", "../x", "/abs", "a/b", "a\\b", "C:x", "x:ads", "nul.txt", "COM1", "x.",
            "x ", "\0",
        ] {
            assert!(!safe_name(bad), "{bad:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().canonicalize().unwrap();
        assert!(
            export(
                &record("link", "symlink"),
                &dest,
                1,
                &Progress::default(),
                None,
                None,
                |_| Ok(false),
                |_, _| panic!(),
                |_, _, _| panic!()
            )
            .is_err()
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&dest, dest.join("alias")).unwrap();
            assert!(check_parent(&dest.join("alias")).is_err());
        }
    }

    #[test]
    fn sanitizes_ads_and_reserved_extraction_names() {
        assert_eq!(
            sanitize_export_name("flag.zip:lookbehind").as_deref(),
            Some("flag.zip_ADS_lookbehind")
        );
        assert_eq!(sanitize_export_name("nul.txt").as_deref(), Some("_nul.txt"));
        assert_eq!(sanitize_export_name("a<b>c?.txt").as_deref(), Some("a_b_c_.txt"));
        assert!(sanitize_export_name("../escape").is_none());
        assert!(sanitize_export_name("a/b").is_none());
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().canonicalize().unwrap();
        let mut ads = record("flag.zip:lookbehind", "file");
        ads.size = Some(3);
        export(
            &ads,
            &dest,
            64,
            &Progress::default(),
            None,
            None,
            |_| Ok(false),
            |_, _| panic!(),
            |_, offset, _| Ok(part(offset, b"FLG")),
        )
        .unwrap();
        assert_eq!(fs::read(dest.join("flag.zip_ADS_lookbehind")).unwrap(), b"FLG");
    }
}
