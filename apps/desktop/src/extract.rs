//! Worker-only export. Evidence paths are never interpreted as host paths.
use super::{ContentSlice, FileRecord, NativeCore, Result};
use martyrdom_api::models::{FileHierarchyQuery, Page};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::Write,
    path::{Component, Path, PathBuf},
};

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default, Debug)]
pub(crate) struct Progress {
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

pub(crate) fn run(
    core: &NativeCore,
    entry: &FileRecord,
    destination: &Path,
    max_content_bytes: u64,
    progress: &Progress,
) -> Result<String> {
    let sources = core
        .list_sources(&entry.case_id)
        .map_err(|e| format!("Cannot verify source: {e}"))?;
    if !sources.iter().any(|s| {
        s.case_id == entry.case_id && s.id == entry.data_source_id && s.kind == "disk-image"
    }) {
        return Err("Extraction requires a disk image source".into());
    }
    export(
        entry,
        destination,
        max_content_bytes,
        progress,
        |child| core.is_image_slack(child).map_err(|e| e.to_string()),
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
            .map_err(|e| format!("Cannot list directory: {e}"))
        },
        |id, offset, length| {
            core.read_file_range(&entry.case_id, id, offset, length)
                .map_err(|e| format!("Cannot read evidence: {e}"))
        },
    )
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

fn check_dir_entry(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot inspect {}: {e}", path.display()))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("Cannot extract through a reparse point".into());
        }
    }
    if !meta.is_dir() {
        return Err(format!("Not a plain directory: {}", path.display()));
    }
    Ok(())
}

// The chosen directory must be trusted against concurrent replacement. Check
// each component once for the destination root, and verify each directory
// before extracting its children.
fn check_parent(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err("Choose an existing destination directory".into());
    }
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part);
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        if part == Component::ParentDir {
            return Err("Invalid destination path".into());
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
    fn add(
        &mut self,
        parent: &Path,
        entry: &FileRecord,
        cap: u64,
        progress: &Progress,
        sync_file: bool,
        read: &mut impl FnMut(&str, u64, u64) -> Result<ContentSlice>,
    ) -> Result<()> {
        if !safe_name(&entry.name) {
            return Err(format!("Unsafe extraction name: {:?}", entry.name));
        }
        if entry.id.is_empty() || !self.seen.insert(entry.id.clone()) {
            return Err("Invalid or repeated hierarchy entry".into());
        }
        let path = parent.join(&entry.name);
        let create_error = |e| format!("Cannot create {} (no overwrite): {e}", path.display());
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
            }
            "file" => {
                let size = entry.size.ok_or("Cannot extract a file of unknown size")?;
                if cap == 0 {
                    return Err("Content reads are disabled".into());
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
                    let length = (size - offset).max(1).min(cap).min(4 * 1024 * 1024);
                    let part = read(&entry.id, offset, length)?;
                    if part.offset != offset
                        || part.total != size
                        || part.bytes.len() as u64 != length.min(size - offset)
                        || mime.as_ref().is_some_and(|m| m != &part.mime_type)
                    {
                        return Err(format!("Incomplete or changed evidence: {}", entry.name));
                    }
                    mime = Some(part.mime_type);
                    out.write_all(&part.bytes)
                        .map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
                    offset += part.bytes.len() as u64;
                    progress
                        .bytes
                        .fetch_add(part.bytes.len() as u64, Ordering::Relaxed);
                    if offset == size {
                        break;
                    }
                }
                if sync_file {
                    out.sync_all()
                        .map_err(|e| format!("Cannot finish {}: {e}", path.display()))?;
                } else {
                    out.flush()
                        .map_err(|e| format!("Cannot finish {}: {e}", path.display()))?;
                }
                progress.files.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                return Err(format!(
                    "Cannot extract links or special entries: {}",
                    entry.name
                ));
            }
        }
        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        let mut first = None;
        while let Some((path, directory)) = self.created.pop() {
            let result = check_parent(path.parent().unwrap()).and_then(|_| {
                let removed = if directory {
                    fs::remove_dir(&path)
                } else {
                    fs::remove_file(&path)
                };
                removed.map_err(|e| format!("Cannot remove {}: {e}", path.display()))
            });
            if let Err(e) = result {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }
}

fn export(
    entry: &FileRecord,
    destination: &Path,
    cap: u64,
    progress: &Progress,
    is_slack: impl Fn(&FileRecord) -> Result<bool>,
    mut children: impl FnMut(&str, Option<String>) -> Result<Page<FileRecord>>,
    mut read: impl FnMut(&str, u64, u64) -> Result<ContentSlice>,
) -> Result<String> {
    let mut output = Output::default();
    let result = (|| -> Result<()> {
        check_parent(destination)?;
        let single_file = entry.kind == "file";
        output.add(destination, entry, cap, progress, single_file, &mut read)?;
        while let Some((id, path)) = output.pending.pop() {
            let mut cursor = None;
            let mut total = None;
            let mut count = 0;
            let mut cursors = HashSet::new();
            loop {
                let page = children(&id, cursor)?;
                check_dir_entry(&path)?;
                count += page.items.len() as u64;
                if *total.get_or_insert(page.total) != page.total
                    || count > page.total
                    || (count < page.total) != page.next_cursor.is_some()
                    || (page.items.is_empty() && page.total != 0)
                {
                    return Err("Incomplete or changed directory listing".into());
                }
                for child in page.items {
                    if child.case_id != entry.case_id
                        || child.data_source_id != entry.data_source_id
                        || child.parent_id.as_deref() != Some(id.as_str())
                    {
                        return Err("Unexpected entry in directory listing".into());
                    }
                    if !is_slack(&child)? {
                        output.add(&path, &child, cap, progress, false, &mut read)?;
                    }
                }
                let Some(next) = page.next_cursor else {
                    break;
                };
                if next.is_empty() || !cursors.insert(next.clone()) {
                    return Err("Invalid directory cursor".into());
                }
                cursor = Some(next);
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        return match output.rollback() {
            Ok(()) => Err(e),
            Err(cleanup) => Err(format!("{e}; cleanup incomplete: {cleanup}")),
        };
    }
    Ok(format!(
        "Extracted to {}",
        destination.join(&entry.name).display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        export(
            &record("root", "directory"),
            &dest,
            2,
            &progress,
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
        assert_eq!(progress.counts(), (3, 1, 2));
        assert!(dest.join("root/empty").is_dir());
        assert_eq!(fs::read(dest.join("root/data")).unwrap(), b"abc");
    }

    #[test]
    fn short_read_rolls_back_only_new_entries() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().canonicalize().unwrap();
        fs::write(dest.join("existing"), b"keep").unwrap();
        assert!(
            export(
                &record("existing", "file"),
                &dest,
                2,
                &Progress::default(),
                |_| Ok(false),
                |_, _| panic!(),
                |_, _, _| panic!()
            )
            .is_err()
        );
        assert!(
            export(
                &record("root", "directory"),
                &dest,
                2,
                &Progress::default(),
                |_| Ok(false),
                |_, _| Ok(page(
                    vec![record("empty", "directory"), record("data", "file")],
                    2,
                    None
                )),
                |_, offset, _| Ok(part(offset, if offset == 0 { b"ab" } else { b"" }))
            )
            .is_err()
        );
        assert!(!dest.join("root").exists());
        assert_eq!(fs::read(dest.join("existing")).unwrap(), b"keep");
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
}
