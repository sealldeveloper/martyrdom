//! Read-only inline container browser (ZIP, 7z, TAR, OVA, RAR, DMG, IMG/VHD/VMDK/NTFS/etc.)
//! allowing Source Explorer and Files to traverse archives and nested disk images
//! directly like subdirectories without creating new data sources in the case.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};
use crate::image_content::native_fs;

const MAX_INLINE_MATERIALIZE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_INLINE_ENTRIES: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InlineContainerEntry {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub is_container: bool,
}

#[derive(Clone)]
struct CachedContainer {
    file_path: PathBuf,
    /// Full flattened entry list (`full_path` without leading `/`, e.g. `layers/layer1.zip`).
    entries: Vec<FlatEntry>,
    kind: CachedKind,
}

#[derive(Clone)]
struct FlatEntry {
    full_path: String,
    is_dir: bool,
    size: u64,
}

#[derive(Clone)]
enum CachedKind {
    Zip,
    Archive,
    DiskImage {
        /// Cached `tsk.sqlite` catalog + lookup from normalized path -> `(fs_offset, meta_addr, size)`.
        file_map: HashMap<String, (u64, u64, u64)>,
    },
}

pub(crate) struct InlineContainerCache {
    root_dir: PathBuf,
    entries: Mutex<HashMap<String, CachedContainer>>,
}

impl InlineContainerCache {
    pub(crate) fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn list_dir(
        &self,
        cache_key_prefix: &str,
        root_name: &str,
        materialize_root: impl FnOnce(&Path) -> AppResult<()>,
        chain: &[String],
        dir_path: &str,
    ) -> AppResult<Vec<InlineContainerEntry>> {
        let container = self.resolve_chain(cache_key_prefix, root_name, materialize_root, chain)?;
        let norm_dir = normalize_rel(dir_path);
        let prefix = if norm_dir.is_empty() {
            String::new()
        } else {
            format!("{norm_dir}/")
        };

        let mut children: BTreeMap<String, InlineContainerEntry> = BTreeMap::new();
        for entry in &container.entries {
            let rel = match entry.full_path.strip_prefix(&prefix) {
                Some(r) if !r.is_empty() => r,
                _ => continue,
            };
            if let Some((head, _rest)) = rel.split_once('/') {
                if head.is_empty() {
                    continue;
                }
                let full_dir = if prefix.is_empty() {
                    head.to_owned()
                } else {
                    format!("{prefix}{head}")
                };
                children
                    .entry(head.to_owned())
                    .or_insert_with(|| InlineContainerEntry {
                        name: head.to_owned(),
                        full_path: full_dir,
                        is_dir: true,
                        size: 0,
                        is_container: false,
                    });
            } else {
                let is_container = !entry.is_dir && is_inline_container_name(rel);
                children.insert(
                    rel.to_owned(),
                    InlineContainerEntry {
                        name: rel.to_owned(),
                        full_path: entry.full_path.clone(),
                        is_dir: entry.is_dir,
                        size: entry.size,
                        is_container,
                    },
                );
            }
        }

        let mut list: Vec<InlineContainerEntry> = children.into_values().collect();
        list.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        Ok(list)
    }

    pub(crate) fn read_entry(
        &self,
        cache_key_prefix: &str,
        root_name: &str,
        materialize_root: impl FnOnce(&Path) -> AppResult<()>,
        chain: &[String],
        entry_path: &str,
        max_bytes: usize,
    ) -> AppResult<(Vec<u8>, u64)> {
        let container = self.resolve_chain(cache_key_prefix, root_name, materialize_root, chain)?;
        read_from_cached(&container, &normalize_rel(entry_path), max_bytes)
    }

    fn resolve_chain(
        &self,
        cache_key_prefix: &str,
        root_name: &str,
        materialize_root: impl FnOnce(&Path) -> AppResult<()>,
        chain: &[String],
    ) -> AppResult<CachedContainer> {
        let root_key = hash_key(cache_key_prefix, &[]);
        let mut current = self.get_or_open(&root_key, root_name, materialize_root)?;
        let mut prefix_chain: Vec<String> = Vec::new();
        for step in chain {
            let norm_step = normalize_rel(step);
            prefix_chain.push(norm_step.clone());
            let step_key = hash_key(cache_key_prefix, &prefix_chain);
            let step_name = norm_step
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("nested.bin");
            let parent_snapshot = current.clone();
            current = self.get_or_open(&step_key, step_name, |dest| {
                let (bytes, _) = read_from_cached(
                    &parent_snapshot,
                    &norm_step,
                    MAX_INLINE_MATERIALIZE_BYTES as usize,
                )?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(dest, &bytes)?;
                Ok(())
            })?;
        }
        Ok(current)
    }

    fn get_or_open(
        &self,
        key: &str,
        display_name: &str,
        materialize: impl FnOnce(&Path) -> AppResult<()>,
    ) -> AppResult<CachedContainer> {
        {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(key)
                && cached.file_path.is_file()
            {
                return Ok(cached.clone());
            }
        }
        let dir = self.root_dir.join(key);
        fs::create_dir_all(&dir)?;
        let safe_leaf = safe_cache_leaf(display_name);
        let file_path = dir.join(&safe_leaf);
        if !file_path.is_file() {
            materialize(&file_path)?;
        }
        let opened = index_container_file(&file_path, &dir)?;
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 32 {
            guard.clear();
        }
        guard.insert(key.to_owned(), opened.clone());
        Ok(opened)
    }
}

pub fn is_inline_container_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".7z")
        || lower.ends_with(".ova")
        || lower.ends_with(".tar")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.bz2")
        || lower.ends_with(".tbz2")
        || lower.ends_with(".tar.xz")
        || lower.ends_with(".txz")
        || lower.ends_with(".tar.zst")
        || lower.ends_with(".tzst")
        || lower.ends_with(".rar")
        || lower.ends_with(".gz")
        || lower.ends_with(".bz2")
        || lower.ends_with(".xz")
        || lower.ends_with(".zst")
        || lower.ends_with(".dmg")
        || lower.ends_with(".vhdx")
        || lower.ends_with(".vdi")
        || lower.ends_with(".qcow2")
        || lower.ends_with(".qcow")
        || lower.ends_with(".img")
        || lower.ends_with(".dd")
        || lower.ends_with(".raw")
        || lower.ends_with(".ntfs")
        || lower.ends_with(".xfs")
        || lower.ends_with(".squashfs")
        || lower.ends_with(".sfs")
        || lower.ends_with(".iso")
        || lower.ends_with(".vhd")
        || lower.ends_with(".vmdk")
        || lower.ends_with(".e01")
}

fn safe_cache_leaf(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("container.bin");
    let clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "container.bin".into()
    } else {
        clean
    }
}

fn normalize_rel(raw: &str) -> String {
    raw.replace('\\', "/")
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .collect::<Vec<_>>()
        .join("/")
}

fn hash_key(prefix: &str, chain: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    for step in chain {
        hasher.update(b"\0");
        hasher.update(step.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn index_container_file(path: &Path, work_dir: &Path) -> AppResult<CachedContainer> {
    let lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // 1. Try ZIP directly (fast, zero temp extraction).
    if lower.ends_with(".zip") {
        let file = File::open(path)?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| AppError::BadRequest(format!("could not open ZIP archive: {e}")))?;
        let mut entries = Vec::new();
        for i in 0..archive.len().min(MAX_INLINE_ENTRIES) {
            if let Ok(entry) = archive.by_index(i)
                && let Ok(name) = entry.name()
            {
                let norm = normalize_rel(&name);
                if norm.is_empty() {
                    continue;
                }
                entries.push(FlatEntry {
                    full_path: norm,
                    is_dir: entry.is_dir(),
                    size: entry.size(),
                });
            }
        }
        return Ok(CachedContainer {
            file_path: path.to_path_buf(),
            entries,
            kind: CachedKind::Zip,
        });
    }

    // 2. Try Archive containers (.7z, .tar*, .ova, .rar, .gz/.bz2/.xz/.zst)
    if crate::archive_image::ArchiveKind::from_path(path).is_some() {
        let (_kind, members) = crate::archive_image::list_archive_members(path)?;
        let entries = members
            .into_iter()
            .take(MAX_INLINE_ENTRIES)
            .filter_map(|m| {
                let norm = normalize_rel(&m.path);
                if norm.is_empty() {
                    return None;
                }
                Some(FlatEntry {
                    full_path: norm,
                    is_dir: m.is_dir,
                    size: m.size,
                })
            })
            .collect();
        return Ok(CachedContainer {
            file_path: path.to_path_buf(),
            entries,
            kind: CachedKind::Archive,
        });
    }

    // 3. Try pure-Rust disk image (including UDIF .dmg + APFS, NTFS, ext4, FAT, BTRFS, ISO, VHD, VMDK)
    let spec = crate::image::validate_disk_image(path)?;
    let catalog_path = work_dir.join("inline-catalog.sqlite");
    if !catalog_path.is_file() {
        native_fs::catalog_disk_image(&catalog_path, &spec, |_, _| {})?;
    }
    let conn = rusqlite::Connection::open_with_flags(
        &catalog_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let mut fs_offsets: HashMap<i64, u64> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT obj_id, img_offset FROM tsk_fs_info")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let oid: i64 = r.get(0)?;
            let off: i64 = r.get(1)?;
            fs_offsets.insert(oid, off.max(0) as u64);
        }
    }
    let mut entries = Vec::new();
    let mut file_map = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT fs_obj_id, name, parent_path, meta_addr, dir_type, size FROM tsk_files WHERE type = 0 LIMIT ?1",
        )?;
        let mut rows = stmt.query([MAX_INLINE_ENTRIES as i64])?;
        while let Some(r) = rows.next()? {
            let fs_oid: i64 = r.get(0)?;
            let name: String = r.get(1)?;
            let parent: String = r.get(2)?;
            let meta_addr: i64 = r.get(3)?;
            let dir_type: i64 = r.get(4)?;
            let size: i64 = r.get(5)?;
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            let combined = format!("{parent}{name}");
            let norm = normalize_rel(&combined);
            if norm.is_empty() {
                continue;
            }
            let is_dir = dir_type == 3;
            let sz = size.max(0) as u64;
            if !is_dir {
                let fs_off = *fs_offsets.get(&fs_oid).unwrap_or(&0);
                file_map.insert(norm.clone(), (fs_off, meta_addr.max(0) as u64, sz));
            }
            entries.push(FlatEntry {
                full_path: norm,
                is_dir,
                size: sz,
            });
        }
    }
    Ok(CachedContainer {
        file_path: path.to_path_buf(),
        entries,
        kind: CachedKind::DiskImage { file_map },
    })
}

fn read_from_cached(
    container: &CachedContainer,
    norm_entry: &str,
    max_bytes: usize,
) -> AppResult<(Vec<u8>, u64)> {
    match &container.kind {
        CachedKind::Zip => {
            let file = File::open(&container.file_path)?;
            let mut archive = zip::ZipArchive::new(file)
                .map_err(|e| AppError::BadRequest(format!("ZIP open failed: {e}")))?;
            for i in 0..archive.len() {
                if let Ok(entry) = archive.by_index(i)
                    && let Ok(name) = entry.name()
                    && normalize_rel(&name) == norm_entry
                {
                    let total = entry.size();
                    let take = (total as usize).min(max_bytes);
                    let mut out = Vec::with_capacity(take.min(4 * 1024 * 1024));
                    entry.take(take as u64).read_to_end(&mut out)?;
                    return Ok((out, total));
                }
            }
            Err(AppError::NotFound(format!("archive entry '{norm_entry}'")))
        }
        CachedKind::Archive => {
            let bytes = crate::archive_image::read_archive_member_bytes(
                &container.file_path,
                norm_entry,
                max_bytes as u64,
            )?;
            let len = bytes.len() as u64;
            Ok((bytes, len))
        }
        CachedKind::DiskImage { file_map } => {
            let &(fs_offset, meta_addr, total) = file_map
                .get(norm_entry)
                .ok_or_else(|| AppError::NotFound(format!("disk image entry '{norm_entry}'")))?;
            let spec = crate::image::validate_disk_image(&container.file_path)?;
            let backend = crate::direct_image::DiskImageBackend::open(
                &spec.segments,
                spec.tsk_image_type,
            )
            .map_err(|e| AppError::Internal(format!("open inline disk image: {e}")))?
            .ok_or_else(|| AppError::Unavailable("unsupported inline disk image".into()))?;
            let vol = native_fs::DirectVolume::open(&backend, fs_offset)
                .ok_or_else(|| AppError::Unavailable("could not open filesystem in image".into()))?;
            let take = total.min(max_bytes as u64);
            let mut out = Vec::with_capacity((take as usize).min(4 * 1024 * 1024));
            match vol {
                native_fs::DirectVolume::Ntfs(ref ntfs) => {
                    ntfs.stream_file_slice(
                        &backend,
                        meta_addr,
                        0x80,
                        None,
                        None,
                        false,
                        false,
                        take,
                        total,
                        0,
                        take,
                        &mut out,
                    )
                    .map_err(|e| AppError::Internal(format!("NTFS read failed: {e}")))?;
                }
                _ => {
                    vol.stream_non_ntfs_slice(
                        &backend,
                        meta_addr,
                        false,
                        total,
                        0,
                        take,
                        &mut out,
                    )
                    .map_err(|e| AppError::Internal(format!("filesystem read failed: {e}")))?;
                }
            }
            Ok((out, total))
        }
    }
}
