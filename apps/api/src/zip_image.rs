//! Read-only ZIP container support for disk-image sources.
//!
//! Supports two modes cleanly without leaking host paths or following symlinks:
//! 1. Logical ZIP image (KAPE/triage/logical collections): cataloged directly
//!    into `tsk.sqlite` and read on demand with bounded streaming decompression.
//! 2. Wrapped disk image: a ZIP whose only regular payload is a single verified
//!    forensic disk image (or complete segmented EWF/raw image set), safely
//!    extracted into the source-scoped representation workspace.

use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use chrono::NaiveDate;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::error::{AppError, AppResult};

pub(crate) const MAX_ZIP_ENTRIES: usize = 500_000;
pub(crate) const MAX_WRAPPED_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
const MAX_COMPANION_METADATA_BYTES: u64 = 1024 * 1024;
const STREAM_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct ZipEntry {
    pub index: Option<usize>,
    pub path: String,
    pub directory: bool,
    pub size: u64,
    pub modified: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WrappedMember {
    pub index: usize,
    pub filename: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ZipLayout {
    Logical,
    WrappedDiskImage(Vec<WrappedMember>),
}

pub(crate) fn open_readonly(path: &Path) -> Result<File, String> {
    let info = fs::symlink_metadata(path).map_err(|e| format!("cannot inspect ZIP image: {e}"))?;
    if info.file_type().is_symlink() || !info.is_file() {
        return Err("ZIP disk-image source must be a regular non-symlink file".into());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
        .open(path)
        .map_err(|e| format!("cannot open ZIP image: {e}"))
}

fn is_symlink_mode(unix_mode: Option<u32>) -> bool {
    unix_mode.is_some_and(|mode| (mode & 0o170000) == 0o120000)
}

pub(crate) fn normalize_zip_path(raw: &str) -> Result<(String, bool), String> {
    if raw.contains('\0') {
        return Err("ZIP entry path contains NUL byte".into());
    }
    let replaced = raw.replace('\\', "/");
    let explicit_dir = replaced.ends_with('/');
    let trimmed = replaced.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok((String::new(), true));
    }
    if trimmed.starts_with('/') {
        return Err(format!("ZIP entry uses absolute path: {raw}"));
    }
    let mut parts = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(format!("ZIP entry escapes archive root: {raw}"));
        }
        if parts.is_empty() && part.len() >= 2 && part.as_bytes()[1] == b':' {
            return Err(format!("ZIP entry uses drive-prefixed path: {raw}"));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Ok((String::new(), true));
    }
    Ok((parts.join("/"), explicit_dir))
}

fn dos_datetime_to_unix(dt: Option<zip::DateTime>) -> Option<i64> {
    let dt = dt?;
    let date = NaiveDate::from_ymd_opt(
        i32::from(dt.year()),
        u32::from(dt.month()),
        u32::from(dt.day()),
    )?;
    let naive = date.and_hms_opt(
        u32::from(dt.hour()),
        u32::from(dt.minute()),
        u32::from(dt.second()),
    )?;
    Some(naive.and_utc().timestamp())
}

pub(crate) fn is_macosx_clutter(normalized_path: &str) -> bool {
    normalized_path == "__MACOSX"
        || normalized_path.starts_with("__MACOSX/")
        || normalized_path
            .rsplit('/')
            .next()
            .is_some_and(|name| name == ".DS_Store" || name.starts_with("._"))
}

pub(crate) fn looks_like_wrapped_disk_header(extension: &str, prefix: &[u8], size: u64) -> bool {
    match extension {
        "ad1" => prefix.starts_with(b"ADSEGMENTEDFILE\0"),
        "aff" | "afd" | "afm" => prefix.starts_with(b"AFF10\r\n\0"),
        value if crate::image::is_ewf_extension(value) => {
            prefix.starts_with(b"EVF\x09\x0d\x0a\xff\x00") || prefix.starts_with(b"EVF2")
        }
        "vhd" => size >= 512 && size % 512 == 0,
        "vhdx" => prefix.starts_with(b"vhdxfile") && size >= 512,
        "vdi" => {
            prefix.len() >= 0x44
                && u32::from_le_bytes(prefix[0x40..0x44].try_into().unwrap()) == 0xBEDA_107F
        }
        "qcow2" | "qcow" => prefix.starts_with(b"QFI\xfb") && size >= 72,
        "xfs" => prefix.starts_with(b"XFSB") && size >= 512,
        "squashfs" | "sqsh" | "sfs" => prefix.starts_with(b"hsqs") && size >= 96,
        "dmg" => size >= 512 && !prefix.starts_with(b"encrcdsa"),
        "vmdk" => {
            // Support both flat/raw VMDK extents and valid monolithic/streamOptimized
            // KDMV sparse VMDKs (read directly in pure Rust via `VmdkSparseImage`).
            if prefix.starts_with(b"KDMV") {
                return prefix.len() >= 512 && size >= 1024;
            }
            !prefix
                .windows(b"# Disk DescriptorFile".len())
                .any(|w| w == b"# Disk DescriptorFile")
                && size >= 512
                && size % 512 == 0
        }
        "iso" => size >= 2048,
        "img" | "dd" | "raw" | "ntfs" | "ext2" | "ext3" | "ext4" | "fat" | "fat12" | "fat16"
        | "fat32" | "exfat" | "hfs" | "hfsplus" | "apfs" | "vfd" | "flp" => {
            if size < 512 {
                return false;
            }
            let has_boot_sig = prefix.len() >= 512 && prefix[510] == 0x55 && prefix[511] == 0xAA;
            let has_gpt = prefix.len() >= 520 && &prefix[512..520] == b"EFI PART";
            let has_ntfs = prefix.len() >= 11 && &prefix[3..11] == b"NTFS    ";
            let has_exfat = prefix.len() >= 11 && &prefix[3..11] == b"EXFAT   ";
            let has_ext = prefix.len() >= 1082 && prefix[1080] == 0x53 && prefix[1081] == 0xEF;
            let has_apfs = prefix.len() >= 36 && &prefix[32..36] == b"NXSB";
            let has_hfs = prefix.len() >= 1026
                && (&prefix[1024..1026] == b"H+" || &prefix[1024..1026] == b"HX");
            let has_fat = prefix.len() >= 90
                && (&prefix[54..57] == b"FAT" || &prefix[82..87] == b"FAT32");
            let has_xfs = prefix.starts_with(b"XFSB");
            let has_squashfs = prefix.starts_with(b"hsqs");
            let has_qcow2 = prefix.starts_with(b"QFI\xfb");
            let has_vhdx = prefix.starts_with(b"vhdxfile");
            let has_vdi = prefix.len() >= 0x44
                && u32::from_le_bytes(prefix[0x40..0x44].try_into().unwrap()) == 0xBEDA_107F;
            has_boot_sig
                || has_gpt
                || has_ntfs
                || has_exfat
                || has_ext
                || has_apfs
                || has_hfs
                || has_fat
                || has_xfs
                || has_squashfs
                || has_qcow2
                || has_vhdx
                || has_vdi
                || (size >= 64 * 1024 && size % 512 == 0)
        }
        value if crate::image::is_raw_segment_extension(value) => size >= 512,
        _ => false,
    }
}

pub(crate) fn is_acquisition_sidecar(normalized_path: &str, size: u64) -> bool {
    if size > MAX_COMPANION_METADATA_BYTES {
        return false;
    }
    let filename = normalized_path.rsplit('/').next().unwrap_or(normalized_path);
    Path::new(filename)
        .extension()
        .is_some_and(|ext| {
            let ext = ext.to_string_lossy();
            ext.eq_ignore_ascii_case("info")
                || ext.eq_ignore_ascii_case("txt")
                || ext.eq_ignore_ascii_case("md5")
                || ext.eq_ignore_ascii_case("sha1")
                || ext.eq_ignore_ascii_case("sha256")
                || ext.eq_ignore_ascii_case("log")
                || ext.eq_ignore_ascii_case("csv")
                || ext.eq_ignore_ascii_case("ovf")
                || ext.eq_ignore_ascii_case("mf")
                || ext.eq_ignore_ascii_case("cert")
                || ext.eq_ignore_ascii_case("nvram")
        })
}

fn detect_wrapped_disk_image(
    archive: &mut ZipArchive<File>,
    regular_entries: &[(usize, String, u64)],
) -> Result<Option<Vec<WrappedMember>>, String> {
    let payload: Vec<&(usize, String, u64)> = regular_entries
        .iter()
        .filter(|(_, path, size)| {
            !is_macosx_clutter(path) && !is_acquisition_sidecar(path, *size)
        })
        .collect();
    if payload.is_empty() {
        return Ok(None);
    }

    let total_bytes: u64 = payload
        .iter()
        .try_fold(0_u64, |acc, (_, _, size)| acc.checked_add(*size))
        .ok_or_else(|| "wrapped disk image size overflow".to_owned())?;
    if total_bytes == 0 || total_bytes > MAX_WRAPPED_IMAGE_BYTES {
        return Ok(None);
    }

    if payload.len() == 1 {
        let &(index, ref path, size) = payload[0];
        let filename = path.rsplit('/').next().unwrap_or(path.as_str());
        let Some(ext) = Path::new(filename)
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
        else {
            return Ok(None);
        };
        if ext == "zip" || !crate::image::is_supported_inner_disk_extension(&ext) {
            return Ok(None);
        }
        // Single-segment EWF/raw split must start at segment 1.
        if let Some((_, number)) = crate::image::segment_info(&ext)
            && number != 1
        {
            return Ok(None);
        }
        let mut entry = archive
            .by_index(index)
            .map_err(|e| format!("cannot inspect ZIP entry: {e}"))?;
        let mut prefix = vec![0_u8; 2048.min(size as usize)];
        let read = read_prefix(&mut entry, &mut prefix)?;
        if !looks_like_wrapped_disk_header(&ext, &prefix[..read], size) {
            return Ok(None);
        }
        return Ok(Some(vec![WrappedMember {
            index,
            filename: filename.to_owned(),
            size,
        }]));
    }

    // Multiple regular entries: only treat as a wrapped disk image when EVERY
    // payload entry is a segment of the exact same segmented EWF/raw image set
    // (same parent dir, same stem, same segment kind, starting at segment 1).
    let mut grouped = Vec::with_capacity(payload.len());
    let mut expected_parent: Option<&str> = None;
    let mut expected_stem: Option<String> = None;
    let mut expected_kind: Option<&'static str> = None;
    for &&(index, ref path, size) in &payload {
        let (parent, filename) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
        let Some(ext) = Path::new(filename)
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
        else {
            return Ok(None);
        };
        let Some((kind, number)) = crate::image::segment_info(&ext) else {
            return Ok(None);
        };
        let Some(stem) = Path::new(filename)
            .file_stem()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
        else {
            return Ok(None);
        };
        match expected_parent {
            None => expected_parent = Some(parent),
            Some(p) if p != parent => return Ok(None),
            _ => {}
        }
        match &expected_stem {
            None => expected_stem = Some(stem),
            Some(s) if s != &stem => return Ok(None),
            _ => {}
        }
        match expected_kind {
            None => expected_kind = Some(kind),
            Some(k) if k != kind => return Ok(None),
            _ => {}
        }
        grouped.push((
            number,
            ext,
            WrappedMember {
                index,
                filename: filename.to_owned(),
                size,
            },
        ));
    }
    grouped.sort_by_key(|(number, _, _)| *number);
    if grouped.first().map(|(number, _, _)| *number) != Some(1) {
        return Ok(None);
    }
    // Check no duplicate segment numbers.
    for pair in grouped.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Ok(None);
        }
    }
    let (_, ref first_ext, ref first) = grouped[0];
    let mut entry = archive
        .by_index(first.index)
        .map_err(|e| format!("cannot inspect ZIP segment entry: {e}"))?;
    let mut prefix = vec![0_u8; 2048.min(first.size as usize)];
    let read = read_prefix(&mut entry, &mut prefix)?;
    if !looks_like_wrapped_disk_header(first_ext, &prefix[..read], first.size) {
        return Ok(None);
    }
    Ok(Some(
        grouped.into_iter().map(|(_, _, member)| member).collect(),
    ))
}

fn read_prefix(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, String> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read ZIP entry header: {e}")),
        }
    }
    Ok(total)
}

pub(crate) fn validate_zip(path: &Path) -> AppResult<ZipLayout> {
    let file = open_readonly(path).map_err(AppError::BadRequest)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| AppError::BadRequest(format!("invalid or unsupported ZIP image: {e}")))?;
    let count = archive.len();
    if count == 0 {
        return Err(AppError::BadRequest(
            "ZIP disk-image source contains no entries".into(),
        ));
    }
    if count > MAX_ZIP_ENTRIES {
        return Err(AppError::BadRequest(format!(
            "ZIP disk-image exceeds maximum entry limit ({MAX_ZIP_ENTRIES})"
        )));
    }

    let mut regular_entries = Vec::new();
    let mut seen_files = HashSet::new();
    for index in 0..count {
        let entry = archive
            .by_index_raw(index)
            .map_err(|e| AppError::BadRequest(format!("unreadable ZIP entry {index}: {e}")))?;
        if entry.encrypted() {
            return Err(AppError::BadRequest(
                "encrypted ZIP archives are not supported as disk images".into(),
            ));
        }
        if entry.is_symlink() || is_symlink_mode(entry.unix_mode()) {
            return Err(AppError::BadRequest(
                "ZIP disk-image source may not contain symbolic links".into(),
            ));
        }
        let name = entry
            .name()
            .map_err(|e| AppError::BadRequest(format!("invalid ZIP entry name {index}: {e}")))?;
        let (normalized, explicit_dir) =
            normalize_zip_path(&name).map_err(AppError::BadRequest)?;
        if normalized.is_empty() || explicit_dir || entry.is_dir() {
            continue;
        }
        if !seen_files.insert(normalized.clone()) {
            return Err(AppError::BadRequest(format!(
                "ZIP disk-image contains duplicate member path '{normalized}'"
            )));
        }
        regular_entries.push((index, normalized, entry.size()));
    }

    if regular_entries.is_empty() {
        return Err(AppError::BadRequest(
            "ZIP disk-image source contains no regular files".into(),
        ));
    }

    match detect_wrapped_disk_image(&mut archive, &regular_entries).map_err(AppError::BadRequest)? {
        Some(members) => Ok(ZipLayout::WrappedDiskImage(members)),
        None => Ok(ZipLayout::Logical),
    }
}

pub(crate) fn index(path: &Path) -> Result<Vec<ZipEntry>, String> {
    let file = open_readonly(path)?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("invalid or unsupported ZIP image: {e}"))?;
    let count = archive.len();
    if count == 0 {
        return Err("ZIP image contains no entries".into());
    }
    if count > MAX_ZIP_ENTRIES {
        return Err(format!(
            "ZIP image exceeds maximum entry limit ({MAX_ZIP_ENTRIES})"
        ));
    }

    let mut directories: BTreeMap<String, Option<i64>> = BTreeMap::new();
    let mut files: Vec<ZipEntry> = Vec::new();
    let mut file_paths = HashSet::new();

    for idx in 0..count {
        let entry = archive
            .by_index_raw(idx)
            .map_err(|e| format!("cannot read ZIP entry {idx}: {e}"))?;
        if entry.encrypted() {
            return Err("encrypted ZIP archives are not supported as disk images".into());
        }
        if entry.is_symlink() || is_symlink_mode(entry.unix_mode()) {
            return Err("ZIP image may not contain symbolic links".into());
        }
        let name = entry
            .name()
            .map_err(|e| format!("invalid ZIP entry name {idx}: {e}"))?;
        let (normalized, explicit_dir) = normalize_zip_path(&name)?;
        if normalized.is_empty() {
            continue;
        }
        let modified = dos_datetime_to_unix(entry.last_modified());

        // Ensure every ancestor directory exists before children.
        let mut cursor = normalized.as_str();
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            directories.entry(parent.to_owned()).or_insert(None);
            cursor = parent;
        }

        if explicit_dir || entry.is_dir() {
            directories
                .entry(normalized)
                .and_modify(|existing| {
                    if existing.is_none() {
                        *existing = modified;
                    }
                })
                .or_insert(modified);
        } else {
            if !file_paths.insert(normalized.clone()) {
                return Err(format!("duplicate ZIP member path '{normalized}'"));
            }
            files.push(ZipEntry {
                index: Some(idx),
                path: normalized,
                directory: false,
                size: entry.size(),
                modified,
            });
        }
    }

    // Refuse file/directory path collisions.
    for path in &file_paths {
        if directories.contains_key(path) {
            return Err(format!("ZIP path collides as file and directory '{path}'"));
        }
    }

    let mut entries = Vec::with_capacity(directories.len() + files.len());
    // Sort directories by depth then lexicographically so parents always precede children.
    let mut dir_list: Vec<(String, Option<i64>)> = directories.into_iter().collect();
    dir_list.sort_by(|a, b| {
        a.0.matches('/')
            .count()
            .cmp(&b.0.matches('/').count())
            .then_with(|| a.0.cmp(&b.0))
    });
    for (path, modified) in dir_list {
        entries.push(ZipEntry {
            index: None,
            path,
            directory: true,
            size: 0,
            modified,
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    entries.extend(files);
    Ok(entries)
}

pub(crate) fn entry_at(path: &Path, entry_index: usize) -> Result<ZipEntry, String> {
    let file = open_readonly(path)?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("invalid or unsupported ZIP image: {e}"))?;
    let entry = archive
        .by_index_raw(entry_index)
        .map_err(|e| format!("cannot read ZIP entry {entry_index}: {e}"))?;
    if entry.encrypted() {
        return Err("encrypted ZIP entry is unsupported".into());
    }
    if entry.is_symlink() || is_symlink_mode(entry.unix_mode()) {
        return Err("ZIP symbolic link refused".into());
    }
    let name = entry
        .name()
        .map_err(|e| format!("invalid ZIP entry name {entry_index}: {e}"))?;
    let (normalized, explicit_dir) = normalize_zip_path(&name)?;
    Ok(ZipEntry {
        index: Some(entry_index),
        path: normalized,
        directory: explicit_dir || entry.is_dir(),
        size: entry.size(),
        modified: dos_datetime_to_unix(entry.last_modified()),
    })
}

pub(crate) fn read_range(
    path: &Path,
    entry_index: usize,
    expected_size: u64,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, String> {
    if offset > expected_size || length > expected_size.saturating_sub(offset) {
        return Err("requested ZIP range exceeds member size".into());
    }
    let length_usize =
        usize::try_from(length).map_err(|_| "requested ZIP range exceeds platform limit".to_owned())?;
    if length_usize == 0 {
        return Ok(Vec::new());
    }
    let file = open_readonly(path)?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("cannot open ZIP image: {e}"))?;
    let mut entry = archive
        .by_index(entry_index)
        .map_err(|e| format!("cannot open ZIP entry {entry_index}: {e}"))?;
    if entry.is_dir() || entry.size() != expected_size {
        return Err("ZIP member metadata changed".into());
    }

    // Skip `offset` bytes using a bounded stack buffer.
    let mut remaining_skip = offset;
    let mut scratch = [0_u8; STREAM_BUFFER_BYTES];
    while remaining_skip > 0 {
        let want = (remaining_skip as usize).min(scratch.len());
        let read = entry
            .read(&mut scratch[..want])
            .map_err(|e| format!("ZIP decompression failed while seeking: {e}"))?;
        if read == 0 {
            return Err("unexpected EOF before ZIP read offset".into());
        }
        remaining_skip -= read as u64;
    }

    let mut out = vec![0_u8; length_usize];
    let mut filled = 0;
    while filled < length_usize {
        let read = entry
            .read(&mut out[filled..])
            .map_err(|e| format!("ZIP decompression failed: {e}"))?;
        if read == 0 {
            return Err("unexpected EOF while reading ZIP member".into());
        }
        filled += read;
    }
    Ok(out)
}

pub(crate) fn stream_to_writer<W: Write>(
    path: &Path,
    entry_index: usize,
    expected_size: u64,
    length: u64,
    writer: &mut W,
) -> Result<u64, String> {
    if length > expected_size {
        return Err("requested ZIP staging length exceeds member size".into());
    }
    let file = open_readonly(path)?;
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("cannot open ZIP image: {e}"))?;
    let mut entry = archive
        .by_index(entry_index)
        .map_err(|e| format!("cannot open ZIP entry {entry_index}: {e}"))?;
    if entry.is_dir() || entry.size() != expected_size {
        return Err("ZIP member metadata changed".into());
    }
    let mut remaining = length;
    let mut written = 0_u64;
    let mut buf = [0_u8; STREAM_BUFFER_BYTES];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let read = entry
            .read(&mut buf[..want])
            .map_err(|e| format!("ZIP decompression failed: {e}"))?;
        if read == 0 {
            return Err("unexpected EOF while staging ZIP member".into());
        }
        writer
            .write_all(&buf[..read])
            .map_err(|e| format!("failed to write staged ZIP bytes: {e}"))?;
        remaining -= read as u64;
        written += read as u64;
    }
    // If staging the full member, ensure no trailing zip-bomb overflow bytes exist.
    if length == expected_size {
        let mut extra = [0_u8; 1];
        if entry
            .read(&mut extra)
            .map_err(|e| format!("ZIP verification failed: {e}"))?
            != 0
        {
            return Err("ZIP member decompressed size exceeds declared size".into());
        }
    }
    Ok(written)
}

#[derive(Debug, Clone)]
pub(crate) struct ZipExtractionProgress {
    pub member_index: usize,
    pub member_count: usize,
    pub member_name: String,
    pub extracted_bytes: u64,
    pub total_bytes: u64,
}

#[allow(dead_code)]
pub(crate) fn extract_wrapped_members(
    zip_path: &Path,
    members: &[WrappedMember],
    target_dir: &Path,
) -> AppResult<Vec<(String, PathBuf, u64, String)>> {
    extract_wrapped_members_with_progress(zip_path, members, target_dir, &mut |_| {})
}

pub(crate) fn extract_wrapped_members_with_progress(
    zip_path: &Path,
    members: &[WrappedMember],
    target_dir: &Path,
    on_progress: &mut dyn FnMut(ZipExtractionProgress),
) -> AppResult<Vec<(String, PathBuf, u64, String)>> {
    let file = open_readonly(zip_path).map_err(AppError::Conflict)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| AppError::Conflict(format!("cannot open ZIP image: {e}")))?;

    let mut extracted = Vec::with_capacity(members.len());
    let mut total_planned = 0_u64;
    for member in members {
        total_planned = total_planned
            .checked_add(member.size)
            .filter(|&sum| sum <= MAX_WRAPPED_IMAGE_BYTES)
            .ok_or_else(|| {
                AppError::Conflict("wrapped ZIP disk image exceeds 128 GiB extraction limit".into())
            })?;
    }
    let mut cumulative_written = 0_u64;
    let member_count = members.len();

    for (member_index, member) in members.iter().enumerate() {
        if member.filename.is_empty()
            || member.filename.contains(['/', '\\', '\0'])
            || matches!(member.filename.as_str(), "." | "..")
        {
            return Err(AppError::Conflict("unsafe wrapped image filename".into()));
        }
        let mut entry = archive
            .by_index(member.index)
            .map_err(|e| AppError::Conflict(format!("cannot open wrapped ZIP entry: {e}")))?;
        if entry.is_dir() || entry.size() != member.size {
            return Err(AppError::Conflict(
                "wrapped ZIP image member changed during extraction".into(),
            ));
        }

        on_progress(ZipExtractionProgress {
            member_index,
            member_count,
            member_name: member.filename.clone(),
            extracted_bytes: cumulative_written,
            total_bytes: total_planned,
        });
        let mut last_report = std::time::Instant::now();

        let dest = target_dir.join(&member.filename);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut output = options.open(&dest)?;
        let mut hasher = Sha256::new();
        let mut buf = [0_u8; STREAM_BUFFER_BYTES];
        let mut written = 0_u64;
        loop {
            let read = entry
                .read(&mut buf)
                .map_err(|e| AppError::Conflict(format!("ZIP decompression failed: {e}")))?;
            if read == 0 {
                break;
            }
            written = written.checked_add(read as u64).ok_or_else(|| {
                AppError::Conflict("wrapped ZIP image extraction overflow".into())
            })?;
            if written > member.size {
                let _ = fs::remove_file(&dest);
                return Err(AppError::Conflict(
                    "wrapped ZIP member exceeded declared uncompressed size".into(),
                ));
            }
            hasher.update(&buf[..read]);
            output.write_all(&buf[..read])?;
            cumulative_written = cumulative_written.saturating_add(read as u64);
            if last_report.elapsed() >= std::time::Duration::from_millis(350) {
                on_progress(ZipExtractionProgress {
                    member_index,
                    member_count,
                    member_name: member.filename.clone(),
                    extracted_bytes: cumulative_written,
                    total_bytes: total_planned,
                });
                last_report = std::time::Instant::now();
            }
        }
        if written != member.size {
            let _ = fs::remove_file(&dest);
            return Err(AppError::Conflict(
                "wrapped ZIP member truncated during extraction".into(),
            ));
        }
        output.flush()?;
        output.sync_all()?;
        let digest = format!("{:x}", hasher.finalize());
        extracted.push((member.filename.clone(), dest, written, digest));
    }

    if let Some(last) = members.last() {
        on_progress(ZipExtractionProgress {
            member_index: member_count.saturating_sub(1),
            member_count,
            member_name: last.filename.clone(),
            extracted_bytes: cumulative_written,
            total_bytes: total_planned,
        });
    }

    Ok(extracted)
}
