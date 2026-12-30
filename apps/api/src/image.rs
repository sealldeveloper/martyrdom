use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone)]
pub struct DiskImageSpec {
    pub primary: PathBuf,
    pub segments: Vec<PathBuf>,
    pub format: &'static str,
    /// Explicit TSK adapter when an extension denotes a raw-compatible
    /// container that this build cannot open natively.
    pub tsk_image_type: Option<&'static str>,
    /// Sparse VMDK is NEVER handed to a raw TSK adapter. The coordinator must
    /// prepare/resolve its verified durable representation first.
    pub requires_representation: bool,
    /// ZIP archive wrapping a single supported disk image (or segmented set)
    /// that must be safely unpacked into the source-scoped representation dir.
    pub requires_zip_extraction: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TskCatalogTextKind {
    Component,
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TskCatalogQuality {
    pub image_count: u64,
    pub volume_system_count: u64,
    pub partition_count: u64,
    pub filesystem_count: u64,
    pub file_count: u64,
    pub filesystem_file_count: u64,
}

pub fn validate_disk_image(path: &Path) -> AppResult<DiskImageSpec> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| AppError::BadRequest(format!("disk image is not accessible: {error}")))?;
    if metadata.file_type().is_symlink() {
        return Err(AppError::BadRequest(
            "disk-image source may not be a symbolic link".into(),
        ));
    }
    if !metadata.is_file() {
        return Err(AppError::BadRequest(
            "disk-image source must point to a regular file".into(),
        ));
    }

    let canonical = path.canonicalize().map_err(|error| {
        AppError::BadRequest(format!("could not canonicalize disk image: {error}"))
    })?;
    let extension = extension_lower(&canonical).ok_or_else(|| {
        AppError::BadRequest(format!(
            "unsupported disk-image format; expected {}",
            supported_image_extensions()
        ))
    })?;
    let (mut format, segmented) = classify_extension(&extension).ok_or_else(|| {
        AppError::BadRequest(format!(
            "unsupported disk-image format '.{extension}'; expected {}",
            supported_image_extensions()
        ))
    })?;
    let mut requires_zip_extraction = false;
    let tsk_image_type = if extension == "zip" {
        match crate::zip_image::validate_zip(&canonical)? {
            crate::zip_image::ZipLayout::Logical => None,
            crate::zip_image::ZipLayout::WrappedDiskImage(_) => {
                format = "ZIP wrapped disk image";
                requires_zip_extraction = true;
                None
            }
        }
    } else if is_archive(&canonical) {
        let (kind, layout) = crate::archive_image::validate_archive(&canonical)?;
        match layout {
            crate::archive_image::ArchiveLayout::Logical => {
                format = kind.format_label();
                None
            }
            crate::archive_image::ArchiveLayout::WrappedDiskImage(_) => {
                format = kind.wrapped_label();
                requires_zip_extraction = true;
                None
            }
        }
    } else {
        validate_container_compatibility(&canonical, &extension)?
    };
    let requires_representation = extension == "vmdk" && tsk_image_type.is_none();

    let mut segments = if segmented {
        collect_segments(&canonical, &extension)?
    } else {
        vec![canonical.clone()]
    };
    if segments.is_empty() {
        segments.push(canonical.clone());
    }
    let primary = segments[0].clone();
    Ok(DiskImageSpec {
        primary,
        segments,
        format,
        tsk_image_type,
        requires_representation,
        requires_zip_extraction,
    })
}

pub fn image_type_for_path(path: &Path) -> Option<&'static str> {
    if let Some(kind) = crate::archive_image::ArchiveKind::from_path(path) {
        return Some(kind.format_label());
    }
    extension_lower(path)
        .as_deref()
        .and_then(classify_extension)
        .map(|(format, _)| format)
}

pub fn supported_image_extensions() -> &'static str {
    ".img, .dd, .raw, .ntfs, .ext2/.ext3/.ext4, .fat/.fat16/.fat32/.exfat, .xfs, .squashfs/.sqsh/.sfs, .hfs/.apfs, .vfd/.flp, split .000/.001, .iso, .dmg, .sparseimage, .ad1, .zip, .7z, .ova, .tar, .tar.gz/.tgz, .tar.bz2/.tbz2, .tar.xz/.txz, .tar.zst/.tzst, .rar, .gz/.bz2/.xz/.zst, .E01/.Ex01, .aff/.afd/.afm, .vhdx, .vdi, .qcow2/.qcow, standalone supported streamOptimized/flat .vmdk, or fixed/dynamic .vhd"
}

/// Resolve a Sleuth Kit CLI executable (`tsk_loaddb`, `icat`, `fls`, `istat`,
/// `blkcat`), checking an explicit environment override first, then bundled
/// copies beside the current executable (`<exe_dir>/tsk/<name>` and
/// `<exe_dir>/<name>`), before falling back to `PATH`.
pub fn resolve_tsk_program(env_var: &str, default_name: &str) -> OsString {
    if let Some(configured) = std::env::var_os(env_var)
        && !configured.is_empty()
    {
        return configured;
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        for base in [dir.join("tsk"), dir.to_path_buf()] {
            let direct = base.join(default_name);
            if direct.is_file() {
                return direct.into_os_string();
            }
            if cfg!(windows) {
                let exe_path = direct.with_extension("exe");
                if exe_path.is_file() {
                    return exe_path.into_os_string();
                }
            }
        }
    }
    OsString::from(default_name)
}

/// Convert a canonical filesystem path into a CLI argument safe for Sleuth Kit
/// and `libewf`. On Windows, `Path::canonicalize()` returns `\\?\` verbatim
/// paths that cause `libewf` (in `tsk_loaddb`, `icat`, `fls`) to misidentify
/// multipart `.E01` images as raw files with size `-1`. Strip `\\?\` when the
/// stripped path fits in standard Win32 `MAX_PATH`.
pub fn tsk_cli_path(path: &Path) -> OsString {
    strip_windows_verbatim_for_cli(path)
}

fn strip_windows_verbatim_for_cli(path: &Path) -> OsString {
    #[cfg(windows)]
    {
        strip_verbatim_str(path)
            .map(OsString::from)
            .unwrap_or_else(|| path.as_os_str().to_owned())
    }
    #[cfg(not(windows))]
    {
        path.as_os_str().to_owned()
    }
}

#[cfg(any(windows, test))]
fn strip_verbatim_str(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        let candidate = format!(r"\\{unc}");
        if candidate.len() < 260 {
            return Some(candidate);
        }
    } else if let Some(plain) = text.strip_prefix(r"\\?\") {
        if plain.len() < 260 {
            return Some(plain.to_owned());
        }
    }
    None
}

/// Converts a raw byte string from a TSK SQLite catalog into a safe, stable
/// display value. TSK stores filesystem names in SQLite TEXT columns even when
/// the source filesystem contains non-UTF-8 bytes (for example fscrypt
/// ciphertext names). Valid, printable UTF-8 remains byte-for-byte unchanged.
/// Other values are represented reversibly as lowercase hexadecimal rather
/// than rejecting or silently omitting the catalog row.
pub fn decode_tsk_catalog_text(bytes: &[u8], kind: TskCatalogTextKind) -> String {
    match kind {
        TskCatalogTextKind::Component => decode_tsk_catalog_component(bytes),
        TskCatalogTextKind::Path => {
            if let Ok(value) = std::str::from_utf8(bytes)
                && !value.chars().any(char::is_control)
                && !value.contains("__tsk_raw_hex_")
            {
                return value.to_owned();
            }
            bytes
                .split(|byte| *byte == b'/')
                .map(decode_tsk_catalog_component)
                .collect::<Vec<_>>()
                .join("/")
        }
    }
}

fn decode_tsk_catalog_component(bytes: &[u8]) -> String {
    if let Ok(value) = std::str::from_utf8(bytes) {
        let resembles_escape = value.starts_with("__tsk_raw_hex_") && value.ends_with("__");
        if !value.chars().any(char::is_control) && !resembles_escape {
            return value.to_owned();
        }
    }

    let mut encoded = String::with_capacity(18 + bytes.len().saturating_mul(2));
    encoded.push_str("__tsk_raw_hex_");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        encoded.push(HEX[usize::from(byte >> 4)] as char);
        encoded.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    encoded.push_str("__");
    encoded
}

pub fn inspect_tsk_catalog(
    catalog_path: &Path,
    catalog_stderr: &[u8],
) -> AppResult<TskCatalogQuality> {
    let connection = rusqlite::Connection::open(catalog_path)?;
    let quality = TskCatalogQuality {
        image_count: catalog_count(&connection, "tsk_image_info", None)?,
        volume_system_count: catalog_count(&connection, "tsk_vs_info", None)?,
        partition_count: catalog_count(&connection, "tsk_vs_parts", None)?,
        filesystem_count: catalog_count(&connection, "tsk_fs_info", None)?,
        file_count: catalog_count(&connection, "tsk_files", None)?,
        filesystem_file_count: catalog_count(
            &connection,
            "tsk_files",
            Some("fs_obj_id IS NOT NULL"),
        )?,
    };

    if quality.image_count == 0 {
        return Err(AppError::Unavailable(
            "The Sleuth Kit catalog does not identify an image object".into(),
        ));
    }
    if quality.filesystem_count == 0 {
        let topology = if quality.volume_system_count > 0 || quality.partition_count > 0 {
            "recognized partition topology, but no supported filesystem"
        } else {
            "no supported filesystem or partition topology"
        };
        let stderr_lower = String::from_utf8_lossy(catalog_stderr).to_ascii_lowercase();
        let reason = if stderr_lower.contains("encryption") || stderr_lower.contains("encrypted") {
            format!("possible encrypted or locked content; {topology}")
        } else {
            topology.to_owned()
        };
        return Err(AppError::Unavailable(format!(
            "The Sleuth Kit catalog is incomplete: {reason}{}",
            bounded_catalog_diagnostic(catalog_stderr)
        )));
    }
    if quality.filesystem_file_count == 0 {
        return Err(AppError::Unavailable(format!(
            "The Sleuth Kit catalog identifies {} filesystem(s), but contains no filesystem-backed file records{}",
            quality.filesystem_count,
            bounded_catalog_diagnostic(catalog_stderr)
        )));
    }
    Ok(quality)
}

fn catalog_count(
    connection: &rusqlite::Connection,
    table: &str,
    predicate: Option<&str>,
) -> AppResult<u64> {
    let exists = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [table],
        |row| row.get::<_, bool>(0),
    )?;
    if !exists {
        return Err(AppError::Unavailable(format!(
            "The Sleuth Kit catalog is incomplete: required table '{table}' is missing"
        )));
    }
    let sql = match predicate {
        Some(predicate) => format!("SELECT COUNT(*) FROM {table} WHERE {predicate}"),
        None => format!("SELECT COUNT(*) FROM {table}"),
    };
    let count = connection.query_row(&sql, [], |row| row.get::<_, i64>(0))?;
    Ok(count.max(0) as u64)
}

fn bounded_catalog_diagnostic(stderr: &[u8]) -> String {
    let stderr = String::from_utf8_lossy(stderr);
    let detail = stderr.trim();
    if detail.is_empty() {
        return String::new();
    }
    let bounded = detail.chars().take(1_000).collect::<String>();
    format!(": {bounded}")
}

pub(crate) fn is_ad1(path: &Path) -> bool {
    extension_lower(path).as_deref() == Some("ad1")
}

pub(crate) fn is_zip(path: &Path) -> bool {
    extension_lower(path).as_deref() == Some("zip")
}

pub(crate) fn is_archive(path: &Path) -> bool {
    crate::archive_image::ArchiveKind::from_path(path).is_some()
}

pub(crate) fn is_logical_container(path: &Path) -> bool {
    is_ad1(path) || is_zip(path) || is_archive(path)
}

pub(crate) fn is_supported_inner_disk_extension(extension: &str) -> bool {
    !matches!(
        extension,
        "zip" | "7z" | "rar" | "ova" | "tar" | "tgz" | "tbz2" | "tbz" | "txz" | "tzst" | "gz" | "bz2" | "xz" | "zst"
    ) && classify_extension(extension).is_some()
}

pub(crate) fn is_ewf_extension(extension: &str) -> bool {
    ewf_segment_number(extension).is_some()
}

pub(crate) fn is_raw_segment_extension(extension: &str) -> bool {
    raw_segment_number(extension).is_some()
}

pub(crate) fn segment_info(extension: &str) -> Option<(&'static str, u32)> {
    segment_kind(extension)
}

fn extension_lower(path: &Path) -> Option<String> {
    path.extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
}

fn classify_extension(extension: &str) -> Option<(&'static str, bool)> {
    match extension {
        "img" | "dd" | "raw" | "vfd" | "flp" => Some(("Raw image", false)),
        "ntfs" => Some(("NTFS image", false)),
        "ext2" | "ext3" | "ext4" => Some(("Linux ext2/3/4 image", false)),
        "fat" | "fat12" | "fat16" | "fat32" => Some(("FAT image", false)),
        "exfat" => Some(("exFAT image", false)),
        "hfs" | "hfsplus" | "apfs" => Some(("Apple filesystem image", false)),
        "xfs" => Some(("XFS image", false)),
        "btrfs" => Some(("BTRFS image", false)),
        "udf" => Some(("UDF image", false)),
        "refs" => Some(("ReFS image", false)),
        "cpio" => Some(("CPIO initramfs image", false)),
        "squashfs" | "sqsh" | "sfs" => Some(("SquashFS image", false)),
        "bin" | "trx" | "chk" | "ubi" | "fw" | "rom" | "fd" | "itb" | "jffs2" | "cramfs"
        | "romfs" => Some(("Firmware image", false)),
        "iso" => Some(("ISO image", false)),
        "dmg" => Some(("Apple DMG image", false)),
        "sparseimage" => Some(("Apple sparse disk image", false)),
        "vhdx" => Some(("Hyper-V virtual disk (VHDX)", false)),
        "vdi" => Some(("VirtualBox disk image (VDI)", false)),
        "qcow2" | "qcow" => Some(("QEMU QCOW2 disk image", false)),
        "ad1" => Some(("AD1 logical image", false)),
        "zip" => Some(("ZIP logical image", false)),
        "7z" => Some(("7-Zip archive", false)),
        "rar" => Some(("RAR archive", false)),
        "ova" => Some(("OVA virtual appliance", false)),
        "tar" => Some(("TAR archive", false)),
        "tgz" => Some(("TAR.GZ archive", false)),
        "tbz2" | "tbz" => Some(("TAR.BZ2 archive", false)),
        "txz" => Some(("TAR.XZ archive", false)),
        "tzst" => Some(("TAR.ZST archive", false)),
        "gz" => Some(("GZIP compressed image", false)),
        "bz2" => Some(("BZIP2 compressed image", false)),
        "xz" => Some(("XZ compressed image", false)),
        "zst" => Some(("ZSTD compressed image", false)),
        "aff" => Some(("AFF image", false)),
        "afd" => Some(("AFF segmented image", false)),
        "afm" => Some(("AFF metadata image", false)),
        "vmdk" => Some((
            "VMware disk candidate (representation required for sparse)",
            false,
        )),
        "vhd" => Some(("Virtual hard disk (VHD)", false)),
        value if ewf_segment_number(value).is_some() => Some(("Expert Witness image", true)),
        value if raw_segment_number(value).is_some() => Some(("Split raw image", true)),
        _ => None,
    }
}

fn validate_container_compatibility(
    path: &Path,
    extension: &str,
) -> AppResult<Option<&'static str>> {
    match extension {
        "vhd" => {
            let metadata = fs::metadata(path)?;
            if metadata.len() >= 512 {
                use std::io::{Read, Seek, SeekFrom};
                let mut file = fs::File::open(path)?;
                file.seek(SeekFrom::End(-512))?;
                let mut footer = [0_u8; 512];
                file.read_exact(&mut footer)?;
                if &footer[..8] == b"conectix" {
                    let data_offset = u64::from_be_bytes(footer[16..24].try_into().unwrap());
                    let disk_type = u32::from_be_bytes(footer[60..64].try_into().unwrap());
                    if disk_type == 3 && data_offset != u64::MAX {
                        if data_offset.checked_add(1024).is_none_or(|e| e > metadata.len()) {
                            return Err(AppError::BadRequest(
                                "dynamic VHD header offset is outside the image bounds".into(),
                            ));
                        }
                        file.seek(SeekFrom::Start(data_offset))?;
                        let mut magic = [0_u8; 8];
                        file.read_exact(&mut magic)?;
                        if &magic != b"cxsparse" {
                            return Err(AppError::BadRequest(
                                "dynamic VHD is missing a valid cxsparse header".into(),
                            ));
                        }
                        return Ok(Some("vhd"));
                    }
                    if disk_type == 4 {
                        return Err(AppError::BadRequest(
                            "differencing VHD parent chains are not supported".into(),
                        ));
                    }
                    if data_offset != u64::MAX && disk_type != 2 {
                        return Err(AppError::BadRequest(format!(
                            "unsupported VHD disk type ({disk_type})"
                        )));
                    }
                }
            }
            Ok(Some("raw"))
        }
        "vmdk" => {
            use std::io::Read;
            let mut prefix = [0_u8; 512];
            let mut options = fs::OpenOptions::new();
            options.read(true);
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let read = options.open(path)?.read(&mut prefix)?;
            if prefix[..read].starts_with(b"KDMV") {
                let size = fs::metadata(path)?.len();
                if read < 512 || size < 1024 {
                    return Err(AppError::BadRequest(
                        "unsupported or truncated sparse VMDK container".into(),
                    ));
                }
                let version = u32::from_le_bytes(prefix[4..8].try_into().unwrap());
                let flags = u32::from_le_bytes(prefix[8..12].try_into().unwrap());
                let sectors = u64::from_le_bytes(prefix[12..20].try_into().unwrap());
                let grain_size = u64::from_le_bytes(prefix[20..28].try_into().unwrap());
                let compression = u16::from_le_bytes(prefix[77..79].try_into().unwrap());
                if version == 0
                    || version > 3
                    || compression > 1
                    || sectors == 0
                    || sectors > 512 * 1024 * 1024 * 1024 / 512
                {
                    return Err(AppError::BadRequest(
                        "unsupported or oversized sparse VMDK dialect".into(),
                    ));
                }
                // Stream-optimized VMDK headers whose grainSize is deferred (0)
                // rely on a verified derived RAW representation rather than
                // direct grain-table lookup.
                if grain_size == 0 {
                    if version == 3 && (flags & 0x30000) == 0x30000 && compression == 1 {
                        return Ok(None);
                    }
                    return Err(AppError::BadRequest(
                        "unsupported or oversized sparse VMDK dialect".into(),
                    ));
                }
                // Pure-Rust `VmdkSparseImage` reads monolithic and streamOptimized
                // KDMV images directly across all platforms without conversion.
                return Ok(Some("vmdk"));
            }
            if prefix[..read]
                .windows(b"# Disk DescriptorFile".len())
                .any(|window| window == b"# Disk DescriptorFile")
            {
                return Err(AppError::BadRequest(
                    "external descriptor VMDK chains are unsupported".into(),
                ));
            }
            Ok(Some("raw"))
        }
        "dmg" => {
            use std::io::Read;
            let mut magic = [0u8; 8];
            if let Ok(mut f) = fs::File::open(path)
                && f.read_exact(&mut magic).is_ok()
                && &magic == b"encrcdsa"
            {
                return Err(AppError::BadRequest(
                    "encrypted Apple DMG container (encrcdsa); decrypt the DMG or run the Apple DMG password recovery technique first".into(),
                ));
            }
            Ok(Some("dmg"))
        }
        "sparseimage" => {
            use std::io::Read;
            let size = fs::metadata(path)?.len();
            let mut magic = [0u8; 4];
            let mut f = fs::File::open(path)?;
            if size < 4096 || f.read_exact(&mut magic).is_err() || &magic != b"sprs" {
                return Err(AppError::BadRequest(
                    "invalid or truncated Apple sparseimage container".into(),
                ));
            }
            Ok(Some("sparseimage"))
        }
        "vhdx" => {
            use std::io::Read;
            let size = fs::metadata(path)?.len();
            let mut magic = [0u8; 8];
            let mut f = fs::File::open(path)?;
            if size < 0x50000 || f.read_exact(&mut magic).is_err() || &magic != b"vhdxfile" {
                return Err(AppError::BadRequest(
                    "invalid or truncated VHDX container".into(),
                ));
            }
            Ok(Some("vhdx"))
        }
        "vdi" => {
            use std::io::Read;
            let size = fs::metadata(path)?.len();
            let mut hdr = [0u8; 0x48];
            let mut f = fs::File::open(path)?;
            if size < 512
                || f.read_exact(&mut hdr).is_err()
                || u32::from_le_bytes(hdr[0x40..0x44].try_into().unwrap()) != 0xBEDA_107F
            {
                return Err(AppError::BadRequest(
                    "invalid or truncated VirtualBox VDI container".into(),
                ));
            }
            Ok(Some("vdi"))
        }
        "qcow2" | "qcow" => {
            use std::io::Read;
            let size = fs::metadata(path)?.len();
            let mut magic = [0u8; 4];
            let mut f = fs::File::open(path)?;
            if size < 72 || f.read_exact(&mut magic).is_err() || &magic != b"QFI\xfb" {
                return Err(AppError::BadRequest(
                    "invalid or truncated QCOW2 container".into(),
                ));
            }
            Ok(Some("qcow2"))
        }
        _ => Ok(None),
    }
}

fn collect_segments(selected: &Path, selected_extension: &str) -> AppResult<Vec<PathBuf>> {
    let parent = selected
        .parent()
        .ok_or_else(|| AppError::BadRequest("disk-image segment has no parent directory".into()))?;
    let stem = selected
        .file_stem()
        .map(|value| value.to_string_lossy().to_string())
        .ok_or_else(|| AppError::BadRequest("disk-image segment has no file stem".into()))?;
    let selected_kind = segment_kind(selected_extension)
        .ok_or_else(|| AppError::BadRequest("invalid disk-image segment extension".into()))?;
    let mut segments = Vec::new();

    for entry in fs::read_dir(parent)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        let candidate_stem = path
            .file_stem()
            .map(|value| value.to_string_lossy())
            .unwrap_or_default();
        if !candidate_stem.eq_ignore_ascii_case(&stem) {
            continue;
        }
        let Some(extension) = extension_lower(&path) else {
            continue;
        };
        let Some((kind, number)) = segment_kind(&extension) else {
            continue;
        };
        if kind != selected_kind.0 {
            continue;
        }
        segments.push((number, path.canonicalize()?));
    }

    segments.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    segments.dedup_by(|left, right| left.1 == right.1);
    let first_num = segments.first().map(|entry| entry.0);
    let valid_first = if selected_kind.0 == "raw" {
        matches!(first_num, Some(0) | Some(1))
    } else {
        first_num == Some(1)
    };
    if !valid_first {
        return Err(AppError::BadRequest(format!(
            "the first {} segment is missing (expected .{})",
            selected_kind.0,
            match selected_kind.0 {
                "ewf" => "E01",
                "logical-ewf" => "Ex01",
                _ => "001",
            }
        )));
    }
    Ok(segments.into_iter().map(|(_, path)| path).collect())
}

fn segment_kind(extension: &str) -> Option<(&'static str, u32)> {
    if let Some(number) = ewf_segment_number(extension) {
        let kind = if extension.starts_with("ex") {
            "logical-ewf"
        } else {
            "ewf"
        };
        return Some((kind, number));
    }
    raw_segment_number(extension).map(|number| ("raw", number))
}

fn ewf_segment_number(extension: &str) -> Option<u32> {
    let digits = extension
        .strip_prefix("ex")
        .or_else(|| extension.strip_prefix('e'))?;
    if digits.len() < 2 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn raw_segment_number(extension: &str) -> Option<u32> {
    if extension.len() < 3 || !extension.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    extension.parse().ok()
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn strips_windows_verbatim_prefix_for_tsk_cli_paths() {
        assert_eq!(
            strip_verbatim_str(Path::new(r"\\?\D:\Downloads\Laptop1Final.E01")).as_deref(),
            Some(r"D:\Downloads\Laptop1Final.E01")
        );
        assert_eq!(
            strip_verbatim_str(Path::new(r"\\?\UNC\server\share\disk.E01")).as_deref(),
            Some(r"\\server\share\disk.E01")
        );
        assert_eq!(
            strip_verbatim_str(Path::new(r"D:\Downloads\Laptop1Final.E01")),
            None
        );
        let long = format!(r"\\?\D:\{}\disk.E01", "a".repeat(260));
        assert_eq!(strip_verbatim_str(Path::new(&long)), None);
    }

    #[test]
    fn orders_ewf_segments_from_any_selected_member() {
        let temp = tempdir().unwrap();
        for name in ["evidence.E03", "evidence.E01", "evidence.E02"] {
            fs::write(temp.path().join(name), b"segment").unwrap();
        }
        let spec = validate_disk_image(&temp.path().join("evidence.E02")).unwrap();
        assert_eq!(spec.format, "Expert Witness image");
        assert_eq!(spec.segments.len(), 3);
        assert!(spec.primary.ends_with("evidence.E01"));
        assert!(spec.segments[2].ends_with("evidence.E03"));
    }

    #[test]
    fn accepts_ntfs_disk_image_extension() {
        let temp = tempdir().unwrap();
        let lower = temp.path().join("challenge.ntfs");
        fs::write(&lower, vec![0_u8; 4096]).unwrap();
        let spec = validate_disk_image(&lower).unwrap();
        assert_eq!(spec.format, "NTFS image");
        assert_eq!(spec.segments, vec![lower.canonicalize().unwrap()]);
        assert_eq!(spec.tsk_image_type, None);
        assert!(!spec.requires_representation);
        assert!(!spec.requires_zip_extraction);
        assert_eq!(image_type_for_path(Path::new("VOLUME.NTFS")), Some("NTFS image"));
    }

    #[test]
    fn rejects_unknown_or_incomplete_images() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("evidence.zip"), b"not an image").unwrap();
        assert!(validate_disk_image(&temp.path().join("evidence.zip")).is_err());
        fs::write(temp.path().join("evidence.E02"), b"segment").unwrap();
        assert!(validate_disk_image(&temp.path().join("evidence.E02")).is_err());
        fs::write(temp.path().join("evidence.vhdx"), b"vhdxfile").unwrap();
        assert!(validate_disk_image(&temp.path().join("evidence.vhdx")).is_err());
    }

    #[test]
    fn accepts_fixed_and_dynamic_vhd_and_rejects_differencing_vhd() {
        let temp = tempdir().unwrap();
        let fixed = temp.path().join("fixed.vhd");
        let mut bytes = vec![0_u8; 1_024];
        bytes[512..520].copy_from_slice(b"conectix");
        bytes[528..536].copy_from_slice(&u64::MAX.to_be_bytes());
        bytes[572..576].copy_from_slice(&2_u32.to_be_bytes());
        fs::write(&fixed, &bytes).unwrap();
        let spec = validate_disk_image(&fixed).unwrap();
        assert_eq!(spec.tsk_image_type, Some("raw"));

        let dynamic = temp.path().join("dynamic.vhd");
        let mut dyn_bytes = vec![0_u8; 2_048];
        dyn_bytes[0..8].copy_from_slice(b"conectix");
        dyn_bytes[512..520].copy_from_slice(b"cxsparse");
        let ftr = dyn_bytes.len() - 512;
        dyn_bytes[ftr..ftr + 8].copy_from_slice(b"conectix");
        dyn_bytes[ftr + 16..ftr + 24].copy_from_slice(&512_u64.to_be_bytes());
        dyn_bytes[ftr + 60..ftr + 64].copy_from_slice(&3_u32.to_be_bytes());
        fs::write(&dynamic, &dyn_bytes).unwrap();
        let dyn_spec = validate_disk_image(&dynamic).unwrap();
        assert_eq!(dyn_spec.tsk_image_type, Some("vhd"));

        let diff = temp.path().join("differencing.vhd");
        dyn_bytes[ftr + 60..ftr + 64].copy_from_slice(&4_u32.to_be_bytes());
        fs::write(&diff, &dyn_bytes).unwrap();
        let error = validate_disk_image(&diff).unwrap_err().to_string();
        assert!(error.contains("differencing VHD"));
    }

    #[test]
    fn rejects_native_vmdk_containers_but_accepts_flat_extents_as_raw() {
        let temp = tempdir().unwrap();
        let sparse = temp.path().join("sparse.vmdk");
        fs::write(&sparse, b"KDMV sparse content").unwrap();
        assert!(validate_disk_image(&sparse).is_err());

        let flat = temp.path().join("flat.vmdk");
        fs::write(&flat, vec![0_u8; 4096]).unwrap();
        assert_eq!(
            validate_disk_image(&flat).unwrap().tsk_image_type,
            Some("raw")
        );
    }

    fn synthetic_catalog(
        path: &Path,
        volume_systems: u64,
        partitions: u64,
        filesystems: u64,
        filesystem_files: u64,
    ) {
        let connection = rusqlite::Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE tsk_image_info(obj_id INTEGER);\
                 CREATE TABLE tsk_vs_info(obj_id INTEGER);\
                 CREATE TABLE tsk_vs_parts(obj_id INTEGER);\
                 CREATE TABLE tsk_fs_info(obj_id INTEGER);\
                 CREATE TABLE tsk_files(obj_id INTEGER, fs_obj_id INTEGER);\
                 INSERT INTO tsk_image_info VALUES(1);",
            )
            .unwrap();
        for value in 0..volume_systems {
            connection
                .execute("INSERT INTO tsk_vs_info VALUES(?1)", [value as i64])
                .unwrap();
        }
        for value in 0..partitions {
            connection
                .execute("INSERT INTO tsk_vs_parts VALUES(?1)", [value as i64])
                .unwrap();
        }
        for value in 0..filesystems {
            connection
                .execute("INSERT INTO tsk_fs_info VALUES(?1)", [value as i64])
                .unwrap();
        }
        connection
            .execute("INSERT INTO tsk_files VALUES(1,NULL)", [])
            .unwrap();
        for value in 0..filesystem_files {
            connection
                .execute("INSERT INTO tsk_files VALUES(?1,1)", [(value + 2) as i64])
                .unwrap();
        }
    }

    #[test]
    fn preserves_printable_utf8_tsk_catalog_text() {
        assert_eq!(
            decode_tsk_catalog_text("資料.txt".as_bytes(), TskCatalogTextKind::Component),
            "資料.txt"
        );
        assert_eq!(
            decode_tsk_catalog_text(b"/Users/Alice/file.txt", TskCatalogTextKind::Path),
            "/Users/Alice/file.txt"
        );
    }

    #[test]
    fn escapes_non_utf8_and_control_tsk_catalog_text_reversibly() {
        assert_eq!(
            decode_tsk_catalog_text(&[0x41, 0xff, 0x00], TskCatalogTextKind::Component),
            "__tsk_raw_hex_41ff00__"
        );
        assert_eq!(
            decode_tsk_catalog_text(b"/lost+found/\xff\x00/child", TskCatalogTextKind::Path),
            "/lost+found/__tsk_raw_hex_ff00__/child"
        );
        assert_eq!(
            decode_tsk_catalog_text(b"__tsk_raw_hex_ff__", TskCatalogTextKind::Component),
            "__tsk_raw_hex_5f5f74736b5f7261775f6865785f66665f5f__"
        );
    }

    #[test]
    fn rejects_successful_empty_tsk_catalog_without_topology() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("empty.sqlite");
        synthetic_catalog(&catalog, 0, 0, 0, 0);
        let error = inspect_tsk_catalog(&catalog, b"Cannot determine file system type")
            .unwrap_err()
            .to_string();
        assert!(error.contains("no supported filesystem or partition topology"));
        assert!(error.contains("Cannot determine file system type"));
    }

    #[test]
    fn identifies_possible_encrypted_or_locked_content() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("encrypted.sqlite");
        synthetic_catalog(&catalog, 0, 0, 0, 0);
        let error = inspect_tsk_catalog(&catalog, b"Possible encryption detected (High entropy)")
            .unwrap_err()
            .to_string();
        assert!(error.contains("possible encrypted or locked content"));
    }

    #[test]
    fn distinguishes_partition_topology_without_supported_filesystem() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("partitioned.sqlite");
        synthetic_catalog(&catalog, 1, 3, 0, 0);
        let error = inspect_tsk_catalog(&catalog, b"").unwrap_err().to_string();
        assert!(error.contains("recognized partition topology"));
        assert!(error.contains("no supported filesystem"));
    }

    #[test]
    fn accepts_catalog_with_filesystem_backed_records() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("valid.sqlite");
        synthetic_catalog(&catalog, 1, 3, 1, 2);
        let quality = inspect_tsk_catalog(&catalog, b"non-fatal warning").unwrap();
        assert_eq!(quality.filesystem_count, 1);
        assert_eq!(quality.file_count, 3);
        assert_eq!(quality.filesystem_file_count, 2);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires installed tsk_loaddb and mkfs.vfat executables"]
    fn installed_tsk_accepts_fat_and_rejects_successful_empty_catalog() {
        use std::process::Command;

        if Command::new("tsk_loaddb").arg("-V").output().is_err()
            || Command::new("mkfs.vfat").arg("--help").output().is_err()
        {
            return;
        }
        let temp = tempdir().unwrap();
        let valid_image = temp.path().join("valid.img");
        fs::File::create(&valid_image)
            .unwrap()
            .set_len(4 * 1024 * 1024)
            .unwrap();
        assert!(
            Command::new("mkfs.vfat")
                .arg(&valid_image)
                .status()
                .unwrap()
                .success()
        );
        let valid_catalog = temp.path().join("valid.sqlite");
        let valid_output = Command::new("tsk_loaddb")
            .arg("-d")
            .arg(&valid_catalog)
            .arg(&valid_image)
            .output()
            .unwrap();
        assert!(valid_output.status.success());
        assert!(inspect_tsk_catalog(&valid_catalog, &valid_output.stderr).is_ok());

        let unknown_image = temp.path().join("unknown.img");
        fs::write(&unknown_image, vec![0xA5_u8; 1024 * 1024]).unwrap();
        let unknown_catalog = temp.path().join("unknown.sqlite");
        let unknown_output = Command::new("tsk_loaddb")
            .arg("-d")
            .arg(&unknown_catalog)
            .arg(&unknown_image)
            .output()
            .unwrap();
        assert!(unknown_output.status.success());
        let error = inspect_tsk_catalog(&unknown_catalog, &unknown_output.stderr)
            .unwrap_err()
            .to_string();
        assert!(error.contains("no supported filesystem or partition topology"));
    }
}
