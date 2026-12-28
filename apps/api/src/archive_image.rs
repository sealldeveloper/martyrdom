//! Read-only multi-format archive container support for disk-image sources
//! (`.7z`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, `.tar.xz`/`.txz`,
//! `.tar.zst`/`.tzst`, `.rar`, `.gz`, `.bz2`, `.xz`, `.zst`).
//!
//! - `.tar`, `.tar.gz`/`.tgz`, and `.gz` are parsed 100% in pure Rust via
//!   built-in USTAR/PAX/GNU tar parsing and `flate2`.
//! - `.7z`, `.rar`, `.bz2`, `.xz`, `.zst` (and their `.tar.*` variants) use
//!   strictly read-only, non-interactive host stream tools (`7z`/`7zz`/`7za`,
//!   `unrar`, `bzip2`, `xz`, `zstd`) with fail-closed encryption, symlink,
//!   path-traversal, and size-bound guards.
//!
//! Supports both:
//! 1. Logical archive collections: indexed into `tsk.sqlite` with integer-named
//!    cached regular-file blobs (immune to ZipSlip, symlinks, Windows reserved
//!    names, colons, and `MAX_PATH` limits) for O(1) random-access reads.
//! 2. Wrapped disk images: single verified forensic disk images (or segmented
//!    EWF/raw sets) unpacked safely into the source-scoped representation dir.

use std::{
    collections::{BTreeMap, HashSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Child, Stdio},
};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

use crate::{
    error::{AppError, AppResult},
    zip_image::{
        MAX_WRAPPED_IMAGE_BYTES, MAX_ZIP_ENTRIES, ZipExtractionProgress, is_acquisition_sidecar,
        is_macosx_clutter, looks_like_wrapped_disk_header, normalize_zip_path, open_readonly,
    },
};

const STREAM_BUFFER_BYTES: usize = 256 * 1024;
pub(crate) const MAX_LOGICAL_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchiveKind {
    Tar,
    Ova,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    SevenZip,
    Rar,
}

impl ArchiveKind {
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
            return Some(Self::TarGz);
        }
        if name.ends_with(".tar.bz2") || name.ends_with(".tbz2") || name.ends_with(".tbz") {
            return Some(Self::TarBz2);
        }
        if name.ends_with(".tar.xz") || name.ends_with(".txz") {
            return Some(Self::TarXz);
        }
        if name.ends_with(".tar.zst") || name.ends_with(".tzst") {
            return Some(Self::TarZst);
        }
        let ext = path.extension()?.to_string_lossy().to_ascii_lowercase();
        match ext.as_str() {
            "tar" => Some(Self::Tar),
            "ova" => Some(Self::Ova),
            "gz" => Some(Self::Gzip),
            "bz2" => Some(Self::Bzip2),
            "xz" => Some(Self::Xz),
            "zst" => Some(Self::Zstd),
            "7z" => Some(Self::SevenZip),
            "rar" => Some(Self::Rar),
            _ => None,
        }
    }

    pub(crate) fn format_label(self) -> &'static str {
        match self {
            Self::Tar => "TAR archive",
            Self::Ova => "OVA virtual appliance",
            Self::TarGz => "TAR.GZ archive",
            Self::TarBz2 => "TAR.BZ2 archive",
            Self::TarXz => "TAR.XZ archive",
            Self::TarZst => "TAR.ZST archive",
            Self::Gzip => "GZIP compressed image",
            Self::Bzip2 => "BZIP2 compressed image",
            Self::Xz => "XZ compressed image",
            Self::Zstd => "ZSTD compressed image",
            Self::SevenZip => "7-Zip archive",
            Self::Rar => "RAR archive",
        }
    }

    pub(crate) fn wrapped_label(self) -> &'static str {
        match self {
            Self::SevenZip => "7-Zip wrapped disk image",
            Self::Rar => "RAR wrapped disk image",
            Self::Tar | Self::TarGz | Self::TarBz2 | Self::TarXz | Self::TarZst => {
                "TAR wrapped disk image"
            }
            Self::Ova => "OVA virtual disk image",
            Self::Gzip | Self::Bzip2 | Self::Xz | Self::Zstd => "Compressed disk image",
        }
    }

    fn is_single_stream(self) -> bool {
        matches!(self, Self::Gzip | Self::Bzip2 | Self::Xz | Self::Zstd)
    }

    fn is_tar_family(self) -> bool {
        matches!(
            self,
            Self::Tar | Self::Ova | Self::TarGz | Self::TarBz2 | Self::TarXz | Self::TarZst
        )
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ArchiveEntry {
    pub index: Option<usize>,
    pub path: String,
    pub directory: bool,
    pub size: u64,
    pub modified: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WrappedArchiveMember {
    /// Original archive path (needed by `7z` / `tar` extraction) or virtual name for single streams.
    pub raw_path: String,
    pub filename: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ArchiveLayout {
    Logical,
    WrappedDiskImage(Vec<WrappedArchiveMember>),
}

/// Stripped inner filename for single-file compression (`.gz`, `.bz2`, `.xz`, `.zst`),
/// e.g. `challenge.ntfs.gz` -> `challenge.ntfs`.
fn stripped_stream_filename(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_string_lossy().trim().to_owned();
    if stem.is_empty() || stem == "." || stem == ".." || stem.contains(['/', '\\', '\0']) {
        return None;
    }
    Some(stem)
}

/// Returns the inner filename when `path` is a single-stream compressed file
/// (`.gz`, `.bz2`, `.xz`, `.zst`) and NOT a tar archive (`.tar.gz`, etc.).
pub(crate) fn compressed_stream_inner_name(path: &Path) -> Option<String> {
    match ArchiveKind::from_path(path)? {
        ArchiveKind::Gzip | ArchiveKind::Bzip2 | ArchiveKind::Xz | ArchiveKind::Zstd => {
            stripped_stream_filename(path)
        }
        _ => None,
    }
}

/// Decompresses a single-stream compressed file (`.gz`, `.bz2`, `.xz`, `.zst`)
/// into `dst` atomically via a sibling `.tmp` file, enforcing `max_bytes`.
pub(crate) fn decompress_single_stream_to_file(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
) -> AppResult<u64> {
    let kind = ArchiveKind::from_path(src).filter(|k| {
        matches!(
            k,
            ArchiveKind::Gzip | ArchiveKind::Bzip2 | ArchiveKind::Xz | ArchiveKind::Zstd
        )
    }).ok_or_else(|| AppError::BadRequest("unsupported compressed stream format".into()))?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dst.with_extension("tmp");
    let mut reader = spawn_decompressor(kind, src).map_err(AppError::BadRequest)?;
    let mut out = fs::File::create(&tmp)?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut written = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(AppError::BadRequest(format!(
                    "failed to decompress memory stream: {e}"
                )));
            }
        };
        written = written.saturating_add(n as u64);
        if written > max_bytes {
            let _ = fs::remove_file(&tmp);
            return Err(AppError::BadRequest(format!(
                "decompressed memory dump exceeds safety limit ({} GiB)",
                max_bytes / (1024 * 1024 * 1024)
            )));
        }
        if let Err(e) = out.write_all(&buf[..n]) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    out.flush()?;
    drop(out);
    if written == 0 {
        let _ = fs::remove_file(&tmp);
        return Err(AppError::BadRequest(
            "compressed memory dump stream is empty".into(),
        ));
    }
    fs::rename(&tmp, dst)?;
    Ok(written)
}

fn find_program(candidates: &[&str]) -> Option<OsString> {
    for name in candidates {
        let mut cmd = crate::background_command(name);
        cmd.arg("--help")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if cmd.status().is_ok() {
            return Some(OsString::from(name));
        }
    }
    #[cfg(windows)]
    {
        for extra in [
            r"C:\Program Files\7-Zip\7z.exe",
            r"C:\Program Files (x86)\7-Zip\7z.exe",
        ] {
            if candidates.iter().any(|c| c.starts_with("7z")) && Path::new(extra).is_file() {
                return Some(OsString::from(extra));
            }
        }
    }
    None
}

fn resolve_7z() -> Result<OsString, String> {
    find_program(&["7z", "7zz", "7za"]).ok_or_else(|| {
        "7-Zip CLI (`7z`, `7zz`, or `7za`) is required to inspect this archive format".to_owned()
    })
}

fn spawn_decompressor(kind: ArchiveKind, path: &Path) -> Result<Box<dyn Read>, String> {
    match kind {
        ArchiveKind::Tar | ArchiveKind::Ova => {
            let file = open_readonly(path)?;
            Ok(Box::new(io::BufReader::new(file)))
        }
        ArchiveKind::TarGz | ArchiveKind::Gzip => {
            let file = open_readonly(path)?;
            Ok(Box::new(GzDecoder::new(io::BufReader::new(file))))
        }
        ArchiveKind::TarBz2 | ArchiveKind::Bzip2 => {
            let prog = find_program(&["bzip2", "pbzip2", "lbzip2"]);
            if let Some(p) = prog {
                spawn_stdout_reader(&p, &["-dc", "--"], path)
            } else {
                let p = resolve_7z()?;
                spawn_7z_single_stdout(&p, path)
            }
        }
        ArchiveKind::TarXz | ArchiveKind::Xz => {
            let prog = find_program(&["xz", "unxz"]);
            if let Some(p) = prog {
                spawn_stdout_reader(&p, &["-dc", "--"], path)
            } else {
                let p = resolve_7z()?;
                spawn_7z_single_stdout(&p, path)
            }
        }
        ArchiveKind::TarZst | ArchiveKind::Zstd => {
            let prog = find_program(&["zstd", "unzstd"]).ok_or_else(|| {
                "zstd CLI (`zstd`) is required to decompress `.zst` / `.tar.zst` archives"
                    .to_owned()
            })?;
            spawn_stdout_reader(&prog, &["-dc", "--"], path)
        }
        ArchiveKind::SevenZip | ArchiveKind::Rar => {
            Err("stream decompression not applicable to indexed archive".into())
        }
    }
}

struct ChildStdoutReader {
    child: Child,
    stdout: std::process::ChildStdout,
}

impl Read for ChildStdoutReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl Drop for ChildStdoutReader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_stdout_reader(
    program: &OsString,
    args: &[&str],
    path: &Path,
) -> Result<Box<dyn Read>, String> {
    let mut cmd = crate::background_command(program);
    for a in args {
        cmd.arg(a);
    }
    cmd.arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch archive decompressor: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "archive decompressor stdout unavailable".to_owned())?;
    Ok(Box::new(ChildStdoutReader { child, stdout }))
}

fn spawn_7z_single_stdout(program: &OsString, path: &Path) -> Result<Box<dyn Read>, String> {
    let mut cmd = crate::background_command(program);
    cmd.args(["x", "-so", "-p", "-bd", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch 7-Zip decompressor: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "7-Zip stdout unavailable".to_owned())?;
    Ok(Box::new(ChildStdoutReader { child, stdout }))
}

// ---------------------------------------------------------------------------
// Built-in pure-Rust USTAR / PAX / GNU LongName TAR streaming parser
// ---------------------------------------------------------------------------

struct TarMemberMeta {
    raw_path: String,
    normalized_path: String,
    directory: bool,
    is_regular: bool,
    size: u64,
    modified: Option<i64>,
    prefix: Vec<u8>,
}

fn parse_tar_octal(field: &[u8]) -> u64 {
    // Handle GNU base-256 binary encoding (high bit 0x80 set).
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        let mut val = u64::from(field[0] & 0x7F);
        for &b in &field[1..] {
            val = (val << 8) | u64::from(b);
        }
        return val;
    }
    let s = std::str::from_utf8(field)
        .unwrap_or("")
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    u64::from_str_radix(s, 8).unwrap_or(0)
}

fn read_exact_or_eof(reader: &mut dyn Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TAR stream",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn skip_exact(reader: &mut dyn Read, mut n: u64) -> io::Result<()> {
    let mut scratch = [0u8; STREAM_BUFFER_BYTES];
    while n > 0 {
        let want = (n as usize).min(scratch.len());
        let got = reader.read(&mut scratch[..want])?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated TAR payload",
            ));
        }
        n -= got as u64;
    }
    Ok(())
}

#[derive(Default)]
struct PaxOverrides {
    path: Option<String>,
    size: Option<u64>,
}

fn parse_pax_headers(data: &[u8]) -> PaxOverrides {
    let mut out = PaxOverrides::default();
    let mut pos = 0usize;
    while pos < data.len() {
        let rest = &data[pos..];
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&rest[..sp]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > data.len() {
            break;
        }
        let rec = &data[pos + sp + 1..pos + rec_len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(val) = rec.strip_prefix(b"path=") {
            out.path = Some(String::from_utf8_lossy(val).into_owned());
        } else if let Some(val) = rec.strip_prefix(b"size=")
            && let Ok(s) = std::str::from_utf8(val)
            && let Ok(n) = s.trim().parse::<u64>()
        {
            out.size = Some(n);
        }
        pos += rec_len;
    }
    out
}

fn scan_tar_stream<F>(
    reader: &mut dyn Read,
    capture_prefix_len: usize,
    mut on_member: F,
) -> Result<(), String>
where
    F: FnMut(TarMemberMeta, &mut dyn Read) -> Result<bool, String>,
{
    let mut header = [0u8; 512];
    let mut next_long_name: Option<String> = None;
    let mut pax = PaxOverrides::default();
    let mut seen_count = 0usize;

    loop {
        match read_exact_or_eof(reader, &mut header) {
            Ok(false) => break,
            Ok(true) => {}
            Err(e) => return Err(format!("invalid TAR header: {e}")),
        }
        if header.iter().all(|&b| b == 0) {
            break;
        }
        seen_count += 1;
        if seen_count > MAX_ZIP_ENTRIES {
            return Err(format!(
                "TAR archive exceeds maximum entry limit ({MAX_ZIP_ENTRIES})"
            ));
        }

        let typeflag = header[156];
        let header_size = parse_tar_octal(&header[124..136]);
        let size = if matches!(typeflag, b'L' | b'x' | b'g') {
            header_size
        } else {
            pax.size.take().unwrap_or(header_size)
        };
        let mtime_raw = parse_tar_octal(&header[136..148]);
        let modified = (mtime_raw > 0 && mtime_raw <= i64::MAX as u64).then_some(mtime_raw as i64);
        let pad = (512 - (size % 512)) % 512;

        // GNU long name ('L') or PAX extended header ('x')
        if typeflag == b'L' || typeflag == b'x' || typeflag == b'g' {
            let cap = (size as usize).min(1024 * 1024);
            let mut buf = vec![0u8; cap];
            if size as usize == cap {
                if let Err(e) = read_exact_or_eof(reader, &mut buf) {
                    return Err(format!("invalid TAR extended header: {e}"));
                }
                if typeflag == b'L' {
                    let trimmed = buf.split(|&b| b == 0).next().unwrap_or(&buf);
                    next_long_name = Some(String::from_utf8_lossy(trimmed).into_owned());
                } else if typeflag == b'x' {
                    pax = parse_pax_headers(&buf);
                }
            } else {
                skip_exact(reader, size).map_err(|e| format!("TAR skip error: {e}"))?;
            }
            if pad > 0 {
                skip_exact(reader, pad).map_err(|e| format!("TAR pad skip error: {e}"))?;
            }
            continue;
        }

        let raw_path = if let Some(p) = pax.path.take() {
            next_long_name = None;
            p
        } else if let Some(l) = next_long_name.take() {
            l
        } else {
            let name_bytes = header[0..100].split(|&b| b == 0).next().unwrap_or(&[]);
            let prefix_bytes = if &header[257..262] == b"ustar" {
                header[345..500].split(|&b| b == 0).next().unwrap_or(&[])
            } else {
                &[]
            };
            if !prefix_bytes.is_empty() {
                format!(
                    "{}/{}",
                    String::from_utf8_lossy(prefix_bytes),
                    String::from_utf8_lossy(name_bytes)
                )
            } else {
                String::from_utf8_lossy(name_bytes).into_owned()
            }
        };

        let is_dir = typeflag == b'5' || raw_path.ends_with('/');
        let is_regular = matches!(typeflag, b'0' | 0 | b'7');
        let is_symlink_or_special = matches!(typeflag, b'1' | b'2' | b'3' | b'4' | b'6');

        if is_symlink_or_special || (!is_dir && !is_regular) {
            if size + pad > 0 {
                skip_exact(reader, size + pad).map_err(|e| format!("TAR skip error: {e}"))?;
            }
            continue;
        }

        let (normalized_path, explicit_dir) = normalize_zip_path(&raw_path)?;
        if normalized_path.is_empty() {
            if size + pad > 0 {
                skip_exact(reader, size + pad).map_err(|e| format!("TAR skip error: {e}"))?;
            }
            continue;
        }

        let mut limited = reader.take(size);
        let mut prefix = Vec::new();
        let consumed_by_callback = if capture_prefix_len > 0 && is_regular {
            let want = capture_prefix_len.min(size as usize);
            prefix.resize(want, 0);
            let mut got = 0;
            while got < want {
                match limited.read(&mut prefix[got..]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(format!("TAR prefix read error: {e}")),
                }
            }
            prefix.truncate(got);
            false
        } else {
            true
        };

        let meta = TarMemberMeta {
            raw_path,
            normalized_path,
            directory: is_dir || explicit_dir,
            is_regular: is_regular && !is_dir && !explicit_dir,
            size,
            modified,
            prefix,
        };
        let keep_going = if consumed_by_callback {
            on_member(meta, &mut limited)?
        } else {
            let mut empty = io::empty();
            on_member(meta, &mut empty)?
        };
        // Drain any unread bytes of this entry + 512-byte alignment padding.
        let rem = limited.limit();
        drop(limited);
        if rem + pad > 0 {
            skip_exact(reader, rem + pad).map_err(|e| format!("TAR trailing skip error: {e}"))?;
        }
        if !keep_going {
            break;
        }
    }
    Ok(())
}

/// Fast seekable TAR/OVA header scan that jumps over large member payloads
/// (such as multi-gigabyte `.vmdk` disks inside `.ova` appliances) in O(members)
/// instead of reading the entire file sequentially.
fn scan_tar_file_seekable<F>(
    file: &mut File,
    capture_prefix_len: usize,
    mut on_member: F,
) -> Result<(), String>
where
    F: FnMut(TarMemberMeta, &mut dyn Read) -> Result<bool, String>,
{
    let file_len = file
        .metadata()
        .map_err(|e| format!("cannot stat TAR archive: {e}"))?
        .len();
    let mut header = [0u8; 512];
    let mut next_long_name: Option<String> = None;
    let mut pax = PaxOverrides::default();
    let mut seen_count = 0usize;
    let mut pos = 0u64;

    while pos < file_len {
        file.seek(SeekFrom::Start(pos))
            .map_err(|e| format!("TAR seek error: {e}"))?;
        match read_exact_or_eof(file, &mut header) {
            Ok(false) => break,
            Ok(true) => {}
            Err(e) => return Err(format!("invalid TAR header: {e}")),
        }
        pos = pos
            .checked_add(512)
            .ok_or_else(|| "TAR offset overflow".to_owned())?;
        if header.iter().all(|&b| b == 0) {
            break;
        }
        seen_count += 1;
        if seen_count > MAX_ZIP_ENTRIES {
            return Err(format!(
                "TAR archive exceeds maximum entry limit ({MAX_ZIP_ENTRIES})"
            ));
        }

        let typeflag = header[156];
        let header_size = parse_tar_octal(&header[124..136]);
        let size = if matches!(typeflag, b'L' | b'x' | b'g') {
            header_size
        } else {
            pax.size.take().unwrap_or(header_size)
        };
        let mtime_raw = parse_tar_octal(&header[136..148]);
        let modified = (mtime_raw > 0 && mtime_raw <= i64::MAX as u64).then_some(mtime_raw as i64);
        let pad = (512 - (size % 512)) % 512;
        let next_pos = pos
            .checked_add(size)
            .and_then(|v| v.checked_add(pad))
            .ok_or_else(|| "TAR entry size overflow".to_owned())?;
        if pos.saturating_add(size) > file_len {
            return Err("truncated TAR payload".into());
        }

        if typeflag == b'L' || typeflag == b'x' || typeflag == b'g' {
            let cap = (size as usize).min(1024 * 1024);
            if size as usize == cap {
                let mut buf = vec![0u8; cap];
                if let Err(e) = read_exact_or_eof(file, &mut buf) {
                    return Err(format!("invalid TAR extended header: {e}"));
                }
                if typeflag == b'L' {
                    let trimmed = buf.split(|&b| b == 0).next().unwrap_or(&buf);
                    next_long_name = Some(String::from_utf8_lossy(trimmed).into_owned());
                } else if typeflag == b'x' {
                    pax = parse_pax_headers(&buf);
                }
            }
            pos = next_pos;
            continue;
        }

        let raw_path = if let Some(p) = pax.path.take() {
            next_long_name = None;
            p
        } else if let Some(l) = next_long_name.take() {
            l
        } else {
            let name_bytes = header[0..100].split(|&b| b == 0).next().unwrap_or(&[]);
            let prefix_bytes = if &header[257..262] == b"ustar" {
                header[345..500].split(|&b| b == 0).next().unwrap_or(&[])
            } else {
                &[]
            };
            if !prefix_bytes.is_empty() {
                format!(
                    "{}/{}",
                    String::from_utf8_lossy(prefix_bytes),
                    String::from_utf8_lossy(name_bytes)
                )
            } else {
                String::from_utf8_lossy(name_bytes).into_owned()
            }
        };

        let is_dir = typeflag == b'5' || raw_path.ends_with('/');
        let is_regular = matches!(typeflag, b'0' | 0 | b'7');
        let is_symlink_or_special = matches!(typeflag, b'1' | b'2' | b'3' | b'4' | b'6');

        if is_symlink_or_special || (!is_dir && !is_regular) {
            pos = next_pos;
            continue;
        }

        let (normalized_path, explicit_dir) = normalize_zip_path(&raw_path)?;
        if normalized_path.is_empty() {
            pos = next_pos;
            continue;
        }

        let mut prefix = Vec::new();
        let consumed_by_callback = if capture_prefix_len > 0 && is_regular {
            let want = capture_prefix_len.min(size as usize);
            prefix.resize(want, 0);
            let mut got = 0;
            while got < want {
                match file.read(&mut prefix[got..]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(format!("TAR prefix read error: {e}")),
                }
            }
            prefix.truncate(got);
            false
        } else {
            true
        };

        let meta = TarMemberMeta {
            raw_path,
            normalized_path,
            directory: is_dir || explicit_dir,
            is_regular: is_regular && !is_dir && !explicit_dir,
            size,
            modified,
            prefix,
        };
        let keep_going = if consumed_by_callback {
            let mut limited = Read::by_ref(file).take(size);
            on_member(meta, &mut limited)?
        } else {
            let mut empty = io::empty();
            on_member(meta, &mut empty)?
        };
        pos = next_pos;
        if !keep_going {
            break;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 7-Zip / RAR listing parser (`7z l -slt -ba -p -- <path>`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SevenZipListedEntry {
    raw_path: String,
    normalized_path: String,
    directory: bool,
    symlink: bool,
    encrypted: bool,
    size: u64,
    modified: Option<i64>,
}

fn parse_7z_datetime(text: &str) -> Option<i64> {
    let trimmed = text.trim();
    let date_part = trimmed.get(0..19)?;
    chrono::NaiveDateTime::parse_from_str(date_part, "%Y-%m-%d %H:%M:%S")
        .ok()
        .map(|dt| dt.and_utc().timestamp())
}

fn list_7z_entries(path: &Path) -> Result<Vec<SevenZipListedEntry>, String> {
    let prog = resolve_7z()?;
    let output = crate::background_command(&prog)
        .args(["l", "-slt", "-ba", "-p", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run 7-Zip listing: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("wrong password") || lower.contains("encrypted") || lower.contains("password") {
            return Err("encrypted archives are not supported as disk images".into());
        }
        return Err(format!(
            "cannot inspect archive with 7-Zip: {}",
            stderr.trim().chars().take(300).collect::<String>()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut cur_size: u64 = 0;
    let mut cur_dir = false;
    let mut cur_symlink = false;
    let mut cur_encrypted = false;
    let mut cur_modified: Option<i64> = None;

    let flush = |entries: &mut Vec<SevenZipListedEntry>,
                 cur_path: &mut Option<String>,
                 cur_size: &mut u64,
                 cur_dir: &mut bool,
                 cur_symlink: &mut bool,
                 cur_encrypted: &mut bool,
                 cur_modified: &mut Option<i64>|
     -> Result<(), String> {
        if let Some(raw_path) = cur_path.take() {
            if *cur_encrypted {
                return Err("encrypted archives are not supported as disk images".into());
            }
            if !*cur_symlink {
                let (normalized_path, explicit_dir) = normalize_zip_path(&raw_path)?;
                if !normalized_path.is_empty() {
                    entries.push(SevenZipListedEntry {
                        raw_path,
                        normalized_path,
                        directory: *cur_dir || explicit_dir,
                        symlink: false,
                        encrypted: false,
                        size: *cur_size,
                        modified: *cur_modified,
                    });
                }
            }
        }
        *cur_size = 0;
        *cur_dir = false;
        *cur_symlink = false;
        *cur_encrypted = false;
        *cur_modified = None;
        Ok(())
    };

    for line in stdout.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            flush(
                &mut entries,
                &mut cur_path,
                &mut cur_size,
                &mut cur_dir,
                &mut cur_symlink,
                &mut cur_encrypted,
                &mut cur_modified,
            )?;
            if entries.len() > MAX_ZIP_ENTRIES {
                return Err(format!(
                    "archive exceeds maximum entry limit ({MAX_ZIP_ENTRIES})"
                ));
            }
            continue;
        }
        if let Some(val) = line.strip_prefix("Path = ") {
            cur_path = Some(val.to_owned());
        } else if let Some(val) = line.strip_prefix("Size = ") {
            cur_size = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("Folder = ") {
            cur_dir = val.trim() == "+";
        } else if let Some(val) = line.strip_prefix("Encrypted = ") {
            cur_encrypted = val.trim() == "+";
        } else if let Some(val) = line.strip_prefix("Symbolic Link = ") {
            if !val.trim().is_empty() {
                cur_symlink = true;
            }
        } else if let Some(val) = line.strip_prefix("Attributes = ") {
            if val.contains('D') {
                cur_dir = true;
            }
            if val.contains('L') || val.contains('l') {
                cur_symlink = true;
            }
        } else if let Some(val) = line.strip_prefix("Modified = ") {
            cur_modified = parse_7z_datetime(val);
        }
    }
    flush(
        &mut entries,
        &mut cur_path,
        &mut cur_size,
        &mut cur_dir,
        &mut cur_symlink,
        &mut cur_encrypted,
        &mut cur_modified,
    )?;

    if entries.is_empty() {
        return Err("archive contains no readable entries".into());
    }
    Ok(entries)
}

fn read_7z_member_prefix(path: &Path, member_raw_path: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let prog = resolve_7z()?;
    let mut cmd = crate::background_command(&prog);
    cmd.args(["x", "-so", "-p", "-bd", "--"])
        .arg(path)
        .arg(member_raw_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to launch 7-Zip reader: {e}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "7-Zip stdout unavailable".to_owned())?;
    let mut buf = vec![0u8; max_bytes];
    let mut got = 0;
    while got < max_bytes {
        match stdout.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("7-Zip prefix read error: {e}"));
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    buf.truncate(got);
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Public validation & wrapped-image detection
// ---------------------------------------------------------------------------

fn detect_wrapped_from_list(
    regular_entries: &[(String, String, u64, Option<Vec<u8>>)], // (raw_path, normalized_path, size, opt_prefix)
    read_prefix_fn: &mut dyn FnMut(&str, u64) -> Result<Vec<u8>, String>,
) -> Result<Option<Vec<WrappedArchiveMember>>, String> {
    let payload: Vec<&(String, String, u64, Option<Vec<u8>>)> = regular_entries
        .iter()
        .filter(|(_, norm, size, _)| {
            !is_macosx_clutter(norm) && !is_acquisition_sidecar(norm, *size)
        })
        .collect();
    if payload.is_empty() {
        return Ok(None);
    }
    let total_bytes: u64 = payload
        .iter()
        .try_fold(0u64, |acc, (_, _, size, _)| acc.checked_add(*size))
        .ok_or_else(|| "wrapped disk image size overflow".to_owned())?;
    if total_bytes == 0 || total_bytes > MAX_WRAPPED_IMAGE_BYTES {
        return Ok(None);
    }

    if payload.len() == 1 {
        let (raw_path, norm, size, cached_prefix) = payload[0];
        let filename = norm.rsplit('/').next().unwrap_or(norm.as_str());
        let Some(ext) = Path::new(filename)
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
        else {
            return Ok(None);
        };
        if !crate::image::is_supported_inner_disk_extension(&ext) {
            return Ok(None);
        }
        if let Some((_, number)) = crate::image::segment_info(&ext)
            && number != 1
        {
            return Ok(None);
        }
        let prefix = match cached_prefix {
            Some(p) => p.clone(),
            None => read_prefix_fn(raw_path, *size)?,
        };
        if !looks_like_wrapped_disk_header(&ext, &prefix, *size) {
            return Ok(None);
        }
        return Ok(Some(vec![WrappedArchiveMember {
            raw_path: raw_path.clone(),
            filename: filename.to_owned(),
            size: Some(*size),
        }]));
    }

    // Multiple regular entries: check if all belong to one segmented EWF / raw split set.
    let mut grouped = Vec::with_capacity(payload.len());
    let mut expected_parent: Option<&str> = None;
    let mut expected_stem: Option<String> = None;
    let mut expected_kind: Option<&'static str> = None;
    for (raw_path, norm, size, cached_prefix) in &payload {
        let (parent, filename) = norm.rsplit_once('/').unwrap_or(("", norm.as_str()));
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
            cached_prefix.clone(),
            WrappedArchiveMember {
                raw_path: raw_path.clone(),
                filename: filename.to_owned(),
                size: Some(*size),
            },
        ));
    }
    grouped.sort_by_key(|(number, _, _, _)| *number);
    if grouped.first().map(|(number, _, _, _)| *number) != Some(1) {
        return Ok(None);
    }
    for pair in grouped.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Ok(None);
        }
    }
    let (_, ref first_ext, ref first_prefix, ref first) = grouped[0];
    let first_size = first.size.unwrap_or(0);
    let prefix = match first_prefix {
        Some(p) => p.clone(),
        None => read_prefix_fn(&first.raw_path, first_size)?,
    };
    if !looks_like_wrapped_disk_header(first_ext, &prefix, first_size) {
        return Ok(None);
    }
    Ok(Some(
        grouped.into_iter().map(|(_, _, _, m)| m).collect(),
    ))
}

pub(crate) fn validate_archive(path: &Path) -> AppResult<(ArchiveKind, ArchiveLayout)> {
    let _ = open_readonly(path).map_err(AppError::BadRequest)?;
    let kind = ArchiveKind::from_path(path).ok_or_else(|| {
        AppError::BadRequest("unsupported archive disk-image extension".into())
    })?;

    if kind.is_single_stream() {
        let inner = stripped_stream_filename(path)
            .ok_or_else(|| AppError::BadRequest("invalid compressed filename".into()))?;
        let mut reader = spawn_decompressor(kind, path).map_err(AppError::BadRequest)?;
        let mut prefix = vec![0u8; 2048];
        let mut got = 0;
        while got < prefix.len() {
            match reader.read(&mut prefix[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(AppError::BadRequest(format!(
                        "invalid or corrupt compressed stream: {e}"
                    )));
                }
            }
        }
        if got == 0 {
            return Err(AppError::BadRequest("compressed stream is empty".into()));
        }
        prefix.truncate(got);
        if let Some(ext) = Path::new(&inner)
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            && crate::image::is_supported_inner_disk_extension(&ext)
            && looks_like_wrapped_disk_header(&ext, &prefix, (got as u64).max(2048))
        {
            return Ok((
                kind,
                ArchiveLayout::WrappedDiskImage(vec![WrappedArchiveMember {
                    raw_path: inner.clone(),
                    filename: inner,
                    size: None,
                }]),
            ));
        }
        return Ok((kind, ArchiveLayout::Logical));
    }

    if kind.is_tar_family() {
        let mut regular = Vec::new();
        let mut seen = HashSet::new();
        if matches!(kind, ArchiveKind::Tar | ArchiveKind::Ova) {
            let mut file = open_readonly(path).map_err(AppError::BadRequest)?;
            scan_tar_file_seekable(&mut file, 2048, |meta, _| {
                if meta.is_regular && seen.insert(meta.normalized_path.clone()) {
                    regular.push((meta.raw_path, meta.normalized_path, meta.size, Some(meta.prefix)));
                }
                Ok(true)
            })
            .map_err(AppError::BadRequest)?;
        } else {
            let mut reader = spawn_decompressor(kind, path).map_err(AppError::BadRequest)?;
            scan_tar_stream(reader.as_mut(), 2048, |meta, _| {
                if meta.is_regular && seen.insert(meta.normalized_path.clone()) {
                    regular.push((meta.raw_path, meta.normalized_path, meta.size, Some(meta.prefix)));
                }
                Ok(true)
            })
            .map_err(AppError::BadRequest)?;
        }
        if regular.is_empty() {
            return Err(AppError::BadRequest(
                "TAR archive contains no regular files".into(),
            ));
        }
        let wrapped = detect_wrapped_from_list(&regular, &mut |_, _| Ok(Vec::new()))
            .map_err(AppError::BadRequest)?;
        return Ok((
            kind,
            match wrapped {
                Some(m) => ArchiveLayout::WrappedDiskImage(m),
                None => ArchiveLayout::Logical,
            },
        ));
    }

    // 7z / RAR
    let listed = list_7z_entries(path).map_err(AppError::BadRequest)?;
    let mut regular = Vec::new();
    let mut seen = HashSet::new();
    for entry in listed {
        if !entry.directory && !entry.symlink && !entry.encrypted {
            if seen.insert(entry.normalized_path.clone()) {
                regular.push((entry.raw_path, entry.normalized_path, entry.size, None));
            }
        }
    }
    if regular.is_empty() {
        return Err(AppError::BadRequest(
            "archive contains no regular files".into(),
        ));
    }
    let wrapped = detect_wrapped_from_list(&regular, &mut |raw, size| {
        read_7z_member_prefix(path, raw, 2048.min(size as usize))
    })
    .map_err(AppError::BadRequest)?;
    Ok((
        kind,
        match wrapped {
            Some(m) => ArchiveLayout::WrappedDiskImage(m),
            None => ArchiveLayout::Logical,
        },
    ))
}

// ---------------------------------------------------------------------------
// Wrapped disk image extraction (into representation dir)
// ---------------------------------------------------------------------------

fn create_private_file(dest: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options.open(dest)
}

fn copy_stream_hashed(
    reader: &mut dyn Read,
    output: &mut File,
    max_bytes: u64,
    mut on_chunk: impl FnMut(u64),
) -> AppResult<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_BUFFER_BYTES];
    let mut written = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| AppError::Conflict(format!("archive decompression failed: {e}")))?;
        if n == 0 {
            break;
        }
        written = written
            .checked_add(n as u64)
            .ok_or_else(|| AppError::Conflict("archive extraction size overflow".into()))?;
        if written > max_bytes {
            return Err(AppError::Conflict(
                "wrapped archive disk image exceeded extraction size limit".into(),
            ));
        }
        hasher.update(&buf[..n]);
        output.write_all(&buf[..n])?;
        on_chunk(n as u64);
    }
    output.flush()?;
    output.sync_all()?;
    Ok((written, format!("{:x}", hasher.finalize())))
}

pub(crate) fn extract_wrapped_members_with_progress(
    archive_path: &Path,
    kind: ArchiveKind,
    members: &[WrappedArchiveMember],
    target_dir: &Path,
    on_progress: &mut dyn FnMut(ZipExtractionProgress),
) -> AppResult<Vec<(String, PathBuf, u64, String)>> {
    let total_planned: u64 = members.iter().filter_map(|m| m.size).sum();
    let member_count = members.len();
    let mut cumulative_written = 0u64;
    let mut extracted = Vec::with_capacity(member_count);

    for member in members {
        if member.filename.is_empty()
            || member.filename.contains(['/', '\\', '\0'])
            || matches!(member.filename.as_str(), "." | "..")
        {
            return Err(AppError::Conflict("unsafe wrapped image filename".into()));
        }
    }

    if kind.is_single_stream() {
        let member = &members[0];
        let dest = target_dir.join(&member.filename);
        let mut output = create_private_file(&dest)?;
        let mut reader = spawn_decompressor(kind, archive_path).map_err(AppError::Conflict)?;
        let mut last_report = std::time::Instant::now();
        on_progress(ZipExtractionProgress {
            member_index: 0,
            member_count: 1,
            member_name: member.filename.clone(),
            extracted_bytes: 0,
            total_bytes: total_planned,
        });
        let (written, digest) = copy_stream_hashed(
            reader.as_mut(),
            &mut output,
            MAX_WRAPPED_IMAGE_BYTES,
            |delta| {
                cumulative_written = cumulative_written.saturating_add(delta);
                if last_report.elapsed() >= std::time::Duration::from_millis(350) {
                    on_progress(ZipExtractionProgress {
                        member_index: 0,
                        member_count: 1,
                        member_name: member.filename.clone(),
                        extracted_bytes: cumulative_written,
                        total_bytes: total_planned.max(cumulative_written),
                    });
                    last_report = std::time::Instant::now();
                }
            },
        )?;
        extracted.push((member.filename.clone(), dest, written, digest));
        return Ok(extracted);
    }

    if kind.is_tar_family() {
        let wanted: HashSet<&str> = members.iter().map(|m| m.raw_path.as_str()).collect();
        let by_raw: BTreeMap<&str, (usize, &WrappedArchiveMember)> = members
            .iter()
            .enumerate()
            .map(|(i, m)| (m.raw_path.as_str(), (i, m)))
            .collect();
        let mut out_map: BTreeMap<usize, (String, PathBuf, u64, String)> = BTreeMap::new();
        let mut last_report = std::time::Instant::now();
        let handle_member = |meta: TarMemberMeta, entry_reader: &mut dyn Read| -> Result<bool, String> {
            if meta.is_regular && wanted.contains(meta.raw_path.as_str()) {
                let (idx, member) = by_raw[meta.raw_path.as_str()];
                let dest = target_dir.join(&member.filename);
                let mut output = create_private_file(&dest)
                    .map_err(|e| format!("cannot create extracted image file: {e}"))?;
                let (written, digest) = copy_stream_hashed(
                    entry_reader,
                    &mut output,
                    member.size.unwrap_or(MAX_WRAPPED_IMAGE_BYTES),
                    |delta| {
                        cumulative_written = cumulative_written.saturating_add(delta);
                        if last_report.elapsed() >= std::time::Duration::from_millis(350) {
                            on_progress(ZipExtractionProgress {
                                member_index: idx,
                                member_count,
                                member_name: member.filename.clone(),
                                extracted_bytes: cumulative_written,
                                total_bytes: total_planned,
                            });
                            last_report = std::time::Instant::now();
                        }
                    },
                )
                .map_err(|e| e.to_string())?;
                out_map.insert(idx, (member.filename.clone(), dest, written, digest));
            }
            Ok(out_map.len() < member_count)
        };
        if matches!(kind, ArchiveKind::Tar | ArchiveKind::Ova) {
            let mut file = open_readonly(archive_path).map_err(AppError::Conflict)?;
            scan_tar_file_seekable(&mut file, 0, handle_member).map_err(AppError::Conflict)?;
        } else {
            let mut reader = spawn_decompressor(kind, archive_path).map_err(AppError::Conflict)?;
            scan_tar_stream(reader.as_mut(), 0, handle_member).map_err(AppError::Conflict)?;
        }
        if out_map.len() != member_count {
            return Err(AppError::Conflict(
                "not all wrapped disk-image members were extracted from TAR".into(),
            ));
        }
        return Ok(out_map.into_values().collect());
    }

    // 7z / RAR member extraction via `7z x -so`
    let prog = resolve_7z().map_err(AppError::Conflict)?;
    let mut last_report = std::time::Instant::now();
    for (member_index, member) in members.iter().enumerate() {
        let dest = target_dir.join(&member.filename);
        let mut output = create_private_file(&dest)?;
        let mut cmd = crate::background_command(&prog);
        cmd.args(["x", "-so", "-p", "-bd", "--"])
            .arg(archive_path)
            .arg(&member.raw_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| AppError::Conflict(format!("failed to launch 7-Zip extractor: {e}")))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::Conflict("7-Zip stdout unavailable".into()))?;
        on_progress(ZipExtractionProgress {
            member_index,
            member_count,
            member_name: member.filename.clone(),
            extracted_bytes: cumulative_written,
            total_bytes: total_planned,
        });
        let max_len = member.size.unwrap_or(MAX_WRAPPED_IMAGE_BYTES);
        let res = copy_stream_hashed(&mut stdout, &mut output, max_len, |delta| {
            cumulative_written = cumulative_written.saturating_add(delta);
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
        });
        let status = child
            .wait()
            .map_err(|e| AppError::Conflict(format!("7-Zip wait failed: {e}")))?;
        let (written, digest) = res?;
        if !status.success() {
            let _ = fs::remove_file(&dest);
            return Err(AppError::Conflict("7-Zip member extraction failed".into()));
        }
        if let Some(expected) = member.size
            && written != expected
        {
            let _ = fs::remove_file(&dest);
            return Err(AppError::Conflict(
                "extracted archive member size differed from listing".into(),
            ));
        }
        extracted.push((member.filename.clone(), dest, written, digest));
    }
    Ok(extracted)
}

// ---------------------------------------------------------------------------
// Logical archive extraction into integer-indexed blob cache
// ---------------------------------------------------------------------------

pub(crate) fn extract_logical_to_cache(
    archive_path: &Path,
    blob_dir: &Path,
) -> Result<Vec<ArchiveEntry>, String> {
    let kind = ArchiveKind::from_path(archive_path)
        .ok_or_else(|| "unsupported archive format".to_owned())?;
    fs::create_dir_all(blob_dir)
        .map_err(|e| format!("cannot create archive blob cache directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(blob_dir, fs::Permissions::from_mode(0o700));
    }

    let mut directories: BTreeMap<String, Option<i64>> = BTreeMap::new();
    let mut files: Vec<ArchiveEntry> = Vec::new();
    let mut file_paths: HashSet<String> = HashSet::new();
    let mut next_blob_id: usize = 0;
    let mut total_written: u64 = 0;

    let add_ancestors = |directories: &mut BTreeMap<String, Option<i64>>, normalized: &str| {
        let mut cursor = normalized;
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            directories.entry(parent.to_owned()).or_insert(None);
            cursor = parent;
        }
    };

    if kind.is_single_stream() {
        let inner = stripped_stream_filename(archive_path)
            .ok_or_else(|| "invalid compressed filename".to_owned())?;
        let mut reader = spawn_decompressor(kind, archive_path)?;
        let blob_path = blob_dir.join("0.bin");
        let mut output = create_private_file(&blob_path)
            .map_err(|e| format!("cannot write archive blob: {e}"))?;
        let (written, _) = copy_stream_hashed(
            reader.as_mut(),
            &mut output,
            MAX_LOGICAL_ARCHIVE_BYTES,
            |_| {},
        )
        .map_err(|e| e.to_string())?;
        files.push(ArchiveEntry {
            index: Some(0),
            path: inner,
            directory: false,
            size: written,
            modified: None,
        });
    } else if kind.is_tar_family() {
        let mut reader = spawn_decompressor(kind, archive_path)?;
        scan_tar_stream(reader.as_mut(), 0, |meta, entry_reader| {
            add_ancestors(&mut directories, &meta.normalized_path);
            if meta.directory {
                directories
                    .entry(meta.normalized_path)
                    .and_modify(|existing| {
                        if existing.is_none() {
                            *existing = meta.modified;
                        }
                    })
                    .or_insert(meta.modified);
            } else if meta.is_regular {
                if !file_paths.insert(meta.normalized_path.clone()) {
                    return Ok(true); // keep first occurrence on duplicate tar member
                }
                let remaining_budget = MAX_LOGICAL_ARCHIVE_BYTES.saturating_sub(total_written);
                if meta.size > remaining_budget {
                    return Err("logical archive exceeds 4 GiB cache limit".into());
                }
                let blob_id = next_blob_id;
                next_blob_id += 1;
                let blob_path = blob_dir.join(format!("{blob_id}.bin"));
                let mut output = create_private_file(&blob_path)
                    .map_err(|e| format!("cannot write archive blob: {e}"))?;
                let (written, _) = copy_stream_hashed(
                    entry_reader,
                    &mut output,
                    remaining_budget,
                    |_| {},
                )
                .map_err(|e| e.to_string())?;
                total_written = total_written.saturating_add(written);
                files.push(ArchiveEntry {
                    index: Some(blob_id),
                    path: meta.normalized_path,
                    directory: false,
                    size: written,
                    modified: meta.modified,
                });
            }
            Ok(true)
        })?;
    } else {
        // 7z / RAR: extract once into a private staging temp dir via `7z x -snl`, then
        // move regular files into integer-named blobs and remove the staging temp dir.
        let listed = list_7z_entries(archive_path)?;
        let total_planned: u64 = listed
            .iter()
            .filter(|e| !e.directory && !e.symlink)
            .try_fold(0u64, |acc, e| acc.checked_add(e.size))
            .ok_or_else(|| "archive total size overflow".to_owned())?;
        if total_planned > MAX_LOGICAL_ARCHIVE_BYTES {
            return Err("logical archive exceeds 4 GiB extraction limit".into());
        }

        let staging_dir = blob_dir.join(".staging");
        if staging_dir.exists() {
            let _ = fs::remove_dir_all(&staging_dir);
        }
        fs::create_dir_all(&staging_dir)
            .map_err(|e| format!("cannot create staging dir: {e}"))?;

        let prog = resolve_7z()?;
        let out_arg = format!("-o{}", staging_dir.display());
        let output = crate::background_command(&prog)
            .args(["x", "-y", "-p", "-bd", "-snl", &out_arg, "--"])
            .arg(archive_path)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("failed to extract archive with 7-Zip: {e}"))?;
        if !output.status.success() {
            let _ = fs::remove_dir_all(&staging_dir);
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "7-Zip extraction failed: {}",
                stderr.trim().chars().take(300).collect::<String>()
            ));
        }

        for entry in listed {
            if entry.symlink || entry.encrypted {
                continue;
            }
            add_ancestors(&mut directories, &entry.normalized_path);
            if entry.directory {
                directories
                    .entry(entry.normalized_path)
                    .and_modify(|existing| {
                        if existing.is_none() {
                            *existing = entry.modified;
                        }
                    })
                    .or_insert(entry.modified);
                continue;
            }
            if !file_paths.insert(entry.normalized_path.clone()) {
                continue;
            }
            let staged_path = staging_dir.join(&entry.normalized_path);
            let Ok(meta) = fs::symlink_metadata(&staged_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let blob_id = next_blob_id;
            next_blob_id += 1;
            let blob_path = blob_dir.join(format!("{blob_id}.bin"));
            fs::rename(&staged_path, &blob_path)
                .map_err(|e| format!("cannot relocate extracted member: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o600));
            }
            files.push(ArchiveEntry {
                index: Some(blob_id),
                path: entry.normalized_path,
                directory: false,
                size: meta.len(),
                modified: entry.modified,
            });
        }
        let _ = fs::remove_dir_all(&staging_dir);
    }

    if files.is_empty() {
        return Err("archive contains no regular files".into());
    }

    // Drop directory entries that collide with a regular file path.
    for fp in &file_paths {
        directories.remove(fp);
    }

    let mut entries = Vec::with_capacity(directories.len() + files.len());
    let mut dir_list: Vec<(String, Option<i64>)> = directories.into_iter().collect();
    dir_list.sort_by(|a, b| {
        a.0.matches('/')
            .count()
            .cmp(&b.0.matches('/').count())
            .then_with(|| a.0.cmp(&b.0))
    });
    for (path, modified) in dir_list {
        entries.push(ArchiveEntry {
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

#[derive(Debug, Clone)]
pub(crate) struct ListedArchiveMember {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

pub(crate) fn list_archive_members(path: &Path) -> AppResult<(ArchiveKind, Vec<ListedArchiveMember>)> {
    let kind = ArchiveKind::from_path(path).ok_or_else(|| {
        AppError::BadRequest("unsupported archive format for inline browsing".into())
    })?;

    if kind.is_single_stream() {
        let inner = stripped_stream_filename(path)
            .ok_or_else(|| AppError::BadRequest("invalid compressed filename".into()))?;
        return Ok((
            kind,
            vec![ListedArchiveMember {
                path: inner,
                is_dir: false,
                size: 0,
            }],
        ));
    }

    if kind.is_tar_family() {
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        if matches!(kind, ArchiveKind::Tar | ArchiveKind::Ova) {
            let mut file = open_readonly(path).map_err(AppError::BadRequest)?;
            scan_tar_file_seekable(&mut file, 0, |meta, _| {
                if seen.insert(meta.normalized_path.clone()) {
                    members.push(ListedArchiveMember {
                        path: meta.normalized_path,
                        is_dir: meta.directory,
                        size: meta.size,
                    });
                }
                Ok(members.len() < MAX_ZIP_ENTRIES)
            })
            .map_err(AppError::BadRequest)?;
        } else {
            let mut reader = spawn_decompressor(kind, path).map_err(AppError::BadRequest)?;
            scan_tar_stream(reader.as_mut(), 0, |meta, _| {
                if seen.insert(meta.normalized_path.clone()) {
                    members.push(ListedArchiveMember {
                        path: meta.normalized_path,
                        is_dir: meta.directory,
                        size: meta.size,
                    });
                }
                Ok(members.len() < MAX_ZIP_ENTRIES)
            })
            .map_err(AppError::BadRequest)?;
        }
        return Ok((kind, members));
    }

    let listed = list_7z_entries(path).map_err(AppError::BadRequest)?;
    let mut members = Vec::new();
    let mut seen = HashSet::new();
    for entry in listed {
        if !entry.symlink && !entry.encrypted && seen.insert(entry.normalized_path.clone()) {
            members.push(ListedArchiveMember {
                path: entry.normalized_path,
                is_dir: entry.directory,
                size: entry.size,
            });
        }
    }
    Ok((kind, members))
}

pub(crate) fn read_archive_member_bytes(
    path: &Path,
    norm_entry: &str,
    max_bytes: u64,
) -> AppResult<Vec<u8>> {
    let kind = ArchiveKind::from_path(path).ok_or_else(|| {
        AppError::BadRequest("unsupported archive format for inline reading".into())
    })?;

    if kind.is_single_stream() {
        let reader = spawn_decompressor(kind, path).map_err(AppError::BadRequest)?;
        let mut out = Vec::new();
        reader
            .take(max_bytes)
            .read_to_end(&mut out)
            .map_err(|e| AppError::Conflict(format!("archive stream read failed: {e}")))?;
        return Ok(out);
    }

    if kind.is_tar_family() {
        let mut found: Option<Vec<u8>> = None;
        if matches!(kind, ArchiveKind::Tar | ArchiveKind::Ova) {
            let mut file = open_readonly(path).map_err(AppError::BadRequest)?;
            scan_tar_file_seekable(&mut file, 0, |meta, reader| {
                if meta.normalized_path == norm_entry && !meta.directory {
                    let take = meta.size.min(max_bytes);
                    let mut buf = Vec::with_capacity((take as usize).min(4 * 1024 * 1024));
                    reader
                        .take(take)
                        .read_to_end(&mut buf)
                        .map_err(|e| format!("TAR member read failed: {e}"))?;
                    found = Some(buf);
                    return Ok(false);
                }
                Ok(true)
            })
            .map_err(AppError::BadRequest)?;
        } else {
            let mut reader = spawn_decompressor(kind, path).map_err(AppError::BadRequest)?;
            scan_tar_stream(reader.as_mut(), 0, |meta, member_reader| {
                if meta.normalized_path == norm_entry && !meta.directory {
                    let take = meta.size.min(max_bytes);
                    let mut buf = Vec::with_capacity((take as usize).min(4 * 1024 * 1024));
                    member_reader
                        .take(take)
                        .read_to_end(&mut buf)
                        .map_err(|e| format!("TAR member read failed: {e}"))?;
                    found = Some(buf);
                    return Ok(false);
                }
                Ok(true)
            })
            .map_err(AppError::BadRequest)?;
        }
        return found.ok_or_else(|| AppError::NotFound(format!("archive entry '{norm_entry}'")));
    }

    let listed = list_7z_entries(path).map_err(AppError::BadRequest)?;
    let entry = listed
        .into_iter()
        .find(|e| !e.directory && !e.symlink && !e.encrypted && e.normalized_path == norm_entry)
        .ok_or_else(|| AppError::NotFound(format!("archive entry '{norm_entry}'")))?;
    let limit = (max_bytes as usize).min(entry.size.max(1) as usize);
    read_7z_member_prefix(path, &entry.raw_path, limit).map_err(AppError::Conflict)
}
