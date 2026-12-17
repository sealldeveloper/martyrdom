//! Offline, Linux-only firmware import. Tools never get a writable host directory.
//!
//! Compiles on all targets and fails closed with a clear error when sandboxed
//! extraction is invoked on non-Linux hosts or when required Linux sandbox
//! binaries (`bwrap`, `timeout`, `prlimit`) are unavailable.

pub mod inventory;
pub mod overlay;

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

pub(crate) const LIMIT: u64 = 512 * 1024 * 1024;

#[cfg(target_os = "linux")]
const LAYERS_PY: &str = r###""""Run only inside the import sandbox. No writable host mounts."""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

kind, image = sys.argv[1:]
root = Path('/tmp/out')
if kind in ('JFFS2', 'UBI', 'UBIFS'):
    reader, flag = ('jefferson', '-d') if kind == 'JFFS2' else ('ubireader_extract_files', '-o')
    cmd = ['/usr/bin/python3', '-B', '-P', '/readers/bin/' + reader, flag, root, image]
    os.environ['PYTHONPATH'] = '/readers'
    os.environ['PYTHONNOUSERSITE'] = '1'
else:
    cmd = ['/usr/bin/7z', 'x', '-t' + kind, '-aos', '-o/tmp/out', image]
subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)

# Emit the same bounded pseudo-file stream as unsquashfs. Never dereference
# a symlink or open a device. Preserve UBI image/volume names as directories.
files = []
size = 0
records = 1
out = sys.stdout.buffer
out.write(b'/ D 0 755 0 0\n')


def visit(directory):
    global records, size
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError('not a directory')
    for path in sorted(directory.iterdir()):
        records += 1
        rel = path.relative_to(root)
        if records > 49999 or len(rel.parts) > 64 or '\\' in path.name or not path.name.isprintable():
            raise ValueError('unsupported tree')
        name = str(rel).replace(' ', '\\ ')
        meta = path.lstat()
        if stat.S_ISDIR(meta.st_mode):
            out.write(f'{name} D 0 755 0 0\n'.encode())
            visit(path)
        elif stat.S_ISREG(meta.st_mode):
            # Jefferson does not preserve mtime. Do not record the import time.
            stamp = 0 if kind == 'JFFS2' else int(meta.st_mtime)
            out.write(f'{name} R {stamp} 644 0 0 {meta.st_size} {size} 0\n'.encode())
            size += meta.st_size
            if size > 512 << 20:
                raise ValueError('oversized tree')
            files.append(path)
        else:
            out.write(f'{name} S 0 0 0 0\n'.encode())


visit(root)
out.write(b'#\n# START OF DATA - DO NOT MODIFY\n#\n')
for path in files:
    with open(path, 'rb', opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW)) as f:
        shutil.copyfileobj(f, out)
"###;

pub(crate) fn invalid(reason: &str) -> io::Error {
    io::Error::other(reason)
}

#[cfg(target_os = "linux")]
pub(crate) fn tool(image: &Path, args: &[&str], limit: u64) -> io::Result<Vec<u8>> {
    use std::{
        path::PathBuf,
        process::{Command, Stdio},
    };

    for required in ["/usr/bin/timeout", "/usr/bin/prlimit", "/usr/bin/bwrap"] {
        if !Path::new(required).is_file() {
            return Err(invalid(&format!(
                "Required Linux firmware sandbox binary is missing: {required}"
            )));
        }
    }
    let Some(binary) = args.first() else {
        return Err(invalid("Missing firmware tool command"));
    };
    if !Path::new(binary).is_file() {
        return Err(invalid(&format!(
            "Required firmware extraction tool is missing: {binary}"
        )));
    }

    let mut command = Command::new("/usr/bin/timeout");
    command
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/tmp")
        .env("LC_ALL", "C")
        .args([
            "-k",
            "2",
            "120",
            "/usr/bin/prlimit",
            "--as=805306368",
            "--cpu=90",
            "--core=0",
            "--",
            "/usr/bin/bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/bin",
            "/bin",
            "--dev",
            "/dev",
            "--size",
            "536870912",
            "--tmpfs",
            "/tmp",
        ]);
    if matches!(args.last(), Some(&"JFFS2" | &"UBIFS" | &"UBI")) {
        let readers = std::env::var_os("MARTYRDOM_FIRMWARE_READERS")
            .map(PathBuf::from)
            .unwrap_or_default();
        let script = if args.last() == Some(&"JFFS2") {
            "jefferson"
        } else {
            "ubireader_extract_files"
        };
        if !readers.is_absolute() || !readers.join("bin").join(script).is_file() {
            return Err(invalid(&format!(
                "Set MARTYRDOM_FIRMWARE_READERS to a trusted installation containing bin/{script}"
            )));
        }
        command.arg("--ro-bind").arg(readers).arg("/readers");
    }
    let mut child = command
        .arg("--ro-bind")
        .arg(image)
        .args(["/image", "--chdir", "/tmp", "--"])
        .args(args)
        .arg("/image")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut data = Vec::new();
    let result = child
        .stdout
        .take()
        .ok_or_else(|| invalid("Firmware tool stdout unavailable"))?
        .take(limit + 1)
        .read_to_end(&mut data);
    let status = child.wait()?;
    result?;
    if data.len() as u64 > limit {
        return Err(invalid("Tool output exceeds import limit"));
    }
    if !status.success() {
        return Err(invalid(&format!(
            "{} failed. Check the image, tool version and Bubblewrap access.",
            args[0]
        )));
    }
    Ok(data)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn tool(_image: &Path, _args: &[&str], _limit: u64) -> io::Result<Vec<u8>> {
    Err(invalid(
        "Offline firmware image extraction is supported only on Linux with Bubblewrap (bwrap), timeout, and prlimit.",
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirmwareCandidate {
    pub index: usize,
    pub offset: u64,
    pub slice_bytes: u64,
    pub format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirmwareOtherSignature {
    pub offset: u64,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirmwareScanSummary {
    pub sha256: String,
    pub length: u64,
    pub candidates: Vec<FirmwareCandidate>,
    pub other_signatures: Vec<FirmwareOtherSignature>,
    pub entropy_64kib: Vec<f32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirmwareImportOptions {
    pub candidate_index: usize,
    pub second_index: Option<usize>,
    pub compare: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirmwareImportReport {
    pub source_path: String,
    pub output_dir: String,
    pub rootfs_dir: String,
    pub manifest_path: String,
    pub display_name: String,
    pub label: String,
    pub sha256: String,
    pub offset: u64,
    pub slice_bytes: u64,
    pub format: String,
    pub regular_files: usize,
    pub skipped_links_and_special_files: usize,
    pub candidates: Vec<FirmwareCandidate>,
    pub other_signatures: Vec<FirmwareOtherSignature>,
    pub inventory: Value,
    pub comparison: Value,
}

pub struct FirmwareScan {
    image: tempfile::NamedTempFile,
    digest: String,
    roots: Vec<(u64, u64, &'static str)>,
    entropy: Vec<f32>,
    length: u64,
    other: Vec<(u64, &'static str)>,
}

impl FirmwareScan {
    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn length(&self) -> u64 {
        self.length
    }

    pub fn roots(&self) -> &[(u64, u64, &'static str)] {
        &self.roots
    }

    pub fn other(&self) -> &[(u64, &'static str)] {
        &self.other
    }

    pub fn entropy(&self) -> &[f32] {
        &self.entropy
    }

    pub fn summary(&self) -> FirmwareScanSummary {
        FirmwareScanSummary {
            sha256: self.digest.clone(),
            length: self.length,
            candidates: self.candidates(),
            other_signatures: self.other_signatures(),
            entropy_64kib: self.entropy.clone(),
        }
    }

    fn candidates(&self) -> Vec<FirmwareCandidate> {
        self.roots
            .iter()
            .enumerate()
            .map(|(index, &(offset, slice_bytes, format))| FirmwareCandidate {
                index,
                offset,
                slice_bytes,
                format: format.to_owned(),
            })
            .collect()
    }

    fn other_signatures(&self) -> Vec<FirmwareOtherSignature> {
        self.other
            .iter()
            .map(|&(offset, kind)| FirmwareOtherSignature {
                offset,
                kind: kind.to_owned(),
            })
            .collect()
    }
}

pub struct PreparedFirmware {
    pub folder: tempfile::TempDir,
    pub files: usize,
    pub skipped: usize,
    pub offset: u64,
    pub slice_bytes: u64,
    pub format: String,
    pub label: String,
    pub sha256: String,
    pub candidates: Vec<FirmwareCandidate>,
    pub other_signatures: Vec<FirmwareOtherSignature>,
    pub inventory: Value,
    pub comparison: Value,
}

impl PreparedFirmware {
    pub fn display_name(&self) -> String {
        format!(
            "Firmware · {} · base 0x{:X} · {} files · {} skipped",
            self.label, self.offset, self.files, self.skipped
        )
    }

    /// Persist the extracted directory and return a serializable report.
    pub fn keep_into_report(self, source_path: &Path) -> Result<FirmwareImportReport, String> {
        let display_name = self.display_name();
        let output_path = self.folder.keep();
        let rootfs_path = output_path.join("rootfs");
        let manifest_path = output_path.join("firmware.json");
        let output_dir = output_path
            .to_str()
            .ok_or_else(|| "Invalid firmware output directory path".to_owned())?
            .to_owned();
        let rootfs_dir = rootfs_path
            .to_str()
            .ok_or_else(|| "Invalid firmware rootfs path".to_owned())?
            .to_owned();
        let manifest_path = manifest_path
            .to_str()
            .ok_or_else(|| "Invalid firmware manifest path".to_owned())?
            .to_owned();
        Ok(FirmwareImportReport {
            source_path: source_path.to_string_lossy().into_owned(),
            output_dir,
            rootfs_dir,
            manifest_path,
            display_name,
            label: self.label,
            sha256: self.sha256,
            offset: self.offset,
            slice_bytes: self.slice_bytes,
            format: self.format,
            regular_files: self.files,
            skipped_links_and_special_files: self.skipped,
            candidates: self.candidates,
            other_signatures: self.other_signatures,
            inventory: self.inventory,
            comparison: self.comparison,
        })
    }
}

fn scan(path: &Path) -> io::Result<FirmwareScan> {
    if !cfg!(target_os = "linux") {
        return Err(invalid(
            "Offline firmware image extraction is supported only on Linux with Bubblewrap (bwrap), timeout, and prlimit.",
        ));
    }
    if !path.is_absolute() || !path.symlink_metadata()?.is_file() {
        return Err(invalid("Select a regular firmware dump by absolute path"));
    }
    let input = File::open(path)?;
    let meta = input.metadata()?;
    if !meta.is_file() || !(1..=LIMIT).contains(&meta.len()) {
        return Err(invalid("Expected 1 byte to 512 MiB"));
    }
    let mut image = tempfile::NamedTempFile::new()?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut reader = (&input).take(LIMIT + 1);
    let mut entropy = Vec::new();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let mut freq = [0u32; 256];
        for &v in &buf[..n] {
            freq[v as usize] += 1;
        }
        entropy.push(
            freq.into_iter()
                .filter(|&c| c > 0)
                .map(|c| {
                    let p = c as f32 / n as f32;
                    -p * p.log2()
                })
                .sum(),
        );
        hash.update(&buf[..n]);
        image.write_all(&buf[..n])?;
    }
    if image.as_file().metadata()?.len() != meta.len()
        || input.metadata()?.modified()? != meta.modified()?
    {
        return Err(invalid("Dump changed during scan"));
    }
    let listing = tool(image.path(), &["/usr/bin/binwalk", "-B"], 4 << 20)?;
    let mut roots = Vec::new();
    let mut other = Vec::new();
    let length = meta.len();
    if length >= 512 {
        image.seek(SeekFrom::Start(0))?;
        image.read_exact(&mut buf[..512])?;
        if buf[510..512] == [0x55, 0xaa]
            && (&buf[54..57] == b"FAT" || &buf[82..85] == b"FAT")
        {
            roots.push((0, 0, "FAT"));
        }
    }
    for line in String::from_utf8_lossy(&listing).lines() {
        let mut fields = line.split_whitespace();
        let Some(offset) = fields.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        if offset >= meta.len()
            || fields
                .next()
                .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
                != Some(offset)
        {
            continue;
        }
        let kind = fields.next().unwrap_or("").to_ascii_lowercase();
        if kind == "squashfs" && meta.len() - offset >= 96 {
            let mut header = [0u8; 96];
            image.seek(SeekFrom::Start(offset))?;
            image.read_exact(&mut header)?;
            let size = u64::from_le_bytes(header[40..48].try_into().unwrap());
            if &header[..4] == b"hsqs"
                && header[28..32] == [4, 0, 0, 0]
                && (96..=meta.len() - offset).contains(&size)
            {
                roots.push((offset, size, "SquashFS 4"));
                continue;
            }
        }
        let last = roots.last().map(|r| r.2);
        let format = match kind.as_str() {
            "jffs2" if last != Some("JFFS2") => "JFFS2",
            "ubi" if last != Some("UBI") && line.contains("erase count") => "UBI",
            "ubifs" if last != Some("UBI") && line.contains("superblock node") => "UBIFS",
            "cramfs" => "CramFS",
            "linux" if line.contains("EXT filesystem") => "Ext",
            _ => {
                if other.len() < 32
                    && let Some(label) = [
                        "uimage", "gzip", "xz", "lzma", "device", "squashfs", "romfs", "yaffs",
                    ]
                    .into_iter()
                    .find(|s| kind.starts_with(s))
                {
                    other.push((offset, label));
                }
                continue;
            }
        };
        roots.push((offset, 0, format));
    }
    if roots.len() > 64 {
        return Err(invalid("Too many filesystem candidates"));
    }
    roots.sort_unstable();
    let mut end = length;
    for (offset, size, _) in roots.iter_mut().rev() {
        if *size == 0 {
            *size = end.saturating_sub(*offset);
        }
        end = *offset;
    }
    Ok(FirmwareScan {
        image,
        digest: format!("{:x}", hash.finalize()),
        roots,
        other,
        entropy,
        length,
    })
}

// Read unsquashfs pseudo records and their contiguous payload. Never let the
// decoder create files, links, device nodes, ownership or executable bits.
fn materialize(data: &[u8], root: &Path) -> io::Result<(usize, usize)> {
    const MARKER: &[u8] = b"\n#\n# START OF DATA - DO NOT MODIFY\n#\n";
    let end = data[..data.len().min(8 << 20)]
        .windows(MARKER.len())
        .position(|v| v == MARKER)
        .ok_or_else(|| invalid("Invalid or oversized filesystem list"))?;
    let listing =
        std::str::from_utf8(&data[..end]).map_err(|_| invalid("Non-UTF-8 filesystem path"))?;
    let payload = &data[end + MARKER.len()..];
    let mut cursor = 0;
    let (mut files, mut skipped) = (0, 0);
    fs::create_dir(root)?;
    for (i, line) in listing.lines().enumerate() {
        if i >= 50000 || line.len() > 4096 {
            return Err(invalid("Filesystem record limit exceeded"));
        }
        let mut chars = line.chars();
        let mut name = String::new();
        loop {
            match chars.next() {
                Some(' ') => break,
                Some('\\') => match chars.next() {
                    Some(' ') => name.push(' '),
                    _ => return Err(invalid("Unsupported path escape")),
                },
                Some(c) if !c.is_control() => name.push(c),
                _ => return Err(invalid("Invalid filesystem path")),
            }
        }
        let mut fields = chars.as_str().split_whitespace();
        let kind = fields
            .next()
            .ok_or_else(|| invalid("Missing record type"))?;
        if i == 0 && name == "/" && kind == "D" {
            continue;
        }
        if name.split('/').count() > 64
            || name
                .split('/')
                .any(|s| matches!(s, "" | "." | "..") || s.len() > 255)
        {
            return Err(invalid("Unsafe filesystem path"));
        }
        let path = root.join(&name);
        match kind {
            "D" => fs::create_dir(path)?,
            "R" => {
                let mut number = || {
                    fields
                        .next()
                        .and_then(|v| v.parse::<usize>().ok())
                        .ok_or_else(|| invalid("Invalid file metadata"))
                };
                let mtime = number()?;
                for _ in 0..3 {
                    number()?;
                }
                let size = number()?;
                if number()? != cursor
                    || size > payload.len() - cursor
                    || mtime > u32::MAX as usize
                {
                    return Err(invalid("Invalid filesystem data range"));
                }
                let mut file = File::create_new(path)?;
                file.write_all(&payload[cursor..cursor + size])?;
                file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime as u64))?;
                cursor += size;
                files += 1;
            }
            "L" | "S" | "B" | "C" | "I" => skipped += 1,
            _ => return Err(invalid("Unsupported filesystem record")),
        }
    }
    if cursor != payload.len() || files == 0 {
        return Err(invalid("Incomplete or empty filesystem"));
    }
    Ok((files, skipped))
}

fn unpack(scan: &FirmwareScan, index: usize, root: &Path) -> io::Result<(usize, usize)> {
    let &(offset, size, kind) = scan
        .roots
        .get(index)
        .ok_or_else(|| invalid("Filesystem candidate index out of range"))?;
    let mut source = scan.image.reopen()?;
    source.seek(SeekFrom::Start(offset))?;
    let mut slice = tempfile::NamedTempFile::new()?;
    if io::copy(&mut source.take(size), &mut slice)? != size {
        return Err(invalid("Short filesystem slice"));
    }
    #[cfg(target_os = "linux")]
    let data = if kind == "SquashFS 4" {
        tool(
            slice.path(),
            &[
                "/usr/bin/unsquashfs",
                "-strict-errors",
                "-no-xattrs",
                "-no-progress",
                "-processors",
                "1",
                "-pf",
                "-",
            ],
            LIMIT,
        )?
    } else {
        tool(
            slice.path(),
            &["/usr/bin/python3", "-I", "-c", LAYERS_PY, kind],
            LIMIT,
        )?
    };
    #[cfg(not(target_os = "linux"))]
    let data = {
        let _ = kind;
        tool(slice.path(), &[], LIMIT)?
    };
    materialize(&data, root)
}

fn extract(
    scan: &FirmwareScan,
    index: usize,
    parent: &Path,
    original: &str,
    second: Option<usize>,
    compare: bool,
) -> io::Result<PreparedFirmware> {
    if !parent.is_absolute() || !parent.is_dir() {
        return Err(invalid(
            "Choose an existing output folder outside the case workspace",
        ));
    }
    let &(offset, size, kind) = scan
        .roots
        .get(index)
        .ok_or_else(|| invalid("Filesystem candidate index out of range"))?;
    if let Some(i) = second {
        let Some(second_root) = scan.roots.get(i) else {
            return Err(invalid("Second filesystem candidate index out of range"));
        };
        if index == i || (!compare && second_root.2 == "UBI") {
            return Err(invalid("Choose a distinct, single-volume overlay"));
        }
    }
    let folder = tempfile::Builder::new()
        .prefix("martyrdom-firmware-")
        .tempdir_in(parent)?;
    let (mut files, mut skipped) = unpack(
        scan,
        index,
        &folder
            .path()
            .join(if second.is_some() { "factory" } else { "rootfs" }),
    )?;
    let mut comparison = Value::Null;
    let mut label = kind.to_owned();
    if let Some(i) = second {
        skipped += unpack(scan, i, &folder.path().join("second"))?.1;
        (files, comparison) = overlay::merge(folder.path(), compare)?;
        label = format!(
            "{} 0x{:X}",
            if compare { "Snapshot" } else { "Overlay" },
            scan.roots[i].0
        );
    }
    let inventory = inventory::inspect(folder.path())?;
    fs::write(
        folder.path().join("firmware.json"),
        serde_json::to_vec_pretty(&json!({
            "source": original,
            "sha256": scan.digest,
            "offset": offset,
            "sliceBytes": size,
            "format": kind,
            "second": second.map(|i| scan.roots[i]),
            "comparison": comparison,
            "entropy64KiB": scan.entropy,
            "timestampNote": "JFFS2 mtimes unavailable (zero); other times as reported by decoder",
            "inventory": inventory,
            "regularFiles": files,
            "skippedLinksAndSpecialFiles": skipped,
            "candidates": scan.roots,
            "otherSignatures": scan.other
        }))?,
    )?;
    Ok(PreparedFirmware {
        folder,
        files,
        skipped,
        offset,
        slice_bytes: size,
        format: kind.to_owned(),
        label,
        sha256: scan.digest.clone(),
        candidates: scan.candidates(),
        other_signatures: scan.other_signatures(),
        inventory,
        comparison,
    })
}

/// Scan a firmware dump and keep an immutable temporary copy for subsequent extraction.
pub fn scan_image(path: &Path) -> Result<FirmwareScan, String> {
    scan(path).map_err(|e| e.to_string())
}

/// Scan a firmware dump and return a serializable summary of detected filesystems and entropy.
pub fn scan_firmware(path: &Path) -> Result<FirmwareScanSummary, String> {
    scan(path).map(|s| s.summary()).map_err(|e| e.to_string())
}

/// Extract a scanned firmware filesystem (with optional overlay or snapshot comparison)
/// into a temporary directory under `parent`.
pub fn extract_scan(
    scan: &FirmwareScan,
    index: usize,
    parent: &Path,
    original: &str,
    second: Option<usize>,
    compare: bool,
) -> Result<PreparedFirmware, String> {
    extract(scan, index, parent, original, second, compare).map_err(|e| e.to_string())
}

/// Headless offline firmware import: scans `image_path` inside the Linux Bubblewrap sandbox,
/// extracts the primary detected filesystem into a permanent directory under `destination_dir`,
/// writes `firmware.json` and `inventory.jsonl`, and returns a serializable report.
pub fn import_firmware_image(
    image_path: &Path,
    destination_dir: &Path,
) -> Result<FirmwareImportReport, String> {
    import_firmware_image_with_options(
        image_path,
        destination_dir,
        &FirmwareImportOptions::default(),
    )
}

/// Headless offline firmware import with explicit candidate selection and optional
/// overlay/snapshot comparison.
pub fn import_firmware_image_with_options(
    image_path: &Path,
    destination_dir: &Path,
    options: &FirmwareImportOptions,
) -> Result<FirmwareImportReport, String> {
    if !cfg!(target_os = "linux") {
        return Err(
            "Offline firmware image extraction is supported only on Linux with Bubblewrap (bwrap), timeout, and prlimit."
                .into(),
        );
    }
    if !destination_dir.is_absolute() || !destination_dir.is_dir() {
        return Err("Choose an existing output folder outside the case workspace".into());
    }
    let scanned = scan(image_path).map_err(|e| e.to_string())?;
    if scanned.roots.is_empty() {
        return Err("No supported filesystem found.".into());
    }
    let original = image_path.to_string_lossy();
    let prepared = extract(
        &scanned,
        options.candidate_index,
        destination_dir,
        &original,
        options.second_index,
        options.compare,
    )
    .map_err(|e| e.to_string())?;
    prepared.keep_into_report(image_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_names_and_inconsistent_payloads() {
        for record in [
            "../outside R 1 644 0 0 1 0 0",
            "/outside R 1 644 0 0 1 0 0",
            "bad R 1 644 0 0 1 9 0",
            "bad R 1 644 0 0 2 0 0",
            "dir S 1 777 0 0 ..\ndir/outside R 1 644 0 0 1 0 0",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let data =
                format!("/ D 1 755 0 0\n{record}\n#\n# START OF DATA - DO NOT MODIFY\n#\nx");
            assert!(materialize(data.as_bytes(), &temp.path().join("tree")).is_err());
            assert!(!temp.path().join("outside").exists());
        }
    }

    #[test]
    fn overlay_whiteouts_and_independent_snapshots() -> io::Result<()> {
        for compare in [false, true] {
            let temp = tempfile::tempdir()?;
            let dir = temp.path();
            let top = dir.join(if compare { "second" } else { "second/upper" });
            fs::create_dir_all(top.join("cache"))?;
            fs::create_dir_all(dir.join("factory/cache"))?;
            for p in ["keep", "remove", "change", "cache/old"] {
                fs::write(dir.join("factory").join(p), b"old")?;
            }
            fs::write(top.join("change"), b"new")?;
            if !compare {
                fs::write(top.join(".wh.remove"), b"")?;
                fs::write(top.join("cache/.wh..wh..opq"), b"")?;
            }
            let (_, report) = overlay::merge(dir, compare)?;
            assert_eq!(dir.join("rootfs/keep").exists(), !compare);
            assert!(!dir.join("rootfs/cache/old").exists());
            assert!(!dir.join("rootfs/remove").exists());
            assert_eq!(fs::read(dir.join("rootfs/change"))?, b"new");
            assert_eq!(
                report["changes"].as_array().unwrap().len(),
                if compare { 4 } else { 3 }
            );
            fs::write(dir.join("rootfs/change"), b"modified")?;
            assert_eq!(fs::read(top.join("change"))?, b"new");
            assert_eq!(fs::read(dir.join("factory/change"))?, b"old");
        }
        Ok(())
    }

    #[test]
    fn merge_layers_supports_explicit_directories() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let lower = temp.path().join("lower");
        let upper = temp.path().join("upper_root");
        let output = temp.path().join("merged");
        fs::create_dir_all(&lower)?;
        fs::create_dir_all(upper.join("upper"))?;
        fs::write(lower.join("keep.txt"), b"base")?;
        fs::write(lower.join("drop.txt"), b"gone")?;
        fs::write(upper.join("upper/.wh.drop.txt"), b"")?;
        fs::write(upper.join("upper/added.txt"), b"new")?;
        let (count, report) = overlay::merge_layers(&lower, &upper, &output, false).unwrap();
        assert_eq!(count, 2);
        assert_eq!(fs::read(output.join("keep.txt"))?, b"base");
        assert_eq!(fs::read(output.join("added.txt"))?, b"new");
        assert!(!output.join("drop.txt").exists());
        assert_eq!(report["mode"], "overlay");
        Ok(())
    }

    #[test]
    fn inventory_scopes_identity_and_records_elf() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("rootfs");
        fs::create_dir_all(root.join("etc/cron.d"))?;
        fs::write(
            root.join("etc/device_info"),
            "DEVICE_MANUFACTURER='Test'\nPASSWORD=hidden\n",
        )?;
        fs::write(root.join("etc/cron.d/sample"), "hidden")?;
        let mut elf = [0u8; 52];
        elf[..7].copy_from_slice(b"\x7fELF\x01\x02\x01");
        elf[19] = 8;
        fs::write(root.join("sample"), elf)?;
        let info = inventory::inspect(temp.path())?;
        assert_eq!(
            info["claims"]["etc/device_info"]["DEVICE_MANUFACTURER"],
            "Test"
        );
        assert_eq!(info["elfCounts"]["MIPS ELF32 BE OSABI 0"], 1);
        let listing = fs::read_to_string(temp.path().join("inventory.jsonl"))?;
        assert!(listing.contains("scheduled task configuration"));
        assert!(listing.contains(&format!("{:x}", Sha256::digest(elf))));
        assert!(!listing.contains("hidden") && !info.to_string().contains("hidden"));
        Ok(())
    }

    #[test]
    fn regular_files_only() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("tree");
        let data = b"/ D 1 755 0 0\netc D 1 755 0 0\netc/a\\ b R 42 755 0 0 1 0 0\nlink S 1 777 0 0 /tmp\n#\n# START OF DATA - DO NOT MODIFY\n#\nx";
        assert_eq!(materialize(data, &root).unwrap(), (1, 1));
        assert!(!root.join("link").exists());
        assert_eq!(fs::read(root.join("etc/a b")).unwrap(), b"x");
        let meta = root.join("etc/a b").metadata().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o111, 0);
        }
        assert_eq!(
            meta.modified().unwrap(),
            UNIX_EPOCH + Duration::from_secs(42)
        );
    }

    #[test]
    fn import_rejects_relative_paths() {
        let err = import_firmware_image(Path::new("relative.bin"), Path::new("relative_out"))
            .unwrap_err();
        assert!(!err.is_empty());
    }
}
