//! Best-effort OS family hint, not a version, symbol or profile match. Only
//! sampled regions can contribute evidence; never retain or print their bytes.
use std::{
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

const BLOCK: usize = 1024 * 1024;
const PREFIX: u64 = 32 * BLOCK as u64;
const SAMPLES: u64 = 32;
const OVERLAP: usize = 64;

pub(super) fn detect(path: &Path) -> io::Result<Option<&'static str>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular memory file",
        )
    };
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid());
    }
    let size = meta.len();
    let mut hints = Hints::default();
    let mut buf = vec![0; BLOCK + OVERLAP];
    // Cover the first 32 MiB, then at most 32 evenly spaced MiB including
    // the tail. Carry only contiguous bytes across block boundaries.
    let rest = size.saturating_sub(PREFIX);
    let count = rest.div_ceil(BLOCK as u64).min(SAMPLES);
    let offsets = (0..size.min(PREFIX))
        .step_by(BLOCK)
        .chain((0..count).map(|i| {
            let gaps = rest.saturating_sub(SAMPLES * BLOCK as u64);
            PREFIX + i * BLOCK as u64 + (gaps as u128 * i as u128 / (SAMPLES - 1) as u128) as u64
        }));
    let mut end = 0;
    let mut carry = 0;
    for offset in offsets {
        if offset != end {
            file.seek(SeekFrom::Start(offset))?;
            carry = 0;
        }
        let n = (size - offset).min(BLOCK as u64) as usize;
        let used = carry + n;
        file.read_exact(&mut buf[carry..used])?;
        hints.scan(&buf[..used], offset == 0);
        if hints.ambiguous() {
            return Ok(None);
        }
        carry = OVERLAP.min(used);
        buf.copy_within(used - carry..used, 0);
        end = offset + n as u64;
    }
    Ok(match (hints.windows, hints.linux, hints.mac) {
        (true, false, false) => Some("windows"),
        (false, true, false) => Some("linux"),
        (false, false, true) => Some("mac"),
        _ => None,
    })
}

#[derive(Default)]
struct Hints {
    windows: bool,
    linux: bool,
    mac: bool,
    drivers: u32,
}

fn version(bytes: &[u8]) -> bool {
    let mut fields = bytes[..bytes.len().min(5)].split(|b| *b == b'.');
    fields
        .next()
        .is_some_and(|f| (1..=3).contains(&f.len()) && f.iter().all(u8::is_ascii_digit))
        && fields
            .next()
            .and_then(|f| f.first())
            .is_some_and(u8::is_ascii_digit)
}

const WINDOWS_KERNELS: &[&[u8]] = &[
    b"ntkrnlmp.pdb\0",
    b"ntkrnlpa.pdb\0",
    b"ntkrpamp.pdb\0",
    b"ntoskrnl.pdb\0",
];

// The kernel itself may fall between samples. Require at least
// two distinct Windows kernel components as a fallback.
const WINDOWS_DRIVERS: &[&[u8]] = &[
    b"fltmgr.pdb\0",
    b"win32k.pdb\0",
    b"win32kfull.pdb\0",
    b"win32kbase.pdb\0",
    b"ndis.pdb\0",
    b"wdf01000.pdb\0",
    b"ntfs.pdb\0",
    b"dxgkrnl.pdb\0",
    b"ntdll.pdb\0",
    b"hal.pdb\0",
    b"tcpip.pdb\0",
    b"storport.pdb\0",
];

#[inline(always)]
fn word_has_byte(word: u64, byte: u8) -> bool {
    let x = word ^ u64::from_ne_bytes([byte; 8]);
    ((x.wrapping_sub(0x0101_0101_0101_0101)) & !x & 0x8080_8080_8080_8080) != 0
}

impl Hints {
    #[inline(always)]
    fn ambiguous(&self) -> bool {
        (self.windows as u8 + self.linux as u8 + self.mac as u8) >= 2
    }

    #[inline(always)]
    fn scan_at(&mut self, bytes: &[u8], i: usize) {
        match bytes[i] {
            b'L' if !self.linux => {
                self.linux = bytes[i..]
                    .strip_prefix(b"Linux version ")
                    .is_some_and(version);
            }
            b'D' if !self.mac => {
                self.mac = bytes[i..]
                    .strip_prefix(b"Darwin Kernel Version ")
                    .is_some_and(version);
            }
            // Require a CodeView record with the kernel PDB at the expected offset.
            b'R' if !self.windows && bytes[i..].starts_with(b"RSDS") => {
                let Some(name) = bytes.get(i + 24..) else {
                    return;
                };
                let matches = |pdb: &[u8]| {
                    name.get(..pdb.len())
                        .is_some_and(|n| n.eq_ignore_ascii_case(pdb))
                };
                if let Some(index) = WINDOWS_DRIVERS.iter().position(|pdb| matches(pdb)) {
                    self.drivers |= 1 << index;
                }
                self.windows = self.drivers.count_ones() >= 2
                    || WINDOWS_KERNELS.iter().any(|pdb| matches(pdb));
            }
            _ => {}
        }
    }

    fn scan(&mut self, bytes: &[u8], header: bool) {
        if header {
            self.windows = bytes.starts_with(b"PAGEDU64")
                || bytes.starts_with(b"PAGEDUMP")
                || is_kuser_shared_data(bytes);
            self.linux = bytes.starts_with(b"EMiL\x01\0\0\0")
                || bytes.starts_with(b"LiME\0\0\0\x01")
                || bytes.starts_with(b"KDUMP   ");
            if self.ambiguous() {
                return;
            }
        }
        // Bare MDMP, ELF and Mach-O magic are not specific to one OS.
        let mut check_l = !self.linux;
        let mut check_d = !self.mac;
        let mut check_r = !self.windows;
        let mut base = 0usize;
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let word = u64::from_ne_bytes(chunk.try_into().unwrap());
            if word != 0
                && ((check_l && word_has_byte(word, b'L'))
                    || (check_d && word_has_byte(word, b'D'))
                    || (check_r && word_has_byte(word, b'R')))
            {
                for offset in 0..8 {
                    self.scan_at(bytes, base + offset);
                    if self.ambiguous() {
                        return;
                    }
                }
                check_l = !self.linux;
                check_d = !self.mac;
                check_r = !self.windows;
            }
            base += 8;
        }
        for i in base..bytes.len() {
            self.scan_at(bytes, i);
            if self.ambiguous() {
                return;
            }
        }
    }
}

fn is_kuser_shared_data(bytes: &[u8]) -> bool {
    if bytes.len() < 0x274 {
        return false;
    }
    let tick = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let major = u32::from_le_bytes(bytes[0x26c..0x270].try_into().unwrap());
    let minor = u32::from_le_bytes(bytes[0x270..0x274].try_into().unwrap());
    let product = u32::from_le_bytes(bytes[0x264..0x268].try_into().unwrap());
    tick == 0x0fa0_0000
        && (5..=10).contains(&major)
        && minor <= 3
        && (1..=3).contains(&product)
        && bytes[0x30].is_ascii_alphabetic()
        && bytes[0x31] == 0
        && bytes[0x32] == b':'
        && bytes[0x33] == 0
        && bytes[0x34] == b'\\'
        && bytes[0x35] == 0
}

/// Best-effort Volatility 2 Windows profile heuristic from kernel PDB, PE
/// architecture/timestamp, or `KUSER_SHARED_DATA`. Never executes external tools.
pub(super) fn detect_windows_vol2_profile(path: &Path) -> io::Result<Option<&'static str>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(None);
    }
    let mut file = fs::File::open(path)?;
    let size = file.metadata()?.len();
    let scan_len = size.min(PREFIX) as usize;
    if scan_len < 64 {
        return Ok(None);
    }
    let mut buf = vec![0u8; scan_len.min(BLOCK)];
    let mut is_x86_pae = false;
    let mut is_x64 = false;
    let mut saw_win_kernel = false;
    let mut kuser_ver: Option<(u32, u32, u32)> = None;
    let mut kernel_ts: Option<u32> = None;

    let mut offset = 0u64;
    while offset < scan_len as u64 {
        let n = (scan_len as u64 - offset).min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        if offset == 0 && is_kuser_shared_data(&buf[..n]) {
            let major = u32::from_le_bytes(buf[0x26c..0x270].try_into().unwrap());
            let minor = u32::from_le_bytes(buf[0x270..0x274].try_into().unwrap());
            let build = u32::from_le_bytes(buf[0x260..0x264].try_into().unwrap());
            kuser_ver = Some((major, minor, build));
        }
        // Scan for RSDS kernel PDB markers.
        for i in 0..n.saturating_sub(36) {
            if &buf[i..i + 4] == b"RSDS" {
                let tail = &buf[i + 24..(i + 44).min(n)];
                if tail.len() >= 12 {
                    if tail[..12].eq_ignore_ascii_case(b"ntkrpamp.pdb")
                        || tail[..12].eq_ignore_ascii_case(b"ntkrnlpa.pdb")
                    {
                        saw_win_kernel = true;
                        is_x86_pae = true;
                    } else if tail[..12].eq_ignore_ascii_case(b"ntkrnlmp.pdb")
                        || tail[..12].eq_ignore_ascii_case(b"ntoskrnl.pdb")
                    {
                        saw_win_kernel = true;
                    }
                }
            }
        }
        // Check page-aligned kernel PE machine/timestamp in early pages.
        if offset < 8 * 1024 * 1024 {
            let mut p = 0usize;
            while p + 4096 <= n {
                if buf[p] == b'M' && buf[p + 1] == b'Z' {
                    let off = u32::from_le_bytes(buf[p + 0x3c..p + 0x40].try_into().unwrap()) as usize;
                    if (0x40..0x400).contains(&off)
                        && p + off + 16 <= n
                        && &buf[p + off..p + off + 4] == b"PE\0\0"
                    {
                        let mach = u16::from_le_bytes([buf[p + off + 4], buf[p + off + 5]]);
                        let ts = u32::from_le_bytes(
                            buf[p + off + 8..p + off + 12].try_into().unwrap(),
                        );
                        if mach == 0x8664 {
                            is_x64 = true;
                        } else if mach == 0x014c {
                            is_x86_pae = true;
                        }
                        if kernel_ts.is_none() && ts > 0x4000_0000 {
                            kernel_ts = Some(ts);
                        }
                    }
                }
                p += 4096;
            }
        }
        offset += n as u64;
    }

    if let Some((major, minor, build)) = kuser_ver {
        return Ok(Some(match (major, minor, build, is_x64) {
            (10, _, b, true) if b >= 19041 => "Win10x64_19041",
            (10, _, b, true) if b >= 18362 => "Win10x64_18362",
            (10, _, b, true) if b >= 17763 => "Win10x64_17763",
            (10, _, b, true) if b >= 17134 => "Win10x64_17134",
            (10, _, b, true) if b >= 15063 => "Win10x64_15063",
            (10, _, _, true) => "Win10x64",
            (10, _, _, false) => "Win10x86",
            (6, 3, _, true) => "Win8SP1x64",
            (6, 3, _, false) => "Win8SP1x86",
            (6, 2, _, true) => "Win8SP0x64",
            (6, 1, 7600, false) => "Win7SP0x86",
            (6, 1, 7600, true) => "Win7SP0x64",
            (6, 1, _, false) => "Win7SP1x86",
            (6, 1, _, true) => "Win7SP1x64",
            (5, 1, _, _) => "WinXPSP3x86",
            _ if is_x64 => "Win10x64_19041",
            _ => "Win7SP1x86",
        }));
    }

    if saw_win_kernel {
        if is_x86_pae && !is_x64 {
            // Win7 SP1 x86 PAE (2010-11-20 ts 0x4ce79297) and similar x86 PAE images.
            if kernel_ts.is_some_and(|ts| ts < 0x4900_0000) {
                return Ok(Some("WinXPSP3x86"));
            }
            return Ok(Some("Win7SP1x86"));
        }
        if is_x64 {
            if kernel_ts.is_some_and(|ts| ts >= 0x5500_0000) {
                return Ok(Some("Win10x64_19041"));
            }
            return Ok(Some("Win7SP1x64"));
        }
        return Ok(Some("Win7SP1x64"));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(data: &[u8], expected: Option<&str>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("windows-linux-mac.raw");
        fs::write(&path, data).unwrap();
        assert_eq!(detect(&path).unwrap(), expected);
    }

    #[test]
    fn headers_and_kernel_signatures() {
        check(b"PAGEDU64", Some("windows"));
        check(b"EMiL\x01\0\0\0", Some("linux"));
        check(b"\0Linux version 6.8.0-1", Some("linux"));
        check(b"\0Darwin Kernel Version 23.0.0:", Some("mac"));
        let mut raw = vec![0; BLOCK - 3];
        raw.extend_from_slice(b"RSDS");
        raw.extend_from_slice(&[1; 20]);
        raw.extend_from_slice(b"ntkrnlmp.pdb\0");
        check(&raw, Some("windows"));
    }

    #[test]
    fn windows_fallback_requires_distinct_components() {
        let mut bytes = Vec::new();
        for name in ["ndis.pdb", "NDIS.PDB", "tcpip.pdb"] {
            bytes.extend_from_slice(b"RSDS");
            bytes.extend_from_slice(&[1; 20]);
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
            check(&bytes, (name == "tcpip.pdb").then_some("windows"));
        }
    }

    #[test]
    fn ambiguous_or_weak_signals() {
        check(b"", None);
        check(
            b"MDMP\0ntkrnlmp.pdb\0Linux version %s Darwin Kernel Version x",
            None,
        );
        check(b"PAGEDUMP\0Linux version 6.1", None);
        check(b"Linux version 5.1\0Darwin Kernel Version 22.1", None);
    }

    #[test]
    fn rejects_non_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(detect(dir.path()).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            let file = dir.path().join("file");
            fs::write(&file, b"PAGEDUMP").unwrap();
            std::os::unix::fs::symlink(file, &link).unwrap();
            assert!(detect(&link).is_err());
        }
    }
}
