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
            self.windows = bytes.starts_with(b"PAGEDU64") || bytes.starts_with(b"PAGEDUMP");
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
