//! Best-effort OS family hint, not a version, symbol or profile match. Only
//! sampled regions can contribute evidence; never retain or print their bytes.
use std::{
    fs,
    io::{self, Cursor, Read, Seek, SeekFrom},
    path::Path,
    process::Stdio,
};

const BLOCK: usize = 1024 * 1024;
const PREFIX: u64 = 32 * BLOCK as u64;
const SAMPLES: u64 = 32;
const OVERLAP: usize = 64;
const COMPRESSED_PROBE_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompressedFormat {
    Xz,
    Gzip,
    Zstd,
    Bzip2,
    Zip,
    SevenZip,
}

fn detect_compressed_format<R: Read + Seek>(
    reader: &mut R,
    size: u64,
    head: &[u8],
) -> io::Result<Option<CompressedFormat>> {
    if head.starts_with(b"\xfd7zXZ\x00") {
        return Ok(Some(CompressedFormat::Xz));
    }
    if head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b {
        return Ok(Some(CompressedFormat::Gzip));
    }
    if head.starts_with(b"\x28\xb5\x2f\xfd") {
        return Ok(Some(CompressedFormat::Zstd));
    }
    if head.len() >= 4 && head.starts_with(b"BZh") && (b'1'..=b'9').contains(&head[3]) {
        return Ok(Some(CompressedFormat::Bzip2));
    }
    if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Ok(Some(CompressedFormat::SevenZip));
    }
    if head.starts_with(b"PK\x03\x04") {
        // Distinguish ordinary ZIP containers from AFF4 (which stores `aff4://` in the EOCD comment).
        let n = size.min(1024) as usize;
        if n >= 22 {
            let mut tail = vec![0u8; n];
            reader.seek(SeekFrom::Start(size - n as u64))?;
            reader.read_exact(&mut tail)?;
            let is_aff4 = tail.windows(29).enumerate().any(|(i, record)| {
                record.starts_with(b"PK\x05\x06")
                    && &record[22..] == b"aff4://"
                    && i + 22 + usize::from(u16::from_le_bytes([record[20], record[21]])) == n
            });
            if !is_aff4 {
                return Ok(Some(CompressedFormat::Zip));
            }
        }
    }
    Ok(None)
}

fn spawn_bounded_decompressor(program: &str, args: &[&str], path: &Path) -> Option<Vec<u8>> {
    let mut cmd = crate::background_command(program);
    cmd.args(args)
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    while out.len() < COMPRESSED_PROBE_LIMIT {
        let want = (COMPRESSED_PROBE_LIMIT - out.len()).min(buf.len());
        match stdout.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    drop(stdout);
    let _ = child.kill();
    let _ = child.wait();
    if out.is_empty() { None } else { Some(out) }
}

fn decompress_prefix(path: &Path, fmt: CompressedFormat) -> Option<Vec<u8>> {
    match fmt {
        CompressedFormat::Gzip => {
            if let Ok(file) = fs::File::open(path) {
                let mut dec = flate2::read::MultiGzDecoder::new(file);
                let mut out = Vec::new();
                let mut buf = [0u8; 64 * 1024];
                while out.len() < COMPRESSED_PROBE_LIMIT {
                    let want = (COMPRESSED_PROBE_LIMIT - out.len()).min(buf.len());
                    match dec.read(&mut buf[..want]) {
                        Ok(0) => break,
                        Ok(n) => out.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if !out.is_empty() {
                    return Some(out);
                }
            }
            spawn_bounded_decompressor("gzip", &["-dc"], path)
                .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path))
        }
        CompressedFormat::Xz => spawn_bounded_decompressor("xz", &["-dc"], path)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path)),
        CompressedFormat::Zstd => spawn_bounded_decompressor("zstd", &["-dc"], path)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path)),
        CompressedFormat::Bzip2 => spawn_bounded_decompressor("bzip2", &["-dc"], path)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path)),
        CompressedFormat::Zip => spawn_bounded_decompressor("unzip", &["-p"], path)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path))
            .or_else(|| spawn_bounded_decompressor("7za", &["x", "-so"], path)),
        CompressedFormat::SevenZip => spawn_bounded_decompressor("7z", &["x", "-so"], path)
            .or_else(|| spawn_bounded_decompressor("7zz", &["x", "-so"], path))
            .or_else(|| spawn_bounded_decompressor("7za", &["x", "-so"], path)),
    }
}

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

    // Check for compressed memory dumps first and probe the bounded decompressed prefix.
    if size >= 4 {
        let probe_len = (size as usize).min(64);
        let mut probe = vec![0u8; probe_len];
        file.read_exact(&mut probe)?;
        if let Some(comp) = detect_compressed_format(&mut file, size, &probe)? {
            if let Some(prefix) = decompress_prefix(path, comp) {
                let plen = prefix.len() as u64;
                let mut cursor = Cursor::new(prefix.as_slice());
                return detect_reader(&mut cursor, plen);
            }
            return Ok(None);
        }
        file.seek(SeekFrom::Start(0))?;
    }

    detect_reader(&mut file, size)
}

fn detect_reader<R: Read + Seek>(file: &mut R, size: u64) -> io::Result<Option<&'static str>> {
    // Fast authoritative header check for structured containers (MDMP, ELF ET_CORE,
    // Mach-O MH_CORE, VMware VMSS/VMSN, Breakpad microdump) before sampling body blocks,
    // so user-space strings inside a browser minidump or ELF core cannot poison OS detection.
    if size >= 12 {
        let mut head = vec![0u8; (size as usize).min(BLOCK)];
        file.read_exact(&mut head)?;
        if head.starts_with(b"MDMP") {
            if let Some(os) = detect_mdmp_platform(&head) {
                return Ok(Some(os));
            }
        } else if is_vmware_vmss_magic(&head) {
            if let Some(os) = detect_vmware_vmss_platform(file, size, &head)? {
                return Ok(Some(os));
            }
        } else if head.starts_with(b"\x7fELF") && head.len() >= 64 {
            if let Some(os) = detect_elf_core_platform_reader(file, size, &head)? {
                return Ok(Some(os));
            }
        } else if is_macho_core(&head) {
            return Ok(Some("mac"));
        } else if head.len() >= 34
            && head[..head.len().min(8192)]
                .windows(34)
                .any(|w| w == b"-----BEGIN BREAKPAD MICRODUMP-----")
        {
            if let Some(os) = detect_breakpad_microdump_platform(&head) {
                return Ok(Some(os));
            }
        }
        file.seek(SeekFrom::Start(0))?;
    }

    let mut hints = Hints::default();
    let mut buf = vec![0; BLOCK + OVERLAP];
    // Cover the first 32 MiB, Linux x86_64 KASLR zone (128-256 MiB), then at most
    // 32 evenly spaced MiB including the tail. Carry only contiguous bytes across
    // contiguous block boundaries.
    let rest = size.saturating_sub(PREFIX);
    let count = rest.div_ceil(BLOCK as u64).min(SAMPLES);
    let mut offset_list: Vec<u64> = (0..size.min(PREFIX)).step_by(BLOCK).collect();
    if size > 128 * 1024 * 1024 {
        for off in (128 * 1024 * 1024..size.min(256 * 1024 * 1024)).step_by(8 * BLOCK) {
            offset_list.push(off);
        }
    }
    for i in 0..count {
        let gaps = rest.saturating_sub(SAMPLES * BLOCK as u64);
        let off =
            PREFIX + i * BLOCK as u64 + (gaps as u128 * i as u128 / (SAMPLES - 1) as u128) as u64;
        if !offset_list.contains(&off) {
            offset_list.push(off);
        }
    }
    offset_list.sort_unstable();
    let mut end = 0;
    let mut carry = 0;
    for offset in offset_list {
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
    generic_pdbs: std::collections::HashSet<String>,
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
                if self.generic_pdbs.len() < 4 {
                    let tail = &name[..name.len().min(96)];
                    if let Some(nul) = tail.iter().position(|&b| b == 0)
                        && (5..=90).contains(&nul)
                        && tail[..nul].iter().all(|&b| (0x20..0x7f).contains(&b))
                    {
                        let s = String::from_utf8_lossy(&tail[..nul]).to_ascii_lowercase();
                        if s.ends_with(".pdb") {
                            self.generic_pdbs.insert(s);
                        }
                    }
                }
                self.windows = self.drivers.count_ones() >= 2
                    || self.generic_pdbs.len() >= 4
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
                || bytes.starts_with(b"KDUMP   ")
                || bytes.windows(12).any(|w| w == b"androidboot.");
            if bytes.starts_with(b"MDMP") {
                if let Some(os) = detect_mdmp_platform(bytes) {
                    match os {
                        "windows" => self.windows = true,
                        "linux" => self.linux = true,
                        "mac" => self.mac = true,
                        _ => {}
                    }
                    return;
                }
            } else if bytes.starts_with(b"\x7fELF") && bytes.len() >= 20 {
                if let Some(os) = detect_elf_core_platform(bytes) {
                    if os == "linux" {
                        self.linux = true;
                        return;
                    }
                }
            } else if is_macho_core(bytes) {
                self.mac = true;
                return;
            }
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

fn is_vmware_vmss_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    matches!(
        u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        0xbed2_bed0 | 0xbed2_bed1 | 0xbed2_bed2 | 0xbed2_bed3 | 0xbad1_bad1
    )
}

fn vmware_guest_os_family(guest_os: &str) -> Option<&'static str> {
    let low = guest_os.trim().to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    if low.contains("darwin") || low.contains("macos") || low.contains("osx") {
        return Some("mac");
    }
    if low.contains("win") || low.contains("nt4") || low.contains("vista") || low.starts_with("dos")
    {
        return Some("windows");
    }
    if low.contains("linux")
        || low.contains("ubuntu")
        || low.contains("debian")
        || low.contains("centos")
        || low.contains("rhel")
        || low.contains("fedora")
        || low.contains("suse")
        || low.contains("sles")
        || low.contains("oracle")
        || low.contains("rocky")
        || low.contains("alma")
        || low.contains("arch")
        || low.contains("kali")
        || low.contains("alpine")
        || low.contains("photon")
        || low.contains("coreos")
        || low.contains("android")
    {
        return Some("linux");
    }
    None
}

fn extract_vmx_guest_os(text: &str) -> Option<String> {
    for line in text.lines().take(512) {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("guestos")
        {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() && val.len() <= 64 {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn detect_vmware_vmss_platform<R: Read + Seek>(
    reader: &mut R,
    size: u64,
    head: &[u8],
) -> io::Result<Option<&'static str>> {
    if !is_vmware_vmss_magic(head) {
        return Ok(None);
    }
    let magic = u32::from_le_bytes(head[0..4].try_into().unwrap());
    let version = u32::from_le_bytes(head[4..8].try_into().unwrap());
    let raw_groups = u32::from_le_bytes(head[8..12].try_into().unwrap()) as usize;
    let group_count = raw_groups.min(256);
    let entry_size = if matches!(magic, 0xbed2_bed2 | 0xbed2_bed3) || version >= 1 {
        80usize
    } else {
        72usize
    };
    let dir_bytes = group_count.saturating_mul(entry_size);
    if group_count == 0 || 12u64.saturating_add(dir_bytes as u64) > size {
        return Ok(None);
    }
    let mut dir = vec![0u8; dir_bytes];
    reader.seek(SeekFrom::Start(12))?;
    if reader.read_exact(&mut dir).is_err() {
        return Ok(None);
    }

    let mut groups: Vec<(String, u64, u64)> = Vec::with_capacity(group_count);
    for i in 0..group_count {
        let rec = &dir[i * entry_size..(i + 1) * entry_size];
        let name_end = rec[..64].iter().position(|&b| b == 0).unwrap_or(64);
        let name = String::from_utf8_lossy(&rec[..name_end]).trim().to_owned();
        let (tags_off, tags_size) = if entry_size == 80 {
            (
                u64::from_le_bytes(rec[64..72].try_into().unwrap()),
                u64::from_le_bytes(rec[72..80].try_into().unwrap()),
            )
        } else {
            (
                u32::from_le_bytes(rec[64..68].try_into().unwrap()) as u64,
                u32::from_le_bytes(rec[68..72].try_into().unwrap()) as u64,
            )
        };
        if !name.is_empty() && tags_off >= 12 && tags_off < size {
            groups.push((name, tags_off, tags_size));
        }
    }

    let mut mem_spans: Vec<(u64, u64)> = Vec::new();
    for (_gname, tags_off, tags_size) in &groups {
        let limit = if *tags_size > 0 {
            tags_off.saturating_add(*tags_size).min(size)
        } else {
            size
        };
        let mut pos = *tags_off;
        for _ in 0..2048 {
            if pos + 2 > limit {
                break;
            }
            let mut hdr = [0u8; 2];
            if reader.seek(SeekFrom::Start(pos)).is_err() || reader.read_exact(&mut hdr).is_err() {
                break;
            }
            let flags = hdr[0];
            if flags == 0 {
                break;
            }
            let size_type = flags & 0x3f;
            let idx_count = usize::from((flags >> 6) & 0x03);
            let name_len = usize::from(hdr[1]);
            pos += 2;
            if name_len == 0 || pos + name_len as u64 > limit {
                break;
            }
            let mut nbuf = vec![0u8; name_len];
            if reader.read_exact(&mut nbuf).is_err() {
                break;
            }
            pos += name_len as u64;
            let idx_bytes = (idx_count * 4) as u64;
            if pos + idx_bytes > limit {
                break;
            }
            pos += idx_bytes;
            let tname = String::from_utf8_lossy(&nbuf);

            let (data_off, data_len, next_pos) = if size_type == 62 {
                if pos + 10 > limit {
                    break;
                }
                let mut bh = [0u8; 10];
                if reader.seek(SeekFrom::Start(pos)).is_err() || reader.read_exact(&mut bh).is_err()
                {
                    break;
                }
                let nbytes = u32::from_le_bytes(bh[0..4].try_into().unwrap()) as u64;
                let pad = u16::from_le_bytes([bh[8], bh[9]]) as u64;
                let doff = pos.saturating_add(10).saturating_add(pad);
                let end = doff.saturating_add(nbytes);
                if end > size {
                    break;
                }
                (doff, nbytes, end)
            } else if size_type == 63 {
                if pos + 18 > limit {
                    break;
                }
                let mut bh = [0u8; 18];
                if reader.seek(SeekFrom::Start(pos)).is_err() || reader.read_exact(&mut bh).is_err()
                {
                    break;
                }
                let nbytes = u64::from_le_bytes(bh[0..8].try_into().unwrap());
                let pad = u16::from_le_bytes([bh[16], bh[17]]) as u64;
                let doff = pos.saturating_add(18).saturating_add(pad);
                let end = doff.saturating_add(nbytes);
                if end > size {
                    break;
                }
                (doff, nbytes, end)
            } else {
                let nbytes = u64::from(size_type);
                let end = pos.saturating_add(nbytes);
                if end > limit {
                    break;
                }
                (pos, nbytes, end)
            };

            if tname.eq_ignore_ascii_case("guestos") && data_len > 0 && data_len <= 128 {
                let mut val = vec![0u8; data_len as usize];
                if reader.seek(SeekFrom::Start(data_off)).is_ok()
                    && reader.read_exact(&mut val).is_ok()
                {
                    let s = String::from_utf8_lossy(
                        val.split(|&b| b == 0).next().unwrap_or(&[]),
                    );
                    if let Some(os) = vmware_guest_os_family(&s) {
                        return Ok(Some(os));
                    }
                }
            } else if (tname.eq_ignore_ascii_case("config") || tname.eq_ignore_ascii_case("vmx"))
                && data_len > 8
                && data_len <= 256 * 1024
            {
                let mut val = vec![0u8; data_len as usize];
                if reader.seek(SeekFrom::Start(data_off)).is_ok()
                    && reader.read_exact(&mut val).is_ok()
                {
                    let text = String::from_utf8_lossy(&val);
                    if let Some(gos) = extract_vmx_guest_os(&text)
                        && let Some(os) = vmware_guest_os_family(&gos)
                    {
                        return Ok(Some(os));
                    }
                }
            } else if tname.eq_ignore_ascii_case("memory") && data_len >= 4096 {
                mem_spans.push((data_off, data_len));
            }
            pos = next_pos;
        }
    }

    // Fallback: scan up to 16 MiB across discovered VMware Memory data blocks for OS signatures.
    if !mem_spans.is_empty() {
        let mut hints = Hints::default();
        let mut budget = COMPRESSED_PROBE_LIMIT as u64;
        let mut buf = vec![0u8; BLOCK];
        for (start, len) in mem_spans {
            if budget == 0 {
                break;
            }
            let mut off = start;
            let end = start.saturating_add(len).min(size);
            while off < end && budget > 0 {
                let n = (end - off).min(BLOCK as u64).min(budget) as usize;
                if reader.seek(SeekFrom::Start(off)).is_err()
                    || reader.read_exact(&mut buf[..n]).is_err()
                {
                    break;
                }
                hints.scan(&buf[..n], off == start);
                if hints.ambiguous() {
                    return Ok(None);
                }
                off += n as u64;
                budget = budget.saturating_sub(n as u64);
            }
        }
        return Ok(match (hints.windows, hints.linux, hints.mac) {
            (true, false, false) => Some("windows"),
            (false, true, false) => Some("linux"),
            (false, false, true) => Some("mac"),
            _ => None,
        });
    }

    Ok(None)
}

fn read_mdmp_utf16_string(bytes: &[u8], rva: usize) -> Option<String> {
    if rva < 32 || rva.saturating_add(4) > bytes.len() {
        return None;
    }
    let blen = u32::from_le_bytes(bytes[rva..rva + 4].try_into().ok()?) as usize;
    if blen == 0 || blen > 2048 || blen % 2 != 0 || rva.saturating_add(4 + blen) > bytes.len() {
        return None;
    }
    let units: Vec<u16> = bytes[rva + 4..rva + 4 + blen]
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .take_while(|&u| u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn infer_os_from_module_path(path: &str) -> Option<&'static str> {
    let low = path.to_ascii_lowercase();
    if low.contains("\\windows\\")
        || low.contains("\\system32\\")
        || low.ends_with(".dll")
        || low.ends_with(".exe")
        || (low.len() >= 3 && low.as_bytes()[0].is_ascii_alphabetic() && low.as_bytes()[1] == b':')
    {
        return Some("windows");
    }
    if low.contains("/system/library/")
        || low.contains(".framework/")
        || low.ends_with(".dylib")
        || low.contains("/applications/")
    {
        return Some("mac");
    }
    if low.starts_with("/lib/")
        || low.starts_with("/lib64/")
        || low.starts_with("/usr/lib/")
        || low.starts_with("/system/lib")
        || low.contains(".so.")
        || low.ends_with(".so")
    {
        return Some("linux");
    }
    None
}

fn detect_mdmp_platform(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 32 || !bytes.starts_with(b"MDMP") {
        return None;
    }
    let count = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let dir = u32::from_le_bytes(bytes[12..16].try_into().ok()?) as usize;
    if dir >= bytes.len() || bytes.len() - dir < 12 {
        return None;
    }
    let strict_dir = dir >= 32 && dir.saturating_add(count.saturating_mul(12)) <= bytes.len();
    let max_avail = (bytes.len() - dir) / 12;
    let entries = count.min(max_avail).min(256);

    let mut has_breakpad_linux = false;
    let mut module_os: Option<&'static str> = None;
    let mut module_ambiguous = false;

    for i in 0..entries {
        let off = dir + i * 12;
        let st = u32::from_le_bytes(bytes[off..off + 4].try_into().ok()?);
        let len = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().ok()?) as usize;
        let rva = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().ok()?) as usize;
        // Tolerate partial SystemInfoStream (type 7) as long as the 24-byte header we need is in bounds.
        if st == 7 && len >= 24 && rva >= 32 && rva.saturating_add(24) <= bytes.len() {
            let arch = u16::from_le_bytes([bytes[rva], bytes[rva + 1]]);
            let platform_id = u32::from_le_bytes(bytes[rva + 20..rva + 24].try_into().ok()?);
            let known_arch = matches!(arch, 0 | 5 | 6 | 9 | 12 | 0x8003 | 0xffff);
            if strict_dir || known_arch {
                if let Some(os) = match platform_id {
                    1..=3 => Some("windows"),
                    0x8101 | 0x8102 => Some("mac"),
                    0x8201 | 0x8203 => Some("linux"),
                    _ => None,
                } {
                    return Some(os);
                }
            }
        }
        if (0x4767_0003..=0x4767_000a).contains(&st) {
            has_breakpad_linux = true;
        }
        // Fallback: infer OS from ModuleListStream (type 4) UTF-16LE paths when SystemInfoStream is absent/corrupt.
        if st == 4 && len >= 4 && rva >= 32 && rva.saturating_add(4) <= bytes.len() {
            let mod_count = u32::from_le_bytes(bytes[rva..rva + 4].try_into().ok()?) as usize;
            let avail_mods = bytes.len().saturating_sub(rva + 4) / 108;
            for m in 0..mod_count.min(avail_mods).min(32) {
                let moff = rva + 4 + m * 108;
                let name_rva =
                    u32::from_le_bytes(bytes[moff + 20..moff + 24].try_into().ok()?) as usize;
                if let Some(mpath) = read_mdmp_utf16_string(bytes, name_rva)
                    && let Some(os) = infer_os_from_module_path(&mpath)
                {
                    match module_os {
                        None => module_os = Some(os),
                        Some(prev) if prev != os => module_ambiguous = true,
                        _ => {}
                    }
                }
            }
        }
    }
    if has_breakpad_linux {
        Some("linux")
    } else if !module_ambiguous {
        module_os
    } else {
        None
    }
}

fn detect_elf_core_platform_reader<R: Read + Seek>(
    file: &mut R,
    size: u64,
    bytes: &[u8],
) -> io::Result<Option<&'static str>> {
    if bytes.len() < 64 || !bytes.starts_with(b"\x7fELF") || !matches!(bytes[4], 1 | 2) || !matches!(bytes[5], 1 | 2) {
        return Ok(None);
    }
    let class64 = bytes[4] == 2;
    let little = bytes[5] == 1;
    let u16_at = |b: &[u8], o: usize| {
        let p = [b[o], b[o + 1]];
        if little { u16::from_le_bytes(p) } else { u16::from_be_bytes(p) }
    };
    let u32_at = |b: &[u8], o: usize| {
        let p = [b[o], b[o + 1], b[o + 2], b[o + 3]];
        if little { u32::from_le_bytes(p) } else { u32::from_be_bytes(p) }
    };
    let u64_at = |b: &[u8], o: usize| {
        let p: [u8; 8] = b[o..o + 8].try_into().unwrap();
        if little { u64::from_le_bytes(p) } else { u64::from_be_bytes(p) }
    };
    if u16_at(bytes, 16) != 4 {
        return Ok(None);
    }
    if bytes[7] == 3 {
        return Ok(Some("linux"));
    }
    // Parse actual PT_NOTE segments (which gdb/gcore commonly place at the very end of the file!)
    let (phoff, phentsize, phnum) = if class64 {
        (u64_at(bytes, 32), u16_at(bytes, 54) as u64, u16_at(bytes, 56) as u64)
    } else {
        (u32_at(bytes, 28) as u64, u16_at(bytes, 42) as u64, u16_at(bytes, 44) as u64)
    };
    let min_ent = if class64 { 56 } else { 32 };
    let mut saw_linux_note = false;
    let mut saw_vm_note = false;
    if phoff > 0 && phentsize >= min_ent && phnum > 0 && phnum != 0xffff {
        let capped = phnum.min(512);
        if phoff.saturating_add(capped.saturating_mul(phentsize)) <= size {
            let mut ph = vec![0u8; phentsize as usize];
            for i in 0..capped {
                if file.seek(SeekFrom::Start(phoff + i * phentsize)).is_err()
                    || file.read_exact(&mut ph).is_err()
                {
                    break;
                }
                if u32_at(&ph, 0) != 4 {
                    continue;
                }
                let (poff, pfilesz) = if class64 {
                    (u64_at(&ph, 8), u64_at(&ph, 32))
                } else {
                    (u32_at(&ph, 4) as u64, u32_at(&ph, 16) as u64)
                };
                if pfilesz == 0 || pfilesz > 4 * 1024 * 1024 || poff.saturating_add(pfilesz) > size {
                    continue;
                }
                let mut nd = vec![0u8; pfilesz.min(256 * 1024) as usize];
                if file.seek(SeekFrom::Start(poff)).is_ok() && file.read_exact(&mut nd).is_ok() {
                    if nd.windows(6).any(|w| w == b"VBCORE")
                        || nd.windows(5).any(|w| w == b"VBCPU")
                        || nd.windows(5).any(|w| w == b"QEMU\0")
                    {
                        saw_vm_note = true;
                    } else if nd.windows(6).any(|w| w == b"LINUX\0")
                        || (nd.windows(5).any(|w| w == b"CORE\0")
                            && (nd.windows(5).any(|w| w == b"/lib/")
                                || nd.windows(7).any(|w| w == b"/lib64/")
                                || nd.windows(9).any(|w| w == b"/usr/lib/")
                                || nd.windows(5).any(|w| w == b"/bin/")
                                || nd.windows(5).any(|w| w == b"/opt/")))
                    {
                        saw_linux_note = true;
                    }
                }
            }
        }
    }
    if saw_vm_note {
        return Ok(None);
    }
    if saw_linux_note {
        return Ok(Some("linux"));
    }
    Ok(detect_elf_core_platform(bytes))
}

fn detect_breakpad_microdump_platform(bytes: &[u8]) -> Option<&'static str> {
    let slice = &bytes[..bytes.len().min(8192)];
    const MARKER: &[u8] = b"-----BEGIN BREAKPAD MICRODUMP-----";
    let start = slice.windows(MARKER.len()).position(|w| w == MARKER)?;
    let head = String::from_utf8_lossy(&slice[start..]);
    for line in head.lines().take(64) {
        let body = line
            .split_once(": ")
            .map(|(_, r)| r)
            .unwrap_or(line)
            .trim_start();
        if let Some(rest) = body.strip_prefix("O ") {
            return match rest.split_whitespace().next() {
                Some("L" | "A") => Some("linux"),
                Some("M") => Some("mac"),
                Some("W") => Some("windows"),
                _ => None,
            };
        }
    }
    None
}

fn detect_elf_core_platform(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 64 || !bytes.starts_with(b"\x7fELF") {
        return None;
    }
    let little = bytes[5] == 1;
    let u16_at = |o: usize| {
        let p = [bytes[o], bytes[o + 1]];
        if little { u16::from_le_bytes(p) } else { u16::from_be_bytes(p) }
    };
    let e_type = u16_at(16);
    if e_type != 4 {
        return None;
    }
    if bytes[7] == 3 {
        return Some("linux");
    }
    // VirtualBox (VBCORE/VBCPU) and QEMU guest-RAM ELF cores can hold Windows, Linux, or macOS.
    // Do not assume Linux from the ELF header alone; let the body scan identify the guest OS.
    let probe = &bytes[..bytes.len().min(256 * 1024)];
    if probe.windows(6).any(|w| w == b"VBCORE")
        || probe.windows(5).any(|w| w == b"VBCPU")
        || probe.windows(5).any(|w| w == b"QEMU\0")
    {
        return None;
    }
    // Many Linux user-mode ELF core dumps leave EI_OSABI=0 (SYSV) but contain a "LINUX" note
    // or NT_FILE /lib/ /usr/ paths inside PT_NOTE.
    if probe.windows(6).any(|w| w == b"LINUX\0")
        || (probe.windows(5).any(|w| w == b"CORE\0")
            && (probe.windows(5).any(|w| w == b"/lib/")
                || probe.windows(7).any(|w| w == b"/lib64/")
                || probe.windows(9).any(|w| w == b"/usr/lib/")))
    {
        return Some("linux");
    }
    None
}

fn is_macho_core(bytes: &[u8]) -> bool {
    if bytes.len() < 28 {
        return false;
    }
    let m = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let filetype = match m {
        0xfeed_facf | 0xfeed_face => u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        0xcffa_edfe | 0xcefa_edfe => u32::from_be_bytes(bytes[12..16].try_into().unwrap()),
        _ => return false,
    };
    filetype == 4 // MH_CORE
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
/// architecture/timestamp, or `KUSER_SHARED_DATA`. Never executes external tools
/// except bounded streaming decompression for compressed dumps.
pub(super) fn detect_windows_vol2_profile(path: &Path) -> io::Result<Option<&'static str>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(None);
    }
    let mut file = fs::File::open(path)?;
    let size = file.metadata()?.len();
    if size >= 4 {
        let probe_len = (size as usize).min(64);
        let mut probe = vec![0u8; probe_len];
        file.read_exact(&mut probe)?;
        if let Some(comp) = detect_compressed_format(&mut file, size, &probe)? {
            if let Some(prefix) = decompress_prefix(path, comp) {
                let plen = prefix.len() as u64;
                let mut cursor = Cursor::new(prefix.as_slice());
                return detect_windows_vol2_profile_reader(&mut cursor, plen);
            }
            return Ok(None);
        }
        file.seek(SeekFrom::Start(0))?;
    }
    detect_windows_vol2_profile_reader(&mut file, size)
}

fn detect_windows_vol2_profile_reader<R: Read + Seek>(
    file: &mut R,
    size: u64,
) -> io::Result<Option<&'static str>> {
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
        if offset == 0 && n >= 64 && (buf.starts_with(b"PAGEDU64") || buf.starts_with(b"PAGEDUMP")) {
            let wide = buf.starts_with(b"PAGEDU64");
            let minor_build = u32::from_le_bytes(buf[12..16].try_into().unwrap());
            let mach_off = if wide { 48 } else { 32 };
            let mach = u32::from_le_bytes(buf[mach_off..mach_off + 4].try_into().unwrap());
            let x64 = wide || mach == 0x8664;
            if (2600..=100_000).contains(&minor_build) {
                return Ok(Some(match (minor_build, x64) {
                    (b, true) if b >= 19041 => "Win10x64_19041",
                    (b, true) if b >= 18362 => "Win10x64_18362",
                    (b, true) if b >= 17763 => "Win10x64_17763",
                    (b, true) if b >= 17134 => "Win10x64_17134",
                    (b, true) if b >= 15063 => "Win10x64_15063",
                    (b, true) if b >= 10240 => "Win10x64",
                    (b, false) if b >= 10240 => "Win10x86",
                    (9600, true) => "Win8SP1x64",
                    (9600, false) => "Win8SP1x86",
                    (9200, true) => "Win8SP0x64",
                    (7601, true) => "Win7SP1x64",
                    (7601, false) => "Win7SP1x86",
                    (7600, true) => "Win7SP0x64",
                    (7600, false) => "Win7SP0x86",
                    (2600, false) => "WinXPSP3x86",
                    (_, true) => "Win10x64_19041",
                    (_, false) => "Win7SP1x86",
                }));
            }
        }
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
    fn detects_mdmp_elf_core_and_pagedu64_profile() {
        // MDMP with SystemInfoStream (7) reporting Windows (platform_id=2)
        let mut mdmp = vec![0u8; 96];
        mdmp[0..4].copy_from_slice(b"MDMP");
        mdmp[8..12].copy_from_slice(&1u32.to_le_bytes()); // stream_count = 1
        mdmp[12..16].copy_from_slice(&32u32.to_le_bytes()); // dir_rva = 32
        mdmp[32..36].copy_from_slice(&7u32.to_le_bytes()); // SystemInfoStream
        mdmp[36..40].copy_from_slice(&24u32.to_le_bytes()); // len
        mdmp[40..44].copy_from_slice(&48u32.to_le_bytes()); // rva
        mdmp[48 + 20..48 + 24].copy_from_slice(&2u32.to_le_bytes()); // Windows
        check(&mdmp, Some("windows"));
        mdmp[48 + 20..48 + 24].copy_from_slice(&0x8201u32.to_le_bytes()); // Linux
        check(&mdmp, Some("linux"));

        // ELF64 ET_CORE with SYSV OSABI=0 and LINUX note
        let mut elf = vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
        elf[80..86].copy_from_slice(b"LINUX\0");
        check(&elf, Some("linux"));

        // macOS Mach-O 64-bit MH_CORE
        let mut macho = vec![0u8; 64];
        macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        macho[12..16].copy_from_slice(&4u32.to_le_bytes()); // MH_CORE
        check(&macho, Some("mac"));

        // Breakpad Linux MDMP (stream 0x47670003) with Windows strings inside user memory
        let mut bp = vec![0u8; 256];
        bp[0..4].copy_from_slice(b"MDMP");
        bp[8..12].copy_from_slice(&1u32.to_le_bytes());
        bp[12..16].copy_from_slice(&32u32.to_le_bytes());
        bp[32..36].copy_from_slice(&0x4767_0003u32.to_le_bytes());
        bp[128..128 + 16].copy_from_slice(b"RSDS\0\0\0\0\0\0\0\0\0\0\0\0");
        bp[128 + 24..128 + 36].copy_from_slice(b"ntkrnlmp.pdb");
        check(&bp, Some("linux"));

        // Android Linux RAM dump with androidboot. kernel cmdline near low physical memory
        let mut android = vec![0u8; 1024];
        let tag = b"androidboot.hardware=ranchu";
        android[128..128 + tag.len()].copy_from_slice(tag);
        check(&android, Some("linux"));

        // ELF64 ET_CORE with PT_NOTE located beyond the first 1 MiB (e.g. gcore)
        let dir_elf = tempfile::tempdir().unwrap();
        let elf_p = dir_elf.path().join("gcore.core");
        let note_off = 0x12_0000usize;
        let mut big_elf = vec![0u8; note_off + 128];
        big_elf[0..4].copy_from_slice(b"\x7fELF");
        big_elf[4] = 2;
        big_elf[5] = 1;
        big_elf[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
        big_elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        big_elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        big_elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        big_elf[64..68].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        big_elf[64 + 8..64 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
        big_elf[64 + 32..64 + 40].copy_from_slice(&64u64.to_le_bytes());
        big_elf[note_off + 12..note_off + 18].copy_from_slice(b"LINUX\0");
        fs::write(&elf_p, &big_elf).unwrap();
        assert_eq!(detect(&elf_p).unwrap(), Some("linux"));

        // Breakpad Linux/Android microdump text header
        let md = b"-----BEGIN BREAKPAD MICRODUMP-----\nV Chrome:1\nO L arm64 4 little\n";
        check(md, Some("linux"));

        // PAGEDU64 Win10 19041 Vol2 profile detection
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("crash.dmp");
        let mut pg = vec![0u8; 128];
        pg[0..8].copy_from_slice(b"PAGEDU64");
        pg[8..12].copy_from_slice(&15u32.to_le_bytes());
        pg[12..16].copy_from_slice(&19041u32.to_le_bytes());
        pg[48..52].copy_from_slice(&0x8664u32.to_le_bytes());
        fs::write(&p, &pg).unwrap();
        assert_eq!(detect_windows_vol2_profile(&p).unwrap(), Some("Win10x64_19041"));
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

    #[test]
    fn detects_compressed_memory_dumps_gzip_and_xz() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        // Gzip-compressed Linux memory dump (pure-Rust flate2 path)
        let gz_path = dir.path().join("linux.raw.gz");
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(b"\0\0\0Linux version 6.8.0-49-generic (buildd@lcy02)\0")
            .unwrap();
        let gz_bytes = enc.finish().unwrap();
        fs::write(&gz_path, &gz_bytes).unwrap();
        assert_eq!(detect(&gz_path).unwrap(), Some("linux"));

        // Gzip-compressed Windows PAGEDU64 dump
        let win_gz = dir.path().join("win.dmp.gz");
        let mut pg = vec![0u8; 128];
        pg[0..8].copy_from_slice(b"PAGEDU64");
        pg[12..16].copy_from_slice(&19041u32.to_le_bytes());
        pg[48..52].copy_from_slice(&0x8664u32.to_le_bytes());
        let mut enc2 = GzEncoder::new(Vec::new(), Compression::fast());
        enc2.write_all(&pg).unwrap();
        fs::write(&win_gz, enc2.finish().unwrap()).unwrap();
        assert_eq!(detect(&win_gz).unwrap(), Some("windows"));
        assert_eq!(
            detect_windows_vol2_profile(&win_gz).unwrap(),
            Some("Win10x64_19041")
        );
    }

    #[test]
    fn detects_vmware_vmss_guest_os_and_memory_region() {
        let build_vmss = |group_name: &str, tag_name: &str, val: &[u8], block_tag: bool| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&0xbed2_bed2u32.to_le_bytes()); // magic
            out.extend_from_slice(&1u32.to_le_bytes()); // version
            out.extend_from_slice(&1u32.to_le_bytes()); // 1 group
            let mut gname = [0u8; 64];
            gname[..group_name.len()].copy_from_slice(group_name.as_bytes());
            out.extend_from_slice(&gname);
            let tags_off = 12u64 + 80;
            out.extend_from_slice(&tags_off.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes()); // unknown tags_size
            if block_tag {
                out.push(62); // 32-bit block tag
                out.push(tag_name.len() as u8);
                out.extend_from_slice(tag_name.as_bytes());
                out.extend_from_slice(&(val.len() as u32).to_le_bytes());
                out.extend_from_slice(&(val.len() as u32).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes()); // pad
                out.extend_from_slice(val);
            } else {
                out.push(val.len() as u8);
                out.push(tag_name.len() as u8);
                out.extend_from_slice(tag_name.as_bytes());
                out.extend_from_slice(val);
            }
            out.push(0); // end of group
            out
        };

        check(&build_vmss("checkpoint", "guestOS", b"windows9-64\0", false), Some("windows"));
        check(&build_vmss("checkpoint", "guestOS", b"ubuntu-64\0", false), Some("linux"));
        check(&build_vmss("checkpoint", "guestOS", b"darwin23-64\0", false), Some("mac"));
        check(
            &build_vmss("checkpoint", "config", b"displayName = \"test\"\nguestOS = \"centos8-64\"\n", true),
            Some("linux"),
        );

        let mut mem_region = vec![0u8; 8192];
        let banner = b"Darwin Kernel Version 24.2.0: Fri Dec 6 19:01:59 PST 2024\0";
        mem_region[512..512 + banner.len()].copy_from_slice(banner);
        check(&build_vmss("memory", "Memory", &mem_region, true), Some("mac"));
    }

    #[test]
    fn tolerant_mdmp_handles_clamped_counts_and_partial_streams() {
        // Out-of-bounds stream_count (99) + truncated SystemInfoStream (declared len=56, only 32 bytes present)
        let mut mdmp = vec![0u8; 88];
        mdmp[0..4].copy_from_slice(b"MDMP");
        mdmp[8..12].copy_from_slice(&99u32.to_le_bytes()); // OOB count
        mdmp[12..16].copy_from_slice(&32u32.to_le_bytes()); // dir_rva = 32
        mdmp[32..36].copy_from_slice(&7u32.to_le_bytes()); // SystemInfoStream
        mdmp[36..40].copy_from_slice(&56u32.to_le_bytes()); // declared 56, only 44 left
        mdmp[40..44].copy_from_slice(&44u32.to_le_bytes()); // rva = 44
        mdmp[44..46].copy_from_slice(&9u16.to_le_bytes()); // x86_64
        mdmp[44 + 20..44 + 24].copy_from_slice(&2u32.to_le_bytes()); // Windows
        check(&mdmp, Some("windows"));

        // Corrupt dir_rva < 32 with Breakpad Linux stream tag inside the readable range
        let mut bp = vec![0u8; 64];
        bp[0..4].copy_from_slice(b"MDMP");
        bp[8..12].copy_from_slice(&4u32.to_le_bytes());
        bp[12..16].copy_from_slice(&2u32.to_le_bytes());
        bp[38..42].copy_from_slice(&0x4767_0009u32.to_le_bytes());
        check(&bp, Some("linux"));

        // ModuleListStream fallback when SystemInfoStream is missing
        let mut mod_mdmp = vec![0u8; 256];
        mod_mdmp[0..4].copy_from_slice(b"MDMP");
        mod_mdmp[8..12].copy_from_slice(&1u32.to_le_bytes());
        mod_mdmp[12..16].copy_from_slice(&32u32.to_le_bytes());
        mod_mdmp[32..36].copy_from_slice(&4u32.to_le_bytes()); // ModuleListStream
        mod_mdmp[36..40].copy_from_slice(&112u32.to_le_bytes());
        mod_mdmp[40..44].copy_from_slice(&48u32.to_le_bytes());
        mod_mdmp[48..52].copy_from_slice(&1u32.to_le_bytes()); // 1 module
        mod_mdmp[52 + 20..52 + 24].copy_from_slice(&176u32.to_le_bytes()); // name_rva = 176
        let name: Vec<u16> = r"C:\Windows\System32\ntdll.dll".encode_utf16().collect();
        mod_mdmp[176..180].copy_from_slice(&((name.len() * 2) as u32).to_le_bytes());
        for (i, w) in name.iter().enumerate() {
            mod_mdmp[180 + i * 2..182 + i * 2].copy_from_slice(&w.to_le_bytes());
        }
        check(&mod_mdmp, Some("windows"));
    }
}
