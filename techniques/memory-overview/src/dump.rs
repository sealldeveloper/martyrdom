use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Cursor, Read, Seek, SeekFrom},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

const PAGE: u64 = 4096;
const MAX_PAGES: u64 = 256;
const COMPRESSED_PROBE_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompressedKind {
    Xz,
    Gzip,
    Zstd,
    Bzip2,
    Zip,
    SevenZip,
}

impl CompressedKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Xz => "xz",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
            Self::Bzip2 => "bzip2",
            Self::Zip => "zip",
            Self::SevenZip => "7z",
        }
    }
}

#[allow(unused_mut)]
fn background_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn spawn_bounded_decompressor(
    program: &str,
    args: &[&str],
    path: &Path,
    cancelled: &AtomicBool,
) -> Option<Vec<u8>> {
    let mut cmd = background_command(program);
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
        if cancelled.load(Ordering::Relaxed) {
            drop(stdout);
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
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

fn decompress_prefix(path: &Path, kind: CompressedKind, cancelled: &AtomicBool) -> Option<Vec<u8>> {
    match kind {
        CompressedKind::Xz => spawn_bounded_decompressor("xz", &["-dc"], path, cancelled)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path, cancelled)),
        CompressedKind::Gzip => spawn_bounded_decompressor("gzip", &["-dc"], path, cancelled)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path, cancelled)),
        CompressedKind::Zstd => spawn_bounded_decompressor("zstd", &["-dc"], path, cancelled)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path, cancelled)),
        CompressedKind::Bzip2 => spawn_bounded_decompressor("bzip2", &["-dc"], path, cancelled)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path, cancelled)),
        CompressedKind::Zip => spawn_bounded_decompressor("unzip", &["-p"], path, cancelled)
            .or_else(|| spawn_bounded_decompressor("7z", &["x", "-so"], path, cancelled))
            .or_else(|| spawn_bounded_decompressor("7za", &["x", "-so"], path, cancelled)),
        CompressedKind::SevenZip => spawn_bounded_decompressor("7z", &["x", "-so"], path, cancelled)
            .or_else(|| spawn_bounded_decompressor("7zz", &["x", "-so"], path, cancelled))
            .or_else(|| spawn_bounded_decompressor("7za", &["x", "-so"], path, cancelled)),
    }
}

fn detect_compressed<R: Read + Seek>(
    reader: &mut R,
    size: u64,
    h: &[u8],
) -> io::Result<Option<CompressedKind>> {
    if h.starts_with(b"\xfd7zXZ\x00") {
        return Ok(Some(CompressedKind::Xz));
    }
    if h.len() >= 2 && h[0] == 0x1f && h[1] == 0x8b {
        return Ok(Some(CompressedKind::Gzip));
    }
    if h.starts_with(b"\x28\xb5\x2f\xfd") {
        return Ok(Some(CompressedKind::Zstd));
    }
    if h.len() >= 4 && h.starts_with(b"BZh") && (b'1'..=b'9').contains(&h[3]) {
        return Ok(Some(CompressedKind::Bzip2));
    }
    if h.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Ok(Some(CompressedKind::SevenZip));
    }
    if h.starts_with(b"PK\x03\x04") {
        // The AFF4 volume URN is stored in the ZIP end-of-central-directory comment.
        // Do not enumerate or unpack members, nor emit any part of the identifier.
        let mut tail = [0u8; 1024];
        let n = size.min(tail.len() as u64) as usize;
        if n >= 22 {
            reader.seek(SeekFrom::Start(size - n as u64))?;
            reader.read_exact(&mut tail[..n])?;
            let aff4 = tail[..n].windows(29).enumerate().any(|(i, record)| {
                record.starts_with(b"PK\x05\x06")
                    && &record[22..] == b"aff4://"
                    && i + 22 + usize::from(u16::from_le_bytes([record[20], record[21]])) == n
            });
            if !aff4 {
                return Ok(Some(CompressedKind::Zip));
            }
        }
    }
    Ok(None)
}

pub fn inspect(path: &Path, cancelled: &AtomicBool) -> io::Result<Value> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let size = meta.len();
    let mut h = [0; 64];
    let len = size.min(64) as usize;
    file.read_exact(&mut h[..len])?;
    let mut a =
        json!({"format":"raw", "platform":"unknown", "architecture":"unknown", "size_bytes":size});

    if let Some(comp) = detect_compressed(&mut file, size, &h[..len])? {
        a["format"] = json!(comp.as_str());
        a["compression"] = json!(comp.as_str());
        if let Some(prefix) = decompress_prefix(path, comp, cancelled) {
            if cancelled.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            a["decompressed_prefix_bytes"] = json!(prefix.len());
            let mut inner = json!({"format":"raw", "platform":"unknown", "architecture":"unknown", "size_bytes":prefix.len() as u64});
            let plen = prefix.len() as u64;
            let mut cursor = Cursor::new(prefix.as_slice());
            inspect_format(&mut cursor, plen, &mut inner)?;
            let inner_fmt = inner["format"].as_str().unwrap_or("raw").to_owned();
            a["inner_format"] = json!(inner_fmt);
            if inner_fmt != "raw" {
                a["format"] = json!(inner_fmt);
            }
            if let Some(obj) = inner.as_object() {
                for (k, v) in obj {
                    if !matches!(k.as_str(), "format" | "size_bytes") {
                        a[k] = v.clone();
                    }
                }
            }
        }
    } else {
        file.seek(SeekFrom::Start(0))?;
        inspect_format(&mut file, size, &mut a)?;
    }

    a["format_basis"] = json!(if a["format"] == "raw" {
        "fallback"
    } else {
        "signature"
    });
    if let Some(hint) = format_hint(path) {
        a["format_hint"] = json!(hint);
    }

    // Sample file pages, including headers and any short trailing page.
    let pages = size.div_ceil(PAGE);
    let count = pages.min(MAX_PAGES);
    let mut buf = [0; PAGE as usize];
    let (mut bytes, mut zero) = (0u64, 0u64);
    let mut map = String::with_capacity(count as usize);
    for i in 0..count {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let index = i * (pages - 1) / (count - 1).max(1);
        let offset = index * PAGE;
        let n = (size - offset).min(PAGE);
        file.seek(SeekFrom::Start(offset))?;
        let page = &mut buf[..n as usize];
        file.read_exact(page)?;
        bytes += n;
        let empty = page.iter().all(|&b| b == 0);
        zero += u64::from(empty);
        map.push(if empty { '0' } else { '1' });
    }
    a["sample_map"] = json!(map);
    a["page_size"] = json!(PAGE);
    a["total_pages"] = json!(pages);
    a["sampled_pages"] = json!(count);
    a["sampled_bytes"] = json!(bytes);
    a["zero_pages"] = json!(zero);
    a["nonzero_pages"] = json!(count - zero);
    Ok(a)
}

fn inspect_format<R: Read + Seek>(file: &mut R, size: u64, a: &mut Value) -> io::Result<()> {
    let mut h = [0u8; 64];
    let len = size.min(64) as usize;
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut h[..len])?;
    if h[..len].starts_with(b"PAGEDUMP") || h[..len].starts_with(b"PAGEDU64") {
        crash(file, size, &h[..len], a)?;
    } else if h[..len].starts_with(b"MDMP") {
        a["format"] = json!("minidump");
        a["endianness"] = json!("little");
        if len >= 32 {
            minidump(file, size, &h, a)?;
        }
        // Handle CTF/corrupted MDMP headers (e.g., PAGEPAGE-overwritten headers on a
        // full crash dump or raw memory dump) by falling back to body OS heuristics.
        if a["platform"] == "unknown" && size >= 4096 {
            let mut probe = json!({"format":"raw", "platform":"unknown", "architecture":"unknown"});
            let _ = kuser_shared_data(file, &mut probe);
            if probe["platform"] == "unknown" {
                let _ = windows_kernel_raw(file, size, &mut probe);
            }
            if probe["platform"] == "unknown" {
                let _ = unix_kernel_banner_raw(file, size, &mut probe);
            }
            if probe["platform"] == "unknown" {
                // Quick bounded prefix scan for KDBG / Windows OS banner on tampered crash dumps.
                let scan_len = size.min(256 * 1024) as usize;
                let mut buf = vec![0u8; scan_len];
                if file.seek(SeekFrom::Start(0)).is_ok() && file.read_exact(&mut buf).is_ok() {
                    if buf.windows(4).any(|w| w == b"KDBG")
                        || buf.windows(10).any(|w| w == b"Windows 7 ")
                        || buf.windows(11).any(|w| w == b"Windows 10 ")
                        || buf.windows(11).any(|w| w == b"Windows 11 ")
                        || buf.windows(12).any(|w| w == b"ntoskrnl.exe")
                        || buf.windows(12).any(|w| w == b"ntkrnlmp.pdb")
                    {
                        probe["platform"] = json!("windows");
                    }
                }
            }
            if probe["platform"] != "unknown" {
                a["platform"] = probe["platform"].clone();
                if a["architecture"] == "unknown" && probe["architecture"] != "unknown" {
                    a["architecture"] = probe["architecture"].clone();
                }
                if a.get("system_version").is_none() && probe.get("system_version").is_some() {
                    a["system_version"] = probe["system_version"].clone();
                }
            }
        }
    } else if h[..len].starts_with(b"\x7fELF") {
        elf(file, size, &h[..len], a)?;
    } else if is_macho_magic(&h[..len]) {
        macho(file, size, &h[..len], a)?;
    } else {
        container(file, size, &h[..len], a)?;
        if a["format"] == "raw" && size >= 4096 {
            kuser_shared_data(file, a)?;
            if a["format"] == "raw" {
                windows_kernel_raw(file, size, a)?;
            }
            if a["format"] == "raw" {
                unix_kernel_banner_raw(file, size, a)?;
            }
        }
    }
    Ok(())
}

// Return only fixed labels, even if the suffix or filename is untrusted.
fn format_hint(path: &Path) -> Option<&'static str> {
    if path.file_name()?.eq_ignore_ascii_case("vmcore") {
        return Some("vmcore");
    }
    Some(
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "vmcore" => "vmcore",
            "vmem" => "vmware-memory",
            "vmsn" | "vmss" => "vmware-state",
            "sav" => "virtualbox-state",
            "lime" => "lime",
            "aff4" => "aff4",
            "e01" | "ex01" | "l01" | "lx01" => "ewf",
            "mdmp" => "minidump",
            "dmp" | "dump" => "dump",
            "elf" => "elf",
            "core" => "elf-core",
            "macho" | "mach-o" => "macho-core",
            "raw" | "mem" | "bin" => "raw",
            "xz" => "xz",
            "gz" => "gzip",
            "zst" => "zstd",
            "bz2" => "bzip2",
            "zip" => "zip",
            "7z" => "7z",
            _ => return None,
        },
    )
}

fn container<R: Read + Seek>(file: &mut R, size: u64, h: &[u8], a: &mut Value) -> io::Result<()> {
    let format = if h.starts_with(b"EMiL") || h.starts_with(b"LiME") {
        let little = h.starts_with(b"EMiL");
        a["endianness"] = json!(if little { "little" } else { "big" });
        a["platform"] = json!("linux");
        if h.len() >= 8 {
            let v = le32(h, 4);
            a["container_version"] = json!(if little { v } else { v.swap_bytes() });
        }
        parse_lime_ranges(file, size, little, a)?;
        unix_kernel_banner_raw(file, size, a)?;
        "lime"
    } else if h.len() >= 4
        && matches!(
            le32(h, 0),
            0xbed2bed0 | 0xbed2bed1 | 0xbad1bad1 | 0xbed2bed2 | 0xbed2bed3
        )
    {
        if size >= 12 {
            parse_vmware_vmss(file, size, h, a)?;
            "vmware-vmss"
        } else {
            "vmware-state"
        }
    } else if h.starts_with(b"\x7fVirtualBox SavedState V") {
        "virtualbox-state"
    } else if h.starts_with(b"KDUMP   ") || h.starts_with(b"DISKDUMP") {
        a["platform"] = json!("linux");
        "vmcore"
    } else if let Some((plat, arch)) = parse_breakpad_microdump(file, size)? {
        if let Some(p) = plat {
            a["platform"] = json!(p);
        }
        if let Some(ar) = arch {
            a["architecture"] = json!(ar);
        }
        "breakpad-microdump"
    } else if h.starts_with(b"EVF\x09\x0d\x0a\xff\0") || h.starts_with(b"LVF\x09\x0d\x0a\xff\0") {
        a["container_version"] = json!(1);
        "ewf"
    } else if h.starts_with(b"EVF2\x0d\x0a\x81\0") || h.starts_with(b"LEF2\x0d\x0a\x81\0") {
        a["container_version"] = json!(2);
        "ewf"
    } else if h.starts_with(b"PK\x03\x04") {
        // The AFF4 volume URN is stored in the ZIP end-of-central-directory comment.
        // Do not enumerate or unpack members, nor emit any part of the identifier.
        let mut tail = [0; 1024];
        let n = size.min(tail.len() as u64) as usize;
        file.seek(SeekFrom::Start(size - n as u64))?;
        file.read_exact(&mut tail[..n])?;
        let aff4 = tail[..n].windows(29).enumerate().any(|(i, record)| {
            record.starts_with(b"PK\x05\x06")
                && &record[22..] == b"aff4://"
                && i + 22 + usize::from(u16::from_le_bytes([record[20], record[21]])) == n
        });
        if aff4 { "aff4" } else { "zip" }
    } else {
        return Ok(());
    };
    a["format"] = json!(format);
    Ok(())
}

fn parse_breakpad_microdump<R: Read + Seek>(
    file: &mut R,
    size: u64,
) -> io::Result<Option<(Option<&'static str>, Option<String>)>> {
    let n = size.min(8192) as usize;
    if n < 34 {
        return Ok(None);
    }
    let mut buf = vec![0u8; n];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut buf)?;
    const MARKER: &[u8] = b"-----BEGIN BREAKPAD MICRODUMP-----";
    let Some(pos) = buf.windows(MARKER.len()).position(|w| w == MARKER) else {
        return Ok(None);
    };
    let tail = String::from_utf8_lossy(&buf[pos..]);
    let mut plat = None;
    let mut arch = None;
    for line in tail.lines().take(64) {
        let body = line
            .split_once(": ")
            .map(|(_, r)| r)
            .unwrap_or(line)
            .trim_start();
        if let Some(rest) = body.strip_prefix("O ") {
            let mut parts = rest.split_whitespace();
            plat = match parts.next() {
                Some("L" | "A") => Some("linux"),
                Some("M") => Some("macos"),
                Some("W") => Some("windows"),
                _ => None,
            };
            if let Some(a) = parts.next() {
                arch = Some(a.to_owned());
            }
            break;
        }
    }
    Ok(Some((plat, arch)))
}

fn vmware_guest_os_to_platform(guest_os: &str) -> Option<&'static str> {
    let low = guest_os.trim().to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    if low.contains("darwin") || low.contains("macos") || low.contains("osx") {
        Some("mac")
    } else if low.contains("win")
        || low.contains("nt4")
        || low.contains("vista")
        || low.starts_with("dos")
    {
        Some("windows")
    } else if low.contains("linux")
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
        Some("linux")
    } else if low.contains("freebsd") {
        Some("freebsd")
    } else {
        None
    }
}

fn apply_vmware_guest_os(guest_os: &str, a: &mut Value) {
    let clean = guest_os.trim();
    if clean.is_empty() || clean.len() > 64 {
        return;
    }
    a["guest_os"] = json!(clean);
    if let Some(plat) = vmware_guest_os_to_platform(clean) {
        a["platform"] = json!(plat);
    }
    let low = clean.to_ascii_lowercase();
    if a["architecture"] == "unknown" {
        if low.contains("arm64") || low.contains("aarch64") {
            a["architecture"] = json!("arm64");
            a["bits"] = json!(64);
        } else if low.ends_with("-64") || low.contains("x64") || low.contains("amd64") {
            a["architecture"] = json!("x86_64");
            a["bits"] = json!(64);
        }
    }
}

fn parse_vmware_vmss<R: Read + Seek>(
    file: &mut R,
    size: u64,
    h: &[u8],
    a: &mut Value,
) -> io::Result<()> {
    if h.len() < 12 {
        return Ok(());
    }
    let magic = le32(h, 0);
    let version = le32(h, 4);
    let raw_groups = le32(h, 8);
    a["endianness"] = json!("little");
    a["container_version"] = json!(version);
    a["group_count"] = json!(raw_groups);

    let group_count = (raw_groups as usize).min(256);
    let entry_size = if matches!(magic, 0xbed2_bed2 | 0xbed2_bed3) || version >= 1 {
        80usize
    } else {
        72usize
    };
    let dir_bytes = group_count.saturating_mul(entry_size);
    if group_count == 0 || 12u64.saturating_add(dir_bytes as u64) > size {
        return Ok(());
    }
    let mut dir = vec![0u8; dir_bytes];
    file.seek(SeekFrom::Start(12))?;
    if file.read_exact(&mut dir).is_err() {
        return Ok(());
    }

    let mut groups: Vec<(String, u64, u64)> = Vec::new();
    let mut group_names: Vec<String> = Vec::new();
    for i in 0..group_count {
        let rec = &dir[i * entry_size..(i + 1) * entry_size];
        let name_end = rec[..64].iter().position(|&b| b == 0).unwrap_or(64);
        let name = String::from_utf8_lossy(&rec[..name_end]).trim().to_owned();
        let (tags_off, tags_size) = if entry_size == 80 {
            (le64(rec, 64), le64(rec, 72))
        } else {
            (le32(rec, 64) as u64, le32(rec, 68) as u64)
        };
        if !name.is_empty() {
            if group_names.len() < 32 {
                group_names.push(name.clone());
            }
            if tags_off >= 12 && tags_off < size {
                groups.push((name, tags_off, tags_size));
            }
        }
    }
    if !group_names.is_empty() {
        a["vmware_groups"] = json!(group_names);
    }

    let mut declared_regions: Option<u64> = None;
    let mut region_size_pages: Vec<u64> = Vec::new();
    let mut mem_spans: Vec<(u64, u64)> = Vec::new();
    let mut mem_block_bytes: u64 = 0;
    let mut vmx_memsize_mb: Option<u64> = None;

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
            if file.seek(SeekFrom::Start(pos)).is_err() || file.read_exact(&mut hdr).is_err() {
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
            if file.read_exact(&mut nbuf).is_err() {
                break;
            }
            pos += name_len as u64;
            let idx_bytes = (idx_count * 4) as u64;
            if pos + idx_bytes > limit {
                break;
            }
            pos += idx_bytes;
            let tname = String::from_utf8_lossy(&nbuf).into_owned();

            let (data_off, data_len, next_pos) = if size_type == 62 {
                if pos + 10 > limit {
                    break;
                }
                let mut bh = [0u8; 10];
                if file.seek(SeekFrom::Start(pos)).is_err() || file.read_exact(&mut bh).is_err() {
                    break;
                }
                let nbytes = le32(&bh, 0) as u64;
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
                if file.seek(SeekFrom::Start(pos)).is_err() || file.read_exact(&mut bh).is_err() {
                    break;
                }
                let nbytes = le64(&bh, 0);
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

            let read_uint = |f: &mut R, off: u64, len: u64| -> Option<u64> {
                if !matches!(len, 4 | 8) {
                    return None;
                }
                let mut b = [0u8; 8];
                f.seek(SeekFrom::Start(off)).ok()?;
                f.read_exact(&mut b[..len as usize]).ok()?;
                Some(if len == 8 {
                    u64::from_le_bytes(b)
                } else {
                    u32::from_le_bytes(b[..4].try_into().unwrap()) as u64
                })
            };

            if tname.eq_ignore_ascii_case("regionsCount") {
                if let Some(v) = read_uint(file, data_off, data_len) {
                    declared_regions = Some(v);
                }
            } else if tname.eq_ignore_ascii_case("regionSize") {
                if let Some(v) = read_uint(file, data_off, data_len)
                    && region_size_pages.len() < 256
                {
                    region_size_pages.push(v);
                }
            } else if tname.eq_ignore_ascii_case("Memory") && data_len > 0 {
                mem_block_bytes = mem_block_bytes.saturating_add(data_len);
                if data_len >= 4096 && mem_spans.len() < 64 {
                    mem_spans.push((data_off, data_len));
                }
            } else if tname.eq_ignore_ascii_case("guestOS") && data_len > 0 && data_len <= 128 {
                let mut val = vec![0u8; data_len as usize];
                if file.seek(SeekFrom::Start(data_off)).is_ok() && file.read_exact(&mut val).is_ok()
                {
                    let s = String::from_utf8_lossy(val.split(|&b| b == 0).next().unwrap_or(&[]));
                    apply_vmware_guest_os(&s, a);
                }
            } else if tname.eq_ignore_ascii_case("numvcpus") {
                if let Some(v) = read_uint(file, data_off, data_len)
                    && (1..=1024).contains(&v)
                {
                    a["processor_count"] = json!(v);
                }
            } else if (tname.eq_ignore_ascii_case("config") || tname.eq_ignore_ascii_case("vmx"))
                && data_len > 8
                && data_len <= 256 * 1024
            {
                let mut val = vec![0u8; data_len as usize];
                if file.seek(SeekFrom::Start(data_off)).is_ok() && file.read_exact(&mut val).is_ok()
                {
                    let text = String::from_utf8_lossy(&val);
                    for line in text.lines().take(512) {
                        if let Some((k, v)) = line.trim().split_once('=') {
                            let key = k.trim();
                            let sval = v.trim().trim_matches('"').trim_matches('\'').trim();
                            if key.eq_ignore_ascii_case("guestos") && a.get("guest_os").is_none() {
                                apply_vmware_guest_os(sval, a);
                            } else if key.eq_ignore_ascii_case("memsize")
                                && let Ok(mb) = sval.parse::<u64>()
                            {
                                vmx_memsize_mb = Some(mb);
                            } else if key.eq_ignore_ascii_case("numvcpus")
                                && a.get("processor_count").is_none()
                                && let Ok(cpus) = sval.parse::<u64>()
                                && (1..=1024).contains(&cpus)
                            {
                                a["processor_count"] = json!(cpus);
                            }
                        }
                    }
                }
            }
            pos = next_pos;
        }
    }

    let regions = declared_regions.unwrap_or_else(|| {
        if !region_size_pages.is_empty() {
            region_size_pages.len() as u64
        } else {
            mem_spans.len() as u64
        }
    });
    if regions > 0 {
        a["memory_regions"] = json!(regions);
    }
    let region_bytes: u64 = region_size_pages
        .iter()
        .fold(0u64, |acc, &p| acc.saturating_add(p.saturating_mul(PAGE)));
    let total_mem_bytes = if region_bytes > 0 {
        region_bytes
    } else if mem_block_bytes > 0 {
        mem_block_bytes
    } else if let Some(mb) = vmx_memsize_mb {
        mb.saturating_mul(1024 * 1024)
    } else {
        0
    };
    if total_mem_bytes > 0 {
        a["memory_bytes"] = json!(total_mem_bytes);
    }

    // Scan Memory data region(s) for OS/kernel banner (even if guest_os was present, to enrich kernel_banner;
    // or to infer platform when guest_os is missing).
    if !mem_spans.is_empty() {
        let mut budget = COMPRESSED_PROBE_LIMIT as u64;
        let mut region_buf = Vec::new();
        for (start, len) in mem_spans {
            if budget == 0 {
                break;
            }
            let take = len.min(budget).min(size.saturating_sub(start)) as usize;
            if take < 4096 {
                continue;
            }
            region_buf.resize(take, 0);
            if file.seek(SeekFrom::Start(start)).is_ok()
                && file.read_exact(&mut region_buf).is_ok()
            {
                let mut cur = Cursor::new(region_buf.as_slice());
                let saved_fmt = a["format"].clone();
                let _ = unix_kernel_banner_raw(&mut cur, take as u64, a);
                if a["platform"] == "unknown" {
                    let _ = windows_kernel_raw(&mut cur, take as u64, a);
                    a["format"] = saved_fmt;
                }
                if a.get("kernel_banner").is_some() || a["platform"] == "windows" {
                    break;
                }
            }
            budget = budget.saturating_sub(take as u64);
        }
    }
    Ok(())
}

fn le32(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}

fn le64(b: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
}

fn parse_lime_ranges<R: Read + Seek>(
    file: &mut R,
    size: u64,
    little: bool,
    a: &mut Value,
) -> io::Result<()> {
    let mut off = 0u64;
    let mut count = 0u64;
    let mut total_bytes = 0u64;
    let mut min_addr = u64::MAX;
    let mut max_addr = 0u64;
    let mut hdr = [0u8; 32];
    let magic = if little { b"EMiL" } else { b"LiME" };
    while off + 32 <= size && count < 256 {
        file.seek(SeekFrom::Start(off))?;
        if file.read_exact(&mut hdr).is_err() || &hdr[0..4] != magic {
            break;
        }
        let saddr = if little {
            le64(&hdr, 8)
        } else {
            u64::from_be_bytes(hdr[8..16].try_into().unwrap())
        };
        let eaddr = if little {
            le64(&hdr, 16)
        } else {
            u64::from_be_bytes(hdr[16..24].try_into().unwrap())
        };
        if eaddr < saddr {
            break;
        }
        let rlen = match eaddr.checked_sub(saddr).and_then(|d| d.checked_add(1)) {
            Some(v) if v > 0 && off.saturating_add(32).saturating_add(v) <= size => v,
            _ => break,
        };
        count += 1;
        total_bytes = total_bytes.saturating_add(rlen);
        min_addr = min_addr.min(saddr);
        max_addr = max_addr.max(eaddr);
        off = off.saturating_add(32).saturating_add(rlen);
    }
    if count > 0 {
        a["lime_range_count"] = json!(count);
        a["physical_bytes"] = json!(total_bytes);
        a["min_physical_address"] = json!(format!("{min_addr:#x}"));
        a["max_physical_address"] = json!(format!("{max_addr:#x}"));
    }
    Ok(())
}

fn record_kernel_banner(a: &mut Value, platform: &str, banner: &str) {
    let clean = banner.trim();
    if clean.is_empty() {
        return;
    }
    a["kernel_banner"] = json!(clean);
    let isf_os = if platform == "mac" { "mac" } else { "linux" };
    a["suggested_isf_os"] = json!(isf_os);
    if let Some(tail) = clean.strip_prefix("Linux version ") {
        if let Some(kver) = tail.split_whitespace().next()
            && !kver.is_empty()
        {
            a["suggested_isf_kernel"] = json!(kver);
        }
    } else if let Some(tail) = clean.strip_prefix("Darwin Kernel Version ") {
        if let Some(kver) = tail.split(|c: char| c.is_whitespace() || c == ':').next()
            && !kver.is_empty()
        {
            a["suggested_isf_kernel"] = json!(kver);
        }
        if let Some(xnu_pos) = clean.find("xnu-") {
            let xnu = clean[xnu_pos..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches(';');
            if !xnu.is_empty() {
                a["xnu_build"] = json!(xnu);
            }
        }
    }
}

fn unix_kernel_banner_raw<R: Read + Seek>(
    file: &mut R,
    size: u64,
    a: &mut Value,
) -> io::Result<()> {
    if size < 64 {
        return Ok(());
    }
    // Sample first 24 MiB + 32 evenly spaced 4 MiB windows across the dump (up to ~152 MiB sampled)
    // so kernel banners at high physical addresses (e.g. VirtualBox VBCORE or 3 GiB Android ramdump)
    // are reliably discovered in <0.4s.
    let block = 4 * 1024 * 1024usize;
    let mut offsets: Vec<u64> = (0..size.min(24 * 1024 * 1024))
        .step_by(block)
        .collect();
    // Linux x86_64 KASLR kernels in VirtualBox/QEMU VMs commonly reside in the 128-256 MiB window.
    if size > 128 * 1024 * 1024 {
        for off in (128 * 1024 * 1024..size.min(256 * 1024 * 1024)).step_by(block * 2) {
            offsets.push(off);
        }
    }
    if size > 24 * 1024 * 1024 {
        let rest = size - 24 * 1024 * 1024;
        let samples = 32u64;
        for i in 0..samples {
            let off = 24 * 1024 * 1024 + (rest.saturating_sub(block as u64) * i) / (samples - 1).max(1);
            if !offsets.contains(&off) {
                offsets.push(off);
            }
        }
    }
    let mut buf = vec![0u8; block];
    for off in offsets {
        let n = (size - off).min(block as u64) as usize;
        if n < 32 {
            continue;
        }
        file.seek(SeekFrom::Start(off))?;
        if file.read_exact(&mut buf[..n]).is_err() {
            continue;
        }
        let slice = &buf[..n];
        for (needle, platform) in [
            (&b"Linux version "[..], "linux"),
            (&b"Darwin Kernel Version "[..], "mac"),
        ] {
            let mut pos = 0usize;
            while pos + needle.len() + 8 <= slice.len() {
                let Some(rel) = slice[pos..]
                    .windows(needle.len())
                    .position(|w| w == needle)
                else {
                    break;
                };
                let idx = pos + rel;
                let rest = &slice[idx..slice.len().min(idx + 200)];
                let end = rest
                    .iter()
                    .position(|&b| b == 0 || b == b'\n' || b == b'\r' || !(0x20..=0x7e).contains(&b))
                    .unwrap_or(rest.len());
                if end > needle.len() + 4 {
                    let banner = String::from_utf8_lossy(&rest[..end]).trim().to_owned();
                    let ver_tail = &banner[needle.len()..];
                    if ver_tail.as_bytes().first().is_some_and(u8::is_ascii_digit)
                        && ver_tail.contains('.')
                    {
                        a["platform"] = json!(platform);
                        record_kernel_banner(a, platform, &banner);
                        if platform == "mac" {
                            if let Some(macos_ver) = darwin_to_macos_version(ver_tail) {
                                a["system_version"] = json!(format!("{macos_ver} ({banner})"));
                            } else {
                                a["system_version"] = json!(banner);
                            }
                        } else {
                            a["system_version"] = json!(banner);
                        }
                        if a["architecture"] == "unknown" {
                            let low = banner.to_ascii_lowercase();
                            if low.contains("x86_64") || low.contains("amd64") {
                                a["architecture"] = json!("x86_64");
                                a["bits"] = json!(64);
                            } else if low.contains("aarch64") || low.contains("arm64") {
                                a["architecture"] = json!("arm64");
                                a["bits"] = json!(64);
                            } else if low.contains("i686") || low.contains("i386") {
                                a["architecture"] = json!("x86");
                                a["bits"] = json!(32);
                            }
                        }
                        return Ok(());
                    }
                }
                pos = idx + needle.len();
            }
        }
    }
    Ok(())
}

fn kuser_shared_data<R: Read + Seek>(file: &mut R, a: &mut Value) -> io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut page = [0u8; 4096];
    file.read_exact(&mut page)?;
    // KUSER_SHARED_DATA (0x7FFE0000) is commonly the first resident page in
    // raw Windows process dumps (e.g. Volatility memmap --dump).
    // Offset 0x04: TickCountMultiplier == 0x0fa00000 (standard 15.625 ms tick).
    // Offset 0x30: NtSystemRoot UTF-16LE (e.g. "C:\Windows").
    // Offset 0x260: NtBuildNumber, 0x264: NtProductType (1..=3),
    // Offset 0x26c: NtMajorVersion (5..=10), 0x270: NtMinorVersion (0..=3).
    if le32(&page, 0x04) != 0x0fa0_0000 {
        return Ok(());
    }
    let major = le32(&page, 0x26c);
    let minor = le32(&page, 0x270);
    let product = le32(&page, 0x264);
    if !(5..=10).contains(&major) || minor > 3 || !(1..=3).contains(&product) {
        return Ok(());
    }
    let mut utf16 = Vec::with_capacity(64);
    for chunk in page[0x30..0x30 + 260 * 2].chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        utf16.push(code);
    }
    let root = String::from_utf16_lossy(&utf16);
    let root_bytes = root.as_bytes();
    if root_bytes.len() < 3
        || !root_bytes[0].is_ascii_alphabetic()
        || root_bytes[1] != b':'
        || root_bytes[2] != b'\\'
        || !root.chars().all(|c| !c.is_control())
    {
        return Ok(());
    }
    a["format"] = json!("windows-process-raw");
    a["platform"] = json!("windows");
    a["endianness"] = json!("little");
    a["version_major"] = json!(major);
    a["version_minor"] = json!(minor);
    let build = le32(&page, 0x260);
    if (2000..=100_000).contains(&build) {
        a["build_number"] = json!(build);
    }
    let edition = match product {
        1 => "Workstation",
        2 => "Domain Controller",
        3 => "Server",
        _ => "Unknown",
    };
    let sys_ver = if (2000..=100_000).contains(&build) {
        format!("Windows {major}.{minor}.{build} ({edition})")
    } else {
        format!("Windows {major}.{minor} ({edition})")
    };
    a["system_version"] = json!(sys_ver);
    a["system_root"] = json!(root);
    let procs = le32(&page, 0x3c0);
    if (1..=1024).contains(&procs) {
        a["processor_count"] = json!(procs);
    }
    // SystemTime (KSYSTEM_TIME at 0x14): LowPart u32, High1Time i32
    let low = le32(&page, 0x14) as u64;
    let high = le32(&page, 0x18) as u64;
    let filetime = (high << 32) | low;
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if filetime > EPOCH_DIFF_100NS {
        let unix_secs = (filetime - EPOCH_DIFF_100NS) / 10_000_000;
        if (946_684_800..=4_102_444_800).contains(&unix_secs) {
            a["timestamp_unix"] = json!(unix_secs);
        }
    }
    Ok(())
}

fn windows_kernel_raw<R: Read + Seek>(file: &mut R, size: u64, a: &mut Value) -> io::Result<()> {
    if size < 4096 {
        return Ok(());
    }
    const WIN_KERNELS: &[&str] = &["ntkrpamp.pdb", "ntkrnlpa.pdb", "ntkrnlmp.pdb", "ntoskrnl.pdb"];
    const WIN_DRIVERS: &[&str] = &[
        "fltmgr.pdb",
        "win32k.pdb",
        "win32kfull.pdb",
        "win32kbase.pdb",
        "ndis.pdb",
        "ntfs.pdb",
        "tcpip.pdb",
        "ntdll.pdb",
        "dxgkrnl.pdb",
        "storport.pdb",
    ];

    let block = 2 * 1024 * 1024usize;
    let mut offsets: Vec<u64> = (0..size.min(16 * 1024 * 1024)).step_by(block).collect();
    if size > 16 * 1024 * 1024 {
        let rest = size - 16 * 1024 * 1024;
        let samples = 24u64;
        for i in 0..samples {
            let off = 16 * 1024 * 1024 + (rest.saturating_sub(block as u64) * i) / (samples - 1).max(1);
            offsets.push(off);
        }
    }

    let mut buf = vec![0u8; block];
    let mut pdb_name: Option<String> = None;
    let mut driver_mask: u32 = 0;
    let mut generic_pdbs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut has_kdbg = false;
    let mut arch: Option<&'static str> = None;
    let mut ts: Option<u32> = None;

    for off in offsets {
        let n = (size - off).min(block as u64) as usize;
        if n < 4096 {
            continue;
        }
        file.seek(SeekFrom::Start(off))?;
        if file.read_exact(&mut buf[..n]).is_err() {
            continue;
        }
        let slice = &buf[..n];

        let mut i = 0usize;
        while i + 40 <= n {
            if !has_kdbg && &slice[i..i + 4] == b"KDBG" && i >= 8 {
                let ksize = le32(slice, i + 4);
                if (0x200..=0x600).contains(&ksize) {
                    has_kdbg = true;
                }
            }
            if &slice[i..i + 4] == b"RSDS" {
                let tail = &slice[i + 24..(i + 128).min(n)];
                if pdb_name.is_none() {
                    for known in WIN_KERNELS {
                        if tail.len() >= known.len()
                            && tail[..known.len()].eq_ignore_ascii_case(known.as_bytes())
                        {
                            pdb_name = Some((*known).to_owned());
                            break;
                        }
                    }
                }
                for (didx, drv) in WIN_DRIVERS.iter().enumerate() {
                    if tail.len() >= drv.len()
                        && tail[..drv.len()].eq_ignore_ascii_case(drv.as_bytes())
                    {
                        driver_mask |= 1 << didx;
                    }
                }
                if generic_pdbs.len() < 8
                    && let Some(nul) = tail.iter().position(|&b| b == 0)
                    && (5..=96).contains(&nul)
                    && tail[..nul].iter().all(|&b| (0x20..0x7f).contains(&b))
                {
                    let cand = String::from_utf8_lossy(&tail[..nul]);
                    if cand.to_ascii_lowercase().ends_with(".pdb") {
                        generic_pdbs.insert(cand.to_ascii_lowercase());
                    }
                }
            }
            i += 1;
        }

        if arch != Some("x86_64") && arch != Some("arm64") {
            let mut p = 0usize;
            while p + 4096 <= n {
                if slice[p] == b'M' && slice[p + 1] == b'Z' {
                    let pe_off = le32(slice, p + 0x3c) as usize;
                    if (0x40..0x400).contains(&pe_off)
                        && p + pe_off + 16 <= n
                        && &slice[p + pe_off..p + pe_off + 4] == b"PE\0\0"
                    {
                        let mach = u16::from_le_bytes([slice[p + pe_off + 4], slice[p + pe_off + 5]]);
                        let t = le32(slice, p + pe_off + 8);
                        match mach {
                            0x8664 => {
                                arch = Some("x86_64");
                                if t > 0x4000_0000 {
                                    ts = Some(t);
                                }
                                break;
                            }
                            0xaa64 => {
                                arch = Some("arm64");
                                if t > 0x4000_0000 {
                                    ts = Some(t);
                                }
                                break;
                            }
                            0x014c if arch.is_none() => {
                                arch = Some("x86");
                                if ts.is_none() && t > 0x4000_0000 {
                                    ts = Some(t);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                p += 4096;
            }
        }

        if (pdb_name.is_some()
            || has_kdbg
            || driver_mask.count_ones() >= 2
            || (generic_pdbs.len() >= 3 && arch.is_some()))
            && matches!(arch, Some("x86_64" | "arm64"))
        {
            break;
        }
    }

    if !has_kdbg
        && pdb_name.is_none()
        && driver_mask.count_ones() < 2
        && !(generic_pdbs.len() >= 3 && arch.is_some())
    {
        return Ok(());
    }

    a["format"] = json!("windows-kernel-raw");
    a["platform"] = json!("windows");
    a["endianness"] = json!("little");
    if let Some(ar) = arch {
        a["architecture"] = json!(ar);
        a["bits"] = json!(if ar == "x86" { 32 } else { 64 });
    } else if pdb_name
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case("ntkrpamp.pdb") || n.eq_ignore_ascii_case("ntkrnlpa.pdb"))
    {
        a["architecture"] = json!("x86");
        a["bits"] = json!(32);
    }
    let profile = match (a["architecture"].as_str(), ts) {
        (Some("x86"), Some(t)) if t < 0x4900_0000 => "WinXPSP3x86",
        (Some("x86"), _) => "Win7SP1x86",
        (Some("x86_64"), Some(t)) if t >= 0x5500_0000 => "Win10x64_19041",
        _ => "Win7SP1x64",
    };
    let sys_ver = match &pdb_name {
        Some(pdb) => format!("Windows kernel ({pdb}, profile {profile})"),
        None if has_kdbg => format!("Windows kernel (KDBG, profile {profile})"),
        None if driver_mask.count_ones() >= 2 => {
            format!("Windows kernel ({} driver PDBs, profile {profile})", driver_mask.count_ones())
        }
        None => format!("Windows memory ({} PE/PDB modules, profile {profile})", generic_pdbs.len()),
    };
    a["system_version"] = json!(sys_ver);
    Ok(())
}

fn bugcheck_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0x0000_000a => "IRQL_NOT_LESS_OR_EQUAL",
        0x0000_001a => "MEMORY_MANAGEMENT",
        0x0000_001e => "KMODE_EXCEPTION_NOT_HANDLED",
        0x0000_0024 => "NTFS_FILE_SYSTEM",
        0x0000_003b => "SYSTEM_SERVICE_EXCEPTION",
        0x0000_0050 => "PAGE_FAULT_IN_NONPAGED_AREA",
        0x0000_007e => "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        0x0000_007f => "UNEXPECTED_KERNEL_MODE_TRAP",
        0x0000_009f => "DRIVER_POWER_STATE_FAILURE",
        0x0000_00d1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        0x0000_00ef => "CRITICAL_PROCESS_DIED",
        0x0000_00f4 => "CRITICAL_OBJECT_TERMINATION",
        0x0000_0109 => "CRITICAL_STRUCTURE_CORRUPTION",
        0x0000_0116 => "VIDEO_TDR_FAILURE",
        0x0000_0133 => "DPC_WATCHDOG_VIOLATION",
        0x0000_0139 => "KERNEL_SECURITY_CHECK_FAILURE",
        0x0000_0154 => "UNEXPECTED_STORE_EXCEPTION",
        0xdead_dead => "MANUALLY_INITIATED_CRASH1",
        0x0000_00e2 => "MANUALLY_INITIATED_CRASH",
        _ => return None,
    })
}

fn crash<R: Read + Seek>(file: &mut R, size: u64, h: &[u8], a: &mut Value) -> io::Result<()> {
    let wide = h.starts_with(b"PAGEDU64");
    a["format"] = json!("windows-crash");
    a["platform"] = json!("windows");
    a["bits"] = json!(if wide { 64 } else { 32 });
    a["endianness"] = json!("little");
    let hdr_len = size.min(if wide { 8192 } else { 4096 }) as usize;
    let mut full = vec![0u8; hdr_len];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut full)?;

    // MachineImageType follows four pointer-sized fields in DUMP_HEADER.
    let machine = if wide { 48 } else { 32 };
    if full.len() < machine + 12 {
        return Ok(());
    }
    let maj = le32(&full, 8);
    let min_build = le32(&full, 12);
    a["version_major"] = json!(maj);
    a["version_minor"] = json!(min_build);
    let arch = match le32(&full, machine) {
        0x014c => "x86",
        0x8664 => "x86_64",
        0xaa64 => "arm64",
        0x1c0 | 0x1c4 => "arm",
        0x200 => "ia64",
        _ => "unknown",
    };
    a["architecture"] = json!(arch);
    let ncpu = le32(&full, machine + 4);
    if ncpu <= 4096 {
        a["processor_count"] = json!(ncpu);
    }
    let bc = le32(&full, machine + 8);
    a["bugcheck_code"] = json!(bc);
    a["bugcheck_hex"] = json!(format!("{bc:#x}"));
    if let Some(name) = bugcheck_name(bc) {
        a["bugcheck_name"] = json!(name);
    }

    const PAGE_SENTINEL32: u32 = 0x4547_4150; // "PAGE"
    const PAGE_SENTINEL64: u64 = 0x4547_4150_4547_4150; // "PAGEPAGE"

    if wide {
        let dtb = le64(&full, 16);
        let psmod = le64(&full, 32);
        let psproc = le64(&full, 40);
        if dtb != 0 && dtb != PAGE_SENTINEL64 && (dtb & 0xfff) == 0 {
            a["directory_table_base"] = json!(format!("{dtb:#x}"));
        }
        if psmod >= 0xffff_8000_0000_0000 && psmod != PAGE_SENTINEL64 {
            a["ps_loaded_module_list"] = json!(format!("{psmod:#x}"));
        }
        if psproc >= 0xffff_8000_0000_0000 && psproc != PAGE_SENTINEL64 {
            a["ps_active_process_head"] = json!(format!("{psproc:#x}"));
        }
        if full.len() >= 112 {
            let kdbg = le64(&full, 104);
            if kdbg >= 0xffff_8000_0000_0000 && kdbg != PAGE_SENTINEL64 {
                a["kd_debugger_data_block"] = json!(format!("{kdbg:#x}"));
            }
        }
        if full.len() >= 96 {
            let params: Vec<String> = (0..4)
                .map(|i| le64(&full, 64 + i * 8))
                .filter(|&v| v != PAGE_SENTINEL64)
                .map(|v| format!("{v:#x}"))
                .collect();
            if !params.is_empty() {
                a["bugcheck_parameters"] = json!(params);
            }
        }
        if full.len() >= 0xf9c {
            let dt = le32(&full, 0xf98);
            if dt != PAGE_SENTINEL32 && dt <= 10 {
                a["dump_type"] = json!(match dt {
                    1 => "full",
                    2 => "kernel-summary",
                    3 => "header-only",
                    4 => "triage-minidump",
                    5 => "bitmap",
                    6 => "active-memory",
                    _ => "other",
                });
            }
        }
        if full.len() >= 0xfa8 {
            let filetime = le64(&full, 0xfa0);
            const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
            if filetime != PAGE_SENTINEL64 && filetime > EPOCH_DIFF_100NS {
                let unix_secs = (filetime - EPOCH_DIFF_100NS) / 10_000_000;
                if (946_684_800..=4_102_444_800).contains(&unix_secs) {
                    a["timestamp_unix"] = json!(unix_secs);
                }
            }
        }
    } else if full.len() >= 32 {
        let dtb = le32(&full, 16);
        if dtb != 0 && dtb != PAGE_SENTINEL32 && (dtb & 0xfff) == 0 {
            a["directory_table_base"] = json!(format!("{dtb:#x}"));
        }
    }

    if (2600..=100_000).contains(&min_build) {
        a["build_number"] = json!(min_build);
        let os_label = match min_build {
            22000.. => "Windows 11",
            10240..=21999 => "Windows 10",
            9600 => "Windows 8.1",
            9200 => "Windows 8",
            7600..=7601 => "Windows 7",
            6000..=6003 => "Windows Vista",
            2600 => "Windows XP",
            _ => "Windows",
        };
        a["system_version"] = json!(format!("{os_label} build {min_build} ({arch})"));
    }
    Ok(())
}

fn infer_mdmp_module_platform(path: &str) -> Option<&'static str> {
    let low = path.to_ascii_lowercase();
    if low.contains("\\windows\\")
        || low.contains("\\system32\\")
        || low.ends_with(".dll")
        || low.ends_with(".exe")
        || (low.len() >= 3 && low.as_bytes()[0].is_ascii_alphabetic() && low.as_bytes()[1] == b':')
    {
        Some("windows")
    } else if low.contains("/system/library/")
        || low.contains(".framework/")
        || low.ends_with(".dylib")
        || low.contains("/applications/")
    {
        Some("macos")
    } else if low.starts_with("/lib/")
        || low.starts_with("/lib64/")
        || low.starts_with("/usr/lib/")
        || low.starts_with("/system/lib")
        || low.contains(".so.")
        || low.ends_with(".so")
    {
        Some("linux")
    } else {
        None
    }
}

fn read_mdmp_utf16_string<R: Read + Seek>(
    file: &mut R,
    size: u64,
    rva: u64,
) -> Option<String> {
    if rva < 32 || rva.saturating_add(4) > size {
        return None;
    }
    file.seek(SeekFrom::Start(rva)).ok()?;
    let mut lb = [0u8; 4];
    file.read_exact(&mut lb).ok()?;
    let blen = le32(&lb, 0) as u64;
    if blen == 0 || blen > 2048 || blen % 2 != 0 || rva.saturating_add(4 + blen) > size {
        return None;
    }
    let mut raw = vec![0u8; blen as usize];
    file.read_exact(&mut raw).ok()?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .take_while(|&u| u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn minidump<R: Read + Seek>(
    file: &mut R,
    size: u64,
    h: &[u8; 64],
    a: &mut Value,
) -> io::Result<()> {
    let count = le32(h, 8) as u64;
    a["stream_count"] = json!(count);
    a["container_version"] = json!(le32(h, 4) & 0xffff);
    a["timestamp_unix"] = json!(le32(h, 20));
    a["full_memory_flag"] = json!(le32(h, 24) & 2 != 0);
    let directory = le32(h, 12) as u64;
    let valid = directory >= 32 && directory.saturating_add(count.saturating_mul(12)) <= size;
    a["directory_in_bounds"] = json!(valid);
    if directory >= size || size - directory < 12 {
        return Ok(());
    }
    let max_avail = (size - directory) / 12;
    let readable = count.min(max_avail).min(256);
    if !valid && readable > 0 {
        a["directory_clamped_count"] = json!(readable);
    }
    file.seek(SeekFrom::Start(directory))?;
    let mut dirs = Vec::with_capacity(readable as usize);
    for _ in 0..readable {
        let mut entry = [0; 12];
        if file.read_exact(&mut entry).is_err() {
            break;
        }
        dirs.push((
            le32(&entry, 0),
            le32(&entry, 4) as u64,
            le32(&entry, 8) as u64,
        ));
    }
    let mut has_breakpad_linux = false;
    let mut inferred_mod_platform: Option<&'static str> = None;
    let mut mod_platform_ambiguous = false;
    for &(st, length, rva) in &dirs {
        match st {
            7 if length >= 24 && rva >= 32 && rva.saturating_add(24) <= size => {
                let mut info = [0; 24];
                file.seek(SeekFrom::Start(rva))?;
                file.read_exact(&mut info)?;
                let arch_raw = u16::from_le_bytes([info[0], info[1]]);
                let plat_raw = le32(&info, 20);
                let arch = match arch_raw {
                    0 => "x86",
                    5 => "arm",
                    6 => "ia64",
                    9 => "x86_64",
                    12 | 0x8003 => "arm64",
                    _ => "unknown",
                };
                let plat = match plat_raw {
                    1..=3 => "windows",
                    0x8101 => "macos",
                    0x8102 => "ios",
                    0x8201 => "linux",
                    0x8203 => "android",
                    _ => "unknown",
                };
                if valid || arch != "unknown" || plat != "unknown" {
                    a["architecture"] = json!(arch);
                    a["processor_count"] = json!(info[6]);
                    a["version_major"] = json!(le32(&info, 8));
                    a["version_minor"] = json!(le32(&info, 12));
                    a["build_number"] = json!(le32(&info, 16));
                    a["platform"] = json!(plat);
                }
            }
            3 if length >= 4 && rva >= 32 && rva + 4 <= size => {
                let mut c = [0u8; 4];
                file.seek(SeekFrom::Start(rva))?;
                file.read_exact(&mut c)?;
                a["thread_count"] = json!(le32(&c, 0));
            }
            4 if length >= 4 && rva >= 32 && rva + 4 <= size => {
                let mut c = [0u8; 4];
                file.seek(SeekFrom::Start(rva))?;
                file.read_exact(&mut c)?;
                let mcount = le32(&c, 0) as u64;
                a["module_count"] = json!(mcount);
                let avail_mods = size.saturating_sub(rva + 4) / 108;
                let scan_mods = mcount.min(avail_mods).min(32);
                for mi in 0..scan_mods {
                    let moff = rva + 4 + mi * 108;
                    let mut nrva_b = [0u8; 4];
                    if file.seek(SeekFrom::Start(moff + 20)).is_ok()
                        && file.read_exact(&mut nrva_b).is_ok()
                    {
                        let nrva = le32(&nrva_b, 0) as u64;
                        if let Some(mpath) = read_mdmp_utf16_string(file, size, nrva)
                            && let Some(p) = infer_mdmp_module_platform(&mpath)
                        {
                            match inferred_mod_platform {
                                None => inferred_mod_platform = Some(p),
                                Some(prev) if prev != p => mod_platform_ambiguous = true,
                                _ => {}
                            }
                        }
                    }
                }
            }
            15 if length >= 16 && rva >= 32 && rva + 16 <= size => {
                let mut misc = [0u8; 16];
                file.seek(SeekFrom::Start(rva))?;
                file.read_exact(&mut misc)?;
                let flags = le32(&misc, 4);
                if flags & 1 != 0 {
                    a["pid"] = json!(le32(&misc, 8));
                }
                if flags & 2 != 0 {
                    a["process_create_time_unix"] = json!(le32(&misc, 12));
                }
            }
            6 if length >= 48 && rva >= 32 && rva + 48 <= size => {
                let mut ex = [0u8; 48];
                file.seek(SeekFrom::Start(rva))?;
                file.read_exact(&mut ex)?;
                let code = le32(&ex, 8);
                a["exception_code"] = json!(format!("{code:#x}"));
                a["exception_thread_id"] = json!(le32(&ex, 0));
            }
            0x4767_0004 if length > 0 && rva >= 32 && rva < size => {
                has_breakpad_linux = true;
                let n = length.min(size - rva).min(16384) as usize;
                let mut raw = vec![0u8; n];
                file.seek(SeekFrom::Start(rva))?;
                if file.read_exact(&mut raw).is_ok() {
                    let text = String::from_utf8_lossy(&raw);
                    for line in text.lines() {
                        if let Some(v) = line.strip_prefix("Name:") {
                            let t = v.trim();
                            if !t.is_empty() {
                                a["process_name"] = json!(t);
                            }
                        } else if let Some(v) = line.strip_prefix("Pid:")
                            && let Ok(p) = v.trim().parse::<u32>()
                        {
                            a["pid"] = json!(p);
                        }
                    }
                }
            }
            0x4767_0005 if length > 0 && rva >= 32 && rva < size => {
                has_breakpad_linux = true;
                let n = length.min(size - rva).min(4096) as usize;
                let mut raw = vec![0u8; n];
                file.seek(SeekFrom::Start(rva))?;
                if file.read_exact(&mut raw).is_ok() {
                    let text = String::from_utf8_lossy(&raw);
                    for line in text.lines() {
                        if let Some(desc) = line.strip_prefix("DISTRIB_DESCRIPTION=") {
                            a["system_version"] = json!(desc.trim().trim_matches('"'));
                            break;
                        }
                    }
                }
            }
            0x4767_0003..=0x4767_000a => {
                has_breakpad_linux = true;
            }
            _ => {}
        }
    }
    if has_breakpad_linux {
        a["breakpad_linux"] = json!(true);
        if a["platform"] == "unknown" {
            a["platform"] = json!("linux");
        }
    } else if a["platform"] == "unknown"
        && !mod_platform_ambiguous
        && let Some(p) = inferred_mod_platform
    {
        a["platform"] = json!(p);
    }
    Ok(())
}

fn darwin_to_macos_version(darwin_ver: &str) -> Option<String> {
    let ver_token = darwin_ver.split(|c: char| !c.is_ascii_digit() && c != '.').next()?;
    let mut parts = ver_token.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().unwrap_or("0").parse().ok()?;
    if major >= 20 {
        let mac_maj = major - 9;
        let codename = match mac_maj {
            15 => "Sequoia",
            14 => "Sonoma",
            13 => "Ventura",
            12 => "Monterey",
            11 => "Big Sur",
            _ => "",
        };
        if codename.is_empty() {
            Some(format!("macOS {mac_maj}.{minor}"))
        } else {
            Some(format!("macOS {mac_maj}.{minor} {codename}"))
        }
    } else if (10..=19).contains(&major) {
        let mac_min = major - 4;
        let codename = match mac_min {
            15 => "Catalina",
            14 => "Mojave",
            13 => "High Sierra",
            12 => "Sierra",
            11 => "El Capitan",
            10 => "Yosemite",
            9 => "Mavericks",
            _ => "",
        };
        if codename.is_empty() {
            Some(format!("macOS 10.{mac_min}"))
        } else {
            Some(format!("macOS 10.{mac_min} {codename}"))
        }
    } else {
        None
    }
}

fn is_macho_magic(h: &[u8]) -> bool {
    if h.len() < 28 {
        return false;
    }
    matches!(
        u32::from_le_bytes(h[0..4].try_into().unwrap()),
        0xfeed_facf | 0xfeed_face | 0xcffa_edfe | 0xcefa_edfe
    )
}

fn macho<R: Read + Seek>(file: &mut R, size: u64, h: &[u8], a: &mut Value) -> io::Result<()> {
    let raw_magic = u32::from_le_bytes(h[0..4].try_into().unwrap());
    let (is_64, little) = match raw_magic {
        0xfeed_facf => (true, true),
        0xfeed_face => (false, true),
        0xcffa_edfe => (true, false),
        0xcefa_edfe => (false, false),
        _ => return Ok(()),
    };
    let u32_at = |b: &[u8], o: usize| {
        let q: [u8; 4] = b[o..o + 4].try_into().unwrap();
        if little { u32::from_le_bytes(q) } else { u32::from_be_bytes(q) }
    };
    let u64_at = |b: &[u8], o: usize| {
        let q: [u8; 8] = b[o..o + 8].try_into().unwrap();
        if little { u64::from_le_bytes(q) } else { u64::from_be_bytes(q) }
    };
    let cputype = u32_at(h, 4);
    let filetype = u32_at(h, 12);
    let ncmds = u32_at(h, 16) as usize;
    let sizeofcmds = u32_at(h, 20) as u64;
    let hdr_size: u64 = if is_64 { 32 } else { 28 };

    a["format"] = json!(if filetype == 4 { "macho-core" } else { "macho" });
    a["platform"] = json!("mac");
    a["bits"] = json!(if is_64 { 64 } else { 32 });
    a["endianness"] = json!(if little { "little" } else { "big" });
    a["architecture"] = json!(match cputype {
        0x0100_0007 => "x86_64",
        0x0100_000c => "arm64",
        7 => "x86",
        12 => "arm",
        _ => "unknown",
    });

    if ncmds == 0 || sizeofcmds == 0 || hdr_size + sizeofcmds > size || sizeofcmds > 4 * 1024 * 1024 {
        return Ok(());
    }
    let mut cmds = vec![0u8; sizeofcmds as usize];
    file.seek(SeekFrom::Start(hdr_size))?;
    file.read_exact(&mut cmds)?;
    let mut pos = 0usize;
    let mut seg_count = 0u64;
    let mut mapped_bytes = 0u64;
    let mut thread_count = 0u64;
    for _ in 0..ncmds.min(4096) {
        if pos + 8 > cmds.len() {
            break;
        }
        let cmd = u32_at(&cmds, pos);
        let cmdsize = u32_at(&cmds, pos + 4) as usize;
        if cmdsize < 8 || pos + cmdsize > cmds.len() {
            break;
        }
        match cmd {
            0x19 if cmdsize >= 72 => {
                // LC_SEGMENT_64
                seg_count += 1;
                let vmsize = u64_at(&cmds, pos + 32);
                let filesize = u64_at(&cmds, pos + 48);
                mapped_bytes = mapped_bytes.saturating_add(vmsize.max(filesize));
            }
            0x01 if cmdsize >= 56 => {
                // LC_SEGMENT (32-bit)
                seg_count += 1;
                let vmsize = u32_at(&cmds, pos + 28) as u64;
                let filesize = u32_at(&cmds, pos + 36) as u64;
                mapped_bytes = mapped_bytes.saturating_add(vmsize.max(filesize));
            }
            0x04 | 0x05 => {
                // LC_THREAD / LC_UNIXTHREAD
                thread_count += 1;
            }
            0x31 if cmdsize >= 40 => {
                // LC_NOTE: data_owner[16] (+8), fileoff (+24), size (+32)
                let owner = String::from_utf8_lossy(
                    cmds[pos + 8..pos + 24].split(|&b| b == 0).next().unwrap_or(&[]),
                )
                .trim()
                .to_owned();
                let noff = u64_at(&cmds, pos + 24);
                let nsz = u64_at(&cmds, pos + 32);
                if owner == "kern ver str" && nsz > 8 && nsz <= 512 && noff + nsz <= size {
                    let mut nb = vec![0u8; nsz as usize];
                    if file.seek(SeekFrom::Start(noff)).is_ok() && file.read_exact(&mut nb).is_ok() {
                        let s = String::from_utf8_lossy(nb.split(|&b| b == 0).next().unwrap_or(&[]))
                            .trim()
                            .to_owned();
                        if let Some(tail) = s.strip_prefix("Darwin Kernel Version ") {
                            record_kernel_banner(a, "mac", &s);
                            if let Some(mv) = darwin_to_macos_version(tail) {
                                a["system_version"] = json!(format!("{mv} ({s})"));
                            } else {
                                a["system_version"] = json!(s);
                            }
                        } else if !s.is_empty() {
                            a["system_version"] = json!(s);
                        }
                    }
                }
            }
            0x32 if cmdsize >= 24 => {
                // LC_BUILD_VERSION: platform (u32 +8), minos (u32 +12), sdk (u32 +16)
                let plat = u32_at(&cmds, pos + 8);
                let minos = u32_at(&cmds, pos + 12);
                let maj = minos >> 16;
                let min = (minos >> 8) & 0xff;
                let pat = minos & 0xff;
                let pname = match plat {
                    1 => "macOS",
                    2 => "iOS",
                    3 => "tvOS",
                    4 => "watchOS",
                    _ => "Darwin",
                };
                a["system_version"] = json!(format!("{pname} {maj}.{min}.{pat}"));
            }
            _ => {}
        }
        pos += cmdsize;
    }
    if seg_count > 0 {
        a["load_segment_count"] = json!(seg_count);
        a["mapped_bytes"] = json!(mapped_bytes);
    }
    if thread_count > 0 {
        a["thread_count"] = json!(thread_count);
    }
    // If large macOS kernel/VM core dump, probe for Darwin Kernel Version banner.
    if filetype == 4 && mapped_bytes >= 32 * 1024 * 1024 {
        unix_kernel_banner_raw(file, size, a)?;
    }
    Ok(())
}

fn elf<R: Read + Seek>(file: &mut R, size: u64, h: &[u8], a: &mut Value) -> io::Result<()> {
    a["format"] = json!("elf");
    if h.len() < 20 || !matches!(h[4], 1 | 2) || !matches!(h[5], 1 | 2) {
        return Ok(());
    }
    let class64 = h[4] == 2;
    let little = h[5] == 1;
    let word = |b: &[u8], i: usize| {
        let pair = [b[i], b[i + 1]];
        if little { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) }
    };
    let u32_at = |b: &[u8], i: usize| {
        let q = [b[i], b[i + 1], b[i + 2], b[i + 3]];
        if little { u32::from_le_bytes(q) } else { u32::from_be_bytes(q) }
    };
    let u64_at = |b: &[u8], i: usize| {
        let q: [u8; 8] = b[i..i + 8].try_into().unwrap();
        if little { u64::from_le_bytes(q) } else { u64::from_be_bytes(q) }
    };
    let e_type = word(h, 16);
    if e_type == 4 {
        a["format"] = json!("elf-core");
    }
    a["elf_type"] = json!(e_type);
    a["elf_machine"] = json!(word(h, 18));
    a["elf_osabi"] = json!(h[7]);
    a["bits"] = json!(if class64 { 64 } else { 32 });
    a["endianness"] = json!(if little { "little" } else { "big" });
    a["platform"] = json!(match h[7] {
        3 => "linux",
        9 => "freebsd",
        12 => "openbsd",
        _ => "unknown",
    });
    a["architecture"] = json!(match word(h, 18) {
        3 => "x86",
        62 => "x86_64",
        40 => "arm",
        183 => "arm64",
        21 => "ppc64",
        22 => "s390x",
        243 => "riscv",
        258 => "loongarch64",
        _ => "unknown",
    });

    let min_hdr = if class64 { 64 } else { 52 };
    if h.len() < min_hdr {
        return Ok(());
    }
    let (phoff, phentsize, phnum) = if class64 {
        (u64_at(h, 32), word(h, 54) as u64, word(h, 56) as u64)
    } else {
        (u32_at(h, 28) as u64, word(h, 42) as u64, word(h, 44) as u64)
    };
    if phnum != 0xffff {
        a["program_header_count"] = json!(phnum);
    }
    if phoff == 0 || phnum == 0 || phnum == 0xffff || phentsize < (if class64 { 56 } else { 32 }) {
        return Ok(());
    }
    let capped_phnum = phnum.min(4096);
    if phoff.saturating_add(capped_phnum.saturating_mul(phentsize)) > size {
        return Ok(());
    }
    let mut pt_load_count = 0u64;
    let mut pt_load_bytes = 0u64;
    let mut note_spans: Vec<(u64, u64)> = Vec::new();
    let mut phbuf = vec![0u8; phentsize as usize];
    for i in 0..capped_phnum {
        file.seek(SeekFrom::Start(phoff + i * phentsize))?;
        file.read_exact(&mut phbuf)?;
        let p_type = u32_at(&phbuf, 0);
        let (p_offset, p_filesz, p_memsz) = if class64 {
            (u64_at(&phbuf, 8), u64_at(&phbuf, 32), u64_at(&phbuf, 40))
        } else {
            (
                u32_at(&phbuf, 4) as u64,
                u32_at(&phbuf, 16) as u64,
                u32_at(&phbuf, 20) as u64,
            )
        };
        if p_type == 1 {
            pt_load_count += 1;
            pt_load_bytes = pt_load_bytes.saturating_add(p_memsz.max(p_filesz));
        } else if p_type == 4 && p_filesz > 0 && p_filesz <= 4 * 1024 * 1024 && p_offset + p_filesz <= size {
            note_spans.push((p_offset, p_filesz));
        }
    }
    if pt_load_count > 0 {
        a["load_segment_count"] = json!(pt_load_count);
        a["mapped_bytes"] = json!(pt_load_bytes);
    }
    let mut is_vm_core = false;
    let mut vcpu_count = 0u64;
    let mut saw_prpsinfo = false;
    for (noff, nlen) in note_spans.into_iter().take(4) {
        let mut ndata = vec![0u8; nlen as usize];
        file.seek(SeekFrom::Start(noff))?;
        file.read_exact(&mut ndata)?;
        let mut pos = 0usize;
        while pos + 12 <= ndata.len() {
            let namesz = u32_at(&ndata, pos) as usize;
            let descsz = u32_at(&ndata, pos + 4) as usize;
            let ntype = u32_at(&ndata, pos + 8);
            pos += 12;
            let name_aligned = (namesz + 3) & !3;
            let desc_aligned = (descsz + 3) & !3;
            if pos + name_aligned > ndata.len() {
                break;
            }
            let nname = &ndata[pos..pos + namesz];
            let nname_str = nname.split(|&b| b == 0).next().unwrap_or(&[]);
            pos += name_aligned;
            if pos + descsz > ndata.len() {
                break;
            }
            let desc = &ndata[pos..pos + descsz];
            pos = pos.saturating_add(desc_aligned);
            if nname_str == b"VBCORE" {
                is_vm_core = true;
                a["format"] = json!("virtualbox-core");
            } else if nname_str == b"VBCPU" {
                is_vm_core = true;
                vcpu_count += 1;
                if a["format"] == "elf-core" {
                    a["format"] = json!("virtualbox-core");
                }
            } else if nname_str == b"QEMU" {
                is_vm_core = true;
                vcpu_count += 1;
                a["format"] = json!("qemu-core");
            } else if nname_str == b"LINUX" {
                a["platform"] = json!("linux");
            }
            // NT_PRPSINFO (3)
            if ntype == 3 {
                let (pid_off, ppid_off, fname_off, psargs_off) = if class64 {
                    (24usize, 28usize, 40usize, 56usize)
                } else {
                    (12usize, 16usize, 28usize, 44usize)
                };
                if desc.len() >= psargs_off + 80 {
                    let pid = u32_at(desc, pid_off);
                    let ppid = u32_at(desc, ppid_off);
                    let fname = String::from_utf8_lossy(
                        desc[fname_off..fname_off + 16].split(|&b| b == 0).next().unwrap_or(&[]),
                    )
                    .trim()
                    .to_owned();
                    let psargs = String::from_utf8_lossy(
                        desc[psargs_off..psargs_off + 80].split(|&b| b == 0).next().unwrap_or(&[]),
                    )
                    .trim()
                    .to_owned();
                    if !fname.is_empty() {
                        saw_prpsinfo = true;
                        a["process_name"] = json!(fname);
                        a["pid"] = json!(pid);
                        a["ppid"] = json!(ppid);
                    }
                    if !psargs.is_empty() {
                        a["command_line"] = json!(psargs);
                    }
                }
            } else if ntype == 0x4649_4c45 && desc.len() >= (if class64 { 16 } else { 8 }) {
                // NT_FILE
                let fcount = if class64 {
                    u64_at(desc, 0)
                } else {
                    u32_at(desc, 0) as u64
                };
                a["mapped_file_count"] = json!(fcount);
                if a["platform"] == "unknown"
                    && (desc.windows(5).any(|w| w == b"/lib/")
                        || desc.windows(7).any(|w| w == b"/lib64/")
                        || desc.windows(9).any(|w| w == b"/usr/lib/"))
                {
                    a["platform"] = json!("linux");
                }
            }
        }
    }
    if vcpu_count > 0 {
        a["processor_count"] = json!(vcpu_count);
    }
    // For full VM ELF core dumps (VirtualBox VBCORE, QEMU dump-guest-memory, or large kernel
    // vmcore without user-mode NT_PRPSINFO), probe guest RAM for guest OS banners / Windows PDBs.
    if is_vm_core || (e_type == 4 && !saw_prpsinfo && pt_load_bytes >= 64 * 1024 * 1024) {
        let saved_fmt = a["format"].clone();
        unix_kernel_banner_raw(file, size, a)?;
        if a["platform"] == "unknown" {
            windows_kernel_raw(file, size, a)?;
            a["format"] = saved_fmt;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_darwin_kernel_versions_to_macos_releases() {
        assert_eq!(
            darwin_to_macos_version("24.1.0: Thu Oct 10 21:03:11 PDT 2024"),
            Some("macOS 15.1 Sequoia".into())
        );
        assert_eq!(
            darwin_to_macos_version("23.5.0: Wed May 1 20:12:58 PDT 2024"),
            Some("macOS 14.5 Sonoma".into())
        );
        assert_eq!(
            darwin_to_macos_version("19.6.0: Thu Jun 18 20:49:00 PDT 2020"),
            Some("macOS 10.15 Catalina".into())
        );
    }

    #[test]
    fn inspects_macos_arm64_macho_core_with_lc_note_kern_ver_str() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kernel.macho");
        let mut img = vec![0u8; 0x3000];
        img[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        img[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        img[12..16].copy_from_slice(&4u32.to_le_bytes()); // MH_CORE
        img[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds=1
        img[20..24].copy_from_slice(&40u32.to_le_bytes()); // sizeofcmds=40
        // LC_NOTE ("kern ver str") at offset 32
        img[32..36].copy_from_slice(&0x31u32.to_le_bytes());
        img[36..40].copy_from_slice(&40u32.to_le_bytes());
        img[40..52].copy_from_slice(b"kern ver str");
        let note_str = b"Darwin Kernel Version 24.2.0: Fri Dec  6 19:01:59 PST 2024; root:xnu-11215.61.5~2/RELEASE_ARM64_T6000\0";
        img[56..64].copy_from_slice(&0x1000u64.to_le_bytes());
        img[64..72].copy_from_slice(&(note_str.len() as u64).to_le_bytes());
        img[0x1000..0x1000 + note_str.len()].copy_from_slice(note_str);
        std::fs::write(&path, &img).unwrap();

        let info = inspect(&path, &AtomicBool::new(false)).unwrap();
        assert_eq!(info["format"], "macho-core");
        assert_eq!(info["platform"], "mac");
        assert_eq!(info["architecture"], "arm64");
        assert!(
            info["system_version"]
                .as_str()
                .unwrap_or("")
                .starts_with("macOS 15.2 Sequoia (Darwin Kernel Version 24.2.0")
        );
        assert_eq!(info["suggested_isf_os"], "mac");
        assert_eq!(info["suggested_isf_kernel"], "24.2.0");
        assert_eq!(info["xnu_build"], "xnu-11215.61.5~2/RELEASE_ARM64_T6000");
        assert!(
            info["kernel_banner"]
                .as_str()
                .unwrap_or("")
                .starts_with("Darwin Kernel Version 24.2.0")
        );
    }

    #[test]
    fn parses_vmware_vmss_groups_tags_and_regions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guest.vmss");
        let mut out = Vec::new();
        out.extend_from_slice(&0xbed2_bed2u32.to_le_bytes()); // magic
        out.extend_from_slice(&1u32.to_le_bytes()); // version
        out.extend_from_slice(&2u32.to_le_bytes()); // 2 groups

        let checkpoint_off = 12u64 + 2 * 80;
        // Build checkpoint tags: guestOS="ubuntu-64\0", numvcpus=4
        let mut cp_tags = Vec::new();
        let gos = b"ubuntu-64\0";
        cp_tags.push(gos.len() as u8);
        cp_tags.push(7);
        cp_tags.extend_from_slice(b"guestOS");
        cp_tags.extend_from_slice(gos);
        cp_tags.push(4);
        cp_tags.push(8);
        cp_tags.extend_from_slice(b"numvcpus");
        cp_tags.extend_from_slice(&4u32.to_le_bytes());
        cp_tags.push(0);

        let mem_off = checkpoint_off + cp_tags.len() as u64;
        // Build memory tags: regionsCount=1, regionSize[0]=256 (1 MiB), Memory block containing Linux banner
        let mut mem_tags = Vec::new();
        mem_tags.push(4);
        mem_tags.push(12);
        mem_tags.extend_from_slice(b"regionsCount");
        mem_tags.extend_from_slice(&1u32.to_le_bytes());
        mem_tags.push((1 << 6) | 4); // 1 index, size=4
        mem_tags.push(10);
        mem_tags.extend_from_slice(b"regionSize");
        mem_tags.extend_from_slice(&0u32.to_le_bytes()); // index 0
        mem_tags.extend_from_slice(&256u32.to_le_bytes()); // 256 pages = 1 MiB
        let mut ram = vec![0u8; 8192];
        let banner = b"Linux version 6.8.0-49-generic (buildd@lcy02-amd64-042) (x86_64-linux-gnu-gcc)\0";
        ram[128..128 + banner.len()].copy_from_slice(banner);
        mem_tags.push(62); // 32-bit block tag
        mem_tags.push(6);
        mem_tags.extend_from_slice(b"Memory");
        mem_tags.extend_from_slice(&(ram.len() as u32).to_le_bytes());
        mem_tags.extend_from_slice(&(ram.len() as u32).to_le_bytes());
        mem_tags.extend_from_slice(&0u16.to_le_bytes());
        mem_tags.extend_from_slice(&ram);
        mem_tags.push(0);

        let write_group = |buf: &mut Vec<u8>, name: &str, off: u64, sz: u64| {
            let mut g = [0u8; 64];
            g[..name.len()].copy_from_slice(name.as_bytes());
            buf.extend_from_slice(&g);
            buf.extend_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(&sz.to_le_bytes());
        };
        write_group(&mut out, "checkpoint", checkpoint_off, cp_tags.len() as u64);
        write_group(&mut out, "memory", mem_off, mem_tags.len() as u64);
        out.extend_from_slice(&cp_tags);
        out.extend_from_slice(&mem_tags);

        std::fs::write(&path, &out).unwrap();
        let info = inspect(&path, &AtomicBool::new(false)).unwrap();
        assert_eq!(info["format"], "vmware-vmss");
        assert_eq!(info["guest_os"], "ubuntu-64");
        assert_eq!(info["platform"], "linux");
        assert_eq!(info["architecture"], "x86_64");
        assert_eq!(info["processor_count"], 4);
        assert_eq!(info["memory_regions"], 1);
        assert_eq!(info["memory_bytes"], 256 * 4096);
        assert_eq!(info["suggested_isf_os"], "linux");
        assert_eq!(info["suggested_isf_kernel"], "6.8.0-49-generic");
    }

    #[test]
    fn tolerant_minidump_parses_clamped_directory_and_partial_sysinfo() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("truncated.dmp");
        let mut h = vec![0u8; 88];
        h[0..4].copy_from_slice(b"MDMP");
        h[8..12].copy_from_slice(&99u32.to_le_bytes()); // out-of-bounds count
        h[12..16].copy_from_slice(&32u32.to_le_bytes()); // dir = 32
        h[32..36].copy_from_slice(&7u32.to_le_bytes()); // SystemInfoStream
        h[36..40].copy_from_slice(&56u32.to_le_bytes()); // truncated length
        h[40..44].copy_from_slice(&44u32.to_le_bytes()); // rva = 44
        h[44..46].copy_from_slice(&9u16.to_le_bytes()); // x86_64
        h[44 + 20..44 + 24].copy_from_slice(&2u32.to_le_bytes()); // Windows
        std::fs::write(&path, &h).unwrap();

        let info = inspect(&path, &AtomicBool::new(false)).unwrap();
        assert_eq!(info["format"], "minidump");
        assert_eq!(info["directory_in_bounds"], false);
        assert_eq!(info["platform"], "windows");
        assert_eq!(info["architecture"], "x86_64");
    }

    #[test]
    fn inspects_compressed_xz_and_gzip_memory_dumps() {
        let dir = tempfile::tempdir().unwrap();
        let mut raw = vec![0u8; 8192];
        let banner = b"Linux version 6.11.4-arch1-1 (linux@archlinux) #1 SMP PREEMPT_DYNAMIC x86_64\0";
        raw[256..256 + banner.len()].copy_from_slice(banner);
        let raw_path = dir.path().join("mem.raw");
        std::fs::write(&raw_path, &raw).unwrap();

        if let Ok(out) = Command::new("xz")
            .args(["-c"])
            .arg(&raw_path)
            .output()
            && out.status.success()
        {
            let xz_path = dir.path().join("mem.raw.xz");
            std::fs::write(&xz_path, &out.stdout).unwrap();
            let info = inspect(&xz_path, &AtomicBool::new(false)).unwrap();
            assert_eq!(info["compression"], "xz");
            assert_eq!(info["platform"], "linux");
            assert_eq!(info["architecture"], "x86_64");
            assert_eq!(info["suggested_isf_os"], "linux");
            assert_eq!(info["suggested_isf_kernel"], "6.11.4-arch1-1");
        }
    }

    #[test]
    fn tampered_mdmp_header_falls_back_to_windows_body_scan() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tampered.dmp");
        let mut raw = vec![0u8; 8192];
        raw[0..8].copy_from_slice(b"MDMP\x4c\x06\x02\x00");
        raw[8..24].copy_from_slice(b"PAGEPAGEPAGEPAGE");
        raw[0x1120..0x1133].copy_from_slice(b"Windows 7 Ultimate\0");
        raw[0x115c..0x1160].copy_from_slice(b"KDBG");
        std::fs::write(&path, &raw).unwrap();

        let info = inspect(&path, &AtomicBool::new(false)).unwrap();
        assert_eq!(info["format"], "minidump");
        assert_eq!(info["platform"], "windows");
    }

    #[test]
    fn parses_breakpad_microdump_past_64_byte_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("micro.dmp");
        let text = concat!(
            "01-25 09:57:54.139 F/google-breakpad(23467): -----BEGIN BREAKPAD MICRODUMP-----\n",
            "01-25 09:57:54.139 F/google-breakpad(23467): V Chrome_Android:49.0.2623.15\n",
            "01-25 09:57:54.139 F/google-breakpad(23467): O A x86 04 i686 Android/5.0\n",
        );
        std::fs::write(&path, text).unwrap();
        let info = inspect(&path, &AtomicBool::new(false)).unwrap();
        assert_eq!(info["format"], "breakpad-microdump");
        assert_eq!(info["platform"], "linux");
        assert_eq!(info["architecture"], "x86");
    }
}
