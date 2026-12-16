use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const PAGE: u64 = 4096;
const MAX_PAGES: u64 = 256;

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
    if h.starts_with(b"PAGEDUMP") || h.starts_with(b"PAGEDU64") {
        crash(&h[..len], &mut a);
    } else if h.starts_with(b"MDMP") {
        a["format"] = json!("minidump");
        a["endianness"] = json!("little");
        if len >= 32 {
            minidump(&mut file, size, &h, &mut a)?;
        }
    } else if h.starts_with(b"\x7fELF") {
        elf(&h[..len], &mut a);
    } else {
        container(&mut file, size, &h[..len], &mut a)?;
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
            "elf" => "elf",
            "core" => "elf-core",
            "raw" | "mem" | "bin" => "raw",
            _ => return None,
        },
    )
}

fn container(file: &mut File, size: u64, h: &[u8], a: &mut Value) -> io::Result<()> {
    let format = if h.starts_with(b"EMiL") || h.starts_with(b"LiME") {
        let little = h.starts_with(b"EMiL");
        a["endianness"] = json!(if little { "little" } else { "big" });
        a["platform"] = json!("linux");
        if h.len() >= 8 {
            let v = le32(h, 4);
            a["container_version"] = json!(if little { v } else { v.swap_bytes() });
        }
        "lime"
    } else if h.len() >= 4
        && matches!(
            le32(h, 0),
            0xbed2bed0 | 0xbad1bad1 | 0xbed2bed2 | 0xbed2bed3
        )
    {
        "vmware-state"
    } else if h.starts_with(b"\x7fVirtualBox SavedState V") {
        "virtualbox-state"
    } else if h.starts_with(b"KDUMP   ") || h.starts_with(b"DISKDUMP") {
        a["platform"] = json!("linux");
        "vmcore"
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

fn le32(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}

fn crash(h: &[u8], a: &mut Value) {
    let wide = h.starts_with(b"PAGEDU64");
    a["format"] = json!("windows-crash");
    a["platform"] = json!("windows");
    a["bits"] = json!(if wide { 64 } else { 32 });
    a["endianness"] = json!("little");
    // MachineImageType follows four pointer-sized fields in DUMP_HEADER.
    let machine = if wide { 48 } else { 32 };
    if h.len() < machine + 12 {
        return;
    }
    a["version_major"] = json!(le32(h, 8));
    a["version_minor"] = json!(le32(h, 12));
    a["architecture"] = json!(match le32(h, machine) {
        0x014c => "x86",
        0x8664 => "x86_64",
        0xaa64 => "arm64",
        0x1c0 | 0x1c4 => "arm",
        0x200 => "ia64",
        _ => "unknown",
    });
    a["processor_count"] = json!(le32(h, machine + 4));
    a["bugcheck_code"] = json!(le32(h, machine + 8));
}

fn minidump(file: &mut File, size: u64, h: &[u8; 64], a: &mut Value) -> io::Result<()> {
    let count = le32(h, 8) as u64;
    a["stream_count"] = json!(count);
    a["container_version"] = json!(le32(h, 4) & 0xffff);
    a["timestamp_unix"] = json!(le32(h, 20));
    a["full_memory_flag"] = json!(le32(h, 24) & 2 != 0);
    let directory = le32(h, 12) as u64;
    let valid = directory >= 32 && directory + 12 * count <= size;
    a["directory_in_bounds"] = json!(valid);
    if !valid {
        return Ok(());
    }
    file.seek(SeekFrom::Start(directory))?;
    for _ in 0..count.min(128) {
        let mut entry = [0; 12];
        file.read_exact(&mut entry)?;
        if le32(&entry, 0) != 7 {
            continue;
        } // SystemInfoStream only
        let length = le32(&entry, 4) as u64;
        let rva = le32(&entry, 8) as u64;
        if length < 24 || rva < 32 || rva + length > size {
            continue;
        }
        let mut info = [0; 24];
        file.seek(SeekFrom::Start(rva))?;
        file.read_exact(&mut info)?;
        a["architecture"] = json!(match u16::from_le_bytes([info[0], info[1]]) {
            0 => "x86",
            5 => "arm",
            6 => "ia64",
            9 => "x86_64",
            12 | 0x8003 => "arm64",
            _ => "unknown",
        });
        a["processor_count"] = json!(info[6]);
        a["version_major"] = json!(le32(&info, 8));
        a["version_minor"] = json!(le32(&info, 12));
        a["build_number"] = json!(le32(&info, 16));
        a["platform"] = json!(match le32(&info, 20) {
            1..=3 => "windows",
            0x8101 => "macos",
            0x8102 => "ios",
            0x8201 => "linux",
            0x8203 => "android",
            _ => "unknown",
        });
        break;
    }
    Ok(())
}

fn elf(h: &[u8], a: &mut Value) {
    a["format"] = json!("elf");
    if h.len() < 20 || !matches!(h[4], 1 | 2) || !matches!(h[5], 1 | 2) {
        return;
    }
    let little = h[5] == 1;
    let word = |i: usize| {
        let pair = [h[i], h[i + 1]];
        if little {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    };
    if word(16) == 4 {
        a["format"] = json!("elf-core");
    }
    a["elf_type"] = json!(word(16));
    a["elf_machine"] = json!(word(18));
    a["elf_osabi"] = json!(h[7]);
    if h.len() >= (if h[4] == 1 { 52 } else { 64 }) {
        let phnum = word(if h[4] == 1 { 44 } else { 56 });
        if phnum != 0xffff {
            a["program_header_count"] = json!(phnum);
        }
    }
    a["bits"] = json!(if h[4] == 1 { 32 } else { 64 });
    a["endianness"] = json!(if little { "little" } else { "big" });
    a["platform"] = json!(match h[7] {
        3 => "linux",
        9 => "freebsd",
        12 => "openbsd",
        _ => "unknown",
    });
    a["architecture"] = json!(match word(18) {
        3 => "x86",
        62 => "x86_64",
        40 => "arm",
        183 => "arm64",
        21 => "ppc64",
        243 => "riscv",
        _ => "unknown",
    });
}
