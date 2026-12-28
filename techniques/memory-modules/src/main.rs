use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

const CHUNK_SIZE: usize = 16 * 1024 * 1024;
const OVERLAP: usize = 64 * 1024;
const MAX_MODULES: usize = 1_000;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Start {
        protocol: String,
        #[serde(rename = "run_id")]
        _run_id: String,
    },
    Input {
        input_id: String,
        staged_path: PathBuf,
        #[serde(default)]
        metadata: Value,
    },
    Cancel,
    Finish,
}

fn commands(tx: mpsc::SyncSender<(Option<Command>, Arc<AtomicBool>)>) -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut cancelled = Arc::new(AtomicBool::new(false));
    loop {
        let mut line = String::new();
        let n = stdin.by_ref().take(65537).read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }
        if n > 65536 {
            let _ = tx.send((None, cancelled));
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        let command = serde_json::from_str(&line).ok();
        match command {
            Some(Command::Cancel) => cancelled.store(true, Ordering::Relaxed),
            Some(Command::Start { .. }) => cancelled = Arc::new(AtomicBool::new(false)),
            _ => (),
        }
        if tx.send((command, cancelled.clone())).is_err() {
            return Ok(());
        }
    }
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let end = haystack.len() - needle.len();
    for i in 0..=end {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}

fn resolve_pe_identity(slice: &[u8], pe_start: usize, size_of_image: usize, exp_rva: usize) -> (String, String) {
    let mut mod_name = String::new();
    if exp_rva > 0 && exp_rva < size_of_image && pe_start + exp_rva + 40 <= slice.len() {
        let name_rva = le32(slice, pe_start + exp_rva + 12) as usize;
        if name_rva > 0 && name_rva < size_of_image && pe_start + name_rva + 64 <= slice.len() {
            let raw = &slice[pe_start + name_rva..pe_start + name_rva + 64];
            if let Some(end) = raw.iter().position(|&b| b == 0)
                && (3..=60).contains(&end)
                && raw[..end]
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                mod_name = String::from_utf8_lossy(&raw[..end]).into_owned();
            }
        }
    }
    let scan_end = (pe_start + size_of_image.min(256 * 1024)).min(slice.len());
    let mut pdb_path = String::new();
    if scan_end > pe_start + 64 {
        let region = &slice[pe_start..scan_end];
        let mut pos = 0usize;
        while let Some(rel) = find_bytes(&region[pos..], b"RSDS") {
            let idx = pos + rel;
            if idx + 28 < region.len() {
                let tail = &region[idx + 24..(idx + 24 + 160).min(region.len())];
                if let Some(nul) = tail.iter().position(|&b| b == 0)
                    && (5..=150).contains(&nul)
                    && tail[..nul].iter().all(|&b| (0x20..0x7f).contains(&b))
                {
                    let candidate = String::from_utf8_lossy(&tail[..nul]);
                    if candidate.to_ascii_lowercase().ends_with(".pdb") {
                        pdb_path = candidate.into_owned();
                        break;
                    }
                }
            }
            pos = idx + 4;
        }
    }
    (mod_name, pdb_path)
}

#[inline]
fn is_all_zero(slice: &[u8]) -> bool {
    let mut chunks = slice.chunks_exact(8);
    for c in &mut chunks {
        if u64::from_ne_bytes(c.try_into().unwrap()) != 0 {
            return false;
        }
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

fn parse_elf_core_nt_files(
    file: &mut File,
    size: u64,
    hdr: &[u8],
    seen: &mut HashSet<(String, u64)>,
    out: &mut Vec<Value>,
) -> io::Result<bool> {
    if hdr.len() < 64 || !hdr.starts_with(b"\x7fELF") || !matches!(hdr[4], 1 | 2) || !matches!(hdr[5], 1 | 2) {
        return Ok(false);
    }
    let class64 = hdr[4] == 2;
    let little = hdr[5] == 1;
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
    if u16_at(hdr, 16) != 4 {
        return Ok(false);
    }
    let (phoff, phentsize, phnum) = if class64 {
        (u64_at(hdr, 32), u16_at(hdr, 54) as u64, u16_at(hdr, 56) as u64)
    } else {
        (u32_at(hdr, 28) as u64, u16_at(hdr, 42) as u64, u16_at(hdr, 44) as u64)
    };
    let min_ent = if class64 { 56 } else { 32 };
    if phoff == 0 || phentsize < min_ent || phnum == 0 || phnum == 0xffff {
        return Ok(true);
    }
    let capped = phnum.min(4096);
    if phoff.saturating_add(capped.saturating_mul(phentsize)) > size {
        return Ok(true);
    }
    let mut ph = vec![0u8; phentsize as usize];
    let mut note_spans = Vec::new();
    for i in 0..capped {
        file.seek(SeekFrom::Start(phoff + i * phentsize))?;
        file.read_exact(&mut ph)?;
        if u32_at(&ph, 0) == 4 {
            let (poff, pfilesz) = if class64 {
                (u64_at(&ph, 8), u64_at(&ph, 32))
            } else {
                (u32_at(&ph, 4) as u64, u32_at(&ph, 16) as u64)
            };
            if pfilesz > 0 && pfilesz <= 4 * 1024 * 1024 && poff + pfilesz <= size {
                note_spans.push((poff, pfilesz));
            }
        }
    }
    let arch = match u16_at(hdr, 18) {
        3 => "x86",
        62 => "x86_64",
        40 => "arm",
        183 => "arm64",
        _ => "unknown",
    };
    // Merge contiguous mappings of the same path into (min_start, max_end).
    let mut merged: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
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
            pos += name_aligned;
            if pos + descsz > ndata.len() {
                break;
            }
            let desc = &ndata[pos..pos + descsz];
            pos = pos.saturating_add(desc_aligned);
            if ntype != 0x4649_4c45 {
                continue;
            }
            let entry_sz = if class64 { 24usize } else { 12usize };
            let hdr_sz = if class64 { 16usize } else { 8usize };
            if desc.len() < hdr_sz {
                continue;
            }
            let count = (if class64 { u64_at(desc, 0) } else { u32_at(desc, 0) as u64 }).min(4096) as usize;
            let str_off = hdr_sz.saturating_add(count.saturating_mul(entry_sz));
            if str_off > desc.len() {
                continue;
            }
            let mut str_pos = str_off;
            for i in 0..count {
                let eoff = hdr_sz + i * entry_sz;
                let (start, end) = if class64 {
                    (u64_at(desc, eoff), u64_at(desc, eoff + 8))
                } else {
                    (u32_at(desc, eoff) as u64, u32_at(desc, eoff + 4) as u64)
                };
                if str_pos >= desc.len() {
                    break;
                }
                let nul = desc[str_pos..].iter().position(|&b| b == 0).unwrap_or(desc.len() - str_pos);
                let path = String::from_utf8_lossy(&desc[str_pos..str_pos + nul]).into_owned();
                str_pos = (str_pos + nul + 1).min(desc.len());
                if path.is_empty() {
                    continue;
                }
                let entry = merged.entry(path).or_insert((start, end));
                entry.0 = entry.0.min(start);
                entry.1 = entry.1.max(end);
            }
        }
    }
    for (full_path, (start, end)) in merged {
        if out.len() >= MAX_MODULES {
            break;
        }
        let mod_name = full_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&full_path)
            .to_owned();
        if seen.insert((mod_name.to_ascii_lowercase(), start)) {
            out.push(json!({
                "module_name": mod_name,
                "base": format!("{start:#x}"),
                "size": end.saturating_sub(start),
                "path": full_path,
                "architecture": arch,
                "source_format": "elf-core-nt-file",
            }));
        }
    }
    Ok(true)
}

fn scan_modules(path: &Path, cancelled: &AtomicBool) -> io::Result<Vec<Value>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected regular file"));
    }
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut seen: HashSet<(String, u64)> = HashSet::new();

    // Structured container module streams: MDMP (streams 4, 14, Breakpad maps) or ELF ET_CORE (NT_FILE)
    let mut hdr = [0u8; 64];
    let hlen = (size as usize).min(hdr.len());
    if hlen >= 32 {
        file.read_exact(&mut hdr[..hlen])?;
        if hlen >= 64 && hdr.starts_with(b"\x7fELF") {
            if parse_elf_core_nt_files(&mut file, size, &hdr[..hlen], &mut seen, &mut out)? {
                return Ok(out);
            }
        }
        if hdr.starts_with(b"MDMP") {
            let count = le32(&hdr, 8) as u64;
            let directory = le32(&hdr, 12) as u64;
            if directory >= 32 && directory + count * 12 <= size {
                file.seek(SeekFrom::Start(directory))?;
                let mut dirs = Vec::with_capacity(count.min(128) as usize);
                for _ in 0..count.min(128) {
                    let mut entry = [0u8; 12];
                    file.read_exact(&mut entry)?;
                    dirs.push((le32(&entry, 0), le32(&entry, 4) as u64, le32(&entry, 8) as u64));
                }
                for &(st, len, rva) in &dirs {
                    if st == 4 && len >= 4 && rva + len <= size {
                        file.seek(SeekFrom::Start(rva))?;
                        let mut cnt = [0u8; 4];
                        file.read_exact(&mut cnt)?;
                        let n = (le32(&cnt, 0) as u64).min(MAX_MODULES as u64);
                        if 4 + n * 108 <= len {
                            let mut mb = vec![0u8; (n * 108) as usize];
                            file.read_exact(&mut mb)?;
                            for i in 0..n as usize {
                                if out.len() >= MAX_MODULES {
                                    break;
                                }
                                let rec = &mb[i * 108..(i + 1) * 108];
                                let base = le64(rec, 0);
                                let mod_size = le32(rec, 8) as u64;
                                let ts = le32(rec, 16);
                                let name_rva = le32(rec, 20) as u64;
                                let mut full_path = String::new();
                                if name_rva >= 32 && name_rva + 4 <= size {
                                    if file.seek(SeekFrom::Start(name_rva)).is_ok() {
                                        let mut lb = [0u8; 4];
                                        if file.read_exact(&mut lb).is_ok() {
                                            let blen = le32(&lb, 0) as u64;
                                            if blen > 0 && blen <= 2048 && blen % 2 == 0 && name_rva + 4 + blen <= size {
                                                let mut raw = vec![0u8; blen as usize];
                                                if file.read_exact(&mut raw).is_ok() {
                                                    let units: Vec<u16> = raw.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).take_while(|&u| u != 0).collect();
                                                    full_path = String::from_utf16_lossy(&units);
                                                }
                                            }
                                        }
                                    }
                                }
                                let mod_name = full_path.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()).unwrap_or("unknown").to_owned();
                                if seen.insert((mod_name.to_ascii_lowercase(), base)) {
                                    out.push(json!({
                                        "module_name": mod_name,
                                        "base": format!("{base:#x}"),
                                        "size": mod_size,
                                        "path": full_path,
                                        "timestamp_unix": ts,
                                        "source_format": "minidump",
                                    }));
                                }
                            }
                        }
                    } else if st == 14 && len >= 12 && rva + len <= size {
                        // UnloadedModuleListStream
                        file.seek(SeekFrom::Start(rva))?;
                        let mut uh = [0u8; 12];
                        file.read_exact(&mut uh)?;
                        let hdr_sz = le32(&uh, 0) as u64;
                        let ent_sz = le32(&uh, 4) as u64;
                        let num = (le32(&uh, 8) as u64).min(512);
                        if hdr_sz >= 12 && ent_sz >= 24 && hdr_sz + num * ent_sz <= len {
                            let mut ent = vec![0u8; ent_sz as usize];
                            for i in 0..num {
                                if out.len() >= MAX_MODULES {
                                    break;
                                }
                                file.seek(SeekFrom::Start(rva + hdr_sz + i * ent_sz))?;
                                file.read_exact(&mut ent)?;
                                let base = le64(&ent, 0);
                                let mod_size = le32(&ent, 8) as u64;
                                let ts = le32(&ent, 16);
                                let name_rva = le32(&ent, 20) as u64;
                                let mut full_path = String::new();
                                if name_rva >= 32 && name_rva + 4 <= size && file.seek(SeekFrom::Start(name_rva)).is_ok() {
                                    let mut lb = [0u8; 4];
                                    if file.read_exact(&mut lb).is_ok() {
                                        let blen = le32(&lb, 0) as u64;
                                        if blen > 0 && blen <= 2048 && blen % 2 == 0 && name_rva + 4 + blen <= size {
                                            let mut raw = vec![0u8; blen as usize];
                                            if file.read_exact(&mut raw).is_ok() {
                                                let units: Vec<u16> = raw.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).take_while(|&u| u != 0).collect();
                                                full_path = String::from_utf16_lossy(&units);
                                            }
                                        }
                                    }
                                }
                                let mod_name = full_path.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()).unwrap_or("unloaded").to_owned();
                                if seen.insert((mod_name.to_ascii_lowercase(), base)) {
                                    out.push(json!({
                                        "module_name": mod_name,
                                        "base": format!("{base:#x}"),
                                        "size": mod_size,
                                        "path": full_path,
                                        "timestamp_unix": ts,
                                        "unloaded": true,
                                        "source_format": "minidump-unloaded",
                                    }));
                                }
                            }
                        }
                    } else if st == 0x4767_0009 && len > 0 && len <= 2 * 1024 * 1024 && rva + len <= size {
                        // Breakpad MD_LINUX_MAPS (/proc/pid/maps)
                        let mut raw = vec![0u8; len as usize];
                        file.seek(SeekFrom::Start(rva))?;
                        file.read_exact(&mut raw)?;
                        let text = String::from_utf8_lossy(&raw);
                        let mut merged: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
                        for line in text.lines() {
                            let mut parts = line.split_whitespace();
                            let Some(range) = parts.next() else { continue };
                            let Some((s_hex, e_hex)) = range.split_once('-') else { continue };
                            let (Ok(start), Ok(end)) = (u64::from_str_radix(s_hex, 16), u64::from_str_radix(e_hex, 16)) else { continue };
                            let Some(mapped_path) = parts.nth(4) else { continue };
                            if !mapped_path.starts_with('/') {
                                continue;
                            }
                            let e = merged.entry(mapped_path.to_owned()).or_insert((start, end));
                            e.0 = e.0.min(start);
                            e.1 = e.1.max(end);
                        }
                        for (full_path, (start, end)) in merged {
                            if out.len() >= MAX_MODULES {
                                break;
                            }
                            let mod_name = full_path.rsplit('/').next().unwrap_or(&full_path).to_owned();
                            if seen.insert((mod_name.to_ascii_lowercase(), start)) {
                                out.push(json!({
                                    "module_name": mod_name,
                                    "base": format!("{start:#x}"),
                                    "size": end.saturating_sub(start),
                                    "path": full_path,
                                    "source_format": "minidump-linux-maps",
                                }));
                            }
                        }
                    }
                }
            }
        }
    }

    // Collect scan ranges: for LiME dumps, each range begins after its 32-byte header
    // (shifted off 4 KiB file boundaries!), so scan per LiME segment to preserve physical
    // 4 KiB page alignment for ELF/PE headers.
    let mut scan_ranges: Vec<(u64, u64)> = Vec::new();
    if hlen >= 32 && (hdr.starts_with(b"EMiL") || hdr.starts_with(b"LiME")) {
        let little = hdr.starts_with(b"EMiL");
        let magic = if little { b"EMiL" } else { b"LiME" };
        let mut off = 0u64;
        let mut lh = [0u8; 32];
        while off + 32 <= size && scan_ranges.len() < 256 {
            if file.seek(SeekFrom::Start(off)).is_err()
                || file.read_exact(&mut lh).is_err()
                || &lh[0..4] != magic
            {
                break;
            }
            let saddr = if little {
                le64(&lh, 8)
            } else {
                u64::from_be_bytes(lh[8..16].try_into().unwrap())
            };
            let eaddr = if little {
                le64(&lh, 16)
            } else {
                u64::from_be_bytes(lh[16..24].try_into().unwrap())
            };
            let Some(rlen) = eaddr.checked_sub(saddr).and_then(|d| d.checked_add(1)) else {
                break;
            };
            if rlen == 0 || off + 32 + rlen > size {
                break;
            }
            scan_ranges.push((off + 32, off + 32 + rlen));
            off += 32 + rlen;
        }
    }
    if scan_ranges.is_empty() {
        scan_ranges.push((0, size));
    }

    // Page-aligned PE / ELF scan across each range
    let mut reader = File::open(path)?;
    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    for (range_start, range_end) in scan_ranges {
        let mut file_offset = range_start;
        let mut carry = 0usize;
        while file_offset < range_end && out.len() < MAX_MODULES {
            if cancelled.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            let to_read = ((range_end - file_offset) as usize).min(CHUNK_SIZE);
            reader.seek(SeekFrom::Start(file_offset))?;
            reader.read_exact(&mut buf[carry..carry + to_read])?;
            let valid_len = carry + to_read;
            let window_base = file_offset - carry as u64;
            let slice = &buf[..valid_len];

            // Align `i` to 4096 relative to `range_start` (not file offset 0!)
            let start_idx = file_offset.saturating_sub(window_base) as usize;
            let rel_from_range = (window_base + start_idx as u64).saturating_sub(range_start);
            let rem = (rel_from_range % 4096) as usize;
            let mut i = if rem == 0 {
                start_idx
            } else {
                start_idx + (4096 - rem)
            };
            while i + 4096 <= slice.len() && out.len() < MAX_MODULES {
                if is_all_zero(&slice[i..i + 4096]) {
                    i += 4096;
                    continue;
                }
                if slice[i] == b'M' && slice[i + 1] == b'Z' {
                    let e_lfanew = le32(slice, i + 0x3c) as usize;
                    if (0x40..0x400).contains(&e_lfanew)
                        && i + e_lfanew + 0x98 <= slice.len()
                        && &slice[i + e_lfanew..i + e_lfanew + 4] == b"PE\0\0"
                    {
                        let pe = i + e_lfanew;
                        let arch = match le16(slice, pe + 4) {
                            0x8664 => "x86_64",
                            0x014c => "x86",
                            0xaa64 => "arm64",
                            _ => "",
                        };
                        if !arch.is_empty() {
                            let ts = le32(slice, pe + 8);
                            let parsed = match le16(slice, pe + 24) {
                                0x20b if pe + 0x90 <= slice.len() => Some((
                                    le64(slice, pe + 48),
                                    le32(slice, pe + 80) as u64,
                                    le32(slice, pe + 136) as usize,
                                )),
                                0x10b if pe + 0x80 <= slice.len() => Some((
                                    le32(slice, pe + 52) as u64,
                                    le32(slice, pe + 80) as u64,
                                    le32(slice, pe + 120) as usize,
                                )),
                                _ => None,
                            };
                            if let Some((image_base, size_of_image, exp_rva)) = parsed
                                && (4096..=512 * 1024 * 1024).contains(&size_of_image)
                            {
                                let file_off = window_base + i as u64;
                                let (mod_name, pdb_path) =
                                    resolve_pe_identity(slice, i, size_of_image as usize, exp_rva);
                                let display_name = if !mod_name.is_empty() {
                                    mod_name
                                } else if !pdb_path.is_empty() {
                                    pdb_path.rsplit(['\\', '/']).next().unwrap_or(&pdb_path).to_owned()
                                } else {
                                    format!("pe_{file_off:#x}")
                                };
                                if seen.insert((display_name.to_ascii_lowercase(), image_base)) {
                                    out.push(json!({
                                        "module_name": display_name,
                                        "base": format!("{image_base:#x}"),
                                        "size": size_of_image,
                                        "path": pdb_path,
                                        "offset": format!("{file_off:#x}"),
                                        "architecture": arch,
                                        "timestamp_unix": ts,
                                        "source_format": "pe-scan",
                                    }));
                                }
                            }
                        }
                    }
                } else if &slice[i..i + 4] == b"\x7fELF" && matches!(slice[i + 4], 1 | 2) && slice[i + 5] == 1 {
                    let etype = le16(slice, i + 16);
                    let emach = le16(slice, i + 18);
                    let arch = match emach {
                        3 => "x86",
                        62 => "x86_64",
                        40 => "arm",
                        183 => "arm64",
                        _ => "",
                    };
                    if !arch.is_empty() && matches!(etype, 2 | 3) {
                        let scan_end = (i + 16384).min(slice.len());
                        let region = &slice[i..scan_end];
                        let mut name = String::new();
                        if let Some(pos) = find_bytes(region, b".so") {
                            let start = region[..pos]
                                .iter()
                                .rposition(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+')))
                                .map(|p| p + 1)
                                .unwrap_or(0);
                            let end = region[pos..]
                                .iter()
                                .position(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
                                .map(|p| pos + p)
                                .unwrap_or(region.len());
                            if end > start + 3 && end - start <= 80 {
                                let cand = String::from_utf8_lossy(&region[start..end]);
                                if cand.starts_with("lib") || cand.contains(".so.") {
                                    name = cand.into_owned();
                                }
                            }
                        }
                        if !name.is_empty() {
                            let file_off = window_base + i as u64;
                            if seen.insert((name.to_ascii_lowercase(), 0)) {
                                out.push(json!({
                                    "module_name": name,
                                    "base": format!("{file_off:#x}"),
                                    "size": 0,
                                    "path": "",
                                    "offset": format!("{file_off:#x}"),
                                    "architecture": arch,
                                    "source_format": "elf-scan",
                                }));
                            }
                        }
                    }
                }
                i += 4096;
            }
            file_offset += to_read as u64;
            carry = OVERLAP.min(valid_len);
            buf.copy_within(valid_len - carry..valid_len, 0);
        }
    }
    Ok(out)
}

fn main() -> io::Result<()> {
    let (tx, rx) = mpsc::sync_channel(4);
    thread::spawn(move || commands(tx));
    let mut out = io::stdout().lock();
    let mut send = |frame: Value| -> io::Result<()> {
        writeln!(out, "{frame}")?;
        out.flush()
    };
    let mut ready = false;
    for (cmd, cancelled) in rx {
        match cmd {
            Some(Command::Start { protocol, .. }) if protocol == "martyrdom.plugin/v1" => {
                ready = true;
                send(json!({
                    "type": "ready",
                    "plugin_version": env!("CARGO_PKG_VERSION"),
                    "capability": {"backend": "native", "available": true, "offline_enforced": true}
                }))?;
            }
            Some(Command::Input { input_id, staged_path, metadata }) if ready => {
                let wrong_source = metadata.get("source_kind").is_some_and(|k| k != "memory-dump");
                let result = if wrong_source || cancelled.load(Ordering::Relaxed) {
                    Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid source"))
                } else {
                    scan_modules(&staged_path, &cancelled)
                };
                let stopped = cancelled.load(Ordering::Relaxed);
                let mut count = 0u64;
                match result {
                    Ok(items) if !stopped => {
                        for attributes in items {
                            send(json!({
                                "type": "artifact",
                                "input_id": input_id,
                                "artifact": {
                                    "type": "memory.module",
                                    "category": "data",
                                    "sensitivity": "private",
                                    "attributes": attributes,
                                    "provenance": {"technique": "org.martyrdom.memory-modules", "source_kind": "memory-dump"}
                                }
                            }))?;
                            count += 1;
                        }
                    }
                    _ => {
                        let (code, message) = if stopped { ("CANCELLED", "Run cancelled") }
                            else if wrong_source { ("INPUT_ERROR", "Expected memory-dump source") }
                            else { ("INPUT_ERROR", "Cannot read regular dump file") };
                        send(json!({"type": "error", "input_id": input_id, "code": code, "message": message, "recoverable": true}))?;
                    }
                }
                send(json!({"type": "complete", "input_id": input_id, "stats": {"artifacts": count, "warnings": 0, "cancelled": stopped}}))?;
            }
            Some(Command::Finish) => break,
            Some(Command::Cancel) => (),
            _ => {
                ready = false;
                send(json!({"type": "error", "code": "PROTOCOL_ERROR", "message": "Invalid command or missing compatible start", "recoverable": false}))?;
            }
        }
    }
    Ok(())
}
