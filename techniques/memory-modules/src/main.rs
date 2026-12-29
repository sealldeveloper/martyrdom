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

fn filetime_to_iso(ft: u64) -> String {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ft <= EPOCH_DIFF_100NS {
        return String::new();
    }
    let secs = (ft - EPOCH_DIFF_100NS) / 10_000_000;
    if !(946_684_800..=4_102_444_800).contains(&secs) {
        return String::new();
    }
    format!("unix:{secs}")
}

fn parse_elf_core_nt_files(
    file: &mut File,
    size: u64,
    hdr: &[u8],
    seen: &mut HashSet<(String, u64)>,
    out: &mut Vec<(&'static str, Value)>,
    vm_load_ranges: &mut Vec<(u64, u64)>,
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
    let mut load_spans = Vec::new();
    for i in 0..capped {
        file.seek(SeekFrom::Start(phoff + i * phentsize))?;
        file.read_exact(&mut ph)?;
        let p_type = u32_at(&ph, 0);
        let (poff, pfilesz) = if class64 {
            (u64_at(&ph, 8), u64_at(&ph, 32))
        } else {
            (u32_at(&ph, 4) as u64, u32_at(&ph, 16) as u64)
        };
        if p_type == 4 && pfilesz > 0 && pfilesz <= 4 * 1024 * 1024 && poff + pfilesz <= size {
            note_spans.push((poff, pfilesz));
        } else if p_type == 1 && pfilesz >= 4096 && poff + pfilesz <= size {
            load_spans.push((poff, poff + pfilesz));
        }
    }
    let arch = match u16_at(hdr, 18) {
        3 => "x86",
        62 => "x86_64",
        40 => "arm",
        183 => "arm64",
        _ => "unknown",
    };
    let mut is_vm_core = false;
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
            let nname = ndata[pos..pos + namesz].split(|&b| b == 0).next().unwrap_or(&[]);
            if matches!(nname, b"VBCORE" | b"VBCPU" | b"QEMU") {
                is_vm_core = true;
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
    if is_vm_core || (merged.is_empty() && size >= 16 * 1024 * 1024) {
        vm_load_ranges.extend(load_spans);
        return Ok(false);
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
            out.push(("memory.module", json!({
                "module_name": mod_name,
                "base": format!("{start:#x}"),
                "size": end.saturating_sub(start),
                "path": full_path,
                "architecture": arch,
                "source_format": "elf-core-nt-file",
            })));
        }
    }
    Ok(true)
}

fn parse_pagedu64_triage_drivers(
    file: &mut File,
    size: u64,
    seen: &mut HashSet<(String, u64)>,
    out: &mut Vec<(&'static str, Value)>,
    mod_count: &mut usize,
) -> io::Result<()> {
    // Check DUMP_HEADER64.DumpType at 0xf98 == 4 (DUMP_TYPE_TRIAGE)
    let mut dt_buf = [0u8; 4];
    file.seek(SeekFrom::Start(0xf98))?;
    file.read_exact(&mut dt_buf)?;
    if le32(&dt_buf, 0) != 4 {
        return Ok(());
    }
    let mut thdr = [0u8; 64];
    file.seek(SeekFrom::Start(0x2000))?;
    file.read_exact(&mut thdr)?;
    let drv_list_off = le32(&thdr, 0x30) as u64;
    let drv_cnt = (le32(&thdr, 0x34) as usize).min(MAX_MODULES);
    let str_pool_off = le32(&thdr, 0x38) as u64;
    let str_pool_sz = le32(&thdr, 0x3c) as u64;
    if drv_cnt == 0
        || drv_list_off < 0x2040
        || str_pool_off < drv_list_off
        || str_pool_off + str_pool_sz > size
    {
        return Ok(());
    }
    const ENTRY_SZ: usize = 0x90; // 144-byte DUMP_DRIVER64
    let need_bytes = drv_cnt.saturating_mul(ENTRY_SZ) as u64;
    if drv_list_off + need_bytes > size {
        return Ok(());
    }
    let mut entries = vec![0u8; need_bytes as usize];
    file.seek(SeekFrom::Start(drv_list_off))?;
    file.read_exact(&mut entries)?;
    let mut pool = vec![0u8; str_pool_sz.min(4 * 1024 * 1024) as usize];
    file.seek(SeekFrom::Start(str_pool_off))?;
    file.read_exact(&mut pool)?;

    for i in 0..drv_cnt {
        if *mod_count >= MAX_MODULES {
            break;
        }
        let rec = &entries[i * ENTRY_SZ..(i + 1) * ENTRY_SZ];
        let name_off = le32(rec, 0) as u64;
        let base = le64(rec, 0x38);
        let img_sz = le32(rec, 0x48) as u64;
        let ts = le32(rec, 0x88);
        let mut full_path = String::new();
        if name_off >= str_pool_off
            && let Some(rel) = name_off.checked_sub(str_pool_off).map(|v| v as usize)
            && rel + 4 <= pool.len()
        {
            let chars = (le32(&pool, rel) as usize).min(260);
            let byte_len = chars * 2;
            if rel + 4 + byte_len <= pool.len() {
                let units: Vec<u16> = pool[rel + 4..rel + 4 + byte_len]
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .take_while(|&u| u != 0)
                    .collect();
                full_path = String::from_utf16_lossy(&units);
            }
        }
        let mod_name = full_path
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("driver")
            .to_owned();
        if base > 0 && seen.insert((mod_name.to_ascii_lowercase(), base)) {
            *mod_count += 1;
            out.push((
                "memory.module",
                json!({
                    "module_name": mod_name,
                    "base": format!("{base:#x}"),
                    "size": img_sz,
                    "path": full_path,
                    "architecture": "x86_64",
                    "timestamp_unix": ts,
                    "source_format": "windows-triage-driver",
                }),
            ));
        }
    }
    Ok(())
}

fn scan_modules(path: &Path, cancelled: &AtomicBool) -> io::Result<Vec<(&'static str, Value)>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected regular file"));
    }
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut out: Vec<(&'static str, Value)> = Vec::new();
    let mut seen: HashSet<(String, u64)> = HashSet::new();
    let mut seen_hives: HashSet<(String, u32)> = HashSet::new();
    let mut mod_count = 0usize;
    let mut hive_count = 0usize;
    let mut scan_ranges: Vec<(u64, u64)> = Vec::new();

    // Structured container module streams: MDMP (streams 4, 14, Breakpad maps),
    // ELF ET_CORE (NT_FILE), or Windows PAGEDU64 triage minidump driver list!
    let mut hdr = [0u8; 64];
    let hlen = (size as usize).min(hdr.len());
    if hlen >= 32 {
        file.read_exact(&mut hdr[..hlen])?;
        if hlen >= 64 && hdr.starts_with(b"PAGEDU64") && size >= 0x2040 {
            parse_pagedu64_triage_drivers(&mut file, size, &mut seen, &mut out, &mut mod_count)?;
        }
        if hlen >= 64 && hdr.starts_with(b"\x7fELF") {
            if parse_elf_core_nt_files(&mut file, size, &hdr[..hlen], &mut seen, &mut out, &mut scan_ranges)? {
                return Ok(out);
            }
        }
        if hdr.starts_with(b"MDMP") {
            let count = le32(&hdr, 8) as u64;
            let directory = le32(&hdr, 12) as u64;
            if directory < size && size - directory >= 12 {
                let readable = count.min((size - directory) / 12).min(256);
                file.seek(SeekFrom::Start(directory))?;
                let mut dirs = Vec::with_capacity(readable as usize);
                for _ in 0..readable {
                    let mut entry = [0u8; 12];
                    if file.read_exact(&mut entry).is_err() {
                        break;
                    }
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
                                if mod_count >= MAX_MODULES {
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
                                    mod_count += 1;
                                    out.push(("memory.module", json!({
                                        "module_name": mod_name,
                                        "base": format!("{base:#x}"),
                                        "size": mod_size,
                                        "path": full_path,
                                        "timestamp_unix": ts,
                                        "source_format": "minidump",
                                    })));
                                }
                            }
                        }
                    } else if st == 14 && len >= 12 && rva + len <= size {
                        file.seek(SeekFrom::Start(rva))?;
                        let mut uh = [0u8; 12];
                        file.read_exact(&mut uh)?;
                        let hdr_sz = le32(&uh, 0) as u64;
                        let ent_sz = le32(&uh, 4) as u64;
                        let num = (le32(&uh, 8) as u64).min(512);
                        if hdr_sz >= 12 && ent_sz >= 24 && hdr_sz + num * ent_sz <= len {
                            let mut ent = vec![0u8; ent_sz as usize];
                            for i in 0..num {
                                if mod_count >= MAX_MODULES {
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
                                    mod_count += 1;
                                    out.push(("memory.module", json!({
                                        "module_name": mod_name,
                                        "base": format!("{base:#x}"),
                                        "size": mod_size,
                                        "path": full_path,
                                        "timestamp_unix": ts,
                                        "unloaded": true,
                                        "source_format": "minidump-unloaded",
                                    })));
                                }
                            }
                        }
                    } else if st == 0x4767_0009 && len > 0 && len <= 2 * 1024 * 1024 && rva + len <= size {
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
                            if mod_count >= MAX_MODULES {
                                break;
                            }
                            let mod_name = full_path.rsplit('/').next().unwrap_or(&full_path).to_owned();
                            if seen.insert((mod_name.to_ascii_lowercase(), start)) {
                                mod_count += 1;
                                out.push(("memory.module", json!({
                                    "module_name": mod_name,
                                    "base": format!("{start:#x}"),
                                    "size": end.saturating_sub(start),
                                    "path": full_path,
                                    "source_format": "minidump-linux-maps",
                                })));
                            }
                        }
                    }
                }
            }
        }
    }

    // Collect scan ranges: for LiME dumps, each range begins after its 32-byte header;
    // for VM ELF cores (VBCORE / QEMU), scan_ranges already has PT_LOAD spans;
    // for macOS Mach-O cores, parse LC_SEGMENT_64 spans.
    if scan_ranges.is_empty()
        && hlen >= 32
        && matches!(le32(&hdr, 0), 0xfeed_facf | 0xfeed_face)
        && le32(&hdr, 12) == 4
    {
        let is_64 = le32(&hdr, 0) == 0xfeed_facf;
        let ncmds = le32(&hdr, 16) as usize;
        let sizeofcmds = le32(&hdr, 20) as u64;
        let hdr_sz: u64 = if is_64 { 32 } else { 28 };
        if ncmds > 0 && sizeofcmds > 0 && sizeofcmds <= 4 * 1024 * 1024 && hdr_sz + sizeofcmds <= size {
            let mut cmds = vec![0u8; sizeofcmds as usize];
            if file.seek(SeekFrom::Start(hdr_sz)).is_ok() && file.read_exact(&mut cmds).is_ok() {
                let mut pos = 0usize;
                for _ in 0..ncmds.min(4096) {
                    if pos + 8 > cmds.len() {
                        break;
                    }
                    let cmd = le32(&cmds, pos);
                    let cmdsize = le32(&cmds, pos + 4) as usize;
                    if cmdsize < 8 || pos + cmdsize > cmds.len() {
                        break;
                    }
                    if cmd == 0x19 && cmdsize >= 72 {
                        let foff = le64(&cmds, pos + 40);
                        let fsz = le64(&cmds, pos + 48);
                        if fsz >= 4096 && foff + fsz <= size {
                            scan_ranges.push((foff, foff + fsz));
                        }
                    } else if cmd == 0x01 && cmdsize >= 56 {
                        let foff = le32(&cmds, pos + 32) as u64;
                        let fsz = le32(&cmds, pos + 36) as u64;
                        if fsz >= 4096 && foff + fsz <= size {
                            scan_ranges.push((foff, foff + fsz));
                        }
                    }
                    pos += cmdsize;
                }
            }
        }
    }
    if scan_ranges.is_empty() && hlen >= 32 && (hdr.starts_with(b"EMiL") || hdr.starts_with(b"LiME")) {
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

    // Page-aligned PE / ELF / Registry Hive (regf) scan across each range
    let mut reader = File::open(path)?;
    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    let mut saw_pe = false;
    for (range_start, range_end) in scan_ranges {
        let mut file_offset = range_start;
        let mut carry = 0usize;
        while file_offset < range_end && (mod_count < MAX_MODULES || (saw_pe && hive_count < 48)) {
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
            while i + 4096 <= slice.len() && (mod_count < MAX_MODULES || (saw_pe && hive_count < 48)) {
                if is_all_zero(&slice[i..i + 4096]) {
                    i += 4096;
                    continue;
                }
                if &slice[i..i + 4] == b"regf" && hive_count < 64 {
                    // Windows Registry Hive base block (always 4 KiB page-aligned in RAM)
                    let maj = le32(slice, i + 20);
                    let minv = le32(slice, i + 24);
                    let htype = le32(slice, i + 28);
                    let root_cell = le32(slice, i + 36);
                    let hbins_size = le32(slice, i + 40);
                    if maj == 1
                        && (3..=6).contains(&minv)
                        && htype == 0
                        && root_cell == 0x20
                        && hbins_size >= 4096
                        && hbins_size <= 512 * 1024 * 1024
                        && hbins_size % 4096 == 0
                    {
                        let units: Vec<u16> = slice[i + 0x30..i + 0x70]
                            .chunks_exact(2)
                            .map(|p| u16::from_le_bytes([p[0], p[1]]))
                            .take_while(|&u| u != 0)
                            .collect();
                        let raw_name = String::from_utf16_lossy(&units).trim().to_owned();
                        let hive_path = if !raw_name.is_empty() && raw_name.chars().all(|c| !c.is_control()) {
                            raw_name
                        } else {
                            format!("hive_{:#x}", window_base + i as u64)
                        };
                        if seen_hives.insert((hive_path.to_ascii_lowercase(), hbins_size)) {
                            hive_count += 1;
                            let ft = le64(slice, i + 12);
                            let file_off = window_base + i as u64;
                            out.push(("memory.hive", json!({
                                "hive_path": hive_path,
                                "offset": format!("{file_off:#x}"),
                                "size": hbins_size,
                                "last_write_time": filetime_to_iso(ft),
                                "backend": "native-regf",
                            })));
                        }
                    }
                } else if mod_count < MAX_MODULES && slice[i] == b'M' && slice[i + 1] == b'Z' {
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
                            saw_pe = true;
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
                                    mod_count += 1;
                                    out.push(("memory.module", json!({
                                        "module_name": display_name,
                                        "base": format!("{image_base:#x}"),
                                        "size": size_of_image,
                                        "path": pdb_path,
                                        "offset": format!("{file_off:#x}"),
                                        "architecture": arch,
                                        "timestamp_unix": ts,
                                        "source_format": "pe-scan",
                                    })));
                                }
                            }
                        }
                    }
                } else if mod_count < MAX_MODULES
                    && (&slice[i..i + 4] == b"\xcf\xfa\xed\xfe"
                        || &slice[i..i + 4] == b"\xfe\xed\xfa\xcf")
                {
                    // macOS 64-bit Mach-O binary (little-endian 0xfeedfacf or big-endian 0xcffaedfe)
                    let little = &slice[i..i + 4] == b"\xcf\xfa\xed\xfe";
                    let u32_m = |o: usize| {
                        let b: [u8; 4] = slice[o..o + 4].try_into().unwrap();
                        if little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
                    };
                    let u64_m = |o: usize| {
                        let b: [u8; 8] = slice[o..o + 8].try_into().unwrap();
                        if little { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) }
                    };
                    let cputype = u32_m(i + 4);
                    let filetype = u32_m(i + 12);
                    let ncmds = u32_m(i + 16) as usize;
                    let sizeofcmds = u32_m(i + 20) as usize;
                    let arch = match cputype {
                        0x0100_0007 => "x86_64",
                        0x0100_000c => "arm64",
                        0x0100_0012 => "ppc64",
                        _ => "",
                    };
                    if !arch.is_empty()
                        && matches!(filetype, 2 | 6 | 8 | 11)
                        && (1..=256).contains(&ncmds)
                        && (16..=65536).contains(&sizeofcmds)
                    {
                        let cmd_end = (i + 32 + sizeofcmds).min(slice.len());
                        let mut cpos = i + 32;
                        let mut full_path = String::new();
                        let mut seg_size = 0u64;
                        let mut uuid_str = String::new();
                        let mut code_signed = false;
                        let mut linked_dylibs: Vec<String> = Vec::new();
                        for _ in 0..ncmds.min(96) {
                            if cpos + 8 > cmd_end {
                                break;
                            }
                            let cmd = u32_m(cpos);
                            let csz = u32_m(cpos + 4) as usize;
                            if csz < 8 || cpos + csz > cmd_end {
                                break;
                            }
                            if (cmd == 0x0d || cmd == 0x0e) && csz >= 24 && full_path.is_empty() {
                                // LC_ID_DYLIB (0x0d) / LC_ID_DYLINKER (0x0e): str offset at +8
                                let stroff = u32_m(cpos + 8) as usize;
                                if stroff >= 12 && cpos + stroff < cpos + csz {
                                    let raw = &slice[cpos + stroff..cpos + csz];
                                    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                                    if (3..=240).contains(&nul) && raw[..nul].iter().all(|&b| (0x20..0x7f).contains(&b)) {
                                        full_path = String::from_utf8_lossy(&raw[..nul]).into_owned();
                                    }
                                }
                            } else if cmd == 0x0c && csz >= 24 && linked_dylibs.len() < 8 {
                                // LC_LOAD_DYLIB (0x0c)
                                let stroff = u32_m(cpos + 8) as usize;
                                if stroff >= 12 && cpos + stroff < cpos + csz {
                                    let raw = &slice[cpos + stroff..cpos + csz];
                                    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                                    if (3..=200).contains(&nul) && raw[..nul].iter().all(|&b| (0x20..0x7f).contains(&b)) {
                                        linked_dylibs.push(String::from_utf8_lossy(&raw[..nul]).into_owned());
                                    }
                                }
                            } else if cmd == 0x1b && csz >= 24 && uuid_str.is_empty() {
                                // LC_UUID (0x1b): 16-byte UUID at +8..+24
                                let u = &slice[cpos + 8..cpos + 24];
                                uuid_str = format!(
                                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                                    u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                                    u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                                );
                            } else if cmd == 0x1d {
                                // LC_CODE_SIGNATURE
                                code_signed = true;
                            } else if cmd == 0x19 && csz >= 72 {
                                seg_size = seg_size.saturating_add(u64_m(cpos + 32));
                            }
                            cpos += csz;
                        }
                        if full_path.is_empty() && filetype == 11 {
                            // KEXT bundle: look for com.apple.* or org.* bundle ID in first 4 KiB
                            let region = &slice[i..slice.len().min(i + 4096)];
                            if let Some(pos) = find_bytes(region, b"com.apple.") {
                                let end = region[pos..]
                                    .iter()
                                    .position(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
                                    .map(|p| pos + p)
                                    .unwrap_or(region.len());
                                if end > pos + 10 && end - pos <= 96 {
                                    full_path = String::from_utf8_lossy(&region[pos..end]).into_owned();
                                }
                            }
                        }
                        if full_path.is_empty()
                            && matches!(filetype, 2 | 8)
                            && (!uuid_str.is_empty() || !linked_dylibs.is_empty())
                        {
                            // Mach-O main executable / bundle with LC_UUID or LC_LOAD_DYLIB
                            full_path = format!("macho_exec_{:#x}", window_base + i as u64);
                        }
                        if !full_path.is_empty() {
                            let mod_name = full_path
                                .rsplit('/')
                                .next()
                                .filter(|s| !s.is_empty())
                                .unwrap_or(&full_path)
                                .to_owned();
                            let file_off = window_base + i as u64;
                            if seen.insert((mod_name.to_ascii_lowercase(), 0)) {
                                mod_count += 1;
                                let mut attrs = json!({
                                    "module_name": mod_name,
                                    "base": format!("{file_off:#x}"),
                                    "size": seg_size,
                                    "path": full_path,
                                    "offset": format!("{file_off:#x}"),
                                    "architecture": arch,
                                    "code_signed": code_signed,
                                    "source_format": match filetype {
                                        11 => "macho-kext",
                                        2 => "macho-exec",
                                        _ => "macho-scan",
                                    },
                                });
                                if !uuid_str.is_empty() {
                                    attrs["uuid"] = json!(uuid_str);
                                }
                                if !linked_dylibs.is_empty() {
                                    attrs["linked_dylibs"] = json!(linked_dylibs);
                                }
                                out.push(("memory.module", attrs));
                            }
                        }
                    }
                } else if mod_count < MAX_MODULES
                    && &slice[i..i + 4] == b"\x7fELF"
                    && matches!(slice[i + 4], 1 | 2)
                    && matches!(slice[i + 5], 1 | 2)
                {
                    let little = slice[i + 5] == 1;
                    let u16_e = |o: usize| {
                        let b = [slice[o], slice[o + 1]];
                        if little { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) }
                    };
                    let etype = u16_e(i + 16);
                    let emach = u16_e(i + 18);
                    let arch = match emach {
                        3 => "x86",
                        62 => "x86_64",
                        40 => "arm",
                        183 => "arm64",
                        8 => "mips",
                        21 => "ppc64",
                        243 => "riscv",
                        _ => "",
                    };
                    if !arch.is_empty() && matches!(etype, 2 | 3) {
                        let scan_end = (i + 16384).min(slice.len());
                        let region = &slice[i..scan_end];
                        let mut name = String::new();
                        let mut full_path = String::new();
                        if let Some(pos) = find_bytes(region, b".so") {
                            let start = region[..pos]
                                .iter()
                                .rposition(|&b| {
                                    !(b.is_ascii_alphanumeric()
                                        || matches!(b, b'/' | b'_' | b'-' | b'.' | b'+'))
                                })
                                .map(|p| p + 1)
                                .unwrap_or(0);
                            let end = region[pos..]
                                .iter()
                                .position(|&b| {
                                    !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                                })
                                .map(|p| pos + p)
                                .unwrap_or(region.len());
                            if end > start + 3 && end - start <= 160 {
                                let cand = String::from_utf8_lossy(&region[start..end]).into_owned();
                                let base = cand.rsplit('/').next().unwrap_or(&cand).to_owned();
                                if base.starts_with("lib")
                                    || base.starts_with("ld-")
                                    || base.contains(".so.")
                                    || cand.starts_with('/')
                                {
                                    name = base;
                                    if cand.starts_with('/') {
                                        full_path = cand;
                                    }
                                }
                            }
                        }
                        if name.is_empty() && etype == 2 {
                            // Standalone ELF executable with interpreter path (e.g. /system/bin/linker64)
                            if let Some(pos) = find_bytes(region, b"/system/bin/linker") {
                                let end = region[pos..]
                                    .iter()
                                    .position(|&b| b == 0 || !(0x20..0x7f).contains(&b))
                                    .map(|p| pos + p)
                                    .unwrap_or(region.len());
                                if end > pos + 12 && end - pos <= 64 {
                                    full_path = String::from_utf8_lossy(&region[pos..end]).into_owned();
                                    name = format!("elf_exec_{:#x}", window_base + i as u64);
                                }
                            }
                        }
                        if !name.is_empty() {
                            let file_off = window_base + i as u64;
                            if seen.insert((name.to_ascii_lowercase(), 0)) {
                                mod_count += 1;
                                out.push(("memory.module", json!({
                                    "module_name": name,
                                    "base": format!("{file_off:#x}"),
                                    "size": 0,
                                    "path": full_path,
                                    "offset": format!("{file_off:#x}"),
                                    "architecture": arch,
                                    "source_format": if etype == 2 { "elf-exec" } else { "elf-scan" },
                                })));
                            }
                        }
                    }
                }
                // Linux kernel `struct module` carving (native `linux.lsmod`):
                // `struct module` is 64-byte aligned in kernel module space:
                //   +0x00: state == 0 (MODULE_STATE_LIVE)
                //   +0x08: list.next (0xffffffff80000000..0xfffffffffeffffff, 8-byte aligned)
                //   +0x10: list.prev (0xffffffff80000000..0xfffffffffeffffff, 8-byte aligned)
                //   +0x18: char name[56] (NUL-padded ASCII module identifier)
                if mod_count < MAX_MODULES && !saw_pe {
                    let mut m = i;
                    let page_end = i + 4096;
                    while m + 80 <= page_end && mod_count < MAX_MODULES {
                        if le64(slice, m) == 0 {
                            let nxt = le64(slice, m + 8);
                            let prv = le64(slice, m + 16);
                            let in_kmod = |v: u64| (0xffff_ffff_c000_0000..=0xffff_ffff_feff_ffff).contains(&v);
                            let in_ktext = |v: u64| (0xffff_ffff_8000_0000..=0xffff_ffff_feff_ffff).contains(&v);
                            if (nxt & 7) == 0
                                && (prv & 7) == 0
                                && nxt != prv
                                && in_ktext(nxt)
                                && in_ktext(prv)
                                && (in_kmod(nxt) || in_kmod(prv))
                                && ((nxt & 0x3f) == 8 || (prv & 0x3f) == 8)
                            {
                                let nbuf = &slice[m + 24..m + 80];
                                if nbuf[0].is_ascii_alphabetic()
                                    && let Some(nul) = nbuf.iter().position(|&b| b == 0)
                                    && (2..=48).contains(&nul)
                                    && nbuf[..nul].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                                    && nbuf[nul..].iter().all(|&b| b == 0)
                                {
                                    let kmod = String::from_utf8_lossy(&nbuf[..nul]).into_owned();
                                    let file_off = window_base + m as u64;
                                    if seen.insert((format!("kmod:{}", kmod.to_ascii_lowercase()), 0)) {
                                        mod_count += 1;
                                        out.push(("memory.module", json!({
                                            "module_name": kmod,
                                            "base": format!("{file_off:#x}"),
                                            "size": 0,
                                            "path": format!("next={nxt:#x}, prev={prv:#x}"),
                                            "offset": format!("{file_off:#x}"),
                                            "architecture": "x86_64",
                                            "source_format": "linux-lsmod",
                                        })));
                                    }
                                }
                            }
                        }
                        m += 64;
                    }
                }
                // Linux kernel module (.ko) .modinfo carving ("vermagic=<kver>" + nearby "name=<mod>")
                if mod_count < MAX_MODULES
                    && !saw_pe
                    && let Some(rel) = find_bytes(&slice[i..i + 4096], b"vermagic=")
                {
                    let abs = i + rel;
                    let vtail = &slice[abs + 9..slice.len().min(abs + 128)];
                    if let Some(nul) = vtail.iter().position(|&b| b == 0)
                        && (8..=110).contains(&nul)
                        && vtail[0].is_ascii_digit()
                        && vtail[..nul].iter().all(|&b| (0x20..0x7e).contains(&b))
                    {
                        let vermagic = String::from_utf8_lossy(&vtail[..nul]).trim().to_owned();
                        let win_s = abs.saturating_sub(256);
                        let win_e = slice.len().min(abs + 256);
                        let win = &slice[win_s..win_e];
                        if let Some(npos) = find_bytes(win, b"name=") {
                            let ntail = &win[npos + 5..win.len().min(npos + 64)];
                            if let Some(nnul) = ntail.iter().position(|&b| b == 0)
                                && (2..=48).contains(&nnul)
                                && ntail[0].is_ascii_alphanumeric()
                                && ntail[..nnul].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                            {
                                let kmod = String::from_utf8_lossy(&ntail[..nnul]).into_owned();
                                let file_off = window_base + abs as u64;
                                if seen.insert((format!("kmod:{}", kmod.to_ascii_lowercase()), 0)) {
                                    mod_count += 1;
                                    out.push(("memory.module", json!({
                                        "module_name": kmod,
                                        "base": format!("{file_off:#x}"),
                                        "size": 0,
                                        "path": vermagic,
                                        "offset": format!("{file_off:#x}"),
                                        "source_format": "linux-modinfo",
                                    })));
                                }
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
                        for (artifact_type, attributes) in items {
                            send(json!({
                                "type": "artifact",
                                "input_id": input_id,
                                "artifact": {
                                    "type": artifact_type,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carves_macos_macho_uuid_codesig_and_linux_lsmod() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unix_mods.raw");
        let mut img = vec![0u8; 0x6000];

        // Page 1 (0x1000): macOS arm64 MH_DYLIB with LC_ID_DYLIB + LC_UUID + LC_CODE_SIGNATURE
        let p1 = 0x1000usize;
        img[p1..p1 + 4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        img[p1 + 4..p1 + 8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        img[p1 + 12..p1 + 16].copy_from_slice(&6u32.to_le_bytes()); // MH_DYLIB
        img[p1 + 16..p1 + 20].copy_from_slice(&3u32.to_le_bytes()); // ncmds=3
        img[p1 + 20..p1 + 24].copy_from_slice(&(64u32 + 24 + 16).to_le_bytes());
        let c1 = p1 + 32;
        img[c1..c1 + 4].copy_from_slice(&0x0du32.to_le_bytes()); // LC_ID_DYLIB
        img[c1 + 4..c1 + 8].copy_from_slice(&64u32.to_le_bytes());
        img[c1 + 8..c1 + 12].copy_from_slice(&24u32.to_le_bytes());
        let dylib = b"/usr/lib/libSystem.B.dylib\0";
        img[c1 + 24..c1 + 24 + dylib.len()].copy_from_slice(dylib);
        let c2 = c1 + 64;
        img[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes()); // LC_UUID
        img[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
        img[c2 + 8..c2 + 24].copy_from_slice(&[
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ]);
        let c3 = c2 + 24;
        img[c3..c3 + 4].copy_from_slice(&0x1du32.to_le_bytes()); // LC_CODE_SIGNATURE
        img[c3 + 4..c3 + 8].copy_from_slice(&16u32.to_le_bytes());

        // Page 2 (0x2000): Linux struct module (`linux-lsmod`) at 64-byte alignment
        let p2 = 0x2000usize;
        img[p2 + 8..p2 + 16].copy_from_slice(&0xffff_ffff_c042_0008u64.to_le_bytes());
        img[p2 + 16..p2 + 24].copy_from_slice(&0xffff_ffff_9f20_1008u64.to_le_bytes());
        img[p2 + 24..p2 + 33].copy_from_slice(b"vboxguest");

        std::fs::write(&path, &img).unwrap();
        let arts = scan_modules(&path, &AtomicBool::new(false)).unwrap();
        let sys = arts
            .iter()
            .find(|(_, v)| v["module_name"] == "libSystem.B.dylib")
            .expect("expected carved macOS dylib");
        assert_eq!(sys.1["uuid"], "01234567-89ab-cdef-fedc-ba9876543210");
        assert_eq!(sys.1["code_signed"], true);
        assert_eq!(sys.1["architecture"], "arm64");
        assert!(arts.iter().any(|(_, v)| {
            v["module_name"] == "vboxguest" && v["source_format"] == "linux-lsmod"
        }));
    }

    #[test]
    fn carves_elf_full_so_path_and_big_endian_macho_with_linked_dylibs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("elf_and_be_macho.raw");
        let mut img = vec![0u8; 0x5000];

        // Page 1 (0x1000): ELF64 shared library with full path /usr/lib/x86_64-linux-gnu/libssl.so.3
        let p1 = 0x1000usize;
        img[p1..p1 + 4].copy_from_slice(b"\x7fELF");
        img[p1 + 4] = 2; // 64-bit
        img[p1 + 5] = 1; // LE
        img[p1 + 16..p1 + 18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        img[p1 + 18..p1 + 20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        let so_path = b"/usr/lib/x86_64-linux-gnu/libssl.so.3\0";
        img[p1 + 0x100..p1 + 0x100 + so_path.len()].copy_from_slice(so_path);

        // Page 2 (0x2000): Big-endian 64-bit Mach-O (0xcffaedfe -> bytes fe ed fa cf) MH_EXECUTE with LC_LOAD_DYLIB
        let p2 = 0x2000usize;
        img[p2..p2 + 4].copy_from_slice(b"\xfe\xed\xfa\xcf");
        img[p2 + 4..p2 + 8].copy_from_slice(&0x0100_0007u32.to_be_bytes()); // x86_64
        img[p2 + 12..p2 + 16].copy_from_slice(&2u32.to_be_bytes()); // MH_EXECUTE
        img[p2 + 16..p2 + 20].copy_from_slice(&1u32.to_be_bytes()); // ncmds = 1
        img[p2 + 20..p2 + 24].copy_from_slice(&64u32.to_be_bytes()); // sizeofcmds = 64
        let c1 = p2 + 32;
        img[c1..c1 + 4].copy_from_slice(&0x0cu32.to_be_bytes()); // LC_LOAD_DYLIB
        img[c1 + 4..c1 + 8].copy_from_slice(&64u32.to_be_bytes());
        img[c1 + 8..c1 + 12].copy_from_slice(&24u32.to_be_bytes());
        let dylib = b"/usr/lib/libobjc.A.dylib\0";
        img[c1 + 24..c1 + 24 + dylib.len()].copy_from_slice(dylib);

        std::fs::write(&path, &img).unwrap();
        let arts = scan_modules(&path, &AtomicBool::new(false)).unwrap();
        let elf_mod = arts
            .iter()
            .find(|(_, v)| v["module_name"] == "libssl.so.3")
            .expect("expected carved ELF libssl.so.3");
        assert_eq!(elf_mod.1["path"], "/usr/lib/x86_64-linux-gnu/libssl.so.3");
        let be_macho = arts
            .iter()
            .find(|(_, v)| v["source_format"] == "macho-exec")
            .expect("expected carved big-endian Mach-O executable");
        assert_eq!(be_macho.1["linked_dylibs"][0], "/usr/lib/libobjc.A.dylib");
    }

    #[test]
    fn parses_pagedu64_triage_bsod_drivers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("triage.dmp");
        let mut img = vec![0u8; 0x4000];
        img[0..8].copy_from_slice(b"PAGEDU64");
        img[0x30..0x34].copy_from_slice(&0x8664u32.to_le_bytes()); // x86_64
        img[0xf98..0xf9c].copy_from_slice(&4u32.to_le_bytes()); // DumpType = 4 (Triage)

        // DUMP_TRIAGE_HEADER64 at 0x2000
        let th = 0x2000usize;
        img[th + 0x30..th + 0x34].copy_from_slice(&0x2100u32.to_le_bytes()); // DriverListOffset
        img[th + 0x34..th + 0x38].copy_from_slice(&1u32.to_le_bytes()); // DriverCount = 1
        img[th + 0x38..th + 0x3c].copy_from_slice(&0x2200u32.to_le_bytes()); // StringPoolOffset
        img[th + 0x3c..th + 0x40].copy_from_slice(&0x100u32.to_le_bytes()); // StringPoolSize

        // DUMP_DRIVER64 entry at 0x2100 (144 bytes)
        let drv = 0x2100usize;
        img[drv..drv + 4].copy_from_slice(&0x2200u32.to_le_bytes()); // DriverNameOffset
        img[drv + 0x38..drv + 0x40].copy_from_slice(&0xffff_f800_1000_0000u64.to_le_bytes()); // Base
        img[drv + 0x48..drv + 0x4c].copy_from_slice(&0x120000u32.to_le_bytes()); // Size
        img[drv + 0x88..drv + 0x8c].copy_from_slice(&0x6500_0000u32.to_le_bytes()); // Timestamp

        // Char-count-prefixed UTF-16LE driver path at 0x2200
        let name_u16: Vec<u16> = "\\SystemRoot\\system32\\ntoskrnl.exe".encode_utf16().collect();
        img[0x2200..0x2204].copy_from_slice(&(name_u16.len() as u32).to_le_bytes());
        for (i, &w) in name_u16.iter().enumerate() {
            img[0x2204 + i * 2..0x2206 + i * 2].copy_from_slice(&w.to_le_bytes());
        }

        std::fs::write(&path, &img).unwrap();
        let arts = scan_modules(&path, &AtomicBool::new(false)).unwrap();
        let nt = arts
            .iter()
            .find(|(_, v)| v["module_name"] == "ntoskrnl.exe")
            .expect("expected ntoskrnl.exe from PAGEDU64 triage dump");
        assert_eq!(nt.1["source_format"], "windows-triage-driver");
        assert_eq!(nt.1["base"], "0xfffff80010000000");
        assert_eq!(nt.1["size"], 0x120000);
    }
}
