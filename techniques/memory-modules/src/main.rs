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

    // Minidump ModuleListStream (stream 4)
    let mut hdr = [0u8; 32];
    if size >= 32 {
        file.read_exact(&mut hdr)?;
        if hdr.starts_with(b"MDMP") {
            let count = le32(&hdr, 8) as u64;
            let directory = le32(&hdr, 12) as u64;
            if directory >= 32 && directory + count * 12 <= size {
                file.seek(SeekFrom::Start(directory))?;
                for _ in 0..count.min(128) {
                    let mut entry = [0u8; 12];
                    file.read_exact(&mut entry)?;
                    let st = le32(&entry, 0);
                    let len = le32(&entry, 4) as u64;
                    let rva = le32(&entry, 8) as u64;
                    if st != 4 || len < 4 || rva + len > size {
                        continue;
                    }
                    let saved = file.stream_position()?;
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
                    file.seek(SeekFrom::Start(saved))?;
                }
            }
        }
    }

    // Page-aligned PE scan
    let mut reader = File::open(path)?;
    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    let mut file_offset = 0u64;
    let mut carry = 0usize;
    while file_offset < size && out.len() < MAX_MODULES {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let to_read = ((size - file_offset) as usize).min(CHUNK_SIZE);
        reader.seek(SeekFrom::Start(file_offset))?;
        reader.read_exact(&mut buf[carry..carry + to_read])?;
        let valid_len = carry + to_read;
        let window_base = file_offset - carry as u64;
        let slice = &buf[..valid_len];

        let start_idx = file_offset.saturating_sub(window_base) as usize;
        let mut i = (start_idx + 4095) & !4095;
        while i + 4096 <= slice.len() && out.len() < MAX_MODULES {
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
            }
            i += 4096;
        }
        file_offset += to_read as u64;
        carry = OVERLAP.min(valid_len);
        buf.copy_within(valid_len - carry..valid_len, 0);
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
