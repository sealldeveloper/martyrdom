use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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
const MAX_IMAGES: usize = 500;
const MAX_FRAMEBUFFERS: usize = 64;
const MAX_CARVED_IMAGE_BYTES: u64 = 32 * 1024 * 1024;
const FB_BLOCK: usize = 64 * 1024;
const FB_MIN_BYTES: u64 = 256 * 1024;
const FB_MERGE_GAP: u64 = 256 * 1024;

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

struct CarvedImage {
    format: &'static str,
    offset: u64,
    size: u64,
    width: u32,
    height: u32,
    sha256: String,
}

struct FramebufferCandidate {
    start: u64,
    end: u64,
    opaque_sum: u64,
    block_count: u64,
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
fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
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

fn hash_range(file: &mut File, start: u64, len: u64) -> io::Result<String> {
    file.seek(SeekFrom::Start(start))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut rem = len;
    while rem > 0 {
        let n = (rem as usize).min(buf.len());
        file.read_exact(&mut buf[..n])?;
        hasher.update(&buf[..n]);
        rem -= n as u64;
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn carve_png(file: &mut File, start: u64, total_size: u64) -> io::Result<Option<(u64, String)>> {
    let mut pos = start + 8;
    let limit = (start + MAX_CARVED_IMAGE_BYTES).min(total_size);
    let mut chunks = 0u32;
    let mut hdr = [0u8; 8];
    while pos + 12 <= limit && chunks < 4096 {
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut hdr)?;
        let chunk_len = be32(&hdr, 0) as u64;
        let kind = &hdr[4..8];
        if !kind.iter().all(|&b| b.is_ascii_alphabetic()) || chunk_len > MAX_CARVED_IMAGE_BYTES {
            return Ok(None);
        }
        let next = pos + 12 + chunk_len;
        if next > limit {
            return Ok(None);
        }
        if kind == b"IEND" && chunk_len == 0 {
            let total_len = next - start;
            let sha = hash_range(file, start, total_len)?;
            return Ok(Some((total_len, sha)));
        }
        pos = next;
        chunks += 1;
    }
    Ok(None)
}

fn carve_jpeg(file: &mut File, start: u64, total_size: u64) -> io::Result<Option<(u32, u32, u64, String)>> {
    let limit = (start + 16 * 1024 * 1024).min(total_size);
    let mut pos = start + 2;
    let (mut width, mut height) = (0u32, 0u32);
    let mut hdr = [0u8; 4];
    let mut segments = 0u32;
    while pos + 4 <= limit && segments < 1024 {
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut hdr)?;
        if hdr[0] != 0xff {
            return Ok(None);
        }
        let marker = hdr[1];
        if marker == 0xd9 {
            let len = (pos + 2) - start;
            if width >= 32 && height >= 32 {
                let sha = hash_range(file, start, len)?;
                return Ok(Some((width, height, len, sha)));
            }
            return Ok(None);
        }
        if marker == 0xda {
            if width < 32 || height < 32 {
                return Ok(None);
            }
            let seg_len = be16(&hdr, 2) as u64;
            if seg_len < 2 || pos + 2 + seg_len > limit {
                return Ok(None);
            }
            let mut scan_pos = pos + 2 + seg_len;
            let mut buf = vec![0u8; 64 * 1024];
            let mut prev = 0u8;
            while scan_pos < limit {
                let n = ((limit - scan_pos) as usize).min(buf.len());
                file.seek(SeekFrom::Start(scan_pos))?;
                file.read_exact(&mut buf[..n])?;
                for (j, &b) in buf[..n].iter().enumerate() {
                    if prev == 0xff && b == 0xd9 {
                        let len = (scan_pos + j as u64 + 1) - start;
                        let sha = hash_range(file, start, len)?;
                        return Ok(Some((width, height, len, sha)));
                    }
                    prev = b;
                }
                scan_pos += n as u64;
            }
            return Ok(None);
        }
        let seg_len = be16(&hdr, 2) as u64;
        if seg_len < 2 || pos + 2 + seg_len > limit {
            return Ok(None);
        }
        if matches!(marker, 0xc0 | 0xc1 | 0xc2) && seg_len >= 7 {
            let mut sof = [0u8; 7];
            file.seek(SeekFrom::Start(pos + 4))?;
            file.read_exact(&mut sof)?;
            height = u32::from(be16(&sof, 1));
            width = u32::from(be16(&sof, 3));
            if !(32..=8192).contains(&width) || !(32..=8192).contains(&height) {
                return Ok(None);
            }
        }
        pos += 2 + seg_len;
        segments += 1;
    }
    Ok(None)
}

fn has_pixel_variance(sample: &[u8]) -> bool {
    let mut seen = [false; 256];
    let mut distinct = 0u32;
    let mut non_zero = 0u32;
    for px in sample.chunks_exact(4) {
        if px[0] != 0 || px[1] != 0 || px[2] != 0 {
            non_zero += 1;
        }
        for &ch in &px[..3] {
            if !seen[ch as usize] {
                seen[ch as usize] = true;
                distinct += 1;
            }
        }
    }
    distinct >= 12 && non_zero >= 64
}

fn refine_start(file: &mut File, start: u64, end: u64) -> io::Result<u64> {
    let probe_start = start.saturating_sub(FB_BLOCK as u64) & !4095;
    let probe_len = (end.min(start + FB_BLOCK as u64) - probe_start) as usize;
    if probe_len < 4096 {
        return Ok(start);
    }
    let mut buf = vec![0u8; probe_len];
    file.seek(SeekFrom::Start(probe_start))?;
    file.read_exact(&mut buf)?;
    for page_idx in 0..(probe_len / 4096) {
        let page = &buf[page_idx * 4096..(page_idx + 1) * 4096];
        let opaque = page.chunks_exact(4).filter(|px| px[3] == 0xff).count();
        if opaque >= 880 && has_pixel_variance(page) {
            return Ok(probe_start + (page_idx as u64) * 4096);
        }
    }
    Ok(start)
}

fn estimate_width(file: &mut File, start: u64, size: u64) -> io::Result<usize> {
    let sample_bytes = (size as usize).min(2 * 1024 * 1024);
    let mut buf = vec![0u8; sample_bytes];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut buf)?;
    let total_pixels = sample_bytes / 4;
    let candidates: &[usize] = &[1920, 1680, 1600, 1440, 1366, 1280, 1240, 1200, 1152, 1024, 960, 800, 768, 640, 620, 512];
    let mut best_w = 1280usize;
    let mut best_score = u64::MAX;
    for &w in candidates {
        let stride = w * 4;
        let max_rows = sample_bytes / stride;
        if max_rows < 16 || w > total_pixels / 16 {
            continue;
        }
        // Sample evenly across the SAME entire buffer for fair comparison across widths.
        let step_r = ((max_rows - 1) / 48).max(1);
        let step_x = (w / 48).max(1) * 4;
        let (mut sad, mut samples) = (0u64, 0u64);
        let mut r = 0usize;
        while r + 1 < max_rows {
            let r0 = r * stride;
            let r1 = (r + 1) * stride;
            let mut x = 0usize;
            while x + 3 < stride {
                sad += u64::from(buf[r0 + x].abs_diff(buf[r1 + x]))
                    + u64::from(buf[r0 + x + 1].abs_diff(buf[r1 + x + 1]))
                    + u64::from(buf[r0 + x + 2].abs_diff(buf[r1 + x + 2]));
                samples += 1;
                x += step_x;
            }
            r += step_r;
        }
        if samples > 0 {
            let score = (sad * 1000) / samples;
            if score < best_score {
                best_score = score;
                best_w = w;
            }
        }
    }
    Ok(best_w)
}

fn scan_media(path: &Path, cancelled: &AtomicBool) -> io::Result<Vec<(&'static str, Value)>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected regular file"));
    }
    let mut reader = File::open(path)?;
    let size = reader.metadata()?.len();
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut carver = File::open(path)?;
    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    let mut seen_offsets: HashSet<u64> = HashSet::new();
    let mut seen_hashes: HashSet<String> = HashSet::new();
    let mut images: Vec<CarvedImage> = Vec::new();
    let mut fb_blocks: Vec<(u64, u32)> = Vec::new();

    let mut file_offset = 0u64;
    let mut carry = 0usize;
    while file_offset < size {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let to_read = ((size - file_offset) as usize).min(CHUNK_SIZE);
        reader.seek(SeekFrom::Start(file_offset))?;
        reader.read_exact(&mut buf[carry..carry + to_read])?;
        let valid_len = carry + to_read;
        let window_base = file_offset - carry as u64;
        let slice = &buf[..valid_len];

        if images.len() < MAX_IMAGES * 2 {
            // Scan 4 KiB pages, skipping all-zero pages immediately for 3-5x speedup on multi-GB dumps.
            let mut page_off = 0usize;
            while page_off < slice.len() && images.len() < MAX_IMAGES * 2 {
                let page_end = (page_off + 4096).min(slice.len());
                let page = &slice[page_off..page_end];
                if is_all_zero(page) {
                    page_off = page_end;
                    continue;
                }
                let scan_end = (page_end + 64).min(slice.len());
                let region = &slice[page_off..scan_end];
                // PNG
                let mut pos = 0usize;
                while let Some(rel) = find_bytes(&region[pos..], b"\x89PNG\r\n\x1a\n") {
                    if cancelled.load(Ordering::Relaxed) || images.len() >= MAX_IMAGES * 2 {
                        break;
                    }
                    let idx = page_off + pos + rel;
                    let abs = window_base + idx as u64;
                    pos += rel + 8;
                    if idx + 24 > slice.len() || &slice[idx + 12..idx + 16] != b"IHDR" {
                        continue;
                    }
                    let (w, h) = (be32(slice, idx + 16), be32(slice, idx + 20));
                    if !(16..=8192).contains(&w) || !(16..=8192).contains(&h) || !seen_offsets.insert(abs) {
                        continue;
                    }
                    if let Some((len, sha)) = carve_png(&mut carver, abs, size)? && seen_hashes.insert(sha.clone()) {
                        images.push(CarvedImage { format: "png", offset: abs, size: len, width: w, height: h, sha256: sha });
                    }
                }
                // JPEG
                pos = 0;
                while let Some(rel) = find_bytes(&region[pos..], b"\xff\xd8\xff") {
                    if cancelled.load(Ordering::Relaxed) || images.len() >= MAX_IMAGES * 2 {
                        break;
                    }
                    let idx = page_off + pos + rel;
                    let abs = window_base + idx as u64;
                    pos += rel + 3;
                    if idx + 4 >= slice.len() || !matches!(slice[idx + 3], 0xe0 | 0xe1 | 0xe2 | 0xdb | 0xfe) || !seen_offsets.insert(abs) {
                        continue;
                    }
                    if let Some((w, h, len, sha)) = carve_jpeg(&mut carver, abs, size)? && seen_hashes.insert(sha.clone()) {
                        images.push(CarvedImage { format: "jpeg", offset: abs, size: len, width: w, height: h, sha256: sha });
                    }
                }
                // BMP
                pos = 0;
                while let Some(rel) = find_bytes(&region[pos..], b"BM") {
                    if cancelled.load(Ordering::Relaxed) || images.len() >= MAX_IMAGES * 2 {
                        break;
                    }
                    let idx = page_off + pos + rel;
                    let abs = window_base + idx as u64;
                    pos += rel + 2;
                    if idx + 54 > slice.len() {
                        continue;
                    }
                    let file_size = le32(slice, idx + 2) as u64;
                    let reserved = le32(slice, idx + 6);
                    let pixel_off = le32(slice, idx + 10) as u64;
                    let dib_size = le32(slice, idx + 14);
                    let w = le32(slice, idx + 18) as i32;
                    let h = (le32(slice, idx + 22) as i32).unsigned_abs();
                    let planes = le16(slice, idx + 26);
                    let bpp = le16(slice, idx + 28);
                    if reserved != 0 || !matches!(dib_size, 40 | 52 | 56 | 108 | 124) || planes != 1 || !matches!(bpp, 24 | 32)
                        || !(32..=8192).contains(&w) || !(32..=8192).contains(&h) || pixel_off < 54 || pixel_off > 4096
                        || file_size < pixel_off + 64 || file_size > MAX_CARVED_IMAGE_BYTES || abs + file_size > size
                    {
                        continue;
                    }
                    let stride = (((w as u64) * u64::from(bpp) + 31) / 32) * 4;
                    if file_size < pixel_off + stride.saturating_mul(u64::from(h)) || !seen_offsets.insert(abs) {
                        continue;
                    }
                    let sha = hash_range(&mut carver, abs, file_size)?;
                    if seen_hashes.insert(sha.clone()) {
                        images.push(CarvedImage { format: "bmp", offset: abs, size: file_size, width: w as u32, height: h, sha256: sha });
                    }
                }
                page_off = page_end;
            }
        }

        // BGRA/BGRX blocks
        let new_slice = &buf[carry..carry + to_read];
        let mut off = 0usize;
        while off + FB_BLOCK <= new_slice.len() {
            let block = &new_slice[off..off + FB_BLOCK];
            let mut opaque = 0u32;
            let mut i = 3usize;
            while i < block.len() {
                if block[i] == 0xff {
                    opaque += 1;
                }
                i += 4;
            }
            let pct = (opaque * 100) / ((FB_BLOCK / 4) as u32);
            if pct >= 90 && has_pixel_variance(&block[..4096]) {
                fb_blocks.push((file_offset + off as u64, pct));
            }
            off += FB_BLOCK;
        }

        file_offset += to_read as u64;
        carry = OVERLAP.min(valid_len);
        buf.copy_within(valid_len - carry..valid_len, 0);
    }

    let mut out = Vec::new();
    images.sort_by(|a, b| (u64::from(b.width) * u64::from(b.height)).cmp(&(u64::from(a.width) * u64::from(a.height))).then_with(|| b.size.cmp(&a.size)));
    for img in images.into_iter().take(MAX_IMAGES) {
        let area = u64::from(img.width) * u64::from(img.height);
        let hint = if area >= 200_000 { "large-image" } else if area >= 20_000 { "medium-image" } else { "icon" };
        out.push(("memory.carved_image", json!({
            "format": img.format,
            "dimensions": format!("{}x{}", img.width, img.height),
            "width": img.width,
            "height": img.height,
            "offset": format!("{:#x}", img.offset),
            "offset_bytes": img.offset,
            "size_bytes": img.size,
            "sha256": img.sha256,
            "category_hint": hint,
        })));
    }

    let mut merged: Vec<FramebufferCandidate> = Vec::new();
    for (pos, pct) in fb_blocks {
        if let Some(last) = merged.last_mut() && pos <= last.end + FB_MERGE_GAP {
            last.end = pos + FB_BLOCK as u64;
            last.opaque_sum += u64::from(pct);
            last.block_count += 1;
        } else {
            merged.push(FramebufferCandidate { start: pos, end: pos + FB_BLOCK as u64, opaque_sum: u64::from(pct), block_count: 1 });
        }
    }
    let mut surfaces: Vec<_> = merged.into_iter().filter(|s| s.end - s.start >= FB_MIN_BYTES).collect();
    surfaces.sort_by(|a, b| (b.end - b.start).cmp(&(a.end - a.start)));
    for s in surfaces.into_iter().take(MAX_FRAMEBUFFERS) {
        let refined = refine_start(&mut carver, s.start, s.end)?;
        let fb_size = s.end.saturating_sub(refined);
        if fb_size < FB_MIN_BYTES {
            continue;
        }
        let px = fb_size / 4;
        let w = estimate_width(&mut carver, refined, fb_size)?;
        let h = ((px as usize) / w.max(1)).max(1) as u32;
        out.push(("memory.framebuffer", json!({
            "pixel_format": "BGRA8888",
            "dimensions": format!("{w}x{h}"),
            "estimated_width": w,
            "estimated_height": h,
            "offset": format!("{refined:#x}"),
            "offset_bytes": refined,
            "size_bytes": fb_size,
            "pixel_count": px,
            "alpha_opaque_pct": (s.opaque_sum / s.block_count.max(1)).min(100),
        })));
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
                    scan_media(&staged_path, &cancelled)
                };
                let stopped = cancelled.load(Ordering::Relaxed);
                let mut count = 0u64;
                match result {
                    Ok(items) if !stopped => {
                        for (kind, attributes) in items {
                            send(json!({
                                "type": "artifact",
                                "input_id": input_id,
                                "artifact": {
                                    "type": kind,
                                    "category": "data",
                                    "sensitivity": "private",
                                    "attributes": attributes,
                                    "provenance": {"technique": "org.martyrdom.memory-media", "source_kind": "memory-dump"}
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
