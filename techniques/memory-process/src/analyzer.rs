use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const CHUNK_SIZE: usize = 16 * 1024 * 1024;
const OVERLAP: usize = 64 * 1024;
const MAX_MODULES: usize = 1_000;
const MAX_IMAGES: usize = 500;
const MAX_FRAMEBUFFERS: usize = 64;
const MAX_NETWORK: usize = 250;
const MAX_INDICATORS: usize = 500;
const MAX_CARVED_IMAGE_BYTES: u64 = 32 * 1024 * 1024;
const FB_BLOCK: usize = 64 * 1024;
const FB_MIN_BYTES: u64 = 256 * 1024;
const FB_MERGE_GAP: u64 = 256 * 1024;

pub struct EmittedArtifact {
    pub artifact_type: &'static str,
    pub attributes: Value,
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

pub fn analyze(path: &Path, cancelled: &AtomicBool) -> io::Result<Vec<EmittedArtifact>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular memory dump file",
        ));
    }
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular memory dump file",
        ));
    }
    let size = meta.len();
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut seen_modules: HashSet<(String, u64)> = HashSet::new();
    let mut module_count = 0usize;

    // 1. Check header for Minidump (MDMP) or KUSER_SHARED_DATA process dump.
    let mut header = [0u8; 4096];
    let head_len = (size as usize).min(header.len());
    file.read_exact(&mut header[..head_len])?;
    if head_len >= 32 && header.starts_with(b"MDMP") {
        parse_minidump(
            &mut file,
            size,
            path,
            &header[..head_len],
            &mut out,
            &mut seen_modules,
            &mut module_count,
        )?;
    } else if head_len >= 4096 && is_kuser_shared_data(&header) {
        if let Some(proc_art) = kuser_process_artifact(path, &header) {
            out.push(proc_art);
        }
    }

    // 2. Single-pass streaming scan over the dump.
    let mut reader = File::open(path)?;
    let mut carver_file = File::open(path)?;
    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    let mut seen_image_offsets: HashSet<u64> = HashSet::new();
    let mut seen_image_hashes: HashSet<String> = HashSet::new();
    let mut carved_images: Vec<CarvedImage> = Vec::new();
    let mut fb_blocks: Vec<(u64, u32)> = Vec::new();
    let mut seen_network: HashSet<String> = HashSet::new();
    let mut network_artifacts: Vec<EmittedArtifact> = Vec::new();
    let mut seen_indicators: HashSet<String> = HashSet::new();
    let mut indicator_artifacts: Vec<EmittedArtifact> = Vec::new();

    let mut file_offset: u64 = 0;
    let mut carry: usize = 0;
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

        // 2a. Page-aligned PE module scan (only over newly read portion to avoid duplicates).
        if module_count < MAX_MODULES {
            scan_pe_modules(
                slice,
                window_base,
                file_offset,
                &mut seen_modules,
                &mut module_count,
                &mut out,
            );
        }

        // 2b. Embedded PNG / JPEG / BMP image carving.
        if carved_images.len() < MAX_IMAGES * 2 {
            scan_embedded_images(
                slice,
                window_base,
                size,
                &mut carver_file,
                &mut seen_image_offsets,
                &mut seen_image_hashes,
                &mut carved_images,
                cancelled,
            )?;
        }

        // 2c. 64 KiB BGRA/BGRX framebuffer block detection on newly read bytes.
        scan_framebuffer_blocks(&buf[carry..carry + to_read], file_offset, &mut fb_blocks);

        // 2d. High-signal ASCII & UTF-16LE network and process indicators.
        if network_artifacts.len() < MAX_NETWORK || indicator_artifacts.len() < MAX_INDICATORS {
            scan_indicators(
                slice,
                window_base,
                &mut seen_network,
                &mut network_artifacts,
                &mut seen_indicators,
                &mut indicator_artifacts,
            );
        }

        file_offset += to_read as u64;
        carry = OVERLAP.min(valid_len);
        buf.copy_within(valid_len - carry..valid_len, 0);
    }

    // 3. Rank carved images (largest pixel area first) and emit top MAX_IMAGES.
    carved_images.sort_by(|a, b| {
        let area_a = u64::from(a.width) * u64::from(a.height);
        let area_b = u64::from(b.width) * u64::from(b.height);
        area_b
            .cmp(&area_a)
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| a.offset.cmp(&b.offset))
    });
    for img in carved_images.into_iter().take(MAX_IMAGES) {
        let area = u64::from(img.width) * u64::from(img.height);
        let hint = if area >= 200_000 {
            "large-image"
        } else if area >= 20_000 {
            "medium-image"
        } else {
            "icon"
        };
        out.push(EmittedArtifact {
            artifact_type: "memory.carved_image",
            attributes: json!({
                "format": img.format,
                "dimensions": format!("{}x{}", img.width, img.height),
                "width": img.width,
                "height": img.height,
                "offset": format!("{:#x}", img.offset),
                "offset_bytes": img.offset,
                "size_bytes": img.size,
                "sha256": img.sha256,
                "category_hint": hint,
            }),
        });
    }

    // 4. Coalesce BGRA/BGRX blocks into framebuffer surfaces, estimate stride, emit top MAX_FRAMEBUFFERS.
    let mut surfaces = coalesce_framebuffers(&fb_blocks);
    surfaces.sort_by(|a, b| (b.end - b.start).cmp(&(a.end - a.start)));
    for surface in surfaces.into_iter().take(MAX_FRAMEBUFFERS) {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let refined_start = refine_framebuffer_start(&mut carver_file, surface.start, surface.end)?;
        let fb_size = surface.end.saturating_sub(refined_start);
        if fb_size < FB_MIN_BYTES {
            continue;
        }
        let pixel_count = fb_size / 4;
        let est_w = estimate_framebuffer_width(&mut carver_file, refined_start, fb_size)?;
        let est_h = ((pixel_count as usize) / est_w.max(1)).max(1) as u32;
        let opaque_pct = if surface.block_count > 0 {
            (surface.opaque_sum / surface.block_count).min(100)
        } else {
            95
        };
        out.push(EmittedArtifact {
            artifact_type: "memory.framebuffer",
            attributes: json!({
                "pixel_format": "BGRA8888",
                "dimensions": format!("{}x{}", est_w, est_h),
                "estimated_width": est_w,
                "estimated_height": est_h,
                "offset": format!("{:#x}", refined_start),
                "offset_bytes": refined_start,
                "size_bytes": fb_size,
                "pixel_count": pixel_count,
                "alpha_opaque_pct": opaque_pct,
            }),
        });
    }

    out.extend(network_artifacts);
    out.extend(indicator_artifacts);
    Ok(out)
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
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}
fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

fn is_kuser_shared_data(page: &[u8]) -> bool {
    if page.len() < 4096 || le32(page, 0x04) != 0x0fa0_0000 {
        return false;
    }
    let major = le32(page, 0x26c);
    let minor = le32(page, 0x270);
    let product = le32(page, 0x264);
    if !(5..=10).contains(&major) || minor > 3 || !(1..=3).contains(&product) {
        return false;
    }
    let root = decode_utf16le_z(&page[0x30..0x30 + 128]);
    let bytes = root.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

fn kuser_process_artifact(path: &Path, page: &[u8]) -> Option<EmittedArtifact> {
    let fname = path.file_name()?.to_string_lossy();
    let proc_name = fname
        .strip_suffix(".dmp")
        .or_else(|| fname.strip_suffix(".DMP"))
        .or_else(|| fname.strip_suffix(".dump"))
        .or_else(|| fname.strip_suffix(".raw"))
        .unwrap_or(&fname)
        .to_owned();
    let major = le32(page, 0x26c);
    let minor = le32(page, 0x270);
    let build = le32(page, 0x260);
    let root = decode_utf16le_z(&page[0x30..0x30 + 260 * 2]);
    let low = le32(page, 0x14) as u64;
    let high = le32(page, 0x18) as u64;
    let filetime = (high << 32) | low;
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let create_time = if filetime > EPOCH_DIFF_100NS {
        let secs = (filetime - EPOCH_DIFF_100NS) / 10_000_000;
        if (946_684_800..=4_102_444_800).contains(&secs) {
            format!("unix:{secs}")
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    Some(EmittedArtifact {
        artifact_type: "memory.process",
        attributes: json!({
            "process_name": proc_name,
            "pid": 0,
            "ppid": 0,
            "create_time": create_time,
            "offset": "0x0",
            "source_format": "windows-process-raw",
            "system_root": root,
            "os_version": format!("{major}.{minor}.{build}"),
        }),
    })
}

fn decode_utf16le_z(bytes: &[u8]) -> String {
    let mut units = Vec::new();
    for pair in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn parse_minidump(
    file: &mut File,
    size: u64,
    path: &Path,
    header: &[u8],
    out: &mut Vec<EmittedArtifact>,
    seen_modules: &mut HashSet<(String, u64)>,
    module_count: &mut usize,
) -> io::Result<()> {
    let count = le32(header, 8) as u64;
    let directory = le32(header, 12) as u64;
    if directory < 32 || directory + count * 12 > size {
        return Ok(());
    }
    file.seek(SeekFrom::Start(directory))?;
    let mut dirs = Vec::with_capacity(count.min(128) as usize);
    for _ in 0..count.min(128) {
        let mut entry = [0u8; 12];
        file.read_exact(&mut entry)?;
        dirs.push((le32(&entry, 0), le32(&entry, 4) as u64, le32(&entry, 8) as u64));
    }
    let mut main_process_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "minidump".into());

    // Stream 4: ModuleListStream (108 bytes per MINIDUMP_MODULE)
    for &(stream_type, len, rva) in &dirs {
        if stream_type != 4 || len < 4 || rva + len > size {
            continue;
        }
        file.seek(SeekFrom::Start(rva))?;
        let mut cnt_buf = [0u8; 4];
        file.read_exact(&mut cnt_buf)?;
        let n = (le32(&cnt_buf, 0) as u64).min(MAX_MODULES as u64);
        if 4 + n * 108 > len {
            continue;
        }
        let mut mod_buf = vec![0u8; (n * 108) as usize];
        file.read_exact(&mut mod_buf)?;
        for i in 0..n as usize {
            if *module_count >= MAX_MODULES {
                break;
            }
            let rec = &mod_buf[i * 108..(i + 1) * 108];
            let base = le64(rec, 0);
            let mod_size = le32(rec, 8) as u64;
            let timestamp = le32(rec, 16);
            let name_rva = le32(rec, 20) as u64;
            let full_path = read_minidump_string(file, size, name_rva).unwrap_or_default();
            let mod_name = full_path
                .rsplit(['\\', '/'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_owned();
            if i == 0 && !mod_name.is_empty() && mod_name != "unknown" {
                main_process_name = mod_name.clone();
            }
            if seen_modules.insert((mod_name.to_ascii_lowercase(), base)) {
                *module_count += 1;
                out.push(EmittedArtifact {
                    artifact_type: "memory.module",
                    attributes: json!({
                        "module_name": mod_name,
                        "base": format!("{base:#x}"),
                        "size": mod_size,
                        "path": full_path,
                        "timestamp_unix": timestamp,
                        "source_format": "minidump",
                    }),
                });
            }
        }
    }

    // Stream 15: MiscInfoStream (ProcessId at offset 8 if flags bit 0 set)
    for &(stream_type, len, rva) in &dirs {
        if stream_type != 15 || len < 16 || rva + len > size {
            continue;
        }
        let mut misc = [0u8; 24];
        let to_read = (len as usize).min(misc.len());
        file.seek(SeekFrom::Start(rva))?;
        file.read_exact(&mut misc[..to_read])?;
        let flags = le32(&misc, 4);
        let pid = if flags & 1 != 0 { le32(&misc, 8) } else { 0 };
        let create_time = if flags & 2 != 0 && to_read >= 16 {
            format!("unix:{}", le32(&misc, 12))
        } else {
            String::new()
        };
        out.push(EmittedArtifact {
            artifact_type: "memory.process",
            attributes: json!({
                "process_name": main_process_name,
                "pid": pid,
                "ppid": 0,
                "create_time": create_time,
                "offset": format!("{rva:#x}"),
                "source_format": "minidump",
            }),
        });
        break;
    }
    Ok(())
}

fn read_minidump_string(file: &mut File, size: u64, rva: u64) -> Option<String> {
    if rva < 32 || rva + 4 > size {
        return None;
    }
    file.seek(SeekFrom::Start(rva)).ok()?;
    let mut len_buf = [0u8; 4];
    file.read_exact(&mut len_buf).ok()?;
    let byte_len = le32(&len_buf, 0) as u64;
    if byte_len == 0 || byte_len > 2048 || byte_len % 2 != 0 || rva + 4 + byte_len > size {
        return None;
    }
    let mut raw = vec![0u8; byte_len as usize];
    file.read_exact(&mut raw).ok()?;
    Some(decode_utf16le_z(&raw))
}

fn scan_pe_modules(
    slice: &[u8],
    window_base: u64,
    new_start_file_off: u64,
    seen: &mut HashSet<(String, u64)>,
    module_count: &mut usize,
    out: &mut Vec<EmittedArtifact>,
) {
    let start_idx = new_start_file_off.saturating_sub(window_base) as usize;
    let aligned_start = (start_idx + 4095) & !4095;
    let mut i = aligned_start;
    while i + 4096 <= slice.len() {
        if *module_count >= MAX_MODULES {
            break;
        }
        if slice[i] == b'M' && slice[i + 1] == b'Z' {
            let e_lfanew = le32(slice, i + 0x3c) as usize;
            if (0x40..0x400).contains(&e_lfanew)
                && i + e_lfanew + 0x98 <= slice.len()
                && &slice[i + e_lfanew..i + e_lfanew + 4] == b"PE\0\0"
            {
                let pe = i + e_lfanew;
                let machine = le16(slice, pe + 4);
                let arch = match machine {
                    0x8664 => "x86_64",
                    0x014c => "x86",
                    0xaa64 => "arm64",
                    _ => "",
                };
                if !arch.is_empty() {
                    let timestamp = le32(slice, pe + 8);
                    let magic = le16(slice, pe + 24);
                    let parsed = match magic {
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
                        && size_of_image >= 4096
                        && size_of_image <= 512 * 1024 * 1024
                    {
                        let file_off = window_base + i as u64;
                        let (mod_name, pdb_path) =
                            resolve_pe_identity(slice, i, size_of_image as usize, exp_rva);
                        let display_name = if !mod_name.is_empty() {
                            mod_name
                        } else if !pdb_path.is_empty() {
                            pdb_path
                                .rsplit(['\\', '/'])
                                .next()
                                .unwrap_or(&pdb_path)
                                .to_owned()
                        } else {
                            format!("pe_{file_off:#x}")
                        };
                        let key = (display_name.to_ascii_lowercase(), image_base);
                        if seen.insert(key) {
                            *module_count += 1;
                            out.push(EmittedArtifact {
                                artifact_type: "memory.module",
                                attributes: json!({
                                    "module_name": display_name,
                                    "base": format!("{image_base:#x}"),
                                    "size": size_of_image,
                                    "path": pdb_path,
                                    "offset": format!("{file_off:#x}"),
                                    "architecture": arch,
                                    "timestamp_unix": timestamp,
                                    "source_format": "pe-scan",
                                }),
                            });
                        }
                    }
                }
            }
        }
        i += 4096;
    }
}

fn resolve_pe_identity(
    slice: &[u8],
    pe_start: usize,
    size_of_image: usize,
    exp_rva: usize,
) -> (String, String) {
    let mut mod_name = String::new();
    // Try export directory DLL name at virtual RVA offset.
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
    // Scan up to 256 KiB ahead for CodeView RSDS PDB signature (works even when
    // paged-out pages shift RVAs in memmap dumps).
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

#[allow(clippy::too_many_arguments)]
fn scan_embedded_images(
    slice: &[u8],
    window_base: u64,
    total_size: u64,
    file: &mut File,
    seen_offsets: &mut HashSet<u64>,
    seen_hashes: &mut HashSet<String>,
    images: &mut Vec<CarvedImage>,
    cancelled: &AtomicBool,
) -> io::Result<()> {
    // 1. PNG (\x89PNG\r\n\x1a\n)
    let mut pos = 0usize;
    while let Some(rel) = find_bytes(&slice[pos..], b"\x89PNG\r\n\x1a\n") {
        if cancelled.load(Ordering::Relaxed) || images.len() >= MAX_IMAGES * 2 {
            break;
        }
        let idx = pos + rel;
        let abs = window_base + idx as u64;
        pos = idx + 8;
        if idx + 24 > slice.len() || &slice[idx + 12..idx + 16] != b"IHDR" {
            continue;
        }
        let width = be32(slice, idx + 16);
        let height = be32(slice, idx + 20);
        if !(16..=8192).contains(&width) || !(16..=8192).contains(&height) {
            continue;
        }
        if !seen_offsets.insert(abs) {
            continue;
        }
        if let Some((len, sha)) = carve_png_from_file(file, abs, total_size)?
            && seen_hashes.insert(sha.clone())
        {
            images.push(CarvedImage {
                format: "png",
                offset: abs,
                size: len,
                width,
                height,
                sha256: sha,
            });
        }
    }

    // 2. JPEG (\xff\xd8\xff\xe0 / \xe1 / \xdb)
    pos = 0;
    while let Some(rel) = find_bytes(&slice[pos..], b"\xff\xd8\xff") {
        if cancelled.load(Ordering::Relaxed) || images.len() >= MAX_IMAGES * 2 {
            break;
        }
        let idx = pos + rel;
        let abs = window_base + idx as u64;
        pos = idx + 3;
        if idx + 4 >= slice.len() || !matches!(slice[idx + 3], 0xe0 | 0xe1 | 0xe2 | 0xdb | 0xfe) {
            continue;
        }
        if !seen_offsets.insert(abs) {
            continue;
        }
        if let Some((w, h, len, sha)) = carve_jpeg_from_file(file, abs, total_size)?
            && seen_hashes.insert(sha.clone())
        {
            images.push(CarvedImage {
                format: "jpeg",
                offset: abs,
                size: len,
                width: w,
                height: h,
                sha256: sha,
            });
        }
    }

    // 3. BMP (BM + valid BITMAPINFOHEADER)
    pos = 0;
    while let Some(rel) = find_bytes(&slice[pos..], b"BM") {
        if cancelled.load(Ordering::Relaxed) || images.len() >= MAX_IMAGES * 2 {
            break;
        }
        let idx = pos + rel;
        let abs = window_base + idx as u64;
        pos = idx + 2;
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
        if reserved != 0
            || !matches!(dib_size, 40 | 52 | 56 | 108 | 124)
            || planes != 1
            || !matches!(bpp, 24 | 32)
            || !(32..=8192).contains(&w)
            || !(32..=8192).contains(&h)
            || pixel_off < 54
            || pixel_off > 4096
            || file_size < pixel_off + 64
            || file_size > MAX_CARVED_IMAGE_BYTES
            || abs + file_size > total_size
        {
            continue;
        }
        let stride = (((w as u64) * u64::from(bpp) + 31) / 32) * 4;
        if file_size < pixel_off + stride.saturating_mul(u64::from(h)) {
            continue;
        }
        if !seen_offsets.insert(abs) {
            continue;
        }
        let sha = hash_range(file, abs, file_size)?;
        if seen_hashes.insert(sha.clone()) {
            images.push(CarvedImage {
                format: "bmp",
                offset: abs,
                size: file_size,
                width: w as u32,
                height: h,
                sha256: sha,
            });
        }
    }
    Ok(())
}

fn carve_png_from_file(
    file: &mut File,
    start: u64,
    total_size: u64,
) -> io::Result<Option<(u64, String)>> {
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

fn carve_jpeg_from_file(
    file: &mut File,
    start: u64,
    total_size: u64,
) -> io::Result<Option<(u32, u32, u64, String)>> {
    let limit = (start + 16 * 1024 * 1024).min(total_size);
    let mut pos = start + 2;
    let mut width = 0u32;
    let mut height = 0u32;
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
            // SOS: scan forward in buffered chunks for EOI (\xff\xd9)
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
                        let end = scan_pos + j as u64 + 1;
                        let len = end - start;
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
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn scan_framebuffer_blocks(slice: &[u8], base_off: u64, blocks: &mut Vec<(u64, u32)>) {
    let mut off = 0usize;
    while off + FB_BLOCK <= slice.len() {
        let block = &slice[off..off + FB_BLOCK];
        let mut opaque = 0u32;
        let mut i = 3usize;
        while i < block.len() {
            if block[i] == 0xff {
                opaque += 1;
            }
            i += 4;
        }
        let total_px = (FB_BLOCK / 4) as u32;
        let pct = (opaque * 100) / total_px;
        if pct >= 90 && has_pixel_variance(&block[..4096]) {
            blocks.push((base_off + off as u64, pct));
        }
        off += FB_BLOCK;
    }
}

fn has_pixel_variance(sample: &[u8]) -> bool {
    let mut seen = [false; 256];
    let mut distinct = 0u32;
    let mut non_zero_rgb = 0u32;
    for px in sample.chunks_exact(4) {
        if px[0] != 0 || px[1] != 0 || px[2] != 0 {
            non_zero_rgb += 1;
        }
        for &ch in &px[..3] {
            if !seen[ch as usize] {
                seen[ch as usize] = true;
                distinct += 1;
            }
        }
    }
    distinct >= 12 && non_zero_rgb >= 64
}

fn coalesce_framebuffers(blocks: &[(u64, u32)]) -> Vec<FramebufferCandidate> {
    let mut merged: Vec<FramebufferCandidate> = Vec::new();
    for &(pos, pct) in blocks {
        if let Some(last) = merged.last_mut()
            && pos <= last.end + FB_MERGE_GAP
        {
            last.end = pos + FB_BLOCK as u64;
            last.opaque_sum += u64::from(pct);
            last.block_count += 1;
        } else {
            merged.push(FramebufferCandidate {
                start: pos,
                end: pos + FB_BLOCK as u64,
                opaque_sum: u64::from(pct),
                block_count: 1,
            });
        }
    }
    merged
        .into_iter()
        .filter(|s| s.end - s.start >= FB_MIN_BYTES)
        .collect()
}

fn refine_framebuffer_start(file: &mut File, start: u64, end: u64) -> io::Result<u64> {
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

fn estimate_framebuffer_width(file: &mut File, start: u64, size: u64) -> io::Result<usize> {
    let sample_bytes = (size as usize).min(2 * 1024 * 1024);
    let mut buf = vec![0u8; sample_bytes];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut buf)?;
    let total_pixels = sample_bytes / 4;
    let candidates: &[usize] = &[
        1920, 1680, 1600, 1440, 1366, 1280, 1240, 1200, 1152, 1024, 960, 800, 768, 640, 620, 512,
    ];
    let mut best_w = 1280usize;
    let mut best_score = u64::MAX;
    for &w in candidates {
        let stride = w * 4;
        let rows = (sample_bytes / stride).min(240);
        if rows < 16 || w > total_pixels / 16 {
            continue;
        }
        let mut sad = 0u64;
        let mut samples = 0u64;
        let step_x = (w / 64).max(1) * 4;
        for r in 0..(rows - 1) {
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

fn scan_indicators(
    slice: &[u8],
    window_base: u64,
    seen_network: &mut HashSet<String>,
    network_artifacts: &mut Vec<EmittedArtifact>,
    seen_indicators: &mut HashSet<String>,
    indicator_artifacts: &mut Vec<EmittedArtifact>,
) {
    // 1. ASCII strings
    let mut i = 0usize;
    while i < slice.len() {
        if network_artifacts.len() >= MAX_NETWORK && indicator_artifacts.len() >= MAX_INDICATORS {
            return;
        }
        if is_printable_ascii(slice[i]) {
            let start = i;
            while i < slice.len() && i - start < 240 && is_printable_ascii(slice[i]) {
                i += 1;
            }
            if i - start >= 8 {
                if let Ok(s) = std::str::from_utf8(&slice[start..i]) {
                    classify_string(
                        s,
                        window_base + start as u64,
                        "ascii",
                        seen_network,
                        network_artifacts,
                        seen_indicators,
                        indicator_artifacts,
                    );
                }
            }
        } else {
            i += 1;
        }
    }

    // 2. UTF-16LE strings (even-aligned printable ASCII + 0x00)
    let mut j = 0usize;
    let mut tmp = String::with_capacity(256);
    while j + 16 <= slice.len() {
        if network_artifacts.len() >= MAX_NETWORK && indicator_artifacts.len() >= MAX_INDICATORS {
            return;
        }
        if is_printable_ascii(slice[j]) && slice[j + 1] == 0 {
            let start = j;
            tmp.clear();
            while j + 1 < slice.len()
                && tmp.len() < 240
                && is_printable_ascii(slice[j])
                && slice[j + 1] == 0
            {
                tmp.push(slice[j] as char);
                j += 2;
            }
            if tmp.len() >= 8 {
                classify_string(
                    &tmp,
                    window_base + start as u64,
                    "utf16le",
                    seen_network,
                    network_artifacts,
                    seen_indicators,
                    indicator_artifacts,
                );
            }
        } else {
            j += 2;
        }
    }
}

fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn classify_string(
    raw: &str,
    offset: u64,
    encoding: &'static str,
    seen_network: &mut HashSet<String>,
    network_artifacts: &mut Vec<EmittedArtifact>,
    seen_indicators: &mut HashSet<String>,
    indicator_artifacts: &mut Vec<EmittedArtifact>,
) {
    let trimmed = raw.trim();
    if trimmed.len() < 8 {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();

    // Network / remote-desktop endpoints -> memory.network
    if network_artifacts.len() < MAX_NETWORK {
        if let Some((proto, remote)) = extract_network_endpoint(trimmed, &lower) {
            let key = format!("{proto}:{remote}");
            if seen_network.insert(key) {
                network_artifacts.push(EmittedArtifact {
                    artifact_type: "memory.network",
                    attributes: json!({
                        "protocol": proto,
                        "local_address": "",
                        "remote_address": remote,
                        "state": "memory-string",
                        "offset": format!("{offset:#x}"),
                        "encoding": encoding,
                    }),
                });
            }
            return;
        }
    }

    // Process / remote-desktop / user-path / UNC indicators -> memory.process_indicator
    if indicator_artifacts.len() >= MAX_INDICATORS {
        return;
    }
    let category = if lower.contains("termsrv/")
        || lower.contains("mstsc")
        || lower.contains("rdpclip")
        || lower.contains("full address:s:")
        || lower.contains("username:s:")
        || lower.contains("tightvnc")
        || lower.contains("realvnc")
        || lower.contains("anydesk")
        || lower.contains("teamviewer")
        || lower.contains(".rdp")
    {
        Some("remote-desktop")
    } else if (trimmed.starts_with(r"\\") && trimmed.len() > 6 && !trimmed.starts_with(r"\\?\"))
        && trimmed[2..].contains('\\')
        && !trimmed.contains("GlobalRoot")
        && !trimmed.contains("PIPE\\")
    {
        Some("unc-path")
    } else if (lower.contains(r":\users\")
        || lower.contains(r"\desktop\")
        || lower.contains(r"\documents\")
        || lower.contains(r"\downloads\"))
        && !lower.contains("public\\")
        && !lower.contains("default\\")
    {
        Some("user-path")
    } else if (lower.contains(".exe ") || lower.contains("powershell") || lower.contains("cmd.exe"))
        && trimmed.len() <= 200
    {
        Some("command-line")
    } else {
        None
    };

    if let Some(kind) = category {
        // Keep clean, deduplicated indicators.
        let clean = trimmed.chars().take(200).collect::<String>();
        let key = format!("{kind}:{}", clean.to_ascii_lowercase());
        if seen_indicators.insert(key) {
            indicator_artifacts.push(EmittedArtifact {
                artifact_type: "memory.process_indicator",
                attributes: json!({
                    "kind": kind,
                    "value": clean,
                    "encoding": encoding,
                    "offset": format!("{offset:#x}"),
                    "offset_bytes": offset,
                }),
            });
        }
    }
}

fn extract_network_endpoint(raw: &str, lower: &str) -> Option<(&'static str, String)> {
    for (prefix, proto) in [
        ("rdp://", "RDP"),
        ("vnc://", "VNC"),
        ("https://", "HTTPS"),
        ("http://", "HTTP"),
        ("termsrv/", "RDP"),
    ] {
        if let Some(pos) = lower.find(prefix) {
            let tail = &raw[pos..];
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']'))
                .unwrap_or(tail.len());
            let token = &tail[..end];
            let host_part = &token[prefix.len()..];
            if host_part.len() >= 4
                && !host_part.starts_with("schemas.microsoft.com")
                && !host_part.starts_with("www.w3.org")
                && !host_part.starts_with("crl.microsoft.com")
                && !host_part.starts_with("www.microsoft.com/pki")
                && !host_part.starts_with("ocsp.digicert.com")
                && !host_part.starts_with("ns.adobe.com")
                && !host_part.starts_with("purl.org")
            {
                return Some((proto, token.chars().take(180).collect()));
            }
        }
    }
    if let Some(pos) = lower.find("full address:s:") {
        let host = raw[pos + "full address:s:".len()..]
            .split_whitespace()
            .next()
            .unwrap_or("");
        if host.len() >= 4 {
            return Some(("RDP", host.chars().take(128).collect()));
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0usize;
    let end = haystack.len() - needle.len();
    while i <= end {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn analyzes_kuser_pe_png_framebuffer_and_indicators() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dwm.exe.dmp");
        let mut data = vec![0u8; 0x10000 + 320 * 1024];

        // 1. KUSER_SHARED_DATA at 0x0
        data[0x04..0x08].copy_from_slice(&0x0fa0_0000u32.to_le_bytes());
        let root: Vec<u16> = "C:\\Windows\0".encode_utf16().collect();
        for (idx, u) in root.iter().enumerate() {
            data[0x30 + idx * 2..0x30 + idx * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        data[0x260..0x264].copy_from_slice(&26100u32.to_le_bytes());
        data[0x264..0x268].copy_from_slice(&3u32.to_le_bytes());
        data[0x26c..0x270].copy_from_slice(&10u32.to_le_bytes());
        data[0x270..0x274].copy_from_slice(&0u32.to_le_bytes());

        // 2. Minimal PE header at 0x1000 with RSDS PDB
        let pe_off = 0x1000usize;
        data[pe_off..pe_off + 2].copy_from_slice(b"MZ");
        data[pe_off + 0x3c..pe_off + 0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = pe_off + 0x80;
        data[pe..pe + 4].copy_from_slice(b"PE\0\0");
        data[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        data[pe + 24..pe + 26].copy_from_slice(&0x20bu16.to_le_bytes());
        data[pe + 48..pe + 56].copy_from_slice(&0x7ff6_1000_0000u64.to_le_bytes());
        data[pe + 80..pe + 84].copy_from_slice(&0x24000u32.to_le_bytes());
        let rsds = pe_off + 0x300;
        data[rsds..rsds + 4].copy_from_slice(b"RSDS");
        data[rsds + 24..rsds + 32].copy_from_slice(b"dwm.pdb\0");

        // 3. Minimal valid 32x32 PNG at 0x2000
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&32u32.to_be_bytes());
        png.extend_from_slice(&32u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend_from_slice(&[0u8; 4]); // CRC placeholder
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0u8; 4]);
        data[0x2000..0x2000 + png.len()].copy_from_slice(&png);

        // 4. Remote desktop indicator at 0x3000
        let rdp = b"TERMSRV/10.10.20.30 ";
        data[0x3000..0x3000 + rdp.len()].copy_from_slice(rdp);

        // 5. Raw BGRA framebuffer (320 KiB) at 0x10000
        let fb_start = 0x10000usize;
        for px in 0..(300 * 1024 / 4) {
            let off = fb_start + px * 4;
            data[off] = (px % 251) as u8;
            data[off + 1] = ((px / 16) % 241) as u8;
            data[off + 2] = ((px / 64) % 239) as u8;
            data[off + 3] = 0xff;
        }

        let mut f = File::create(&path).unwrap();
        f.write_all(&data).unwrap();
        drop(f);

        let cancelled = AtomicBool::new(false);
        let arts = analyze(&path, &cancelled).unwrap();
        assert!(arts.iter().any(|a| a.artifact_type == "memory.process"));
        assert!(arts.iter().any(|a| {
            a.artifact_type == "memory.module" && a.attributes["module_name"] == "dwm.pdb"
        }));
        assert!(arts.iter().any(|a| {
            a.artifact_type == "memory.carved_image" && a.attributes["dimensions"] == "32x32"
        }));
        assert!(arts.iter().any(|a| a.artifact_type == "memory.framebuffer"));
        assert!(arts.iter().any(|a| {
            a.artifact_type == "memory.network" && a.attributes["protocol"] == "RDP"
        }));
    }
}
