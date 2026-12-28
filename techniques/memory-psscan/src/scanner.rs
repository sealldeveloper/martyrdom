use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const CHUNK_SIZE: usize = 16 * 1024 * 1024;
const OVERLAP: usize = 4096;
const MAX_PROCESSES: usize = 2_000;
const MAX_USER_STRINGS_PER_PROC: usize = 40;
const MAX_TOTAL_INDICATORS: usize = 600;

pub struct EmittedArtifact {
    pub artifact_type: &'static str,
    pub attributes: Value,
}

#[derive(Clone, Debug)]
struct ScannedProcess {
    name: String,
    pid: u32,
    ppid: u32,
    dtb: u64,
    offset: u64,
    flink: u64,
    blink: u64,
    profile: &'static str,
    is_x64: bool,
    self_linked: bool,
}

#[derive(Clone, Copy)]
struct EprocessLayout {
    profile: &'static str,
    is_x64: bool,
    dtb_off: usize,
    pid_off: usize,
    links_off: usize,
    ppid_off: usize,
    name_off: usize,
    min_size: usize,
}

const LAYOUTS: &[EprocessLayout] = &[
    // Windows 7 SP1 x86
    EprocessLayout {
        profile: "Win7SP1x86",
        is_x64: false,
        dtb_off: 0x18,
        pid_off: 0xb4,
        links_off: 0xb8,
        ppid_off: 0x140,
        name_off: 0x16c,
        min_size: 0x180,
    },
    // Windows XP SP3 x86
    EprocessLayout {
        profile: "WinXPSP3x86",
        is_x64: false,
        dtb_off: 0x18,
        pid_off: 0x84,
        links_off: 0x88,
        ppid_off: 0x14c,
        name_off: 0x174,
        min_size: 0x190,
    },
    // Windows 7 SP1 x64
    EprocessLayout {
        profile: "Win7SP1x64",
        is_x64: true,
        dtb_off: 0x28,
        pid_off: 0x180,
        links_off: 0x188,
        ppid_off: 0x290,
        name_off: 0x2e0,
        min_size: 0x2f8,
    },
    // Windows 10 19041 / 11 x64
    EprocessLayout {
        profile: "Win10x64_19041",
        is_x64: true,
        dtb_off: 0x28,
        pid_off: 0x440,
        links_off: 0x448,
        ppid_off: 0x540,
        name_off: 0x5a8,
        min_size: 0x5c0,
    },
    // Windows 10 17763 / 18362 x64
    EprocessLayout {
        profile: "Win10x64_18362",
        is_x64: true,
        dtb_off: 0x28,
        pid_off: 0x2e8,
        links_off: 0x2f0,
        ppid_off: 0x3e8,
        name_off: 0x450,
        min_size: 0x468,
    },
];

pub fn scan(path: &Path, cancelled: &AtomicBool) -> io::Result<Vec<EmittedArtifact>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular memory dump file",
        ));
    }
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut header = [0u8; 4096];
    let head_len = (size as usize).min(header.len());
    file.read_exact(&mut header[..head_len])?;

    // 1. Minidump (MDMP) MiscInfoStream + ModuleListStream[0]
    if head_len >= 32 && header.starts_with(b"MDMP") {
        parse_minidump_process(&mut file, size, path, &header[..head_len], &mut out)?;
        return Ok(out);
    }

    // 2. KUSER_SHARED_DATA raw Windows process dump (e.g. dwm.exe.dmp)
    if head_len >= 4096 && is_kuser_shared_data(&header) {
        if let Some(art) = kuser_process_artifact(path, &header) {
            out.push(art);
        }
        return Ok(out);
    }

    // 3. Full/trimmed kernel dump: scan for KDBG, Proc (_EPROCESS), and Thre (_ETHREAD) pool tags.
    let mut reader = File::open(path)?;
    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];
    let mut file_offset = 0u64;
    let mut carry = 0usize;
    let mut processes: Vec<ScannedProcess> = Vec::new();
    let mut seen_offsets: HashSet<u64> = HashSet::new();
    let mut thread_count_total = 0u64;
    let mut kdbg_ps_head_va: Option<u64> = None;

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

        // Detect KDBG (KdDebuggerDataBlock)
        if kdbg_ps_head_va.is_none()
            && let Some(rel) = find_bytes(slice, b"KDBG")
            && rel >= 8
            && rel + 0x40 <= slice.len()
        {
            let kdbg_base = rel - 8;
            let kdbg_size = le32(slice, rel + 4);
            if (0x200..=0x600).contains(&kdbg_size) {
                // In x86 _KDDEBUGGER_DATA64 (0x290), PsActiveProcessHead is at +0x34 (32-bit VA) or +0x50 (64-bit).
                let head32 = le32(slice, kdbg_base + 0x34) as u64;
                let head64 = le64(slice, kdbg_base + 0x50);
                if head64 >= 0xffff_8000_0000_0000 {
                    kdbg_ps_head_va = Some(head64);
                } else if head32 >= 0x8000_0000 {
                    kdbg_ps_head_va = Some(head32);
                }
            }
        }

        // Scan Proc pool tags (both 'Proc' and protected 'Pro\xe3')
        let mut pos = 0usize;
        while pos + 0x200 <= slice.len() && processes.len() < MAX_PROCESSES {
            let Some(rel) = find_proc_tag(&slice[pos..]) else {
                break;
            };
            let tag_idx = pos + rel;
            pos = tag_idx + 4;
            let pool_off = window_base + tag_idx.saturating_sub(4) as u64;
            if !seen_offsets.insert(pool_off) {
                continue;
            }
            if let Some(proc_rec) = try_parse_eprocess(slice, tag_idx, window_base) {
                processes.push(proc_rec);
            }
        }

        // Count Thre pool tags in newly read bytes
        let new_slice = &buf[carry..carry + to_read];
        let mut tpos = 0usize;
        while let Some(rel) = find_bytes(&new_slice[tpos..], b"Thre") {
            thread_count_total += 1;
            tpos += rel + 4;
        }

        file_offset += to_read as u64;
        carry = OVERLAP.min(valid_len);
        buf.copy_within(valid_len - carry..valid_len, 0);
    }

    if processes.is_empty() {
        return Ok(out);
    }

    // 4. Cross-view DKOM analysis (pslist vs psscan):
    // Build a map of ActiveProcessLinks VA -> process index usingflink/blink consistency.
    let mut linked_by_others: HashSet<usize> = HashSet::new();
    let mut flink_targets: HashSet<u64> = HashSet::new();
    let mut blink_targets: HashSet<u64> = HashSet::new();
    for p in &processes {
        if !p.self_linked {
            if p.flink != 0 {
                flink_targets.insert(p.flink);
            }
            if p.blink != 0 {
                blink_targets.insert(p.blink);
            }
        }
    }
    // Any process whose ActiveProcessLinks VA is NOT referenced by another process's
    // flink/blink OR whose flink == blink (self-linked) is DKOM-unlinked!
    for (idx, p) in processes.iter().enumerate() {
        if p.self_linked {
            continue;
        }
        // Check if this process participates in a multi-node ring with neighbors.
        let points_to_kdbg = kdbg_ps_head_va.is_some_and(|h| p.flink == h || p.blink == h);
        let neighbor_link = flink_targets.contains(&p.blink) || blink_targets.contains(&p.flink);
        if points_to_kdbg || neighbor_link || (p.flink != 0 && p.blink != 0 && p.flink != p.blink) {
            linked_by_others.insert(idx);
        }
    }
    // Refine: if we have >= 3 processes with normal kernel links, verify strict reachability
    // from PsActiveProcessHead / System (PID 4) when pointers form a chain.
    let mut in_pslist_set: HashSet<usize> = HashSet::new();
    let va_to_idx = infer_active_links_vas(&processes);
    if let Some(head_va) = kdbg_ps_head_va {
        // Walk from any node whose blink == head_va (first element after PsActiveProcessHead)
        if let Some(first_idx) = processes
            .iter()
            .enumerate()
            .find(|(_, p)| p.blink == head_va && !p.self_linked)
            .map(|(i, _)| i)
        {
            let mut cur = Some(first_idx);
            let mut steps = 0usize;
            while let Some(i) = cur {
                if !in_pslist_set.insert(i) || steps > processes.len() {
                    break;
                }
                steps += 1;
                let next_va = processes[i].flink;
                if next_va == head_va {
                    break;
                }
                cur = va_to_idx.get(&next_va).copied();
            }
        }
    }
    let have_strict_walk = in_pslist_set.len() >= 2;

    // 5. Emit memory.process artifacts + DKOM alerts + DTB private user-space indicators!
    let mut mem_file = File::open(path)?;
    let mut total_indicators = 0usize;
    let mut seen_ind: HashSet<String> = HashSet::new();

    for (idx, p) in processes.iter().enumerate() {
        let in_pslist = if have_strict_walk {
            in_pslist_set.contains(&idx)
        } else {
            !p.self_linked && linked_by_others.contains(&idx)
        };
        let hidden_dkom = !in_pslist;
        let state_note = if hidden_dkom {
            "HIDDEN (DKOM unlinked from PsActiveProcessHead)"
        } else {
            "active"
        };

        out.push(EmittedArtifact {
            artifact_type: "memory.process",
            attributes: json!({
                "process_name": p.name,
                "pid": p.pid,
                "ppid": p.ppid,
                "create_time": "",
                "offset": format!("{:#x}", p.offset),
                "dtb": format!("{:#x}", p.dtb),
                "in_pslist": in_pslist,
                "in_psscan": true,
                "hidden_dkom": hidden_dkom,
                "state": state_note,
                "profile": p.profile,
                "backend": "native-psscan",
            }),
        });

        if hidden_dkom && total_indicators < MAX_TOTAL_INDICATORS {
            total_indicators += 1;
            out.push(EmittedArtifact {
                artifact_type: "memory.process_indicator",
                attributes: json!({
                    "kind": "dkom-hidden-process",
                    "value": format!(
                        "DKOM hidden process {} (PID {}, DTB {:#x}) unlinked from PsActiveProcessHead (flink={:#x}, blink={:#x})",
                        p.name, p.pid, p.dtb, p.flink, p.blink
                    ),
                    "process_name": p.name,
                    "pid": p.pid,
                    "encoding": "kernel-struct",
                    "offset": format!("{:#x}", p.offset),
                    "offset_bytes": p.offset,
                }),
            });
        }

        // Walk per-process DTB user-mode page tables (for x86 / PAE) to recover private
        // process memory pages (prioritizing hidden/user processes).
        if !p.is_x64 && p.dtb > 0 && p.dtb + 4096 <= size && total_indicators < MAX_TOTAL_INDICATORS
        {
            let user_pages = walk_x86_user_pages(&mut mem_file, size, p.dtb)?;
            let mut proc_strings = 0usize;
            for (va, phys) in user_pages {
                if proc_strings >= MAX_USER_STRINGS_PER_PROC
                    || total_indicators >= MAX_TOTAL_INDICATORS
                {
                    break;
                }
                let mut page = [0u8; 4096];
                if mem_file.seek(SeekFrom::Start(phys)).is_err()
                    || mem_file.read_exact(&mut page).is_err()
                {
                    continue;
                }
                for (str_off, s) in extract_page_strings(&page) {
                    if proc_strings >= MAX_USER_STRINGS_PER_PROC
                        || total_indicators >= MAX_TOTAL_INDICATORS
                    {
                        break;
                    }
                    let key = format!("{}:{}", p.pid, s);
                    if !seen_ind.insert(key) {
                        continue;
                    }
                    proc_strings += 1;
                    total_indicators += 1;
                    let kind = if hidden_dkom {
                        "hidden-process-memory"
                    } else {
                        "process-user-memory"
                    };
                    out.push(EmittedArtifact {
                        artifact_type: "memory.process_indicator",
                        attributes: json!({
                            "kind": kind,
                            "value": format!("[{} PID {} @ VA {:#x}] {}", p.name, p.pid, va + str_off as u64, s),
                            "process_name": p.name,
                            "pid": p.pid,
                            "virtual_address": format!("{:#x}", va + str_off as u64),
                            "encoding": "user-page",
                            "offset": format!("{:#x}", phys + str_off as u64),
                            "offset_bytes": phys + str_off as u64,
                        }),
                    });
                }
            }
        }
    }

    if thread_count_total > 0 && total_indicators < MAX_TOTAL_INDICATORS {
        out.push(EmittedArtifact {
            artifact_type: "memory.process_indicator",
            attributes: json!({
                "kind": "thrdscan-summary",
                "value": format!(
                    "Detected {} EPROCESS pool objects ({} DKOM hidden) and {} ETHREAD pool tags",
                    processes.len(),
                    processes
                        .iter()
                        .enumerate()
                        .filter(|(i, p)| if have_strict_walk {
                            !in_pslist_set.contains(i)
                        } else {
                            p.self_linked
                        })
                        .count(),
                    thread_count_total
                ),
                "encoding": "kernel-struct",
                "offset": "0x0",
                "offset_bytes": 0,
            }),
        });
    }

    Ok(out)
}

fn infer_active_links_vas(processes: &[ScannedProcess]) -> HashMap<u64, usize> {
    let mut map = HashMap::new();
    // For processes where flink/blink are kernel VAs sharing a constant phys->VA delta
    // (or direct kernel mapping), match each process's ActiveProcessLinks VA by observing
    // that p[i].flink == p[j].links_va and p[j].blink == p[i].links_va.
    let mut deltas: HashMap<u64, usize> = HashMap::new();
    for p in processes {
        if !p.self_linked && p.flink > p.offset {
            // Find if another process offset matches (flink & 0xfff) == (other_links_off & 0xfff)
            for other in processes {
                let other_links_phys = other.offset + 8 + if other.is_x64 { 0x188 } else { 0xb8 };
                if (p.flink & 0xfff) == (other_links_phys & 0xfff) && p.flink >= other_links_phys {
                    let delta = p.flink - other_links_phys;
                    *deltas.entry(delta).or_insert(0) += 1;
                }
            }
        }
    }
    if let Some((&best_delta, &votes)) = deltas.iter().max_by_key(|(_, v)| **v)
        && votes >= 2
    {
        for (idx, p) in processes.iter().enumerate() {
            let links_phys = p.offset + 8 + if p.is_x64 { 0x188 } else { 0xb8 };
            map.insert(links_phys.wrapping_add(best_delta), idx);
        }
    }
    map
}

fn try_parse_eprocess(
    slice: &[u8],
    tag_idx: usize,
    window_base: u64,
) -> Option<ScannedProcess> {
    // Pool header starts 4 bytes before the 4-byte tag ('Proc').
    // _EPROCESS begins after pool header (8 B on x86, 16 B on x64) + optional object headers (0..0x80 B).
    let pool_start = tag_idx.checked_sub(4)?;
    for layout in LAYOUTS {
        let header_candidates: &[usize] = if layout.is_x64 {
            &[0x10, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]
        } else {
            &[0x08, 0x18, 0x20, 0x28, 0x30, 0x40]
        };
        for &ep_rel in header_candidates {
            let ep = pool_start + ep_rel;
            if ep + layout.min_size > slice.len() {
                continue;
            }
            let name_slice = &slice[ep + layout.name_off..ep + layout.name_off + 15];
            let Some(name) = valid_image_file_name(name_slice) else {
                continue;
            };
            let (dtb, pid, ppid, flink, blink) = if layout.is_x64 {
                (
                    le64(slice, ep + layout.dtb_off),
                    le64(slice, ep + layout.pid_off) as u32,
                    le64(slice, ep + layout.ppid_off) as u32,
                    le64(slice, ep + layout.links_off),
                    le64(slice, ep + layout.links_off + 8),
                )
            } else {
                (
                    le32(slice, ep + layout.dtb_off) as u64,
                    le32(slice, ep + layout.pid_off),
                    le32(slice, ep + layout.ppid_off),
                    le32(slice, ep + layout.links_off) as u64,
                    le32(slice, ep + layout.links_off + 4) as u64,
                )
            };
            // Validate DTB (page-aligned non-zero physical address) and sane PID.
            if dtb == 0 || (dtb & 0xfff) != 0 || pid > 1_000_000 || ppid > 1_000_000 {
                continue;
            }
            if pid == 0 && name != "Idle" && name != "System" {
                continue;
            }
            let kernel_links = if layout.is_x64 {
                flink >= 0xffff_8000_0000_0000 || blink >= 0xffff_8000_0000_0000
            } else {
                flink >= 0x8000_0000 || blink >= 0x8000_0000
            };
            if !kernel_links {
                continue;
            }
            let self_linked = flink != 0 && flink == blink;
            return Some(ScannedProcess {
                name,
                pid,
                ppid,
                dtb,
                offset: window_base + pool_start as u64,
                flink,
                blink,
                profile: layout.profile,
                is_x64: layout.is_x64,
                self_linked,
            });
        }
    }
    None
}

fn valid_image_file_name(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    if !(3..=15).contains(&end) {
        return None;
    }
    let bytes = &raw[..end];
    if !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
    {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let low = s.to_ascii_lowercase();
    if low == "system"
        || low == "registry"
        || low == "smss.exe"
        || low.ends_with(".exe")
        || low.ends_with(".com")
        || low.ends_with(".scr")
        || low.ends_with(".ex") // 15-char truncated ImageFileName
        || low.ends_with(".e")
    {
        Some(s.to_owned())
    } else {
        None
    }
}

/// Walks a 32-bit x86 Page Directory (non-PAE) at `dtb` for user-space PDEs
/// (`0..512`, VA `0x0000_0000..0x7FFF_FFFF`) and returns `(virtual_addr, physical_addr)`
/// for resident user-mode 4 KiB pages.
fn walk_x86_user_pages(file: &mut File, size: u64, dtb: u64) -> io::Result<Vec<(u64, u64)>> {
    let mut pd = [0u8; 4096];
    file.seek(SeekFrom::Start(dtb))?;
    file.read_exact(&mut pd)?;
    let mut result = Vec::new();
    let mut pt = [0u8; 4096];
    for pde_idx in 0..512usize {
        let pde = le32(&pd, pde_idx * 4);
        if pde & 1 == 0 {
            continue;
        }
        // 4 MiB large page
        if pde & 0x80 != 0 {
            continue;
        }
        let pt_phys = (pde & 0xffff_f000) as u64;
        if pt_phys == 0 || pt_phys + 4096 > size {
            continue;
        }
        file.seek(SeekFrom::Start(pt_phys))?;
        file.read_exact(&mut pt)?;
        for pte_idx in 0..1024usize {
            let pte = le32(&pt, pte_idx * 4);
            if pte & 1 == 0 {
                continue;
            }
            let page_phys = (pte & 0xffff_f000) as u64;
            if page_phys == 0 || page_phys + 4096 > size {
                continue;
            }
            let va = ((pde_idx as u64) << 22) | ((pte_idx as u64) << 12);
            result.push((va, page_phys));
            if result.len() >= 128 {
                return Ok(result);
            }
        }
    }
    Ok(result)
}

fn extract_page_strings(page: &[u8]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < page.len() {
        if (0x20..=0x7e).contains(&page[i]) {
            let start = i;
            while i < page.len() && i - start < 220 && (0x20..=0x7e).contains(&page[i]) {
                i += 1;
            }
            if i - start >= 6 {
                let s = String::from_utf8_lossy(&page[start..i]).trim().to_owned();
                if s.len() >= 6 && !s.bytes().all(|b| b == s.as_bytes()[0]) {
                    out.push((start, s));
                }
            }
        } else {
            i += 1;
        }
    }
    // Also check UTF-16LE strings
    let mut j = 0usize;
    let mut tmp = String::new();
    while j + 12 <= page.len() {
        if (0x20..=0x7e).contains(&page[j]) && page[j + 1] == 0 {
            let start = j;
            tmp.clear();
            while j + 1 < page.len()
                && tmp.len() < 220
                && (0x20..=0x7e).contains(&page[j])
                && page[j + 1] == 0
            {
                tmp.push(page[j] as char);
                j += 2;
            }
            let s = tmp.trim();
            if s.len() >= 6 && !s.bytes().all(|b| b == s.as_bytes()[0]) {
                out.push((start, s.to_owned()));
            }
        } else {
            j += 2;
        }
    }
    out
}

fn find_proc_tag(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 4 {
        return None;
    }
    let mut i = 0usize;
    let end = haystack.len() - 4;
    while i <= end {
        if haystack[i] == b'P'
            && haystack[i + 1] == b'r'
            && haystack[i + 2] == b'o'
            && (haystack[i + 3] == b'c' || haystack[i + 3] == 0xe3)
        {
            return Some(i);
        }
        i += 1;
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

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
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
            "in_pslist": true,
            "in_psscan": true,
            "hidden_dkom": false,
            "state": "process-dump",
            "system_root": root,
            "os_version": format!("{major}.{minor}.{build}"),
            "backend": "native-psscan",
        }),
    })
}

fn parse_minidump_process(
    file: &mut File,
    size: u64,
    path: &Path,
    header: &[u8],
    out: &mut Vec<EmittedArtifact>,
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
    let mut proc_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "minidump".into());
    for &(st, len, rva) in &dirs {
        if st == 4 && len >= 112 && rva + 112 <= size {
            file.seek(SeekFrom::Start(rva + 4 + 20))?;
            let mut nrva = [0u8; 4];
            file.read_exact(&mut nrva)?;
            let name_rva = le32(&nrva, 0) as u64;
            if name_rva >= 32 && name_rva + 4 <= size {
                file.seek(SeekFrom::Start(name_rva))?;
                let mut lb = [0u8; 4];
                file.read_exact(&mut lb)?;
                let blen = le32(&lb, 0) as u64;
                if blen > 0 && blen <= 2048 && blen % 2 == 0 && name_rva + 4 + blen <= size {
                    let mut raw = vec![0u8; blen as usize];
                    file.read_exact(&mut raw)?;
                    let full = decode_utf16le_z(&raw);
                    if let Some(base) = full.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()) {
                        proc_name = base.to_owned();
                    }
                }
            }
            break;
        }
    }
    for &(st, len, rva) in &dirs {
        if st != 15 || len < 16 || rva + len > size {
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
                "process_name": proc_name,
                "pid": pid,
                "ppid": 0,
                "create_time": create_time,
                "offset": format!("{rva:#x}"),
                "in_pslist": true,
                "in_psscan": true,
                "hidden_dkom": false,
                "state": "minidump",
                "backend": "native-psscan",
            }),
        });
        break;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn detects_dkom_hidden_process_and_walks_x86_user_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("memory.raw");
        let mut img = vec![0u8; 0x30000];

        // KDBG at 0x10000 with PsActiveProcessHead = 0x82811000
        img[0x10008..0x1000c].copy_from_slice(b"KDBG");
        img[0x1000c..0x10010].copy_from_slice(&0x290u32.to_le_bytes());
        img[0x10034..0x10038].copy_from_slice(&0x8281_1000u32.to_le_bytes());

        // Active Process 1: System (PID 4) @ 0x11000
        let p1 = 0x11000usize;
        img[p1 + 4..p1 + 8].copy_from_slice(b"Proc");
        let ep1 = p1 + 8;
        img[ep1 + 0x18..ep1 + 0x1c].copy_from_slice(&0x18000u32.to_le_bytes());
        img[ep1 + 0xb4..ep1 + 0xb8].copy_from_slice(&4u32.to_le_bytes());
        img[ep1 + 0xb8..ep1 + 0xbc].copy_from_slice(&0x8001_20c0u32.to_le_bytes());
        img[ep1 + 0xbc..ep1 + 0xc0].copy_from_slice(&0x8281_1000u32.to_le_bytes());
        img[ep1 + 0x16c..ep1 + 0x173].copy_from_slice(b"System\0");

        // Active Process 2: notepad.exe (PID 2180) @ 0x12000
        let p2 = 0x12000usize;
        img[p2 + 4..p2 + 8].copy_from_slice(b"Proc");
        let ep2 = p2 + 8;
        img[ep2 + 0x18..ep2 + 0x1c].copy_from_slice(&0x19000u32.to_le_bytes());
        img[ep2 + 0xb4..ep2 + 0xb8].copy_from_slice(&2180u32.to_le_bytes());
        img[ep2 + 0xb8..ep2 + 0xbc].copy_from_slice(&0x8281_1000u32.to_le_bytes());
        img[ep2 + 0xbc..ep2 + 0xc0].copy_from_slice(&0x8001_10c0u32.to_le_bytes());
        img[ep2 + 0x16c..ep2 + 0x178].copy_from_slice(b"notepad.exe\0");

        // Hidden DKOM Process 3: winxnet.exe (PID 1337) @ 0x13000 (self-linked!)
        let p3 = 0x13000usize;
        img[p3 + 4..p3 + 8].copy_from_slice(b"Proc");
        let ep3 = p3 + 8;
        img[ep3 + 0x18..ep3 + 0x1c].copy_from_slice(&0x20000u32.to_le_bytes()); // DTB = 0x20000
        img[ep3 + 0xb4..ep3 + 0xb8].copy_from_slice(&1337u32.to_le_bytes());
        img[ep3 + 0xb8..ep3 + 0xbc].copy_from_slice(&0x8001_30c0u32.to_le_bytes());
        img[ep3 + 0xbc..ep3 + 0xc0].copy_from_slice(&0x8001_30c0u32.to_le_bytes());
        img[ep3 + 0x16c..ep3 + 0x178].copy_from_slice(b"winxnet.exe\0");

        // Page Directory for winxnet.exe at 0x20000 -> PT at 0x21000 -> User Page at 0x22000
        img[0x20000..0x20004].copy_from_slice(&0x21003u32.to_le_bytes());
        img[0x21004..0x21008].copy_from_slice(&0x22003u32.to_le_bytes());
        let secret_msg = b"HIDDEN_AGENT_C2_BEACON";
        img[0x22000..0x22000 + secret_msg.len()].copy_from_slice(secret_msg);

        let mut f = File::create(&path).unwrap();
        f.write_all(&img).unwrap();
        drop(f);

        let arts = scan(&path, &AtomicBool::new(false)).unwrap();
        let hidden = arts.iter().find(|a| {
            a.artifact_type == "memory.process"
                && a.attributes["process_name"] == "winxnet.exe"
                && a.attributes["hidden_dkom"] == true
                && a.attributes["in_pslist"] == false
        });
        assert!(hidden.is_some(), "expected winxnet.exe flagged as DKOM hidden");
        assert!(arts.iter().any(|a| {
            a.artifact_type == "memory.process_indicator"
                && a.attributes["kind"] == "hidden-process-memory"
                && a.attributes["value"]
                    .as_str()
                    .unwrap_or("")
                    .contains("HIDDEN_AGENT_C2_BEACON")
        }));
    }
}
