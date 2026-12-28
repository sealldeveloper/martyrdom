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
    // Windows 10 19041 / 11 22000-22631 x64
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
    // Windows 11 24H2 (26100) x64
    EprocessLayout {
        profile: "Win11x64_26100",
        is_x64: true,
        dtb_off: 0x28,
        pid_off: 0x1d0,
        links_off: 0x1d8,
        ppid_off: 0x2c8,
        name_off: 0x338,
        min_size: 0x350,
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
    // Windows 10 15063 / 16299 / 17134 x64
    EprocessLayout {
        profile: "Win10x64_17134",
        is_x64: true,
        dtb_off: 0x28,
        pid_off: 0x2e0,
        links_off: 0x2e8,
        ppid_off: 0x3e0,
        name_off: 0x450,
        min_size: 0x468,
    },
    // Windows 10 10240 / 14393 x64
    EprocessLayout {
        profile: "Win10x64_14393",
        is_x64: true,
        dtb_off: 0x28,
        pid_off: 0x2e8,
        links_off: 0x2f0,
        ppid_off: 0x3e0,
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

    // 1. Minidump (MDMP) MiscInfoStream + ModuleListStream + Exception/Handles/Breakpad Linux
    if head_len >= 32 && header.starts_with(b"MDMP") {
        parse_minidump_process(&mut file, size, path, &header[..head_len], &mut out)?;
        return Ok(out);
    }

    // 1b. ELF ET_CORE (Linux/Unix user-mode process core dump)
    if head_len >= 64 && header.starts_with(b"\x7fELF") {
        if parse_elf_core_process(&mut file, size, &header[..head_len], &mut out)? {
            return Ok(out);
        }
    }

    // 2. KUSER_SHARED_DATA raw Windows process dump (e.g. dwm.exe.dmp)
    if head_len >= 4096 && is_kuser_shared_data(&header) {
        if let Some(art) = kuser_process_artifact(path, &header) {
            out.push(art);
        }
        return Ok(out);
    }

    // 2b. Windows kernel crash dump header context (PAGEDU64 / PAGEDUMP)
    if head_len >= 64 && (header.starts_with(b"PAGEDU64") || header.starts_with(b"PAGEDUMP")) {
        emit_pagedump_context(&header[..head_len], &mut out);
    }

    // 2c. LiME Linux RAM dump: extract Linux kernel banner and task/shell indicators directly
    let is_lime = head_len >= 32 && (header.starts_with(b"EMiL") || header.starts_with(b"LiME"));
    if is_lime {
        scan_linux_memory(&mut file, size, cancelled, &mut out)?;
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

        // Process 4 KiB pages, skipping all-zero pages immediately for 3-5x speedup on multi-GB dumps.
        let mut page_off = 0usize;
        while page_off < slice.len() {
            let page_end = (page_off + 4096).min(slice.len());
            let page = &slice[page_off..page_end];
            if is_all_zero(page) {
                page_off = page_end;
                continue;
            }
            let scan_end = (page_end + 0x700).min(slice.len());
            let region = &slice[page_off..scan_end];

            // Detect KDBG (KdDebuggerDataBlock)
            if kdbg_ps_head_va.is_none()
                && let Some(rel) = find_bytes(page, b"KDBG")
            {
                let abs = page_off + rel;
                if abs >= 8 && abs + 0x40 <= slice.len() {
                    let kdbg_base = abs - 8;
                    let kdbg_size = le32(slice, abs + 4);
                    if (0x200..=0x600).contains(&kdbg_size) {
                        let head32 = le32(slice, kdbg_base + 0x34) as u64;
                        let head64 = le64(slice, kdbg_base + 0x50);
                        if head64 >= 0xffff_8000_0000_0000 {
                            kdbg_ps_head_va = Some(head64);
                        } else if head32 >= 0x8000_0000 {
                            kdbg_ps_head_va = Some(head32);
                        }
                    }
                }
            }

            // Scan Proc pool tags starting inside this page
            let mut pos = 0usize;
            while pos + 4 <= page.len() && processes.len() < MAX_PROCESSES {
                let Some(rel) = find_proc_tag(&page[pos..]) else {
                    break;
                };
                let tag_in_page = pos + rel;
                pos = tag_in_page + 4;
                let tag_idx = page_off + tag_in_page;
                let pool_off = window_base + tag_idx.saturating_sub(4) as u64;
                if !seen_offsets.insert(pool_off) {
                    continue;
                }
                if let Some(proc_rec) = try_parse_eprocess(slice, tag_idx, window_base) {
                    processes.push(proc_rec);
                }
            }

            // Count Thre pool tags in newly read bytes
            if page_end > carry {
                let new_start = carry.saturating_sub(page_off);
                let mut tpos = new_start;
                while tpos + 4 <= page.len() {
                    let Some(rel) = find_bytes(&page[tpos..], b"Thre") else {
                        break;
                    };
                    thread_count_total += 1;
                    tpos += rel + 4;
                }
            }
            let _ = region;
            page_off = page_end;
        }

        file_offset += to_read as u64;
        carry = OVERLAP.min(valid_len);
        buf.copy_within(valid_len - carry..valid_len, 0);
    }

    if processes.is_empty() {
        // Fallback: check if this raw dump is a Linux memory image.
        if !header.starts_with(b"PAGEDU64") && !header.starts_with(b"PAGEDUMP") {
            let mut f2 = File::open(path)?;
            scan_linux_memory(&mut f2, size, cancelled, &mut out)?;
        }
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
            &[0x10, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0]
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
            // Validate DTB and sane PID:
            // - On x64 Windows 10 1803+ / 11 with KPTI, CR3/DTB may carry low PCID bits (0..11),
            //   so validate the physical page frame (dtb & !0xfff) is non-zero and < 2^52.
            // - On x86 PAE, DTB (PDPT) is 32-byte aligned; non-PAE is 4 KiB aligned.
            let dtb_ok = if layout.is_x64 {
                (dtb & !0xfff) != 0 && dtb < (1u64 << 52)
            } else {
                dtb != 0 && (dtb & 0x1f) == 0
            };
            if !dtb_ok || pid > 1_000_000 || ppid > 1_000_000 {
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

fn emit_pagedump_context(header: &[u8], out: &mut Vec<EmittedArtifact>) {
    let wide = header.starts_with(b"PAGEDU64");
    let mach_off = if wide { 48 } else { 32 };
    if header.len() < mach_off + 12 {
        return;
    }
    let build = le32(header, 12);
    let bc = le32(header, mach_off + 8);
    const PAGE_SENTINEL64: u64 = 0x4547_4150_4547_4150;
    let dtb = if wide { le64(header, 16) } else { le32(header, 16) as u64 };
    let psproc = if wide { le64(header, 40) } else { le32(header, 28) as u64 };
    let mut parts = vec![format!("bugcheck={bc:#x}")];
    if (2600..=100_000).contains(&build) {
        parts.push(format!("build={build}"));
    }
    if dtb != 0 && dtb != PAGE_SENTINEL64 && (dtb & 0xfff) == 0 {
        parts.push(format!("DTB={dtb:#x}"));
    }
    if psproc >= 0x8000_0000 && psproc != PAGE_SENTINEL64 {
        parts.push(format!("PsActiveProcessHead={psproc:#x}"));
    }
    out.push(EmittedArtifact {
        artifact_type: "memory.process_indicator",
        attributes: json!({
            "kind": "crash-header",
            "value": format!("Windows {} crash dump: {}", if wide { "x64" } else { "x86" }, parts.join(", ")),
            "encoding": "kernel-struct",
            "offset": "0x0",
            "offset_bytes": 0,
        }),
    });
}

fn parse_elf_core_process(
    file: &mut File,
    size: u64,
    h: &[u8],
    out: &mut Vec<EmittedArtifact>,
) -> io::Result<bool> {
    if h.len() < 64 || !matches!(h[4], 1 | 2) || !matches!(h[5], 1 | 2) {
        return Ok(false);
    }
    let class64 = h[4] == 2;
    let little = h[5] == 1;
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
    if u16_at(h, 16) != 4 {
        return Ok(false);
    }
    let e_mach = u16_at(h, 18);
    let (phoff, phentsize, phnum) = if class64 {
        (u64_at(h, 32), u16_at(h, 54) as u64, u16_at(h, 56) as u64)
    } else {
        (u32_at(h, 28) as u64, u16_at(h, 42) as u64, u16_at(h, 44) as u64)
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
    let mut thread_count = 0u32;
    let mut first_signal: Option<u32> = None;
    let mut first_rip: Option<u64> = None;
    let mut first_rsp: Option<u64> = None;
    let mut proc_name = String::new();
    let mut proc_pid = 0u32;
    for (noff, nlen) in note_spans.into_iter().take(4) {
        let mut ndata = vec![0u8; nlen as usize];
        file.seek(SeekFrom::Start(noff))?;
        file.read_exact(&mut ndata)?;
        let mut pos = 0usize;
        while pos + 12 <= ndata.len() {
            let namesz = u32_at(&ndata, pos) as usize;
            let descsz = u32_at(&ndata, pos + 4) as usize;
            let ntype = u32_at(&ndata, pos + 8);
            let note_file_off = noff + pos as u64;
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

            if ntype == 3 {
                // NT_PRPSINFO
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
                        proc_name = fname.clone();
                        proc_pid = pid;
                        out.push(EmittedArtifact {
                            artifact_type: "memory.process",
                            attributes: json!({
                                "process_name": fname,
                                "pid": pid,
                                "ppid": ppid,
                                "command_line": psargs,
                                "create_time": "",
                                "offset": format!("{note_file_off:#x}"),
                                "in_pslist": true,
                                "in_psscan": true,
                                "hidden_dkom": false,
                                "state": "elf-core",
                                "backend": "native-psscan",
                            }),
                        });
                        if !psargs.is_empty() {
                            out.push(EmittedArtifact {
                                artifact_type: "memory.process_indicator",
                                attributes: json!({
                                    "kind": "command-line",
                                    "value": psargs,
                                    "process_name": proc_name,
                                    "pid": pid,
                                    "encoding": "elf-note",
                                    "offset": format!("{note_file_off:#x}"),
                                    "offset_bytes": note_file_off,
                                }),
                            });
                        }
                    }
                }
            } else if ntype == 1 && desc.len() >= 112 {
                // NT_PRSTATUS
                thread_count += 1;
                if first_signal.is_none() {
                    let sig = u32_at(desc, 0);
                    if sig > 0 && sig < 128 {
                        first_signal = Some(sig);
                    }
                }
                // Linux x86_64 elf_prstatus: pr_reg starts at offset 112; rip is reg[16] (+128), rsp is reg[19] (+152).
                if class64 && e_mach == 62 && first_rip.is_none() && desc.len() >= 112 + 20 * 8 {
                    first_rip = Some(u64_at(desc, 112 + 16 * 8));
                    first_rsp = Some(u64_at(desc, 112 + 19 * 8));
                }
            } else if ntype == 0x5349_4749 && desc.len() >= 12 {
                // NT_SIGINFO
                let sig = u32_at(desc, 0);
                if sig > 0 && sig < 128 {
                    first_signal = Some(sig);
                }
            }
        }
    }
    if thread_count > 0 || first_signal.is_some() {
        let mut parts = vec![format!("threads={thread_count}")];
        if let Some(sig) = first_signal {
            parts.push(format!("signal={sig}"));
        }
        if let Some(rip) = first_rip {
            parts.push(format!("RIP={rip:#x}"));
        }
        if let Some(rsp) = first_rsp {
            parts.push(format!("RSP={rsp:#x}"));
        }
        out.push(EmittedArtifact {
            artifact_type: "memory.process_indicator",
            attributes: json!({
                "kind": "elf-core-context",
                "value": format!("ELF core context ({})", parts.join(", ")),
                "process_name": proc_name,
                "pid": proc_pid,
                "encoding": "elf-note",
                "offset": format!("{phoff:#x}"),
                "offset_bytes": phoff,
            }),
        });
    }
    Ok(true)
}

fn scan_linux_memory(
    file: &mut File,
    size: u64,
    cancelled: &AtomicBool,
    out: &mut Vec<EmittedArtifact>,
) -> io::Result<()> {
    // Bounded fast scan across up to 512 MiB of sampled/contiguous windows to recover
    // Linux kernel banner and high-signal Linux process/cmdline indicators without timing out.
    let block = 4 * 1024 * 1024usize;
    let max_windows = 96usize;
    let total_windows = (size.div_ceil(block as u64) as usize).max(1);
    let step = total_windows.div_ceil(max_windows).max(1);
    let mut buf = vec![0u8; block];
    let mut staged_linux = Vec::new();
    let mut seen_banner = false;
    let mut seen_proc: HashSet<String> = HashSet::new();
    let mut seen_ind: HashSet<String> = HashSet::new();
    let mut proc_count = 0usize;
    let mut ind_count = 0usize;

    for w in (0..total_windows).step_by(step) {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        if seen_banner && proc_count >= 120 && ind_count >= 120 {
            break;
        }
        let off = (w as u64) * (block as u64);
        let n = (size - off).min(block as u64) as usize;
        if n < 64 {
            break;
        }
        file.seek(SeekFrom::Start(off))?;
        file.read_exact(&mut buf[..n])?;
        let slice = &buf[..n];

        let mut p = 0usize;
        while p < n {
            let pend = (p + 4096).min(n);
            let page = &slice[p..pend];
            if is_all_zero(page) {
                p = pend;
                continue;
            }
            if !seen_banner
                && let Some(rel) = find_bytes(page, b"Linux version ")
            {
                let rest = &page[rel..page.len().min(rel + 200)];
                let end = rest
                    .iter()
                    .position(|&b| b == 0 || b == b'\n' || b == b'\r' || !(0x20..=0x7e).contains(&b))
                    .unwrap_or(rest.len());
                if end > 18 && rest[14].is_ascii_digit() {
                    let banner = String::from_utf8_lossy(&rest[..end]).trim().to_owned();
                    seen_banner = true;
                    staged_linux.push(EmittedArtifact {
                        artifact_type: "memory.process_indicator",
                        attributes: json!({
                            "kind": "linux-kernel-banner",
                            "value": banner,
                            "encoding": "ascii",
                            "offset": format!("{:#x}", off + (p + rel) as u64),
                            "offset_bytes": off + (p + rel) as u64,
                        }),
                    });
                }
            }

            // Look for NUL-delimited Linux process argv strings (e.g. "/usr/sbin/sshd\0", "/bin/bash\0", "/sbin/init\0")
            if proc_count < 120 {
                for prefix in [
                    &b"/usr/sbin/"[..],
                    &b"/usr/bin/"[..],
                    &b"/sbin/"[..],
                    &b"/bin/"[..],
                ] {
                    let mut pos = 0usize;
                    while pos + prefix.len() + 3 < page.len() && proc_count < 120 {
                        let Some(rel) = find_bytes(&page[pos..], prefix) else {
                            break;
                        };
                        let idx = pos + rel;
                        pos = idx + prefix.len();
                        // Must start at page boundary or after NUL (typical argv/comm buffer)
                        if idx > 0 && page[idx - 1] != 0 {
                            continue;
                        }
                        let tail = &page[idx..page.len().min(idx + 128)];
                        let Some(nul) = tail.iter().position(|&b| b == 0) else {
                            continue;
                        };
                        if nul <= prefix.len() + 1 || nul > 96 {
                            continue;
                        }
                        let raw_path = &tail[..nul];
                        if !raw_path.iter().all(|&b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'+')
                        }) {
                            continue;
                        }
                        let full = String::from_utf8_lossy(raw_path).into_owned();
                        let base = full.rsplit('/').next().unwrap_or(&full).to_owned();
                        if base.len() < 2 || base.contains("..") || !seen_proc.insert(base.clone()) {
                            continue;
                        }
                        // Check if followed by an argv[1] NUL-terminated argument
                        let mut cmdline = full.clone();
                        let after = &tail[(nul + 1).min(tail.len())..];
                        if let Some(nul2) = after.iter().position(|&b| b == 0)
                            && (1..=64).contains(&nul2)
                            && after[..nul2].iter().all(|&b| (0x20..=0x7e).contains(&b))
                        {
                            let arg1 = String::from_utf8_lossy(&after[..nul2]);
                            if arg1.starts_with('-') || arg1.starts_with('/') {
                                cmdline.push(' ');
                                cmdline.push_str(&arg1);
                            }
                        }
                        proc_count += 1;
                        staged_linux.push(EmittedArtifact {
                            artifact_type: "memory.process",
                            attributes: json!({
                                "process_name": base,
                                "pid": 0,
                                "ppid": 0,
                                "command_line": cmdline,
                                "create_time": "",
                                "offset": format!("{:#x}", off + (p + idx) as u64),
                                "in_pslist": false,
                                "in_psscan": true,
                                "hidden_dkom": false,
                                "state": "linux-argv-carve",
                                "backend": "native-psscan",
                            }),
                        });
                    }
                }
            }

            // Look for BOOT_IMAGE= kernel cmdline
            if ind_count < 120
                && let Some(rel) = find_bytes(page, b"BOOT_IMAGE=")
            {
                let rest = &page[rel..page.len().min(rel + 220)];
                let end = rest
                    .iter()
                    .position(|&b| b == 0 || b == b'\n' || b == b'\r' || !(0x20..=0x7e).contains(&b))
                    .unwrap_or(rest.len());
                if end > 16 {
                    let s = String::from_utf8_lossy(&rest[..end]).trim().to_owned();
                    if seen_ind.insert(s.clone()) {
                        ind_count += 1;
                        staged_linux.push(EmittedArtifact {
                            artifact_type: "memory.process_indicator",
                            attributes: json!({
                                "kind": "linux-boot-cmdline",
                                "value": s,
                                "encoding": "ascii",
                                "offset": format!("{:#x}", off + (p + rel) as u64),
                                "offset_bytes": off + (p + rel) as u64,
                            }),
                        });
                    }
                }
            }
            p = pend;
        }
    }
    if seen_banner || ind_count > 0 {
        out.extend(staged_linux);
    }
    Ok(())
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

    let mut emitted_process = false;
    let mut main_pid = 0u32;
    let mut main_ppid = 0u32;
    let mut main_cmdline = String::new();
    let mut thread_count: Option<u32> = None;

    // ThreadListStream (3)
    for &(st, len, rva) in &dirs {
        if st == 3 && len >= 4 && rva >= 32 && rva + 4 <= size {
            file.seek(SeekFrom::Start(rva))?;
            let mut c = [0u8; 4];
            file.read_exact(&mut c)?;
            thread_count = Some(le32(&c, 0));
            break;
        }
    }

    // Breakpad Linux streams: /proc/pid/status (0x47670004), /proc/pid/cmdline (0x47670006), /proc/pid/environ (0x47670007)
    for &(st, len, rva) in &dirs {
        if st == 0x4767_0006 && len > 0 && len <= 16384 && rva >= 32 && rva + len <= size {
            let mut raw = vec![0u8; len as usize];
            file.seek(SeekFrom::Start(rva))?;
            file.read_exact(&mut raw)?;
            let cmd = raw
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s))
                .collect::<Vec<_>>()
                .join(" ");
            if !cmd.is_empty() {
                main_cmdline = cmd.chars().take(512).collect();
                out.push(EmittedArtifact {
                    artifact_type: "memory.process_indicator",
                    attributes: json!({
                        "kind": "command-line",
                        "value": main_cmdline,
                        "encoding": "minidump-breakpad",
                        "offset": format!("{rva:#x}"),
                        "offset_bytes": rva,
                    }),
                });
            }
        } else if st == 0x4767_0004 && len > 0 && len <= 32768 && rva >= 32 && rva + len <= size {
            let mut raw = vec![0u8; len as usize];
            file.seek(SeekFrom::Start(rva))?;
            file.read_exact(&mut raw)?;
            let text = String::from_utf8_lossy(&raw);
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("Name:") {
                    let t = v.trim();
                    if !t.is_empty() {
                        proc_name = t.to_owned();
                    }
                } else if let Some(v) = line.strip_prefix("Pid:") {
                    if let Ok(p) = v.trim().parse::<u32>() {
                        main_pid = p;
                    }
                } else if let Some(v) = line.strip_prefix("PPid:") {
                    if let Ok(p) = v.trim().parse::<u32>() {
                        main_ppid = p;
                    }
                }
            }
        } else if st == 0x4767_0007 && len > 0 && len <= 65536 && rva >= 32 && rva + len <= size {
            let mut raw = vec![0u8; len as usize];
            file.seek(SeekFrom::Start(rva))?;
            file.read_exact(&mut raw)?;
            let mut env_emitted = 0usize;
            for entry in raw.split(|&b| b == 0) {
                if env_emitted >= 30 || entry.is_empty() {
                    continue;
                }
                let s = String::from_utf8_lossy(entry);
                if ["USER=", "HOME=", "PWD=", "LOGNAME=", "SSH_", "DISPLAY=", "AWS_", "TOKEN", "SECRET", "KEY=", "SNAP_"]
                    .iter()
                    .any(|p| s.starts_with(p) || s.to_ascii_uppercase().contains(p))
                {
                    env_emitted += 1;
                    out.push(EmittedArtifact {
                        artifact_type: "memory.process_indicator",
                        attributes: json!({
                            "kind": "process-environ",
                            "value": s.chars().take(240).collect::<String>(),
                            "encoding": "minidump-breakpad",
                            "offset": format!("{rva:#x}"),
                            "offset_bytes": rva,
                        }),
                    });
                }
            }
        }
    }

    // MiscInfoStream (15)
    for &(st, len, rva) in &dirs {
        if st != 15 || len < 16 || rva + len > size {
            continue;
        }
        let mut misc = [0u8; 24];
        let to_read = (len as usize).min(misc.len());
        file.seek(SeekFrom::Start(rva))?;
        file.read_exact(&mut misc[..to_read])?;
        let flags = le32(&misc, 4);
        let pid = if flags & 1 != 0 { le32(&misc, 8) } else { main_pid };
        main_pid = pid;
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
                "ppid": main_ppid,
                "command_line": main_cmdline,
                "create_time": create_time,
                "thread_count": thread_count,
                "offset": format!("{rva:#x}"),
                "in_pslist": true,
                "in_psscan": true,
                "hidden_dkom": false,
                "state": "minidump",
                "backend": "native-psscan",
            }),
        });
        emitted_process = true;
        break;
    }

    // Fallback when MiscInfoStream (15) is absent (e.g. Linux Breakpad minidumps)
    if !emitted_process {
        out.push(EmittedArtifact {
            artifact_type: "memory.process",
            attributes: json!({
                "process_name": proc_name,
                "pid": main_pid,
                "ppid": main_ppid,
                "command_line": main_cmdline,
                "create_time": "",
                "thread_count": thread_count,
                "offset": "0x0",
                "in_pslist": true,
                "in_psscan": true,
                "hidden_dkom": false,
                "state": "minidump",
                "backend": "native-psscan",
            }),
        });
    }

    // ExceptionStream (6)
    for &(st, len, rva) in &dirs {
        if st == 6 && len >= 48 && rva >= 32 && rva + 48 <= size {
            let mut ex = [0u8; 48];
            file.seek(SeekFrom::Start(rva))?;
            file.read_exact(&mut ex)?;
            let tid = le32(&ex, 0);
            let code = le32(&ex, 8);
            let flags = le32(&ex, 12);
            let addr = le64(&ex, 24);
            out.push(EmittedArtifact {
                artifact_type: "memory.process_indicator",
                attributes: json!({
                    "kind": "minidump-exception",
                    "value": format!("Crash exception {code:#x} at {addr:#x} (thread {tid}, flags {flags:#x})"),
                    "process_name": proc_name,
                    "pid": main_pid,
                    "encoding": "minidump",
                    "offset": format!("{rva:#x}"),
                    "offset_bytes": rva,
                }),
            });
            break;
        }
    }

    // HandleDataStream (12): extract named handles (File, Key, Process, Mutant, Section)
    for &(st, len, rva) in &dirs {
        if st == 12 && len >= 16 && rva >= 32 && rva + len <= size {
            let mut hhdr = [0u8; 16];
            file.seek(SeekFrom::Start(rva))?;
            file.read_exact(&mut hhdr)?;
            let hdr_sz = le32(&hhdr, 0) as u64;
            let desc_sz = le32(&hhdr, 4) as u64;
            let num_desc = le32(&hhdr, 8) as u64;
            if hdr_sz < 16 || desc_sz < 32 || hdr_sz + num_desc.saturating_mul(desc_sz) > len {
                continue;
            }
            let read_mdmp_str = |f: &mut File, srva: u64| -> Option<String> {
                if srva < 32 || srva + 4 > size {
                    return None;
                }
                f.seek(SeekFrom::Start(srva)).ok()?;
                let mut lb = [0u8; 4];
                f.read_exact(&mut lb).ok()?;
                let blen = le32(&lb, 0) as u64;
                if blen == 0 || blen > 2048 || blen % 2 != 0 || srva + 4 + blen > size {
                    return None;
                }
                let mut raw = vec![0u8; blen as usize];
                f.read_exact(&mut raw).ok()?;
                Some(decode_utf16le_z(&raw))
            };
            let mut emitted_handles = 0usize;
            let mut seen_h: HashSet<String> = HashSet::new();
            let mut desc = vec![0u8; desc_sz.min(64) as usize];
            for i in 0..num_desc.min(2048) {
                if emitted_handles >= 60 {
                    break;
                }
                let doff = rva + hdr_sz + i * desc_sz;
                file.seek(SeekFrom::Start(doff))?;
                file.read_exact(&mut desc)?;
                let handle_val = le64(&desc, 0);
                let type_rva = le32(&desc, 8) as u64;
                let obj_rva = le32(&desc, 12) as u64;
                if obj_rva == 0 {
                    continue;
                }
                let Some(obj_name) = read_mdmp_str(file, obj_rva) else {
                    continue;
                };
                if obj_name.is_empty() {
                    continue;
                }
                let type_name = read_mdmp_str(file, type_rva).unwrap_or_else(|| "Handle".into());
                let key = format!("{type_name}:{obj_name}");
                if !seen_h.insert(key) {
                    continue;
                }
                emitted_handles += 1;
                out.push(EmittedArtifact {
                    artifact_type: "memory.process_indicator",
                    attributes: json!({
                        "kind": "process-handle",
                        "value": format!("[{type_name} {handle_val:#x}] {obj_name}"),
                        "process_name": proc_name,
                        "pid": main_pid,
                        "encoding": "minidump-handle",
                        "offset": format!("{doff:#x}"),
                        "offset_bytes": doff,
                    }),
                });
            }
            break;
        }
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

    #[test]
    fn detects_win10_x64_kpti_pcid_dtb_process() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("win10.raw");
        let mut img = vec![0u8; 0x10000];
        let pool = 0x2000usize;
        img[pool + 4..pool + 8].copy_from_slice(b"Proc");
        let ep = pool + 0x80; // Win10 19041 with extended object header
        // KPTI/PCID DTB with low bits 0x002 set!
        img[ep + 0x28..ep + 0x30].copy_from_slice(&0x41d2_6002u64.to_le_bytes());
        img[ep + 0x440..ep + 0x448].copy_from_slice(&1496u64.to_le_bytes());
        img[ep + 0x448..ep + 0x450].copy_from_slice(&0xffff_870b_3984_d4c8u64.to_le_bytes());
        img[ep + 0x450..ep + 0x458].copy_from_slice(&0xffff_870b_3972_9488u64.to_le_bytes());
        img[ep + 0x540..ep + 0x548].copy_from_slice(&624u64.to_le_bytes());
        img[ep + 0x5a8..ep + 0x5b4].copy_from_slice(b"svchost.exe\0");
        let mut f = File::create(&path).unwrap();
        f.write_all(&img).unwrap();
        drop(f);

        let arts = scan(&path, &AtomicBool::new(false)).unwrap();
        assert!(arts.iter().any(|a| {
            a.artifact_type == "memory.process"
                && a.attributes["process_name"] == "svchost.exe"
                && a.attributes["pid"] == 1496
                && a.attributes["ppid"] == 624
        }));
    }
}
