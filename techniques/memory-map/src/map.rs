use memflow::mem::MemoryMap;
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{self, ErrorKind, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const PAGE: u64 = 4096;
const MAX_SAMPLES: u64 = 1024;

const ALLOWED_EXTS: &[&str] = &[
    "raw", "mem", "bin", "dmp", "mdmp", "dump", "lime", "core", "elf", "macho", "mach-o", "vmem",
    "vmsn", "vmss", "sav", "vmcore", "aff4",
];

fn open_dump(path: &Path) -> io::Result<File> {
    let ext = path.extension().and_then(|s| s.to_str());
    let allowed = match ext {
        None => true, // Allow extensionless memory dumps (e.g. vmcore, ramdump)
        Some(e) => ALLOWED_EXTS.iter().any(|ok| e.eq_ignore_ascii_case(ok)),
    };
    if !allowed || !path.symlink_metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: don't follow a substituted link.
        options.custom_flags(0x00200000);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

#[derive(Clone, Debug)]
struct Segment {
    address: u64,
    length: u64,
    file_offset: u64,
}

fn parse_structured_layout(mut file: &File, size: u64) -> (&'static str, Vec<Segment>) {
    let mut hdr = [0u8; 64];
    let n = size.min(64) as usize;
    if file.seek(SeekFrom::Start(0)).is_err() || file.read_exact(&mut hdr[..n]).is_err() {
        return ("flat-file", Vec::new());
    }
    if n >= 32 && (hdr.starts_with(b"EMiL") || hdr.starts_with(b"LiME")) {
        let little = hdr.starts_with(b"EMiL");
        let magic = if little { b"EMiL" } else { b"LiME" };
        let mut off = 0u64;
        let mut segs = Vec::new();
        let mut h = [0u8; 32];
        while off + 32 <= size && segs.len() < 256 {
            if file.seek(SeekFrom::Start(off)).is_err()
                || file.read_exact(&mut h).is_err()
                || &h[0..4] != magic
            {
                break;
            }
            let saddr = if little {
                u64::from_le_bytes(h[8..16].try_into().unwrap())
            } else {
                u64::from_be_bytes(h[8..16].try_into().unwrap())
            };
            let eaddr = if little {
                u64::from_le_bytes(h[16..24].try_into().unwrap())
            } else {
                u64::from_be_bytes(h[16..24].try_into().unwrap())
            };
            let Some(rlen) = eaddr.checked_sub(saddr).and_then(|d| d.checked_add(1)) else {
                break;
            };
            if rlen == 0 || off.saturating_add(32).saturating_add(rlen) > size {
                break;
            }
            segs.push(Segment {
                address: saddr,
                length: rlen,
                file_offset: off + 32,
            });
            off = off + 32 + rlen;
        }
        if !segs.is_empty() {
            return ("lime", segs);
        }
    } else if n >= 64 && hdr.starts_with(b"\x7fELF") && matches!(hdr[4], 1 | 2) && matches!(hdr[5], 1 | 2) {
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
        let (phoff, phentsize, phnum) = if class64 {
            (u64_at(&hdr, 32), u16_at(&hdr, 54) as u64, u16_at(&hdr, 56) as u64)
        } else {
            (u32_at(&hdr, 28) as u64, u16_at(&hdr, 42) as u64, u16_at(&hdr, 44) as u64)
        };
        let min_ent = if class64 { 56 } else { 32 };
        if phoff > 0 && phentsize >= min_ent && phnum > 0 && phnum < 4096 {
            let mut segs = Vec::new();
            let mut elf_layout = "elf-core";
            let mut ph = vec![0u8; phentsize as usize];
            for i in 0..phnum {
                let Some(pos) = phoff.checked_add(i * phentsize) else { break };
                if pos + phentsize > size
                    || file.seek(SeekFrom::Start(pos)).is_err()
                    || file.read_exact(&mut ph).is_err()
                {
                    break;
                }
                let p_type = u32_at(&ph, 0);
                if p_type == 1 {
                    let (poff, pvaddr, ppaddr, pfilesz) = if class64 {
                        (u64_at(&ph, 8), u64_at(&ph, 16), u64_at(&ph, 24), u64_at(&ph, 32))
                    } else {
                        (
                            u32_at(&ph, 4) as u64,
                            u32_at(&ph, 8) as u64,
                            u32_at(&ph, 12) as u64,
                            u32_at(&ph, 16) as u64,
                        )
                    };
                    if pfilesz > 0 && poff.saturating_add(pfilesz) <= size {
                        segs.push(Segment {
                            address: if pvaddr != 0 { pvaddr } else { ppaddr },
                            length: pfilesz,
                            file_offset: poff,
                        });
                    }
                } else if p_type == 4 && elf_layout == "elf-core" {
                    let (noff, nsz) = if class64 {
                        (u64_at(&ph, 8), u64_at(&ph, 32))
                    } else {
                        (u32_at(&ph, 4) as u64, u32_at(&ph, 16) as u64)
                    };
                    if nsz > 0 && nsz <= 65536 && noff.saturating_add(nsz) <= size {
                        let mut nb = vec![0u8; (nsz as usize).min(4096)];
                        if file.seek(SeekFrom::Start(noff)).is_ok() && file.read_exact(&mut nb).is_ok() {
                            if nb.windows(6).any(|w| w == b"VBCORE") || nb.windows(5).any(|w| w == b"VBCPU") {
                                elf_layout = "virtualbox-core";
                            } else if nb.windows(5).any(|w| w == b"QEMU\0") {
                                elf_layout = "qemu-core";
                            }
                        }
                    }
                }
            }
            if !segs.is_empty() {
                return (elf_layout, segs);
            }
        }
    } else if n >= 32 && hdr.starts_with(b"MDMP") {
        let count = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as u64;
        let dir = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as u64;
        if dir >= 32 && dir + count * 12 <= size && file.seek(SeekFrom::Start(dir)).is_ok() {
            let mut dirs = Vec::new();
            for _ in 0..count.min(128) {
                let mut e = [0u8; 12];
                if file.read_exact(&mut e).is_err() {
                    break;
                }
                dirs.push((
                    u32::from_le_bytes(e[0..4].try_into().unwrap()),
                    u32::from_le_bytes(e[4..8].try_into().unwrap()) as u64,
                    u32::from_le_bytes(e[8..12].try_into().unwrap()) as u64,
                ));
            }
            // Stream 9: Memory64ListStream (header: u64 NumberOfMemoryRanges, u64 BaseRva, then {u64 Start, u64 Size})
            for &(st, len, rva) in &dirs {
                if st == 9 && len >= 16 && rva + len <= size && file.seek(SeekFrom::Start(rva)).is_ok() {
                    let mut mhdr = [0u8; 16];
                    if file.read_exact(&mut mhdr).is_ok() {
                        let num = u64::from_le_bytes(mhdr[0..8].try_into().unwrap()).min(4096);
                        let mut cur_rva = u64::from_le_bytes(mhdr[8..16].try_into().unwrap());
                        let mut segs = Vec::new();
                        for _ in 0..num {
                            let mut desc = [0u8; 16];
                            if file.read_exact(&mut desc).is_err() {
                                break;
                            }
                            let start = u64::from_le_bytes(desc[0..8].try_into().unwrap());
                            let sz = u64::from_le_bytes(desc[8..16].try_into().unwrap());
                            if sz > 0 && cur_rva.saturating_add(sz) <= size {
                                segs.push(Segment {
                                    address: start,
                                    length: sz,
                                    file_offset: cur_rva,
                                });
                            }
                            cur_rva = cur_rva.saturating_add(sz);
                        }
                        if !segs.is_empty() {
                            return ("minidump-mem64", segs);
                        }
                    }
                }
            }
            // Stream 5: MemoryListStream (u32 NumberOfMemoryRanges, then {u64 Start, u32 DataSize, u32 Rva})
            for &(st, len, rva) in &dirs {
                if st == 5 && len >= 4 && rva + len <= size && file.seek(SeekFrom::Start(rva)).is_ok() {
                    let mut cnt = [0u8; 4];
                    if file.read_exact(&mut cnt).is_ok() {
                        let num = (u32::from_le_bytes(cnt) as u64).min(4096);
                        let mut segs = Vec::new();
                        for _ in 0..num {
                            let mut desc = [0u8; 16];
                            if file.read_exact(&mut desc).is_err() {
                                break;
                            }
                            let start = u64::from_le_bytes(desc[0..8].try_into().unwrap());
                            let sz = u32::from_le_bytes(desc[8..12].try_into().unwrap()) as u64;
                            let data_rva = u32::from_le_bytes(desc[12..16].try_into().unwrap()) as u64;
                            if sz > 0 && data_rva.saturating_add(sz) <= size {
                                segs.push(Segment {
                                    address: start,
                                    length: sz,
                                    file_offset: data_rva,
                                });
                            }
                        }
                        if !segs.is_empty() {
                            return ("minidump-memlist", segs);
                        }
                    }
                }
            }
        }
    } else if n >= 32
        && matches!(
            u32::from_le_bytes(hdr[0..4].try_into().unwrap()),
            0xfeed_facf | 0xfeed_face | 0xcffa_edfe | 0xcefa_edfe
        )
    {
        let raw_magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        let (is_64, little) = match raw_magic {
            0xfeed_facf => (true, true),
            0xfeed_face => (false, true),
            0xcffa_edfe => (true, false),
            _ => (false, false),
        };
        let u32_at = |b: &[u8], o: usize| {
            let q: [u8; 4] = b[o..o + 4].try_into().unwrap();
            if little { u32::from_le_bytes(q) } else { u32::from_be_bytes(q) }
        };
        let u64_at = |b: &[u8], o: usize| {
            let q: [u8; 8] = b[o..o + 8].try_into().unwrap();
            if little { u64::from_le_bytes(q) } else { u64::from_be_bytes(q) }
        };
        let ncmds = u32_at(&hdr, 16) as usize;
        let sizeofcmds = u32_at(&hdr, 20) as u64;
        let hdr_sz: u64 = if is_64 { 32 } else { 28 };
        if ncmds > 0 && sizeofcmds > 0 && sizeofcmds <= 4 * 1024 * 1024 && hdr_sz + sizeofcmds <= size {
            let mut cmds = vec![0u8; sizeofcmds as usize];
            if file.seek(SeekFrom::Start(hdr_sz)).is_ok() && file.read_exact(&mut cmds).is_ok() {
                let mut pos = 0usize;
                let mut segs = Vec::new();
                for _ in 0..ncmds.min(4096) {
                    if pos + 8 > cmds.len() {
                        break;
                    }
                    let cmd = u32_at(&cmds, pos);
                    let cmdsize = u32_at(&cmds, pos + 4) as usize;
                    if cmdsize < 8 || pos + cmdsize > cmds.len() {
                        break;
                    }
                    if cmd == 0x19 && cmdsize >= 72 {
                        let vmaddr = u64_at(&cmds, pos + 24);
                        let fileoff = u64_at(&cmds, pos + 40);
                        let filesize = u64_at(&cmds, pos + 48);
                        if filesize > 0 && fileoff.saturating_add(filesize) <= size {
                            segs.push(Segment {
                                address: vmaddr,
                                length: filesize,
                                file_offset: fileoff,
                            });
                        }
                    } else if cmd == 0x01 && cmdsize >= 56 {
                        let vmaddr = u32_at(&cmds, pos + 24) as u64;
                        let fileoff = u32_at(&cmds, pos + 32) as u64;
                        let filesize = u32_at(&cmds, pos + 36) as u64;
                        if filesize > 0 && fileoff.saturating_add(filesize) <= size {
                            segs.push(Segment {
                                address: vmaddr,
                                length: filesize,
                                file_offset: fileoff,
                            });
                        }
                    }
                    pos += cmdsize;
                }
                if !segs.is_empty() {
                    return ("macho-core", segs);
                }
            }
        }
    } else if n >= 8 && (hdr.starts_with(b"PAGEDU64") || hdr.starts_with(b"PAGEDUMP")) {
        return ("windows-crash", Vec::new());
    }
    ("flat-file", Vec::new())
}

pub fn inspect(path: &Path, expected: Option<u64>, cancelled: &AtomicBool) -> io::Result<Value> {
    let file = open_dump(path)?;
    let before = file.metadata()?;
    let size = before.len();
    if size == 0 || expected.is_some_and(|n| n != size) {
        return Err(ErrorKind::InvalidData.into());
    }
    let (layout, segments) = parse_structured_layout(&file, size);
    let map = sample(&file, size, cancelled)?;
    let after = file.metadata()?;
    if size != after.len() || before.modified()? != after.modified()? {
        return Err(ErrorKind::InvalidData.into());
    }
    let zero = map.bytes().filter(|&v| v == b'0').count();
    let mut out = json!({
        "backend": "memflow", "layout": layout, "size_bytes": size,
        "page_size": PAGE, "total_pages": size.div_ceil(PAGE), "sampled_pages": map.len(),
        "zero_pages": zero, "nonzero_pages": map.len() - zero, "sample_map": map
    });
    if !segments.is_empty() {
        let mapped_bytes: u64 = segments.iter().map(|s| s.length).sum();
        out["segment_count"] = json!(segments.len());
        out["mapped_bytes"] = json!(mapped_bytes);
        out["segments"] = json!(
            segments
                .iter()
                .take(32)
                .map(|s| json!({
                    "address": format!("{:#x}", s.address),
                    "length": s.length,
                    "file_offset": format!("{:#x}", s.file_offset),
                }))
                .collect::<Vec<_>>()
        );
    }
    Ok(out)
}

fn sample(mut file: &File, size: u64, cancelled: &AtomicBool) -> io::Result<String> {
    let mut physical = MemoryMap::new();
    physical.push_remap(0.into(), size, 0.into());
    let pages = size.div_ceil(PAGE);
    let count = pages.min(MAX_SAMPLES);
    let mut map = String::with_capacity(count as usize);
    let mut buf = [0u8; PAGE as usize];
    for i in 0..count {
        if cancelled.load(Ordering::Relaxed) {
            return Err(ErrorKind::Interrupted.into());
        }
        // Both endpoints included. The page count is at most 2^52, i < 2^10.
        let offset = (i * (pages - 1) / (count - 1).max(1)) * PAGE;
        let length = (size - offset).min(PAGE);
        let mut unmapped = |_| false;
        let mut spans = physical.map(offset.into(), length, Some(&mut unmapped));
        let span = spans.next().ok_or(ErrorKind::InvalidData)?;
        if span.2 != length || spans.next().is_some() {
            return Err(ErrorKind::InvalidData.into());
        }
        let (address, _) = span.0;
        let page = &mut buf[..length as usize];
        file.seek(SeekFrom::Start(address.to_umem()))?;
        file.read_exact(page)?;
        map.push(if page.iter().all(|&byte| byte == 0) {
            '0'
        } else {
            '1'
        });
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_reads_and_cancellation_never_return_a_map() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(PAGE + 1).unwrap();
        let run = AtomicBool::new(false);
        assert_eq!(
            sample(&file, PAGE * 2, &run).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        assert_eq!(
            sample(&file, PAGE, &AtomicBool::new(true))
                .unwrap_err()
                .kind(),
            ErrorKind::Interrupted
        );
    }
}
