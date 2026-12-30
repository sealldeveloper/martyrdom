//! Pure-Rust partition and volume-system discovery (GPT, MBR/EBR, APM, and
//! partitionless superfloppy fallback) over `direct_image::DiskImageBackend`.

use std::collections::HashSet;

use crate::direct_image::DiskImageBackend;

pub(crate) const DEFAULT_SECTOR_SIZE: u64 = 512;
const MAX_EBR_LOGICAL_PARTITIONS: usize = 128;
const MAX_GPT_ENTRIES: usize = 1024;
const MAX_APM_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VolumeSystemKind {
    None,
    Dos,
    Gpt,
    MacApm,
}

impl VolumeSystemKind {
    /// TSK-compatible `tsk_vs_info.vs_type` enum code.
    pub(crate) fn tsk_vs_type(self) -> i64 {
        match self {
            Self::None => 0,
            Self::Dos => 1,    // TSK_VS_TYPE_DOS
            Self::MacApm => 2, // TSK_VS_TYPE_MAC
            Self::Gpt => 8,    // TSK_VS_TYPE_GPT
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DiscoveredPartition {
    pub slot_index: usize,
    pub start_sector: u64,
    pub length_sectors: u64,
    pub sector_size: u64,
    pub description: String,
    pub allocated: bool,
}

impl DiscoveredPartition {
    pub(crate) fn byte_offset(&self) -> Option<u64> {
        self.start_sector.checked_mul(self.sector_size)
    }

    #[allow(dead_code)]
    pub(crate) fn byte_length(&self) -> Option<u64> {
        self.length_sectors.checked_mul(self.sector_size)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct VolumeTopology {
    pub kind: VolumeSystemKind,
    pub sector_size: u64,
    pub partitions: Vec<DiscoveredPartition>,
}

/// Discovers partition topology from `backend`. Always strictly read-only.
pub(crate) fn discover_topology(backend: &DiskImageBackend) -> VolumeTopology {
    let total_len = backend.len();
    if total_len < DEFAULT_SECTOR_SIZE {
        return VolumeTopology {
            kind: VolumeSystemKind::None,
            sector_size: DEFAULT_SECTOR_SIZE,
            partitions: Vec::new(),
        };
    }

    // 1. Probe GPT (512-byte sectors first, then 4096-byte sectors).
    for sector_size in [512_u64, 4096_u64] {
        if let Some(gpt) = try_parse_gpt_at(backend, 0, total_len, sector_size) {
            return gpt;
        }
    }

    // 2. Probe MBR / DOS (primary + EBR extended chains).
    if let Some(mbr) = try_parse_mbr(backend) {
        return mbr;
    }

    // 3. Probe Apple Partition Map (APM).
    if let Some(apm) = try_parse_apm(backend) {
        return apm;
    }

    // 4. Superfloppy / partitionless whole-image fallback.
    VolumeTopology {
        kind: VolumeSystemKind::None,
        sector_size: DEFAULT_SECTOR_SIZE,
        partitions: vec![DiscoveredPartition {
            slot_index: 0,
            start_sector: 0,
            length_sectors: total_len / DEFAULT_SECTOR_SIZE,
            sector_size: DEFAULT_SECTOR_SIZE,
            description: "Whole image".into(),
            allocated: true,
        }],
    }
}

fn try_parse_gpt_at(
    backend: &DiskImageBackend,
    base_offset: u64,
    region_len: u64,
    sector_size: u64,
) -> Option<VolumeTopology> {
    let total_sectors = region_len / sector_size;
    if total_sectors < 4 {
        return None;
    }
    let base_sectors = base_offset / sector_size;

    let mut hdr = vec![0u8; sector_size as usize];
    backend
        .read_exact(base_offset.checked_add(sector_size)?, &mut hdr)
        .ok()?;
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }
    let header_size = u32::from_le_bytes(hdr[12..16].try_into().ok()?) as usize;
    if header_size < 92 || header_size > sector_size as usize {
        return None;
    }
    let part_entries_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().ok()?) as usize;
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().ok()?) as usize;
    if num_entries == 0 || entry_size < 128 || entry_size > 4096 {
        return None;
    }
    let capped_entries = num_entries.min(MAX_GPT_ENTRIES);
    let rel_table_offset = part_entries_lba.checked_mul(sector_size)?;
    let table_bytes = capped_entries.checked_mul(entry_size)?;
    if rel_table_offset.checked_add(table_bytes as u64)? > region_len {
        return None;
    }
    let table_offset = base_offset.checked_add(rel_table_offset)?;

    let mut table = vec![0u8; table_bytes];
    backend.read_exact(table_offset, &mut table).ok()?;

    let mut partitions = Vec::new();
    for idx in 0..capped_entries {
        let off = idx * entry_size;
        let entry = &table[off..off + entry_size];
        if entry[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes(entry[32..40].try_into().ok()?);
        let last_lba = u64::from_le_bytes(entry[40..48].try_into().ok()?);
        if first_lba == 0 || last_lba < first_lba || last_lba >= total_sectors {
            continue;
        }
        let length_sectors = last_lba - first_lba + 1;
        let name = decode_utf16le_nul(&entry[56..128]);
        let desc = if name.is_empty() {
            gpt_type_label(&entry[0..16]).to_owned()
        } else {
            name
        };
        partitions.push(DiscoveredPartition {
            slot_index: idx,
            start_sector: base_sectors.checked_add(first_lba)?,
            length_sectors,
            sector_size,
            description: desc,
            allocated: true,
        });
    }

    if partitions.is_empty() {
        return None;
    }
    Some(VolumeTopology {
        kind: VolumeSystemKind::Gpt,
        sector_size,
        partitions,
    })
}

fn try_parse_mbr(backend: &DiskImageBackend) -> Option<VolumeTopology> {
    let total_len = backend.len();
    let total_sectors = total_len / DEFAULT_SECTOR_SIZE;
    if total_sectors < 2 {
        return None;
    }
    let mut sector0 = [0u8; 512];
    backend.read_exact(0, &mut sector0).ok()?;
    if sector0[510] != 0x55 || sector0[511] != 0xAA {
        return None;
    }
    // Reject obvious volume boot records (VBRs) for partitionless NTFS/FAT/exFAT
    // which ALSO end with 0x55AA at bytes 510..512!
    if looks_like_filesystem_boot_sector(&sector0) {
        return None;
    }

    let mut partitions = Vec::new();
    let mut extended_entries = Vec::new();
    let mut slot = 0usize;

    for i in 0..4 {
        let base = 446 + i * 16;
        let status = sector0[base];
        // Boot indicator must be 0x00 or 0x80 for a valid MBR entry.
        if status != 0x00 && status != 0x80 {
            return None;
        }
        let ptype = sector0[base + 4];
        let start_lba = u32::from_le_bytes(sector0[base + 8..base + 12].try_into().ok()?) as u64;
        let len_lba = u32::from_le_bytes(sector0[base + 12..base + 16].try_into().ok()?) as u64;
        if ptype == 0 || len_lba == 0 {
            continue;
        }
        if start_lba == 0 || start_lba >= total_sectors {
            return None;
        }
        let clamped_len = len_lba.min(total_sectors.saturating_sub(start_lba));
        if matches!(ptype, 0x05 | 0x0F | 0x85) {
            extended_entries.push((start_lba, clamped_len));
        } else {
            partitions.push(DiscoveredPartition {
                slot_index: slot,
                start_sector: start_lba,
                length_sectors: clamped_len,
                sector_size: DEFAULT_SECTOR_SIZE,
                description: mbr_type_label(ptype).to_owned(),
                allocated: true,
            });
            slot += 1;
        }
    }

    // Walk EBR extended partition chains safely with cycle detection.
    for (ext_base_lba, _ext_len) in extended_entries {
        let mut visited = HashSet::new();
        let mut cur_ebr_lba = ext_base_lba;
        for _ in 0..MAX_EBR_LOGICAL_PARTITIONS {
            if !visited.insert(cur_ebr_lba) || cur_ebr_lba >= total_sectors {
                break;
            }
            let mut ebr = [0u8; 512];
            if backend
                .read_exact(cur_ebr_lba * DEFAULT_SECTOR_SIZE, &mut ebr)
                .is_err()
            {
                break;
            }
            if ebr[510] != 0x55 || ebr[511] != 0xAA {
                break;
            }
            // Entry 0: logical volume relative to cur_ebr_lba
            let ptype = ebr[446 + 4];
            let rel_start = u32::from_le_bytes(ebr[446 + 8..446 + 12].try_into().unwrap()) as u64;
            let len_lba = u32::from_le_bytes(ebr[446 + 12..446 + 16].try_into().unwrap()) as u64;
            if ptype != 0 && len_lba > 0 {
                if let Some(abs_start) = cur_ebr_lba.checked_add(rel_start)
                    && abs_start < total_sectors
                {
                    let clamped_len = len_lba.min(total_sectors.saturating_sub(abs_start));
                    partitions.push(DiscoveredPartition {
                        slot_index: slot,
                        start_sector: abs_start,
                        length_sectors: clamped_len,
                        sector_size: DEFAULT_SECTOR_SIZE,
                        description: mbr_type_label(ptype).to_owned(),
                        allocated: true,
                    });
                    slot += 1;
                }
            }
            // Entry 1: link to next EBR relative to ext_base_lba
            let next_type = ebr[462 + 4];
            let next_rel = u32::from_le_bytes(ebr[462 + 8..462 + 12].try_into().unwrap()) as u64;
            if next_type == 0 || next_rel == 0 {
                break;
            }
            match ext_base_lba.checked_add(next_rel) {
                Some(next_lba) => cur_ebr_lba = next_lba,
                None => break,
            }
        }
    }

    if partitions.is_empty() {
        return None;
    }

    // Check for nested GPT volume systems embedded inside MBR partitions
    // (e.g. GPT-in-MBR forensic test images and nested container partitions).
    let mut expanded = Vec::with_capacity(partitions.len());
    let mut next_slot = 0usize;
    for part in partitions {
        let nested = part
            .byte_offset()
            .zip(part.byte_length())
            .and_then(|(off, len)| try_parse_gpt_at(backend, off, len, DEFAULT_SECTOR_SIZE));
        if let Some(gpt) = nested {
            for mut sub in gpt.partitions {
                sub.slot_index = next_slot;
                next_slot += 1;
                expanded.push(sub);
            }
        } else {
            let mut p = part;
            p.slot_index = next_slot;
            next_slot += 1;
            expanded.push(p);
        }
    }

    Some(VolumeTopology {
        kind: VolumeSystemKind::Dos,
        sector_size: DEFAULT_SECTOR_SIZE,
        partitions: expanded,
    })
}

fn try_parse_apm(backend: &DiskImageBackend) -> Option<VolumeTopology> {
    let total_len = backend.len();
    if total_len < 1024 {
        return None;
    }
    let mut ddr = [0u8; 512];
    backend.read_exact(0, &mut ddr).ok()?;
    if &ddr[0..2] != b"ER" {
        return None;
    }
    let block_size = u16::from_be_bytes([ddr[2], ddr[3]]) as u64;
    if !block_size.is_power_of_two() || !(512..=4096).contains(&block_size) {
        return None;
    }
    let total_blocks = total_len / block_size;
    let mut entry = vec![0u8; block_size as usize];
    backend.read_exact(block_size, &mut entry).ok()?;
    if &entry[0..2] != b"PM" {
        return None;
    }
    let map_entries =
        (u32::from_be_bytes(entry[4..8].try_into().ok()?) as usize).min(MAX_APM_ENTRIES);
    if map_entries == 0 {
        return None;
    }
    let mut partitions = Vec::new();
    for idx in 0..map_entries {
        let off = (idx as u64 + 1).checked_mul(block_size)?;
        if off.checked_add(block_size)? > total_len {
            break;
        }
        backend.read_exact(off, &mut entry).ok()?;
        if &entry[0..2] != b"PM" {
            break;
        }
        let p_start = u32::from_be_bytes(entry[8..12].try_into().ok()?) as u64;
        let p_len = u32::from_be_bytes(entry[12..16].try_into().ok()?) as u64;
        if p_len == 0 || p_start >= total_blocks {
            continue;
        }
        let name = String::from_utf8_lossy(
            entry[16..48].split(|&b| b == 0).next().unwrap_or(&[]),
        )
        .trim()
        .to_owned();
        let ptype = String::from_utf8_lossy(
            entry[48..80].split(|&b| b == 0).next().unwrap_or(&[]),
        )
        .trim()
        .to_owned();
        let desc = if !ptype.is_empty() && !name.is_empty() {
            format!("{ptype} ({name})")
        } else if !ptype.is_empty() {
            ptype
        } else {
            "Apple Partition".into()
        };
        partitions.push(DiscoveredPartition {
            slot_index: idx,
            start_sector: p_start,
            length_sectors: p_len.min(total_blocks.saturating_sub(p_start)),
            sector_size: block_size,
            description: desc,
            allocated: true,
        });
    }
    if partitions.is_empty() {
        return None;
    }
    Some(VolumeTopology {
        kind: VolumeSystemKind::MacApm,
        sector_size: block_size,
        partitions,
    })
}

/// Returns true if sector 0 is clearly a partitionless filesystem boot sector
/// (NTFS, exFAT, FAT12/16/32) rather than an MBR partition table.
pub(crate) fn looks_like_filesystem_boot_sector(sec: &[u8; 512]) -> bool {
    if &sec[3..11] == b"NTFS    " || &sec[3..11] == b"EXFAT   " {
        return true;
    }
    // Check FAT12/16/32 BPB signature & valid bytes-per-sector + sectors-per-cluster.
    let bps = u16::from_le_bytes([sec[11], sec[12]]);
    let spc = sec[13];
    let fats = sec[16];
    let valid_bpb = matches!(bps, 512 | 1024 | 2048 | 4096)
        && spc > 0
        && spc.is_power_of_two()
        && (1..=2).contains(&fats);
    if valid_bpb {
        if &sec[54..59] == b"FAT12"
            || &sec[54..59] == b"FAT16"
            || &sec[54..57] == b"FAT"
            || &sec[82..87] == b"FAT32"
        {
            return true;
        }
        // Standard FAT jump instruction + media descriptor (0xF0 or 0xF8..=0xFF)
        // when partition table entries are not valid MBR entries.
        let has_jmp = (sec[0] == 0xEB && sec[2] == 0x90) || sec[0] == 0xE9;
        let media = sec[21];
        if has_jmp && (media == 0xF0 || media >= 0xF8) {
            // Confirm partition table area doesn't hold valid non-zero MBR entries.
            let has_mbr_entry = (0..4).any(|i| {
                let b = 446 + i * 16;
                let st = sec[b];
                let ty = sec[b + 4];
                let start = u32::from_le_bytes([sec[b + 8], sec[b + 9], sec[b + 10], sec[b + 11]]);
                let len = u32::from_le_bytes([sec[b + 12], sec[b + 13], sec[b + 14], sec[b + 15]]);
                (st == 0x00 || st == 0x80) && ty != 0 && start > 0 && len > 0
            });
            if !has_mbr_entry {
                return true;
            }
        }
    }
    false
}

fn decode_utf16le_nul(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let v = u16::from_le_bytes([chunk[0], chunk[1]]);
        if v == 0 {
            break;
        }
        u16s.push(v);
    }
    String::from_utf16_lossy(&u16s).trim().to_owned()
}

fn gpt_type_label(guid: &[u8]) -> &'static str {
    // Mixed-endian Microsoft/Linux/Apple GPT type GUIDs
    match guid {
        [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B] => "EFI System Partition",
        [0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE] => "Microsoft Reserved Partition",
        [0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7] => "Basic data partition",
        [0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4] => "Linux filesystem",
        [0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D, 0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC] => "Windows Recovery Environment",
        [0x72, 0x6F, 0x74, 0x53, 0x67, 0x61, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC] => "Apple CoreStorage (FileVault 2)",
        [0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC] => "Apple APFS Container",
        _ => "GPT Partition",
    }
}

fn mbr_type_label(ptype: u8) -> &'static str {
    match ptype {
        0x01 => "FAT12 (0x01)",
        0x04 => "FAT16 <32M (0x04)",
        0x06 => "FAT16 (0x06)",
        0x07 => "NTFS / exFAT (0x07)",
        0x0B => "FAT32 CHS (0x0B)",
        0x0C => "FAT32 LBA (0x0C)",
        0x0E => "FAT16 LBA (0x0E)",
        0x27 => "Windows RE NTFS (0x27)",
        0x82 => "Linux Swap (0x82)",
        0x83 => "Linux (0x83)",
        0x8E => "Linux LVM (0x8E)",
        0xAF => "Apple HFS/HFS+ (0xAF)",
        0xEE => "GPT Protective (0xEE)",
        0xEF => "EFI System (0xEF)",
        _ => "MBR Partition",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_mbr_primary_and_ebr_logical_partitions() {
        let mut img = vec![0u8; 4096 * 512];
        // MBR signature
        img[510] = 0x55;
        img[511] = 0xAA;
        // Primary 0: NTFS at LBA 128, len 1000
        img[446 + 4] = 0x07;
        img[446 + 8..446 + 12].copy_from_slice(&128u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&1000u32.to_le_bytes());
        // Primary 1: Extended at LBA 1200, len 2000
        img[462 + 4] = 0x0F;
        img[462 + 8..462 + 12].copy_from_slice(&1200u32.to_le_bytes());
        img[462 + 12..462 + 16].copy_from_slice(&2000u32.to_le_bytes());
        // EBR at LBA 1200: logical Linux at +63, len 500
        let ebr = 1200 * 512;
        img[ebr + 510] = 0x55;
        img[ebr + 511] = 0xAA;
        img[ebr + 446 + 4] = 0x83;
        img[ebr + 446 + 8..ebr + 446 + 12].copy_from_slice(&63u32.to_le_bytes());
        img[ebr + 446 + 12..ebr + 446 + 16].copy_from_slice(&500u32.to_le_bytes());

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("mbr.raw");
        std::fs::write(&path, &img).unwrap();
        let backend = DiskImageBackend::open(&[path], Some("raw")).unwrap().unwrap();
        let topo = discover_topology(&backend);
        assert_eq!(topo.kind, VolumeSystemKind::Dos);
        assert_eq!(topo.partitions.len(), 2);
        assert_eq!(topo.partitions[0].start_sector, 128);
        assert_eq!(topo.partitions[0].length_sectors, 1000);
        assert_eq!(topo.partitions[1].start_sector, 1263);
        assert_eq!(topo.partitions[1].length_sectors, 500);
    }

    #[test]
    fn discovers_gpt_partitions_and_names() {
        let mut img = vec![0u8; 4096 * 512];
        // Protective MBR
        img[510] = 0x55;
        img[511] = 0xAA;
        img[446 + 4] = 0xEE;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&4095u32.to_le_bytes());
        // GPT header at LBA 1
        let g = 512;
        img[g..g + 8].copy_from_slice(b"EFI PART");
        img[g + 12..g + 16].copy_from_slice(&92u32.to_le_bytes());
        img[g + 72..g + 80].copy_from_slice(&2u64.to_le_bytes()); // entries LBA 2
        img[g + 80..g + 84].copy_from_slice(&4u32.to_le_bytes()); // 4 entries
        img[g + 84..g + 88].copy_from_slice(&128u32.to_le_bytes()); // 128 bytes each
        // Partition entry 0 at LBA 2
        let e = 1024;
        img[e..e + 16].copy_from_slice(&[
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
            0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
        ]);
        img[e + 32..e + 40].copy_from_slice(&2048u64.to_le_bytes());
        img[e + 40..e + 48].copy_from_slice(&4000u64.to_le_bytes());
        for (i, ch) in "RootFS".encode_utf16().enumerate() {
            img[e + 56 + i * 2..e + 58 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("gpt.raw");
        std::fs::write(&path, &img).unwrap();
        let backend = DiskImageBackend::open(&[path], Some("raw")).unwrap().unwrap();
        let topo = discover_topology(&backend);
        assert_eq!(topo.kind, VolumeSystemKind::Gpt);
        assert_eq!(topo.partitions.len(), 1);
        assert_eq!(topo.partitions[0].start_sector, 2048);
        assert_eq!(topo.partitions[0].length_sectors, 1953);
        assert_eq!(topo.partitions[0].description, "RootFS");
    }

    #[test]
    fn detects_superfloppy_ntfs_boot_sector_as_partitionless() {
        let mut img = vec![0u8; 64 * 512];
        img[3..11].copy_from_slice(b"NTFS    ");
        img[510] = 0x55;
        img[511] = 0xAA;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("superfloppy.raw");
        std::fs::write(&path, &img).unwrap();
        let backend = DiskImageBackend::open(&[path], Some("raw")).unwrap().unwrap();
        let topo = discover_topology(&backend);
        assert_eq!(topo.kind, VolumeSystemKind::None);
        assert_eq!(topo.partitions.len(), 1);
        assert_eq!(topo.partitions[0].start_sector, 0);
    }

    #[test]
    fn discovers_nested_gpt_inside_mbr_partition() {
        let mut img = vec![0u8; 8192 * 512];
        // Outer MBR: partition 0 at LBA 128, len 4096
        img[510] = 0x55;
        img[511] = 0xAA;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&128u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        // Nested GPT header at LBA 129 (base 128 + 1)
        let g = 129 * 512;
        img[g..g + 8].copy_from_slice(b"EFI PART");
        img[g + 12..g + 16].copy_from_slice(&92u32.to_le_bytes());
        img[g + 72..g + 80].copy_from_slice(&2u64.to_le_bytes());
        img[g + 80..g + 84].copy_from_slice(&4u32.to_le_bytes());
        img[g + 84..g + 88].copy_from_slice(&128u32.to_le_bytes());
        // Nested partition entry 0 at LBA 130 (base 128 + 2): relative 64..575 -> abs 192, len 512
        let e = 130 * 512;
        img[e..e + 16].copy_from_slice(&[
            0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
            0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
        ]);
        img[e + 32..e + 40].copy_from_slice(&64u64.to_le_bytes());
        img[e + 40..e + 48].copy_from_slice(&575u64.to_le_bytes());

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("gpt_in_mbr.raw");
        std::fs::write(&path, &img).unwrap();
        let backend = DiskImageBackend::open(&[path], Some("raw")).unwrap().unwrap();
        let topo = discover_topology(&backend);
        assert_eq!(topo.partitions.len(), 1);
        assert_eq!(topo.partitions[0].start_sector, 192);
        assert_eq!(topo.partitions[0].length_sectors, 512);
    }
}
