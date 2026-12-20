//! Pure-Rust, bounds-checked Portable Executable (PE/PE32+) header parser
//! operating strictly on a bounded file prefix (up to 64 KiB).

use serde::Serialize;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_SCN_RWX: u32 = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

const PACKED_SECTION_NAMES: &[&str] = &[
    "UPX0",
    "UPX1",
    "UPX2",
    "UPX!",
    ".VMP0",
    ".VMP1",
    ".VMP2",
    ".THEMIDA",
    ".ENIGMA1",
    ".ENIGMA2",
    ".ASPACK",
    ".ADATA",
    ".NSP0",
    ".NSP1",
    ".MPRESS1",
    ".MPRESS2",
    ".PETITE",
    ".PACKED",
    "MEW",
    "PEC2",
    ".FSG",
];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: String,
    pub is_rwx: bool,
    pub is_packed_name: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeHeaderInfo {
    pub pe_kind: String,
    pub machine: String,
    pub time_date_stamp: u32,
    pub compile_timestamp: Option<String>,
    pub subsystem: Option<String>,
    pub is_dll: bool,
    pub is_executable: bool,
    pub characteristics: String,
    pub dll_characteristics: Option<String>,
    pub number_of_sections: u16,
    pub sections: Vec<PeSection>,
    pub has_rwx_section: bool,
    pub packed_sections: Vec<String>,
    pub has_authenticode_table: bool,
    pub authenticode_table_offset: Option<u32>,
    pub authenticode_table_size: Option<u32>,
    pub pdb_path: Option<String>,
    pub pdb_guid: Option<String>,
    pub pdb_age: Option<u32>,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86".into(),
        0x8664 => "x64".into(),
        0xaa64 => "ARM64".into(),
        0x01c0 | 0x01c4 => "ARM".into(),
        0x0200 => "IA64".into(),
        0x5032 => "RISCV32".into(),
        0x5064 => "RISCV64".into(),
        other => format!("0x{other:04x}"),
    }
}

fn subsystem_name(sub: u16) -> String {
    match sub {
        1 => "Native".into(),
        2 => "GUI".into(),
        3 => "CUI".into(),
        5 => "OS2_CUI".into(),
        7 => "POSIX_CUI".into(),
        9 => "WindowsCE_GUI".into(),
        10 => "EFI".into(),
        11 => "EFI_Boot_Service_Driver".into(),
        12 => "EFI_Runtime_Driver".into(),
        13 => "EFI_ROM".into(),
        14 => "Xbox".into(),
        16 => "Windows_Boot_Application".into(),
        other => format!("0x{other:04x}"),
    }
}

fn format_unix_timestamp(ts: u32) -> Option<String> {
    if ts == 0 {
        return None;
    }
    let unix_secs = i64::from(ts);
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    Some(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn is_packed_section_name(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    PACKED_SECTION_NAMES.iter().any(|p| upper == *p)
}

fn scan_rsds_pdb(data: &[u8]) -> Option<(String, String, u32)> {
    let mut pos = 0usize;
    while pos + 25 <= data.len() {
        let Some(rel) = data[pos..].windows(4).position(|w| w == b"RSDS") else {
            break;
        };
        let start = pos + rel;
        if start + 25 > data.len() {
            break;
        }
        let guid_bytes = &data[start + 4..start + 20];
        let age = read_u32_le(data, start + 20)?;
        let path_start = start + 24;
        let max_end = (path_start + 512).min(data.len());
        if let Some(nul_rel) = data[path_start..max_end].iter().position(|b| *b == 0) {
            if nul_rel >= 4 {
                if let Ok(path_str) = std::str::from_utf8(&data[path_start..path_start + nul_rel]) {
                    let valid_chars = path_str
                        .bytes()
                        .all(|b| matches!(b, 0x20..=0x7E));
                    let lower = path_str.to_ascii_lowercase();
                    if valid_chars
                        && (lower.ends_with(".pdb")
                            || lower.contains("\\")
                            || lower.contains('/'))
                    {
                        let d1 = u32::from_le_bytes([
                            guid_bytes[0],
                            guid_bytes[1],
                            guid_bytes[2],
                            guid_bytes[3],
                        ]);
                        let d2 = u16::from_le_bytes([guid_bytes[4], guid_bytes[5]]);
                        let d3 = u16::from_le_bytes([guid_bytes[6], guid_bytes[7]]);
                        let guid = format!(
                            "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                            guid_bytes[8],
                            guid_bytes[9],
                            guid_bytes[10],
                            guid_bytes[11],
                            guid_bytes[12],
                            guid_bytes[13],
                            guid_bytes[14],
                            guid_bytes[15],
                        );
                        return Some((path_str.to_owned(), guid, age));
                    }
                }
            }
        }
        pos = start + 4;
    }
    None
}

/// Parse a PE/PE32+ binary header from the bounded prefix buffer.
pub fn parse_pe_header(data: &[u8]) -> Option<PeHeaderInfo> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = read_u32_le(data, 0x3C)? as usize;
    if e_lfanew < 0x40 || e_lfanew.checked_add(24)? > data.len() {
        return None;
    }
    if &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let coff = e_lfanew + 4;
    let machine_raw = read_u16_le(data, coff)?;
    let number_of_sections = read_u16_le(data, coff + 2)?;
    let time_date_stamp = read_u32_le(data, coff + 4)?;
    let size_of_optional_header = read_u16_le(data, coff + 16)? as usize;
    let characteristics_raw = read_u16_le(data, coff + 18)?;

    let opt_off = coff + 20;
    let mut pe_kind = "PE_COFF".to_owned();
    let mut subsystem = None;
    let mut dll_characteristics = None;
    let mut has_authenticode_table = false;
    let mut authenticode_table_offset = None;
    let mut authenticode_table_size = None;

    if size_of_optional_header >= 2 && opt_off + 2 <= data.len() {
        let magic = read_u16_le(data, opt_off)?;
        let (is_pe32_plus, data_dir_off) = match magic {
            0x010b => {
                pe_kind = "PE32".to_owned();
                (false, opt_off + 96)
            }
            0x020b => {
                pe_kind = "PE32+".to_owned();
                (true, opt_off + 112)
            }
            _ => (false, 0),
        };

        if data_dir_off > 0 && opt_off + 72 <= data.len() {
            let sub = read_u16_le(data, opt_off + 68)?;
            subsystem = Some(subsystem_name(sub));
            let dll_chars = read_u16_le(data, opt_off + 70)?;
            dll_characteristics = Some(format!("0x{dll_chars:04x}"));

            let num_rva_off = if is_pe32_plus { opt_off + 108 } else { opt_off + 92 };
            if num_rva_off + 4 <= data.len() {
                let num_dirs = read_u32_le(data, num_rva_off)?;
                // Index 4 is IMAGE_DIRECTORY_ENTRY_SECURITY (Certificate Table).
                if num_dirs > 4 {
                    let sec_entry_off = data_dir_off + 4 * 8;
                    if sec_entry_off + 8 <= data.len()
                        && sec_entry_off + 8 <= opt_off + size_of_optional_header
                    {
                        let cert_off = read_u32_le(data, sec_entry_off)?;
                        let cert_size = read_u32_le(data, sec_entry_off + 4)?;
                        if cert_off != 0 && cert_size != 0 {
                            has_authenticode_table = true;
                            authenticode_table_offset = Some(cert_off);
                            authenticode_table_size = Some(cert_size);
                        }
                    }
                }
            }
        }
    }

    let sec_table_off = opt_off.checked_add(size_of_optional_header)?;
    let max_sections = (number_of_sections as usize).min(96);
    let mut sections = Vec::with_capacity(max_sections);
    let mut has_rwx_section = false;
    let mut packed_sections = Vec::new();

    for i in 0..max_sections {
        let s_off = match sec_table_off.checked_add(i * 40) {
            Some(v) if v + 40 <= data.len() => v,
            _ => break,
        };
        let raw_name = &data[s_off..s_off + 8];
        let name_end = raw_name.iter().position(|b| *b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        let virtual_size = read_u32_le(data, s_off + 8)?;
        let virtual_address = read_u32_le(data, s_off + 12)?;
        let raw_size = read_u32_le(data, s_off + 16)?;
        let raw_offset = read_u32_le(data, s_off + 20)?;
        let sec_chars = read_u32_le(data, s_off + 36)?;

        let is_rwx = (sec_chars & IMAGE_SCN_RWX) == IMAGE_SCN_RWX;
        let is_packed_name = is_packed_section_name(&name);
        if is_rwx {
            has_rwx_section = true;
        }
        if is_packed_name {
            packed_sections.push(name.clone());
        }

        sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            characteristics: format!("0x{sec_chars:08x}"),
            is_rwx,
            is_packed_name,
        });
    }

    let (pdb_path, pdb_guid, pdb_age) = match scan_rsds_pdb(data) {
        Some((p, g, a)) => (Some(p), Some(g), Some(a)),
        None => (None, None, None),
    };

    Some(PeHeaderInfo {
        pe_kind,
        machine: machine_name(machine_raw),
        time_date_stamp,
        compile_timestamp: format_unix_timestamp(time_date_stamp),
        subsystem,
        is_dll: (characteristics_raw & 0x2000) != 0,
        is_executable: (characteristics_raw & 0x0002) != 0,
        characteristics: format!("0x{characteristics_raw:04x}"),
        dll_characteristics,
        number_of_sections,
        sections,
        has_rwx_section,
        packed_sections,
        has_authenticode_table,
        authenticode_table_offset,
        authenticode_table_size,
        pdb_path,
        pdb_guid,
        pdb_age,
    })
}
