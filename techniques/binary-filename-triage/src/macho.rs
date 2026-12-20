//! Pure-Rust, bounds-checked Mach-O and Fat/Universal binary header parser
//! operating on a bounded prefix (up to 64 KiB).

const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;

const LC_CODE_SIGNATURE: u32 = 0x0000_001d;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachoHeaderInfo {
    pub bits: Option<u8>,
    pub endianness: &'static str,
    pub arch: String,
    pub architectures: Vec<String>,
    pub file_type: String,
    pub load_command_count: u32,
    pub has_code_signature: bool,
    pub is_fat: bool,
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn cpu_type_name(cpu_type: u32) -> String {
    match cpu_type {
        7 => "x86".into(),
        0x0100_0007 => "x86_64".into(),
        12 => "arm".into(),
        0x0100_000c => "arm64".into(),
        0x0200_000c => "arm64_32".into(),
        18 => "ppc".into(),
        0x0100_0012 => "ppc64".into(),
        other => format!("0x{other:08x}"),
    }
}

fn macho_filetype_name(ft: u32) -> String {
    match ft {
        1 => "OBJECT".into(),
        2 => "EXECUTE".into(),
        3 => "FVMLIB".into(),
        4 => "CORE".into(),
        5 => "PRELOAD".into(),
        6 => "DYLIB".into(),
        7 => "DYLINKER".into(),
        8 => "BUNDLE".into(),
        9 => "DYLIB_STUB".into(),
        10 => "DSYM".into(),
        11 => "KEXT_BUNDLE".into(),
        other => format!("0x{other:08x}"),
    }
}

fn parse_single_macho(data: &[u8], bits: u8, le: bool) -> Option<MachoHeaderInfo> {
    let header_size = if bits == 64 { 32 } else { 28 };
    if data.len() < header_size {
        return None;
    }
    let cputype = read_u32(data, 4, le)?;
    let filetype = read_u32(data, 12, le)?;
    let ncmds = read_u32(data, 16, le)?;
    let sizeofcmds = read_u32(data, 20, le)? as usize;

    let mut has_code_signature = false;
    let mut off = header_size;
    let cmd_limit = header_size.saturating_add(sizeofcmds).min(data.len());
    let max_cmds = (ncmds as usize).min(4096);

    for _ in 0..max_cmds {
        if off + 8 > cmd_limit {
            break;
        }
        let cmd = read_u32(data, off, le)?;
        let cmdsize = read_u32(data, off + 4, le)? as usize;
        if cmdsize < 8 {
            break;
        }
        if cmd == LC_CODE_SIGNATURE {
            has_code_signature = true;
        }
        match off.checked_add(cmdsize) {
            Some(next) if next > off => off = next,
            _ => break,
        }
    }

    let arch = cpu_type_name(cputype);
    Some(MachoHeaderInfo {
        bits: Some(bits),
        endianness: if le { "little" } else { "big" },
        arch: arch.clone(),
        architectures: vec![arch],
        file_type: macho_filetype_name(filetype),
        load_command_count: ncmds,
        has_code_signature,
        is_fat: false,
    })
}

fn parse_fat_macho(data: &[u8], is_64: bool, le: bool) -> Option<MachoHeaderInfo> {
    if data.len() < 8 {
        return None;
    }
    let nfat_arch = read_u32(data, 4, le)?;
    // Distinguish Mach-O Fat header from Java `.class` files (also `CAFEBABE` where bytes 4..8 are minor/major version >= 45).
    if nfat_arch == 0 || nfat_arch > 20 {
        return None;
    }
    let entry_size = if is_64 { 32 } else { 20 };
    let needed = 8usize.checked_add((nfat_arch as usize).checked_mul(entry_size)?)?;
    if needed > data.len() {
        return None;
    }

    let mut arches = Vec::with_capacity(nfat_arch as usize);
    let mut first_slice_off: Option<usize> = None;

    for i in 0..(nfat_arch as usize) {
        let off = 8 + i * entry_size;
        let cputype = read_u32(data, off, le)?;
        let slice_off = if is_64 {
            let hi = read_u32(data, off + 8, le)? as u64;
            let lo = read_u32(data, off + 12, le)? as u64;
            let val = if le { (lo << 32) | hi } else { (hi << 32) | lo };
            usize::try_from(val).ok()
        } else {
            Some(read_u32(data, off + 8, le)? as usize)
        };
        if first_slice_off.is_none() {
            first_slice_off = slice_off;
        }
        arches.push(cpu_type_name(cputype));
    }

    // If the first embedded Mach-O slice falls within our 64 KiB prefix, inspect its load commands too.
    let mut load_command_count = 0u32;
    let mut has_code_signature = false;
    if let Some(s_off) = first_slice_off {
        if s_off >= needed && s_off + 28 <= data.len() {
            if let Some(inner) = parse_macho_header(&data[s_off..]) {
                load_command_count = inner.load_command_count;
                has_code_signature = inner.has_code_signature;
            }
        }
    }

    Some(MachoHeaderInfo {
        bits: if is_64 { Some(64) } else { None },
        endianness: if le { "little" } else { "big" },
        arch: arches.join(","),
        architectures: arches,
        file_type: "FAT".into(),
        load_command_count,
        has_code_signature,
        is_fat: true,
    })
}

/// Parse a Mach-O (32/64-bit, LE/BE) or Fat/Universal binary header from a bounded prefix slice.
pub fn parse_macho_header(data: &[u8]) -> Option<MachoHeaderInfo> {
    if data.len() < 8 {
        return None;
    }
    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    match magic_be {
        MH_MAGIC => parse_single_macho(data, 32, false),
        MH_CIGAM => parse_single_macho(data, 32, true),
        MH_MAGIC_64 => parse_single_macho(data, 64, false),
        MH_CIGAM_64 => parse_single_macho(data, 64, true),
        FAT_MAGIC => parse_fat_macho(data, false, false),
        FAT_CIGAM => parse_fat_macho(data, false, true),
        FAT_MAGIC_64 => parse_fat_macho(data, true, false),
        FAT_CIGAM_64 => parse_fat_macho(data, true, true),
        _ => None,
    }
}
