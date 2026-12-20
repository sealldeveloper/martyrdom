//! Pure-Rust, bounds-checked ELF header parser operating on a bounded prefix.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfHeaderInfo {
    pub bits: u8,
    pub endianness: &'static str,
    pub elf_type: String,
    pub machine: String,
    pub program_header_count: u16,
    pub section_header_count: u16,
    pub entry_point: String,
    pub has_executable_stack: bool,
}

fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn read_u64(data: &[u8], off: usize, le: bool) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    Some(if le {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    } else {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

fn elf_type_name(t: u16) -> String {
    match t {
        0 => "NONE".into(),
        1 => "REL".into(),
        2 => "EXEC".into(),
        3 => "DYN".into(),
        4 => "CORE".into(),
        other => format!("0x{other:04x}"),
    }
}

fn elf_machine_name(m: u16) -> String {
    match m {
        3 => "x86".into(),
        8 => "mips".into(),
        20 => "powerpc".into(),
        21 => "powerpc64".into(),
        22 => "s390x".into(),
        40 => "arm".into(),
        62 => "x86_64".into(),
        183 => "aarch64".into(),
        243 => "riscv".into(),
        other => format!("0x{other:04x}"),
    }
}

/// Parse an ELF32 or ELF64 header from a bounded prefix slice.
pub fn parse_elf_header(data: &[u8]) -> Option<ElfHeaderInfo> {
    if data.len() < 52 || &data[0..4] != b"\x7fELF" {
        return None;
    }
    let bits = match data[4] {
        1 => 32u8,
        2 => 64u8,
        _ => return None,
    };
    let (le, endianness) = match data[5] {
        1 => (true, "little"),
        2 => (false, "big"),
        _ => return None,
    };

    let e_type = read_u16(data, 16, le)?;
    let e_machine = read_u16(data, 18, le)?;

    let (entry_point, e_phoff, e_phentsize, e_phnum, e_shnum) = if bits == 64 {
        if data.len() < 64 {
            return None;
        }
        let entry = read_u64(data, 24, le)?;
        let phoff = read_u64(data, 32, le)? as usize;
        let phentsize = read_u16(data, 54, le)? as usize;
        let phnum = read_u16(data, 56, le)?;
        let shnum = read_u16(data, 60, le)?;
        (format!("0x{entry:x}"), phoff, phentsize, phnum, shnum)
    } else {
        let entry = read_u32(data, 24, le)?;
        let phoff = read_u32(data, 28, le)? as usize;
        let phentsize = read_u16(data, 42, le)? as usize;
        let phnum = read_u16(data, 44, le)?;
        let shnum = read_u16(data, 48, le)?;
        (format!("0x{entry:x}"), phoff, phentsize, phnum, shnum)
    };

    // Check PT_GNU_STACK (0x6474e551) for executable stack flag PF_X (1) if headers fall within prefix.
    let mut has_executable_stack = false;
    if e_phoff > 0 && e_phentsize >= 32 {
        let count = (e_phnum as usize).min(64);
        for i in 0..count {
            let off = match e_phoff.checked_add(i * e_phentsize) {
                Some(v) if v + e_phentsize <= data.len() => v,
                _ => break,
            };
            let p_type = read_u32(data, off, le)?;
            if p_type == 0x6474_e551 {
                let p_flags = if bits == 64 {
                    read_u32(data, off + 4, le)?
                } else {
                    read_u32(data, off + 24, le)?
                };
                if (p_flags & 0x1) != 0 {
                    has_executable_stack = true;
                }
            }
        }
    }

    Some(ElfHeaderInfo {
        bits,
        endianness,
        elf_type: elf_type_name(e_type),
        machine: elf_machine_name(e_machine),
        program_header_count: e_phnum,
        section_header_count: e_shnum,
        entry_point,
        has_executable_stack,
    })
}
