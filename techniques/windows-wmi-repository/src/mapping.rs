//! Windows WMI CIM Repository `MAPPING*.MAP` page-table parser.
//!
//! `MAPPING1.MAP`, `MAPPING2.MAP`, and `MAPPING3.MAP` map logical 8 KiB page
//! indices to physical 8 KiB page indices in `OBJECTS.DATA`. Windows alternates
//! between mapping files on each transaction and advances the generation
//! counter; the valid mapping with the highest generation wins.

use thiserror::Error;

/// Header signature for `MAPPING*.MAP` files (`0x0000ABCD`).
pub const MAPPING_MAGIC: u32 = 0x0000_ABCD;
/// Trailer signature for `MAPPING*.MAP` files (`0x0000DCBA`).
pub const MAPPING_TRAILER: u32 = 0x0000_DCBA;
/// Sentinel indicating an unmapped/free logical page slot.
pub const UNMAPPED_PAGE: u32 = 0xFFFF_FFFF;
/// Maximum allowed size of a staged `MAPPING*.MAP` companion (16 MiB).
pub const MAX_MAPPING_BYTES: u64 = (i64::MAX - 1) as u64;
/// Maximum number of logical page entries supported (65,536 * 8 KiB = 512 MiB).
pub const MAX_MAPPING_ENTRIES: usize = 65_536;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MappingError {
    #[error("mapping file is truncated or too small")]
    Truncated,
    #[error("mapping file has invalid header signature")]
    InvalidMagic,
    #[error("mapping file entry count exceeds bounded limit")]
    TooManyEntries,
    #[error("mapping file table or trailer layout is malformed")]
    MalformedLayout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingEntry {
    pub physical_page: u32,
    pub crc32: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageMapping {
    pub source_name: String,
    pub generation: u32,
    pub entry_stride: usize,
    pub entries: Vec<MappingEntry>,
}

impl PageMapping {
    /// Logical page count in this mapping table.
    pub fn logical_page_count(&self) -> usize {
        self.entries.len()
    }

    /// Physical page index for `logical_page`, or `None` if out of range or unmapped.
    pub fn physical_page_for(&self, logical_page: usize) -> Option<u32> {
        let entry = self.entries.get(logical_page)?;
        if entry.physical_page == UNMAPPED_PAGE {
            None
        } else {
            Some(entry.physical_page)
        }
    }
}

/// Parse a Windows WMI `MAPPING*.MAP` binary buffer.
///
/// Supports both:
/// - **Vista / 7 / 8 / 10 / 11 layout**: 12-byte header (`magic`, `generation`,
///   `entry_count`) followed by `entry_count` 16-byte entries (`physical_page`,
///   `flags`, `crc32`, `reserved`), optional free-page list, and `0x0000DCBA` trailer.
/// - **Compact / XP layout**: 12-byte header (`magic`, `generation`, `entry_count`)
///   followed by `entry_count` 4-byte `physical_page` entries, optional free-page
///   list, and optional `0x0000DCBA` trailer.
pub fn parse_mapping(bytes: &[u8], source_name: &str) -> Result<PageMapping, MappingError> {
    if bytes.len() < 12 {
        return Err(MappingError::Truncated);
    }
    let magic = read_u32_le(bytes, 0)?;
    if magic != MAPPING_MAGIC {
        return Err(MappingError::InvalidMagic);
    }
    let generation = read_u32_le(bytes, 4)?;
    let entry_count = read_u32_le(bytes, 8)? as usize;
    if entry_count > MAX_MAPPING_ENTRIES {
        return Err(MappingError::TooManyEntries);
    }

    if entry_count == 0 {
        return Ok(PageMapping {
            source_name: source_name.to_owned(),
            generation,
            entry_stride: 16,
            entries: Vec::new(),
        });
    }

    // Check 16-byte Vista+ entry table first when it fits and its trailer/length matches.
    let vista_table_end = 12usize
        .checked_add(entry_count.saturating_mul(16))
        .ok_or(MappingError::TooManyEntries)?;
    if vista_table_end <= bytes.len() && trailing_section_valid(bytes, vista_table_end) {
        let mut entries = Vec::with_capacity(entry_count);
        for i in 0..entry_count {
            let base = 12 + i * 16;
            let physical_page = read_u32_le(bytes, base)?;
            let crc_raw = read_u32_le(bytes, base + 8)?;
            entries.push(MappingEntry {
                physical_page,
                crc32: (crc_raw != 0).then_some(crc_raw),
            });
        }
        return Ok(PageMapping {
            source_name: source_name.to_owned(),
            generation,
            entry_stride: 16,
            entries,
        });
    }

    // Fall back to 4-byte compact/XP entry table.
    let compact_table_end = 12usize
        .checked_add(entry_count.saturating_mul(4))
        .ok_or(MappingError::TooManyEntries)?;
    if compact_table_end <= bytes.len() && trailing_section_valid(bytes, compact_table_end) {
        let mut entries = Vec::with_capacity(entry_count);
        for i in 0..entry_count {
            let base = 12 + i * 4;
            let physical_page = read_u32_le(bytes, base)?;
            entries.push(MappingEntry {
                physical_page,
                crc32: None,
            });
        }
        return Ok(PageMapping {
            source_name: source_name.to_owned(),
            generation,
            entry_stride: 4,
            entries,
        });
    }

    Err(MappingError::MalformedLayout)
}

/// Select the valid mapping with the highest generation (deterministic tie-break
/// by lowercase basename).
pub fn select_best_mapping(candidates: Vec<PageMapping>) -> Option<PageMapping> {
    candidates.into_iter().max_by(|a, b| {
        a.generation.cmp(&b.generation).then_with(|| {
            b.source_name
                .to_ascii_lowercase()
                .cmp(&a.source_name.to_ascii_lowercase())
        })
    })
}

/// Build a valid `MAPPING*.MAP` binary buffer for testing.
pub fn build_mapping_bytes(
    generation: u32,
    logical_to_physical: &[u32],
    vista_16byte: bool,
) -> Vec<u8> {
    let stride = if vista_16byte { 16 } else { 4 };
    let mut out = Vec::with_capacity(12 + logical_to_physical.len() * stride + 8);
    out.extend_from_slice(&MAPPING_MAGIC.to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&(logical_to_physical.len() as u32).to_le_bytes());
    for &phys in logical_to_physical {
        out.extend_from_slice(&phys.to_le_bytes());
        if vista_16byte {
            out.extend_from_slice(&0u32.to_le_bytes()); // flags
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32
            out.extend_from_slice(&0u32.to_le_bytes()); // reserved
        }
    }
    // Free-list count = 0
    out.extend_from_slice(&0u32.to_le_bytes());
    // Trailer signature 0x0000DCBA
    out.extend_from_slice(&MAPPING_TRAILER.to_le_bytes());
    out
}

fn trailing_section_valid(bytes: &[u8], table_end: usize) -> bool {
    if table_end == bytes.len() {
        return true;
    }
    let rem = bytes.len() - table_end;
    if rem < 4 {
        return false;
    }
    let first_word = u32::from_le_bytes([
        bytes[table_end],
        bytes[table_end + 1],
        bytes[table_end + 2],
        bytes[table_end + 3],
    ]);
    // Direct trailer right after table
    if first_word == MAPPING_TRAILER && (rem == 4 || rem <= 16) {
        return true;
    }
    // Free-page list (`free_count` u32 followed by `free_count` u32 entries),
    // optionally followed by another small section and `0x0000DCBA` trailer.
    let free_count = first_word as usize;
    if free_count <= MAX_MAPPING_ENTRIES
        && let Some(free_bytes) = free_count.checked_mul(4)
        && let Some(after_free) = table_end.checked_add(4).and_then(|v| v.checked_add(free_bytes))
        && after_free <= bytes.len()
    {
        if after_free == bytes.len() {
            return true;
        }
        // Check for trailer at after_free or at the end of the file (Windows 10
        // includes an optional second free/journal list before the final 0x0000DCBA).
        if after_free + 4 <= bytes.len() {
            let word = u32::from_le_bytes([
                bytes[after_free],
                bytes[after_free + 1],
                bytes[after_free + 2],
                bytes[after_free + 3],
            ]);
            if word == MAPPING_TRAILER {
                return true;
            }
        }
        if bytes.len() >= 4 {
            let tail = u32::from_le_bytes([
                bytes[bytes.len() - 4],
                bytes[bytes.len() - 3],
                bytes[bytes.len() - 2],
                bytes[bytes.len() - 1],
            ]);
            if tail == MAPPING_TRAILER {
                return true;
            }
        }
    }
    false
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, MappingError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(MappingError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vista_16byte_and_compact_4byte_mappings() {
        let vista = build_mapping_bytes(42, &[3, 1, UNMAPPED_PAGE, 0, 2], true);
        let parsed = parse_mapping(&vista, "MAPPING2.MAP").unwrap();
        assert_eq!(parsed.generation, 42);
        assert_eq!(parsed.entry_stride, 16);
        assert_eq!(parsed.logical_page_count(), 5);
        assert_eq!(parsed.physical_page_for(0), Some(3));
        assert_eq!(parsed.physical_page_for(1), Some(1));
        assert_eq!(parsed.physical_page_for(2), None);
        assert_eq!(parsed.physical_page_for(3), Some(0));
        assert_eq!(parsed.physical_page_for(4), Some(2));

        let compact = build_mapping_bytes(7, &[2, 0, 1], false);
        let parsed_compact = parse_mapping(&compact, "MAPPING1.MAP").unwrap();
        assert_eq!(parsed_compact.generation, 7);
        assert_eq!(parsed_compact.entry_stride, 4);
        assert_eq!(parsed_compact.physical_page_for(0), Some(2));
        assert_eq!(parsed_compact.physical_page_for(1), Some(0));
        assert_eq!(parsed_compact.physical_page_for(2), Some(1));
    }

    #[test]
    fn selects_highest_generation_mapping() {
        let m1 = parse_mapping(&build_mapping_bytes(10, &[0, 1], true), "MAPPING1.MAP").unwrap();
        let m2 = parse_mapping(&build_mapping_bytes(25, &[1, 0], true), "MAPPING2.MAP").unwrap();
        let m3 = parse_mapping(&build_mapping_bytes(18, &[0, 1], true), "MAPPING3.MAP").unwrap();

        let best = select_best_mapping(vec![m1, m2, m3]).unwrap();
        assert_eq!(best.source_name, "MAPPING2.MAP");
        assert_eq!(best.generation, 25);
        assert_eq!(best.physical_page_for(0), Some(1));
    }

    #[test]
    fn rejects_invalid_magic_and_truncated() {
        assert_eq!(
            parse_mapping(&[0u8; 8], "MAPPING1.MAP").unwrap_err(),
            MappingError::Truncated
        );
        assert_eq!(
            parse_mapping(&[0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 0], "MAPPING1.MAP")
                .unwrap_err(),
            MappingError::InvalidMagic
        );
    }
}
