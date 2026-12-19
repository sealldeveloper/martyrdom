//! Binary parser for Microsoft Outlook Autocomplete files (`Stream_Autocomplete_*.dat` and `.nk2`).
//!
//! Format structure (little-endian):
//! - 16-byte header:
//!   - `magic: u32` (`0xBAADF00D`)
//!   - `metadata1: u32` (format version: typically `0x0000000A` = v10 or `0x0000000C` = v12)
//!   - `metadata2: u32` (minor metadata: typically `0x00000001` or `0x00000000`)
//!   - `row_count: u32` (bounded `<= 50_000`)
//! - `row_count` sequential MAPI property rows:
//!   - `prop_count: u32` (bounded `<= 1_024`)
//!   - `prop_count` sequential MAPI property entries:
//!     - 16-byte entry header (`prop_type: u16`, `prop_id: u16`, `reserved: u32`, `value_union: [u8; 8]`)
//!     - Immediately followed in stream by variable-length or multi-valued payload for non-fixed types.
//! - Optional trailing metadata footer (`extra_info_len: u32`, optional `extra_info`, optional FILETIME).

use std::sync::atomic::{AtomicBool, Ordering};

use crate::{
    model::{ParseConfig, PluginError, Warning},
    time::{filetime_to_rfc3339, plausible_outlook_filetime_to_rfc3339},
};

/// NK2 / `Stream_Autocomplete_*.dat` header magic (`0D F0 AD BA` little-endian).
pub const AUTOCOMPLETE_MAGIC: u32 = 0xBAAD_F00D;
/// Fixed header size in bytes.
pub const HEADER_BYTES: usize = 16;
/// Fixed MAPI property entry header size in bytes.
pub const PROP_ENTRY_HEADER_BYTES: usize = 16;

// MAPI property types
pub const PT_UNSPECIFIED: u16 = 0x0000;
pub const PT_NULL: u16 = 0x0001;
pub const PT_I2: u16 = 0x0002;
pub const PT_LONG: u16 = 0x0003;
pub const PT_R4: u16 = 0x0004;
pub const PT_DOUBLE: u16 = 0x0005;
pub const PT_CURRENCY: u16 = 0x0006;
pub const PT_APPTIME: u16 = 0x0007;
pub const PT_ERROR: u16 = 0x000A;
pub const PT_BOOLEAN: u16 = 0x000B;
pub const PT_I8: u16 = 0x0014;
pub const PT_STRING8: u16 = 0x001E;
pub const PT_UNICODE: u16 = 0x001F;
pub const PT_SYSTIME: u16 = 0x0040;
pub const PT_CLSID: u16 = 0x0048;
pub const PT_BINARY: u16 = 0x0102;

// Multi-valued MAPI property types
pub const PT_MV_I2: u16 = 0x1002;
pub const PT_MV_LONG: u16 = 0x1003;
pub const PT_MV_I8: u16 = 0x1014;
pub const PT_MV_STRING8: u16 = 0x101E;
pub const PT_MV_UNICODE: u16 = 0x101F;
pub const PT_MV_SYSTIME: u16 = 0x1040;
pub const PT_MV_CLSID: u16 = 0x1048;
pub const PT_MV_BINARY: u16 = 0x1102;

// Key MAPI property IDs
pub const PR_OBJECT_TYPE: u16 = 0x0FFE;
pub const PR_ENTRYID: u16 = 0x0FFF;
pub const PR_DISPLAY_NAME: u16 = 0x3001;
pub const PR_ADDRTYPE: u16 = 0x3002;
pub const PR_EMAIL_ADDRESS: u16 = 0x3003;
pub const PR_CREATION_TIME: u16 = 0x3007;
pub const PR_LAST_MODIFICATION_TIME: u16 = 0x3008;
pub const PR_SEARCH_KEY: u16 = 0x300B;
pub const PR_DISPLAY_TYPE: u16 = 0x3900;
pub const PR_SMTP_ADDRESS: u16 = 0x39FE;
pub const PR_TRANSMITTABLE_DISPLAY_NAME: u16 = 0x3A20;
pub const PR_NICK_NAME_SEND_RICH_INFO: u16 = 0x6002;
pub const PR_NICK_NAME_DROPDOWN_DISPLAY_NAME: u16 = 0x6003;
pub const PR_NICK_NAME_WEIGHT: u16 = 0x6004;

/// Parsed 16-byte NK2 / `Stream_Autocomplete` file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeader {
    pub magic: u32,
    pub metadata1: u32,
    pub metadata2: u32,
    pub row_count: u32,
}

/// Decoded MAPI property value.
#[derive(Debug, Clone, PartialEq)]
pub enum MapiValue {
    Null,
    I16(i16),
    U32(u32),
    F32(f32),
    F64(f64),
    I64(i64),
    Bool(bool),
    ErrorCode(u32),
    Systime { raw: u64, rfc3339: Option<String> },
    String(String),
    Binary(Vec<u8>),
    MultiI64(Vec<i64>),
    MultiSystime(Vec<Option<String>>),
    MultiString(Vec<String>),
    MultiBinary(Vec<Vec<u8>>),
}

/// Single parsed MAPI property within an autocomplete row.
#[derive(Debug, Clone, PartialEq)]
pub struct MapiProperty {
    pub prop_type: u16,
    pub prop_id: u16,
    pub reserved: u32,
    pub value: MapiValue,
}

/// Single parsed MAPI row in the autocomplete table.
#[derive(Debug, Clone, PartialEq)]
pub struct AutocompleteRow {
    pub row_index: u32,
    pub byte_offset: u64,
    pub byte_length: u64,
    pub properties: Vec<MapiProperty>,
}

/// Parsed optional trailing metadata footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFooter {
    pub byte_offset: u64,
    pub extra_info_len: u32,
    pub extra_info: Vec<u8>,
    pub last_modified_raw: Option<u64>,
    pub last_modified: Option<String>,
    pub truncated: bool,
}

/// Complete parsed Outlook Autocomplete file.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedAutocompleteFile {
    pub header: FileHeader,
    pub rows: Vec<AutocompleteRow>,
    pub footer: Option<FileFooter>,
    pub warnings: Vec<Warning>,
}

/// Parses an Outlook NK2 or `Stream_Autocomplete_*.dat` binary buffer.
pub fn parse_autocomplete(
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedAutocompleteFile, PluginError> {
    check_cancelled(cancelled)?;

    if bytes.len() < HEADER_BYTES {
        return Err(PluginError::Malformed(format!(
            "file is too short for 16-byte NK2/Stream_Autocomplete header ({} bytes)",
            bytes.len()
        )));
    }

    let mut cursor = Cursor::new(bytes);
    let magic = cursor.read_u32_le("header magic")?;
    if magic != AUTOCOMPLETE_MAGIC {
        return Err(PluginError::Malformed(format!(
            "invalid NK2/Stream_Autocomplete magic: expected 0x{AUTOCOMPLETE_MAGIC:08X}, found 0x{magic:08X}"
        )));
    }
    let metadata1 = cursor.read_u32_le("header metadata1")?;
    let metadata2 = cursor.read_u32_le("header metadata2")?;
    let row_count = cursor.read_u32_le("header row_count")?;

    if row_count > config.max_rows {
        return Err(PluginError::Malformed(format!(
            "row_count {row_count} exceeds maximum allowed {}",
            config.max_rows
        )));
    }

    let mut warnings = Vec::new();
    if metadata1 != 0x0000_000A && metadata1 != 0x0000_000C {
        warnings.push(Warning {
            code: "OUTLOOK_AUTOCOMPLETE_UNUSUAL_VERSION".into(),
            message: format!(
                "unusual NK2/Stream_Autocomplete version metadata1=0x{metadata1:08X} (expected 0x0A or 0x0C)"
            ),
        });
    }

    // Ensure the remaining bytes can plausibly hold at least the 4-byte prop_count per row
    // before pre-allocating.
    let min_bytes_needed = (row_count as usize).saturating_mul(4);
    if min_bytes_needed > cursor.remaining() {
        return Err(PluginError::Malformed(format!(
            "header declares {row_count} rows (requiring at least {min_bytes_needed} bytes), but only {} bytes remain",
            cursor.remaining()
        )));
    }

    let mut rows = Vec::with_capacity((row_count as usize).min(4_096));

    for row_index in 0..row_count {
        check_cancelled(cancelled)?;
        let row_start = cursor.pos();
        let prop_count = cursor
            .read_u32_le("row prop_count")
            .map_err(|_| {
                PluginError::Malformed(format!(
                    "truncated row {row_index} at offset {row_start}: missing 4-byte property count"
                ))
            })?;

        if prop_count > config.max_props_per_row {
            return Err(PluginError::Malformed(format!(
                "row {row_index} at offset {row_start} declares {prop_count} properties, exceeding maximum {}",
                config.max_props_per_row
            )));
        }

        let min_prop_bytes = (prop_count as usize).saturating_mul(PROP_ENTRY_HEADER_BYTES);
        if min_prop_bytes > cursor.remaining() {
            return Err(PluginError::Malformed(format!(
                "truncated row {row_index} at offset {row_start}: {prop_count} properties need at least {min_prop_bytes} bytes, only {} remain",
                cursor.remaining()
            )));
        }

        let mut properties = Vec::with_capacity((prop_count as usize).min(64));

        for prop_idx in 0..prop_count {
            if prop_idx % 64 == 0 {
                check_cancelled(cancelled)?;
            }
            let entry_offset = cursor.pos();
            let prop_type = cursor.read_u16_le("property type")?;
            let prop_id = cursor.read_u16_le("property id")?;
            let reserved = cursor.read_u32_le("property reserved")?;
            let value_union = cursor.read_array::<8>("property value union")?;

            let value = parse_property_value(
                &mut cursor,
                prop_type,
                prop_id,
                value_union,
                row_index,
                entry_offset,
                config,
                cancelled,
                &mut warnings,
            )?;

            properties.push(MapiProperty {
                prop_type,
                prop_id,
                reserved,
                value,
            });
        }

        let row_end = cursor.pos();
        rows.push(AutocompleteRow {
            row_index,
            byte_offset: row_start as u64,
            byte_length: (row_end - row_start) as u64,
            properties,
        });
    }

    let footer = parse_footer(&mut cursor, &mut warnings);

    Ok(ParsedAutocompleteFile {
        header: FileHeader {
            magic,
            metadata1,
            metadata2,
            row_count,
        },
        rows,
        footer,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_property_value(
    cursor: &mut Cursor<'_>,
    prop_type: u16,
    prop_id: u16,
    value_union: [u8; 8],
    row_index: u32,
    entry_offset: usize,
    config: &ParseConfig,
    cancelled: &AtomicBool,
    warnings: &mut Vec<Warning>,
) -> Result<MapiValue, PluginError> {
    match prop_type {
        PT_UNSPECIFIED | PT_NULL => Ok(MapiValue::Null),
        PT_I2 => Ok(MapiValue::I16(i16::from_le_bytes([
            value_union[0],
            value_union[1],
        ]))),
        PT_LONG => Ok(MapiValue::U32(u32::from_le_bytes([
            value_union[0],
            value_union[1],
            value_union[2],
            value_union[3],
        ]))),
        PT_R4 => Ok(MapiValue::F32(f32::from_le_bytes([
            value_union[0],
            value_union[1],
            value_union[2],
            value_union[3],
        ]))),
        PT_DOUBLE | PT_APPTIME => Ok(MapiValue::F64(f64::from_le_bytes(value_union))),
        PT_CURRENCY | PT_I8 => Ok(MapiValue::I64(i64::from_le_bytes(value_union))),
        PT_ERROR => Ok(MapiValue::ErrorCode(u32::from_le_bytes([
            value_union[0],
            value_union[1],
            value_union[2],
            value_union[3],
        ]))),
        PT_BOOLEAN => {
            let raw = u16::from_le_bytes([value_union[0], value_union[1]]);
            Ok(MapiValue::Bool(raw != 0))
        }
        PT_SYSTIME => {
            let raw = u64::from_le_bytes(value_union);
            let rfc3339 = filetime_to_rfc3339(raw);
            Ok(MapiValue::Systime { raw, rfc3339 })
        }
        PT_CLSID => {
            let guid = cursor.read_slice(16, "PT_CLSID payload")?;
            Ok(MapiValue::Binary(guid.to_vec()))
        }
        PT_STRING8 => {
            let raw = read_length_prefixed(
                cursor,
                config.max_value_bytes,
                row_index,
                prop_id,
                "PT_STRING8",
            )?;
            let text = decode_string8(raw, config.max_text_bytes);
            Ok(MapiValue::String(text))
        }
        PT_UNICODE => {
            let raw = read_length_prefixed(
                cursor,
                config.max_value_bytes,
                row_index,
                prop_id,
                "PT_UNICODE",
            )?;
            if raw.len() % 2 != 0 {
                warnings.push(Warning {
                    code: "OUTLOOK_AUTOCOMPLETE_ODD_UTF16_LENGTH".into(),
                    message: format!(
                        "row {row_index} property 0x{prop_id:04X} has odd PT_UNICODE byte length ({})",
                        raw.len()
                    ),
                });
            }
            let text = decode_utf16le(raw, config.max_text_bytes);
            Ok(MapiValue::String(text))
        }
        PT_BINARY => {
            let raw = read_length_prefixed(
                cursor,
                config.max_value_bytes,
                row_index,
                prop_id,
                "PT_BINARY",
            )?;
            Ok(MapiValue::Binary(raw.to_vec()))
        }
        PT_MV_STRING8 => {
            let count = read_mv_count(cursor, config.max_mv_items, row_index, prop_id)?;
            let mut items = Vec::with_capacity((count as usize).min(64));
            for i in 0..count {
                if i % 64 == 0 {
                    check_cancelled(cancelled)?;
                }
                let raw = read_length_prefixed(
                    cursor,
                    config.max_value_bytes,
                    row_index,
                    prop_id,
                    "PT_MV_STRING8 item",
                )?;
                items.push(decode_string8(raw, config.max_text_bytes));
            }
            Ok(MapiValue::MultiString(items))
        }
        PT_MV_UNICODE => {
            let count = read_mv_count(cursor, config.max_mv_items, row_index, prop_id)?;
            let mut items = Vec::with_capacity((count as usize).min(64));
            for i in 0..count {
                if i % 64 == 0 {
                    check_cancelled(cancelled)?;
                }
                let raw = read_length_prefixed(
                    cursor,
                    config.max_value_bytes,
                    row_index,
                    prop_id,
                    "PT_MV_UNICODE item",
                )?;
                if raw.len() % 2 != 0 {
                    warnings.push(Warning {
                        code: "OUTLOOK_AUTOCOMPLETE_ODD_UTF16_LENGTH".into(),
                        message: format!(
                            "row {row_index} property 0x{prop_id:04X} PT_MV_UNICODE item {i} has odd byte length ({})",
                            raw.len()
                        ),
                    });
                }
                items.push(decode_utf16le(raw, config.max_text_bytes));
            }
            Ok(MapiValue::MultiString(items))
        }
        PT_MV_BINARY => {
            let count = read_mv_count(cursor, config.max_mv_items, row_index, prop_id)?;
            let mut items = Vec::with_capacity((count as usize).min(64));
            for i in 0..count {
                if i % 64 == 0 {
                    check_cancelled(cancelled)?;
                }
                let raw = read_length_prefixed(
                    cursor,
                    config.max_value_bytes,
                    row_index,
                    prop_id,
                    "PT_MV_BINARY item",
                )?;
                items.push(raw.to_vec());
            }
            Ok(MapiValue::MultiBinary(items))
        }
        PT_MV_I2 => {
            let count = read_mv_count(cursor, config.max_mv_items, row_index, prop_id)?;
            let mut items = Vec::with_capacity((count as usize).min(64));
            for _ in 0..count {
                items.push(i64::from(cursor.read_i16_le("PT_MV_I2 item")?));
            }
            Ok(MapiValue::MultiI64(items))
        }
        PT_MV_LONG => {
            let count = read_mv_count(cursor, config.max_mv_items, row_index, prop_id)?;
            let mut items = Vec::with_capacity((count as usize).min(64));
            for _ in 0..count {
                items.push(i64::from(cursor.read_i32_le("PT_MV_LONG item")?));
            }
            Ok(MapiValue::MultiI64(items))
        }
        PT_MV_I8 => {
            let count = read_mv_count(cursor, config.max_mv_items, row_index, prop_id)?;
            let mut items = Vec::with_capacity((count as usize).min(64));
            for _ in 0..count {
                items.push(cursor.read_i64_le("PT_MV_I8 item")?);
            }
            Ok(MapiValue::MultiI64(items))
        }
        PT_MV_SYSTIME => {
            let count = read_mv_count(cursor, config.max_mv_items, row_index, prop_id)?;
            let mut items = Vec::with_capacity((count as usize).min(64));
            for _ in 0..count {
                let raw = cursor.read_u64_le("PT_MV_SYSTIME item")?;
                items.push(filetime_to_rfc3339(raw));
            }
            Ok(MapiValue::MultiSystime(items))
        }
        PT_MV_CLSID => {
            let count = read_mv_count(cursor, config.max_mv_items, row_index, prop_id)?;
            let mut items = Vec::with_capacity((count as usize).min(64));
            for _ in 0..count {
                let raw = cursor.read_slice(16, "PT_MV_CLSID item")?;
                items.push(raw.to_vec());
            }
            Ok(MapiValue::MultiBinary(items))
        }
        _ => Err(PluginError::Malformed(format!(
            "unsupported MAPI property type 0x{prop_type:04X} for property 0x{prop_id:04X} in row {row_index} at offset {entry_offset}"
        ))),
    }
}

fn read_length_prefixed<'a>(
    cursor: &mut Cursor<'a>,
    max_value_bytes: usize,
    row_index: u32,
    prop_id: u16,
    label: &str,
) -> Result<&'a [u8], PluginError> {
    let len_offset = cursor.pos();
    let len = cursor.read_u32_le(label).map_err(|_| {
        PluginError::Malformed(format!(
            "truncated {label} length in row {row_index} property 0x{prop_id:04X} at offset {len_offset}"
        ))
    })? as usize;
    if len > max_value_bytes {
        return Err(PluginError::Malformed(format!(
            "{label} length {len} in row {row_index} property 0x{prop_id:04X} exceeds maximum {max_value_bytes}"
        )));
    }
    cursor.read_slice(len, label).map_err(|_| {
        PluginError::Malformed(format!(
            "truncated {label} payload in row {row_index} property 0x{prop_id:04X} at offset {}: need {len} bytes, only {} remain",
            cursor.pos(),
            cursor.remaining()
        ))
    })
}

fn read_mv_count(
    cursor: &mut Cursor<'_>,
    max_mv_items: u32,
    row_index: u32,
    prop_id: u16,
) -> Result<u32, PluginError> {
    let count_offset = cursor.pos();
    let count = cursor.read_u32_le("PT_MV count").map_err(|_| {
        PluginError::Malformed(format!(
            "truncated multi-valued count in row {row_index} property 0x{prop_id:04X} at offset {count_offset}"
        ))
    })?;
    if count > max_mv_items {
        return Err(PluginError::Malformed(format!(
            "multi-valued property 0x{prop_id:04X} in row {row_index} declares {count} items, exceeding maximum {max_mv_items}"
        )));
    }
    Ok(count)
}

fn parse_footer(cursor: &mut Cursor<'_>, warnings: &mut Vec<Warning>) -> Option<FileFooter> {
    let remaining = cursor.remaining();
    if remaining == 0 {
        return None;
    }
    let footer_offset = cursor.pos() as u64;
    if remaining < 4 {
        warnings.push(Warning {
            code: "OUTLOOK_AUTOCOMPLETE_TRAILING_BYTES".into(),
            message: format!(
                "ignored {remaining} trailing byte(s) after MAPI row set at offset {footer_offset}"
            ),
        });
        return None;
    }

    let Ok(extra_info_len) = cursor.read_u32_le("footer extra_info_len") else {
        return None;
    };

    if (extra_info_len as usize) > cursor.remaining() {
        warnings.push(Warning {
            code: "OUTLOOK_AUTOCOMPLETE_TRUNCATED_FOOTER".into(),
            message: format!(
                "footer at offset {footer_offset} declares extra_info_len={extra_info_len}, but only {} byte(s) remain",
                cursor.remaining()
            ),
        });
        let avail = cursor.remaining().min(1024);
        let extra_info = cursor
            .read_slice(avail, "truncated footer extra_info")
            .map(|s| s.to_vec())
            .unwrap_or_default();
        return Some(FileFooter {
            byte_offset: footer_offset,
            extra_info_len,
            extra_info,
            last_modified_raw: None,
            last_modified: None,
            truncated: true,
        });
    }

    let extra_info = cursor
        .read_slice(extra_info_len as usize, "footer extra_info")
        .map(|s| s.to_vec())
        .unwrap_or_default();

    let mut last_modified_raw = None;
    let mut last_modified = None;

    // Layout A: `extra_info_len: u32`, `extra_info`, followed by 8-byte FILETIME.
    // (When `extra_info_len == 0`, this is the classic 12-byte footer: 4-byte 0 + 8-byte FILETIME.)
    if cursor.remaining() >= 8
        && let Ok(raw) = cursor.read_u64_le("footer last_modified")
    {
        last_modified_raw = Some(raw);
        last_modified = plausible_outlook_filetime_to_rfc3339(raw);
    }

    // Layout B: FILETIME stored at the start of `extra_info` (e.g., `extra_info_len == 8` or `12`).
    if last_modified.is_none() && extra_info.len() >= 8 {
        let candidate = u64::from_le_bytes([
            extra_info[0],
            extra_info[1],
            extra_info[2],
            extra_info[3],
            extra_info[4],
            extra_info[5],
            extra_info[6],
            extra_info[7],
        ]);
        if let Some(ts) = plausible_outlook_filetime_to_rfc3339(candidate) {
            last_modified_raw = Some(candidate);
            last_modified = Some(ts);
        }
    }

    Some(FileFooter {
        byte_offset: footer_offset,
        extra_info_len,
        extra_info,
        last_modified_raw,
        last_modified,
        truncated: false,
    })
}

/// Decodes a UTF-16LE byte slice, stripping trailing NUL characters and truncating cleanly to
/// `max_text_bytes`.
pub fn decode_utf16le(bytes: &[u8], max_text_bytes: usize) -> String {
    let even_len = bytes.len() & !1;
    let units = bytes[..even_len]
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]));

    let mut decoded = String::with_capacity((even_len / 2).min(max_text_bytes));
    for ch in char::decode_utf16(units) {
        let ch = ch.unwrap_or('\u{FFFD}');
        if decoded.len() + ch.len_utf8() > max_text_bytes {
            break;
        }
        decoded.push(ch);
    }
    while decoded.ends_with('\0') {
        decoded.pop();
    }
    decoded
}

/// Decodes a `PT_STRING8` byte slice (UTF-8 or Windows-1252 fallback), stripping trailing NULs
/// and truncating cleanly to `max_text_bytes`.
pub fn decode_string8(bytes: &[u8], max_text_bytes: usize) -> String {
    let trimmed = strip_trailing_nuls(bytes);
    if let Ok(utf8) = std::str::from_utf8(trimmed) {
        return truncate_utf8(utf8, max_text_bytes).to_owned();
    }
    let mut out = String::with_capacity(trimmed.len().min(max_text_bytes));
    for &b in trimmed {
        let ch = cp1252_to_char(b);
        if out.len() + ch.len_utf8() > max_text_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Attempts to decode a `PR_SEARCH_KEY` binary payload as printable text (e.g., `SMTP:user@host`)
/// when all non-NUL bytes are printable ASCII.
pub fn decode_printable_search_key(bytes: &[u8], max_text_bytes: usize) -> Option<String> {
    let trimmed = strip_trailing_nuls(bytes);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        let text = std::str::from_utf8(trimmed).ok()?;
        Some(truncate_utf8(text, max_text_bytes).to_owned())
    } else {
        None
    }
}

fn strip_trailing_nuls(mut bytes: &[u8]) -> &[u8] {
    while let Some(&0) = bytes.last() {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn cp1252_to_char(byte: u8) -> char {
    const CP1252_80_9F: [char; 32] = [
        '\u{20AC}', '\u{FFFD}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{FFFD}',
        '\u{017D}', '\u{FFFD}', '\u{FFFD}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{FFFD}', '\u{017E}', '\u{0178}',
    ];
    match byte {
        0x80..=0x9F => CP1252_80_9F[(byte - 0x80) as usize],
        _ => char::from(byte),
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn pos(&self) -> usize {
        self.offset
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn read_slice(&mut self, len: usize, label: &str) -> Result<&'a [u8], PluginError> {
        let end = self.offset.checked_add(len).ok_or_else(|| {
            PluginError::Malformed(format!("offset overflow while reading {label}"))
        })?;
        if end > self.bytes.len() {
            return Err(PluginError::Malformed(format!(
                "unexpected EOF while reading {label} at offset {} (needed {len} bytes, {} remain)",
                self.offset,
                self.remaining()
            )));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self, label: &str) -> Result<[u8; N], PluginError> {
        let slice = self.read_slice(N, label)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u16_le(&mut self, label: &str) -> Result<u16, PluginError> {
        Ok(u16::from_le_bytes(self.read_array::<2>(label)?))
    }

    fn read_i16_le(&mut self, label: &str) -> Result<i16, PluginError> {
        Ok(i16::from_le_bytes(self.read_array::<2>(label)?))
    }

    fn read_u32_le(&mut self, label: &str) -> Result<u32, PluginError> {
        Ok(u32::from_le_bytes(self.read_array::<4>(label)?))
    }

    fn read_i32_le(&mut self, label: &str) -> Result<i32, PluginError> {
        Ok(i32::from_le_bytes(self.read_array::<4>(label)?))
    }

    fn read_u64_le(&mut self, label: &str) -> Result<u64, PluginError> {
        Ok(u64::from_le_bytes(self.read_array::<8>(label)?))
    }

    fn read_i64_le(&mut self, label: &str) -> Result<i64, PluginError> {
        Ok(i64::from_le_bytes(self.read_array::<8>(label)?))
    }
}
