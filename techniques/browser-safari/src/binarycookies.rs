use std::{
    fs::File,
    io::{BufReader, Read},
    path::Path,
    sync::atomic::AtomicBool,
};

use anyhow::{Context, Result, bail};
use byteorder::{BigEndian, ByteOrder, LittleEndian, ReadBytesExt};
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ParseLimits, ParseResult, Provenance, check_cancel, output_full,
    timestamp::{Encoding, add_timestamp},
    validate_input, warning,
};

const COOKIE_MAGIC: &[u8; 4] = b"cook";
const PAGE_MAGIC: u32 = 0x0000_0100;
const MAX_PAGES: usize = 100_000;
const MAX_PAGE_BYTES: usize = (isize::MAX - 1) as usize;
const MAX_COOKIES_PER_PAGE: usize = 1_000_000;
const MIN_COOKIE_BYTES: usize = 56;
const MAX_STRING_BYTES: usize = 1024 * 1024;

pub(crate) fn parse_binary_cookies(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    validate_input(path, limits, cancelled)?;
    let file_len = path.metadata()?.len();
    let mut reader = BufReader::new(
        File::open(path)
            .with_context(|| format!("open staged Safari cookies {}", path.display()))?,
    );
    let mut magic = [0_u8; 4];
    reader
        .read_exact(&mut magic)
        .context("read binarycookies magic")?;
    if &magic != COOKIE_MAGIC {
        bail!("Cookies.binarycookies did not begin with the cook magic");
    }
    let page_count = reader
        .read_u32::<BigEndian>()
        .context("read binarycookies page count")? as usize;
    if page_count > MAX_PAGES {
        bail!("binarycookies page count {page_count} exceeds limit {MAX_PAGES}");
    }
    let header_bytes = 8_u64
        .checked_add((page_count as u64).saturating_mul(4))
        .context("binarycookies header length overflow")?;
    if header_bytes > file_len {
        bail!("binarycookies page table extends past end of file");
    }

    let mut page_sizes = Vec::with_capacity(page_count);
    let mut described_bytes = header_bytes;
    for _ in 0..page_count {
        let size = reader
            .read_u32::<BigEndian>()
            .context("read binarycookies page size")? as usize;
        if size < 12 || size > MAX_PAGE_BYTES {
            bail!("binarycookies page size {size} is outside safe bounds");
        }
        described_bytes = described_bytes
            .checked_add(size as u64)
            .context("binarycookies described length overflow")?;
        if described_bytes > file_len {
            bail!("binarycookies page table describes bytes past end of file");
        }
        page_sizes.push(size);
    }

    let mut result = ParseResult::default();
    let mut sequence = 0_i64;
    progress(
        0,
        Some(page_count as u64),
        "Parsing Safari binary cookie pages",
    );
    for (page_index, page_size) in page_sizes.into_iter().enumerate() {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let mut page = vec![0_u8; page_size];
        reader
            .read_exact(&mut page)
            .with_context(|| format!("read binarycookies page {page_index}"))?;
        parse_page(
            &page,
            page_index,
            &mut sequence,
            limits,
            cancelled,
            &mut result,
        )?;
        progress(
            (page_index + 1) as u64,
            Some(page_count as u64),
            "Parsing Safari binary cookie pages",
        );
    }
    if described_bytes < file_len {
        result.warnings.push(warning(
            "TRAILING_DATA",
            "Cookies.binarycookies contained trailing bytes after its declared pages",
        ));
    }
    progress(
        page_count as u64,
        Some(page_count as u64),
        "Parsed Safari binary cookies",
    );
    Ok(result)
}

fn parse_page(
    page: &[u8],
    page_index: usize,
    sequence: &mut i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
) -> Result<()> {
    if page.len() < 12 || BigEndian::read_u32(&page[..4]) != PAGE_MAGIC {
        result.warnings.push(warning(
            "MALFORMED_COOKIE_PAGE",
            &format!("binarycookies page {page_index} had an invalid header and was skipped"),
        ));
        return Ok(());
    }
    let count = LittleEndian::read_u32(&page[4..8]) as usize;
    if count > MAX_COOKIES_PER_PAGE {
        result.warnings.push(warning(
            "MALFORMED_COOKIE_PAGE",
            &format!("binarycookies page {page_index} declared too many cookies"),
        ));
        return Ok(());
    }
    let offsets_end = match 8_usize.checked_add(count.saturating_mul(4)) {
        Some(value) if value <= page.len().saturating_sub(4) => value,
        _ => {
            result.warnings.push(warning(
                "MALFORMED_COOKIE_PAGE",
                &format!("binarycookies page {page_index} had a truncated offset table"),
            ));
            return Ok(());
        }
    };

    for index in 0..count {
        check_cancel(cancelled)?;
        if output_full(result, limits) {
            return Ok(());
        }
        let slot = 8 + index * 4;
        let offset = LittleEndian::read_u32(&page[slot..slot + 4]) as usize;
        match parse_cookie(page, offset) {
            Ok(cookie) => {
                *sequence += 1;
                let mut attributes = Map::new();
                attributes.insert("domain".into(), Value::String(cookie.domain));
                attributes.insert("name".into(), Value::String(cookie.name));
                attributes.insert("path".into(), Value::String(cookie.path));
                attributes.insert("value".into(), Value::String(cookie.value));
                attributes.insert("value_present".into(), json!(cookie.value_length > 0));
                attributes.insert("value_length".into(), json!(cookie.value_length));
                attributes.insert("raw_flags".into(), Value::String(cookie.flags.to_string()));
                attributes.insert("is_secure".into(), json!(cookie.flags & 0x1 != 0));
                attributes.insert("is_http_only".into(), json!(cookie.flags & 0x4 != 0));
                let expiry = add_timestamp(
                    &mut attributes,
                    "expiry",
                    cookie.expiry.to_string(),
                    format!(
                        "Cookies.binarycookies/page[{page_index}]/record@{offset}.expiry"
                    ),
                    Encoding::CocoaSeconds,
                    Some("raw_expiry_cfabsolute_time"),
                );
                let timestamp = add_timestamp(
                    &mut attributes,
                    "creation",
                    cookie.creation.to_string(),
                    format!(
                        "Cookies.binarycookies/page[{page_index}]/record@{offset}.creation"
                    ),
                    Encoding::CocoaSeconds,
                    Some("raw_creation_cfabsolute_time"),
                );
                if let Some(expiry) = expiry {
                    attributes.insert("expires_at".into(), Value::String(expiry));
                }
                attributes.insert("page_index".into(), json!(page_index));
                attributes.insert("page_cookie_index".into(), json!(index));
                attributes.insert("cookie_offset".into(), json!(offset));
                attributes.insert("record_size".into(), json!(cookie.record_size));
                result.artifacts.push(Artifact {
                    artifact_type: "web.cookie".into(),
                    category: "data".into(),
                    timestamp,
                    attributes,
                    provenance: Provenance {
                        table: format!("Cookies.binarycookies/page[{page_index}]"),
                        rowid: json!(*sequence),
                        schema_version: 1,
                        columns: vec![
                            "domain".into(),
                            "name".into(),
                            "path".into(),
                            "value".into(),
                            "flags".into(),
                            "expiry".into(),
                            "creation".into(),
                        ],
                    },
                    sensitivity: "secret".into(),
                });
            }
            Err(message) => result.warnings.push(warning(
                "MALFORMED_COOKIE_RECORD",
                &format!(
                    "binarycookies page {page_index} cookie {index} at offset {offset} was skipped: {message}"
                ),
            )),
        }
    }
    debug_assert!(offsets_end <= page.len());
    Ok(())
}

struct ParsedCookie {
    record_size: usize,
    flags: u32,
    domain: String,
    name: String,
    path: String,
    value: String,
    value_length: usize,
    expiry: f64,
    creation: f64,
}

fn parse_cookie(page: &[u8], offset: usize) -> std::result::Result<ParsedCookie, &'static str> {
    if offset > page.len().saturating_sub(4) {
        return Err("record offset was outside page");
    }
    let size = LittleEndian::read_u32(&page[offset..offset + 4]) as usize;
    if size < MIN_COOKIE_BYTES || size > page.len().saturating_sub(offset) {
        return Err("record size was outside page");
    }
    let record = &page[offset..offset + size];
    let flags = LittleEndian::read_u32(&record[8..12]);
    let domain_offset = LittleEndian::read_u32(&record[16..20]) as usize;
    let name_offset = LittleEndian::read_u32(&record[20..24]) as usize;
    let path_offset = LittleEndian::read_u32(&record[24..28]) as usize;
    let value_offset = LittleEndian::read_u32(&record[28..32]) as usize;
    let expiry = LittleEndian::read_f64(&record[40..48]);
    let creation = LittleEndian::read_f64(&record[48..56]);
    if !expiry.is_finite() || !creation.is_finite() {
        return Err("record timestamp was not finite");
    }
    let (value, value_length) = nul_utf8_string(record, value_offset)?;
    Ok(ParsedCookie {
        record_size: size,
        flags,
        domain: nul_string(record, domain_offset)?,
        name: nul_string(record, name_offset)?,
        path: nul_string(record, path_offset)?,
        value,
        value_length,
        expiry,
        creation,
    })
}

fn nul_string(record: &[u8], offset: usize) -> std::result::Result<String, &'static str> {
    let len = nul_string_length(record, offset)?;
    Ok(String::from_utf8_lossy(&record[offset..offset + len]).into_owned())
}

fn nul_utf8_string(
    record: &[u8],
    offset: usize,
) -> std::result::Result<(String, usize), &'static str> {
    let len = nul_string_length(record, offset)?;
    let value = std::str::from_utf8(&record[offset..offset + len])
        .map_err(|_| "string was not valid UTF-8")?
        .to_owned();
    Ok((value, len))
}

fn nul_string_length(record: &[u8], offset: usize) -> std::result::Result<usize, &'static str> {
    if offset >= record.len() {
        return Err("string offset was outside record");
    }
    let tail = &record[offset..];
    let len = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or("string was not NUL terminated")?;
    if len > MAX_STRING_BYTES {
        return Err("string exceeded safe length");
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, sync::atomic::AtomicBool};
    use tempfile::tempdir;

    fn cookie_record() -> Vec<u8> {
        let domain = b".example.test\0";
        let name = b"sid\0";
        let path = b"/\0";
        let value = b"secret-value\0";
        let fixed = 56;
        let domain_offset = fixed;
        let name_offset = domain_offset + domain.len();
        let path_offset = name_offset + name.len();
        let value_offset = path_offset + path.len();
        let size = value_offset + value.len();
        let mut record = vec![0_u8; size];
        LittleEndian::write_u32(&mut record[0..4], size as u32);
        LittleEndian::write_u32(&mut record[8..12], 5);
        LittleEndian::write_u32(&mut record[16..20], domain_offset as u32);
        LittleEndian::write_u32(&mut record[20..24], name_offset as u32);
        LittleEndian::write_u32(&mut record[24..28], path_offset as u32);
        LittleEndian::write_u32(&mut record[28..32], value_offset as u32);
        LittleEndian::write_f64(&mut record[40..48], 800_000_000.0);
        LittleEndian::write_f64(&mut record[48..56], 700_000_000.0);
        record[domain_offset..name_offset].copy_from_slice(domain);
        record[name_offset..path_offset].copy_from_slice(name);
        record[path_offset..value_offset].copy_from_slice(path);
        record[value_offset..].copy_from_slice(value);
        record
    }

    fn fixture() -> Vec<u8> {
        let record = cookie_record();
        let offset = 16;
        let mut page = vec![0_u8; offset + record.len()];
        BigEndian::write_u32(&mut page[0..4], PAGE_MAGIC);
        LittleEndian::write_u32(&mut page[4..8], 1);
        LittleEndian::write_u32(&mut page[8..12], offset as u32);
        page[offset..].copy_from_slice(&record);
        let mut file = Vec::new();
        file.extend_from_slice(COOKIE_MAGIC);
        file.extend_from_slice(&1_u32.to_be_bytes());
        file.extend_from_slice(&(page.len() as u32).to_be_bytes());
        file.extend_from_slice(&page);
        file
    }

    #[test]
    fn parses_bounded_binary_cookie() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("Cookies.binarycookies");
        fs::write(&path, fixture()).unwrap();
        let parsed = parse_binary_cookies(
            &path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        let expected: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/binary_cookie_expected.json"
        ))
        .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
        let artifact = &parsed.artifacts[0];
        assert_eq!(artifact.artifact_type, "web.cookie");
        assert_eq!(artifact.sensitivity, "secret");
        assert_eq!(artifact.attributes["domain"], ".example.test");
        assert_eq!(artifact.attributes["value"], "secret-value");
        assert_eq!(artifact.attributes["value_length"], 12);
        assert!(artifact.attributes.get("value_omitted").is_none());
        assert!(
            serde_json::to_string(&parsed)
                .unwrap()
                .contains("secret-value")
        );
        assert_eq!(artifact.attributes["is_secure"], true);
        assert_eq!(artifact.attributes["is_http_only"], true);

        let mixed_path = dir.path().join("cOoKiEs.BiNaRyCoOkIeS");
        fs::write(&mixed_path, fixture()).unwrap();
        let mixed = crate::parse_input(
            &mixed_path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(mixed.artifacts.len(), 1);
        assert_eq!(mixed.artifacts[0].artifact_type, "web.cookie");
    }

    #[test]
    fn reads_cookie_values_as_exact_bounded_utf8() {
        let (value, length) = nul_utf8_string("café\0trailing".as_bytes(), 0).unwrap();
        assert_eq!(value, "café");
        assert_eq!(length, 5);

        let (empty, empty_length) = nul_utf8_string(b"\0", 0).unwrap();
        assert_eq!(empty, "");
        assert_eq!(empty_length, 0);

        assert_eq!(
            nul_utf8_string(&[0xff, 0], 0).unwrap_err(),
            "string was not valid UTF-8"
        );
        let oversized = vec![b'x'; MAX_STRING_BYTES + 1];
        assert_eq!(
            nul_utf8_string(&[oversized, vec![0]].concat(), 0).unwrap_err(),
            "string exceeded safe length"
        );
    }

    #[test]
    fn rejects_truncated_page_table() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("Cookies.binarycookies");
        fs::write(&path, b"cook\0\0\0\x02\0\0\0\x10").unwrap();
        assert!(
            parse_binary_cookies(
                &path,
                &ParseLimits::default(),
                &AtomicBool::new(false),
                |_, _, _| {},
            )
            .is_err()
        );
    }
}
