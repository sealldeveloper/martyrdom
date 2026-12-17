//! Bounded live strings extraction for the native inspector.
//!
//! A page inspects at most 64 KiB of new logical bytes, with 16 KiB of
//! context on each side. It does not index or search an entire evidence file;
//! absence from one page is never evidence that a string is absent elsewhere.
//! The caller supplies a case-scoped, deletion-leased bounded byte reader.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    content::ContentSlice,
    error::{AppError, AppResult},
};

pub const WINDOW_BYTES: u64 = 65_536;
pub const BOUNDARY_BYTES: u64 = 16_384;
const MAXIMUM_CHARACTERS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StringEncoding {
    Latin1,
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl StringEncoding {
    pub fn label(self) -> &'static str {
        match self {
            Self::Latin1 => "latin-1",
            Self::Utf8 => "utf-8",
            Self::Utf16Le => "utf-16le",
            Self::Utf16Be => "utf-16be",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StringsQuery {
    pub minimum_length: usize,
    pub encodings: Vec<StringEncoding>,
    /// Empty selects every script. Unknown names select no rows.
    pub scripts: Vec<String>,
    pub search: String,
    pub page_size: usize,
}

impl Default for StringsQuery {
    fn default() -> Self {
        Self {
            minimum_length: 4,
            encodings: vec![
                StringEncoding::Latin1,
                StringEncoding::Utf8,
                StringEncoding::Utf16Le,
                StringEncoding::Utf16Be,
            ],
            scripts: Vec::new(),
            search: String::new(),
            page_size: 200,
        }
    }
}

impl StringsQuery {
    fn normalized(mut self) -> Self {
        self.minimum_length = self.minimum_length.clamp(2, MAXIMUM_CHARACTERS);
        self.page_size = self.page_size.clamp(1, 500);
        self.search = self.search.trim().chars().take(512).collect();
        self.encodings.sort_by_key(|encoding| match encoding {
            StringEncoding::Latin1 => 0,
            StringEncoding::Utf8 => 1,
            StringEncoding::Utf16Le => 2,
            StringEncoding::Utf16Be => 3,
        });
        self.encodings.dedup();
        if self.encodings.is_empty() {
            self.encodings.push(StringEncoding::Latin1);
        }
        self.scripts.sort();
        self.scripts.dedup();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractedString {
    pub byte_offset: u64,
    pub byte_length: usize,
    pub text: String,
    pub encoding: StringEncoding,
    pub scripts: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StringsPage {
    pub items: Vec<ExtractedString>,
    pub next_cursor: Option<String>,
    /// Absolute bytes scanned in the requested file, not an estimate of hits.
    pub scanned_bytes: u64,
}

fn cursor_error() -> AppError {
    AppError::BadRequest("invalid or stale strings cursor".into())
}

fn fingerprint(case_id: &str, file_id: &str, query: &StringsQuery) -> String {
    let mut hash = Sha256::new();
    for part in [
        case_id,
        file_id,
        &query.minimum_length.to_string(),
        &query.page_size.to_string(),
        &query.search,
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    for encoding in &query.encodings {
        hash.update(encoding.label().as_bytes());
        hash.update([0]);
    }
    hash.update([0xff]);
    for script in &query.scripts {
        hash.update((script.len() as u64).to_be_bytes());
        hash.update(script.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

fn decode_cursor(cursor: Option<&str>, digest: &str) -> AppResult<(u64, usize, Option<u64>)> {
    let Some(cursor) = cursor else {
        return Ok((0, 0, None));
    };
    if cursor.len() > 128 {
        return Err(cursor_error());
    }
    let mut parts = cursor.split(':');
    if parts.next() != Some("range-v2") {
        return Err(cursor_error());
    }
    let parse = |part: Option<&str>| -> AppResult<u64> {
        let part = part.ok_or_else(cursor_error)?;
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(cursor_error());
        }
        part.parse().map_err(|_| cursor_error())
    };
    let offset = parse(parts.next())?;
    let skip = usize::try_from(parse(parts.next())?).map_err(|_| cursor_error())?;
    let total = parse(parts.next())?;
    if skip > 200_000 || parts.next() != Some(digest) || parts.next().is_some() {
        return Err(cursor_error());
    }
    Ok((offset, skip, Some(total)))
}

fn cursor(offset: u64, skip: usize, total: u64, digest: &str) -> String {
    format!("range-v2:{offset}:{skip}:{total}:{digest}")
}

/// Calls `read` exactly once for each page and refuses any short/clamped read.
/// `read` MUST implement a case-scoped, deletion-leased evidence operation;
/// never pass a raw filesystem reader. No bytes or host paths escape the page.
/// The cursor is query/case/file/size-bound, not a frozen evidence snapshot;
/// the evidence reader itself must detect changed sources.
pub(crate) fn read_strings_page(
    case_id: &str,
    file_id: &str,
    query: StringsQuery,
    cursor_value: Option<&str>,
    mut read: impl FnMut(u64, u64) -> AppResult<ContentSlice>,
) -> AppResult<StringsPage> {
    if query.encodings.len() > 32
        || query.scripts.len() > 32
        || query.scripts.iter().any(|script| script.len() > 64)
    {
        return Err(AppError::BadRequest(
            "strings filters exceed safe limits".into(),
        ));
    }
    let query = query.normalized();
    let digest = fingerprint(case_id, file_id, &query);
    let (logical_start, skip, expected_total) = decode_cursor(cursor_value, &digest)?;
    let read_start = logical_start.saturating_sub(BOUNDARY_BYTES);
    let wanted_end = logical_start
        .saturating_add(WINDOW_BYTES)
        .saturating_add(BOUNDARY_BYTES);
    let wanted_length = wanted_end
        .checked_sub(read_start)
        .ok_or_else(cursor_error)?;
    if wanted_length > WINDOW_BYTES + BOUNDARY_BYTES * 2 {
        return Err(cursor_error());
    }
    // Even an empty file must go through the scoped reader to validate the
    // requested case/file, rather than returning an empty page for a bad ID.
    let slice = read(read_start, wanted_length)?;
    if slice.offset != read_start && !(read_start == 0 && slice.total == 0 && slice.offset == 0) {
        return Err(AppError::Conflict(
            "the evidence range changed during strings preview".into(),
        ));
    }
    if expected_total.is_some_and(|previous| previous != slice.total) {
        return Err(AppError::Conflict(
            "the evidence size changed during strings pagination".into(),
        ));
    }
    if logical_start > slice.total || (logical_start == slice.total && skip != 0) {
        return Err(cursor_error());
    }
    let expected_bytes = slice.total.saturating_sub(read_start).min(wanted_length);
    if slice.bytes.len() as u64 != expected_bytes {
        return Err(AppError::Unavailable(
            "bounded strings preview was shortened by the configured evidence read limit".into(),
        ));
    }
    let logical_end = slice.total.min(logical_start.saturating_add(WINDOW_BYTES));
    let read_end = read_start + slice.bytes.len() as u64;
    let mut matches = Vec::new();
    for encoding in &query.encodings {
        matches.extend(extract(
            &slice.bytes,
            read_start,
            logical_start,
            logical_end,
            query.minimum_length,
            *encoding,
        ));
    }
    // Match the web range adapter: UTF-8 claims printable non-ASCII runs,
    // Latin-1 still claims ASCII but does not duplicate valid UTF-8 bytes.
    if query.encodings.contains(&StringEncoding::Utf8)
        && query.encodings.contains(&StringEncoding::Latin1)
    {
        matches.retain(|item| {
            if item.encoding == StringEncoding::Utf8 {
                item.text.chars().any(|ch| ch as u32 > 127)
            } else if item.encoding == StringEncoding::Latin1
                && item.text.chars().any(|ch| ch as u32 >= 128)
            {
                let begin = (item.byte_offset - read_start) as usize;
                std::str::from_utf8(&slice.bytes[begin..begin + item.byte_length]).is_err()
            } else {
                true
            }
        });
    }
    let needle = query.search.to_lowercase();
    matches.retain(|item| {
        item.byte_offset >= logical_start
            && item.byte_offset < logical_end
            && (query.scripts.is_empty()
                || item
                    .scripts
                    .iter()
                    .any(|script| query.scripts.contains(script)))
            && (needle.is_empty() || item.text.to_lowercase().contains(&needle))
    });
    matches.sort_by(|a, b| {
        a.byte_offset
            .cmp(&b.byte_offset)
            .then_with(|| a.encoding.label().cmp(b.encoding.label()))
            .then_with(|| a.text.cmp(&b.text))
    });
    if skip > matches.len() {
        return Err(cursor_error());
    }
    let total_matches = matches.len();
    let end = total_matches.min(skip + query.page_size);
    let mut items: Vec<ExtractedString> = matches.drain(skip..end).collect();
    for item in &mut items {
        item.truncated |= item.byte_offset.saturating_add(item.byte_length as u64) >= read_end
            && read_end < slice.total;
    }
    let next_cursor = if end < total_matches {
        Some(cursor(logical_start, end, slice.total, &digest))
    } else if logical_end < slice.total {
        Some(cursor(logical_end, 0, slice.total, &digest))
    } else {
        None
    };
    Ok(StringsPage {
        items,
        next_cursor,
        scanned_bytes: logical_end,
    })
}

fn printable(cp: u32) -> bool {
    (cp >= 0x20 && !(0x7f..0xa0).contains(&cp)) && char::from_u32(cp).is_some()
}
fn latin_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte) || byte >= 0xa0
}

fn decode(bytes: &[u8], pos: usize, encoding: StringEncoding) -> Option<(char, usize)> {
    match encoding {
        StringEncoding::Latin1 => {
            latin_printable(*bytes.get(pos)?).then(|| (char::from(bytes[pos]), 1))
        }
        StringEncoding::Utf8 => {
            let first = *bytes.get(pos)?;
            let width = match first {
                0..=0x7f => 1,
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return None,
            };
            let text = std::str::from_utf8(bytes.get(pos..pos + width)?).ok()?;
            let ch = text.chars().next()?;
            printable(ch as u32).then_some((ch, width))
        }
        StringEncoding::Utf16Le | StringEncoding::Utf16Be => {
            let unit = |index: usize| -> Option<u16> {
                let pair: [u8; 2] = bytes.get(index..index.checked_add(2)?)?.try_into().ok()?;
                Some(if encoding == StringEncoding::Utf16Le {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                })
            };
            let head = unit(pos)?;
            let (cp, width) = if (0xd800..=0xdbff).contains(&head) {
                let low = unit(pos + 2)?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return None;
                }
                (
                    0x10000 + ((head as u32 - 0xd800) << 10) + low as u32 - 0xdc00,
                    4,
                )
            } else if (0xdc00..=0xdfff).contains(&head) {
                return None;
            } else {
                (u32::from(head), 2)
            };
            printable(cp).then(|| (char::from_u32(cp).unwrap(), width))
        }
    }
}

fn extract(
    bytes: &[u8],
    base: u64,
    logical_start: u64,
    logical_end: u64,
    minimum: usize,
    encoding: StringEncoding,
) -> Vec<ExtractedString> {
    let mut output = Vec::new();
    let alignments: &[usize] =
        if matches!(encoding, StringEncoding::Utf16Le | StringEncoding::Utf16Be) {
            &[0, 1]
        } else {
            &[0]
        };
    for &alignment in alignments {
        let mut pos = alignment;
        let stride = if alignments.len() == 2 { 2 } else { 1 };
        while pos < bytes.len() {
            let Some((first_char, first_width)) = decode(bytes, pos, encoding) else {
                pos += stride;
                continue;
            };
            let begin = pos;
            let byte_offset = base + begin as u64;
            if byte_offset >= logical_end {
                break;
            }
            let mut count = 1usize;
            pos += first_width;
            while let Some((_, width)) = decode(bytes, pos, encoding) {
                count += 1;
                pos += width;
            }
            if count < minimum || byte_offset < logical_start {
                continue;
            }
            let mut text = String::with_capacity(count.min(MAXIMUM_CHARACTERS));
            text.push(first_char);
            let mut cursor = begin + first_width;
            let mut materialized = 1usize;
            while materialized < MAXIMUM_CHARACTERS && cursor < pos {
                let Some((character, width)) = decode(bytes, cursor, encoding) else {
                    break;
                };
                text.push(character);
                cursor += width;
                materialized += 1;
            }
            let scripts = detect_scripts(&text);
            output.push(ExtractedString {
                byte_offset,
                byte_length: pos - begin,
                text,
                encoding,
                scripts,
                truncated: count > MAXIMUM_CHARACTERS,
            });
        }
    }
    output
}

fn ranges(cp: u32, list: &[(u32, u32)]) -> bool {
    list.iter()
        .any(|(start, end)| (*start..=*end).contains(&cp))
}

fn detect_scripts(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut common = false;
    let mut other = false;
    for ch in text.chars() {
        let cp = ch as u32;
        if ch.is_whitespace()
            || ranges(
                cp,
                &[
                    (0x20, 0x40),
                    (0x5b, 0x60),
                    (0x7b, 0xbf),
                    (0x2000, 0x206f),
                    (0x20a0, 0x20cf),
                    (0x2100, 0x214f),
                ],
            )
        {
            common = true;
            continue;
        }
        let script = if ranges(
            cp,
            &[(0x41, 0x5a), (0x61, 0x7a), (0xc0, 0x24f), (0x1e00, 0x1eff)],
        ) {
            "latin"
        } else if ranges(cp, &[(0x400, 0x52f), (0x2de0, 0x2dff), (0xa640, 0xa69f)]) {
            "cyrillic"
        } else if ranges(cp, &[(0x370, 0x3ff), (0x1f00, 0x1fff)]) {
            "greek"
        } else if ranges(
            cp,
            &[
                (0x600, 0x6ff),
                (0x750, 0x77f),
                (0x8a0, 0x8ff),
                (0xfb50, 0xfdff),
                (0xfe70, 0xfeff),
            ],
        ) {
            "arabic"
        } else if ranges(cp, &[(0x590, 0x5ff), (0xfb1d, 0xfb4f)]) {
            "hebrew"
        } else if ranges(cp, &[(0x900, 0x97f), (0xa8e0, 0xa8ff)]) {
            "devanagari"
        } else if ranges(
            cp,
            &[
                (0x3400, 0x4dbf),
                (0x4e00, 0x9fff),
                (0xf900, 0xfaff),
                (0x20000, 0x323af),
            ],
        ) {
            "han"
        } else if (0x3040..=0x309f).contains(&cp) {
            "hiragana"
        } else if ranges(cp, &[(0x30a0, 0x30ff), (0x31f0, 0x31ff), (0xff65, 0xff9f)]) {
            "katakana"
        } else if ranges(cp, &[(0x1100, 0x11ff), (0x3130, 0x318f), (0xac00, 0xd7af)]) {
            "hangul"
        } else {
            other = true;
            continue;
        };
        if !found.iter().any(|existing| existing == script) {
            found.push(script.to_owned());
        }
    }
    if found.is_empty() && common {
        found.push("common".into());
    }
    if other {
        found.push("other".into());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_large_offsets_and_maximum_window_hold_without_unsafe_numeric_conversion() {
        let query = StringsQuery {
            encodings: vec![StringEncoding::Latin1],
            ..Default::default()
        };
        let start = (1u64 << 54) + 123;
        let total = start + WINDOW_BYTES + BOUNDARY_BYTES;
        let digest = fingerprint("case", "file", &query.clone().normalized());
        let cursor = cursor(start, 0, total, &digest);
        let mut calls = 0;
        let page = read_strings_page("case", "file", query, Some(&cursor), |offset, length| {
            calls += 1;
            assert!(length <= WINDOW_BYTES + BOUNDARY_BYTES * 2);
            let mut bytes = vec![0; length as usize];
            let index = (start + 3 - offset) as usize;
            bytes[index..index + 6].copy_from_slice(b"HELLO\0");
            Ok(ContentSlice {
                bytes,
                total,
                offset,
                mime_type: "application/octet-stream".into(),
                partial: true,
            })
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].byte_offset, start + 3);
        assert_eq!(page.items[0].text, "HELLO");
        assert_eq!(page.scanned_bytes, start + WINDOW_BYTES);
    }

    #[test]
    fn changed_total_invalidates_cursor_before_returning_any_records() {
        let query = StringsQuery {
            encodings: vec![StringEncoding::Latin1],
            ..Default::default()
        };
        let digest = fingerprint("case", "file", &query.clone().normalized());
        let cursor = cursor(0, 0, 10, &digest);
        let result = read_strings_page("case", "file", query, Some(&cursor), |offset, length| {
            assert_eq!(offset, 0);
            Ok(ContentSlice {
                bytes: vec![0; 11.min(length as usize)],
                total: 11,
                offset,
                mime_type: "application/octet-stream".into(),
                partial: true,
            })
        });
        assert!(matches!(result, Err(AppError::Conflict(_))));
    }

    #[test]
    fn rejected_or_clamped_range_does_not_supply_partial_strings() {
        let result = read_strings_page(
            "case",
            "file",
            StringsQuery::default(),
            None,
            |offset, _| {
                Ok(ContentSlice {
                    bytes: vec![0; 4],
                    total: WINDOW_BYTES + 1,
                    offset,
                    mime_type: "application/octet-stream".into(),
                    partial: true,
                })
            },
        );
        assert!(matches!(result, Err(AppError::Unavailable(_))));
    }

    #[test]
    fn strings_types_serialize_camel_case_and_default_partial_query() {
        let empty: StringsQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, StringsQuery::default());

        let partial: StringsQuery =
            serde_json::from_str(r#"{"minimumLength": 6, "search": "token"}"#).unwrap();
        assert_eq!(partial.minimum_length, 6);
        assert_eq!(partial.search, "token");
        assert_eq!(partial.encodings, StringsQuery::default().encodings);
        assert_eq!(partial.scripts, Vec::<String>::new());
        assert_eq!(partial.page_size, 200);

        let page = StringsPage {
            items: vec![ExtractedString {
                byte_offset: 128,
                byte_length: 10,
                text: "hello".into(),
                encoding: StringEncoding::Utf16Le,
                scripts: vec!["latin".into()],
                truncated: false,
            }],
            next_cursor: Some("cursor-1".into()),
            scanned_bytes: 1024,
        };
        let encoded = serde_json::to_value(&page).unwrap();
        assert_eq!(encoded["nextCursor"], "cursor-1");
        assert_eq!(encoded["scannedBytes"], 1024);
        assert_eq!(encoded["items"][0]["byteOffset"], 128);
        assert_eq!(encoded["items"][0]["byteLength"], 10);
        assert_eq!(encoded["items"][0]["encoding"], "utf16Le");
        let decoded: StringsPage = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, page);
    }
}
