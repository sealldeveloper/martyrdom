//! Pure, bounded byte-pattern search for the native Hex inspector and headless
//! `NativeCore` callers.
//!
//! `ByteSearch` is pure and accepts caller-supplied byte windows without I/O.
//! `search_file` drives a bounded 16 MiB scan over `NativeCore::read_file_range`
//! in chunks of at most 256 KiB. Matches must be wholly contained in the scanned
//! bytes (including across window edges).

use martyrdom_api::{AppError, NativeCore};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_SEARCH_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_PATTERN_BYTES: usize = 4096;
pub const MAX_SEARCH_CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SearchMode {
    Hex,
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSearchPattern {
    pub mode: SearchMode,
    pub bytes: Vec<u8>,
    /// Lowercase, space-separated bytes for hex; the unmodified payload for text.
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchError {
    EmptyPattern,
    InvalidPrefix,
    InvalidHex,
    PatternTooLong,
    InvalidChunkSize,
    UnexpectedWindow,
    WindowTooLarge,
    OffsetOverflow,
}

impl fmt::Display for SearchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyPattern => "Enter bytes or text to find",
            Self::InvalidPrefix => "Search prefix must be 'hex:' or 'text:'",
            Self::InvalidHex => {
                "Hex search must contain complete byte pairs, for example: hex: 4d 5a 90 00"
            }
            Self::PatternTooLong => "Search patterns are limited to 4096 bytes",
            Self::InvalidChunkSize => "Search chunk size must be between 1 and 262144 bytes",
            Self::UnexpectedWindow => "Search window does not match the next requested offset",
            Self::WindowTooLarge => "Search window exceeds its requested length or search boundary",
            Self::OffsetOverflow => "Search byte offset exceeds the unsigned 64-bit range",
        };
        f.write_str(message)
    }
}

impl std::error::Error for SearchError {}

fn separator(character: char) -> bool {
    character.is_whitespace() || matches!(character, ',' | ':' | ';' | '_' | '-')
}

fn parse_hex_bytes(input: &str) -> Result<Vec<u8>, SearchError> {
    let mut bytes = Vec::new();
    let mut high_nibble = None;
    let mut characters = input.chars().peekable();
    while let Some(character) = characters.next() {
        if (character == '0' || character == '\\')
            && characters
                .peek()
                .is_some_and(|next| *next == 'x' || *next == 'X')
        {
            characters.next();
        } else if separator(character) {
            continue;
        } else if character.is_ascii_hexdigit() {
            let nibble = character.to_digit(16).expect("ASCII hex digit") as u8;
            if let Some(high) = high_nibble.take() {
                if bytes.len() == MAX_PATTERN_BYTES {
                    return Err(SearchError::PatternTooLong);
                }
                bytes.push((high << 4) | nibble);
            } else {
                high_nibble = Some(nibble);
            }
        } else {
            return Err(SearchError::InvalidHex);
        }
    }
    if bytes.is_empty() || high_nibble.is_some() {
        return Err(SearchError::InvalidHex);
    }
    Ok(bytes)
}

fn looks_like_hex(input: &str) -> bool {
    if input.is_empty()
        || input.chars().next().is_some_and(separator)
        || input.chars().last().is_some_and(separator)
    {
        return false;
    }
    input
        .split(separator)
        .filter(|part| !part.is_empty())
        .all(|part| {
            let digits = if part.len() >= 2
                && (part.starts_with("0x")
                    || part.starts_with("0X")
                    || part.starts_with("\\x")
                    || part.starts_with("\\X"))
            {
                &part[2..]
            } else {
                part
            };
            digits.len() == 2 && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
        })
}

fn format_hex_label(bytes: &[u8]) -> String {
    let mut label = String::with_capacity(bytes.len() * 3 - 1);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            label.push(' ');
        }
        use fmt::Write;
        write!(label, "{byte:02x}").expect("writing into a String cannot fail");
    }
    label
}

/// Parse the web viewer's `hex:`, `text:`, `utf8:`, `utf-8:` and implicit forms.
/// Explicit hex permits separators within pairs and repeated `0x`/`\\x`
/// markers; implicit hex requires complete two-digit tokens. Text is UTF-8,
/// and whitespace *after* an explicit text prefix belongs to the pattern.
/// The byte cap applies before allocating text or more than 4096 hex bytes.
pub fn parse_search_pattern(input: &str) -> Result<ParsedSearchPattern, SearchError> {
    let normalized = input.trim();
    if normalized.is_empty() {
        return Err(SearchError::EmptyPattern);
    }
    let (mode, payload) = match normalized.find(':') {
        Some(colon) if colon > 0 => {
            let prefix = normalized[..colon].trim();
            let payload = &normalized[colon + 1..];
            if prefix.eq_ignore_ascii_case("hex") {
                (SearchMode::Hex, payload)
            } else if prefix.eq_ignore_ascii_case("text")
                || prefix.eq_ignore_ascii_case("utf8")
                || prefix.eq_ignore_ascii_case("utf-8")
            {
                (SearchMode::Text, payload)
            } else {
                return Err(SearchError::InvalidPrefix);
            }
        }
        _ if looks_like_hex(normalized) => (SearchMode::Hex, normalized),
        _ => (SearchMode::Text, normalized),
    };
    match mode {
        SearchMode::Hex => {
            let bytes = parse_hex_bytes(payload)?;
            let label = format_hex_label(&bytes);
            Ok(ParsedSearchPattern { mode, bytes, label })
        }
        SearchMode::Text => {
            if payload.is_empty() {
                return Err(SearchError::EmptyPattern);
            }
            if payload.len() > MAX_PATTERN_BYTES {
                return Err(SearchError::PatternTooLong);
            }
            Ok(ParsedSearchPattern {
                mode,
                bytes: payload.as_bytes().to_vec(),
                label: payload.to_owned(),
            })
        }
    }
}

/// Parse a search query using an explicit `SearchMode` rather than inferring
/// from prefixes or token shape. In `SearchMode::Hex`, an optional leading
/// `hex:` prefix is accepted.
pub fn parse_search_pattern_with_mode(
    query: &str,
    mode: SearchMode,
) -> Result<ParsedSearchPattern, SearchError> {
    match mode {
        SearchMode::Hex => {
            let trimmed = query.trim();
            if trimmed.is_empty() {
                return Err(SearchError::EmptyPattern);
            }
            let payload = if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("hex:") {
                &trimmed[4..]
            } else {
                trimmed
            };
            let bytes = parse_hex_bytes(payload)?;
            let label = format_hex_label(&bytes);
            Ok(ParsedSearchPattern { mode, bytes, label })
        }
        SearchMode::Text => {
            if query.is_empty() {
                return Err(SearchError::EmptyPattern);
            }
            if query.len() > MAX_PATTERN_BYTES {
                return Err(SearchError::PatternTooLong);
            }
            Ok(ParsedSearchPattern {
                mode,
                bytes: query.as_bytes().to_vec(),
                label: query.to_owned(),
            })
        }
    }
}

/// Like the web viewer, begin at the byte after the selected range's inclusive
/// end, or at the currently displayed range if nothing is selected. `None`
/// means the selection ends at `u64::MAX` and there is no representable next
/// offset; do not wrap to zero.
pub fn start_after_selection(selected_end: Option<u64>, range_start: u64) -> Option<u64> {
    selected_end.map_or(Some(range_start), |end| end.checked_add(1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchWindow {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchMatch {
    pub start: u64,
    /// Inclusive final byte, for native/web selection parity.
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HexSearchReport {
    pub matches: Vec<SearchMatch>,
    pub scanned_bytes: u64,
    pub truncated: bool,
    pub canceled: bool,
}

fn build_kmp_prefix(pattern: &[u8]) -> Vec<usize> {
    let mut prefix = vec![0; pattern.len()];
    let mut length = 0;
    for index in 1..pattern.len() {
        while length != 0 && pattern[index] != pattern[length] {
            length = prefix[length - 1];
        }
        if pattern[index] == pattern[length] {
            length += 1;
        }
        prefix[index] = length;
    }
    prefix
}

#[inline]
fn word_has_byte(word: u64, splat: u64) -> u64 {
    let xored = word ^ splat;
    xored.wrapping_sub(0x0101_0101_0101_0101) & !xored & 0x8080_8080_8080_8080
}

#[inline]
fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    let splat = u64::from_le_bytes([needle; 8]);
    let mut offset = 0;
    let mut blocks = haystack.chunks_exact(32);
    for block in &mut blocks {
        let m0 = word_has_byte(u64::from_le_bytes(block[0..8].try_into().unwrap()), splat);
        let m1 = word_has_byte(u64::from_le_bytes(block[8..16].try_into().unwrap()), splat);
        let m2 = word_has_byte(u64::from_le_bytes(block[16..24].try_into().unwrap()), splat);
        let m3 = word_has_byte(u64::from_le_bytes(block[24..32].try_into().unwrap()), splat);
        if (m0 | m1 | m2 | m3) != 0 {
            if m0 != 0 {
                return Some(offset + (m0.trailing_zeros() >> 3) as usize);
            }
            if m1 != 0 {
                return Some(offset + 8 + (m1.trailing_zeros() >> 3) as usize);
            }
            if m2 != 0 {
                return Some(offset + 16 + (m2.trailing_zeros() >> 3) as usize);
            }
            return Some(offset + 24 + (m3.trailing_zeros() >> 3) as usize);
        }
        offset += 32;
    }
    let mut chunks = blocks.remainder().chunks_exact(8);
    for chunk in &mut chunks {
        let m = word_has_byte(u64::from_le_bytes(chunk.try_into().unwrap()), splat);
        if m != 0 {
            return Some(offset + (m.trailing_zeros() >> 3) as usize);
        }
        offset += 8;
    }
    chunks
        .remainder()
        .iter()
        .position(|&b| b == needle)
        .map(|i| offset + i)
}

/// Incremental KMP matcher. Only its bounded pattern and prefix table are
/// retained; byte windows themselves are never cached. An in-progress prefix
/// carries across contiguous short reads and chunk boundaries.
#[derive(Debug)]
pub struct ByteSearch {
    pattern: ParsedSearchPattern,
    prefix: Vec<usize>,
    matched: usize,
    start: u64,
    cursor: u64,
    end: u64,
    chunk_size: u64,
    finished: bool,
}

impl ByteSearch {
    /// `file_size` is an exclusive u64 endpoint when known. The search stops
    /// at the first of file EOF, 16 MiB consumed, and the largest representable
    /// exclusive endpoint (`u64::MAX`). `chunk_size` must be 1..=256 KiB.
    pub fn new(
        pattern: ParsedSearchPattern,
        start: u64,
        file_size: Option<u64>,
        chunk_size: usize,
    ) -> Result<Self, SearchError> {
        if pattern.bytes.is_empty() {
            return Err(SearchError::EmptyPattern);
        }
        if pattern.bytes.len() > MAX_PATTERN_BYTES {
            return Err(SearchError::PatternTooLong);
        }
        if !(1..=MAX_SEARCH_CHUNK_BYTES).contains(&chunk_size) {
            return Err(SearchError::InvalidChunkSize);
        }
        let prefix = build_kmp_prefix(&pattern.bytes);
        let end = start
            .saturating_add(MAX_SEARCH_BYTES)
            .min(file_size.unwrap_or(u64::MAX));
        Ok(Self {
            pattern,
            prefix,
            matched: 0,
            start,
            cursor: start,
            end,
            chunk_size: chunk_size as u64,
            finished: false,
        })
    }

    pub fn pattern(&self) -> &ParsedSearchPattern {
        &self.pattern
    }

    /// Number of input bytes accepted, including the final (matching) window.
    pub fn scanned_bytes(&self) -> u64 {
        self.cursor - self.start
    }

    pub fn next_window(&self) -> Option<SearchWindow> {
        if self.finished || self.cursor >= self.end {
            return None;
        }
        Some(SearchWindow {
            offset: self.cursor,
            length: (self.end - self.cursor).min(self.chunk_size),
        })
    }

    /// Accept an exact-offset response to `next_window`. A short read is fine;
    /// the next request begins after its actual bytes. An empty read stops to
    /// avoid infinite loops. A newly reported EOF can only shrink the bound.
    /// An invalid response leaves state unchanged so the caller can fail the
    /// search without accidentally using a forged or discontinuous window.
    pub fn accept_window(
        &mut self,
        offset: u64,
        bytes: &[u8],
        reported_total_size: Option<u64>,
    ) -> Result<Option<SearchMatch>, SearchError> {
        let request = self.next_window().ok_or(SearchError::UnexpectedWindow)?;
        if offset != request.offset {
            return Err(SearchError::UnexpectedWindow);
        }
        if bytes.len() as u64 > request.length {
            return Err(SearchError::WindowTooLarge);
        }
        let after = offset
            .checked_add(bytes.len() as u64)
            .ok_or(SearchError::OffsetOverflow)?;
        let end = self.end.min(reported_total_size.unwrap_or(u64::MAX));
        if !bytes.is_empty() && after > end {
            return Err(SearchError::WindowTooLarge);
        }
        self.end = end;
        if bytes.is_empty() {
            self.finished = true;
            return Ok(None);
        }
        self.cursor = after;
        let pat = self.pattern.bytes.as_slice();
        let pat_len = pat.len();
        let first = pat[0];
        let mut index = 0;
        while index < bytes.len() {
            if self.matched == 0 {
                let Some(rel) = find_byte_swar(&bytes[index..], first) else {
                    break;
                };
                index += rel;
                if pat_len == 1 {
                    let end = offset + index as u64;
                    self.matched = 1;
                    self.finished = true;
                    return Ok(Some(SearchMatch { start: end, end }));
                }
                self.matched = 1;
                index += 1;
                continue;
            }
            let byte = bytes[index];
            while self.matched != 0 && byte != pat[self.matched] {
                self.matched = self.prefix[self.matched - 1];
            }
            if byte == pat[self.matched] {
                self.matched += 1;
                if self.matched == pat_len {
                    let end = offset + index as u64;
                    let start = end - (pat_len as u64 - 1);
                    self.finished = true;
                    return Ok(Some(SearchMatch { start, end }));
                }
            }
            index += 1;
        }
        Ok(None)
    }
}

/// Search an indexed evidence file through `NativeCore::read_file_range`,
/// inspecting at most `MAX_SEARCH_BYTES` (16 MiB) starting at `start_offset`.
/// Returns up to `max_matches` non-overlapping matches in ascending offset order.
pub fn search_file(
    core: &NativeCore,
    case_id: &str,
    file_id: &str,
    query: &str,
    mode: SearchMode,
    start_offset: u64,
    max_matches: usize,
    canceled: Option<&dyn Fn() -> bool>,
) -> Result<HexSearchReport, String> {
    let pattern = parse_search_pattern_with_mode(query, mode).map_err(|e| e.to_string())?;
    if max_matches == 0 {
        return Ok(HexSearchReport {
            matches: Vec::new(),
            scanned_bytes: 0,
            truncated: false,
            canceled: false,
        });
    }

    let prefix = build_kmp_prefix(&pattern.bytes);
    let pat = pattern.bytes.as_slice();
    let pat_len = pat.len();
    let first = pat[0];
    let budget_end = start_offset.saturating_add(MAX_SEARCH_BYTES);
    let mut end = budget_end;
    let mut cursor = start_offset;
    let mut matched = 0usize;
    let mut matches = Vec::new();
    let mut reported_total: Option<u64> = None;
    let mut was_canceled = false;
    let mut truncated = false;

    while cursor < end {
        if canceled.is_some_and(|check| check()) {
            was_canceled = true;
            break;
        }
        let req_len = (end - cursor).min(MAX_SEARCH_CHUNK_BYTES as u64);
        let slice = match core.read_file_range(case_id, file_id, cursor, req_len) {
            Ok(slice) => slice,
            Err(AppError::RangeNotSatisfiable(_)) => break,
            Err(error) => return Err(error.to_string()),
        };
        if slice.offset != cursor {
            return Err(SearchError::UnexpectedWindow.to_string());
        }
        if slice.bytes.len() as u64 > req_len {
            return Err(SearchError::WindowTooLarge.to_string());
        }
        reported_total = Some(match reported_total {
            Some(prev) => prev.min(slice.total),
            None => slice.total,
        });
        end = end.min(slice.total);
        if slice.bytes.is_empty() {
            break;
        }
        let after = cursor
            .checked_add(slice.bytes.len() as u64)
            .ok_or_else(|| SearchError::OffsetOverflow.to_string())?;
        if after > end {
            return Err(SearchError::WindowTooLarge.to_string());
        }

        let offset = cursor;
        cursor = after;
        let bytes = slice.bytes.as_slice();
        let mut index = 0usize;
        while index < bytes.len() {
            if matched == 0 {
                let Some(rel) = find_byte_swar(&bytes[index..], first) else {
                    break;
                };
                index += rel;
                if pat_len == 1 {
                    let match_end = offset + index as u64;
                    matches.push(SearchMatch {
                        start: match_end,
                        end: match_end,
                    });
                    if matches.len() >= max_matches {
                        truncated = index + 1 < bytes.len()
                            || reported_total.is_some_and(|total| cursor < total);
                        break;
                    }
                    index += 1;
                    continue;
                }
                matched = 1;
                index += 1;
                continue;
            }
            let byte = bytes[index];
            while matched != 0 && byte != pat[matched] {
                matched = prefix[matched - 1];
            }
            if byte == pat[matched] {
                matched += 1;
                if matched == pat_len {
                    let match_end = offset + index as u64;
                    let match_start = match_end - (pat_len as u64 - 1);
                    matches.push(SearchMatch {
                        start: match_start,
                        end: match_end,
                    });
                    matched = 0;
                    if matches.len() >= max_matches {
                        truncated = index + 1 < bytes.len()
                            || reported_total.is_some_and(|total| cursor < total);
                        break;
                    }
                }
            }
            index += 1;
        }
        if matches.len() >= max_matches {
            break;
        }
    }

    if !was_canceled
        && !truncated
        && cursor >= budget_end
        && reported_total.is_some_and(|total| cursor < total)
    {
        truncated = true;
    }

    Ok(HexSearchReport {
        matches,
        scanned_bytes: cursor - start_offset,
        truncated,
        canceled: was_canceled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(input: &str) -> ParsedSearchPattern {
        parse_search_pattern(input).unwrap()
    }

    #[test]
    fn explicit_and_implicit_hex_follow_web_token_rules() {
        let parsed = pattern("  HeX: 0x4d, \\X5A; 9_0:00  ");
        assert_eq!(parsed.mode, SearchMode::Hex);
        assert_eq!(parsed.bytes, [0x4d, 0x5a, 0x90, 0]);
        assert_eq!(parsed.label, "4d 5a 90 00");
        assert_eq!(pattern("\\x4d \\x5a").bytes, b"MZ");
        assert_eq!(pattern("hex: a 1").bytes, [0xa1]);
        assert_eq!(pattern("hex: a0x1").bytes, [0xa1]);
        assert_eq!(pattern("De-Ad").bytes, [0xde, 0xad]);
        assert_eq!(pattern("0XDe,\\XaD").bytes, [0xde, 0xad]);
        assert_eq!(pattern("0xdead").mode, SearchMode::Text);
        assert_eq!(pattern("deadbeef").mode, SearchMode::Text);
        assert_eq!(pattern("a b").mode, SearchMode::Text);
    }

    #[test]
    fn explicit_mode_parser_respects_caller_mode() {
        let as_text = parse_search_pattern_with_mode("4d 5a", SearchMode::Text).unwrap();
        assert_eq!(as_text.mode, SearchMode::Text);
        assert_eq!(as_text.bytes, b"4d 5a");

        let as_hex = parse_search_pattern_with_mode("4d 5a", SearchMode::Hex).unwrap();
        assert_eq!(as_hex.mode, SearchMode::Hex);
        assert_eq!(as_hex.bytes, b"MZ");

        let prefixed_hex = parse_search_pattern_with_mode("hex: 4d 5a", SearchMode::Hex).unwrap();
        assert_eq!(prefixed_hex.bytes, b"MZ");
    }

    #[test]
    fn text_uses_utf8_and_retains_whitespace_after_explicit_prefix() {
        let parsed = pattern("utf-8: føø");
        assert_eq!(parsed.mode, SearchMode::Text);
        assert_eq!(parsed.bytes, " føø".as_bytes());
        assert_eq!(parsed.label, " føø");
        assert_eq!(pattern("utf8:MZ").bytes, b"MZ");
        assert_eq!(pattern("text: 4d 5a").bytes, b" 4d 5a");
        assert_eq!(pattern("  hello  ").bytes, b"hello");
        assert_eq!(pattern(":odd").bytes, b":odd");
    }

    #[test]
    fn parsing_rejects_malformed_inputs_and_caps_byte_count() {
        assert_eq!(
            parse_search_pattern("   ").unwrap_err(),
            SearchError::EmptyPattern
        );
        assert_eq!(
            parse_search_pattern("text:").unwrap_err(),
            SearchError::EmptyPattern
        );
        assert_eq!(
            parse_search_pattern("bytes: aa").unwrap_err(),
            SearchError::InvalidPrefix
        );
        for bad in ["hex:", "hex:abc", "hex: gg", "hex: 0x", "hex: \u{00e9}"] {
            assert_eq!(
                parse_search_pattern(bad).unwrap_err(),
                SearchError::InvalidHex,
                "{bad}"
            );
        }
        assert_eq!(
            pattern(&format!("hex:{}", "ff".repeat(4096))).bytes.len(),
            4096
        );
        assert_eq!(
            parse_search_pattern(&format!("hex:{}", "ff".repeat(4097))).unwrap_err(),
            SearchError::PatternTooLong
        );
        assert_eq!(
            pattern(&format!("text:{}", "é".repeat(2048))).bytes.len(),
            4096
        );
        assert_eq!(
            parse_search_pattern(&format!("text:{}", "é".repeat(2049))).unwrap_err(),
            SearchError::PatternTooLong
        );
        assert_eq!(
            parse_search_pattern(&"aa ".repeat(4097)).unwrap_err(),
            SearchError::PatternTooLong
        );
    }

    #[test]
    fn finds_first_match_including_both_sides_of_byte_window_boundary() {
        let mut search = ByteSearch::new(pattern("hex: de ad be ef"), 75, Some(100), 2).unwrap();
        assert_eq!(
            search.next_window(),
            Some(SearchWindow {
                offset: 75,
                length: 2
            })
        );
        assert_eq!(search.accept_window(75, &[0xde, 0xad], None), Ok(None));
        assert_eq!(
            search.next_window(),
            Some(SearchWindow {
                offset: 77,
                length: 2
            })
        );
        assert_eq!(
            search.accept_window(77, &[0xbe, 0xef], Some(100)),
            Ok(Some(SearchMatch { start: 75, end: 78 }))
        );
        assert_eq!(search.scanned_bytes(), 4);
        assert_eq!(search.next_window(), None);
        assert_eq!(
            search.accept_window(79, &[], None),
            Err(SearchError::UnexpectedWindow)
        );
    }

    #[test]
    fn overlapping_prefixes_find_the_earliest_complete_match() {
        let mut search = ByteSearch::new(pattern("text:aaaab"), 100, None, 3).unwrap();
        for (offset, bytes) in [(100, b"aaa".as_slice()), (103, b"aaa"), (106, b"abx")] {
            let result = search.accept_window(offset, bytes, None).unwrap();
            if offset == 106 {
                assert_eq!(
                    result,
                    Some(SearchMatch {
                        start: 103,
                        end: 107
                    })
                );
            } else {
                assert_eq!(result, None);
            }
        }
    }

    #[test]
    fn short_and_empty_reads_do_not_skip_bytes_or_loop() {
        let mut search = ByteSearch::new(pattern("text:MZ"), 0, None, 8).unwrap();
        assert_eq!(search.accept_window(0, b"a", None), Ok(None));
        assert_eq!(search.next_window().unwrap().offset, 1);
        assert_eq!(search.accept_window(1, b"M", None), Ok(None));
        assert_eq!(
            search.accept_window(2, b"Z", None),
            Ok(Some(SearchMatch { start: 1, end: 2 }))
        );
        let mut empty = ByteSearch::new(pattern("text:x"), 0, None, 8).unwrap();
        assert_eq!(empty.accept_window(0, b"", None), Ok(None));
        assert_eq!(empty.scanned_bytes(), 0);
        assert_eq!(empty.next_window(), None);
    }

    #[test]
    fn bounded_scan_does_not_find_pattern_that_crosses_sixteen_mib_cutoff() {
        let start = 50;
        let mut search =
            ByteSearch::new(pattern("text:abc"), start, None, MAX_SEARCH_CHUNK_BYTES).unwrap();
        let empty = vec![0; MAX_SEARCH_CHUNK_BYTES];
        for _ in 0..(MAX_SEARCH_BYTES as usize / MAX_SEARCH_CHUNK_BYTES - 1) {
            let window = search.next_window().unwrap();
            assert_eq!(search.accept_window(window.offset, &empty, None), Ok(None));
        }
        let last = search.next_window().unwrap();
        let mut last_bytes = empty;
        last_bytes[MAX_SEARCH_CHUNK_BYTES - 2..].copy_from_slice(b"ab");
        assert_eq!(
            search.accept_window(last.offset, &last_bytes, None),
            Ok(None)
        );
        assert_eq!(search.scanned_bytes(), MAX_SEARCH_BYTES);
        assert_eq!(search.next_window(), None);
        assert_eq!(
            search.accept_window(start + MAX_SEARCH_BYTES, b"c", None),
            Err(SearchError::UnexpectedWindow)
        );
    }

    #[test]
    fn exact_last_byte_of_bounded_scan_is_eligible() {
        let mut search =
            ByteSearch::new(pattern("hex: ff"), 9, None, MAX_SEARCH_CHUNK_BYTES).unwrap();
        let empty = vec![0; MAX_SEARCH_CHUNK_BYTES];
        for _ in 0..(MAX_SEARCH_BYTES as usize / MAX_SEARCH_CHUNK_BYTES - 1) {
            let window = search.next_window().unwrap();
            search.accept_window(window.offset, &empty, None).unwrap();
        }
        let window = search.next_window().unwrap();
        let mut last = empty;
        last[MAX_SEARCH_CHUNK_BYTES - 1] = 0xff;
        assert_eq!(
            search.accept_window(window.offset, &last, None),
            Ok(Some(SearchMatch {
                start: 9 + MAX_SEARCH_BYTES - 1,
                end: 9 + MAX_SEARCH_BYTES - 1
            }))
        );
    }

    #[test]
    fn file_end_and_u64_overflow_are_checked_without_wrapping() {
        assert_eq!(start_after_selection(None, 45), Some(45));
        assert_eq!(start_after_selection(Some(45), 0), Some(46));
        assert_eq!(start_after_selection(Some(u64::MAX), 0), None);
        let mut search =
            ByteSearch::new(pattern("hex: 0a 0b"), u64::MAX - 4, Some(u64::MAX), 16).unwrap();
        assert_eq!(
            search.next_window(),
            Some(SearchWindow {
                offset: u64::MAX - 4,
                length: 4
            })
        );
        assert_eq!(
            search.accept_window(u64::MAX - 4, &[0, 0x0a, 0x0b, 0], Some(u64::MAX)),
            Ok(Some(SearchMatch {
                start: u64::MAX - 3,
                end: u64::MAX - 2
            }))
        );
        let exhausted = ByteSearch::new(pattern("text:x"), u64::MAX, None, 1).unwrap();
        assert_eq!(exhausted.next_window(), None);
        let eof = ByteSearch::new(pattern("text:x"), 100, Some(100), 1).unwrap();
        assert_eq!(eof.next_window(), None);
        let beyond = ByteSearch::new(pattern("text:x"), 101, Some(100), 1).unwrap();
        assert_eq!(beyond.next_window(), None);
    }

    #[test]
    fn rejects_inconsistent_window_responses_without_advancing_state() {
        let mut search = ByteSearch::new(pattern("text:abc"), 20, Some(30), 8).unwrap();
        assert_eq!(
            search.accept_window(21, b"a", None),
            Err(SearchError::UnexpectedWindow)
        );
        assert_eq!(
            search.accept_window(20, b"abcdefghi", None),
            Err(SearchError::WindowTooLarge)
        );
        assert_eq!(
            search.accept_window(20, b"abc", Some(22)),
            Err(SearchError::WindowTooLarge)
        );
        assert_eq!(search.scanned_bytes(), 0);
        assert_eq!(
            search.next_window().unwrap(),
            SearchWindow {
                offset: 20,
                length: 8
            }
        );
        assert_eq!(search.accept_window(20, b"a", Some(21)), Ok(None));
        assert_eq!(search.next_window(), None);
        let mut invalid_pattern = pattern("text:x");
        invalid_pattern.bytes.clear();
        assert_eq!(
            ByteSearch::new(invalid_pattern, 0, None, 1).unwrap_err(),
            SearchError::EmptyPattern
        );
        assert_eq!(
            ByteSearch::new(pattern("text:x"), 0, None, 0).unwrap_err(),
            SearchError::InvalidChunkSize
        );
        assert_eq!(
            ByteSearch::new(pattern("text:x"), 0, None, MAX_SEARCH_CHUNK_BYTES + 1).unwrap_err(),
            SearchError::InvalidChunkSize
        );
    }

    #[test]
    fn reported_eof_can_shrink_unknown_search_and_empty_eof_stops() {
        let mut search = ByteSearch::new(pattern("text:XY"), 10, None, 8).unwrap();
        assert_eq!(
            search.accept_window(10, b"XY", Some(12)),
            Ok(Some(SearchMatch { start: 10, end: 11 }))
        );
        let mut empty = ByteSearch::new(pattern("text:XY"), 10, None, 8).unwrap();
        assert_eq!(empty.accept_window(10, b"", Some(7)), Ok(None));
        assert_eq!(empty.next_window(), None);
    }

    #[test]
    fn report_serializes_with_camel_case_fields() {
        let report = HexSearchReport {
            matches: vec![SearchMatch { start: 4, end: 7 }],
            scanned_bytes: 128,
            truncated: true,
            canceled: false,
        };
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["scannedBytes"], 128);
        assert_eq!(value["truncated"], true);
        assert_eq!(value["canceled"], false);
        assert_eq!(value["matches"][0]["start"], 4);
        assert_eq!(value["matches"][0]["end"], 7);
    }

    #[test]
    fn multi_byte_match_at_offset_zero_does_not_underflow() {
        let mut search = ByteSearch::new(pattern("text:Martyrdom"), 0, Some(17), 32).unwrap();
        assert_eq!(
            search.accept_window(0, b"Martyrdom fixture", Some(17)),
            Ok(Some(SearchMatch { start: 0, end: 8 }))
        );
    }
}
