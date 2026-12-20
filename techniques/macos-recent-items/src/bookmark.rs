//! Safe extraction of paths and URLs from macOS `book` / `alis` bookmark blobs.

use crate::time::format_cocoa_timestamp;

const URL_SCHEMES: &[&str] = &[
    "file://",
    "smb://",
    "afp://",
    "vnc://",
    "cifs://",
    "nfs://",
    "ftp://",
    "sftp://",
    "ssh://",
    "http://",
    "https://",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BookmarkInfo {
    pub url: Option<String>,
    pub path: Option<String>,
    pub volume_name: Option<String>,
    pub volume_url: Option<String>,
    pub creation_timestamp: Option<String>,
    pub extracted_urls: Vec<String>,
}

/// Extract URLs, POSIX paths, and metadata safely from a macOS bookmark data blob.
/// Handles both structured macOS `book` binary bookmark records (TOC + data records)
/// and fallback bounded UTF-8 scanning for URLs and path strings.
pub fn extract_bookmark_info(blob: &[u8]) -> BookmarkInfo {
    let mut info = BookmarkInfo::default();
    if blob.is_empty() {
        return info;
    }

    // 1. Try structured macOS `book` format first.
    if blob.len() >= 48 && (&blob[0..4] == b"book" || &blob[0..4] == b"alis") {
        parse_structured_book(blob, &mut info);
    }

    // 2. Scan for embedded URLs (file://, smb://, afp://, vnc://, etc.).
    let urls = scan_embedded_urls(blob);
    for u in urls {
        if info.url.is_none() {
            info.url = Some(u.clone());
        }
        if !info.extracted_urls.contains(&u) {
            info.extracted_urls.push(u);
        }
    }

    // 3. If no structured path was found, derive from file:// URL or scan POSIX paths.
    if info.path.is_none() {
        if let Some(file_url) = info
            .extracted_urls
            .iter()
            .find(|u| u.starts_with("file://"))
        {
            if let Some(p) = file_url_to_path(file_url) {
                info.path = Some(p);
            }
        }
    }
    if info.path.is_none() {
        if let Some(p) = scan_embedded_posix_path(blob) {
            info.path = Some(p);
        }
    }

    info
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_f64_be(data: &[u8], off: usize) -> Option<f64> {
    let slice = data.get(off..off + 8)?;
    Some(f64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn parse_structured_book(blob: &[u8], info: &mut BookmarkInfo) {
    // Header layout:
    // 0..4: magic "book"
    // 4..8: total size (LE)
    // 8..12: version / flags
    // 12..16: data section offset (commonly 48)
    let Some(data_base_u32) = read_u32_le(blob, 12) else {
        return;
    };
    let data_base = data_base_u32 as usize;
    if data_base < 16 || data_base + 4 > blob.len() {
        return;
    }
    let Some(first_toc_rel) = read_u32_le(blob, data_base) else {
        return;
    };
    let mut toc_offset = match data_base.checked_add(first_toc_rel as usize) {
        Some(v) if v + 20 <= blob.len() => v,
        _ => return,
    };

    // Guard against cyclic TOC pointers.
    let mut visited_tocs = 0usize;
    while visited_tocs < 16 && toc_offset + 20 <= blob.len() {
        visited_tocs += 1;
        let Some(_toc_size) = read_u32_le(blob, toc_offset) else {
            break;
        };
        let Some(_toc_type) = read_u32_le(blob, toc_offset + 4) else {
            break;
        };
        let Some(_toc_flags) = read_u32_le(blob, toc_offset + 8) else {
            break;
        };
        let Some(next_toc_rel) = read_u32_le(blob, toc_offset + 12) else {
            break;
        };
        let Some(entry_count) = read_u32_le(blob, toc_offset + 16) else {
            break;
        };
        let count = (entry_count as usize).min(256);
        let entries_start = toc_offset + 20;

        for idx in 0..count {
            let entry_off = match entries_start.checked_add(idx * 12) {
                Some(v) if v + 12 <= blob.len() => v,
                _ => break,
            };
            let Some(key) = read_u32_le(blob, entry_off) else {
                break;
            };
            let Some(val_rel) = read_u32_le(blob, entry_off + 4) else {
                break;
            };
            let Some(val_off) = data_base.checked_add(val_rel as usize) else {
                continue;
            };

            match key {
                // 0x1004: target path components (array of UTF-8 strings)
                0x1004 => {
                    if let Some(parts) = read_book_string_array(blob, data_base, val_off) {
                        if !parts.is_empty() {
                            let joined = format!("/{}", parts.join("/").trim_start_matches('/'));
                            info.path = Some(joined);
                        }
                    }
                }
                // 0x2002: volume name
                0x2002 => {
                    if let Some(s) = read_book_string(blob, val_off) {
                        info.volume_name = Some(s);
                    }
                }
                // 0x2005: volume URL
                0x2005 => {
                    if let Some(s) = read_book_string(blob, val_off) {
                        info.volume_url = Some(s);
                    }
                }
                // 0x1040 or 0x1010: creation date (macOS bookmark stores 64-bit float BE Cocoa timestamp)
                0x1040 => {
                    if info.creation_timestamp.is_none() {
                        if let Some(ts) = read_book_date(blob, val_off) {
                            info.creation_timestamp = Some(ts);
                        }
                    }
                }
                _ => {}
            }
        }

        if next_toc_rel == 0 {
            break;
        }
        match data_base.checked_add(next_toc_rel as usize) {
            Some(next) if next != toc_offset && next + 20 <= blob.len() => toc_offset = next,
            _ => break,
        }
    }
}

fn read_book_string(blob: &[u8], off: usize) -> Option<String> {
    if off + 8 > blob.len() {
        return None;
    }
    let len = read_u32_le(blob, off)? as usize;
    let rec_type = read_u32_le(blob, off + 4)?;
    // Type 0x0101 = UTF-8 string, 0x0901 = URL string, 0x0902 = relative URL
    if !matches!(rec_type & 0xFFFF, 0x0101 | 0x0901 | 0x0902) {
        return None;
    }
    if len == 0 || len > 4096 || off + 8 + len > blob.len() {
        return None;
    }
    let s = std::str::from_utf8(&blob[off + 8..off + 8 + len]).ok()?;
    let trimmed = s.trim_end_matches('\0').trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn read_book_string_array(blob: &[u8], data_base: usize, off: usize) -> Option<Vec<String>> {
    if off + 8 > blob.len() {
        return None;
    }
    let len = read_u32_le(blob, off)? as usize;
    let rec_type = read_u32_le(blob, off + 4)?;
    // Type 0x0601 = array of record offsets
    if (rec_type & 0xFFFF) != 0x0601 {
        return None;
    }
    if len == 0 || len % 4 != 0 || off + 8 + len > blob.len() {
        return None;
    }
    let count = (len / 4).min(128);
    let mut parts = Vec::with_capacity(count);
    for i in 0..count {
        let item_rel = read_u32_le(blob, off + 8 + i * 4)? as usize;
        let item_off = data_base.checked_add(item_rel)?;
        if let Some(s) = read_book_string(blob, item_off) {
            parts.push(s);
        }
    }
    Some(parts)
}

fn read_book_date(blob: &[u8], off: usize) -> Option<String> {
    if off + 16 > blob.len() {
        return None;
    }
    let len = read_u32_le(blob, off)? as usize;
    let rec_type = read_u32_le(blob, off + 4)?;
    if len == 8 && (rec_type & 0xFFFF) == 0x0400 {
        let secs = read_f64_be(blob, off + 8)?;
        return format_cocoa_timestamp(secs);
    }
    None
}

fn is_url_byte(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b':'
            | b'/'
            | b'?'
            | b'#'
            | b'['
            | b']'
            | b'@'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b'%'
    )
}

/// Scan a byte slice for embedded URL strings (`file://`, `smb://`, `afp://`, `vnc://`, etc.).
pub fn scan_embedded_urls(blob: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let max_scan = blob.len().min(256 * 1024);
    let data = &blob[..max_scan];
    let mut i = 0usize;

    while i < data.len() {
        let matched_scheme = URL_SCHEMES
            .iter()
            .find(|scheme| data[i..].starts_with(scheme.as_bytes()));
        if let Some(scheme) = matched_scheme {
            let mut end = i + scheme.len();
            while end < data.len() && end - i < 1024 && is_url_byte(data[end]) {
                end += 1;
            }
            if end > i + scheme.len() {
                if let Ok(url) = std::str::from_utf8(&data[i..end]) {
                    let clean = url.trim_end_matches(['.', ',', ';', ')']);
                    if clean.len() > scheme.len() && !found.iter().any(|x| x == clean) {
                        found.push(clean.to_owned());
                        if found.len() >= 16 {
                            break;
                        }
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    found
}

/// Scan a byte slice for embedded macOS POSIX paths like `/Users/...`, `/Applications/...`, `/Volumes/...`.
fn scan_embedded_posix_path(blob: &[u8]) -> Option<String> {
    const ROOTS: &[&[u8]] = &[
        b"/Users/",
        b"/Applications/",
        b"/Volumes/",
        b"/System/",
        b"/Library/",
        b"/private/",
        b"/opt/",
        b"/usr/",
        b"/var/",
    ];
    let max_scan = blob.len().min(256 * 1024);
    let data = &blob[..max_scan];

    for root in ROOTS {
        let mut pos = 0;
        while pos + root.len() <= data.len() {
            if let Some(rel) = find_subslice(&data[pos..], root) {
                let start = pos + rel;
                let mut end = start + root.len();
                while end < data.len()
                    && end - start < 1024
                    && matches!(data[end], 0x20..=0x7E)
                    && !matches!(data[end], b'"' | b'<' | b'>' | b'|')
                {
                    end += 1;
                }
                if let Ok(path) = std::str::from_utf8(&data[start..end]) {
                    let trimmed = path.trim();
                    if trimmed.len() > root.len() {
                        return Some(trimmed.to_owned());
                    }
                }
                pos = end;
            } else {
                break;
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Convert a `file:///...` URL to a decoded POSIX path.
pub fn file_url_to_path(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("file://localhost")
        .or_else(|| url.strip_prefix("file://"))?;
    if !rest.starts_with('/') {
        return None;
    }
    Some(percent_decode(rest))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_urls_and_decodes_file_urls() {
        let blob = b"\x00\x01book\x00\x00smb://fileserver.corp/Finance\x00\x00file:///Users/alice/My%20Docs/report.pdf\x00";
        let info = extract_bookmark_info(blob);
        assert_eq!(info.url.as_deref(), Some("smb://fileserver.corp/Finance"));
        assert_eq!(
            info.path.as_deref(),
            Some("/Users/alice/My Docs/report.pdf")
        );
        assert_eq!(info.extracted_urls.len(), 2);
    }
}
