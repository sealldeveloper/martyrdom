//! macOS `uuidtext` (`0x66778899`) format-string companion parser and Apple
//! `os_log` printf-style message formatter.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use crate::model::{
    HARD_MAX_COMPANION_BYTES, PluginError, Warning, format_uuid_bytes, is_safe_non_symlink_dir,
    read_regular_file_bounded, truncate_utf8,
};

pub const UUIDTEXT_SIGNATURE: u32 = 0x6677_8899;
const MAX_UUIDTEXT_ENTRIES: usize = 16_384;
const MAX_CACHED_UUIDTEXT_FILES: usize = 512;
const MAX_FORMAT_STRING_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemValue {
    Scalar(Vec<u8>),
    String(String),
    PrivateRedacted,
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracepointItem {
    pub item_type: u8,
    pub is_private: bool,
    pub value: ItemValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UuidTextEntry {
    range_start: u64,
    entry_size: u64,
    file_offset: usize,
}

#[derive(Debug, Clone)]
pub struct UuidTextFile {
    pub major_version: u32,
    pub minor_version: u32,
    entries: Vec<UuidTextEntry>,
    raw: Vec<u8>,
    image_path: Option<String>,
}

impl UuidTextFile {
    /// Parses a binary `uuidtext` file starting with signature `0x66778899`.
    pub fn parse(bytes: Vec<u8>) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let sig = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if sig != UUIDTEXT_SIGNATURE {
            return None;
        }
        let major_version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let minor_version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let entry_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        if entry_count > MAX_UUIDTEXT_ENTRIES {
            return None;
        }
        let table_bytes = entry_count.checked_mul(8)?;
        let data_base = 16usize.checked_add(table_bytes)?;
        if data_base > bytes.len() {
            return None;
        }

        let mut entries = Vec::with_capacity(entry_count);
        let mut cursor = data_base;
        for i in 0..entry_count {
            let desc_off = 16 + i * 8;
            let range_start = u32::from_le_bytes([
                bytes[desc_off],
                bytes[desc_off + 1],
                bytes[desc_off + 2],
                bytes[desc_off + 3],
            ]) as u64;
            let entry_size = u32::from_le_bytes([
                bytes[desc_off + 4],
                bytes[desc_off + 5],
                bytes[desc_off + 6],
                bytes[desc_off + 7],
            ]) as u64;
            let entry_size_usize = usize::try_from(entry_size).ok()?;
            let entry_end = cursor.checked_add(entry_size_usize)?;
            if entry_end > bytes.len() {
                return None;
            }
            entries.push(UuidTextEntry {
                range_start,
                entry_size,
                file_offset: cursor,
            });
            cursor = entry_end;
        }

        // Trailing footer after the last entry holds the NUL-terminated executable/image path.
        let image_path = if cursor < bytes.len() {
            extract_c_string(&bytes[cursor..], 1024).filter(|s| !s.is_empty())
        } else {
            None
        };

        Some(Self {
            major_version,
            minor_version,
            entries,
            raw: bytes,
            image_path,
        })
    }

    pub fn image_path(&self) -> Option<&str> {
        self.image_path.as_deref()
    }

    /// Looks up a NUL-terminated format string at virtual offset `offset`.
    pub fn lookup_string(&self, offset: u64) -> Option<String> {
        for entry in &self.entries {
            let range_end = entry.range_start.checked_add(entry.entry_size)?;
            if offset >= entry.range_start && offset < range_end {
                let rel = usize::try_from(offset - entry.range_start).ok()?;
                let start = entry.file_offset.checked_add(rel)?;
                let entry_end = entry
                    .file_offset
                    .checked_add(usize::try_from(entry.entry_size).ok()?)?;
                if start < entry_end && entry_end <= self.raw.len() {
                    return extract_c_string(&self.raw[start..entry_end], MAX_FORMAT_STRING_BYTES);
                }
            }
        }
        None
    }
}

#[derive(Debug, Default)]
pub struct UuidTextStore {
    explicit_paths: HashMap<[u8; 16], PathBuf>,
    search_roots: Vec<PathBuf>,
    cache: HashMap<[u8; 16], Option<UuidTextFile>>,
    files_loaded: u64,
}

impl UuidTextStore {
    pub fn new(staged_path: &Path, companions: &[PathBuf]) -> Self {
        let mut store = Self::default();

        for path in companions {
            if let Some(uuid) = extract_uuid_from_companion_path(path) {
                store.explicit_paths.entry(uuid).or_insert_with(|| path.clone());
            }
        }

        if let Some(parent) = staged_path.parent() {
            let mut roots = Vec::new();
            if let Some(grandparent) = parent.parent() {
                // Typical macOS layout: .../diagnostics/Persist/foo.tracev3 -> .../uuidtext
                if let Some(great_grandparent) = grandparent.parent() {
                    roots.push(great_grandparent.join("uuidtext"));
                }
                // Logarchive layout: .../Persist/foo.tracev3 -> .../uuidtext
                roots.push(grandparent.join("uuidtext"));
            }
            // Flat companion directory next to .tracev3
            roots.push(parent.join("uuidtext"));

            for root in roots {
                if !store.search_roots.contains(&root) {
                    store.search_roots.push(root);
                }
            }
        }

        store
    }

    pub fn files_loaded(&self) -> u64 {
        self.files_loaded
    }

    pub fn get(&mut self, uuid: &[u8; 16], warnings: &mut Vec<Warning>) -> Option<&UuidTextFile> {
        if !self.cache.contains_key(uuid) {
            if self.cache.len() >= MAX_CACHED_UUIDTEXT_FILES {
                return None;
            }
            let loaded = self.load_uuid(uuid, warnings);
            if loaded.is_some() {
                self.files_loaded += 1;
            }
            self.cache.insert(*uuid, loaded);
        }
        self.cache.get(uuid).and_then(|opt| opt.as_ref())
    }

    fn load_uuid(&self, uuid: &[u8; 16], warnings: &mut Vec<Warning>) -> Option<UuidTextFile> {
        if let Some(path) = self.explicit_paths.get(uuid) {
            return self.try_read_uuidtext(path, warnings);
        }

        let hex_upper = hex::encode_upper(uuid);
        let hex_lower = hex::encode(uuid);
        let (dir_upper, file_upper) = (&hex_upper[0..2], &hex_upper[2..32]);
        let (dir_lower, file_lower) = (&hex_lower[0..2], &hex_lower[2..32]);

        for root in &self.search_roots {
            if !is_safe_non_symlink_dir(root) {
                if std::fs::symlink_metadata(root)
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    warnings.push(Warning {
                        code: "COMPANION_REJECTED".into(),
                        message: format!(
                            "skipped symlinked uuidtext directory {}",
                            root.display()
                        ),
                    });
                }
                continue;
            }

            for (bucket, file) in [(dir_upper, file_upper), (dir_lower, file_lower)] {
                let bucket_dir = root.join(bucket);
                if !is_safe_non_symlink_dir(&bucket_dir) {
                    if std::fs::symlink_metadata(&bucket_dir)
                        .is_ok_and(|m| m.file_type().is_symlink())
                    {
                        warnings.push(Warning {
                            code: "COMPANION_REJECTED".into(),
                            message: format!(
                                "skipped symlinked uuidtext bucket {}",
                                bucket_dir.display()
                            ),
                        });
                    }
                    continue;
                }
                let candidate = bucket_dir.join(file);
                if std::fs::symlink_metadata(&candidate).is_ok() {
                    if let Some(parsed) = self.try_read_uuidtext(&candidate, warnings) {
                        return Some(parsed);
                    }
                }
            }
        }

        None
    }

    fn try_read_uuidtext(
        &self,
        path: &Path,
        warnings: &mut Vec<Warning>,
    ) -> Option<UuidTextFile> {
        match read_regular_file_bounded(path, HARD_MAX_COMPANION_BYTES) {
            Ok(bytes) => UuidTextFile::parse(bytes),
            Err(PluginError::UnsupportedInput(reason)) => {
                warnings.push(Warning {
                    code: "COMPANION_REJECTED".into(),
                    message: format!("skipped uuidtext companion {}: {reason}", path.display()),
                });
                None
            }
            Err(PluginError::InputTooLarge { actual, limit }) => {
                warnings.push(Warning {
                    code: "COMPANION_TOO_LARGE".into(),
                    message: format!(
                        "skipped oversized uuidtext companion {} ({actual} > {limit} bytes)",
                        path.display()
                    ),
                });
                None
            }
            Err(_) => None,
        }
    }
}

fn extract_uuid_from_companion_path(path: &Path) -> Option<[u8; 16]> {
    let file_name = path.file_name()?.to_str()?;
    // Pattern 1: `<2hex>/<30hex>`
    if file_name.len() == 30 && file_name.bytes().all(|b| b.is_ascii_hexdigit()) {
        let parent_name = path.parent()?.file_name()?.to_str()?;
        if parent_name.len() == 2 && parent_name.bytes().all(|b| b.is_ascii_hexdigit()) {
            let combined = format!("{parent_name}{file_name}");
            return decode_hex_uuid(&combined);
        }
    }
    // Pattern 2: 32-hex filename or 36-char hyphenated UUID filename
    let cleaned: String = file_name.chars().filter(|&c| c != '-').collect();
    if cleaned.len() == 32 && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_hex_uuid(&cleaned);
    }
    None
}

fn decode_hex_uuid(hex_str: &str) -> Option<[u8; 16]> {
    let bytes = hex::decode(hex_str).ok()?;
    let arr: [u8; 16] = bytes.try_into().ok()?;
    Some(arr)
}

fn extract_c_string(slice: &[u8], max_bytes: usize) -> Option<String> {
    let capped = &slice[..slice.len().min(max_bytes)];
    let end = capped.iter().position(|&b| b == 0).unwrap_or(capped.len());
    Some(String::from_utf8_lossy(&capped[..end]).into_owned())
}

/// Formats an Apple `os_log` message given an optional format string and decoded items.
/// Always enforces `max_message_bytes` on a UTF-8 character boundary.
pub fn format_os_log_message(
    format_string: Option<&str>,
    items: &[TracepointItem],
    max_message_bytes: usize,
) -> String {
    let raw = match format_string {
        Some(fmt) if !fmt.is_empty() => apply_os_log_format(fmt, items, max_message_bytes),
        _ => summarize_items(items, max_message_bytes),
    };
    truncate_utf8(&raw, max_message_bytes)
}

fn apply_os_log_format(fmt: &str, items: &[TracepointItem], max_bytes: usize) -> String {
    let bytes = fmt.as_bytes();
    let mut out = String::with_capacity(fmt.len().min(max_bytes));
    let mut pos = 0usize;
    let mut item_idx = 0usize;

    while pos < bytes.len() && out.len() < max_bytes {
        if bytes[pos] != b'%' {
            // Advance one UTF-8 char.
            let ch = fmt[pos..].chars().next().unwrap_or('\u{FFFD}');
            out.push(ch);
            pos += ch.len_utf8();
            continue;
        }

        if pos + 1 < bytes.len() && bytes[pos + 1] == b'%' {
            out.push('%');
            pos += 2;
            continue;
        }

        let spec_start = pos;
        pos += 1;

        // Optional Apple `{...}` annotation, e.g. `%{public}s`, `%{private}@`, `%{uuid_t}.16P`.
        let mut annotation = "";
        if pos < bytes.len() && bytes[pos] == b'{' {
            if let Some(rel_close) = bytes[pos + 1..].iter().position(|&b| b == b'}') {
                annotation = &fmt[pos + 1..pos + 1 + rel_close];
                pos += rel_close + 2;
            }
        }

        // Optional flags: `-`, `+`, ` `, `#`, `0`, `'`
        while pos < bytes.len() && matches!(bytes[pos], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
            pos += 1;
        }

        // Optional width: digits or `*`
        if pos < bytes.len() && bytes[pos] == b'*' {
            pos += 1;
            // Dynamic width consumes a scalar item when available.
            if item_idx < items.len() {
                item_idx += 1;
            }
        } else {
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
        }

        // Optional precision: `.` + digits or `*`
        if pos < bytes.len() && bytes[pos] == b'.' {
            pos += 1;
            if pos < bytes.len() && bytes[pos] == b'*' {
                pos += 1;
                if item_idx < items.len() {
                    item_idx += 1;
                }
            } else {
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
            }
        }

        // Optional length modifiers: `hh`, `h`, `ll`, `l`, `z`, `t`, `j`, `q`
        while pos < bytes.len() && matches!(bytes[pos], b'h' | b'l' | b'z' | b't' | b'j' | b'q') {
            pos += 1;
        }

        if pos >= bytes.len() {
            out.push_str(&fmt[spec_start..]);
            break;
        }

        let conv = bytes[pos] as char;
        pos += 1;

        if let Some(item) = items.get(item_idx) {
            item_idx += 1;
            let rendered = render_item(item, conv, annotation);
            out.push_str(&rendered);
        } else if annotation.contains("private") {
            out.push_str("<private>");
        } else {
            out.push_str(&fmt[spec_start..pos]);
        }
    }

    out
}

fn render_item(item: &TracepointItem, conv: char, annotation: &str) -> String {
    match &item.value {
        ItemValue::PrivateRedacted => "<private>".to_owned(),
        ItemValue::String(s) => s.clone(),
        ItemValue::Bytes(bytes) => {
            if annotation.contains("uuid_t") && bytes.len() == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                format_uuid_bytes(&arr)
            } else {
                hex::encode(bytes)
            }
        }
        ItemValue::Scalar(bytes) => {
            if annotation.eq_ignore_ascii_case("BOOL") {
                let val = scalar_as_u64(bytes).unwrap_or(0);
                return if val != 0 {
                    "YES".to_owned()
                } else {
                    "NO".to_owned()
                };
            }
            match conv {
                'd' | 'i' => scalar_as_i64(bytes)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| hex::encode(bytes)),
                'u' => scalar_as_u64(bytes)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| hex::encode(bytes)),
                'x' => scalar_as_u64(bytes)
                    .map(|v| format!("{v:x}"))
                    .unwrap_or_else(|| hex::encode(bytes)),
                'X' => scalar_as_u64(bytes)
                    .map(|v| format!("{v:X}"))
                    .unwrap_or_else(|| hex::encode(bytes)),
                'o' => scalar_as_u64(bytes)
                    .map(|v| format!("{v:o}"))
                    .unwrap_or_else(|| hex::encode(bytes)),
                'p' => scalar_as_u64(bytes)
                    .map(|v| format!("0x{v:x}"))
                    .unwrap_or_else(|| hex::encode(bytes)),
                'f' | 'F' | 'e' | 'E' | 'g' | 'G' => scalar_as_f64(bytes)
                    .map(|v| format!("{v}"))
                    .unwrap_or_else(|| hex::encode(bytes)),
                'c' => scalar_as_u64(bytes)
                    .and_then(|v| u32::try_from(v).ok())
                    .and_then(char::from_u32)
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| hex::encode(bytes)),
                _ => scalar_as_u64(bytes)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| hex::encode(bytes)),
            }
        }
    }
}

fn summarize_items(items: &[TracepointItem], max_bytes: usize) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut parts = Vec::with_capacity(items.len());
    let mut total = 0usize;
    for item in items {
        let part = match &item.value {
            ItemValue::PrivateRedacted => "<private>".to_owned(),
            ItemValue::String(s) => s.clone(),
            ItemValue::Scalar(bytes) => scalar_as_i64(bytes)
                .map(|v| v.to_string())
                .unwrap_or_else(|| format!("0x{}", hex::encode(bytes))),
            ItemValue::Bytes(bytes) => {
                if bytes.len() == 16 {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(bytes);
                    format_uuid_bytes(&arr)
                } else {
                    format!("0x{}", hex::encode(bytes))
                }
            }
        };
        total = total.saturating_add(part.len() + 3);
        parts.push(part);
        if total >= max_bytes {
            break;
        }
    }
    parts.join(" | ")
}

fn scalar_as_i64(bytes: &[u8]) -> Option<i64> {
    match bytes.len() {
        1 => Some(i64::from(bytes[0] as i8)),
        2 => Some(i64::from(i16::from_le_bytes([bytes[0], bytes[1]]))),
        4 => Some(i64::from(i32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        8 => Some(i64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => None,
    }
}

fn scalar_as_u64(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        1 => Some(u64::from(bytes[0])),
        2 => Some(u64::from(u16::from_le_bytes([bytes[0], bytes[1]]))),
        4 => Some(u64::from(u32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        8 => Some(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => None,
    }
}

fn scalar_as_f64(bytes: &[u8]) -> Option<f64> {
    match bytes.len() {
        4 => Some(f64::from(f32::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        8 => Some(f64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uuidtext_and_resolves_strings_and_image_path() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&UUIDTEXT_SIGNATURE.to_le_bytes());
        blob.extend_from_slice(&2u32.to_le_bytes()); // major
        blob.extend_from_slice(&1u32.to_le_bytes()); // minor
        blob.extend_from_slice(&1u32.to_le_bytes()); // 1 entry
        let entry_data = b"User %{public}s logged in with status %d\0Second %{public}@\0";
        blob.extend_from_slice(&0x1000u32.to_le_bytes()); // range_start
        blob.extend_from_slice(&(entry_data.len() as u32).to_le_bytes()); // entry_size
        blob.extend_from_slice(entry_data);
        blob.extend_from_slice(b"/usr/libexec/sshd\0");

        let parsed = UuidTextFile::parse(blob).expect("valid uuidtext");
        assert_eq!(parsed.image_path(), Some("/usr/libexec/sshd"));
        assert_eq!(
            parsed.lookup_string(0x1000).as_deref(),
            Some("User %{public}s logged in with status %d")
        );
        assert_eq!(
            parsed.lookup_string(0x1000 + 41).as_deref(),
            Some("Second %{public}@")
        );
        assert_eq!(parsed.lookup_string(0x9999), None);
    }

    #[test]
    fn formats_os_log_specifiers_and_bounds_utf8() {
        let items = vec![
            TracepointItem {
                item_type: 0x22,
                is_private: false,
                value: ItemValue::String("alice".into()),
            },
            TracepointItem {
                item_type: 0x00,
                is_private: false,
                value: ItemValue::Scalar((-5i32).to_le_bytes().to_vec()),
            },
            TracepointItem {
                item_type: 0x21,
                is_private: true,
                value: ItemValue::PrivateRedacted,
            },
        ];
        let msg = format_os_log_message(
            Some("Auth %{public}s code=%d token=%{private}@ 100%%"),
            &items,
            1024,
        );
        assert_eq!(msg, "Auth alice code=-5 token=<private> 100%");
    }
}
