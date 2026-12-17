use std::{
    collections::HashMap,
    fs::File,
    hash::{DefaultHasher, Hash, Hasher},
    io::{Cursor, Read},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use zip::ZipArchive;

use crate::{config::KeywordSearchConfig, model::PluginError};

const READ_CHUNK_BYTES: usize = 1024 * 1024;
const MAX_SEGMENTS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByteMapping {
    Direct,
    Container,
    Decoded,
}

impl ByteMapping {
    pub(crate) fn coordinate_space(self) -> &'static str {
        match self {
            Self::Direct => "source_bytes",
            Self::Container => "extracted_member_text",
            Self::Decoded => "decoded_text",
        }
    }
}

#[derive(Debug)]
pub(crate) struct TextSegment {
    pub text: String,
    pub source_byte_offset: u64,
    pub source_byte_length: u64,
    pub method: String,
    pub unit: Option<String>,
    pub mapping: ByteMapping,
}

#[derive(Debug, Default)]
pub(crate) struct ExtractedContent {
    pub segments: Vec<TextSegment>,
    pub bytes_read: u64,
    pub extracted_text_bytes: usize,
    pub truncated: bool,
    pub method: String,
    pub warnings: Vec<(String, String)>,
}

pub(crate) fn extract(
    path: &Path,
    source_name: &str,
    config: &KeywordSearchConfig,
    cancelled: &AtomicBool,
) -> Result<ExtractedContent, PluginError> {
    check_cancelled(cancelled)?;
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "keyword search requires a staged regular file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    let bytes = read_bounded(path, metadata.len(), cancelled)?;
    check_cancelled(cancelled)?;

    let mut zip_warning = None;
    if config.extract_ooxml && looks_like_zip_xml(source_name, &bytes) {
        match extract_zip_xml(&bytes, config, cancelled) {
            Ok(mut result) if !result.segments.is_empty() => {
                result.bytes_read = bytes.len() as u64;
                result.method = "zip-xml".into();
                return Ok(result);
            }
            Ok(_) => {
                zip_warning = Some((
                    "ARCHIVE_TEXT_NOT_FOUND".into(),
                    "recognized document container had no supported text members; used binary string fallback"
                        .into(),
                ));
            }
            Err(PluginError::Cancelled) => return Err(PluginError::Cancelled),
            Err(error) => {
                zip_warning = Some((
                    "ARCHIVE_TEXT_EXTRACTION_FAILED".into(),
                    format!(
                        "document text extraction failed; used binary string fallback: {error}"
                    ),
                ));
            }
        }
    }

    match decode_text(source_name, bytes) {
        Ok((text, offset, method, mapping, total_bytes)) => {
            let mut result = ExtractedContent {
                bytes_read: total_bytes as u64,
                method: method.clone(),
                ..ExtractedContent::default()
            };
            let text = truncate_at_char_boundary(text, config.max_extracted_text_bytes);
            result.truncated = text.len() < total_bytes.saturating_sub(offset as usize)
                && mapping == ByteMapping::Direct;
            result.extracted_text_bytes = text.len();
            result.segments.push(TextSegment {
                source_byte_offset: offset,
                source_byte_length: total_bytes.saturating_sub(offset as usize) as u64,
                text,
                method,
                unit: None,
                mapping,
            });
            return Ok(result);
        }
        Err(bytes) => {
            let mut result = extract_binary_strings(&bytes, config, cancelled)?;
            if let Some(warning) = zip_warning {
                result.warnings.push(warning);
            }
            Ok(result)
        }
    }
}

fn read_bounded(
    path: &Path,
    expected: u64,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, PluginError> {
    let capacity = usize::try_from(expected).map_err(|_| PluginError::InputTooLarge {
        actual: expected,
        limit: usize::MAX as u64,
    })?;
    let mut output = Vec::with_capacity(capacity.min(16 * 1024 * 1024));
    let mut file = File::open(path)?;
    if capacity <= 8192 {
        let mut stack_buf = [0u8; 8192];
        loop {
            check_cancelled(cancelled)?;
            let count = file.read(&mut stack_buf)?;
            if count == 0 {
                break;
            }
            output.extend_from_slice(&stack_buf[..count]);
        }
    } else {
        let chunk_size = capacity.min(READ_CHUNK_BYTES);
        let mut buffer = vec![0u8; chunk_size];
        loop {
            check_cancelled(cancelled)?;
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            output.extend_from_slice(&buffer[..count]);
        }
    }
    Ok(output)
}

fn decode_text(
    source_name: &str,
    mut bytes: Vec<u8>,
) -> Result<(String, u64, String, ByteMapping, usize), Vec<u8>> {
    let total_bytes = bytes.len();
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        if std::str::from_utf8(&bytes[3..]).is_ok() {
            bytes.drain(..3);
            // SAFETY: bytes[3..] was validated as UTF-8 above.
            let text = unsafe { String::from_utf8_unchecked(bytes) };
            return Ok((text, 3, "utf-8-text".into(), ByteMapping::Direct, total_bytes));
        }
        return Err(bytes);
    }
    if bytes.starts_with(&[0xff, 0xfe]) {
        let text = decode_utf16(&bytes[2..], true);
        return Ok((
            text,
            2,
            "utf-16le-text".into(),
            ByteMapping::Decoded,
            total_bytes,
        ));
    }
    if bytes.starts_with(&[0xfe, 0xff]) {
        let text = decode_utf16(&bytes[2..], false);
        return Ok((
            text,
            2,
            "utf-16be-text".into(),
            ByteMapping::Decoded,
            total_bytes,
        ));
    }
    match String::from_utf8(bytes) {
        Ok(text) => {
            if likely_text_extension(source_name) || printable_ratio(&text) >= 0.85 {
                Ok((text, 0, "utf-8-text".into(), ByteMapping::Direct, total_bytes))
            } else {
                Err(text.into_bytes())
            }
        }
        Err(err) => Err(err.into_bytes()),
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let units = bytes.chunks_exact(2).map(|pair| {
        if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        }
    });
    char::decode_utf16(units)
        .map(|value| value.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn likely_text_extension(source_name: &str) -> bool {
    let extension = source_name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    matches!(
        extension.as_deref(),
        Some(
            "txt"
                | "text"
                | "log"
                | "csv"
                | "tsv"
                | "json"
                | "jsonl"
                | "xml"
                | "html"
                | "htm"
                | "xhtml"
                | "md"
                | "rst"
                | "ini"
                | "cfg"
                | "conf"
                | "yaml"
                | "yml"
                | "toml"
                | "properties"
                | "sql"
                | "js"
                | "jsx"
                | "ts"
                | "tsx"
                | "css"
                | "py"
                | "rb"
                | "php"
                | "java"
                | "c"
                | "h"
                | "cpp"
                | "hpp"
                | "rs"
                | "go"
                | "sh"
                | "ps1"
                | "bat"
                | "eml"
                | "mbox"
        )
    )
}

fn printable_ratio(text: &str) -> f64 {
    if text.is_empty() {
        return 1.0;
    }
    let mut printable = 0usize;
    let mut total = 0usize;
    for character in text.chars().take(65_536) {
        total += 1;
        if !character.is_control() || matches!(character, '\t' | '\n' | '\r') {
            printable += 1;
        }
    }
    printable as f64 / total.max(1) as f64
}

fn looks_like_zip_xml(source_name: &str, bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"PK\x03\x04") {
        return false;
    }
    let extension = source_name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    matches!(
        extension.as_deref(),
        Some("docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm" | "odt" | "ods" | "odp" | "epub")
    )
}

fn extract_zip_xml(
    bytes: &[u8],
    config: &KeywordSearchConfig,
    cancelled: &AtomicBool,
) -> Result<ExtractedContent, PluginError> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor)?;
    let member_count = archive.len().min(config.max_archive_members);
    let mut result = ExtractedContent::default();
    if archive.len() > config.max_archive_members {
        result.truncated = true;
        result.warnings.push((
            "ARCHIVE_MEMBER_LIMIT".into(),
            format!(
                "searched only the first {} archive members",
                config.max_archive_members
            ),
        ));
    }
    for index in 0..member_count {
        check_cancelled(cancelled)?;
        if result.extracted_text_bytes >= config.max_extracted_text_bytes
            || result.segments.len() >= MAX_SEGMENTS
        {
            result.truncated = true;
            break;
        }
        let mut member = archive.by_index(index)?;
        let name = member.name()?.into_owned();
        if !member.is_file() || !is_searchable_xml_member(&name) {
            continue;
        }
        if member.size() > config.max_archive_member_bytes {
            result.warnings.push((
                "ARCHIVE_MEMBER_TOO_LARGE".into(),
                format!("skipped over-limit text member {name:?}"),
            ));
            continue;
        }
        if member.compressed_size() > 0 && member.size() / member.compressed_size().max(1) > 1000 {
            result.warnings.push((
                "ARCHIVE_COMPRESSION_RATIO".into(),
                format!(
                    "skipped suspiciously compressed text member {:?}",
                    name
                ),
            ));
            continue;
        }
        let member_name = sanitize_member_name(&name);
        let remaining = config
            .max_extracted_text_bytes
            .saturating_sub(result.extracted_text_bytes);
        let read_limit = usize::try_from(member.size())
            .unwrap_or(usize::MAX)
            .min(remaining.saturating_mul(4).max(4096))
            .min(config.max_archive_member_bytes as usize);
        let mut member_bytes = Vec::with_capacity(read_limit.min(1024 * 1024));
        if member.size() as usize > read_limit {
            result.truncated = true;
        }
        (&mut member)
            .take(read_limit as u64)
            .read_to_end(&mut member_bytes)?;
        let Ok(xml) = std::str::from_utf8(&member_bytes) else {
            result.warnings.push((
                "ARCHIVE_TEXT_ENCODING".into(),
                format!("skipped non-UTF-8 text member {member_name:?}"),
            ));
            continue;
        };
        let mut text = xml_text(xml, remaining);
        if text.is_empty() {
            continue;
        }
        if text.len() >= remaining {
            result.truncated = true;
            text = truncate_at_char_boundary(text, remaining);
        }
        result.extracted_text_bytes += text.len();
        result.segments.push(TextSegment {
            text,
            source_byte_offset: 0,
            source_byte_length: member.size(),
            method: "zip-xml".into(),
            unit: Some(member_name),
            mapping: ByteMapping::Container,
        });
    }
    Ok(result)
}

fn is_searchable_xml_member(name: &str) -> bool {
    let normalized = name.replace('\\', "/").to_ascii_lowercase();
    if normalized.contains("../") || normalized.starts_with('/') {
        return false;
    }
    normalized == "content.xml"
        || normalized == "meta.xml"
        || normalized == "docprops/core.xml"
        || normalized == "xl/sharedstrings.xml"
        || (normalized.starts_with("word/") && normalized.ends_with(".xml"))
        || (normalized.starts_with("xl/worksheets/") && normalized.ends_with(".xml"))
        || (normalized.starts_with("ppt/slides/") && normalized.ends_with(".xml"))
        || (normalized.starts_with("ppt/notesslides/") && normalized.ends_with(".xml"))
        || normalized.ends_with(".xhtml")
        || normalized.ends_with(".html")
        || normalized.ends_with(".htm")
}

fn sanitize_member_name(name: &str) -> String {
    name.replace('\\', "/")
        .split('/')
        .filter(|part| !part.is_empty() && *part != "." && *part != "..")
        .take(32)
        .collect::<Vec<_>>()
        .join("/")
        .chars()
        .take(512)
        .map(|character| {
            if character.is_control() {
                '�'
            } else {
                character
            }
        })
        .collect()
}

fn xml_text(xml: &str, limit: usize) -> String {
    let mut output = String::new();
    let mut in_tag = false;
    let mut entity = String::new();
    let mut in_entity = false;
    let mut pending_space = false;
    for character in xml.chars() {
        if output.len() >= limit {
            break;
        }
        if in_tag {
            if character == '>' {
                in_tag = false;
                pending_space = true;
            }
            continue;
        }
        if in_entity {
            if character == ';' {
                let decoded = match entity.as_str() {
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => " ",
                };
                if decoded != " " && pending_space && !output.is_empty() && !output.ends_with(' ') {
                    push_bounded(&mut output, " ", limit);
                }
                pending_space = false;
                push_bounded(&mut output, decoded, limit);
                entity.clear();
                in_entity = false;
            } else if entity.len() < 16 && (character.is_ascii_alphanumeric() || character == '#') {
                entity.push(character);
            } else {
                entity.clear();
                in_entity = false;
            }
            continue;
        }
        match character {
            '<' => in_tag = true,
            '&' => {
                in_entity = true;
                entity.clear();
            }
            character if character.is_whitespace() => pending_space = true,
            character => {
                if pending_space && !output.is_empty() && !output.ends_with(' ') {
                    push_bounded(&mut output, " ", limit);
                }
                pending_space = false;
                let mut encoded = [0u8; 4];
                push_bounded(&mut output, character.encode_utf8(&mut encoded), limit);
            }
        }
    }
    output
}

fn push_bounded(output: &mut String, value: &str, limit: usize) {
    if output.len() + value.len() <= limit {
        output.push_str(value);
    }
}

fn extract_binary_strings(
    bytes: &[u8],
    config: &KeywordSearchConfig,
    cancelled: &AtomicBool,
) -> Result<ExtractedContent, PluginError> {
    let mut result = ExtractedContent {
        bytes_read: bytes.len() as u64,
        method: "binary-strings".into(),
        ..ExtractedContent::default()
    };
    if config.extract_utf8_strings {
        extract_ascii_strings(bytes, config, cancelled, &mut result)?;
    }
    if config.extract_utf16_strings && result.extracted_text_bytes < config.max_extracted_text_bytes
    {
        extract_utf16_strings(bytes, true, config, cancelled, &mut result)?;
        if result.extracted_text_bytes < config.max_extracted_text_bytes {
            extract_utf16_strings(bytes, false, config, cancelled, &mut result)?;
        }
    }
    deduplicate_overlapping_utf16_segments(&mut result);
    if result.segments.len() >= MAX_SEGMENTS
        || result.extracted_text_bytes >= config.max_extracted_text_bytes
    {
        result.truncated = true;
    }
    Ok(result)
}

fn deduplicate_overlapping_utf16_segments(result: &mut ExtractedContent) {
    let mut buckets: HashMap<u64, Vec<usize>> = HashMap::new();
    let mut keep = vec![true; result.segments.len()];
    for (index, segment) in result.segments.iter().enumerate() {
        if !segment.method.starts_with("utf-16") {
            continue;
        }
        let mut hasher = DefaultHasher::new();
        segment.text.hash(&mut hasher);
        let hash = hasher.finish();
        let start = segment.source_byte_offset;
        let end = start.saturating_add(segment.source_byte_length);
        let duplicate = buckets.get(&hash).is_some_and(|prior| {
            prior.iter().copied().any(|prior_index| {
                let prior = &result.segments[prior_index];
                let prior_start = prior.source_byte_offset;
                let prior_end = prior_start.saturating_add(prior.source_byte_length);
                prior.text == segment.text && start < prior_end && prior_start < end
            })
        });
        if duplicate {
            keep[index] = false;
        } else {
            buckets.entry(hash).or_default().push(index);
        }
    }
    let mut index = 0usize;
    result.segments.retain(|_| {
        let retain = keep[index];
        index += 1;
        retain
    });
    result.extracted_text_bytes = result
        .segments
        .iter()
        .map(|segment| segment.text.len())
        .sum();
}

fn extract_ascii_strings(
    bytes: &[u8],
    config: &KeywordSearchConfig,
    cancelled: &AtomicBool,
    result: &mut ExtractedContent,
) -> Result<(), PluginError> {
    let mut start = 0usize;
    while start < bytes.len() {
        if start % READ_CHUNK_BYTES == 0 {
            check_cancelled(cancelled)?;
        }
        while start < bytes.len() && !is_ascii_string_byte(bytes[start]) {
            start += 1;
        }
        let mut end = start;
        while end < bytes.len() && is_ascii_string_byte(bytes[end]) {
            end += 1;
        }
        if end.saturating_sub(start) >= config.min_string_chars {
            let remaining = config
                .max_extracted_text_bytes
                .saturating_sub(result.extracted_text_bytes);
            if remaining == 0 || result.segments.len() >= MAX_SEGMENTS {
                result.truncated = true;
                break;
            }
            let length = (end - start).min(remaining);
            let text = String::from_utf8_lossy(&bytes[start..start + length]).into_owned();
            result.extracted_text_bytes += text.len();
            result.segments.push(TextSegment {
                text,
                source_byte_offset: start as u64,
                source_byte_length: length as u64,
                method: "ascii-strings".into(),
                unit: None,
                mapping: ByteMapping::Direct,
            });
            if length < end - start {
                result.truncated = true;
                break;
            }
        }
        start = end.saturating_add(1);
    }
    Ok(())
}

fn extract_utf16_strings(
    bytes: &[u8],
    little_endian: bool,
    config: &KeywordSearchConfig,
    cancelled: &AtomicBool,
    result: &mut ExtractedContent,
) -> Result<(), PluginError> {
    let (lo_idx, hi_idx) = if little_endian { (0, 1) } else { (1, 0) };
    let method = if little_endian {
        "utf-16le-strings"
    } else {
        "utf-16be-strings"
    };
    for alignment in 0..=1 {
        let mut offset = alignment;
        while offset + 1 < bytes.len() {
            if offset % READ_CHUNK_BYTES < 2 {
                check_cancelled(cancelled)?;
            }
            let start = offset;
            while offset + 1 < bytes.len()
                && bytes[offset + hi_idx] == 0
                && is_ascii_string_byte(bytes[offset + lo_idx])
            {
                offset += 2;
            }
            let run_chars = (offset - start) / 2;
            if run_chars >= config.min_string_chars {
                let remaining = config
                    .max_extracted_text_bytes
                    .saturating_sub(result.extracted_text_bytes);
                if remaining == 0 || result.segments.len() >= MAX_SEGMENTS {
                    result.truncated = true;
                    return Ok(());
                }
                let take_chars = run_chars.min(remaining);
                let mut text = String::with_capacity(take_chars);
                let mut pos = start;
                let end_copy = start + take_chars * 2;
                while pos < end_copy {
                    text.push(bytes[pos + lo_idx] as char);
                    pos += 2;
                }
                result.extracted_text_bytes += text.len();
                result.segments.push(TextSegment {
                    text,
                    source_byte_offset: start as u64,
                    source_byte_length: (offset - start) as u64,
                    method: method.into(),
                    unit: None,
                    mapping: ByteMapping::Decoded,
                });
            }
            offset = offset.saturating_add(2);
        }
    }
    Ok(())
}

fn is_ascii_string_byte(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e)
}

fn truncate_at_char_boundary(mut text: String, limit: usize) -> String {
    if text.len() <= limit {
        return text;
    }
    let mut boundary = limit;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    text.truncate(boundary);
    text
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Acquire) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_extraction_does_not_expand_unknown_entities() {
        let text = xml_text("<w:t>hello &xxe; world &amp; safe</w:t>", 100);
        assert_eq!(text, "hello world & safe");
    }

    #[test]
    fn printable_ratio_rejects_binary_control_data() {
        let text = "\0\u{1}\u{2}A";
        assert!(printable_ratio(text) < 0.85);
    }
}
