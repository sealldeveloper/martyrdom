use serde::{Deserialize, de::IgnoredAny};

use crate::{
    database::{BUILTIN_DATABASE_NAME, BUILTIN_DATABASE_VERSION, CompiledRule, SignatureCatalog},
    model::ByteRange,
};

#[derive(Debug, Clone, PartialEq)]
pub struct Detection {
    pub mime_type: String,
    pub description: String,
    pub confidence: &'static str,
    pub confidence_score: u8,
    pub method: &'static str,
    pub signature_id: Option<String>,
    pub signature_database: String,
    pub signature_database_version: String,
    pub byte_ranges: Vec<ByteRange>,
}

pub fn detect_type(bytes: &[u8], file_size: u64, catalog: &SignatureCatalog) -> Detection {
    if file_size == 0 {
        return Detection::new(
            "application/octet-stream",
            "Empty file",
            100,
            "empty",
            None,
            BUILTIN_DATABASE_NAME,
            BUILTIN_DATABASE_VERSION,
            Vec::new(),
        );
    }

    if let Some(rule) = best_matching_rule(catalog, bytes, true) {
        return from_rule(rule);
    }

    if let Some(detection) = detect_portable_executable(bytes) {
        return detection;
    }

    if let Some(rule) = best_matching_rule(catalog, bytes, false) {
        let detection = from_rule(rule);
        if rule.mime_type == "application/zip" {
            return refine_zip(bytes, detection);
        }
        return detection;
    }

    detect_text(bytes, file_size).unwrap_or_else(unknown_detection)
}

impl Detection {
    #[allow(clippy::too_many_arguments)]
    fn new(
        mime_type: impl Into<String>,
        description: impl Into<String>,
        confidence_score: u8,
        method: &'static str,
        signature_id: Option<String>,
        signature_database: impl Into<String>,
        signature_database_version: impl Into<String>,
        byte_ranges: Vec<ByteRange>,
    ) -> Self {
        Self {
            mime_type: mime_type.into(),
            description: description.into(),
            confidence: confidence_label(confidence_score),
            confidence_score,
            method,
            signature_id,
            signature_database: signature_database.into(),
            signature_database_version: signature_database_version.into(),
            byte_ranges,
        }
    }
}

fn best_matching_rule<'a>(
    catalog: &'a SignatureCatalog,
    bytes: &[u8],
    custom: bool,
) -> Option<&'a CompiledRule> {
    if bytes.is_empty() {
        return None;
    }
    let index = if custom {
        if !catalog.has_custom {
            return None;
        }
        &catalog.custom_index
    } else {
        if catalog.builtin_index.empty {
            return None;
        }
        &catalog.builtin_index
    };
    let mut best: Option<((i32, u8, usize, usize), &'a CompiledRule)> = None;
    let first_bucket = &index.offset0[bytes[0] as usize];
    for &idx in first_bucket.iter().chain(index.non_offset0.iter()) {
        let rule = &catalog.rules[idx];
        if rule_matches(rule, bytes) {
            let key = (rule.priority, rule.confidence, rule.total_pattern_bytes, idx);
            if best.as_ref().is_none_or(|(best_key, _)| key > *best_key) {
                best = Some((key, rule));
            }
        }
    }
    best.map(|(_, rule)| rule)
}

fn rule_matches(rule: &CompiledRule, bytes: &[u8]) -> bool {
    rule.patterns.iter().all(|pattern| {
        let Some(end) = pattern.offset.checked_add(pattern.bytes.len()) else {
            return false;
        };
        bytes.get(pattern.offset..end) == Some(pattern.bytes.as_slice())
    })
}

fn from_rule(rule: &CompiledRule) -> Detection {
    Detection::new(
        &rule.mime_type,
        &rule.description,
        rule.confidence,
        if rule.custom {
            "custom-signature"
        } else {
            "signature"
        },
        Some(rule.id.clone()),
        &rule.database_name,
        &rule.database_version,
        rule.patterns
            .iter()
            .map(|pattern| ByteRange {
                offset: pattern.offset as u64,
                length: pattern.bytes.len() as u64,
            })
            .collect(),
    )
}

fn detect_portable_executable(bytes: &[u8]) -> Option<Detection> {
    if bytes.get(..2)? != b"MZ" || bytes.len() < 0x40 {
        return None;
    }
    let offset = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if bytes.get(offset..offset.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    Some(Detection::new(
        "application/vnd.microsoft.portable-executable",
        "Windows Portable Executable",
        100,
        "signature",
        Some("executable.pe".into()),
        BUILTIN_DATABASE_NAME,
        BUILTIN_DATABASE_VERSION,
        vec![
            ByteRange {
                offset: 0,
                length: 2,
            },
            ByteRange {
                offset: offset as u64,
                length: 4,
            },
        ],
    ))
}

fn refine_zip(bytes: &[u8], mut detection: Detection) -> Detection {
    let refinements = [
        (
            b"application/epub+zip".as_slice(),
            "application/epub+zip",
            "EPUB publication",
            "container.zip.epub",
        ),
        (
            b"AndroidManifest.xml".as_slice(),
            "application/vnd.android.package-archive",
            "Android application package",
            "container.zip.apk",
        ),
        (
            b"word/".as_slice(),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "Office Open XML word-processing document",
            "container.zip.ooxml.word",
        ),
        (
            b"xl/".as_slice(),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "Office Open XML spreadsheet",
            "container.zip.ooxml.excel",
        ),
        (
            b"ppt/".as_slice(),
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "Office Open XML presentation",
            "container.zip.ooxml.powerpoint",
        ),
        (
            b"META-INF/MANIFEST.MF".as_slice(),
            "application/java-archive",
            "Java archive",
            "container.zip.jar",
        ),
    ];
    for (marker, mime_type, description, signature_id) in refinements {
        if let Some(offset) = find_bytes(bytes, marker) {
            let content_types_offset = if signature_id.contains("ooxml") {
                let Some(content_types_offset) = find_bytes(bytes, b"[Content_Types].xml") else {
                    continue;
                };
                Some(content_types_offset)
            } else {
                None
            };
            detection.mime_type = mime_type.into();
            detection.description = description.into();
            detection.signature_id = Some(signature_id.into());
            detection.confidence_score = detection.confidence_score.min(98);
            detection.confidence = confidence_label(detection.confidence_score);
            detection.byte_ranges.push(ByteRange {
                offset: offset as u64,
                length: marker.len() as u64,
            });
            if let Some(content_types_offset) = content_types_offset {
                detection.byte_ranges.push(ByteRange {
                    offset: content_types_offset as u64,
                    length: b"[Content_Types].xml".len() as u64,
                });
            }
            return detection;
        }
    }
    detection
}

fn detect_text(bytes: &[u8], file_size: u64) -> Option<Detection> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        let text = std::str::from_utf8(bytes.get(3..)?).ok()?;
        if !text.as_bytes().contains(&0) && acceptable_control_ratio(text) {
            return Some(text_detection(text, file_size == bytes.len() as u64, 3, 90));
        }
        // The BOM itself can tip a borderline control ratio below 1%.
        // Check the full window below just as for unmarked input.
    }
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        return Some(Detection::new(
            "text/plain",
            "Unicode text with UTF-16 byte-order mark",
            85,
            "text-heuristic",
            Some("text.utf16-bom".into()),
            BUILTIN_DATABASE_NAME,
            BUILTIN_DATABASE_VERSION,
            vec![ByteRange {
                offset: 0,
                length: 2,
            }],
        ));
    }
    if bytes.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if !acceptable_control_ratio(text) {
        return None;
    }
    Some(text_detection(text, file_size == bytes.len() as u64, 0, 70))
}

fn text_detection(text: &str, complete: bool, bom_offset: usize, plain_score: u8) -> Detection {
    let trimmed = text.trim_start_matches(char::is_whitespace);
    let content_offset = bom_offset + text.len().saturating_sub(trimmed.len());
    let starts_html = |prefix: &[u8]| {
        trimmed
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    if trimmed.starts_with("<?xml") {
        return heuristic_detection(
            "application/xml",
            "XML document",
            92,
            "text.xml",
            content_offset,
            5,
        );
    }
    if starts_html(b"<!doctype html") || starts_html(b"<html") || starts_html(b"<head") {
        return heuristic_detection(
            "text/html",
            "HTML document",
            92,
            "text.html",
            content_offset,
            trimmed.len().min(32),
        );
    }
    if trimmed.starts_with("#!/bin/") || trimmed.starts_with("#!/usr/bin/env ") {
        let length = trimmed.lines().next().map(str::len).unwrap_or(2).min(256);
        return heuristic_detection(
            "text/x-shellscript",
            "Shell script",
            86,
            "text.shebang",
            content_offset,
            length,
        );
    }
    if matches!(trimmed.as_bytes().first(), Some(b'{' | b'[')) {
        if complete && is_complete_json(trimmed) {
            return heuristic_detection(
                "application/json",
                "JSON document",
                94,
                "text.json",
                content_offset,
                trimmed.len().min(256),
            );
        }
        if !complete {
            return heuristic_detection(
                "application/json",
                "Probable JSON document (identification window is partial)",
                65,
                "text.json-prefix",
                content_offset,
                trimmed.len().min(64),
            );
        }
    }
    heuristic_detection(
        "text/plain",
        "Plain text",
        plain_score,
        "text.plain",
        bom_offset,
        text.len().min(256),
    )
}

fn heuristic_detection(
    mime_type: &str,
    description: &str,
    score: u8,
    signature_id: &str,
    offset: usize,
    length: usize,
) -> Detection {
    Detection::new(
        mime_type,
        description,
        score,
        "text-heuristic",
        Some(signature_id.into()),
        BUILTIN_DATABASE_NAME,
        BUILTIN_DATABASE_VERSION,
        if length == 0 {
            Vec::new()
        } else {
            vec![ByteRange {
                offset: offset as u64,
                length: length as u64,
            }]
        },
    )
}

fn is_complete_json(text: &str) -> bool {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    IgnoredAny::deserialize(&mut deserializer).is_ok() && deserializer.end().is_ok()
}

fn acceptable_control_ratio(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() >= 64 {
        // 240 is a multiple of 16 and small enough for a byte accumulator.
        // Count ASCII controls except BS, TAB, LF, FF and CR.
        let mut controls = 0usize;
        for chunk in bytes.chunks(240) {
            let count: u8 = chunk
                .iter()
                .map(|&b| u8::from((b < 8) | (b == 11) | (14..32).contains(&b) | (b == 127)))
                .sum();
            controls += usize::from(count);
            if controls > bytes.len() / 100 {
                return false;
            }
        }
        return true;
    }
    // Short windows cannot contain even one counted control.
    const CONTROL: [u8; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < table.len() {
            let byte = i as u8;
            table[i] = (byte.is_ascii_control()
                && !matches!(byte, b'\t' | b'\n' | b'\r' | 0x0c | 0x08))
                as u8;
            i += 1;
        }
        table
    };
    bytes.iter().all(|&b| CONTROL[b as usize] == 0)
}

fn unknown_detection() -> Detection {
    Detection::new(
        "application/octet-stream",
        "Unknown binary data",
        0,
        "unknown",
        None,
        BUILTIN_DATABASE_NAME,
        BUILTIN_DATABASE_VERSION,
        Vec::new(),
    )
}

fn confidence_label(score: u8) -> &'static str {
    match score {
        98..=100 => "certain",
        90..=97 => "high",
        70..=89 => "medium",
        1..=69 => "low",
        _ => "unknown",
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> SignatureCatalog {
        SignatureCatalog::built_in().unwrap()
    }

    #[test]
    fn equal_priority_matches_preserve_catalog_order_across_offsets() {
        let catalog = catalog().with_custom_from_config(&serde_json::json!({
            "customSignatures": [
                {"id":"example.offset", "mimeType":"application/x-offset", "description":"Offset",
                 "patterns":[{"offset":1,"ascii":"PDF"}]},
                {"id":"example.prefix", "mimeType":"application/x-prefix", "description":"Prefix",
                 "patterns":[{"offset":0,"ascii":"%PD"}]}
            ]
        })).unwrap();
        assert_eq!(
            detect_type(b"%PDF-", 5, &catalog).mime_type,
            "application/x-prefix"
        );
        assert_eq!(
            detect_type(b"!PDF-", 5, &catalog).mime_type,
            "application/x-offset"
        );
        assert!(best_matching_rule(&catalog, &[], true).is_none());
        for rule in &catalog.rules {
            let mut input = vec![0; catalog.required_prefix_bytes()];
            for pattern in &rule.patterns {
                input[pattern.offset..][..pattern.bytes.len()].copy_from_slice(&pattern.bytes);
            }
            let expected = catalog
                .rules
                .iter()
                .filter(|r| r.custom == rule.custom && rule_matches(r, &input))
                .max_by_key(|r| {
                    (
                        r.priority,
                        r.confidence,
                        r.patterns.iter().map(|p| p.bytes.len()).sum::<usize>(),
                    )
                });
            let actual = best_matching_rule(&catalog, &input, rule.custom);
            assert_eq!(actual.map(|r| &r.id), expected.map(|r| &r.id));
        }
    }

    #[test]
    fn identifies_signature_without_extension() {
        let detection = detect_type(b"%PDF-1.7\n", 9, &catalog());
        assert_eq!(detection.mime_type, "application/pdf");
        assert_eq!(detection.method, "signature");
    }

    #[test]
    fn shebang_range_matches_first_line_at_byte_cap() {
        for n in 250..260 {
            for tail in ["", "\r", "\n", "\r\n", "\r\r\n", "山\n", "🦀\r\n"] {
                let line = format!("#!/bin/{}{tail}", "x".repeat(n - 7));
                let result = text_detection(&line, true, 3, 70);
                assert_eq!(result.mime_type, "text/x-shellscript");
                assert_eq!(result.byte_ranges[0].offset, 3);
                assert_eq!(
                    result.byte_ranges[0].length,
                    line.lines().next().unwrap().len().min(256) as u64
                );
            }
        }
    }

    #[test]
    fn html_prefix_preserves_case_insensitive_matches_and_byte_ranges() {
        for prefix in ["<HtMl", "<HEad", "<!DOCTYPE HTML"] {
            for n in [0, 16, 300] {
                let text = format!("\u{2003}{prefix}{}", "λ".repeat(n));
                let result = text_detection(&text, true, 0, 70);
                assert_eq!(result.mime_type, "text/html");
                assert_eq!(result.byte_ranges[0].offset, 3);
                assert_eq!(
                    result.byte_ranges[0].length,
                    (text.len() - 3).min(32) as u64
                );
            }
        }
        assert_eq!(text_detection("<he💡", true, 0, 70).mime_type, "text/plain");
    }

    #[test]
    fn control_ratio_matches_reference_across_chunk_boundaries() {
        for len in [1, 63, 64, 99, 100, 239, 240, 241, 480, 481] {
            for byte in 0..=127 {
                for count in [1, len / 100, len / 100 + 1, len] {
                    let mut bytes = vec![b'a'; len];
                    bytes[len - count..].fill(byte);
                    let counted = byte.is_ascii_control() && !matches!(byte, 8 | 9 | 10 | 12 | 13);
                    assert_eq!(
                        acceptable_control_ratio(std::str::from_utf8(&bytes).unwrap()),
                        !counted || count * 100 <= len
                    );
                }
            }
        }
    }

    #[test]
    fn marked_text_preserves_control_threshold_and_null_rejection() {
        let mut bytes = b"\xef\xbb\xbf\x01".to_vec();
        bytes.resize(99, b'a');
        assert!(detect_text(&bytes, 99).is_none());
        bytes.push(b'a');
        assert!(detect_text(&bytes, 100).is_some());
        bytes.resize(103, b'a');
        assert!(detect_text(&bytes, 103).is_some());
        bytes[3] = 0;
        assert!(detect_text(&bytes, 103).is_none());
    }

    #[test]
    fn identifies_json_only_when_content_supports_it() {
        let detection = detect_type(br#" {"answer":42} "#, 15, &catalog());
        assert_eq!(detection.mime_type, "application/json");
        assert_eq!(detection.confidence, "high");
    }

    #[test]
    fn does_not_call_binary_utf8_text() {
        let detection = detect_type(b"hello\0world", 11, &catalog());
        assert_eq!(detection.mime_type, "application/octet-stream");
        assert_eq!(detection.confidence, "unknown");
    }

    #[test]
    fn represents_empty_files_explicitly() {
        let detection = detect_type(&[], 0, &catalog());
        assert_eq!(detection.mime_type, "application/octet-stream");
        assert_eq!(detection.method, "empty");
        assert_eq!(detection.confidence, "certain");
    }

    #[test]
    fn validates_pe_pointer_before_classifying() {
        let mut executable = vec![0_u8; 132];
        executable[..2].copy_from_slice(b"MZ");
        executable[0x3c..0x40].copy_from_slice(&128_u32.to_le_bytes());
        executable[128..132].copy_from_slice(b"PE\0\0");
        let detection = detect_type(&executable, executable.len() as u64, &catalog());
        assert_eq!(
            detection.mime_type,
            "application/vnd.microsoft.portable-executable"
        );
        assert_eq!(detection.byte_ranges.len(), 2);
    }
}
