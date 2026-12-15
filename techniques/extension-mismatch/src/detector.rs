use crate::model::ByteRange;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalDetection {
    pub candidates: Vec<DetectedType>,
    pub bytes_examined: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DetectedType {
    pub mime_type: String,
    pub confidence_score: u8,
    pub signature_id: String,
    pub byte_ranges: Vec<ByteRange>,
}

pub(crate) fn detect(bytes: &[u8]) -> LocalDetection {
    let mut candidates = Vec::new();

    if starts(bytes, b"%PDF-") {
        push(
            &mut candidates,
            "application/pdf",
            100,
            "document.pdf",
            0,
            5,
        );
    }
    if starts(bytes, b"\x89PNG\r\n\x1a\n") {
        push(&mut candidates, "image/png", 100, "image.png", 0, 8);
    }
    if starts(bytes, b"\xff\xd8\xff") {
        push(&mut candidates, "image/jpeg", 99, "image.jpeg", 0, 3);
    }
    if starts(bytes, b"GIF87a") || starts(bytes, b"GIF89a") {
        push(&mut candidates, "image/gif", 100, "image.gif", 0, 6);
    }
    if starts(bytes, b"BM") {
        push(&mut candidates, "image/bmp", 96, "image.bmp", 0, 2);
    }
    if starts(bytes, b"II*\0") || starts(bytes, b"MM\0*") {
        push(&mut candidates, "image/tiff", 100, "image.tiff", 0, 4);
    }
    if starts(bytes, b"8BPS") {
        push(
            &mut candidates,
            "image/vnd.adobe.photoshop",
            100,
            "image.photoshop",
            0,
            4,
        );
    }
    if starts(bytes, b"\0\0\x01\0") {
        push(
            &mut candidates,
            "image/vnd.microsoft.icon",
            98,
            "image.icon",
            0,
            4,
        );
    }
    if starts(bytes, b"{\\rtf") {
        push(
            &mut candidates,
            "application/rtf",
            100,
            "document.rtf",
            0,
            5,
        );
    }
    if starts(bytes, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        push(
            &mut candidates,
            "application/x-ole-storage",
            100,
            "document.ole-cfb",
            0,
            8,
        );
    }
    if starts(bytes, b"SQLite format 3\0") {
        push(
            &mut candidates,
            "application/x-sqlite3",
            100,
            "database.sqlite3",
            0,
            16,
        );
    }
    if starts(bytes, b"7z\xbc\xaf'\x1c") {
        push(
            &mut candidates,
            "application/x-7z-compressed",
            100,
            "archive.7z",
            0,
            6,
        );
    }
    if starts(bytes, b"Rar!\x1a\x07\0") || starts(bytes, b"Rar!\x1a\x07\x01\0") {
        let length = if starts(bytes, b"Rar!\x1a\x07\x01\0") {
            8
        } else {
            7
        };
        push(
            &mut candidates,
            "application/vnd.rar",
            100,
            "archive.rar",
            0,
            length,
        );
    }
    if starts(bytes, b"\x1f\x8b\x08") {
        push(
            &mut candidates,
            "application/gzip",
            99,
            "archive.gzip",
            0,
            3,
        );
    }
    if starts(bytes, b"BZh") {
        push(
            &mut candidates,
            "application/x-bzip2",
            100,
            "archive.bzip2",
            0,
            3,
        );
    }
    if starts(bytes, b"\xfd7zXZ\0") {
        push(&mut candidates, "application/x-xz", 100, "archive.xz", 0, 6);
    }
    if bytes.get(257..262) == Some(b"ustar") {
        push(
            &mut candidates,
            "application/x-tar",
            98,
            "archive.tar",
            257,
            5,
        );
    }
    if bytes.get(32769..32774) == Some(b"CD001") {
        push(
            &mut candidates,
            "application/x-iso9660-image",
            99,
            "archive.iso9660",
            32769,
            5,
        );
    }

    if starts(bytes, b"PK\x03\x04") || starts(bytes, b"PK\x05\x06") || starts(bytes, b"PK\x07\x08")
    {
        candidates.push(refine_zip(bytes));
    }

    if starts(bytes, b"\x7fELF") {
        push(
            &mut candidates,
            "application/x-elf",
            100,
            "executable.elf",
            0,
            4,
        );
    }
    if let Some(pe_offset) = portable_executable_offset(bytes) {
        candidates.push(DetectedType {
            mime_type: "application/vnd.microsoft.portable-executable".into(),
            confidence_score: 100,
            signature_id: "executable.pe".into(),
            byte_ranges: vec![
                ByteRange {
                    offset: 0,
                    length: 2,
                },
                ByteRange {
                    offset: pe_offset as u64,
                    length: 4,
                },
            ],
        });
    } else if starts(bytes, b"MZ") {
        push(
            &mut candidates,
            "application/x-dosexec",
            80,
            "executable.dos",
            0,
            2,
        );
    }
    for signature in [
        b"\xfe\xed\xfa\xce".as_slice(),
        b"\xce\xfa\xed\xfe".as_slice(),
        b"\xfe\xed\xfa\xcf".as_slice(),
        b"\xcf\xfa\xed\xfe".as_slice(),
    ] {
        if starts(bytes, signature) {
            push(
                &mut candidates,
                "application/x-mach-binary",
                100,
                "executable.mach-o",
                0,
                4,
            );
        }
    }
    if starts(bytes, b"\xca\xfe\xba\xbe") {
        // This magic is shared by Java class files and universal Mach-O files.
        // Keep both candidates so default analysis suppresses a risky verdict.
        push(
            &mut candidates,
            "application/java-vm",
            80,
            "executable.java-or-fat-mach",
            0,
            4,
        );
        push(
            &mut candidates,
            "application/x-mach-binary",
            80,
            "executable.java-or-fat-mach",
            0,
            4,
        );
    }
    if starts(bytes, b"dex\n035\0") || starts(bytes, b"dex\n037\0") || starts(bytes, b"dex\n039\0")
    {
        push(
            &mut candidates,
            "application/vnd.android.dex",
            100,
            "executable.android-dex",
            0,
            8,
        );
    }
    if starts(bytes, b"\0asm") {
        push(
            &mut candidates,
            "application/wasm",
            100,
            "executable.wasm",
            0,
            4,
        );
    }
    if starts(bytes, b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F") {
        push(
            &mut candidates,
            "application/x-ms-shortcut",
            100,
            "windows.shortcut",
            0,
            20,
        );
    }

    if starts(bytes, b"fLaC") {
        push(&mut candidates, "audio/flac", 100, "audio.flac", 0, 4);
    }
    if starts(bytes, b"OggS") {
        push(&mut candidates, "application/ogg", 100, "media.ogg", 0, 4);
    }
    if starts(bytes, b"ID3") {
        push(&mut candidates, "audio/mpeg", 96, "audio.mp3-id3", 0, 3);
    }
    if starts(bytes, b"\x1aE\xdf\xa3") {
        push(
            &mut candidates,
            "video/x-matroska",
            100,
            "video.matroska",
            0,
            4,
        );
    }
    if starts(bytes, b"0&\xb2u\x8ef\xcf\x11\xa6\xd9\0\xaa\0b\xce\x6c") {
        push(&mut candidates, "video/x-ms-asf", 100, "media.asf", 0, 16);
    }
    if starts(bytes, b"!BDN") {
        push(
            &mut candidates,
            "application/vnd.ms-outlook-pst",
            100,
            "mail.pst",
            0,
            4,
        );
    }
    if starts(bytes, b"x\x9f>\x22") {
        push(
            &mut candidates,
            "application/vnd.ms-tnef",
            100,
            "mail.tnef",
            0,
            4,
        );
    }

    detect_riff(bytes, &mut candidates);
    detect_iso_base_media(bytes, &mut candidates);

    if !candidates
        .iter()
        .any(|candidate| candidate.mime_type == "application/zip")
    {
        static ZIP_HEADER: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
            std::sync::LazyLock::new(|| memchr::memmem::Finder::new(b"PK\x03\x04"));
        if let Some(offset) = ZIP_HEADER.find(bytes) {
            if offset > 0 {
                push(
                    &mut candidates,
                    "application/zip",
                    75,
                    "embedded-or-polyglot.zip",
                    offset,
                    4,
                );
            }
        }
    }

    candidates.sort_by(|left, right| {
        right
            .confidence_score
            .cmp(&left.confidence_score)
            .then_with(|| left.mime_type.cmp(&right.mime_type))
    });
    candidates.dedup_by(|left, right| left.mime_type == right.mime_type);

    LocalDetection {
        candidates,
        bytes_examined: bytes.len() as u64,
    }
}

fn refine_zip(bytes: &[u8]) -> DetectedType {
    let candidates = [
        (
            b"mimetypeapplication/epub+zip".as_slice(),
            "application/epub+zip",
            "container.zip.epub",
        ),
        (
            b"AndroidManifest.xml".as_slice(),
            "application/vnd.android.package-archive",
            "container.zip.apk",
        ),
        (
            b"word/".as_slice(),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "container.zip.ooxml.word",
        ),
        (
            b"xl/".as_slice(),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "container.zip.ooxml.excel",
        ),
        (
            b"ppt/".as_slice(),
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "container.zip.ooxml.powerpoint",
        ),
        (
            b"META-INF/MANIFEST.MF".as_slice(),
            "application/java-archive",
            "container.zip.jar",
        ),
    ];
    for (marker, mime_type, signature_id) in candidates {
        if let Some(offset) = find_bytes(bytes, marker) {
            let content_types = if signature_id.contains("ooxml") {
                let Some(position) = find_bytes(bytes, b"[Content_Types].xml") else {
                    continue;
                };
                Some(position)
            } else {
                None
            };
            let mut ranges = vec![
                ByteRange {
                    offset: 0,
                    length: 4,
                },
                ByteRange {
                    offset: offset as u64,
                    length: marker.len() as u64,
                },
            ];
            if let Some(content_types) = content_types {
                ranges.push(ByteRange {
                    offset: content_types as u64,
                    length: b"[Content_Types].xml".len() as u64,
                });
            }
            return DetectedType {
                mime_type: mime_type.into(),
                confidence_score: 98,
                signature_id: signature_id.into(),
                byte_ranges: ranges,
            };
        }
    }
    DetectedType {
        mime_type: "application/zip".into(),
        confidence_score: 100,
        signature_id: "archive.zip".into(),
        byte_ranges: vec![ByteRange {
            offset: 0,
            length: 4,
        }],
    }
}

fn detect_riff(bytes: &[u8], candidates: &mut Vec<DetectedType>) {
    if bytes.get(..4) != Some(b"RIFF") {
        return;
    }
    match bytes.get(8..12) {
        Some(b"WAVE") => push(candidates, "audio/wav", 100, "audio.wav", 0, 12),
        Some(b"AVI ") => push(candidates, "video/x-msvideo", 100, "video.avi", 0, 12),
        Some(b"WEBP") => push(candidates, "image/webp", 100, "image.webp", 0, 12),
        _ => {}
    }
}

fn detect_iso_base_media(bytes: &[u8], candidates: &mut Vec<DetectedType>) {
    if bytes.get(4..8) != Some(b"ftyp") {
        return;
    }
    let Some(brand) = bytes.get(8..12) else {
        return;
    };
    let (mime_type, signature_id) = match brand {
        b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1" => ("image/heic", "image.heic"),
        b"avif" | b"avis" => ("image/avif", "image.avif"),
        b"M4A " | b"M4B " => ("audio/mp4", "audio.mp4"),
        b"qt  " => ("video/quicktime", "video.quicktime"),
        _ => ("video/mp4", "video.mp4"),
    };
    push(candidates, mime_type, 96, signature_id, 4, 8);
}

fn portable_executable_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.get(..2)? != b"MZ" || bytes.len() < 0x40 {
        return None;
    }
    let offset = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
    (bytes.get(offset..offset.checked_add(4)?)? == b"PE\0\0").then_some(offset)
}

fn push(
    candidates: &mut Vec<DetectedType>,
    mime_type: &str,
    confidence_score: u8,
    signature_id: &str,
    offset: usize,
    length: usize,
) {
    candidates.push(DetectedType {
        mime_type: mime_type.into(),
        confidence_score,
        signature_id: signature_id.into(),
        byte_ranges: vec![ByteRange {
            offset: offset as u64,
            length: length as u64,
        }],
    });
}

fn starts(bytes: &[u8], signature: &[u8]) -> bool {
    bytes.starts_with(signature)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_search_preserves_first_byte_offset() {
        for marker in [
            b"PK\x03\x04".as_slice(),
            b"[Content_Types].xml",
            b"",
            b"aaa",
        ] {
            for prefix in [0, 1, 15, 32, 63, 127, 128, 129, 4095, 65535] {
                let mut bytes = vec![0xff; prefix];
                assert_eq!(find_bytes(&bytes, marker), marker.is_empty().then_some(0));
                bytes.extend_from_slice(marker);
                bytes.extend_from_slice(marker);
                let expected = if marker.is_empty() { 0 } else { prefix };
                assert_eq!(find_bytes(&bytes, marker), Some(expected));
            }
        }
    }

    #[test]
    fn identifies_pdf_without_consulting_a_filename() {
        let detection = detect(b"%PDF-1.7\n");
        assert_eq!(detection.candidates[0].mime_type, "application/pdf");
        assert_eq!(detection.candidates[0].confidence_score, 100);
    }

    #[test]
    fn generic_zip_does_not_claim_an_ooxml_subtype_without_both_markers() {
        let detection = detect(b"PK\x03\x04word/document.xml");
        assert_eq!(detection.candidates[0].mime_type, "application/zip");
    }

    #[test]
    fn ambiguous_java_or_mach_magic_remains_ambiguous() {
        let detection = detect(b"\xca\xfe\xba\xbe\0\0\0\x34");
        assert_eq!(detection.candidates.len(), 2);
    }

    #[test]
    fn appended_zip_is_reported_as_competing_evidence() {
        let detection = detect(b"%PDF-1.7\ncontent PK\x03\x04zip");
        assert_eq!(detection.candidates.len(), 2);
        assert!(
            detection
                .candidates
                .iter()
                .any(|item| item.mime_type == "application/zip")
        );
    }
}
