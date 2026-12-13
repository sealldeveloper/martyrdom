use crate::model::ByteRange;

const CFB_MAGIC: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const KDBX_MAGIC: &[u8] = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5";
const SEVEN_ZIP_MAGIC: &[u8] = b"7z\xbc\xaf'\x1c";
const RAR4_MAGIC: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5_MAGIC: &[u8] = b"Rar!\x1a\x07\x01\x00";
const LUKS_MAGIC: &[u8] = b"LUKS\xba\xbe";

#[derive(Debug, Clone, PartialEq)]
pub struct Detection {
    pub kind: &'static str,
    pub family: &'static str,
    pub reason: String,
    pub confidence: u8,
    pub method: &'static str,
    pub ranges: Vec<ByteRange>,
}

pub struct ScanSegments<'a> {
    pub prefix: &'a [u8],
    pub tail: &'a [u8],
    pub tail_offset: u64,
}

pub fn detect(segments: &ScanSegments<'_>) -> Vec<Detection> {
    let mut findings = Vec::new();
    detect_container_signatures(segments, &mut findings);
    detect_archives(segments, &mut findings);
    detect_documents(segments, &mut findings);
    detect_databases(segments, &mut findings);
    findings
}

pub fn is_known_compressed(prefix: &[u8]) -> bool {
    starts(prefix, b"PK\x03\x04")
        || starts(prefix, SEVEN_ZIP_MAGIC)
        || starts(prefix, RAR4_MAGIC)
        || starts(prefix, RAR5_MAGIC)
        || starts(prefix, b"\x1f\x8b")
        || starts(prefix, b"BZh")
        || starts(prefix, b"\xfd7zXZ\x00")
        || starts(prefix, b"\x28\xb5\x2f\xfd")
        || starts(prefix, b"\x89PNG\r\n\x1a\n")
        || starts(prefix, b"\xff\xd8\xff")
        || (prefix.len() >= 12 && &prefix[4..8] == b"ftyp")
        || (prefix.len() >= 12 && &prefix[..4] == b"RIFF" && &prefix[8..12] == b"WEBP")
}

fn detect_container_signatures(segments: &ScanSegments<'_>, findings: &mut Vec<Detection>) {
    let prefix = segments.prefix;
    if prefix.get(3..11) == Some(b"-FVE-FS-") {
        findings.push(detection(
            "bitlocker_volume",
            "BitLocker",
            "BitLocker FVE filesystem signature is present at volume offset 3",
            100,
            "header_signature",
            vec![range(3, 8)],
        ));
    }
    if starts(prefix, LUKS_MAGIC) {
        let version = prefix
            .get(6..8)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
        findings.push(detection(
            "luks_volume",
            "LUKS",
            format!(
                "LUKS volume header signature is present{}",
                version.map_or(String::new(), |value| format!(" (version {value})"))
            ),
            100,
            "header_signature",
            vec![range(0, 8)],
        ));
    }
    if starts(prefix, KDBX_MAGIC) {
        findings.push(detection(
            "keepass_database",
            "KeePass KDBX",
            "KeePass KDBX encrypted database signature is present",
            100,
            "header_signature",
            vec![range(0, 8)],
        ));
    }
    if starts(prefix, b"Salted__") {
        findings.push(detection(
            "openssl_salted_payload",
            "OpenSSL enc",
            "OpenSSL salted encrypted payload marker is present",
            98,
            "header_signature",
            vec![range(0, 8)],
        ));
    }
    if starts(prefix, b"age-encryption.org/v1") {
        findings.push(detection(
            "age_payload",
            "age",
            "age encrypted-file header is present",
            100,
            "header_signature",
            vec![range(0, 21)],
        ));
    }
    if starts(prefix, b"-----BEGIN PGP MESSAGE-----") {
        findings.push(detection(
            "openpgp_armored_message",
            "OpenPGP",
            "ASCII-armored OpenPGP encrypted message header is present",
            100,
            "header_signature",
            vec![range(0, 27)],
        ));
    }
}

fn detect_archives(segments: &ScanSegments<'_>, findings: &mut Vec<Detection>) {
    if starts(segments.prefix, b"PK") {
        let mut ranges = zip_encryption_ranges(segments.prefix, 0);
        if !segments.tail.is_empty() && segments.tail_offset > 0 {
            ranges.extend(zip_encryption_ranges(segments.tail, segments.tail_offset));
        }
        deduplicate_ranges(&mut ranges);
        if !ranges.is_empty() {
            findings.push(detection(
                "encrypted_zip_archive",
                "ZIP",
                "At least one ZIP entry has the general-purpose encryption flag set",
                99,
                "archive_header_flags",
                ranges,
            ));
        }
    }

    if starts(segments.prefix, SEVEN_ZIP_MAGIC) {
        if let Some(offset) = find_bytes(segments.prefix, b"\x06\xf1\x07\x01") {
            findings.push(detection(
                "encrypted_7z_archive",
                "7-Zip",
                "7-Zip AES codec identifier is present in the bounded archive header scan",
                95,
                "archive_crypto_method",
                vec![range(offset as u64, 4)],
            ));
        }
    }

    if starts(segments.prefix, RAR4_MAGIC) {
        if let Some(offset) = rar4_encryption_offset(segments.prefix) {
            findings.push(detection(
                "encrypted_rar_archive",
                "RAR4",
                "RAR4 archive or file header has a password-encryption flag set",
                99,
                "archive_header_flags",
                vec![range(offset as u64, 2)],
            ));
        }
    } else if starts(segments.prefix, RAR5_MAGIC) {
        if let Some(offset) = rar5_encryption_offset(segments.prefix) {
            findings.push(detection(
                "encrypted_rar_archive",
                "RAR5",
                "RAR5 encryption header is present",
                99,
                "archive_encryption_header",
                vec![range(offset as u64, 1)],
            ));
        }
    }
}

fn detect_documents(segments: &ScanSegments<'_>, findings: &mut Vec<Detection>) {
    if starts(segments.prefix, b"%PDF-") {
        if let Some(range) = find_in_segments(segments, b"/Encrypt") {
            findings.push(detection(
                "encrypted_pdf_document",
                "PDF",
                "PDF encryption dictionary reference (/Encrypt) is present",
                97,
                "document_structure_marker",
                vec![range],
            ));
        }
    }

    if starts(segments.prefix, CFB_MAGIC) {
        let encryption_info = utf16le("EncryptionInfo");
        let encrypted_package = utf16le("EncryptedPackage");
        if let (Some(info), Some(package)) = (
            find_in_segments(segments, &encryption_info),
            find_in_segments(segments, &encrypted_package),
        ) {
            findings.push(detection(
                "encrypted_ooxml_document",
                "Microsoft Office OOXML",
                "OLE compound file contains both EncryptionInfo and EncryptedPackage directory markers",
                96,
                "compound_file_stream_markers",
                vec![info, package],
            ));
        }
    }
}

fn detect_databases(segments: &ScanSegments<'_>, findings: &mut Vec<Detection>) {
    let prefix = segments.prefix;
    if prefix.len() >= 0x98
        && prefix.first() == Some(&0)
        && matches!(prefix.get(4..19), Some(name) if name == b"Standard Jet DB")
        && matches!(prefix[0x14], 0 | 1)
    {
        let mut header = prefix[..0x98].to_vec();
        let length = if header[0x14] == 0 { 126 } else { 128 };
        rc4_transform(&[0xc7, 0xda, 0x39, 0x6b], &mut header[0x18..0x18 + length]);
        let key = u32::from_le_bytes(header[0x3e..0x42].try_into().unwrap());
        if key != 0 {
            findings.push(detection(
                "encrypted_access_jet_database",
                "Microsoft Access Jet",
                "De-obfuscated Jet database header contains a non-zero page-encryption key",
                99,
                "database_header_key",
                vec![range(0x3e, 4)],
            ));
        }
    }

    if prefix.len() > 0x29a
        && prefix.first() == Some(&0)
        && matches!(prefix.get(4..19), Some(name) if name == b"Standard ACE DB")
    {
        let length = u16::from_le_bytes([prefix[0x299], prefix[0x29a]]);
        if length > 0 {
            findings.push(detection(
                "encrypted_access_ace_database",
                "Microsoft Access ACE",
                format!(
                    "ACE database header declares an Office encryption descriptor ({length} bytes)"
                ),
                98,
                "database_encryption_descriptor",
                vec![range(0x299, 2)],
            ));
        }
    }
}

fn zip_encryption_ranges(bytes: &[u8], base: u64) -> Vec<ByteRange> {
    let mut ranges = Vec::new();
    let mut cursor = 0_usize;
    while cursor + 10 <= bytes.len() {
        let Some(relative) = find_bytes(&bytes[cursor..], b"PK") else {
            break;
        };
        let offset = cursor + relative;
        if offset + 10 > bytes.len() {
            break;
        }
        let signature = &bytes[offset..offset + 4];
        let flag_offset = match signature {
            b"PK\x03\x04" => Some(offset + 6),
            b"PK\x01\x02" => Some(offset + 8),
            _ => None,
        };
        if let Some(flag_offset) = flag_offset {
            let flags = u16::from_le_bytes([bytes[flag_offset], bytes[flag_offset + 1]]);
            if flags & 1 != 0 {
                ranges.push(range(base + flag_offset as u64, 2));
            }
        }
        cursor = offset + 2;
    }
    ranges
}

fn rar4_encryption_offset(bytes: &[u8]) -> Option<usize> {
    let mut cursor = RAR4_MAGIC.len();
    while cursor + 7 <= bytes.len() {
        let header_type = bytes[cursor + 2];
        let flags = u16::from_le_bytes([bytes[cursor + 3], bytes[cursor + 4]]);
        let header_size = u16::from_le_bytes([bytes[cursor + 5], bytes[cursor + 6]]) as usize;
        if header_size < 7 || cursor + header_size > bytes.len() {
            return None;
        }
        if (header_type == 0x73 && flags & 0x0080 != 0)
            || (header_type == 0x74 && flags & 0x0004 != 0)
        {
            return Some(cursor + 3);
        }
        let additional = if flags & 0x8000 != 0 && cursor + 11 <= bytes.len() {
            u32::from_le_bytes(bytes[cursor + 7..cursor + 11].try_into().ok()?) as usize
        } else {
            0
        };
        cursor = cursor.checked_add(header_size)?.checked_add(additional)?;
    }
    None
}

fn rar5_encryption_offset(bytes: &[u8]) -> Option<usize> {
    let mut cursor = RAR5_MAGIC.len();
    while cursor + 5 < bytes.len() {
        cursor += 4; // header CRC
        let (header_size, used) = read_vint(bytes.get(cursor..)?)?;
        cursor += used;
        let header_end = cursor.checked_add(header_size as usize)?;
        if header_end > bytes.len() {
            return None;
        }
        let type_offset = cursor;
        let (header_type, _used) = read_vint(bytes.get(cursor..)?)?;
        if header_type == 4 {
            return Some(type_offset);
        }
        cursor = header_end;
    }
    None
}

fn read_vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0_u64;
    for (index, byte) in bytes.iter().copied().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

fn rc4_transform(key: &[u8], bytes: &mut [u8]) {
    let mut state = [0_u8; 256];
    for (index, item) in state.iter_mut().enumerate() {
        *item = index as u8;
    }
    let mut j = 0_usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xff;
        state.swap(i, j);
    }
    let (mut i, mut j) = (0_usize, 0_usize);
    for byte in bytes {
        i = (i + 1) & 0xff;
        j = (j + state[i] as usize) & 0xff;
        state.swap(i, j);
        let key_byte = state[(state[i] as usize + state[j] as usize) & 0xff];
        *byte ^= key_byte;
    }
}

fn find_in_segments(segments: &ScanSegments<'_>, needle: &[u8]) -> Option<ByteRange> {
    find_bytes(segments.prefix, needle)
        .map(|offset| range(offset as u64, needle.len() as u64))
        .or_else(|| {
            find_bytes(segments.tail, needle)
                .map(|offset| range(segments.tail_offset + offset as u64, needle.len() as u64))
        })
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn utf16le(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn starts(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.starts_with(prefix)
}

fn detection(
    kind: &'static str,
    family: &'static str,
    reason: impl Into<String>,
    confidence: u8,
    method: &'static str,
    ranges: Vec<ByteRange>,
) -> Detection {
    Detection {
        kind,
        family,
        reason: reason.into(),
        confidence,
        method,
        ranges,
    }
}

fn range(offset: u64, length: u64) -> ByteRange {
    ByteRange { offset, length }
}

fn deduplicate_ranges(ranges: &mut Vec<ByteRange>) {
    ranges.sort_by_key(|item| (item.offset, item.length));
    ranges.dedup();
    ranges.truncate(32);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segments(bytes: &[u8]) -> ScanSegments<'_> {
        ScanSegments {
            prefix: bytes,
            tail: &[],
            tail_offset: 0,
        }
    }

    #[test]
    fn detects_zip_encryption_flag() {
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend_from_slice(&20_u16.to_le_bytes());
        zip.extend_from_slice(&1_u16.to_le_bytes());
        zip.resize(30, 0);
        let findings = detect(&segments(&zip));
        assert_eq!(findings[0].kind, "encrypted_zip_archive");
    }

    #[test]
    fn plain_zip_is_not_reported() {
        let mut zip = b"PK\x03\x04".to_vec();
        zip.resize(30, 0);
        assert!(detect(&segments(&zip)).is_empty());
        assert!(is_known_compressed(&zip));
    }

    #[test]
    fn detects_pdf_encrypt_dictionary() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Encrypt 2 0 R >>";
        assert_eq!(detect(&segments(pdf))[0].kind, "encrypted_pdf_document");
    }

    #[test]
    fn detects_bitlocker_signature() {
        let bytes = b"\xebX\x90-FVE-FS-";
        assert_eq!(detect(&segments(bytes))[0].kind, "bitlocker_volume");
    }

    #[test]
    fn detects_encrypted_ooxml_stream_markers() {
        let mut bytes = CFB_MAGIC.to_vec();
        bytes.resize(512, 0);
        bytes.extend(utf16le("EncryptionInfo"));
        bytes.extend(utf16le("EncryptedPackage"));
        assert_eq!(
            detect(&segments(&bytes))[0].kind,
            "encrypted_ooxml_document"
        );
    }

    #[test]
    fn detects_jet_page_encryption_key_after_header_unmask() {
        let mut bytes = vec![0_u8; 0x98];
        bytes[4..19].copy_from_slice(b"Standard Jet DB");
        bytes[0x14] = 1;
        bytes[0x3e..0x42].copy_from_slice(&0x1020_3040_u32.to_le_bytes());
        rc4_transform(&[0xc7, 0xda, 0x39, 0x6b], &mut bytes[0x18..0x98]);
        assert_eq!(
            detect(&segments(&bytes))[0].kind,
            "encrypted_access_jet_database"
        );
    }

    #[test]
    fn detects_7z_aes_method_marker() {
        let mut bytes = SEVEN_ZIP_MAGIC.to_vec();
        bytes.extend_from_slice(b"header");
        bytes.extend_from_slice(b"\x06\xf1\x07\x01");
        assert_eq!(detect(&segments(&bytes))[0].kind, "encrypted_7z_archive");
    }
}
