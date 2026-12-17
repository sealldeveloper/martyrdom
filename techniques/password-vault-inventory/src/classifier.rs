use crate::model::{
    CandidateBasis, DetectionState, EncryptionAssessment, Family, HeaderReason, HeaderState,
    MAX_PREFIX_BYTES, StoreFormat,
};

pub const KDBX_MAGIC: &[u8; 8] = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5";
pub const KDB_MAGIC: &[u8; 8] = b"\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5";
const PWS3_FIXED_HEADER_BYTES: usize = 152;
const END_MARKER: &[u8; 4] = b"\x0d\x0a\x0d\x0a";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub family: Family,
    pub format: StoreFormat,
    pub version: Option<String>,
    pub state: DetectionState,
    pub signature_valid: bool,
    pub header_state: HeaderState,
    pub header_reason: HeaderReason,
    pub candidate_basis: Option<CandidateBasis>,
    pub encryption: EncryptionAssessment,
}

impl Detection {
    fn signature(family: Family, format: StoreFormat) -> Self {
        Self {
            family,
            format,
            version: None,
            state: DetectionState::SignatureIdentified,
            signature_valid: true,
            header_state: HeaderState::SignatureOnly,
            header_reason: HeaderReason::FormatNotImplemented,
            candidate_basis: None,
            encryption: EncryptionAssessment::FormatDefined,
        }
    }

    fn header(mut self, state: HeaderState, reason: HeaderReason) -> Self {
        self.header_state = state;
        self.header_reason = reason;
        if !matches!(
            state,
            HeaderState::FramingValid
                | HeaderState::FixedHeaderPlausible
                | HeaderState::SignatureOnly
        ) {
            self.encryption = EncryptionAssessment::Unknown;
        }
        self
    }
}

/// Inspect only offset-zero signatures and bounded outer framing, never entries,
/// key material, dictionary values, authentication data, or encrypted content.
pub fn classify(prefix: &[u8], locator: &str, window_limited: bool) -> Option<Detection> {
    let prefix = &prefix[..prefix.len().min(MAX_PREFIX_BYTES)];
    if prefix.starts_with(KDBX_MAGIC) {
        return Some(kdbx(prefix, window_limited));
    }
    if prefix.starts_with(KDB_MAGIC) {
        // The KDB1 signature identifies the family only. No version offset or
        // fixed-header validation is inferred from the KDBX layout.
        return Some(Detection::signature(Family::Keepass, StoreFormat::Kdb));
    }
    if prefix.starts_with(b"PWS3") {
        let mut result = Detection::signature(Family::PasswordSafe, StoreFormat::Pws3);
        result.version = Some("3".into());
        return Some(if prefix.len() < PWS3_FIXED_HEADER_BYTES {
            result.header(
                exhausted(window_limited),
                HeaderReason::FixedHeaderIncomplete,
            )
        } else {
            // Only a lower bound on fixed-header length; not a password-verifier,
            // HMAC, EOF marker, encrypted-record or database-integrity check.
            result.header(HeaderState::FixedHeaderPlausible, HeaderReason::None)
        });
    }
    if (4..8).contains(&prefix.len())
        && (KDBX_MAGIC.starts_with(prefix) || KDB_MAGIC.starts_with(prefix))
    {
        let mut result = Detection::signature(Family::Keepass, StoreFormat::KeepassUnknown);
        result.state = DetectionState::SignaturePrefixOnly;
        result.signature_valid = false;
        return Some(result.header(HeaderState::Truncated, HeaderReason::SignatureIncomplete));
    }
    candidate(locator)
}

fn exhausted(window_limited: bool) -> HeaderState {
    if window_limited {
        HeaderState::PrefixLimitReached
    } else {
        HeaderState::Truncated
    }
}

fn kdbx(prefix: &[u8], window_limited: bool) -> Detection {
    let mut result = Detection::signature(Family::Keepass, StoreFormat::Kdbx);
    let Some(version_bytes) = prefix.get(8..12) else {
        return result.header(exhausted(window_limited), HeaderReason::VersionMissing);
    };
    let version = u32::from_le_bytes(version_bytes.try_into().expect("four-byte slice"));
    let major = version >> 16;
    let minor = version & 0xffff;
    result.version = Some(format!("{major}.{minor}"));
    if !matches!(
        version,
        0x0003_0000 | 0x0003_0001 | 0x0004_0000 | 0x0004_0001
    ) {
        return result.header(
            HeaderState::UnsupportedVersion,
            HeaderReason::UnsupportedVersion,
        );
    }
    let mut cursor = 12_usize;
    let mut seen = [false; 256];
    loop {
        if cursor == prefix.len() {
            return result.header(exhausted(window_limited), HeaderReason::EndMarkerMissing);
        }
        let length_bytes = if major == 3 { 2 } else { 4 };
        let Some(field_header_end) = cursor.checked_add(1 + length_bytes) else {
            return result.header(HeaderState::Malformed, HeaderReason::LengthExceedsLimit);
        };
        let Some(header) = prefix.get(cursor..field_header_end) else {
            return result.header(
                exhausted(window_limited),
                HeaderReason::FieldHeaderTruncated,
            );
        };
        let id = header[0];
        if seen[usize::from(id)] {
            return result.header(HeaderState::Malformed, HeaderReason::DuplicateField);
        }
        seen[usize::from(id)] = true;
        let length = if major == 3 {
            usize::from(u16::from_le_bytes([header[1], header[2]]))
        } else {
            let signed = i32::from_le_bytes([header[1], header[2], header[3], header[4]]);
            if signed < 0 {
                return result.header(HeaderState::Malformed, HeaderReason::NegativeLength);
            }
            signed as usize
        };
        if !allowed_field(major, id) {
            return result.header(HeaderState::UnsupportedFields, HeaderReason::UnknownField);
        }
        if !plausible_length(major, id, length) {
            return result.header(HeaderState::Malformed, HeaderReason::InvalidFieldLength);
        }
        let Some(end) = field_header_end.checked_add(length) else {
            return result.header(HeaderState::Malformed, HeaderReason::LengthExceedsLimit);
        };
        if end > MAX_PREFIX_BYTES {
            // A long comment/custom dictionary can be legitimate. This is a
            // bounded-parser limit, not proof that the source is malformed.
            return result.header(
                HeaderState::PrefixLimitReached,
                HeaderReason::LengthExceedsLimit,
            );
        }
        let Some(payload) = prefix.get(field_header_end..end) else {
            return result.header(
                exhausted(window_limited),
                HeaderReason::FieldPayloadTruncated,
            );
        };
        if id == 0 {
            if payload != END_MARKER {
                return result.header(HeaderState::Malformed, HeaderReason::EndMarkerInvalid);
            }
            let required: &[usize] = if major == 3 {
                &[2, 3, 4, 5, 6, 7, 8, 9, 10]
            } else {
                &[2, 3, 4, 7, 11]
            };
            if required.iter().any(|id| !seen[*id]) {
                return result.header(HeaderState::Malformed, HeaderReason::RequiredFieldMissing);
            }
            return result.header(HeaderState::FramingValid, HeaderReason::None);
        }
        if id == 3 && !matches!(payload, [0, 0, 0, 0] | [1, 0, 0, 0]) {
            return result.header(HeaderState::Malformed, HeaderReason::InvalidCompression);
        }
        // All remaining payloads are opaque, including cipher UUIDs and KDF
        // dictionaries. Only framing/lengths are assessed; nothing is copied.
        cursor = end;
    }
}

fn allowed_field(major: u32, id: u8) -> bool {
    if major == 3 {
        id <= 10
    } else {
        matches!(id, 0..=4 | 7 | 11 | 12)
    }
}

fn plausible_length(major: u32, id: u8, length: usize) -> bool {
    match id {
        0 | 3 | 10 => length == 4,
        1 => true, // optional opaque comment
        2 => length == 16,
        4 | 5 | 8 | 9 => length == 32,
        6 => length == 8,
        7 if major == 3 => length == 16,
        7 => matches!(length, 12 | 16),
        // Variant dictionaries are opaque: version prefix and terminator need
        // at least three bytes, but their semantic validity is NOT claimed.
        11 | 12 => length >= 3,
        _ => false,
    }
}

fn candidate(locator: &str) -> Option<Detection> {
    if locator.len() > 16 * 1024 {
        return None;
    }
    let name = locator.rsplit(['/', '\\']).next().unwrap_or_default();
    let extension = name
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .unwrap_or_default();
    let (family, format, basis) = if extension.eq_ignore_ascii_case("kdbx") {
        (
            Family::Keepass,
            StoreFormat::Kdbx,
            CandidateBasis::Extension,
        )
    } else if extension.eq_ignore_ascii_case("kdb") {
        (Family::Keepass, StoreFormat::Kdb, CandidateBasis::Extension)
    } else if extension.eq_ignore_ascii_case("psafe3") {
        (
            Family::PasswordSafe,
            StoreFormat::Pws3,
            CandidateBasis::Extension,
        )
    } else if extension.eq_ignore_ascii_case("opvault") {
        (
            Family::Onepassword,
            StoreFormat::Opvault,
            CandidateBasis::Extension,
        )
    } else if extension.eq_ignore_ascii_case("1password") {
        (
            Family::Onepassword,
            StoreFormat::Onepassword,
            CandidateBasis::Extension,
        )
    } else if extension.eq_ignore_ascii_case("1pux") {
        (
            Family::Onepassword,
            StoreFormat::Onepux,
            CandidateBasis::Extension,
        )
    } else if extension.eq_ignore_ascii_case("agilekeychain") {
        (
            Family::Onepassword,
            StoreFormat::Agilekeychain,
            CandidateBasis::Extension,
        )
    } else if (name.eq_ignore_ascii_case("profile.js")
        || name.eq_ignore_ascii_case("folders.js")
        || (name.len() >= 8
            && name.as_bytes()[..5].eq_ignore_ascii_case(b"band_")
            && name.as_bytes()[name.len() - 3..].eq_ignore_ascii_case(b".js")))
        && contains_container_segment(locator, ".opvault")
    {
        (
            Family::Onepassword,
            StoreFormat::Opvault,
            CandidateBasis::ContainerPath,
        )
    } else if name.eq_ignore_ascii_case("contents.js")
        && contains_container_segment(locator, ".agilekeychain")
    {
        (
            Family::Onepassword,
            StoreFormat::Agilekeychain,
            CandidateBasis::ContainerPath,
        )
    } else {
        return None;
    };
    Some(Detection {
        family,
        format,
        version: None,
        state: DetectionState::ExtensionOrPathCandidate,
        signature_valid: false,
        header_state: HeaderState::NotAssessed,
        header_reason: HeaderReason::SignatureAbsent,
        candidate_basis: Some(basis),
        encryption: EncryptionAssessment::Unknown,
    })
}

fn contains_container_segment(locator: &str, suffix: &str) -> bool {
    let bytes = locator.as_bytes();
    let suffix_bytes = suffix.as_bytes();
    if bytes.len() <= suffix_bytes.len() {
        return false;
    }
    bytes.windows(suffix_bytes.len() + 1).any(|window| {
        matches!(window[suffix_bytes.len()], b'/' | b'\\')
            && window[..suffix_bytes.len()].eq_ignore_ascii_case(suffix_bytes)
    })
}
