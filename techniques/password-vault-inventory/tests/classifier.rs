mod support;

use martyrdom_password_vault_inventory::{
    DetectionState, EncryptionAssessment, HeaderReason, HeaderState, KDB_MAGIC, StoreFormat,
    classify,
};
use support::{field, kdbx, start};

#[test]
fn identifies_actual_kdbx_3_and_4_framing_and_versions_in_renamed_files() {
    for version in [0x0003_0000, 0x0003_0001, 0x0004_0000, 0x0004_0001] {
        let found = classify(&kdbx(version), "/evidence/renamed.txt", false).unwrap();
        assert_eq!(found.state, DetectionState::SignatureIdentified);
        assert_eq!(found.format, StoreFormat::Kdbx);
        assert_eq!(
            found.version,
            Some(format!("{}.{}", version >> 16, version & 0xffff))
        );
        assert_eq!(found.header_state, HeaderState::FramingValid);
        assert_eq!(found.encryption, EncryptionAssessment::FormatDefined);
        assert!(found.signature_valid);
    }
    assert_eq!(&kdbx(0x0004_0001)[8..12], &[1, 0, 4, 0]);
}

#[test]
fn kdb1_signature_is_not_assigned_a_kdbx_version_or_validated_header() {
    let found = classify(KDB_MAGIC, "anything.bin", false).unwrap();
    assert_eq!(found.format, StoreFormat::Kdb);
    assert_eq!(found.version, None);
    assert_eq!(found.header_state, HeaderState::SignatureOnly);
    assert_eq!(found.header_reason, HeaderReason::FormatNotImplemented);
}

#[test]
fn pws3_requires_fixed_header_lower_bound_without_inspecting_sensitive_payloads() {
    let mut bytes = b"PWS3".to_vec();
    bytes.resize(151, 0);
    assert_eq!(
        classify(&bytes, "renamed.bin", false).unwrap().header_state,
        HeaderState::Truncated
    );
    bytes.push(0);
    let found = classify(&bytes, "renamed.bin", false).unwrap();
    assert_eq!(found.format, StoreFormat::Pws3);
    assert_eq!(found.version.as_deref(), Some("3"));
    assert_eq!(found.header_state, HeaderState::FixedHeaderPlausible);
}

#[test]
fn truncated_signatures_and_headers_are_recognized_independently_of_name() {
    let bytes = kdbx(0x0004_0001);
    let found = classify(&bytes[..6], "renamed.txt", false).unwrap();
    assert_eq!(found.state, DetectionState::SignaturePrefixOnly);
    assert!(!found.signature_valid);
    assert_eq!(found.header_state, HeaderState::Truncated);
    for end in 8..bytes.len() {
        let found = classify(&bytes[..end], "renamed.txt", false).unwrap();
        assert_ne!(
            found.header_state,
            HeaderState::FramingValid,
            "cut at {end}"
        );
        assert_eq!(found.encryption, EncryptionAssessment::Unknown);
    }
    assert_eq!(
        classify(&bytes[..8], "x", false).unwrap().header_reason,
        HeaderReason::VersionMissing
    );
    assert_eq!(
        classify(&bytes[..14], "x", false).unwrap().header_reason,
        HeaderReason::FieldHeaderTruncated
    );
    assert_eq!(
        classify(&bytes[..20], "x", false).unwrap().header_reason,
        HeaderReason::FieldPayloadTruncated
    );
    assert_eq!(
        classify(&bytes[..20], "x", true).unwrap().header_state,
        HeaderState::PrefixLimitReached
    );
}

#[test]
fn duplicate_negative_length_and_length_overflow_are_bounded() {
    let version = 0x0004_0001;
    let mut duplicate = start(version);
    duplicate.extend(field(version, 1, b"comment"));
    duplicate.extend(field(version, 1, b"again"));
    let found = classify(&duplicate, "x", false).unwrap();
    assert_eq!(found.header_state, HeaderState::Malformed);
    assert_eq!(found.header_reason, HeaderReason::DuplicateField);

    let mut negative = start(version);
    negative.push(1);
    negative.extend_from_slice(&(-1_i32).to_le_bytes());
    assert_eq!(
        classify(&negative, "x", false).unwrap().header_reason,
        HeaderReason::NegativeLength
    );

    let mut overflow = start(version);
    overflow.push(1);
    overflow.extend_from_slice(&i32::MAX.to_le_bytes());
    let found = classify(&overflow, "x", false).unwrap();
    assert_eq!(found.header_state, HeaderState::PrefixLimitReached);
    assert_eq!(found.header_reason, HeaderReason::LengthExceedsLimit);
}

#[test]
fn strict_end_marker_required_fields_lengths_and_compression() {
    let version = 0x0004_0001;
    let mut bytes = kdbx(version);
    *bytes.last_mut().unwrap() = 0;
    assert_eq!(
        classify(&bytes, "x", false).unwrap().header_reason,
        HeaderReason::EndMarkerInvalid
    );
    let mut missing = start(version);
    missing.extend(field(version, 0, b"\r\n\r\n"));
    assert_eq!(
        classify(&missing, "x", false).unwrap().header_reason,
        HeaderReason::RequiredFieldMissing
    );
    let mut invalid = start(version);
    invalid.extend(field(version, 2, b"short"));
    assert_eq!(
        classify(&invalid, "x", false).unwrap().header_reason,
        HeaderReason::InvalidFieldLength
    );
    let mut compression = start(version);
    compression.extend(field(version, 3, &2_u32.to_le_bytes()));
    assert_eq!(
        classify(&compression, "x", false).unwrap().header_reason,
        HeaderReason::InvalidCompression
    );
    let end_length = field(version, 0, b"\r\n\r\n").len();
    let complete = kdbx(version);
    assert_eq!(
        classify(&complete[..complete.len() - end_length], "x", false)
            .unwrap()
            .header_reason,
        HeaderReason::EndMarkerMissing
    );
}

#[test]
fn unsupported_versions_and_fields_never_claim_header_framing_valid() {
    for version in [0x0002_0000, 0x0003_0002, 0x0004_0002, 0x0005_0000] {
        assert_eq!(
            classify(&start(version), "x", false).unwrap().header_state,
            HeaderState::UnsupportedVersion
        );
    }
    let mut bytes = start(0x0004_0001);
    bytes.extend(field(0x0004_0001, 255, b""));
    assert_eq!(
        classify(&bytes, "x", false).unwrap().header_state,
        HeaderState::UnsupportedFields
    );
    let mut deprecated = start(0x0004_0001);
    deprecated.extend(field(0x0004_0001, 5, &[0; 32]));
    assert_eq!(
        classify(&deprecated, "x", false).unwrap().header_state,
        HeaderState::UnsupportedFields
    );
}

#[test]
fn extension_and_container_candidates_are_explicit_unknown_not_verified_vaults() {
    for locator in [
        "fake.kdbx",
        "fake.kdb",
        "fake.psafe3",
        "fake.opvault",
        "fake.1password",
        "fake.1pux",
        "fake.agilekeychain",
        "/v.opvault/default/profile.js",
        r"C:\v.opvault\default\band_0.js",
        "/v.agilekeychain/data/default/contents.js",
    ] {
        let found = classify(b"SQLite format 3\0not a vault", locator, false).unwrap();
        assert_eq!(
            found.state,
            DetectionState::ExtensionOrPathCandidate,
            "{locator}"
        );
        assert!(!found.signature_valid);
        assert_eq!(found.header_state, HeaderState::NotAssessed);
        assert_eq!(found.encryption, EncryptionAssessment::Unknown);
        assert_eq!(found.version, None);
    }
    assert!(classify(b"SQLite format 3\0", "ordinary.sqlite", false).is_none());
    assert!(
        classify(
            br#"{"items":[],"password":"ignored"}"#,
            "ordinary.json",
            false
        )
        .is_none()
    );
    assert!(classify(b"not a vault", "/v.opvault/unrelated.json", false).is_none());
    let mut embedded = b"unrelated".to_vec();
    embedded.extend(kdbx(0x0004_0001));
    assert!(classify(&embedded, "ordinary.bin", false).is_none());
}
