use martyrdom_archive_protection::{
    CollectingSink, InputMessage, ParseConfig, PluginError, analyze_input,
};
use serde_json::{Map, Value, json};
use std::{fs, sync::atomic::AtomicBool};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}
fn classify(name: &str) -> Value {
    let input = InputMessage {
        input_id: name.into(),
        object_id: Some(json!(7)),
        staged_path: fixture(name),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(format!("/evidence/{name}")))]),
    };
    let mut sink = CollectingSink::default();
    analyze_input(
        &input,
        &ParseConfig::from_json(&json!({})).unwrap(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    serde_json::to_value(&sink.artifacts[0]).unwrap()
}

#[test]
fn classifies_all_supported_fixture_variants() {
    let cases = [
        ("plain.zip", "zip", "not_encrypted", false, ""),
        ("plain-zip64.zip", "zip", "not_encrypted", false, ""),
        (
            "encrypted-zipcrypto.zip",
            "zip",
            "encrypted",
            false,
            "zipcrypto",
        ),
        (
            "encrypted-aes.zip",
            "zip",
            "encrypted",
            false,
            "winzip-aes-256",
        ),
        ("plain-rar4.rar", "rar", "not_encrypted", false, ""),
        (
            "encrypted-rar4.rar",
            "rar",
            "encrypted",
            false,
            "rar4-file-encryption",
        ),
        (
            "header-encrypted-rar4.rar",
            "rar",
            "encrypted",
            true,
            "rar4-header-encryption",
        ),
        ("plain-rar5.rar", "rar", "not_encrypted", false, ""),
        (
            "encrypted-rar5.rar",
            "rar",
            "encrypted",
            false,
            "rar5-file-encryption",
        ),
        (
            "header-encrypted-rar5.rar",
            "rar",
            "encrypted",
            true,
            "rar5-header-encryption",
        ),
        ("plain.7z", "7z", "not_encrypted", false, ""),
        ("header-compressed.7z", "7z", "not_encrypted", false, ""),
        (
            "encrypted-data.7z",
            "7z",
            "encrypted",
            false,
            "7z-aes256-sha256",
        ),
        (
            "header-compressed-encrypted-data.7z",
            "7z",
            "encrypted",
            false,
            "7z-aes256-sha256",
        ),
        (
            "encrypted-header.7z",
            "7z",
            "encrypted",
            true,
            "7z-aes256-sha256",
        ),
    ];
    for (name, format, status, header, method) in cases {
        let artifact = classify(name);
        let a = &artifact["attributes"];
        assert_eq!(a["archiveFormat"], format, "{name}");
        assert_eq!(a["status"], status, "{name}");
        assert_eq!(a["headerEncrypted"], header, "{name}");
        if !method.is_empty() {
            assert!(
                a["encryptionMethods"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == method),
                "{name}"
            );
        }
        assert!(
            !artifact["provenance"]["byteRanges"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{name}"
        );
    }
}

#[test]
fn unsupported_encoded_header_is_indeterminate_not_clear() {
    let artifact = classify("indeterminate-unsupported-header.7z");
    let attrs = &artifact["attributes"];
    assert_eq!(attrs["status"], "indeterminate");
    assert!(attrs["passwordProtected"].is_null());
    assert_eq!(attrs["complete"], false);
}

#[test]
fn header_encryption_is_truthful_about_unknown_entries() {
    for name in [
        "header-encrypted-rar4.rar",
        "header-encrypted-rar5.rar",
        "encrypted-header.7z",
    ] {
        let a = classify(name);
        let attrs = &a["attributes"];
        assert_eq!(attrs["status"], "encrypted");
        assert_eq!(attrs["complete"], false);
        assert!(attrs["entryCount"].is_null());
        assert!(attrs["encryptedEntryCount"].is_null());
    }
}

#[test]
fn malformed_and_truncated_archives_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    for (name, bytes) in [
        ("bad.zip", b"PK\x03\x04".as_slice()),
        ("bad.rar", b"Rar!\x1a\x07\x01\x00bad".as_slice()),
        ("bad.7z", b"7z\xbc\xaf\x27\x1c".as_slice()),
    ] {
        let path = temp.path().join(name);
        fs::write(&path, bytes).unwrap();
        let input = InputMessage {
            input_id: name.into(),
            object_id: None,
            staged_path: path,
            companions: vec![],
            metadata: Map::new(),
        };
        let mut sink = CollectingSink::default();
        let e = analyze_input(
            &input,
            &ParseConfig::from_json(&json!({})).unwrap(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(e, PluginError::Malformed(_)));
        assert!(sink.artifacts.is_empty());
    }
}

#[test]
fn crc_corruption_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    for name in ["plain-rar4.rar", "plain-rar5.rar", "plain.7z"] {
        let mut bytes = fs::read(fixture(name)).unwrap();
        let index = if name.ends_with(".7z") {
            8
        } else if name.contains("rar5") {
            8
        } else {
            7
        };
        bytes[index] ^= 0x40;
        let path = temp.path().join(name);
        fs::write(&path, bytes).unwrap();
        let input = InputMessage {
            input_id: name.into(),
            object_id: None,
            staged_path: path,
            companions: vec![],
            metadata: Map::new(),
        };
        let mut sink = CollectingSink::default();
        let e = analyze_input(
            &input,
            &ParseConfig::from_json(&json!({})).unwrap(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(e, PluginError::Malformed(_)), "{name}: {e}");
        assert!(sink.artifacts.is_empty());
    }
}

#[test]
fn entry_and_input_bounds_are_enforced() {
    let input = InputMessage {
        input_id: "zip".into(),
        object_id: None,
        staged_path: fixture("plain.zip"),
        companions: vec![],
        metadata: Map::new(),
    };
    for config in [
        json!({"maxEntries":1,"maxInputBytes":32}),
        json!({"maxEntries":1,"maxHeaderBytes":32}),
    ] {
        let mut sink = CollectingSink::default();
        let e = analyze_input(
            &input,
            &ParseConfig::from_json(&config).unwrap(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(e, PluginError::Limit(_)));
        assert!(sink.artifacts.is_empty());
    }
}

#[test]
fn cancellation_prevents_classification() {
    let input = InputMessage {
        input_id: "zip".into(),
        object_id: None,
        staged_path: fixture("plain.zip"),
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let e = analyze_input(
        &input,
        &ParseConfig::from_json(&json!({})).unwrap(),
        &AtomicBool::new(true),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
}

#[cfg(unix)]
#[test]
fn symlink_staging_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let link = temp.path().join("archive.zip");
    std::os::unix::fs::symlink(fixture("plain.zip"), &link).unwrap();
    let input = InputMessage {
        input_id: "link".into(),
        object_id: None,
        staged_path: link,
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    let e = analyze_input(
        &input,
        &ParseConfig::from_json(&json!({})).unwrap(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(e, PluginError::UnsupportedInput(_)));
}
