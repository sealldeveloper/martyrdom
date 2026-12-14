#![cfg(unix)]
mod support;

use martyrdom_password_vault_inventory::{
    CollectingSink, DetectionState, MAX_PHYSICAL_BYTES, MAX_PREFIX_BYTES, ParseConfig, PluginError,
    parse_input,
};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Write,
    sync::{Arc, atomic::AtomicBool},
};
use support::{SENTINEL, input, kdbx};

fn parse(
    path: &std::path::Path,
    source: &str,
) -> (
    martyrdom_password_vault_inventory::ParseStats,
    CollectingSink,
) {
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(path, source),
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    (stats, sink)
}

#[test]
fn real_parser_emits_metadata_for_renamed_header_without_secret_fields() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("renamed.bin");
    std::fs::write(&path, kdbx(0x0004_0001)).unwrap();
    let mut message = input(&path, "/evidence/renamed.bin");
    message.object_id = Some(json!({"secret":"OBJECT_SECRET_SENTINEL"}));
    message
        .companions
        .push(temp.path().join("DO_NOT_OPEN_SECRET_KEYFILE_SENTINEL"));
    for name in ["password", "hash", "salt", "kdf", "blob", "raw_header"] {
        message
            .metadata
            .insert(name.into(), json!("METADATA_SECRET_SENTINEL"));
    }
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &message,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(
        artifact.attributes.detection_state,
        DetectionState::SignatureIdentified
    );
    assert!(!artifact.attributes.credentials_extracted);
    assert!(!artifact.attributes.decryption_attempted);
    assert!(!artifact.attributes.entry_count_known);
    assert!(!artifact.attributes.database_integrity_assessed);
    let output = serde_json::to_string(artifact).unwrap();
    for sentinel in [
        SENTINEL,
        "METADATA_SECRET_SENTINEL",
        "OBJECT_SECRET_SENTINEL",
        "DO_NOT_OPEN_SECRET_KEYFILE_SENTINEL",
    ] {
        assert!(!output.contains(sentinel));
    }
    assert_no_sensitive_keys(&serde_json::to_value(artifact).unwrap());
}

fn assert_no_sensitive_keys(value: &Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                assert!(
                    ![
                        "password",
                        "hash",
                        "salt",
                        "seed",
                        "key",
                        "kdf",
                        "blob",
                        "raw_header",
                        "entry_count"
                    ]
                    .contains(&key.as_str()),
                    "forbidden key: {key}"
                );
                assert_no_sensitive_keys(child);
            }
        }
        Value::Array(values) => {
            for child in values {
                assert_no_sensitive_keys(child);
            }
        }
        _ => {}
    }
}

#[test]
fn actual_file_parser_handles_each_implemented_positive_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let mut pws3 = b"PWS3".to_vec();
    pws3.resize(152, 0);
    let cases = [
        (kdbx(0x0003_0001), "FRAMING_VALID"),
        (kdbx(0x0004_0001), "FRAMING_VALID"),
        (
            martyrdom_password_vault_inventory::KDB_MAGIC.to_vec(),
            "SIGNATURE_ONLY",
        ),
        (pws3, "FIXED_HEADER_PLAUSIBLE"),
    ];
    for (index, (bytes, expected)) in cases.into_iter().enumerate() {
        let path = temp.path().join(format!("renamed-{index}.txt"));
        std::fs::write(&path, bytes).unwrap();
        let (stats, sink) = parse(&path, "/evidence/renamed.txt");
        assert_eq!(stats.artifacts, 1);
        let attributes = serde_json::to_value(&sink.artifacts[0].attributes).unwrap();
        assert_eq!(attributes["header_state"], expected);
        assert!(!sink.artifacts[0].attributes.database_integrity_assessed);
    }
}

#[test]
fn unmarked_input_preserves_logical_size_from_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault.kdbx");
    let bytes = kdbx(0x0003_0001);
    std::fs::write(&path, &bytes).unwrap();
    for logical in [json!(8_000_000_000_u64), json!("8000000000")] {
        let mut message = input(&path, "/evidence/vault.kdbx");
        message.metadata.insert("size".into(), logical);
        let mut sink = CollectingSink::default();
        parse_input(
            &message,
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        let attrs = &sink.artifacts[0].attributes;
        assert_eq!(attrs.logical_size, 8_000_000_000);
        assert_eq!(attrs.staged_size, bytes.len() as u64);
        assert_eq!(attrs.bytes_examined, bytes.len() as u64);
        assert!(attrs.partial_input);
        assert!(attrs.prefix_limited);
        assert!(!attrs.entry_count_known);
    }
}

#[test]
fn intentional_prefix_marker_preserves_original_size_and_bounded_header_state() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("prefix");
    let mut bytes = kdbx(0x0004_0001);
    bytes.resize(MAX_PREFIX_BYTES, 0);
    std::fs::write(&path, &bytes).unwrap();
    let mut message = input(&path, "/evidence/vault.kdbx");
    message.metadata.insert(
        "materialization".into(),
        json!({
            "kind":"prefix","offset":0,"length":65536,"logical_size":9_000_000_000_u64
        }),
    );
    for size in [
        None,
        Some(json!(9_000_000_000_u64)),
        Some(json!("9000000000")),
    ] {
        if let Some(size) = size {
            message.metadata.insert("size".into(), size);
        }
        let mut sink = CollectingSink::default();
        let stats = parse_input(
            &message,
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.bytes_read, MAX_PREFIX_BYTES as u64);
        let attrs = &sink.artifacts[0].attributes;
        assert_eq!(attrs.logical_size, 9_000_000_000);
        assert_eq!(attrs.staged_size, 65536);
        assert!(attrs.prefix_limited);
        assert!(attrs.partial_input);
    }
    // The coordinator fills the fixed 64KiB staging window even if a run asks
    // the parser to inspect less. Incomplete framing is bounded, not corrupt.
    let mut sink = CollectingSink::default();
    parse_input(
        &message,
        &ParseConfig {
            max_read_bytes: 152,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        sink.artifacts[0].attributes.header_state,
        martyrdom_password_vault_inventory::HeaderState::PrefixLimitReached
    );

    let mut long_header = support::start(0x0004_0001);
    long_header.push(1);
    long_header.extend_from_slice(&65535_i32.to_le_bytes());
    long_header.resize(MAX_PREFIX_BYTES, 0);
    std::fs::write(&path, long_header).unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &message,
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        sink.artifacts[0].attributes.header_state,
        martyrdom_password_vault_inventory::HeaderState::PrefixLimitReached
    );
    assert_eq!(
        sink.artifacts[0].attributes.encryption_assessed,
        martyrdom_password_vault_inventory::EncryptionAssessment::Unknown
    );
}

#[test]
fn marker_shapes_types_bounds_staged_lengths_and_size_consistency_fail_fatally() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("prefix");
    std::fs::write(&path, vec![0_u8; MAX_PREFIX_BYTES]).unwrap();
    let valid = json!({"kind":"prefix","offset":0,"length":65536,"logical_size":1_000_000});
    let mut invalid = vec![
        json!(null),
        json!({}),
        json!({"kind":"prefix","offset":0,"length":0,"logical_size":0}),
    ];
    for (key, value) in [
        ("extra", json!(0)),
        ("kind", json!("full")),
        ("offset", json!(1)),
        ("offset", json!("0")),
        ("length", json!("65536")),
        ("length", json!(65537)),
        ("length", json!(65535)),
        ("logical_size", json!(65535)),
        ("logical_size", json!("1000000")),
        ("logical_size", json!(-1)),
    ] {
        let mut marker = valid.clone();
        marker[key] = value;
        invalid.push(marker);
    }
    for marker in invalid {
        let mut message = input(&path, "vault.kdbx");
        message.metadata.insert("materialization".into(), marker);
        let mut sink = CollectingSink::default();
        let error = parse_input(
            &message,
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(error, PluginError::Protocol));
        assert!(!error.recoverable());
        assert!(sink.artifacts.is_empty());
    }
    for size in [json!(999999), json!(-1), json!(true)] {
        let mut message = input(&path, "vault.kdbx");
        message
            .metadata
            .insert("materialization".into(), valid.clone());
        message.metadata.insert("size".into(), size);
        let mut sink = CollectingSink::default();
        assert!(matches!(
            parse_input(
                &message,
                &ParseConfig::default(),
                Arc::new(AtomicBool::new(false)),
                &mut sink
            ),
            Err(PluginError::Protocol)
        ));
        assert!(sink.artifacts.is_empty());
    }
    let mut message = input(&temp.path().join("not-opened"), "vault.kdbx");
    message
        .metadata
        .insert("materialization".into(), json!({"kind":"prefix"}));
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &message,
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::Protocol)
    ));
}

#[test]
fn large_sparse_fixture_reads_only_the_prefix() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("large.kdbx");
    let mut file = File::create(&path).unwrap();
    file.write_all(&kdbx(0x0004_0001)).unwrap();
    file.set_len(1024 * 1024 * 1024).unwrap();
    drop(file);
    let (stats, sink) = parse(&path, "/evidence/large.kdbx");
    assert_eq!(stats.bytes_read, MAX_PREFIX_BYTES as u64);
    let attrs = &sink.artifacts[0].attributes;
    assert_eq!(attrs.logical_size, 1024 * 1024 * 1024);
    assert_eq!(attrs.staged_size, attrs.logical_size);
    assert!(attrs.prefix_limited);
    assert!(!attrs.partial_input);
}

#[test]
fn false_extension_empty_candidates_and_unsupported_exports_are_not_lost() {
    let temp = tempfile::tempdir().unwrap();
    for source in [
        "/evidence/not-a-vault.kdbx",
        "/evidence/export.1pux",
        "/evidence/store.1password",
    ] {
        let path = temp.path().join("staged");
        std::fs::write(&path, []).unwrap();
        let (stats, sink) = parse(&path, source);
        assert_eq!(stats.artifacts, 1);
        assert_eq!(
            sink.artifacts[0].attributes.detection_state,
            DetectionState::ExtensionOrPathCandidate
        );
        assert!(!sink.artifacts[0].attributes.entry_count_known);
        assert_no_sensitive_keys(&serde_json::to_value(&sink.artifacts[0]).unwrap());
    }
}

#[test]
fn unrelated_inputs_emit_no_artifact_but_are_successfully_completed_by_parser() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("ordinary.json");
    std::fs::write(&path, b"{\"ordinary\":true}").unwrap();
    let (stats, sink) = parse(&path, "/evidence/ordinary.json");
    assert_eq!(stats.artifacts, 0);
    assert!(sink.artifacts.is_empty());
}

#[test]
fn final_symlinks_and_directories_fail_closed_and_cancellation_precedes_open() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault.kdbx");
    std::fs::write(&path, kdbx(0x0004_0001)).unwrap();
    let link = temp.path().join("link.kdbx");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    for path in [link.as_path(), temp.path()] {
        let mut sink = CollectingSink::default();
        let result = parse_input(
            &input(path, "/evidence/vault.kdbx"),
            &ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        );
        assert!(matches!(result, Err(PluginError::UnsupportedInput)));
        assert!(sink.artifacts.is_empty());
    }
    let mut sink = CollectingSink::default();
    let result = parse_input(
        &input(&temp.path().join("does-not-exist"), "vault.kdbx"),
        &ParseConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    );
    assert!(matches!(result, Err(PluginError::Cancelled)));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn invalid_config_and_contradictory_sizes_are_rejected_without_output() {
    for config in [
        json!({"extractPasswords":true}),
        json!({"maxReadBytes":65537}),
        json!({"maxReadBytes":151}),
        json!({"maxReadBytes":"65536"}),
        json!(null),
    ] {
        assert!(ParseConfig::from_json(&config).is_err());
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault.kdbx");
    std::fs::write(&path, kdbx(0x0004_0001)).unwrap();
    for size in [
        json!(0),
        json!(-1),
        json!("-1"),
        json!(true),
        json!("18446744073709551616"),
    ] {
        let mut message = input(&path, "vault.kdbx");
        message.metadata.insert("size".into(), size);
        let mut sink = CollectingSink::default();
        assert!(matches!(
            parse_input(
                &message,
                &ParseConfig::default(),
                Arc::new(AtomicBool::new(false)),
                &mut sink
            ),
            Err(PluginError::InvalidMetadata)
        ));
        assert!(sink.artifacts.is_empty());
    }
}

#[test]
fn logical_source_cap_is_strict_u64_and_independent_of_the_read_window() {
    let host = ParseConfig::from_json(&json!({"maxInputBytes":17179869184_u64})).unwrap();
    assert_eq!(host.max_input_bytes, MAX_PHYSICAL_BYTES);
    assert_eq!(host.max_read_bytes, MAX_PREFIX_BYTES);
    let tiny = ParseConfig::from_json(&json!({"maxInputBytes":1})).unwrap();
    assert_eq!(tiny.max_input_bytes, 1);
    assert_eq!(tiny.max_read_bytes, MAX_PREFIX_BYTES);
    assert!(ParseConfig::from_json(&json!({"maxInputBytes":1,"maxReadBytes":152})).is_ok());
    for config in [
        json!({"maxInputBytes":0}),
        json!({"maxInputBytes":-1}),
        json!({"maxInputBytes":1.5}),
        json!({"maxInputBytes":"17179869184"}),
        json!({"maxInputBytes":true}),
        json!({"maxInputBytes":null}),
        json!({"maxInputBytes":MAX_PHYSICAL_BYTES + 1}),
        json!({"maxInputBytes":17179869184_u64,"unknownKey":true}),
    ] {
        assert!(ParseConfig::from_json(&config).is_err());
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("one-byte.kdbx");
    std::fs::write(&path, [0x03]).unwrap();
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input(&path, "/evidence/one-byte.kdbx"),
        &tiny,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.bytes_read, 1);
    assert_eq!(sink.artifacts[0].attributes.logical_size, 1);
    assert_eq!(
        sink.artifacts[0].attributes.detection_state,
        DetectionState::ExtensionOrPathCandidate
    );
    std::fs::write(&path, [0x03, 0xd9]).unwrap();
    let mut sink = CollectingSink::default();
    assert!(matches!(
        parse_input(
            &input(&path, "/evidence/too-large.kdbx"),
            &tiny,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        ),
        Err(PluginError::InputLimit)
    ));
    assert!(sink.artifacts.is_empty());
}

#[test]
fn both_declared_and_materialized_original_sizes_must_fit_the_source_cap() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("prefix");
    let mut bytes = kdbx(0x0004_0001);
    bytes.resize(MAX_PREFIX_BYTES, 0);
    std::fs::write(&path, bytes).unwrap();
    let lowered = ParseConfig {
        max_input_bytes: 65536,
        ..ParseConfig::default()
    };
    for metadata in [
        json!({"size":65537}),
        json!({"materialization":{"kind":"prefix","offset":0,"length":65536,"logical_size":65537}}),
    ] {
        let mut message = input(&path, "/evidence/vault.kdbx");
        message
            .metadata
            .extend(metadata.as_object().unwrap().clone());
        let mut sink = CollectingSink::default();
        let error = parse_input(
            &message,
            &lowered,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(error, PluginError::InputLimit));
        assert!(!error.recoverable());
        assert!(sink.artifacts.is_empty());
    }
    // Reject authoritative over-cap metadata before trying to open a file.
    for metadata in [
        json!({"size":MAX_PHYSICAL_BYTES + 1}),
        json!({"materialization":{"kind":"prefix","offset":0,"length":65536,"logical_size":MAX_PHYSICAL_BYTES + 1}}),
    ] {
        let mut message = input(&temp.path().join("not-opened"), "/evidence/vault.kdbx");
        message
            .metadata
            .extend(metadata.as_object().unwrap().clone());
        let mut sink = CollectingSink::default();
        assert!(matches!(
            parse_input(
                &message,
                &ParseConfig::default(),
                Arc::new(AtomicBool::new(false)),
                &mut sink
            ),
            Err(PluginError::InputLimit)
        ));
        assert!(sink.artifacts.is_empty());
    }
}

#[test]
fn public_locators_are_utf8_safe_and_bounded() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault.kdbx");
    std::fs::write(&path, kdbx(0x0004_0001)).unwrap();
    let source = format!("/evidence/{}/vault.kdbx", "é".repeat(3000));
    let (_, sink) = parse(&path, &source);
    let attrs = &sink.artifacts[0].attributes;
    assert!(attrs.file_path.len() <= 4096);
    assert!(attrs.file_name.len() <= 255);
    assert!(attrs.locator_truncated);
    assert_eq!(attrs.file_path, sink.artifacts[0].provenance.source);
}
