use martyrdom_android_adb_backup_recovery::{
    CollectingSink, InputMessage, RecoveryConfig, recover_input,
};
use martyrdom_mobile_backup::{RecoveryOptions, recover_adb_backup};
use serde_json::{Map, json};
use std::{
    fs,
    io::Cursor,
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::tempdir;

fn recover(fixture: &str, password: Option<&str>) -> (tempfile::TempDir, CollectingSink) {
    let temp = tempdir().unwrap();
    let output = temp.path().join("out");
    fs::create_dir(&output).unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let mut config =
        json!({"outputDirectory":output,"maxInputBytes":1048576,"maxOutputBytes":1048576});
    if let Some(password) = password {
        config["password"] = json!(password);
    }
    let config = RecoveryConfig::from_json(&config).unwrap();
    let input = InputMessage {
        input_id: "one".into(),
        object_id: None,
        staged_path: source,
        companions: vec![],
        metadata: Map::new(),
    };
    let mut sink = CollectingSink::default();
    recover_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
    (temp, sink)
}

#[test]
fn recovers_unencrypted_and_current_aes_known_answers() {
    for (fixture, password) in [("none-v5.ab", None), ("aes-v5.ab", Some("correct horse"))] {
        let (_temp, sink) = recover(fixture, password);
        assert_eq!(sink.artifacts.len(), 1);
        assert_eq!(sink.derived_files.len(), 1);
        assert_eq!(sink.derived_files[0].relationship, "android_backup_tar");
        assert_eq!(
            fs::read(&sink.derived_files[0].path).unwrap(),
            include_bytes!("fixtures/expected.tar")
        );
        assert_eq!(
            sink.artifacts[0].attributes["plaintext_sha256"],
            "0a7a3a2f7af68b6ac11ecd9ea8014065bf0be37b967eee911a60472d6cdca337"
        );
    }
}

#[test]
fn accepts_every_documented_header_version() {
    let original = include_bytes!("fixtures/none-v5.ab");
    for version in 1..=5 {
        let mut input = original.to_vec();
        input[15] = b'0' + version;
        let cancelled = AtomicBool::new(false);
        let mut output = Vec::new();
        let recovered = recover_adb_backup(
            Cursor::new(&input),
            input.len() as u64,
            &mut output,
            RecoveryOptions {
                password: None,
                max_input_bytes: 1_048_576,
                max_output_bytes: 1_048_576,
                max_pbkdf_rounds: 1_000_000,
                cancelled: &cancelled,
            },
        )
        .unwrap();
        assert_eq!(recovered.metadata.version, version);
        assert_eq!(output, include_bytes!("fixtures/expected.tar"));
    }
}

#[test]
fn version_one_legacy_password_fallback_is_explicit() {
    let (_temp, sink) = recover("aes-v1-fallback.ab", Some("pāss"));
    assert_eq!(sink.artifacts[0].attributes["version"], 1);
    assert_eq!(sink.artifacts[0].attributes["password_fallback_used"], true);
}

#[test]
fn failures_cancellation_and_limits_leave_no_output() {
    let temp = tempdir().unwrap();
    let output = temp.path().join("out");
    fs::create_dir(&output).unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/aes-v5.ab");
    let input = InputMessage {
        input_id: "bad".into(),
        object_id: None,
        staged_path: source,
        companions: vec![],
        metadata: Map::new(),
    };
    let config =
        RecoveryConfig::from_json(&json!({"outputDirectory":output,"password":"wrong"})).unwrap();
    let mut sink = CollectingSink::default();
    let error =
        recover_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap_err();
    assert_eq!(error.code(), "AUTHENTICATION_FAILED");
    assert!(sink.derived_files.is_empty());
    assert_eq!(fs::read_dir(temp.path().join("out")).unwrap().count(), 0);
    let config = RecoveryConfig::from_json(
        &json!({"outputDirectory":temp.path().join("out"),"password":"correct horse"}),
    )
    .unwrap();
    let cancelled = Arc::new(AtomicBool::new(true));
    assert_eq!(
        recover_input(&input, &config, cancelled, &mut sink)
            .unwrap_err()
            .code(),
        "CANCELLED"
    );
    assert_eq!(fs::read_dir(temp.path().join("out")).unwrap().count(), 0);
    let limited = InputMessage {
        input_id: "limited".into(),
        object_id: None,
        staged_path: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/none-v5.ab"),
        companions: vec![],
        metadata: Map::new(),
    };
    let config = RecoveryConfig::from_json(
        &json!({"outputDirectory":temp.path().join("out"),"maxOutputBytes":512}),
    )
    .unwrap();
    assert_eq!(
        recover_input(
            &limited,
            &config,
            Arc::new(AtomicBool::new(false)),
            &mut sink
        )
        .unwrap_err()
        .code(),
        "OUTPUT_TOO_LARGE"
    );
    assert_eq!(fs::read_dir(temp.path().join("out")).unwrap().count(), 0);
}

#[test]
fn rejects_excessive_work_and_corrupt_compression() {
    let encrypted = include_bytes!("fixtures/aes-v5.ab");
    let marker = b"\n10000\n";
    let offset = encrypted
        .windows(marker.len())
        .position(|window| window == marker)
        .unwrap();
    let mut excessive = Vec::new();
    excessive.extend_from_slice(&encrypted[..offset + 1]);
    excessive.extend_from_slice(b"10000001\n");
    excessive.extend_from_slice(&encrypted[offset + marker.len()..]);
    let cancelled = AtomicBool::new(false);
    let mut output = Vec::new();
    let error = recover_adb_backup(
        Cursor::new(&excessive),
        excessive.len() as u64,
        &mut output,
        RecoveryOptions {
            password: Some("correct horse"),
            max_input_bytes: 1_048_576,
            max_output_bytes: 1_048_576,
            max_pbkdf_rounds: 1_000_000,
            cancelled: &cancelled,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        martyrdom_mobile_backup::BackupError::WorkFactor
    ));
    let mut corrupt = include_bytes!("fixtures/none-v5.ab").to_vec();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff;
    output.clear();
    let error = recover_adb_backup(
        Cursor::new(&corrupt),
        corrupt.len() as u64,
        &mut output,
        RecoveryOptions {
            password: None,
            max_input_bytes: 1_048_576,
            max_output_bytes: 1_048_576,
            max_pbkdf_rounds: 1_000_000,
            cancelled: &cancelled,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        martyrdom_mobile_backup::BackupError::InvalidCompression
            | martyrdom_mobile_backup::BackupError::InvalidTar
    ));
}
