#![cfg(target_os = "linux")]
use martyrdom_android_analyzer::{
    AndroidDispatch as Mode, CollectingSink, InputMessage, ParseConfig, PluginError,
    parse_dispatch_input, parse_input,
};
use serde_json::{Map, Value, json};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};
#[path = "support/dispatch_fixtures.rs"]
mod fixtures;

fn input(path: &Path, basename: Option<Value>) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!("synthetic/data/system/fixture"));
    if let Some(name) = basename {
        metadata.insert("basename".into(), name);
    }
    InputMessage {
        input_id: "dispatch-fixture".into(),
        object_id: Some(json!("synthetic-file-id")),
        staged_path: path.to_owned(),
        companions: vec![],
        metadata,
    }
}
fn source(bytes: &[u8], name: &str) -> (tempfile::TempDir, InputMessage) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    let input = input(&path, None);
    (directory, input)
}
fn parsed(
    mode: Mode,
    input: &InputMessage,
    config: ParseConfig,
) -> Result<CollectingSink, PluginError> {
    let mut sink = CollectingSink::default();
    parse_dispatch_input(
        mode,
        input,
        config,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )?;
    Ok(sink)
}
fn parity(mode: Mode, input: &InputMessage, expected: usize) {
    let mut core = CollectingSink::default();
    let core_stats = parse_input(
        input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut core,
    )
    .unwrap();
    let mut dispatch = CollectingSink::default();
    let stats = parse_dispatch_input(
        mode,
        input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut dispatch,
    )
    .unwrap();
    assert_eq!(stats.artifacts, expected as u64);
    assert_eq!(core_stats, stats);
    assert_eq!(
        serde_json::to_vec(&core.artifacts).unwrap(),
        serde_json::to_vec(&dispatch.artifacts).unwrap()
    );
    assert_eq!(
        serde_json::to_value(core.warnings).unwrap(),
        serde_json::to_value(dispatch.warnings).unwrap()
    );
    assert!(
        dispatch
            .artifacts
            .iter()
            .all(|a| a.provenance.parser == "org.martyrdom.android.core")
    );
}
#[test]
fn package_abx_payload_serialization_is_exact_core_parity() {
    let (_d, i) = source(&fixtures::packages(), "packages.xml");
    parity(Mode::Packages, &i, 2);
}
#[test]
fn package_text_xml_payload_serialization_is_exact_core_parity() {
    let (_d, i) = source(
        b"<packages><package name=\"com.example.first\" version=\"1\"/></packages>",
        "packages.xml",
    );
    parity(Mode::Packages, &i, 1);
}
#[test]
fn package_list_payload_serialization_is_exact_core_parity() {
    let (_d, i) = source(
        b"com.example.first 10123 0 /data/user/0/com.example.first default\n",
        "packages.list",
    );
    parity(Mode::Packages, &i, 1);
}
#[test]
fn policy_payload_serialization_is_exact_core_parity() {
    let (_d, i) = source(&fixtures::policy(true), "notification_policy.xml");
    parity(Mode::NotificationPolicy, &i, 2);
}
#[test]
fn core_dispatch_preserves_existing_unknown_input_fatality() {
    let (_d, i) = source(b"invalid", "unknown.db");
    assert!(matches!(
        parsed(Mode::Core, &i, ParseConfig::default()),
        Err(PluginError::UnsupportedInput(_))
    ));
}
#[test]
fn uuid_staging_accepts_explicit_basename_case_insensitively() {
    for (mode, name, bytes) in [
        (Mode::Packages, "PACKAGES.XML", fixtures::packages()),
        (
            Mode::NotificationPolicy,
            "NOTIFICATION_POLICY.XML",
            fixtures::policy(false),
        ),
    ] {
        let (_d, mut i) = source(&bytes, "01SYNTHETICUUID.bin");
        i.metadata.insert("basename".into(), json!(name));
        assert!(
            !parsed(mode, &i, ParseConfig::default())
                .unwrap()
                .artifacts
                .is_empty()
        );
    }
}
#[test]
fn metadata_wrong_basename_never_falls_back_to_staged_filename() {
    let (_d, mut i) = source(&fixtures::packages(), "packages.xml");
    for name in [
        json!("accounts.db"),
        json!("notification_policy.xml"),
        json!("/data/system/packages.xml"),
        json!("packages.xml\0"),
        json!(""),
        json!(null),
        json!(1),
    ] {
        i.metadata.insert("basename".into(), name);
        assert!(matches!(
            parsed(Mode::Packages, &i, ParseConfig::default()),
            Err(PluginError::UnsupportedInput(_))
        ));
    }
}
#[test]
fn cross_mode_and_sqlite_basenames_are_rejected_without_parsing() {
    for name in [
        "accounts.db",
        "logs.db",
        "library.db",
        "browser.db",
        "notification_policy.xml",
    ] {
        let (_d, i) = source(b"not a database", name);
        assert!(matches!(
            parsed(Mode::Packages, &i, ParseConfig::default()),
            Err(PluginError::UnsupportedInput(_))
        ));
    }
    for name in ["packages.xml", "packages.list", "accounts.db"] {
        let (_d, i) = source(b"not a database", name);
        assert!(matches!(
            parsed(Mode::NotificationPolicy, &i, ParseConfig::default()),
            Err(PluginError::UnsupportedInput(_))
        ));
    }
}
#[test]
fn directories_are_not_scanned_by_dispatch() {
    let d = tempfile::tempdir().unwrap();
    let i = input(d.path(), Some(json!("packages.xml")));
    for mode in [Mode::Packages, Mode::NotificationPolicy] {
        assert!(matches!(
            parsed(mode, &i, ParseConfig::default()),
            Err(PluginError::UnsupportedInput(_))
        ));
    }
}
#[test]
fn companions_are_rejected_even_when_nonexistent() {
    let (_d, mut i) = source(&fixtures::packages(), "packages.xml");
    i.companions.push(i.staged_path.with_extension("db-wal"));
    assert!(matches!(
        parsed(Mode::Packages, &i, ParseConfig::default()),
        Err(PluginError::UnsupportedInput(_))
    ));
}
#[test]
fn lower_config_input_limit_is_not_overridden() {
    let (_d, i) = source(&fixtures::packages(), "packages.xml");
    let c = ParseConfig {
        max_input_bytes: 1,
        ..ParseConfig::default()
    };
    assert!(matches!(
        parsed(Mode::Packages, &i, c),
        Err(PluginError::InputTooLarge { limit: 1, .. })
    ));
}
#[test]
fn hard_dispatch_caps_reject_sparse_oversize_before_reading() {
    for (mode, name) in [
        (Mode::Packages, "packages.xml"),
        (Mode::NotificationPolicy, "notification_policy.xml"),
    ] {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(name);
        std::fs::File::create(&p)
            .unwrap()
            .set_len(mode.maximum_input_bytes() + 1)
            .unwrap();
        assert!(
            matches!(parsed(mode,&input(&p,None),ParseConfig::default()),Err(PluginError::InputTooLarge{limit,..}) if limit==mode.maximum_input_bytes())
        );
    }
}
#[test]
fn cancellation_is_checked_before_name_and_filesystem_admission() {
    let i = input(
        Path::new("/nonexistent/synthetic-dispatch"),
        Some(json!("packages.xml")),
    );
    for mode in [Mode::Packages, Mode::NotificationPolicy] {
        let mut sink = CollectingSink::default();
        assert!(matches!(
            parse_dispatch_input(
                mode,
                &i,
                ParseConfig::default(),
                Arc::new(AtomicBool::new(true)),
                &mut sink
            ),
            Err(PluginError::Cancelled)
        ));
        assert!(sink.artifacts.is_empty());
    }
}
#[test]
fn malformed_policy_and_unsupported_text_policy_are_errors_not_successes() {
    for (bytes, code) in [
        (b"ABX\0\x10\x32\0\x7f".as_slice(), "MALFORMED_ABX"),
        (b"<notification-policy/>".as_slice(), "UNSUPPORTED_INPUT"),
    ] {
        let (_d, i) = source(bytes, "notification_policy.xml");
        assert_eq!(
            parsed(Mode::NotificationPolicy, &i, ParseConfig::default())
                .err()
                .unwrap()
                .code(),
            code
        );
    }
}
#[cfg(unix)]
#[test]
fn symbolic_links_never_enter_shared_parser() {
    let (d, i) = source(&fixtures::packages(), "real.xml");
    let link = d.path().join("packages.xml");
    std::os::unix::fs::symlink(i.staged_path, &link).unwrap();
    assert!(matches!(
        parsed(Mode::Packages, &input(&link, None), ParseConfig::default()),
        Err(PluginError::UnsupportedInput(_))
    ));
}
