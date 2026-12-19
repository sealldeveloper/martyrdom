use std::{collections::BTreeSet, path::PathBuf, sync::atomic::AtomicBool};

use martyrdom_macos_system::{CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, Value, json};

fn input(fixture: &str, source: &str) -> InputMessage {
    InputMessage {
        input_id: fixture.into(),
        object_id: Some(json!(42)),
        staged_path: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(fixture),
        companions: Vec::new(),
        metadata: Map::from_iter([("source_path".into(), Value::String(source.into()))]),
    }
}
fn parse(fixture: &str, source: &str) -> CollectingSink {
    let mut sink = CollectingSink::default();
    parse_input(
        &input(fixture, source),
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    sink
}

#[test]
fn parses_system_version() {
    let sink = parse(
        "SystemVersion.plist",
        "/System/Library/CoreServices/SystemVersion.plist",
    );
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.system_info");
    assert_eq!(artifact.attributes["version"], "14.6.1");
    assert_eq!(artifact.attributes["build"], "23G93");
}

#[test]
fn direct_root_system_plist_is_structurally_verified() {
    let sink = parse("SystemVersion.plist", "SystemVersion.plist");
    assert_eq!(sink.artifacts[0].artifact_type, "os.system_info");
    assert_eq!(sink.artifacts[0].attributes["product_version"], "14.6.1");
}

#[test]
fn application_has_actual_bundle_and_executable_paths() {
    let sink = parse(
        "app-Info.plist",
        "/Applications/Evidence Viewer.app/Contents/Info.plist",
    );
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.installed_application");
    assert_eq!(
        artifact.attributes["install_path"],
        "/Applications/Evidence Viewer.app"
    );
    assert_eq!(
        artifact.attributes["executable_path"],
        "/Applications/Evidence Viewer.app/Contents/MacOS/EvidenceViewer"
    );
}

#[test]
fn package_receipt_joins_bundle_path_to_install_prefix() {
    let sink = parse(
        "package-receipt.plist",
        "/var/db/receipts/org.example.viewer.pkg.plist",
    );
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.installed_application");
    assert_eq!(
        artifact.attributes["install_path"],
        "/Applications/Evidence Viewer.app"
    );
    assert_eq!(artifact.attributes["install_prefix"], "/");
}

#[test]
fn user_emits_account_and_profile_without_secret_fields() {
    let sink = parse(
        "user.plist",
        "/var/db/dslocal/nodes/Default/users/analyst.plist",
    );
    let types: BTreeSet<_> = sink
        .artifacts
        .iter()
        .map(|a| a.artifact_type.as_str())
        .collect();
    assert_eq!(types, BTreeSet::from(["os.account", "os.user_profile"]));
    let encoded = serde_json::to_string(&sink.artifacts)
        .unwrap()
        .to_ascii_lowercase();
    assert!(!encoded.contains("shadowhash"));
    assert!(!encoded.contains("c2vjcmv0"));
}

#[test]
fn launch_agent_emits_autorun_and_schedule_with_neutral_location_review() {
    let sink = parse(
        "launch-agent.plist",
        "/Users/analyst/Library/LaunchAgents/org.example.review.plist",
    );
    assert_eq!(sink.artifacts.len(), 2);
    assert_eq!(sink.artifacts[0].artifact_type, "os.autorun_entry");
    assert_eq!(sink.artifacts[1].artifact_type, "os.scheduled_task");
    assert_eq!(sink.artifacts[0].attributes["unusual_location"], true);
    assert_eq!(
        sink.artifacts[0].attributes["assessment"],
        "location-review-only; no maliciousness claim"
    );
}

#[test]
fn parses_hostname_and_network_interface() {
    let sink = parse(
        "preferences.plist",
        "/Library/Preferences/SystemConfiguration/preferences.plist",
    );
    assert!(sink.artifacts.iter().any(
        |a| a.artifact_type == "os.system_info" && a.attributes["local_hostname"] == "lab-mac"
    ));
    assert!(
        sink.artifacts
            .iter()
            .any(|a| a.artifact_type == "network.interface" && a.attributes["device"] == "en0")
    );
}

#[test]
fn homebrew_receipt_uses_cellar_directory_as_install_path() {
    let sink = parse(
        "INSTALL_RECEIPT.json",
        "/opt/homebrew/Cellar/example/1.2.3/INSTALL_RECEIPT.json",
    );
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["name"], "example");
    assert_eq!(artifact.attributes["version"], "1.2.3");
    assert_eq!(
        artifact.attributes["install_path"],
        "/opt/homebrew/Cellar/example/1.2.3"
    );
    assert_eq!(
        artifact.timestamp.as_deref(),
        Some("2024-03-09T16:00:00+00:00")
    );
}

#[test]
fn webloc_and_recent_items_preserve_urls_with_credentials_and_query_params_verbatim() {
    let url = "https://alice:hunter2@portal.example.test/auth?token=tok_123&api_key=key_456";
    let plist_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>URL</key><string>{}</string>
</dict></plist>"#,
        url.replace('&', "&amp;")
    );
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), plist_xml).unwrap();
    let msg = InputMessage {
        input_id: "webloc".into(),
        object_id: Some(json!(7)),
        staged_path: file.path().into(),
        companions: Vec::new(),
        metadata: Map::from_iter([(
            "source_path".into(),
            Value::String("/Users/analyst/Desktop/portal.webloc".into()),
        )]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &msg,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    let art = &sink.artifacts[0];
    assert_eq!(art.artifact_type, "os.recent_item");
    assert_eq!(art.attributes["target"], url);
    assert!(!art.attributes.contains_key("target_redacted"));
    assert!(!art.attributes.contains_key("redaction_reason"));
}
