use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use martyrdom_browser_state::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn input(fixture_name: &str, basename: &str, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String(basename.into()));
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: fixture_name.into(),
        object_id: Some(Value::from(42)),
        staged_path: fixture(fixture_name),
        companions: Vec::new(),
        metadata,
    }
}

#[test]
fn parses_allowlisted_permissions_site_settings_and_handlers_without_secrets() {
    let input = input(
        "Preferences-modern.json",
        "Preferences",
        "/evidence/Google/Chrome/User Data/Profile 2/Preferences",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig {
            progress_interval: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 5);
    assert_eq!(stats.warnings, 1);
    assert_eq!(
        sink.artifacts
            .iter()
            .filter(|artifact| artifact.artifact_type == "web.permission")
            .count(),
        2
    );
    assert_eq!(
        sink.artifacts
            .iter()
            .filter(|artifact| artifact.artifact_type == "web.site_setting")
            .count(),
        3
    );
    let notification = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["content_type"] == "notifications")
        .unwrap();
    assert_eq!(notification.attributes["setting_label"], "allow");
    assert_eq!(notification.attributes["domain"], "alerts.example.test");
    assert_eq!(notification.attributes["browser"], "Google Chrome");
    assert_eq!(notification.attributes["profile"], "Profile 2");
    assert_eq!(
        notification.timestamp.as_deref(),
        Some("2023-01-02T03:04:00.123456Z")
    );
    assert!(
        notification
            .provenance
            .json_pointer
            .as_deref()
            .unwrap()
            .contains("notifications")
    );

    let handler = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["record_kind"] == "protocol_handler")
        .unwrap();
    assert_eq!(
        handler.attributes["handler_url"],
        "https://user:password@calendar.example.test/open?token=handler-token&url=%s#fragment"
    );

    let encoded = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!encoded.contains("PREFERENCE_SECRET_DO_NOT_LEAK"));
    assert!(!encoded.contains("[redacted]"));
    assert_eq!(sink.progress_messages.len(), 5);
}

#[test]
fn parses_curated_network_server_state_without_opaque_quic_material() {
    let input = input(
        "NetworkPersistentState-modern.json",
        "Network Persistent State",
        r"C:\Users\u\AppData\Local\Microsoft\Edge\User Data\Default\Network Persistent State",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "web.network_state");
    assert_eq!(artifact.attributes["server"], "https://www.example.test");
    assert_eq!(artifact.attributes["domain"], "www.example.test");
    assert_eq!(artifact.attributes["supports_spdy"], true);
    assert_eq!(artifact.attributes["smoothed_rtt_us"], 43000);
    assert_eq!(artifact.attributes["browser"], "Microsoft Edge");
    assert_eq!(artifact.attributes["profile"], "Default");
    assert_eq!(artifact.attributes["alternative_service_count"], 1);
    let encoded = serde_json::to_string(artifact).unwrap();
    assert!(!encoded.contains("NETWORK_SECRET_DO_NOT_LEAK"));
    assert!(!encoded.contains("192.0.2.20"));
}

#[test]
fn parses_hashed_hsts_policy_without_misrepresenting_hash_as_hostname() {
    let input = input(
        "TransportSecurity-modern.json",
        "TransportSecurity",
        "/home/alice/.config/chromium/Default/TransportSecurity",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "web.transport_security");
    assert_eq!(artifact.attributes["policy_kind"], "sts");
    assert_eq!(artifact.attributes["host_is_hashed"], true);
    assert_eq!(artifact.attributes["include_subdomains"], true);
    assert_eq!(artifact.attributes["expiry"], "2024-10-27T03:33:20.000000Z");
    assert!(artifact.timestamp.is_none());
    assert!(artifact.attributes.get("domain").is_none());
    let encoded = serde_json::to_string(artifact).unwrap();
    assert!(!encoded.contains("TRANSPORT_SECRET_DO_NOT_LEAK"));
}

#[test]
fn cancellation_and_unsupported_inputs_fail_honestly() {
    let input = input(
        "Preferences-modern.json",
        "Preferences",
        "/evidence/Chromium/Default/Preferences",
    );
    let cancelled = Arc::new(AtomicBool::new(true));
    let error = parse_input(
        &input,
        ParseConfig::default(),
        cancelled,
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));

    let mut unsupported = input;
    unsupported
        .metadata
        .insert("basename".into(), Value::String("Local State".into()));
    let error = parse_input(
        &unsupported,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut CollectingSink::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::UnsupportedInput(_)));

    let flag = Arc::new(AtomicBool::new(false));
    flag.store(true, Ordering::Relaxed);
    assert!(flag.load(Ordering::Relaxed));
}
