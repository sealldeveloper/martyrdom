use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_recent_activity::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn input(name: &str, basename: &str, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String(basename.into()));
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: name.into(),
        object_id: Some(Value::String(format!("object-{name}"))),
        staged_path: fixture(name),
        companions: vec![],
        metadata,
    }
}
fn parse(input: InputMessage) -> CollectingSink {
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    sink
}

#[test]
fn parses_linux_recent_items_shell_history_and_system_metadata() {
    let xbel = parse(input(
        "recently-used.xbel",
        "recently-used.xbel",
        "/home/alice/.local/share/recently-used.xbel",
    ));
    assert_eq!(xbel.artifacts.len(), 2);
    assert!(
        xbel.artifacts
            .iter()
            .all(|artifact| artifact.artifact_type == "os.recent_item"
                && artifact.provenance.locator.starts_with("/xbel/"))
    );

    let shell = parse(input(
        ".zsh_history",
        ".zsh_history",
        "/home/alice/.zsh_history",
    ));
    assert_eq!(shell.artifacts.len(), 4);
    assert!(
        shell
            .artifacts
            .iter()
            .all(|artifact| artifact.attributes["command_redacted"] == false)
    );
    let commands: Vec<_> = shell
        .artifacts
        .iter()
        .map(|artifact| artifact.attributes["command"].as_str().unwrap())
        .collect();
    assert_eq!(
        commands,
        vec![
            "git status",
            "cat /etc/passwd",
            "curl --password supersecret https://example.test/",
            "plain command without timestamp",
        ]
    );

    let os = parse(input("os-release", "os-release", "/etc/os-release"));
    assert_eq!(
        os.artifacts[0].attributes["pretty_name"],
        "Example Linux 42"
    );

    let packages = parse(input("dpkg-status", "status", "/var/lib/dpkg/status"));
    assert_eq!(packages.artifacts.len(), 1);
    assert_eq!(packages.artifacts[0].attributes["name"], "installed-app");
}

#[test]
fn skips_regback_hives_before_parsing_them_as_current_installation_evidence() {
    let sink = parse(input(
        "os-release",
        "SOFTWARE",
        r"C:\Windows\System32\config\RegBack\SOFTWARE",
    ));
    assert!(sink.artifacts.is_empty());
    assert_eq!(sink.warnings.len(), 1);
    assert_eq!(sink.warnings[0].code, "BACKUP_REGISTRY_HIVE_SKIPPED");
}

#[test]
fn parses_windows_recycle_index_with_payload_relationship() {
    let sink = parse(input(
        "$IABC123",
        "$IABC123",
        r"C:\$Recycle.Bin\S-1-5-21\$IABC123",
    ));
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "os.deleted_item");
    assert_eq!(artifact.attributes["paired_payload_name"], "$RABC123");
    assert_eq!(
        artifact.attributes["original_path"],
        r"C:\Users\alice\Documents\deleted.txt"
    );
    assert!(artifact.timestamp.is_some());
}

#[test]
fn parses_macos_system_and_recent_item_plists() {
    let system = parse(input(
        "SystemVersion.plist",
        "SystemVersion.plist",
        "/System/Library/CoreServices/SystemVersion.plist",
    ));
    assert_eq!(system.artifacts[0].artifact_type, "os.system_info");
    assert_eq!(system.artifacts[0].attributes["version"], "15.2");

    let recent = parse(input(
        "com.apple.recentitems.plist",
        "com.apple.recentitems.plist",
        "/Users/alice/Library/Preferences/com.apple.recentitems.plist",
    ));
    assert_eq!(recent.artifacts.len(), 1);
    assert_eq!(
        recent.artifacts[0].attributes["target"],
        "file:///Users/alice/Documents/report.pdf"
    );
    assert!(recent.artifacts[0].timestamp.is_some());
}

#[test]
fn rejects_xml_doctypes_and_honors_preexisting_cancellation() {
    let unsafe_input = input(
        "unsafe.xbel",
        "recently-used.xbel",
        "/home/alice/.local/share/recently-used.xbel",
    );
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &unsafe_input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::UnsafeXml));

    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input("os-release", "os-release", "/etc/os-release"),
        ParseConfig::default(),
        cancelled,
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::Cancelled));
}
