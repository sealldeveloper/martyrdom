use postmortem_macos_system::{Artifact, CollectingSink, InputMessage, ParseConfig, parse_input};
use serde_json::{Map, json};
use std::sync::atomic::AtomicBool;

fn traces(path: &str, data: &str) -> Vec<Artifact> {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), data).unwrap();
    let input = InputMessage {
        input_id: "synthetic".into(),
        object_id: Some(json!(11)),
        staged_path: file.path().into(),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(path))]),
    };
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    for a in &sink.artifacts {
        assert_eq!(a.artifact_type, "os.application_trace");
        assert_eq!(a.attributes["source_reference"], path);
        assert_eq!(a.provenance.source_object_id, Some(json!(11)));
        assert_eq!(a.timestamp, None);
        assert!(!a.attributes.contains_key("install_path"));
        assert!(!serde_json::to_string(a).unwrap().contains("PRIVATE"));
    }
    sink.artifacts
}

#[test]
fn filename_only_even_for_unreadable_payloads() {
    for path in [
        "/Users/test/Library/Preferences/org.example.Reader.plist",
        "/Users/test/Library/Containers/org.example.Reader/Data/Library/Preferences/org.example.Reader.plist",
        "/Users/test/Library/Preferences/ByHost/org.example.Reader.11111111-2222-3333-4444-555555555555.plist",
        "/Users/test/Library/Saved Application State/org.example.Reader.savedState/windows.plist",
        "/Library/Application Support/org.example.Reader/settings.plist",
    ] {
        let out = traces(path, "not plist: token=PRIVATE");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].attributes["application_name"], "Reader");
        assert_eq!(out[0].attributes["bundle_identifier"], "org.example.Reader");
        assert!(!out[0].attributes.contains_key("version"));
    }
    for path in [
        "/Library/Preferences/._org.example.Reader.plist",
        "/Library/Preferences/.GlobalPreferences.plist",
        "/Library/Application Support/Random/settings.plist",
    ] {
        assert!(traces(path, "PRIVATE").is_empty());
    }
}

#[test]
fn explicit_metadata_only() {
    let plist = r#"<plist version="1.0"><dict>
        <key>MCMMetadataIdentifier</key><string>org.example.Container</string>
        <key>CFBundleIdentifier</key><string>org.example.Reader</string>
        <key>CFBundleShortVersionString</key><string>1.2</string>
        <key>password</key><string>PRIVATE</string>
        <key>LSHandlers</key><array><dict><key>LSHandlerRoleAll</key><string>org.example.Editor</string></dict></array>
    </dict></plist>"#;
    let container = traces(
        "/Library/Containers/fixture/.com.apple.containermanagerd.metadata.plist",
        plist,
    );
    assert_eq!(container[0].attributes["application_name"], "Container");
    let support = traces("/Library/Application Support/Reader/Info.plist", plist);
    assert_eq!(support[0].attributes["version"], "1.2");
    let handler = traces(
        "/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist",
        plist,
    );
    assert_eq!(handler[0].attributes["application_name"], "Editor");
}
