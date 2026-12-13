use std::sync::{Arc, atomic::AtomicBool};

use plist::{Dictionary, Value as PlistValue};
use postmortem_browser_extensions::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use serde_json::{Map, Value};
use tempfile::tempdir;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn make_input(staged_path: std::path::PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: "input-1".into(),
        object_id: Some(Value::from(42)),
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

fn parse(input: &InputMessage) -> Result<CollectingSink, PluginError> {
    let mut sink = CollectingSink::default();
    parse_input(
        input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )?;
    Ok(sink)
}

#[test]
fn parses_canonical_chromium_manifest_with_secret_safe_urls() {
    let input = make_input(
        fixture("chromium-manifest.json"),
        "C:\\Users\\analyst\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\abcdefghijklmnopabcdefghijklmnop\\1.2.3_0\\manifest.json",
    );
    let sink = parse(&input).unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "web.extension");
    assert_eq!(
        artifact.attributes["extension_id"],
        "abcdefghijklmnopabcdefghijklmnop"
    );
    assert_eq!(artifact.attributes["browser"], "Google Chrome");
    assert_eq!(artifact.attributes["profile"], "Default");
    assert_eq!(artifact.attributes["manifest_version"], 3);
    assert_eq!(artifact.attributes["enabled"], Value::Null);
    assert_eq!(
        artifact.attributes["name_localization_key"],
        "extensionName"
    );
    assert_eq!(
        artifact.attributes["update_url"],
        "https://updates.example.test/service/update2/crx"
    );
    assert_eq!(
        artifact.attributes["update_url_credentials_or_query_redacted"],
        true
    );
    assert_eq!(
        artifact.attributes["homepage_url"],
        "https://example.test/product"
    );
    let serialized = serde_json::to_string(artifact).unwrap();
    assert!(!serialized.contains("SECRET_UPDATE_TOKEN"));
    assert!(!serialized.contains("SECRET_SESSION"));
    assert!(!serialized.contains("password"));
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "LOCALIZED_NAME_UNRESOLVED")
    );
}

#[test]
fn rejects_noncanonical_chromium_extension_paths() {
    let input = make_input(
        fixture("chromium-manifest.json"),
        "/evidence/site/Extensions/not-an-extension/1.0/manifest.json",
    );
    let error = parse(&input).unwrap_err();
    assert!(matches!(error, PluginError::UnsupportedInput(_)));

    let input = make_input(
        fixture("chromium-manifest.json"),
        "/evidence/app/manifest.json",
    );
    let error = parse(&input).unwrap_err();
    assert!(matches!(error, PluginError::UnsupportedInput(_)));
}

#[test]
fn parses_legacy_safari_extension_permissions() {
    let input = make_input(
        fixture("safari-legacy-Info.plist"),
        "/Users/alice/Library/Safari/Extensions/Legacy Test.safariextension/Info.plist",
    );
    let sink = parse(&input).unwrap();
    let artifact = &sink.artifacts[0];
    assert_eq!(
        artifact.attributes["extension_id"],
        "com.example.postmortem.legacy-extension"
    );
    assert_eq!(artifact.attributes["browser"], "Safari");
    assert_eq!(artifact.attributes["include_secure_pages"], true);
    assert_eq!(
        artifact.attributes["host_permissions"],
        serde_json::json!(["*.example.test", "secure.example.test"])
    );
    assert_eq!(
        artifact.attributes["homepage_url"],
        "https://example.test/extension"
    );
    let serialized = serde_json::to_string(artifact).unwrap();
    assert!(!serialized.contains("SECRET"));
}

#[test]
fn parses_binary_modern_safari_web_extension_plist() {
    let root = PlistValue::from_file(fixture("safari-modern-Info.plist")).unwrap();
    let temp = tempdir().unwrap();
    let staged = temp.path().join("staged-plist");
    root.to_file_binary(&staged).unwrap();
    let input = make_input(
        staged,
        "/Applications/Test.app/Contents/PlugIns/Test Extension.appex/Contents/Info.plist",
    );
    let sink = parse(&input).unwrap();
    let artifact = &sink.artifacts[0];
    assert_eq!(
        artifact.attributes["extension_point"],
        "com.apple.Safari.web-extension"
    );
    assert_eq!(artifact.attributes["install_type"], "safari-app-extension");
}

#[test]
fn rejects_non_safari_app_extension_plist() {
    let mut root = Dictionary::new();
    root.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.example.share".into()),
    );
    root.insert(
        "CFBundleDisplayName".into(),
        PlistValue::String("Share".into()),
    );
    let mut extension = Dictionary::new();
    extension.insert(
        "NSExtensionPointIdentifier".into(),
        PlistValue::String("com.apple.share-services".into()),
    );
    root.insert("NSExtension".into(), PlistValue::Dictionary(extension));
    let temp = tempdir().unwrap();
    let staged = temp.path().join("Info.plist");
    PlistValue::Dictionary(root).to_file_xml(&staged).unwrap();
    let input = make_input(
        staged,
        "/Applications/Test.app/Contents/PlugIns/Share.appex/Contents/Info.plist",
    );
    assert!(matches!(
        parse(&input),
        Err(PluginError::UnsupportedInput(_))
    ));
}

#[test]
fn honors_coordinator_enabled_and_timestamp_metadata() {
    let mut input = make_input(
        fixture("chromium-manifest.json"),
        "/home/alice/.config/chromium/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json",
    );
    input.metadata.insert("enabled".into(), Value::Bool(false));
    input.metadata.insert(
        "modified_at".into(),
        Value::String("2026-12-10T01:02:03+11:00".into()),
    );
    let sink = parse(&input).unwrap();
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["enabled"], false);
    assert_eq!(
        artifact.timestamp.as_deref(),
        Some("2026-12-09T14:02:03.000Z")
    );
    assert_eq!(
        artifact.attributes["source_modified_raw"],
        "2026-12-10T01:02:03+11:00"
    );
}

#[test]
fn rejects_oversized_input_before_parsing() {
    let mut config = ParseConfig::default();
    config.max_input_bytes = 10;
    let input = make_input(
        fixture("chromium-manifest.json"),
        "/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1/manifest.json",
    );
    let mut sink = CollectingSink::default();
    let error =
        parse_input(&input, config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap_err();
    assert!(matches!(error, PluginError::InputTooLarge { .. }));
}
