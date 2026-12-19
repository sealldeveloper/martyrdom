use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_browser_extensions::{
    CollectingSink, InputMessage, ParseConfig, PluginError, parse_input,
};
use plist::{Dictionary, Value as PlistValue};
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
fn parses_canonical_chromium_manifest_preserving_full_urls() {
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
        "https://updates.example.test/service/update2/crx?token=SECRET_UPDATE_TOKEN#fragment"
    );
    assert!(
        artifact
            .attributes
            .get("update_url_credentials_or_query_redacted")
            .is_none()
    );
    assert_eq!(
        artifact.attributes["homepage_url"],
        "https://user:password@example.test/product?session=SECRET_SESSION"
    );
    assert!(
        artifact
            .attributes
            .get("homepage_url_credentials_or_query_redacted")
            .is_none()
    );
    assert!(
        sink.warnings
            .iter()
            .any(|warning| warning.code == "LOCALIZED_NAME_UNRESOLVED")
    );
}

#[test]
fn attributes_supported_chromium_fork_extensions_without_guessing_lookalikes() {
    for (source, expected) in [
        ("C:\\Users\\u\\AppData\\Roaming\\Opera Software\\Opera GX Stable\\Extensions\\abcdefghijklmnopabcdefghijklmnop\\1.2.3_0\\manifest.json", "Opera GX"),
        ("/Users/u/Library/Application Support/com.operasoftware.OperaGX/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json", "Opera GX"),
        ("/Users/u/Library/Application Support/Arc/User Data/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json", "Arc"),
        ("C:\\Users\\u\\AppData\\Local\\Packages\\TheBrowserCompany.Arc_ttt1ap7aakyb4\\LocalCache\\Local\\Arc\\User Data\\Default\\Extensions\\abcdefghijklmnopabcdefghijklmnop\\1.2.3_0\\manifest.json", "Arc"),
        ("/Users/u/Library/Application Support/Vivaldi/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json", "Vivaldi"),
        ("C:/Users/u/AppData/Local/Yandex/YandexBrowser/User Data/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json", "Yandex Browser"),
        ("/Users/u/Library/Application Support/Yandex/YandexBrowser/Profile 2/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json", "Yandex Browser"),
        ("/home/u/.cache/yandex-browser/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json", "Yandex Browser"),
        ("/Users/u/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json", "Brave"),
    ] {
        let sink = parse(&make_input(fixture("chromium-manifest.json"), source)).unwrap();
        assert_eq!(sink.artifacts[0].attributes["browser"], expected, "{source}");
    }
    let wrong = "/Users/u/Downloads/Arc/User Data/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json";
    let sink = parse(&make_input(fixture("chromium-manifest.json"), wrong)).unwrap();
    assert_eq!(sink.artifacts[0].attributes["browser"], "Chromium");
    for wrong in [
        "/home/u/.config/yandex-browser/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json",
        "/home/u/.cache/yandex-browser/Profile x/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json",
        "/home/u/.cache/yandex-browser/Default/../Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json",
    ] {
        let sink = parse(&make_input(fixture("chromium-manifest.json"), wrong)).unwrap();
        assert_ne!(sink.artifacts[0].attributes["browser"], "Yandex Browser", "{wrong}");
    }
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
        "com.example.martyrdom.legacy-extension"
    );
    assert_eq!(artifact.attributes["browser"], "Safari");
    assert_eq!(artifact.attributes["include_secure_pages"], true);
    assert_eq!(
        artifact.attributes["host_permissions"],
        serde_json::json!(["*.example.test", "secure.example.test"])
    );
    assert_eq!(
        artifact.attributes["homepage_url"],
        "https://example.test/extension?private=SECRET"
    );
    assert_eq!(
        artifact.attributes["update_url"],
        "https://updates.example.test/safari.plist?token=SECRET"
    );
    assert!(
        artifact
            .attributes
            .get("homepage_url_credentials_or_query_redacted")
            .is_none()
    );
    assert!(
        artifact
            .attributes
            .get("update_url_credentials_or_query_redacted")
            .is_none()
    );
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
fn chromium_preferences_extension_state_is_allowlisted_and_provenanced() {
    let temp = tempdir().unwrap();
    let staged = temp.path().join("Preferences");
    let id = "abcdefghijklmnopabcdefghijklmnop";
    std::fs::write(&staged, serde_json::json!({
        "extensions": {"settings": {
            id: {
                "state": 1, "location": 4, "from_webstore": true,
                "was_installed_by_default": false,
                "install_time": "13348540800000000", "last_update_time": "13348540800000000",
                "active_permissions": {
                    "api": ["storage", "tabs", "SENSITIVE_TOKEN?bad"],
                    "explicit_host": ["https://example.test/*", "https://user:password@example.test/*", "https://example.test/*?token=SECRET"],
                    "scriptable_host": ["<all_urls>"]
                },
                "manifest": {"oauth2": {"client_secret": "SECRET_OAUTH"}},
                "pref": {"session": "SECRET_SESSION"}
            },
            "not-an-extension-id": {"state": 1, "value": "SECRET_INVALID"}
        }},
        "account": {"refresh_token": "SECRET_ACCOUNT"}
    }).to_string()).unwrap();
    let input = make_input(
        staged,
        "/home/alice/.config/google-chrome/Default/Preferences",
    );
    let sink = parse(&input).unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.artifact_type, "web.extension");
    assert_eq!(
        artifact.provenance.json_pointer.as_deref(),
        Some("/extensions/settings/abcdefghijklmnopabcdefghijklmnop")
    );
    assert_eq!(artifact.attributes["extension_id"], id);
    assert_eq!(artifact.attributes["profile"], "Default");
    assert_eq!(artifact.attributes["browser"], "Google Chrome");
    assert_eq!(artifact.attributes["state_raw"], 1);
    assert_eq!(artifact.attributes["enabled"], true);
    assert_eq!(artifact.attributes["install_location_raw"], 4);
    assert_eq!(artifact.attributes["from_webstore"], true);
    assert_eq!(
        artifact.attributes["install_time"],
        "2024-01-01T00:00:00.000000Z"
    );
    assert_eq!(
        artifact.attributes["active_api_permissions"],
        serde_json::json!(["storage", "tabs"])
    );
    assert_eq!(
        artifact.attributes["active_host_permissions"],
        serde_json::json!(["https://example.test/*"])
    );
    assert_eq!(
        artifact.attributes["active_scriptable_host_permissions"],
        serde_json::json!(["<all_urls>"])
    );
    assert!(artifact.timestamp.is_none());
    let output = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!output.contains("SECRET"));
    assert!(!output.contains("password"));
}

#[test]
fn secure_preferences_unknown_state_and_limits_are_not_misrepresented() {
    let temp = tempdir().unwrap();
    let staged = temp.path().join("Secure Preferences");
    let first = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let second = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    std::fs::write(
        &staged,
        serde_json::json!({"extensions":{"settings":{
            first: {"state": 88, "install_time": "not-a-date", "location": "SECRET"},
            second: {"state": 0}
        }}})
        .to_string(),
    )
    .unwrap();
    let input = make_input(
        staged,
        "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Edge\\User Data\\Profile 1\\Secure Preferences",
    );
    let sink = parse(&input).unwrap();
    assert_eq!(sink.artifacts.len(), 2);
    let unknown = &sink.artifacts[0];
    assert_eq!(unknown.attributes["state_raw"], 88);
    assert!(unknown.attributes.get("state").is_none());
    assert_eq!(unknown.attributes["enabled"], Value::Null);
    assert!(unknown.attributes.get("install_time_raw").is_none());
    assert_eq!(sink.artifacts[1].attributes["enabled"], false);
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig {
            max_artifacts: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    assert_eq!(stats.warnings, 1);
    assert_eq!(sink.warnings[0].code, "ARTIFACT_LIMIT");
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains("SECRET")
    );
}

#[test]
fn chromium_extension_permissions_and_input_are_bounded() {
    let temp = tempdir().unwrap();
    let staged = temp.path().join("Preferences");
    let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let permissions = std::iter::repeat("storage").take(1000).collect::<Vec<_>>();
    std::fs::write(
        &staged,
        serde_json::json!({"extensions":{"settings":{id:{
            "state": 2, "active_permissions":{"api": permissions}
        }}}})
        .to_string(),
    )
    .unwrap();
    let input = make_input(staged, "/home/alice/.config/chromium/Default/Preferences");
    let sink = parse(&input).unwrap();
    assert_eq!(sink.artifacts[0].attributes["state_raw"], 2);
    assert!(sink.artifacts[0].attributes.get("state").is_none());
    assert_eq!(sink.artifacts[0].attributes["enabled"], Value::Null);
    assert_eq!(
        sink.artifacts[0].attributes["active_api_permissions"]
            .as_array()
            .unwrap()
            .len(),
        256
    );
    let mut sink = CollectingSink::default();
    let error = parse_input(
        &input,
        ParseConfig {
            max_input_bytes: 10,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(error, PluginError::InputTooLarge { .. }));
}

#[test]
fn edge_profile_paths_and_ambiguous_states_preserve_evidence() {
    let temp = tempdir().unwrap();
    let staged = temp.path().join("Preferences");
    let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for source in [
        "C:/Users/alice/AppData/Local/Microsoft/Edge/User Data/Default/Preferences",
        "/Users/alice/Library/Application Support/Microsoft Edge/Default/Preferences",
        "/home/alice/.config/microsoft-edge/Default/Preferences",
    ] {
        for state in 0..=3 {
            std::fs::write(
                &staged,
                serde_json::json!({"extensions":{"settings":{id:{
                    "state": state
                }}}})
                .to_string(),
            )
            .unwrap();
            let sink = parse(&make_input(staged.clone(), source)).unwrap();
            let artifact = &sink.artifacts[0];
            assert_eq!(artifact.attributes["browser"], "Microsoft Edge");
            assert_eq!(artifact.attributes["state_raw"], state);
            match state {
                0 => {
                    assert_eq!(artifact.attributes["state"], "disabled");
                    assert_eq!(artifact.attributes["enabled"], false);
                }
                1 => {
                    assert_eq!(artifact.attributes["state"], "enabled");
                    assert_eq!(artifact.attributes["enabled"], true);
                }
                _ => {
                    assert!(artifact.attributes.get("state").is_none());
                    assert_eq!(artifact.attributes["enabled"], Value::Null);
                }
            }
            assert!(artifact.timestamp.is_none());
        }
    }
}

#[test]
fn rejects_unrelated_preferences_and_malformed_profile_state() {
    let temp = tempdir().unwrap();
    let staged = temp.path().join("Preferences");
    std::fs::write(&staged, "{}").unwrap();
    for source in [
        "/tmp/Preferences",
        "/Users/alice/random/Default/Preferences",
        "/home/alice/.config/google-chrome/../Preferences",
    ] {
        assert!(matches!(
            parse(&make_input(staged.clone(), source)),
            Err(PluginError::UnsupportedInput(_))
        ));
    }
    std::fs::write(&staged, "{BROKEN").unwrap();
    assert!(matches!(
        parse(&make_input(
            staged,
            "/home/alice/.config/google-chrome/Default/Preferences"
        )),
        Err(PluginError::MalformedManifest(_))
    ));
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
