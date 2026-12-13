use serde_json::{Value, json};

#[test]
fn manifest_is_offline_bounded_and_excludes_browser_databases() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let manifest: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.recent-activity");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["executable"],
        json!(["postmortem-recent-activity"])
    );
    let outputs = manifest["outputs"].as_array().unwrap();
    for expected in [
        "os.program_execution",
        "os.recent_document",
        "os.usb_device",
        "os.deleted_item",
        "os.shell_history",
        "os.recent_item",
        "os.system_info",
        "os.installed_application",
    ] {
        assert!(
            outputs.iter().any(|value| value == expected),
            "missing {expected}"
        );
    }
    let selectors = manifest["selectors"].as_array().unwrap();
    for (basename, suffix) in [("SYSTEM", "/SYSTEM"), ("SOFTWARE", "/SOFTWARE")] {
        assert!(selectors.iter().any(|selector| {
            selector["basename"] == basename
                && selector["pathSuffix"] == suffix
                && selector["caseSensitive"] == false
        }));
    }
    let serialized = serde_json::to_string(selectors)
        .unwrap()
        .to_ascii_lowercase();
    for browser_store in [
        "history",
        "cookies",
        "places.sqlite",
        "bookmarks",
        "login data",
        "web data",
    ] {
        assert!(!serialized.contains(&format!("\"basename\":\"{browser_store}\"")));
    }
    assert!(manifest["limits"]["memoryMb"].as_u64().unwrap() <= 512);
    assert!(manifest["limits"]["maxOutputMb"].as_u64().unwrap() <= 256);
}
