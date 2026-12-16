use std::{collections::BTreeSet, fs, path::PathBuf};

use serde_json::Value;

#[test]
fn manifest_declares_exact_contract() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest: Value =
        serde_json::from_slice(&fs::read(root.join("technique.json")).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.macos.system");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    let outputs: BTreeSet<_> = manifest["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        outputs,
        BTreeSet::from([
            "network.interface",
            "os.account",
            "os.application_trace",
            "os.autorun_entry",
            "os.developer_activity",
            "os.dock_item",
            "os.finder_history",
            "os.mac_cloud",
            "os.mac_network",
            "os.trash",
            "os.installed_application",
            "os.recent_item",
            "os.scheduled_task",
            "os.service",
            "os.shell_history",
            "os.system_info",
            "os.user_profile",
            "os.volume_mount"
        ])
    );
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|selector| {
                selector["basename"] == "com.apple.dock.plist"
                    && selector["pathSuffix"] == "/Library/Preferences/com.apple.dock.plist"
                    && selector["caseSensitive"] == false
            })
    );
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|selector| selector["sourceRootOnly"] == true)
    );
}

#[test]
fn artifact_schemas_are_valid_json_and_match_outputs() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest: Value =
        serde_json::from_slice(&fs::read(root.join("technique.json")).unwrap()).unwrap();
    for output in manifest["outputs"].as_array().unwrap() {
        let output = output.as_str().unwrap();
        let path = root.join("schemas").join(format!("{output}.v1.json"));
        let schema: Value = serde_json::from_slice(
            &fs::read(&path).unwrap_or_else(|_| panic!("missing {}", path.display())),
        )
        .unwrap();
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(schema["properties"]["type"]["const"], output);
    }
}
