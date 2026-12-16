use std::{collections::BTreeSet, fs, path::PathBuf};

use serde_json::Value;

#[test]
fn manifest_declares_exact_contract_and_path_qualified_selectors() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest: Value =
        serde_json::from_slice(&fs::read(root.join("technique.json")).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.macos.pim");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    let outputs: BTreeSet<_> = manifest["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_eq!(
        outputs,
        BTreeSet::from([
            "communications.contact",
            "calendar.event",
            "calendar.attendee",
            "calendar.alarm",
            "macos.message",
            "macos.facetime_call",
            "macos.mail_message",
            "macos.note",
            "macos.reminder",
            "macos.photo_asset",
            "macos.voice_memo",
            "macos.maps_history",
            "macos.airdrop_quarantine"
        ])
    );
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basenamePrefix"] == "AddressBook-v"
                && selector["pathContains"] == "/Library/Application Support/AddressBook/")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "Calendar Cache"
                && selector["pathContains"] == "/Library/Calendars/")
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
        assert_eq!(
            schema["properties"]["provenance"]["properties"]["parser"]["const"],
            "org.martyrdom.macos.pim"
        );
    }
}
