use serde_json::{Value, json};

#[test]
fn schemas_and_expected_output_are_valid_json() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for relative in [
        "schemas/firmware.image.v1.json",
        "schemas/firmware.partition.v1.json",
        "schemas/storage.filesystem_signature.v1.json",
        "expected/synthetic-firmware.json",
    ] {
        let value: Value =
            serde_json::from_slice(&std::fs::read(root.join(relative)).unwrap()).unwrap();
        assert!(value.is_object(), "{relative} must contain a JSON object");
    }
}

#[test]
fn manifest_declares_bounded_metadata_only_file_worker() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.firmware.layout");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["executable"], json!(["martyrdom-firmware-layout"]));
    assert_eq!(
        manifest["outputs"],
        json!([
            "firmware.image",
            "firmware.partition",
            "storage.filesystem_signature"
        ])
    );
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(!selectors.is_empty());
    assert!(
        selectors
            .iter()
            .all(|selector| selector["caseSensitive"] == false
                && selector["maximumBytes"].as_u64() == Some(536_870_912))
    );
    assert!(manifest["limits"]["memoryMb"].as_u64().unwrap() <= 96);
    assert!(manifest["limits"]["maxOutputMb"].as_u64().unwrap() <= 64);
}
