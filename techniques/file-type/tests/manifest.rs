use serde_json::Value;

#[test]
fn manifest_declares_universal_bounded_file_identification() {
    let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let manifest: Value = serde_json::from_slice(&std::fs::read(manifest_path).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.file.type");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], serde_json::json!(["file.type"]));
    assert_eq!(
        manifest["executable"],
        serde_json::json!(["postmortem-file-type"])
    );
    let selectors = manifest["selectors"].as_array().unwrap();
    assert_eq!(selectors.len(), 1);
    assert_eq!(selectors[0]["pathContains"], "/");
    assert_eq!(selectors[0]["caseSensitive"], false);
    assert!(selectors[0].get("maximumBytes").is_none());
    assert!(manifest["limits"]["memoryMb"].as_u64().unwrap() <= 64);
    assert_eq!(manifest["limits"]["timeoutSeconds"], 3600);
    assert_eq!(manifest["limits"]["maxOutputMb"], 64);
}
