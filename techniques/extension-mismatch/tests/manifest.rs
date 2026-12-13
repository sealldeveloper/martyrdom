use serde_json::Value;

#[test]
fn manifest_declares_universal_file_analysis_and_typed_output() {
    let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let manifest: Value = serde_json::from_slice(&std::fs::read(manifest_path).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.extension.mismatch");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"],
        serde_json::json!(["analysis.extension_mismatch"])
    );
    assert_eq!(
        manifest["executable"],
        serde_json::json!(["postmortem-extension-mismatch"])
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

#[test]
fn bundled_mapping_and_artifact_schema_have_stable_identities() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mapping: Value = serde_json::from_slice(
        &std::fs::read(root.join("resources/mime_extensions.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(mapping["name"], "postmortem-extension-map");
    assert_eq!(mapping["version"], "2026.12.1");
    assert!(mapping["mappings"].as_array().unwrap().len() >= 60);

    let schema: Value = serde_json::from_slice(
        &std::fs::read(root.join("schemas/analysis.extension_mismatch.v1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        schema["$id"],
        "https://postmortem.local/schemas/analysis.extension_mismatch/v1.json"
    );
    assert_eq!(
        schema["properties"]["type"]["const"],
        "analysis.extension_mismatch"
    );
}
