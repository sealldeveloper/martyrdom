use serde_json::Value;

#[test]
fn manifest_is_tightly_scoped_to_recycle_metadata() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.windows.recycle-bin");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], serde_json::json!(["os.deleted_item"]));
    let selectors = manifest["selectors"].as_array().unwrap();
    assert_eq!(selectors.len(), 1);
    assert_eq!(selectors[0]["basenamePrefix"], "$I");
    assert!(
        selectors[0]["pathContainsAny"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "/$Recycle.Bin/")
    );
    assert_eq!(selectors[0]["maximumBytes"], 1_048_576);
}

#[test]
fn schema_preserves_raw_time_and_forbids_recovery_claim() {
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/os.deleted_item.v1.json")).unwrap();
    assert_eq!(schema["properties"]["type"]["const"], "os.deleted_item");
    assert_eq!(
        schema["properties"]["attributes"]["properties"]["content_recovered"]["const"],
        false
    );
}
