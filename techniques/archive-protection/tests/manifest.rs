use serde_json::Value;
#[test]
fn manifest_is_bounded_offline_and_declares_one_output() {
    let v: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(v["id"], "org.martyrdom.archive.protection");
    assert_eq!(v["mode"], "file");
    assert_eq!(v["network"], false);
    assert_eq!(
        v["outputs"],
        serde_json::json!(["analysis.archive_protection"])
    );
    let selectors = v["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .all(|s| s["maximumBytes"].as_u64() == Some(8_589_934_592))
    );
    assert!(selectors.iter().any(|s| s["extension"] == "zip"));
    assert!(selectors.iter().any(|s| s["extension"] == "rar"));
    assert!(selectors.iter().any(|s| s["extension"] == "7z"));
}
#[test]
fn artifact_schema_is_valid_json_schema() {
    let v: Value = serde_json::from_str(include_str!(
        "../schemas/analysis.archive_protection.v1.json"
    ))
    .unwrap();
    assert_eq!(v["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert_eq!(v["title"], "analysis.archive_protection");
}
