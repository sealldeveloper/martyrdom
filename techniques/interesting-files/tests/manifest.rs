use serde_json::Value;

#[test]
fn manifest_declares_isolated_file_analysis_contract() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(root.join("technique.json")).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.interesting.files");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"],
        serde_json::json!(["analysis.interesting_file"])
    );
    assert_eq!(
        manifest["executable"],
        serde_json::json!(["postmortem-interesting-files"])
    );
}

#[test]
fn fixture_uses_the_versioned_rule_schema() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture: Value = serde_json::from_slice(
        &std::fs::read(root.join("fixtures/official-like-rules.v1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(fixture["schema"], "postmortem.interesting-files/v1");
    assert!(fixture["rules"].as_array().unwrap().len() >= 2);
}
