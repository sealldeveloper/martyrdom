use serde_json::Value;

#[test]
fn manifest_declares_bounded_offline_file_analysis() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.keyword.search");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"],
        serde_json::json!(["analysis.keyword_hit"])
    );
    assert_eq!(manifest["selectors"][0]["pathContains"], "/");
    assert_eq!(manifest["selectors"][0]["maximumBytes"], 536_870_912u64);
    assert!(manifest["limits"]["maxOutputMb"].as_u64().unwrap() <= 256);
}
