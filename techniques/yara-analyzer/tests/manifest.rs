use serde_json::Value;

#[test]
fn manifest_is_offline_bounded_and_declares_exact_output() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let manifest: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.yara.analyzer");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["mode"], "file");
    assert_eq!(
        manifest["outputs"],
        serde_json::json!(["analysis.yara_match"])
    );
    assert_eq!(manifest["selectors"][0]["maximumBytes"], 100 * 1024 * 1024);
    assert!(manifest["limits"]["timeoutSeconds"].as_u64().unwrap() <= 360);
    assert!(manifest["limits"]["maxOutputMb"].as_u64().unwrap() <= 128);
}
