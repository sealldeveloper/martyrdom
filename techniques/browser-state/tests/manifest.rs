use serde_json::Value;

#[test]
fn selectors_are_path_constrained_and_outputs_are_exact() {
    let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let manifest: Value = serde_json::from_slice(&std::fs::read(manifest_path).unwrap()).unwrap();
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(!selectors.is_empty());
    for selector in selectors {
        assert!(selector.get("basename").and_then(Value::as_str).is_some());
        assert!(
            selector
                .get("pathContains")
                .and_then(Value::as_str)
                .is_some_and(|value| value.starts_with('/') && value.ends_with('/'))
        );
        assert_eq!(selector["caseSensitive"], false);
        assert!(selector["maximumBytes"].as_u64().unwrap() <= 128 * 1024 * 1024);
    }
    assert_eq!(
        manifest["outputs"],
        serde_json::json!([
            "web.permission",
            "web.site_setting",
            "web.network_state",
            "web.transport_security"
        ])
    );
}
