use serde_json::Value;
#[test]
fn manifest_is_identity_bound_and_bounded() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let v: Value =
        serde_json::from_slice(&std::fs::read(root.join("technique.json")).unwrap()).unwrap();
    assert_eq!(v["id"], "org.martyrdom.android.appops");
    assert_eq!(v["executable"][0], "martyrdom-android-appops");
    assert_eq!(v["network"], false);
    let outputs = v["outputs"].as_array().unwrap();
    for k in [
        "mobile.permission_access",
        "mobile.permission_usage_summary",
        "mobile.application_idle_state",
    ] {
        assert!(outputs.iter().any(|v| v == k));
        assert!(root.join("schemas").join(format!("{k}.v1.json")).is_file());
    }
    for s in v["selectors"].as_array().unwrap() {
        assert!(s.get("maximumBytes").is_some());
    }
}
