use serde_json::Value;
#[test]
fn manifest_is_path_aware_and_bounded() {
    let v: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(v["id"], "org.martyrdom.android.apk");
    assert_eq!(v["mode"], "file");
    assert_eq!(v["network"], false);
    let selectors = v["selectors"].as_array().unwrap();
    assert!(selectors.iter().all(|s| s.get("maximumBytes").is_some()));
    assert!(selectors.iter().all(|s| s.get("pathContainsAny").is_some()
        || s.get("sourceRootOnly") == Some(&Value::Bool(true))));
    assert!(
        v["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "mobile.application_manifest")
    );
}
