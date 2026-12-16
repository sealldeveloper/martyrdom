use serde_json::Value;
#[test]
fn manifest_is_identity_bound_and_bounded() {
    let v: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(v["id"], "org.martyrdom.macos.keychain");
    assert_eq!(v["executable"][0], "martyrdom-macos-keychain");
    assert_eq!(v["network"], false);
    assert_eq!(v["outputs"].as_array().unwrap().len(), 3);
    let selectors = v["selectors"].as_array().unwrap();
    assert!(selectors.iter().all(|x| {
        x["maximumBytes"]
            .as_u64()
            .is_some_and(|n| n <= 1024 * 1024 * 1024)
    }));
    assert!(selectors.iter().any(|x| x["basename"] == "keychain-2.db"));
    assert!(
        selectors
            .iter()
            .any(|x| x["basename"] == "login.keychain-db")
    );
    assert!(selectors.iter().any(|x| x["basename"] == "login.keychain"));
    assert!(
        selectors
            .iter()
            .any(|x| x["pathContains"] == "/Library/Keychains/")
    );
}
#[test]
fn schemas_exist_for_every_output() {
    let v: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    for o in v["outputs"].as_array().unwrap() {
        let p = format!(
            "{}/schemas/{}.v1.json",
            env!("CARGO_MANIFEST_DIR"),
            o.as_str().unwrap()
        );
        let s: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        assert_eq!(s["title"], *o);
    }
}
