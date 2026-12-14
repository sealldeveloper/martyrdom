use serde_json::Value;

#[test]
fn manifest_is_file_mode_local_and_tightly_selected() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.windows.group-policy");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "Registry.pol")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "Groups.xml")
    );
    assert!(
        selectors
            .iter()
            .all(|selector| selector["pathContains"] == "/Policies/")
    );
    assert!(
        selectors
            .iter()
            .all(|selector| selector["maximumBytes"] == 16_777_216)
    );
}

#[test]
fn schemas_cover_every_declared_output() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    for output in manifest["outputs"].as_array().unwrap() {
        let path = root.join(format!("{}.v1.json", output.as_str().unwrap()));
        assert!(path.is_file(), "missing {}", path.display());
        let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(schema["properties"]["type"]["const"], *output);
    }
}
