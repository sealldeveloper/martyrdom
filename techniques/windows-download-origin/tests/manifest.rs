use serde_json::{Value, json};

#[test]
fn manifest_has_exact_identity_and_path_aware_zone_identifier_selectors() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.download-origin");
    assert_eq!(
        manifest["executable"],
        json!(["martyrdom-windows-download-origin"])
    );
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["os.download_origin"]));

    let selectors = manifest["selectors"].as_array().unwrap();
    assert_eq!(selectors.len(), 3);
    assert!(
        selectors
            .iter()
            .all(|selector| selector["caseSensitive"] == false)
    );
    assert!(
        selectors
            .iter()
            .all(|selector| selector["maximumBytes"] == 8_388_608)
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["pathSuffix"] == ":Zone.Identifier")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["pathSuffix"] == ".Zone.Identifier")
    );
    assert!(selectors.iter().any(|selector| {
        selector["basename"] == "Zone.Identifier"
            && selector["sourceRootOnly"] == true
            && selector["sourceRootMaxDepth"] == 2
    }));
    assert!(!selectors.iter().any(|selector| {
        selector["basename"] == "Zone.Identifier" && selector["sourceRootOnly"].is_null()
    }));
}

#[test]
fn local_schema_is_bound_to_download_origin_and_exact_parser_id() {
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/os.download_origin.v1.json")).unwrap();
    assert_eq!(schema["properties"]["type"]["const"], "os.download_origin");
    assert_eq!(
        schema["properties"]["provenance"]["properties"]["parser"]["const"],
        "org.martyrdom.windows.download-origin"
    );
}
