use serde_json::{Value, json};

#[test]
fn manifest_is_exact_and_does_not_select_max_or_generic_j_streams() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.usn");
    assert_eq!(manifest["executable"], json!(["martyrdom-windows-usn"]));
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["outputs"], json!(["fs.usn_record"]));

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
            .all(|selector| selector["sourceRootOnly"].is_null())
    );
    assert!(selectors.iter().all(|selector| {
        let encoded = selector.to_string();
        encoded.contains("$J") && !encoded.contains("$Max") && !encoded.contains("slack")
    }));
    assert!(
        selectors
            .iter()
            .any(|selector| { selector["pathSuffix"] == "/$Extend/$UsnJrnl:$J" })
    );
    assert!(selectors.iter().any(|selector| {
        selector["basename"] == "$J" && selector["pathContains"] == "/$Extend/$UsnJrnl/"
    }));
}

#[test]
fn local_artifact_schema_is_parseable_and_bound_to_the_output_type() {
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/fs.usn_record.v1.json")).unwrap();
    assert_eq!(schema["properties"]["type"]["const"], "fs.usn_record");
    assert_eq!(
        schema["properties"]["provenance"]["properties"]["parser"]["const"],
        "org.martyrdom.windows.usn"
    );
    assert_eq!(
        schema["properties"]["attributes"]["properties"]["pathResolved"]["const"],
        false
    );
}
