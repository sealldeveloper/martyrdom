use serde_json::Value;
use std::{collections::BTreeSet, fs, path::PathBuf};
#[test]
fn manifest_declares_exact_contract_and_strict_selector() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let m: Value = serde_json::from_slice(&fs::read(root.join("technique.json")).unwrap()).unwrap();
    assert_eq!(m["protocol"], "martyrdom.plugin/v1");
    assert_eq!(m["id"], "org.martyrdom.windows.search-index");
    assert_eq!(m["mode"], "file");
    assert_eq!(m["network"], false);
    let outputs: BTreeSet<_> = m["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(outputs, BTreeSet::from(["os.search_index_item"]));
    let selectors = m["selectors"].as_array().unwrap();
    assert!(selectors.iter().any(|s| s["basename"] == "Windows.db"
        && s["pathContains"] == "/ProgramData/Microsoft/Search/Data/Applications/Windows/"));
}
#[test]
fn schema_matches_output() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let s: Value = serde_json::from_slice(
        &fs::read(root.join("schemas/os.search_index_item.v1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(s["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert_eq!(s["properties"]["type"]["const"], "os.search_index_item");
    assert_eq!(
        s["properties"]["provenance"]["properties"]["parser"]["const"],
        "org.martyrdom.windows.search-index"
    );
}
