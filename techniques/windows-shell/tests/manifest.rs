use serde_json::{Value, json};

#[test]
fn manifest_is_path_aware_offline_and_bounded() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let manifest: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.shell");
    assert_eq!(manifest["executable"], json!(["martyrdom-windows-shell"]));
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"],
        json!(["os.shortcut", "os.jump_list", "os.folder_access"])
    );
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors.iter().any(
            |selector| selector["extension"] == "lnk" && selector["pathContainsAny"].is_array()
        )
    );
    assert!(selectors.iter().any(
        |selector| selector["extension"] == "automaticDestinations-ms"
            && selector["pathContains"] == "/Recent/AutomaticDestinations/"
    ));
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "UsrClass.dat"
                && selector["pathContainsAny"].is_array())
    );
    assert!(manifest["limits"]["memoryMb"].as_u64().unwrap() <= 512);
    assert!(manifest["limits"]["maxOutputMb"].as_u64().unwrap() <= 256);
}
