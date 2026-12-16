use serde_json::Value;

#[test]
fn manifest_and_schemas_have_stable_taxonomy() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(root.join("technique.json")).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.registry-backups");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    let outputs = manifest["outputs"].as_array().unwrap();
    for required in [
        "os.registry_hive_backup",
        "os.offline_account",
        "security.boot_key_material",
        "security.password_hash_material",
    ] {
        assert!(outputs.iter().any(|v| v == required), "missing {required}");
        assert!(
            root.join("schemas")
                .join(format!("{required}.v1.json"))
                .is_file()
        );
    }
    assert!(
        manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["extension"] == "bak")
    );
}

#[test]
fn all_json_documents_parse() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in std::fs::read_dir(root.join("schemas")).unwrap() {
        let p = path.unwrap().path();
        let _: Value = serde_json::from_slice(&std::fs::read(&p).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    }
}
