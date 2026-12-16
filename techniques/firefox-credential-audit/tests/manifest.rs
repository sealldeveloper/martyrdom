use serde_json::Value;

#[test]
fn manifest_is_local_bounded_and_scoped_to_firefox_credential_stores() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.firefox.credential-audit");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"],
        serde_json::json!(["analysis.firefox_credential_recovery"])
    );
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(selectors.iter().any(|v| v["basename"] == "key4.db"));
    assert!(selectors.iter().any(|v| v["basename"] == "key3.db"));
    assert!(selectors.iter().any(|v| v["basename"] == "logins.json"));
    assert!(
        selectors
            .iter()
            .all(|v| v["maximumBytes"].as_u64().unwrap() <= 536_870_912)
    );
}

#[test]
fn schemas_forbid_secret_output_and_arbitrary_dictionary_paths() {
    let artifact: Value = serde_json::from_str(include_str!(
        "../schemas/analysis.firefox_credential_recovery.v1.json"
    ))
    .unwrap();
    assert_eq!(
        artifact["properties"]["credentialPlaintextEmitted"]["const"],
        false
    );
    assert_eq!(
        artifact["properties"]["secretMaterialEmitted"]["const"],
        false
    );
    let config: Value = serde_json::from_str(include_str!("../schemas/config.v1.json")).unwrap();
    assert_eq!(config["additionalProperties"], false);
    assert!(
        config["properties"]
            .get("candidatePrimaryPasswords")
            .is_some()
    );
    assert!(
        config["properties"]
            .get("candidateDictionaryPath")
            .is_none()
    );
}
