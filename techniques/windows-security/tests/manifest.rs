use serde_json::{Value, json};

#[test]
fn manifest_has_fixed_identity_outputs_and_safe_selectors() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.security");
    assert_eq!(manifest["executable"][0], "martyrdom-windows-security");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    let outputs = manifest["outputs"].as_array().unwrap();
    for output in [
        "os.security_product",
        "os.firewall_rule",
        "os.audit_policy",
        "os.volume_encryption",
        "os.credential_protection",
        "analysis.security_finding",
    ] {
        assert!(outputs.contains(&json!(output)), "missing {output}");
    }
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "SYSTEM"
                && selector["pathSuffix"] == "/Windows/System32/config/SYSTEM")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "SOFTWARE"
                && selector["pathSuffix"] == "/Windows/System32/config/SOFTWARE")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "SECURITY"
                && selector["pathSuffix"] == "/Windows/System32/config/SECURITY")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basename"] == "NTUSER.DAT"
                && selector["pathContains"] == "/Users/")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector.get("pathContainsAny").is_some())
    );
    assert!(selectors.iter().all(|selector| {
        selector
            .get("maximumBytes")
            .and_then(Value::as_u64)
            .is_some()
    }));
}
