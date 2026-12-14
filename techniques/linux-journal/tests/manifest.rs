use serde_json::Value;
use std::collections::BTreeSet;

#[test]
fn manifest_declares_exact_bounded_contract() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["id"], "org.martyrdom.linux.journal");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    let outputs = manifest["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        outputs,
        BTreeSet::from([
            "os.audit_event",
            "os.authentication_event",
            "os.service_event",
            "os.system_log_event"
        ])
    );
    for selector in manifest["selectors"].as_array().unwrap() {
        assert!(selector["maximumBytes"].as_u64().is_some());
        assert!(selector.get("pathContains").is_some());
        assert!(selector.get("extension").is_some() || selector.get("basenamePrefix").is_some());
    }
}
