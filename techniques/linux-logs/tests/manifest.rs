use serde_json::Value;
use std::collections::BTreeSet;
#[test]
fn manifest_is_guarded_and_exact() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let m: Value =
        serde_json::from_slice(&std::fs::read(root.join("technique.json")).unwrap()).unwrap();
    assert_eq!(m["id"], "org.martyrdom.linux.logs");
    assert_eq!(m["mode"], "file");
    assert_eq!(m["network"], false);
    let got = m["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<BTreeSet<_>>();
    let expected = BTreeSet::from([
        "analysis.repeated_authentication_failures",
        "os.audit_event",
        "os.authentication_event",
        "os.login_session",
        "linux.package_activity",
        "os.package_transaction",
        "os.system_log_event",
    ]);
    assert_eq!(got, expected);
    for s in m["selectors"].as_array().unwrap() {
        assert!(s["maximumBytes"].as_u64().is_some());
        assert!(
            s.get("pathContains").is_some()
                || s.get("pathContainsAny").is_some()
                || s.get("sourceRootOnly") == Some(&Value::Bool(true)),
            "unguarded {s}"
        );
    }
}
