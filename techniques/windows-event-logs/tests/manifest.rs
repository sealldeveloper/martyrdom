use serde_json::{Value, json};

#[test]
fn manifest_has_stable_protocol_identity_selectors_and_outputs() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.event-logs");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["mode"], "file");

    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .all(|selector| selector["extension"] == "evtx")
    );
    assert!(
        selectors
            .iter()
            .all(|selector| selector["caseSensitive"] == false)
    );
    assert!(
        selectors
            .iter()
            .any(|selector| { selector["pathContains"] == "/Windows/System32/winevt/Logs/" })
    );
    assert!(selectors.iter().any(|selector| {
        selector["sourceRootOnly"] == true && selector["sourceRootMaxDepth"] == 2
    }));

    let outputs = manifest["outputs"].as_array().unwrap();
    for output in [
        "os.event_log_record",
        "os.logon_event",
        "os.account",
        "os.service",
        "os.program_execution",
        "os.rdp_session",
        "os.device_connection",
        "os.system_time_change",
    ] {
        assert!(outputs.contains(&json!(output)), "missing {output}");
    }
}
