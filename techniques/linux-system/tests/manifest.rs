use std::collections::BTreeSet;

use serde_json::Value;

#[test]
fn manifest_declares_exact_contract_and_guarded_selectors() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.linux.system");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    let outputs = manifest["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect::<BTreeSet<_>>();
    let expected = BTreeSet::from([
        "analysis.unusual_startup_location",
        "linux.desktop_launcher",
        "linux.gtk_bookmark",
        "linux.mime_association",
        "linux.recent_document",
        "linux.thumbnail",
        "linux.trash_info",
        "network.interface",
        "os.account",
        "os.account_membership",
        "os.account_realm",
        "os.autorun_entry",
        "os.host_identity",
        "os.installed_application",
        "os.scheduled_task",
        "os.service",
        "os.shell_history",
        "os.system_info",
        "os.user_profile",
        "os.volume_mount",
    ]);
    assert_eq!(outputs, expected);
    for selector in manifest["selectors"].as_array().unwrap() {
        assert!(
            selector
                .get("maximumBytes")
                .and_then(Value::as_u64)
                .is_some()
        );
        let guarded = selector.get("pathContains").is_some()
            || selector.get("pathContainsAny").is_some()
            || selector.get("pathSuffix").is_some()
            || selector.get("sourceRootOnly") == Some(&Value::Bool(true));
        assert!(guarded, "unguarded selector: {selector}");
    }
}
