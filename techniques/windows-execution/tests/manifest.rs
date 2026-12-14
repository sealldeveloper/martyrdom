use serde_json::Value;

#[test]
fn manifest_declares_exact_semantic_outputs_and_bounded_selectors() {
    let manifest: Value = serde_json::from_slice(include_bytes!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["network"], false);
    let outputs = manifest["outputs"].as_array().unwrap();
    for expected in [
        "os.program_execution",
        "os.program_presence",
        "os.autorun_entry",
        "os.service",
        "os.scheduled_task",
        "os.application_mru",
    ] {
        assert!(
            outputs.iter().any(|value| value == expected),
            "missing {expected}"
        );
    }
    assert!(!outputs.iter().any(|value| value == "os.persistence"));
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(selectors.iter().all(|selector| {
        selector["maximumBytes"].as_u64().is_some()
            && (selector.get("pathContains").is_some()
                || selector.get("pathContainsAny").is_some()
                || selector["sourceRootOnly"] == true)
    }));
    for root in [true, false] {
        assert!(selectors.iter().any(|s| {
            s["basename"] == "RecentFileCache.bcf"
                && s["caseSensitive"] == false
                && if root {
                    s["sourceRootOnly"] == true
                } else {
                    s["pathContains"] == "Windows/AppCompat/Programs/"
                }
        }));
    }
    let tasks = selectors
        .iter()
        .find(|selector| {
            selector["pathContains"]
                .as_str()
                .is_some_and(|path| path.eq_ignore_ascii_case("Windows/System32/Tasks/"))
        })
        .expect("missing path-only scheduled-task selector");
    assert!(tasks.get("basename").is_none());
    assert!(tasks.get("extension").is_none());
    assert_eq!(tasks["maximumBytes"], 16 * 1024 * 1024);
}
