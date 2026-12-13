use serde_json::Value;
#[test]
fn manifest_is_path_aware_and_exact() {
    let m: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(m["id"], "org.postmortem.macos.activity");
    assert_eq!(m["executable"][0], "postmortem-macos-activity");
    assert_eq!(m["network"], false);
    let selectors = m["selectors"].as_array().unwrap();
    for (key, value) in [
        ("pathContains", "/.fseventsd/"),
        ("basename", "index.sqlite"),
        ("basename", "observations.db"),
        ("basename", "httpstorages.sqlite"),
        ("basename", "db"),
        ("basename", "RMAdminStore-Local.sqlite"),
        ("basename", "RMAdminStore-Cloud.sqlite"),
        ("extension", "ips"),
        ("extension", "crash"),
        ("extension", "tracev3"),
    ] {
        assert!(selectors.iter().any(|s| s[key] == value), "missing {value}");
    }
    check_path_constraints(selectors);
}

#[test]
fn outputs_match_contract_and_versioned_schemas() {
    let m: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    let contract: Value =
        serde_json::from_str(include_str!("../expected/artifact-contract.json")).unwrap();
    assert_eq!(contract["technique"], m["id"]);
    assert_eq!(contract["outputs"], m["outputs"]);
    let outputs = m["outputs"].as_array().unwrap();
    let expected = [
        "os.quarantine_event",
        "os.privacy_consent",
        "os.timeline_activity",
        "os.application_state",
        "os.ds_store_entry",
        "os.appledouble",
        "os.extended_attribute",
        "os.http_storage",
        "os.webkit_origin",
        "os.fsevent",
        "os.quicklook",
        "os.mac_usage",
        "os.mac_log",
    ];
    assert_eq!(outputs.len(), expected.len());
    for t in expected {
        assert!(outputs.iter().any(|x| x == t), "missing {t}");
        let file = format!("schemas/{t}.v1.json");
        let bytes = std::fs::read(&file).unwrap_or_else(|e| panic!("{file}: {e}"));
        let schema: Value =
            serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(schema["title"], t);
        assert_eq!(schema["$id"], format!("https://postmortem.local/{file}"));
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(schema["type"], "object", "{file}");
        let properties = schema["properties"].as_object().unwrap();
        assert!(!properties.is_empty(), "{file}");
        if let Some(required) = schema.get("required") {
            for key in required.as_array().unwrap() {
                assert!(
                    properties.contains_key(key.as_str().unwrap()),
                    "{file}: {key}"
                );
            }
        } else {
            assert!(
                schema["minProperties"] == 1 || schema["oneOf"].is_array(),
                "{file}"
            );
        }
    }
}

fn check_path_constraints(selectors: &[Value]) {
    let finder = selectors
        .iter()
        .find(|s| s["basename"] == ".DS_Store")
        .unwrap();
    assert_eq!(
        finder,
        &serde_json::json!({"basename":".DS_Store","caseSensitive":false,"maximumBytes":67108864})
    );
    let sidecar = serde_json::json!({"basenamePrefix":"._","maximumBytes":67108864});
    assert!(selectors.contains(&sidecar));
    for s in selectors.iter().filter(|s| *s != finder && *s != &sidecar) {
        assert!(
            s.get("pathContains").is_some()
                || s.get("pathContainsAny").is_some()
                || s["sourceRootOnly"] == true
        );
    }
}
