use serde_json::Value;

#[test]
fn manifest_contract_is_exact_and_path_aware() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.windows.usage");
    assert_eq!(manifest["executable"][0], "postmortem-windows-usage");
    assert_eq!(manifest["network"], false);
    let outputs = manifest["outputs"].as_array().unwrap();
    let contract: Value = serde_json::from_str(include_str!("../expected/artifact-contract.json")).unwrap();
    assert_eq!(manifest["outputs"], contract["types"]);
    for expected in [
        "os.user_access_logging",
        "os.resource_usage",
        "os.timeline_activity",
        "os.network_usage",
        "os.application_usage",
    ] {
        assert!(outputs.iter().any(|value| value == expected));
    }
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(selectors.iter().any(|selector| {
        selector["basename"] == "SRUDB.dat"
            && selector["pathContains"] == "Windows/System32/sru/"
    }));
    assert!(selectors.iter().any(|selector| {
        selector["basename"] == "ActivitiesCache.db"
            && selector["pathContains"] == "AppData/Local/ConnectedDevicesPlatform/"
    }));
    assert!(selectors.iter().any(|selector| {
        selector["extension"] == "mdb"
            && selector["pathContains"] == "Windows/System32/LogFiles/SUM/"
            && selector["caseSensitive"] == false
            && selector["maximumBytes"] == 4294967296_u64
    }));
    assert!(selectors.iter().all(|selector| {
        selector.get("pathContains").is_some()
            || (selector["sourceRootOnly"] == true
                && selector["sourceRootMaxDepth"].as_u64().unwrap_or(u64::MAX) <= 3)
    }));
}
