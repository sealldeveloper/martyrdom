use serde_json::{Value, json};

#[test]
fn manifest_is_bounded_offline_and_selects_gpx_case_insensitively() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json");
    let manifest: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.gpx.analyzer");
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["executable"], json!(["postmortem-gpx-analyzer"]));
    assert_eq!(
        manifest["outputs"],
        json!(["gps.bookmark", "gps.route", "gps.track", "geo.location"])
    );
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(
        selectors
            .iter()
            .any(|selector| selector["extension"] == "gpx")
    );
    assert!(
        selectors
            .iter()
            .all(|selector| selector["caseSensitive"] == false)
    );
    assert!(
        selectors
            .iter()
            .all(|selector| selector["maximumBytes"] == 268435456_u64)
    );
    assert!(manifest["limits"]["memoryMb"].as_u64().unwrap() <= 192);
    assert!(manifest["limits"]["timeoutSeconds"].as_u64().unwrap() <= 300);
    assert!(manifest["limits"]["maxOutputMb"].as_u64().unwrap() <= 128);
}
