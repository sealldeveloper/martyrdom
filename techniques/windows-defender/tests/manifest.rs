use serde_json::{Value, json};

#[test]
fn manifest_has_exact_identity_outputs_and_path_aware_selectors() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "martyrdom.plugin/v1");
    assert_eq!(manifest["id"], "org.martyrdom.windows.defender");
    assert_eq!(
        manifest["executable"],
        json!(["martyrdom-windows-defender"])
    );
    assert_eq!(manifest["mode"], "file");
    assert_eq!(manifest["network"], false);
    assert_eq!(
        manifest["outputs"],
        json!([
            "analysis.malware_finding",
            "os.security_product_event",
            "analysis.scan_event"
        ])
    );
    let selectors = manifest["selectors"].as_array().unwrap();
    assert_eq!(selectors.len(), 2);
    assert!(selectors.iter().all(|selector| {
        selector["pathContains"] == "/ProgramData/Microsoft/Windows Defender/Support/"
            && selector["extension"] == "log"
            && selector["caseSensitive"] == false
            && selector["maximumBytes"] == 67_108_864
    }));
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basenamePrefix"] == "MPLog-")
    );
    assert!(
        selectors
            .iter()
            .any(|selector| selector["basenamePrefix"] == "MPDetection-")
    );
    assert!(
        !selectors
            .iter()
            .any(|selector| selector["sourceRootOnly"] == true)
    );
}

#[test]
fn schemas_bind_each_output_to_the_exact_parser() {
    for (path, artifact_type) in [
        (
            "../schemas/analysis.malware_finding.v1.json",
            "analysis.malware_finding",
        ),
        (
            "../schemas/os.security_product_event.v1.json",
            "os.security_product_event",
        ),
        (
            "../schemas/analysis.scan_event.v1.json",
            "analysis.scan_event",
        ),
    ] {
        let schema: Value = serde_json::from_str(match path {
            "../schemas/analysis.malware_finding.v1.json" => {
                include_str!("../schemas/analysis.malware_finding.v1.json")
            }
            "../schemas/os.security_product_event.v1.json" => {
                include_str!("../schemas/os.security_product_event.v1.json")
            }
            _ => include_str!("../schemas/analysis.scan_event.v1.json"),
        })
        .unwrap();
        assert_eq!(schema["properties"]["type"]["const"], artifact_type);
        let parser = schema["properties"]["provenance"]["properties"]["parser"]["const"]
            .as_str()
            .or_else(|| schema["$defs"]["provenance"]["properties"]["parser"]["const"].as_str());
        assert_eq!(parser, Some("org.martyrdom.windows.defender"));
    }
}
