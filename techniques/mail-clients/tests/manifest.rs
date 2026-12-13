use serde_json::Value;

#[test]
fn manifest_is_path_aware_and_contract_matches() {
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["protocol"], "postmortem.plugin/v1");
    assert_eq!(manifest["id"], "org.postmortem.mail.clients");
    assert_eq!(manifest["network"], false);
    let outputs = manifest["outputs"].as_array().unwrap();
    let contract: Value =
        serde_json::from_str(include_str!("../expected/artifact-contract.json")).unwrap();
    assert_eq!(outputs, contract["outputs"].as_array().unwrap());
    let selectors = manifest["selectors"].as_array().unwrap();
    assert!(selectors.iter().any(
        |selector| selector["basename"] == "global-messages-db.sqlite"
            && selector.get("pathContainsAny").is_some()
    ));
    assert!(selectors.iter().any(
        |selector| selector["extension"] == "emlx" && selector.get("pathContainsAny").is_some()
    ));
    assert!(
        selectors
            .iter()
            .all(|selector| selector.get("pathContainsAny").is_some()
                || selector["sourceRootOnly"] == true)
    );
    assert!(
        !selectors
            .iter()
            .any(|selector| selector.get("pathContainsAny").is_none()
                && selector.get("sourceRootOnly").is_none())
    );
}

#[test]
fn manifest_validates_against_repository_schema() {
    let schema: Value = serde_json::from_str(include_str!("../../manifest.schema.json")).unwrap();
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors = validator
        .iter_errors(&manifest)
        .map(|error| error.to_string())
        .collect::<Vec<_>>();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn artifact_schema_is_valid() {
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/email-artifact-v1.schema.json")).unwrap();
    jsonschema::validator_for(&schema).unwrap();
}
