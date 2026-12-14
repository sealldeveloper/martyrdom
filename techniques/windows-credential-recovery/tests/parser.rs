use martyrdom_windows_credential_recovery::{MAX_CREDENTIAL_BYTES, RecoveryConfig};
use serde_json::{Value, json};
use std::path::Path;

#[test]
fn accepted_config_is_bounded() {
    let config =
        RecoveryConfig::from_json(&json!({"dpapiPrekeyHex":"11".repeat(20),"maxInputBytes":4096}))
            .unwrap();
    assert_eq!(config.max_input_bytes, 4096);
    assert!(
        RecoveryConfig::from_json(
            &json!({"dpapiPrekeyHex":"11".repeat(20),"maxInputBytes":MAX_CREDENTIAL_BYTES+1})
        )
        .is_err()
    );
}

#[test]
fn schema_classifies_only_the_plaintext_secret() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas/os.account_credential.v1.json");
    let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(
        schema["properties"]["attributes"]["properties"]["secret_fields"]["const"],
        json!(["secret"])
    );
    assert_eq!(schema["properties"]["sensitivity"]["const"], "restricted");
}
