use std::sync::atomic::AtomicBool;

use martyrdom_firefox_credential_audit::{
    CollectingSink, InputMessage, ParseConfig, PluginError, audit_input,
};
use serde_json::{Map, Value, json};
use tempfile::tempdir;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}
fn input(name: &str) -> InputMessage {
    InputMessage {
        input_id: name.into(),
        object_id: Some(json!(7)),
        staged_path: fixture(name),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!(format!("Profiles/test/{name}")))]),
    }
}

#[test]
fn key4_inventory_proves_empty_password_readiness_without_decrypting_credentials() {
    let mut sink = CollectingSink::default();
    let stats = audit_input(
        &input("key4.db"),
        &ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.artifacts, 1);
    let artifact = &sink.artifacts[0];
    assert_eq!(artifact.attributes["primaryPasswordState"], "not_set");
    assert_eq!(
        artifact.attributes["offlineRecoveryState"],
        "ready_without_primary_password"
    );
    assert_eq!(
        artifact.attributes["keyInventory"]["sdrPrivateKeyPresent"],
        true
    );
    assert_eq!(artifact.attributes["credentialPlaintextEmitted"], false);
    let encoded = serde_json::to_string(artifact).unwrap();
    assert!(!encoded.contains("alice@example.com"));
    assert!(!encoded.contains("S3cr3t-Passw0rd"));
}

#[test]
fn login_store_inventory_reports_cipher_compatibility_without_identity_or_ciphertext() {
    let mut sink = CollectingSink::default();
    audit_input(
        &input("logins.json"),
        &ParseConfig::default(),
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    let attributes = &sink.artifacts[0].attributes;
    assert_eq!(attributes["compatibility"], "supported");
    assert_eq!(attributes["loginInventory"]["loginCount"], 1);
    assert_eq!(attributes["loginInventory"]["validEncryptedFieldCount"], 2);
    let encoded = serde_json::to_string(&sink.artifacts).unwrap();
    let original = std::fs::read_to_string(fixture("logins.json")).unwrap();
    let source: Value = serde_json::from_str(&original).unwrap();
    assert!(!encoded.contains(source["logins"][0]["hostname"].as_str().unwrap()));
    assert!(!encoded.contains(source["logins"][0]["encryptedPassword"].as_str().unwrap()));
}

#[test]
fn candidates_are_bounded_validated_and_never_emitted() {
    let marker = "candidate-secret-must-not-appear";
    let mut value = json!({"candidatePrimaryPasswords":[marker,""],"maxKdfWork":100000});
    let config = ParseConfig::from_json(&mut value).unwrap();
    let mut sink = CollectingSink::default();
    let stats = audit_input(
        &input("key4.db"),
        &config,
        &AtomicBool::new(false),
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.candidates_tested, 2);
    assert_eq!(
        sink.artifacts[0].attributes["candidateAudit"]["matchFound"],
        true
    );
    assert!(
        !serde_json::to_string(&sink.artifacts)
            .unwrap()
            .contains(marker)
    );

    let mut invalid = json!({"candidateDictionaryPath":"/tmp/ambient.txt"});
    assert!(matches!(
        ParseConfig::from_json(&mut invalid),
        Err(PluginError::InvalidConfig(_))
    ));
    let mut too_many = json!({"candidatePrimaryPasswords":vec!["x";4097]});
    assert!(matches!(
        ParseConfig::from_json(&mut too_many),
        Err(PluginError::InvalidConfig(_))
    ));
}

#[test]
fn cancellation_symlinks_and_json_limits_fail_closed() {
    let mut sink = CollectingSink::default();
    assert!(matches!(
        audit_input(
            &input("key4.db"),
            &ParseConfig::default(),
            &AtomicBool::new(true),
            &mut sink
        ),
        Err(PluginError::Cancelled)
    ));

    let directory = tempdir().unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(fixture("key4.db"), directory.path().join("key4.db")).unwrap();
        let symlink = InputMessage {
            input_id: "s".into(),
            object_id: None,
            staged_path: directory.path().join("key4.db"),
            companions: vec![],
            metadata: Map::new(),
        };
        assert!(matches!(
            audit_input(
                &symlink,
                &ParseConfig::default(),
                &AtomicBool::new(false),
                &mut sink
            ),
            Err(PluginError::UnsupportedInput(_))
        ));
    }
    let mut config = ParseConfig::default();
    config.max_json_bytes = 10;
    assert!(matches!(
        audit_input(
            &input("logins.json"),
            &config,
            &AtomicBool::new(false),
            &mut sink
        ),
        Err(PluginError::InputTooLarge { .. })
    ));
}
